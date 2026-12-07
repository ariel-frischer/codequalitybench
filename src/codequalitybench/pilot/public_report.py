"""Offline view of one retained public operator attempt.

This is a presentation adapter, not report completion, grading or execution.
Only fields already bound to a public terminal receipt and source digest are
shown. A retained-source ``grading/grading.json`` written by the repository
grader is projected only when it binds the same task and source digest.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

from codequalitybench.harnesses import (
    MINI_SWE_AGENT,
    HarnessError,
    validate_run_harness,
)
from codequalitybench.instruction_sets import InstructionSetError, validate_treatment
from codequalitybench.pilot.benchmark_report import (
    render_benchmark_report,
    write_report,
)
from codequalitybench.pilot.benchmark_report_inputs import (
    _read_json_file,
    load_benchmark_bundle_json,
)
from codequalitybench.pilot.public_lifecycle import (
    LIFECYCLE_RUN_FILE,
    LIFECYCLE_RUN_SCHEMA,
    stage_check_results,
    stage_directory,
)
from codequalitybench.pilot.report_browser import load_registry, register_report
from codequalitybench.pilot.report_catalog import benchmark_kind
from codequalitybench.pilot.run_grading import (
    CORRECTNESS_FILE,
    CORRECTNESS_OUTCOMES,
    CORRECTNESS_SCHEMA,
    GRADING_DIRECTORY,
    GRADING_FILE,
    execution_outcome,
    verdict,
    visible_outcome,
)
from codequalitybench.pilot.stage_redo import (
    INFRA_FAILURE_FILE,
    INFRA_OUTCOME,
    REDO_DIRECTORY_SUFFIX,
    SINGLE_STAGE_REDO_DIRECTORY,
    redo_reason,
)
from codequalitybench.profiles import LIMIT_SOURCE_DEFAULT, LIMIT_SOURCE_OVERRIDE
from codequalitybench.quality.language_metrics import canonical, digest
from codequalitybench.repository_task_drafts import (
    is_lifecycle_stage_name,
    lifecycle_stages,
)

_RUN_ID = re.compile(r"bounded-cli-v1/([A-Za-z0-9][A-Za-z0-9._-]*)/([0-9a-f]{32})\Z")
_MAX_SOURCE_BYTES = 32 * 1024 * 1024
# Retained evidence groups shared by both task backends; the Modal view lists
# them so a remote-sandbox run is inspectable like a local one.
_RETAINED_EVIDENCE_GROUPS = {
    "harbor_job_logs": (
        "harbor-jobs/*/job.log",
        "harbor-jobs/*/result.json",
        "harbor-jobs/*/*/trial.log",
        "harbor-jobs/*/*/result.json",
        "controller.stdout.log",
        "controller.stderr.log",
    ),
    "agent_trajectory": (
        "harbor-jobs/*/*/agent/*.json",
        "harbor-jobs/*/*/agent/claude-code.stream.jsonl",
    ),
    "broker_usage": (
        "broker-private/requests.jsonl",
        "broker-private/broker.audit.jsonl",
    ),
    "sandbox": (
        "owned-sandboxes.json",
        "modal-sandbox.json",
        "broker-private/local-containment.json",
        INFRA_FAILURE_FILE,
        "cleanup-owned-ids.json",
        "cleanup.json",
    ),
}


def _limit_provenance(result: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Project a retained stage's limit source into report scope and notes."""
    source = result.get("limit_source")
    if source is None:
        return {}, []
    if source != LIMIT_SOURCE_OVERRIDE:
        return {"limit_source": source}, []
    limits = result["limits"]
    scope = {
        "limit_source": source,
        "limit_overrides": ", ".join(result["limit_overrides"]),
        "stage_wall_seconds": limits["wall_seconds"],
        "requests_per_stage_limit": limits["provider_requests"],
        "total_reported_tokens_per_stage": limits["total_reported_tokens"],
        "output_plus_reasoning_tokens_per_stage": limits[
            "output_plus_reasoning_tokens"
        ],
        "max_output_tokens_per_request": limits["max_output_tokens_per_request"],
        "api_equivalent_guard_usd": limits["api_equivalent_usd"],
    }
    note = (
        "This run used operator-overridden limits ("
        + ", ".join(result["limit_overrides"])
        + "), not the default repository envelope; it is not directly comparable "
        "to default-envelope runs."
    )
    return scope, [note]


def _harness_provenance(
    result: dict[str, Any], treatment: dict[str, Any]
) -> tuple[dict[str, Any], list[str]]:
    """The run's harness, its version and its route's reason, when retained.

    Runs retained before the ``harness`` field record only a non-default
    harness, in their treatment.
    """
    recorded = treatment.get("harness")
    if "harness" in result:
        try:
            harness = validate_run_harness(result["harness"])
        except HarnessError as error:
            raise PublishError("retained harness record is malformed") from error
        if (recorded is None) != (harness["id"] == MINI_SWE_AGENT) or (
            recorded is not None and recorded != harness
        ):
            raise PublishError("retained harness disagrees with the treatment")
    elif recorded is not None:
        harness = recorded
    else:
        return {}, []
    scope = {"harness": harness["id"], "harness_version": harness["version"]}
    if "reason" in harness:
        scope["harness_reason"] = harness["reason"]
    reason = f" ({harness['reason']})" if "reason" in harness else ""
    if harness["id"] == MINI_SWE_AGENT:
        note = (
            f"This run used the {harness['id']} {harness['version']} harness"
            f"{reason}. Harnesses differ by model family, so cross-family "
            "results are not harness-matched."
        )
    else:
        note = (
            f"This run used the {harness['id']} {harness['version']} harness"
            f"{reason} instead of mini-swe-agent; compare it only with runs that "
            "share every other control."
        )
    return scope, [note]


def _run_provenance(result: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Project a retained stage's limit source, harness and treatment."""
    scope, notes = _limit_provenance(result)
    try:
        treatment = (
            validate_treatment(result["treatment"]) if "treatment" in result else {}
        )
    except InstructionSetError as error:
        raise PublishError("retained treatment record is malformed") from error
    harness_scope, harness_notes = _harness_provenance(result, treatment)
    scope, notes = {**scope, **harness_scope}, [*notes, *harness_notes]
    if "instruction_set" not in treatment:
        return scope, notes
    instruction_set = treatment["instruction_set"]
    if (
        result.get("instruction_set_id") != instruction_set["id"]
        or result.get("instruction_set_digest") != instruction_set["digest"]
    ):
        raise PublishError("retained treatment disagrees with the stage identity")
    scope = {
        **scope,
        "instruction_set": instruction_set["id"],
        "instruction_set_digest": instruction_set["digest"],
        "instruction_set_delivery": instruction_set["delivery"],
    }
    placement = (
        "installed as the agent's CLAUDE.md for every stage"
        if instruction_set["delivery"] == "claude-md"
        else "placed before the task prompt of every stage"
    )
    note = (
        f"This run used the instruction set {instruction_set['id']}, {placement}; "
        "compare it only with runs that share every other control."
    )
    return scope, [*notes, note]


_MAX_LISTED_EVIDENCE = 256


class PublishError(ValueError):
    """Retained public evidence cannot be published without guessing."""


def _terminal_record(record: dict[str, Any]) -> dict[str, Any]:
    """Validate only the producer fields projected into the ungraded view.

    The complete runtime accounting validator belongs to public_operator. This
    offline boundary never turns a receipt's accounting into a grade or score.
    """
    fields = {
        "record_kind",
        "schema_version",
        "receipt_id",
        "run_id",
        "task_id",
        "attempt",
        "stage_id",
        "lifecycle_complete",
        "outcome",
        "terminal_reason",
        "operational",
        "dispatch",
        "usage",
        "accounting",
        "cleanup",
    }
    cleanup = record.get("cleanup")
    dispatch = record.get("dispatch")
    operational = record.get("operational")
    usage = record.get("usage")
    accounting = record.get("accounting")
    if (
        set(record) != fields
        or record.get("record_kind") != "public-terminal-receipt"
        or record.get("schema_version") != "1.0.0"
        or type(record.get("attempt")) is not int
        or record["attempt"] != 1
        or not is_lifecycle_stage_name(record.get("stage_id"))
        or record.get("lifecycle_complete") is not False
        or record.get("outcome") not in ("completed", "failed")
        or not isinstance(operational, dict)
        or set(operational) != {"status", "error_class"}
        or operational["status"] not in ("not_started", "passed", "failed")
        or not isinstance(usage, dict)
        or set(usage) != {"status", "usage", "cost_usd", "retry_count", "retry_status"}
        or usage["status"] not in ("complete", "incomplete", "unknown")
        or not isinstance(accounting, dict)
        or set(accounting) != {"status", "budget_receipt"}
        or accounting["status"] not in ("complete", "incomplete", "missing")
        or not isinstance(cleanup, dict)
        or set(cleanup) != {"status", "owner_bound", "evidence_status"}
        or cleanup["status"] not in ("verified", "unverified", "unknown")
        or type(cleanup["owner_bound"]) is not bool
        or not isinstance(cleanup["evidence_status"], str)
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", cleanup["evidence_status"])
        is None
        or not isinstance(dispatch, dict)
        or set(dispatch)
        != {"state", "request_count", "dispatch_count", "response_count"}
        or dispatch["state"]
        not in ("not-dispatched", "dispatched", "unanswered", "unknown")
        or any(
            type(dispatch[key]) is not int or dispatch[key] < 0
            for key in ("request_count", "dispatch_count", "response_count")
            if dispatch[key] is not None
        )
    ):
        raise PublishError("invalid retained terminal receipt shape")
    identity = record["receipt_id"]
    body = {key: value for key, value in record.items() if key != "receipt_id"}
    if not isinstance(identity, str) or digest(canonical(body)) != identity:
        raise PublishError("retained terminal receipt digest mismatch")
    return record


def _real(path: Path, *, directory: bool = False) -> Path:
    if not path.is_absolute() or path != path.resolve():
        raise PublishError(
            f"path must be absolute and must not traverse symlinks: {path}"
        )
    if any(part.is_symlink() for part in (path, *path.parents) if part.exists()):
        raise PublishError(f"symlink in retained path: {path}")
    if not (path.is_dir() if directory else path.is_file()):
        raise PublishError(
            f"missing retained {'directory' if directory else 'file'}: {path}"
        )
    info = path.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise PublishError(f"retained evidence must be owned and private: {path}")
    return path


def _private_existing_ancestor(path: Path) -> None:
    nearest = path
    while not nearest.exists():
        if nearest.is_symlink():
            raise PublishError("report output path contains a symlink")
        nearest = nearest.parent
    _real(nearest, directory=True)


def _ensure_private_tree(path: Path) -> None:
    missing: list[Path] = []
    cursor = path
    while not cursor.exists():
        if cursor.is_symlink():
            raise PublishError("report output path contains a symlink")
        missing.append(cursor)
        cursor = cursor.parent
    _real(cursor, directory=True)
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
        _real(directory, directory=True)


def _json(path: Path) -> dict[str, Any]:
    _real(path)
    value, _ = _read_json_file(path)
    return value


def _optional_json(path: Path) -> dict[str, Any] | None:
    if not path.exists() and not path.is_symlink():
        return None
    return _json(path)


def _string_map(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {
        str(key): item
        for key, item in value.items()
        if isinstance(key, str) and isinstance(item, str) and len(item) <= 64
    }


def _retained_inventory(evidence: Path) -> dict[str, list[dict[str, Any]]]:
    inventory: dict[str, list[dict[str, Any]]] = {}
    count = 0
    for group, patterns in _RETAINED_EVIDENCE_GROUPS.items():
        entries = []
        for path in sorted(
            {item for pattern in patterns for item in evidence.glob(pattern)}
        ):
            if path.is_symlink() or not path.is_file() or count >= _MAX_LISTED_EVIDENCE:
                continue
            count += 1
            entries.append(
                {
                    "path": path.relative_to(evidence).as_posix(),
                    "bytes": path.stat().st_size,
                }
            )
        inventory[group] = entries
    return inventory


def _modal_evidence(evidence: Path, runtime: dict[str, Any]) -> dict[str, Any] | None:
    """Project the retained Modal sandbox identity, timings and evidence paths."""
    if runtime.get("task_backend") != "modal":
        return None
    observed = _optional_json(evidence / "owned-sandboxes.json") or {}
    lifecycle = _optional_json(evidence / "modal-sandbox.json") or {}
    cleanup = _optional_json(evidence / "cleanup.json") or {}
    sandbox_ids = sorted(
        {
            item["id"]
            for item in observed.get("sandboxes", [])
            if isinstance(item, dict) and isinstance(item.get("id"), str)
        }
        | {value for value in (lifecycle.get("sandbox_id"),) if isinstance(value, str)}
        | {
            item["id"]
            for item in cleanup.get("containers", [])
            if isinstance(item, dict) and isinstance(item.get("id"), str)
        }
    )
    app = next(
        (
            value
            for value in (lifecycle.get("app"), observed.get("app"), cleanup.get("app"))
            if isinstance(value, str)
        ),
        None,
    )
    return {
        "backend": "modal",
        "app": app,
        "sandbox_ids": sandbox_ids,
        "sandbox_timings": _string_map(
            lifecycle.get("timings", observed.get("timings"))
        ),
        "cleanup_timings": _string_map(cleanup.get("timings")),
        "cleanup_status": cleanup.get("status")
        if isinstance(cleanup.get("status"), str)
        else None,
        "evidence_root": str(evidence),
        "retained_evidence": _retained_inventory(evidence),
    }


def _modal_evidence_link(label: str, content: dict[str, Any]) -> dict[str, Any]:
    # Registered report dependencies are keyed by href, so a report carries
    # exactly one Modal link to its own input.json; stages share it.
    return {
        "label": label,
        "href": "input.json",
        "evidence": {"kind": "json", "content": content},
    }


def _source_digest(path: Path) -> str:
    _real(path)
    if path.stat().st_size > _MAX_SOURCE_BYTES:
        raise PublishError("retained source exceeds publication bound")
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(65536), b""):
            hasher.update(block)
    return "sha256:" + hasher.hexdigest()


def _runtime_binding(
    evidence: Path, result: dict[str, Any], reservation: dict[str, Any]
) -> dict[str, Any]:
    runtime = _json(evidence / "runtime.json")
    request = runtime.get("public_request")
    base_fields = {
        "policy_version",
        "task_id",
        "task_slug",
        "model",
        "provider",
        "authentication",
        "reasoning_effort",
        "limits",
        "approved",
    }
    if not isinstance(request, dict) or set(request) not in (
        base_fields,
        base_fields | {"limit_source", "limit_overrides"},
    ):
        raise PublishError("retained runtime public request is missing or malformed")
    if result.get("limit_source", LIMIT_SOURCE_DEFAULT) != request.get(
        "limit_source", LIMIT_SOURCE_DEFAULT
    ) or result.get("limit_overrides") != request.get("limit_overrides"):
        raise PublishError("retained limit source disagrees with the bound request")
    revision = runtime.get("repository_revision")
    fixture = runtime.get("fixture_manifest_digest")
    policy_digest = runtime.get("policy_digest")
    if (
        not isinstance(revision, str)
        or re.fullmatch(r"[0-9a-f]{40}", revision) is None
        or not isinstance(fixture, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", fixture) is None
        or not isinstance(policy_digest, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", policy_digest) is None
        or not isinstance(request["limits"], dict)
        or any(
            not isinstance(request[field], str) or not request[field]
            for field in (
                "task_id",
                "task_slug",
                "model",
                "provider",
                "authentication",
                "reasoning_effort",
            )
        )
    ):
        raise PublishError("retained runtime provenance or request is malformed")
    request_digest = digest(canonical(request))
    manifest_digest = digest(
        canonical(
            {
                "request_digest": request_digest,
                "repository_revision": revision,
                "fixture_manifest_digest": fixture,
            }
        )
    )
    if (
        request["policy_version"] != "bounded-cli-v1"
        or request["approved"] is not True
        or runtime.get("public_policy_version") != "bounded-cli-v1"
        or runtime.get("policy_version") != "bounded-cli-v1"
        or runtime.get("operator_scope") != "bounded-cli-v1"
        or reservation.get("policy_version") != "bounded-cli-v1"
        or result.get("scope") != f"bounded-cli-v1/{result['task_id']}"
        or runtime.get("run_id") != result["run_id"]
        or runtime.get("expected_run_id") != result["run_id"]
        or runtime.get("run_dir") != str(evidence)
        or runtime.get("attempt") != 1
        or runtime.get("task_id") != result["task_id"]
        or runtime.get("task_slug") != request["task_slug"]
        or request["task_id"] != result["task_id"]
        or runtime.get("model") != request["model"]
        or result.get("model") != request["model"]
        or runtime.get("reasoning") != request["reasoning_effort"]
        or result.get("reasoning_effort") != request["reasoning_effort"]
        or runtime.get("profile_id")
        != f"{request['model']}-{request['reasoning_effort']}"
        or any(
            runtime.get(field) != request[field] or result.get(field) != request[field]
            for field in ("provider", "authentication")
        )
        or result.get("limits") != request["limits"]
        or runtime.get("public_request_digest") != request_digest
        or result.get("request_digest") != request_digest
        or reservation.get("request_digest") != request_digest
        or any(
            value != manifest_digest
            for value in (
                runtime.get("manifest_digest"),
                runtime.get("readiness_digest"),
                result.get("manifest_digest"),
                reservation.get("manifest_digest"),
            )
        )
        or any(
            value != revision
            for value in (
                result.get("revision"),
                result.get("repository_revision"),
                reservation.get("repository_revision"),
            )
        )
        or any(
            value != fixture
            for value in (
                result.get("fixture_manifest_digest"),
                reservation.get("fixture_manifest_digest"),
            )
        )
        or policy_digest != result.get("policy_digest")
    ):
        raise PublishError(
            "retained runtime request, attribution or manifest binding differs"
        )
    return runtime


def _grading_record(
    run: Path,
    result: dict[str, Any],
    source_digest: str | None,
    execution: str,
    *,
    stage: str | None = None,
) -> dict[str, Any]:
    """Project retained grading evidence; never grade, execute or infer a pass.

    Lifecycle stage runs (``stage`` set) accept only the per-stage grading
    schema bound to that stage; every other run keeps the initial-only schema.
    """
    record_path = run / CORRECTNESS_FILE
    record = (
        _json(record_path) if record_path.exists() or record_path.is_symlink() else None
    )
    grading_dir = run / GRADING_DIRECTORY
    grading_path = grading_dir / GRADING_FILE
    grading = None
    if grading_dir.exists() or grading_dir.is_symlink():
        _real(grading_dir, directory=True)
        if grading_path.exists() or grading_path.is_symlink():
            grading = _json(grading_path)
    if grading is not None:
        checks = grading.get("checks")
        passed = grading.get("correctness")
        if (
            source_digest is None
            or grading.get("schema_version")
            != (
                "repository-submission-grading-v1"
                if stage is None
                else "repository-stage-grading-v1"
            )
            or (
                stage is not None
                and (
                    grading.get("stage") != stage
                    or grading.get("stage_id") != result.get("lifecycle_stage_id")
                    or grading.get("cumulative") is not (stage != "initial")
                )
            )
            or grading.get("task_id") != result["task_id"]
            or grading.get("source_digest") != source_digest
            or grading.get("model_execution") is not False
            or type(passed) is not bool
            or grading.get("status") != ("completed" if passed else "failed")
            or not isinstance(checks, dict)
            or not checks
            or any(
                not isinstance(check, dict) or not isinstance(check.get("status"), str)
                for check in checks.values()
            )
            or (passed and any(c["status"] != "passed" for c in checks.values()))
            or _source_digest(grading_dir / "submission.tar.gz") != source_digest
        ):
            raise PublishError("retained grading does not bind the retained source")
        correctness = "pass" if passed else "fail"
        reason = None
    else:
        correctness = "not_graded"
        reason = "no retained grading evidence"
    if record is not None:
        recorded_reason = record.get("correctness_reason")
        if (
            record.get("schema_version") != CORRECTNESS_SCHEMA
            or record.get("run_id") != result["run_id"]
            or record.get("stage") != stage
            or record.get("source_digest") != source_digest
            or record.get("execution_outcome") != execution
            or record.get("correctness_outcome") not in CORRECTNESS_OUTCOMES
            or record.get("correctness_outcome") != correctness
            or (
                recorded_reason is not None
                and (
                    not isinstance(recorded_reason, str)
                    or not 0 < len(recorded_reason) <= 512
                    or any(ord(char) < 32 for char in recorded_reason)
                )
            )
        ):
            raise PublishError("retained correctness record disagrees with evidence")
        if correctness == "not_graded" and recorded_reason is not None:
            reason = recorded_reason
    return {
        "correctness": correctness,
        "reason": reason,
        "checks_passed": (
            sum(check["status"] == "passed" for check in grading["checks"].values())
            if grading is not None
            else None
        ),
        "checks_total": len(grading["checks"]) if grading is not None else None,
        "check_results": (
            stage_check_results(stage, grading)
            if grading is not None and stage is not None
            else None
        ),
        "grading_digest": (
            _source_digest(grading_path) if grading is not None else None
        ),
        "visible_check": (
            _visible_check(grading_dir, source_digest)
            if grading is not None and source_digest is not None
            else None
        ),
    }


def _visible_check(grading_dir: Path, source_digest: str) -> dict[str, Any] | None:
    """Report-only visible-suite status; never feeds correctness."""
    try:
        return visible_outcome(grading_dir, source_digest)
    except (OSError, ValueError) as error:
        raise PublishError(
            "retained visible record does not bind the source"
        ) from error


def _retained_stage(run: Path) -> dict[str, Any]:
    """Verify one retained public run directory and project its stage view."""
    _real(run, directory=True)
    evidence = _real(run / "evidence", directory=True)
    result = _json(run / "result.json")
    outcome = _json(evidence / "outcome.json")
    reservation = _json(evidence / "reservation.json")
    if result != outcome:
        raise PublishError("result.json and retained outcome.json differ")
    run_id = result.get("run_id")
    match = _RUN_ID.fullmatch(run_id) if isinstance(run_id, str) else None
    if match is None or match.group(1) != result.get("task_id"):
        raise PublishError("public run identity is invalid")
    if (
        result.get("result_path") != str(run / "result.json")
        or result.get("evidence_root") != str(evidence)
        or reservation.get("output") != str(run)
        or reservation.get("run_id") != run_id
        or reservation.get("request_digest") != result.get("request_digest")
        or reservation.get("manifest_digest") != result.get("manifest_digest")
        or result.get("attempt") != 1
    ):
        raise PublishError("run reservation/result identity or digest binding differs")
    for key in ("request_digest", "manifest_digest"):
        value = result.get(key)
        if not isinstance(value, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", value
        ):
            raise PublishError(f"invalid {key}")
    runtime = _runtime_binding(evidence, result, reservation)
    receipt = _terminal_record(_json(evidence / "terminal-receipt.json"))
    if (
        receipt["run_id"] != run_id
        or receipt["task_id"] != result["task_id"]
        or result.get("terminal_receipt") != receipt
        or result.get("outcome")
        != (
            "completed-experimental-ungraded"
            if receipt["outcome"] == "completed"
            else "failed"
        )
        or result.get("grade_status") != "ungraded"
        or result.get("cleanup_status") != receipt["cleanup"]["status"]
    ):
        raise PublishError("terminal receipt and retained result disagree")
    cleanup_path = evidence / "cleanup.json"
    if receipt["cleanup"]["status"] == "verified":
        cleanup = _json(cleanup_path)
        if (
            runtime.get("run_id") != run_id
            or cleanup.get("owner") != runtime.get("container_owner")
            or not isinstance(cleanup.get("owner"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", cleanup["owner"])
            or cleanup.get("status") != "owned-container-absence-verified"
            or cleanup.get("owned_network_status") != "absence-verified"
            or receipt["cleanup"]["owner_bound"] is not True
            or receipt["cleanup"]["evidence_status"] != cleanup["status"]
        ):
            raise PublishError(
                "verified cleanup does not match retained owner and observations"
            )

    source_path = evidence / "artifacts/final-source"
    retention_path = evidence / "artifacts/retention.json"
    artifacts = evidence / "artifacts"
    if artifacts.exists() or artifacts.is_symlink():
        _real(artifacts, directory=True)
    retention = (
        _json(retention_path)
        if retention_path.exists() or retention_path.is_symlink()
        else None
    )
    source_digest = None
    if result.get("source_status") == "retained-not-executed":
        if (
            retention is None
            or retention.get("source_status") != "retained-not-executed"
        ):
            raise PublishError("source retention status disagrees")
        source_digest = _source_digest(source_path)
        if source_digest != result.get("source_digest") or retention.get(
            "source_digest"
        ) not in (None, source_digest):
            raise PublishError("retained source digest mismatch")
    elif result.get("source_status") == "missing" and receipt["outcome"] != "completed":
        if (
            (retention is not None and retention.get("source_status") != "missing")
            or source_path.exists()
            or source_path.is_symlink()
            or "source_digest" in result
        ):
            raise PublishError(
                "missing-source status disagrees with retained artifacts"
            )
    else:
        raise PublishError("run lacks a verified retained source status")
    if receipt["outcome"] == "completed" and (
        source_digest is None or receipt["cleanup"]["status"] != "verified"
    ):
        raise PublishError("completed run lacks verified source or cleanup evidence")
    if not isinstance(result.get("model"), str) or not isinstance(
        result.get("reasoning_effort"), str
    ):
        raise PublishError("run model or effort is missing")
    lifecycle_stage = result.get("lifecycle_stage")
    if lifecycle_stage is not None and (
        not is_lifecycle_stage_name(lifecycle_stage)
        or receipt["stage_id"] != lifecycle_stage
        or runtime.get("lifecycle_stage") != lifecycle_stage
        or runtime.get("lifecycle_stage_id") != result.get("lifecycle_stage_id")
        or runtime.get("prior_source_digest") != result.get("prior_source_digest")
    ):
        raise PublishError("retained lifecycle stage identity disagrees")
    if lifecycle_stage is None and receipt["stage_id"] != "initial":
        raise PublishError("retained non-lifecycle run is not an initial stage")
    execution = execution_outcome(
        completed=receipt["outcome"] == "completed",
        terminal_reason=receipt["terminal_reason"],
    )
    if result.get("execution_outcome", execution) != execution:
        raise PublishError("retained execution outcome disagrees with receipt")
    grading = _grading_record(
        run, result, source_digest, execution, stage=lifecycle_stage
    )
    correctness = grading["correctness"]
    graded = correctness != "not_graded"
    grade_status = {"pass": "passed", "fail": "failed"}.get(correctness, "ungraded")
    stage_grade: dict[str, Any] = {"status": grade_status}
    if graded:
        stage_grade["checks_passed"] = grading["checks_passed"]
        stage_grade["checks_total"] = grading["checks_total"]
        if grading["check_results"] is not None:
            stage_grade["check_results"] = grading["check_results"]
        if grading["visible_check"] is not None:
            stage_grade["visible_check"] = grading["visible_check"]
    else:
        stage_grade["reason"] = grading["reason"]
    stage = {
        "stage_id": lifecycle_stage or "initial",
        "status": receipt["outcome"],
        "outcome": {"status": receipt["outcome"]},
        "grade": stage_grade,
    }
    if lifecycle_stage is not None:
        stage["stage_identity"] = result["lifecycle_stage_id"]
        stage["outcome"]["stage_identity"] = result["lifecycle_stage_id"]
        stage["execution_outcome"] = execution
        stage["correctness_outcome"] = correctness
        stage["verdict"] = verdict(execution, correctness)
    if source_digest is not None:
        stage["source_digest"] = source_digest
    return {
        "evidence": evidence,
        "result": result,
        "runtime": runtime,
        "receipt": receipt,
        "run_suffix": match.group(2),
        "source_digest": source_digest,
        "execution": execution,
        "correctness": correctness,
        "grade_status": grade_status,
        "stage_grade": stage_grade,
        "grading": grading,
        "stage": stage,
    }


def _bundle(run: Path) -> tuple[dict[str, Any], str]:
    if (run / LIFECYCLE_RUN_FILE).exists() or (run / LIFECYCLE_RUN_FILE).is_symlink():
        return _lifecycle_bundle(run)
    first = _retained_stage(run)
    if first["result"].get("lifecycle_stage") not in (None, "initial"):
        raise PublishError("publish a future stage through its lifecycle root")
    attempts = [first]
    redo_dir = run / SINGLE_STAGE_REDO_DIRECTORY
    if redo_dir.exists() or redo_dir.is_symlink():
        attempts.append(_bound_redo(first, _retained_stage(redo_dir)))
    view = attempts[-1]
    result, runtime, receipt = view["result"], view["runtime"], view["receipt"]
    source_digest, execution = view["source_digest"], view["execution"]
    correctness, grade_status = view["correctness"], view["grade_status"]
    stage_grade, grading, stage = view["stage_grade"], view["grading"], view["stage"]
    _annotate_attempts(stage, attempts)
    graded = correctness != "not_graded"
    report_id = "public-" + first["run_suffix"]
    run_verdict = verdict(execution, correctness)
    limit_scope, limit_notes = _run_provenance(result)
    bundle = {
        "manifest": {
            "task_id": receipt["task_id"],
            "lifecycle_id": "initial-only",
            "report_id": report_id,
            "run_id": receipt["run_id"],
            "title": f"{receipt['task_id']} / public run {view['run_suffix'][:12]}",
            "model": result["model"],
            "effort": result["reasoning_effort"],
            # Task package identity (never run-unique) lets repeated attempts of
            # the same task revision/profile aggregate in the browser projection.
            "task_digest": runtime["fixture_manifest_digest"],
            "provider": runtime["public_request"]["provider"],
            "benchmark_kind": benchmark_kind(receipt["task_id"]),
            "scope": {"stages": 1, "attempt": 1, **limit_scope},
            "source_archive": {"source_digest": source_digest},
            "limitations": [
                "Experimental initial-stage public run graded from retained source; "
                "not lifecycle completion, an aggregate score or judge evidence."
                if graded
                else "Experimental initial-stage public run; no independent grading or judge evidence.",
                *limit_notes,
            ],
        },
        "outcome": {
            "run_id": receipt["run_id"],
            # Graded runs lead with the correctness-first verdict; `outcome`
            # keeps the receipt's execution status for browser live status.
            "status": run_verdict if graded else receipt["outcome"],
            "outcome": receipt["outcome"],
            "execution_outcome": execution,
            "correctness_outcome": correctness,
            "verdict": run_verdict,
            "stages": [stage],
            "lifecycle_complete": False,
            "grade_status": "graded" if graded else "ungraded",
            "model_execution": receipt["dispatch"]["state"] == "dispatched",
        },
        "cleanup": _attempts_cleanup(attempts),
        "grade": {
            "status": grade_status,
            "correctness_outcome": correctness,
            "stages": [{"stage_id": stage["stage_id"], **stage_grade}],
            "limitations": [
                "Initial-stage behavioral and declared regression checks only; "
                "no judge evidence."
                if graded
                else "Verifier and judge evidence were not retained for this public run."
            ],
        },
    }
    if graded:
        bundle["grade"]["source_digest"] = source_digest
        bundle["grade"]["grading_digest"] = grading["grading_digest"]
    modal = _modal_evidence(view["evidence"], runtime)
    if modal is not None:
        bundle["manifest"]["execution_backend"] = "modal"
        bundle["manifest"]["evidence_links"] = [
            _modal_evidence_link("Modal task sandbox and retained evidence", modal)
        ]
    return bundle, report_id


def _bound_redo(first: dict[str, Any], redo: dict[str, Any]) -> dict[str, Any]:
    """Verify that ``redo`` is the single infra redo of attempt ``first``."""
    before, after = first["result"], redo["result"]
    if (
        redo_reason(before) is None
        or first["execution"] == "completed"
        or after.get("stage_attempt") != 2
        or after.get("stage_redo_of") != before["run_id"]
        or after.get("stage_redo_reason") != before.get("infra_failure")
        or before.get("stage_attempt") is not None
        or any(
            after.get(key) != before.get(key)
            for key in (
                "task_id",
                "model",
                "reasoning_effort",
                "limits",
                "limit_source",
                "limit_overrides",
                "treatment",
                "lifecycle_stage",
                "lifecycle_stage_id",
                "prior_source_digest",
            )
        )
    ):
        raise PublishError("stage redo is not bound to an infrastructure failure")
    return redo


def _annotate_attempts(stage: dict[str, Any], attempts: list[dict[str, Any]]) -> None:
    """Add per-stage request retries and stage attempts from retained results."""
    retries = [view["result"].get("request_retries") for view in attempts]
    known = [value for value in retries if isinstance(value, dict)]
    if known:
        by_reason: dict[str, int] = {}
        for value in known:
            for reason, count in dict(value.get("by_reason") or {}).items():
                if isinstance(reason, str) and type(count) is int and count >= 0:
                    by_reason[reason] = by_reason.get(reason, 0) + count
        stage["request_retries"] = {
            "count": sum(by_reason.values()),
            "by_reason": by_reason,
        }
    stage["stage_attempts"] = {
        "count": len(attempts),
        "infra_reason": (
            attempts[0]["result"].get("infra_failure") if len(attempts) > 1 else None
        ),
        "attempts": [
            {
                "attempt": index,
                "run_id": view["result"]["run_id"],
                "outcome": (
                    INFRA_OUTCOME
                    if index < len(attempts) or redo_reason(view["result"])
                    else view["execution"]
                ),
                "infra_reason": redo_reason(view["result"]),
                "cleanup_status": view["receipt"]["cleanup"]["status"],
            }
            for index, view in enumerate(attempts, start=1)
        ],
    }


def _attempts_cleanup(attempts: list[dict[str, Any]]) -> dict[str, Any]:
    """Cleanup is verified only when every attempt's sandbox cleanup is."""
    cleanups = [view["receipt"]["cleanup"] for view in attempts]
    if len(cleanups) == 1:
        return {
            "status": cleanups[0]["status"],
            "owner_bound": cleanups[0]["owner_bound"],
        }
    return {
        "status": (
            "verified"
            if all(item["status"] == "verified" for item in cleanups)
            else "unverified"
        ),
        "owner_bound": all(item["owner_bound"] for item in cleanups),
    }


def _lifecycle_attempts(root: Path, record: Any, stage: str) -> list[dict[str, Any]]:
    """Load the retained attempt views of one executed lifecycle stage."""
    canonical_dir = stage_directory(stage)
    redo_dir = canonical_dir + REDO_DIRECTORY_SUFFIX
    first = _retained_stage(root / canonical_dir)
    listed = record.get("attempts") if isinstance(record, dict) else None
    redo_present = (root / redo_dir).exists() or (root / redo_dir).is_symlink()
    if listed is None:
        # Records written before stage redo carry no attempts list.
        if redo_present:
            raise PublishError("unrecorded lifecycle stage redo directory")
        return [first]
    if (
        not isinstance(listed, list)
        or len(listed) not in (1, 2)
        or (len(listed) == 2) != redo_present
        or not all(isinstance(item, dict) for item in listed)
        or listed[0].get("directory") != canonical_dir
        or listed[0].get("run_id") != first["result"]["run_id"]
    ):
        raise PublishError("lifecycle stage attempts disagree with retained runs")
    attempts = [first]
    if len(listed) == 2:
        redo = _bound_redo(first, _retained_stage(root / redo_dir))
        if (
            listed[1].get("directory") != redo_dir
            or listed[1].get("run_id") != redo["result"]["run_id"]
            or listed[0].get("infra_reason") != first["result"].get("infra_failure")
        ):
            raise PublishError("lifecycle stage attempts disagree with retained runs")
        attempts.append(redo)
    if record.get("directory") != listed[-1]["directory"]:
        raise PublishError("lifecycle stage attempts disagree with retained runs")
    return attempts


def _lifecycle_stage_matches(record: Any, view: dict[str, Any], stage: str) -> bool:
    result = view["result"]
    return (
        isinstance(record, dict)
        and record.get("stage") == stage
        and record.get("status") == "executed"
        and record.get("directory")
        in (stage_directory(stage), stage_directory(stage) + REDO_DIRECTORY_SUFFIX)
        and result.get("lifecycle_stage") == stage
        and record.get("run_id") == result["run_id"]
        and record.get("lifecycle_stage_id") == result.get("lifecycle_stage_id")
        and record.get("source_digest") == view["source_digest"]
        and record.get("execution_outcome") == view["execution"]
        and record.get("correctness_outcome") == view["correctness"]
        and record.get("limits") == result.get("limits")
    )


_STAGE_COUNT_WORDS = {2: "two", 3: "three", 4: "four", 5: "five"}
_GRADE_LIMITATION = (
    "Stage 1: visible behavior plus upstream regressions. Stage 2: "
    "sealed future behavior, cumulative with stage-1 behavior and "
    "upstream regressions. No judge evidence."
)


def _lifecycle_bundle(root: Path) -> tuple[dict[str, Any], str]:
    """Verify a lifecycle root and project every stage into one view."""
    _real(root, directory=True)
    record = _json(root / LIFECYCLE_RUN_FILE)
    stages = record.get("stages")
    task_id = record.get("task_id")
    if not isinstance(task_id, str):
        raise PublishError("lifecycle record is malformed")
    try:
        names = lifecycle_stages(task_id)
    except ValueError:
        raise PublishError("lifecycle record is malformed") from None
    if (
        record.get("schema_version") != LIFECYCLE_RUN_SCHEMA
        or not isinstance(stages, list)
        or len(stages) != len(names)
    ):
        raise PublishError("lifecycle record is malformed")
    initial_attempts = _lifecycle_attempts(root, stages[0], "initial")
    initial = initial_attempts[-1]
    if record.get("task_id") != initial["result"]["task_id"] or not (
        _lifecycle_stage_matches(stages[0], initial, "initial")
    ):
        raise PublishError("lifecycle record disagrees with retained stage 1")
    views = [initial]
    attempt_groups = [initial_attempts]
    for index in range(1, len(names)):
        name = names[index]
        number = index + 1
        previous = views[index - 1] if len(views) == index else None
        if stages[index].get("status") == "executed":
            if previous is None:
                raise PublishError(
                    f"lifecycle stage {number} is not bound to retained stage {index}"
                )
            attempts = _lifecycle_attempts(root, stages[index], name)
            view = attempts[-1]
            attempt_groups.append(attempts)
            if (
                not _lifecycle_stage_matches(stages[index], view, name)
                or previous["source_digest"] is None
                or view["result"].get("prior_source_digest")
                != previous["source_digest"]
                or stages[index].get("prior_run_id") != previous["result"]["run_id"]
                or view["result"]["task_id"] != initial["result"]["task_id"]
                or view["result"]["model"] != initial["result"]["model"]
                or view["result"]["reasoning_effort"]
                != initial["result"]["reasoning_effort"]
                or any(
                    view["result"].get(key) != initial["result"].get(key)
                    for key in (
                        "limits",
                        "limit_source",
                        "limit_overrides",
                        "treatment",
                    )
                )
            ):
                raise PublishError(
                    f"lifecycle stage {number} is not bound to retained stage {index}"
                )
            views.append(view)
            continue
        stage_dir = root / stage_directory(name)
        if (
            stages[index].get("status") != "skipped"
            or stages[index].get("stage") != name
            or stage_dir.exists()
            or stage_dir.is_symlink()
            or (root / (stage_directory(name) + REDO_DIRECTORY_SUFFIX)).exists()
            # A skip is justified only by a failed predecessor or a skipped one.
            or (
                previous is not None
                and previous["execution"] == "completed"
                and previous["source_digest"] is not None
            )
        ):
            raise PublishError(
                f"lifecycle stage {number} skip is not justified by stage {index}"
            )
    for key in ("context_policy", "continuation_policy", "limit_scope"):
        if not isinstance(record.get(key), str):
            raise PublishError("lifecycle policy declaration is missing")
    for view, group in zip(views, attempt_groups, strict=True):
        _annotate_attempts(view["stage"], group)
    every_attempt = [view for group in attempt_groups for view in group]
    last = views[-1]
    executions = [view["execution"] for view in views]
    correctness_values = [view["correctness"] for view in views]
    graded = all(value != "not_graded" for value in correctness_values)
    correctness = (
        "not_graded"
        if not graded
        else "pass"
        if all(value == "pass" for value in correctness_values)
        and len(views) == len(names)
        else "fail"
    )
    execution = next(
        (value for value in executions if value != "completed"), "completed"
    )
    run_verdict = verdict(execution, correctness)
    # Every stage shares one request; later stages were checked equal above.
    limit_scope, limit_notes = _run_provenance(initial["result"])
    grade_status = {"pass": "passed", "fail": "failed"}.get(correctness, "ungraded")
    report_id = f"public-lifecycle-{initial['run_suffix']}"
    task_id = initial["result"]["task_id"]
    stage_entries = [view["stage"] for view in views]
    for index in range(len(views), len(names)):
        stage_entries.append(
            {
                "stage_id": names[index],
                "status": "skipped",
                "outcome": {"status": "skipped"},
                "grade": {
                    "status": "ungraded",
                    "reason": stages[index].get("skip_reason"),
                },
            }
        )
    bundle = {
        "manifest": {
            "task_id": task_id,
            "lifecycle_id": "-".join(names),
            "report_id": report_id,
            "run_id": initial["result"]["run_id"],
            "title": f"{task_id} / public lifecycle {initial['run_suffix'][:12]}",
            "model": initial["result"]["model"],
            "effort": initial["result"]["reasoning_effort"],
            "task_digest": initial["runtime"]["lifecycle_manifest_digest"],
            "provider": initial["runtime"]["public_request"]["provider"],
            "benchmark_kind": benchmark_kind(task_id, "repository"),
            "scope": {
                "stages": len(names),
                "attempt": 1,
                "context_policy": record["context_policy"],
                "continuation_policy": record["continuation_policy"],
                "limit_scope": record["limit_scope"],
                **limit_scope,
            },
            "source_archive": {"source_digest": last["source_digest"]},
            "limitations": [
                (
                    f"Experimental {_STAGE_COUNT_WORDS.get(len(names), str(len(names)))}"
                    "-stage public lifecycle run; each stage is "
                    "graded from its own retained source. Not an aggregate score "
                    "or judge evidence."
                ),
                *limit_notes,
            ],
        },
        "outcome": {
            "run_id": initial["result"]["run_id"],
            "status": run_verdict if graded else last["receipt"]["outcome"],
            "outcome": last["receipt"]["outcome"],
            "execution_outcome": execution,
            "correctness_outcome": correctness,
            "verdict": run_verdict,
            "stages": stage_entries,
            "lifecycle_complete": len(views) == len(names),
            "grade_status": "graded" if graded else "ungraded",
            "model_execution": any(
                view["receipt"]["dispatch"]["state"] == "dispatched" for view in views
            ),
            "cumulative_regression": record.get("cumulative_regression"),
            "total_usage": record.get("total_usage"),
        },
        # Verified only when every attempt's sandbox cleanup was verified.
        "cleanup": {
            "status": (
                "verified"
                if all(
                    view["receipt"]["cleanup"]["status"] == "verified"
                    for view in every_attempt
                )
                else "unverified"
            ),
            "owner_bound": all(
                view["receipt"]["cleanup"]["owner_bound"] for view in every_attempt
            ),
        },
        "grade": {
            "status": grade_status,
            "correctness_outcome": correctness,
            "stages": [
                {"stage_id": entry["stage_id"], **entry["grade"]}
                for entry in stage_entries
            ],
            "limitations": [
                _GRADE_LIMITATION
                if len(names) == 2
                else (
                    "Stage 1: visible behavior plus upstream regressions. Each later "
                    "stage: its sealed behavior, cumulative with every earlier "
                    "stage's behavior and upstream regressions. No judge evidence."
                )
            ],
        },
    }
    modal_stages = [
        {"stage_id": view["stage"]["stage_id"], **content}
        for view in views
        if (content := _modal_evidence(view["evidence"], view["runtime"])) is not None
    ]
    if modal_stages:
        bundle["manifest"]["execution_backend"] = "modal"
        bundle["manifest"]["evidence_links"] = [
            _modal_evidence_link(
                "Modal task sandboxes and retained evidence per stage",
                {"backend": "modal", "stages": modal_stages},
            )
        ]
    return bundle, report_id


def publish_run(run_dir: Path, registry_path: Path | None = None) -> dict[str, str]:
    """Render and register a new private, digest-bound run view."""
    run = Path(run_dir).expanduser()
    registry = (
        Path(registry_path)
        if registry_path is not None
        else Path.home() / "benchmark-reports/factoryflowbench/browser/registry.json"
    ).expanduser()
    bundle, report_id = _bundle(run)
    if (
        not registry.is_absolute()
        or registry != registry.resolve()
        or any(
            part.is_symlink() for part in (registry, *registry.parents) if part.exists()
        )
    ):
        raise PublishError("registry path must be absolute and free of symlinks")
    if registry == run or registry.is_relative_to(run):
        raise PublishError("registry must be outside retained run")
    if registry.exists() and any(
        item["report_id"] == report_id for item in load_registry(registry)["reports"]
    ):
        raise PublishError("public run report ID is already registered")
    root = (
        registry.parent.parent
        if registry.parent.name == "browser" and registry.name == "registry.json"
        else registry.parent
    )
    output = root / "public-runs" / report_id
    _private_existing_ancestor(root)
    if output.exists() or output.is_symlink():
        raise PublishError(
            "run report output already exists; source is never overwritten"
        )
    rendered = render_benchmark_report(bundle)
    _ensure_private_tree(root)
    _ensure_private_tree(registry.parent)
    _ensure_private_tree(output.parent)
    output.mkdir(mode=0o700)
    input_path = output / "input.json"
    descriptor = os.open(
        input_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(canonical(bundle) + b"\n")
    load_benchmark_bundle_json(input_path)
    html = write_report(rendered, output / "report.html")
    register_report(input_path, html, registry)
    return {
        "report_id": report_id,
        "report_path": str(html),
        "registry": str(registry),
        "status": "registered",
        "grade_status": bundle["outcome"]["grade_status"],
        "execution_outcome": bundle["outcome"]["execution_outcome"],
        "correctness_outcome": bundle["outcome"]["correctness_outcome"],
        "verdict": bundle["outcome"]["verdict"],
    }
