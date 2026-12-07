"""Exact private medium002 low/xhigh, three-stage composition. No public CLI.

One permanent reservation per effort and per canonical stage. Only the trusted
operator calls this module. Fresh context, retained source, independent grading.
"""

from __future__ import annotations

import argparse
import copy
import fcntl
import json
import os
import re
import secrets
import signal
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from codequalitybench.identity import verify_identity
from codequalitybench.pilot.local_luna_contract import (
    DEFAULT_STAGE_WALL_SECONDS,
    HISTORICAL_MEDIUM_NAME,
    HISTORICAL_MEDIUM_SCOPE,
    MEDIUM_CLEANUP_TIMEOUT_SECONDS,
    MEDIUM_COMMAND_TIMEOUT_SECONDS,
    MEDIUM_CONTRACT_ID,
    MEDIUM_NAME,
    MEDIUM_SCOPE,
    MEDIUM_TASK,
    MEDIUM_V3_CONTRACT_ID,
    MEDIUM_V3_MAX_ATTEMPTS,
    MEDIUM_V3_MAX_OUTPUT_TOKENS_PER_REQUEST,
    MEDIUM_V3_NAME,
    MEDIUM_V3_SCOPE,
    MEDIUM_VERIFIER_TIMEOUT_SECONDS,
    digest,
    is_medium,
    is_renewed_medium,
    is_v3_medium,
    validate_operator_input,
)

HISTORICAL_LIMITATIONS = {
    "task_contract_underspecified": True,
    "quality_comparison_supported": False,
    "verifier_only_expectations": [
        "event fields id/sequence/version/type/amount and deposit/withdraw/close opcodes",
        "apply returns exact boolean, balance/closed attributes and error-code strings",
        "canonical JSON encoding and schema v1/v2 snapshot field layout",
        "v2 aliases, legacy migration and recovery corruption details",
    ],
    "interpretation": "Observed verifier outcomes only, not defensible model-quality rankings.",
}

RENEWED_LIMITATIONS = {
    "task_contract_underspecified": False,
    "quality_comparison_supported": False,
    "verifier_only_expectations": [
        "stage-two deterministic cases and stage-three recovery cases",
    ],
    "interpretation": "Observed verifier outcomes only, not defensible model-quality rankings.",
}

RENEWED_V3_LIMITATIONS = {
    "task_contract_underspecified": False,
    "quality_comparison_supported": False,
    "verifier_only_expectations": [
        "stage-two deterministic cases and stage-three recovery cases",
        "apply returns the JSON booleans true or false, never a mapping",
    ],
    "interpretation": "Observed verifier outcomes only, not defensible model-quality rankings.",
    "attempts_per_effort": MEDIUM_V3_MAX_ATTEMPTS,
    "pricing_status": "verified-current-source-for-v3-only",
}

MEDIUM_V3_SUCCESSOR_VERIFIER_ID = "medium002-disclosed-v3-verifier-v2"
MEDIUM_V3_SUCCESSOR_VERIFIER_DIGESTS = {
    1: "sha256:93569c927c25410073dcbf5d61740160c786bc2110546abad72f770a2f7613db",
    2: "sha256:a386e0c3c5191eee432c5c38a2b4f6a2180d7c6d1c4fedf064a068c579964558",
    3: "sha256:ffca101d6b5eb49660c44494757291a8ddaf8e34a2c60aa150518ce5c55db514",
}
# The original v3 pair was admitted before the snapshot-only verifier successor
# landed. This explicit transition permits that reviewed successor without
# weakening any non-revision pair control or rewriting the consumed pair.json.
MEDIUM_V3_PAIR_PREDECESSOR_REVISION = "5b6331789d5c975a56f0a1d4acaf410db6da64c7"
MEDIUM_V3_APPROVED_SUCCESSOR_REVISION = "d66dbff6b94a7a95f46a2b962776241fe0f78748"
MEDIUM_V3_REVISION_SUCCESSORS = {
    MEDIUM_V3_APPROVED_SUCCESSOR_REVISION: MEDIUM_V3_PAIR_PREDECESSOR_REVISION,
}

# Preserve the historical module-level value for callers that recorded it.
LIMITATIONS = HISTORICAL_LIMITATIONS

DISCLOSED_CONTRACT: dict[str, Any] = {
    "id": MEDIUM_CONTRACT_ID,
    "source_task_id": MEDIUM_TASK,
    "version": "2.0.0-disclosed",
    "stages": {
        1: {
            "initial_state": {
                "balance": 0,
                "closed": False,
                "next_sequence": 1,
                "seen_event_ids": [],
            },
            "event_values": {
                "event": "mapping/object",
                "id": "non-empty string",
                "sequence": "integer",
                "version": "integer",
                "type": "string",
                "amount": "integer and required for deposit/withdraw",
            },
            "supported_event_version": 1,
            "error_reporting": "Raise ProjectionError for rejection; str(error) must contain the named error code.",
            "required_event_fields": ["id", "sequence", "version", "type"],
            "amount_required_for": ["deposit", "withdraw"],
            "opcodes": ["deposit", "withdraw", "close"],
            "apply_behavior": {
                "validation_precedence": [
                    "missing or empty id -> event_id_required",
                    "already-seen id -> return False without sequence or other validation",
                    "sequence must equal next_sequence -> out_of_order",
                    "version/type must be supported -> unsupported_event",
                    "deposit/withdraw amount must be positive -> amount_must_be_positive",
                    "closed account rejects non-close -> account_closed",
                    "withdraw above balance -> insufficient_funds",
                    "close on a closed account -> account_already_closed",
                ],
                "accepted_state_changes": [
                    "deposit adds amount to balance",
                    "withdraw subtracts amount from balance",
                    "close sets closed=true without changing balance",
                    "every accepted event increments next_sequence by one",
                    "every accepted event records its id",
                ],
                "rejected_event_atomicity": "Every rejected event leaves balance, closed, next_sequence, and seen event IDs unchanged.",
                "seen_event_ids": "The snapshot lists accepted IDs in lexicographic order, regardless of application order.",
            },
            "apply_returns": {
                "accepted": True,
                "duplicate_delivery": False,
            },
            "errors": [
                "event_id_required",
                "out_of_order",
                "amount_must_be_positive",
                "insufficient_funds",
                "account_closed",
                "account_already_closed",
                "unsupported_event",
            ],
            "snapshot": {
                "return_type": "bytes",
                "encoding": "UTF-8",
                "json": "sort_keys=true,separators=(',', ':')",
                "schema_version": 2,
                "fields": [
                    "balance",
                    "closed",
                    "next_sequence",
                    "schema_version",
                    "seen_event_ids",
                ],
                "initial_bytes": b'{"balance":0,"closed":false,"next_sequence":1,"schema_version":2,"seen_event_ids":[]}'.decode(),
            },
            "restore": {
                "input": "UTF-8 JSON object bytes",
                "schema_version": 2,
                "state": "Restore balance, closed, next_sequence, and seen_event_ids; missing optional state uses the initial defaults.",
                "errors": [
                    "invalid_snapshot",
                    "invalid_snapshot_state",
                    "unsupported_snapshot_version",
                ],
            },
        },
        2: {
            "cumulative": "All stage-one event, state, atomicity, snapshot, and restore behavior remains required.",
            "new_opcodes": {
                "version_1": ["deposit", "withdraw", "close"],
                "version_2": ["credited", "debited", "closed"],
            },
            "version_2_aliases": {
                "credited": "deposit",
                "debited": "withdraw",
                "closed": "close",
            },
            "returns": ["apply -> bool", "restore -> AccountProjection"],
            "legacy_snapshot_fields": [
                "balance",
                "closed",
                "last_sequence",
                "schema_version=1",
                "seen",
            ],
            "legacy_snapshot": "schema_version=1 maps last_sequence to next_sequence=last_sequence+1 and seen to seen_event_ids; schema_version=2 remains supported.",
            "errors": ["unsupported_event", "unsupported_snapshot_version"],
            "preserves": ["duplicate_delivery", "ordering", "atomic_domain_errors"],
        },
        3: {
            "cumulative": "All stage-one and stage-two behavior remains required.",
            "recovery": "recover(snapshot_or_none, immutable_events)",
            "returns": "AccountProjection",
            "errors": ["invalid_snapshot", "unsupported_snapshot_version"],
            "replay": "replay events in supplied sequence order from a fresh projection when snapshot is missing or truncated",
        },
    },
}

# This is a new value, not an in-place edit of the disclosed-v2 contract above.
DISCLOSED_V3_CONTRACT: dict[str, Any] = copy.deepcopy(DISCLOSED_CONTRACT)
DISCLOSED_V3_CONTRACT["id"] = MEDIUM_V3_CONTRACT_ID
DISCLOSED_V3_CONTRACT["version"] = "3.0.0-disclosed"
DISCLOSED_V3_CONTRACT["stages"][1]["apply_returns"] = {
    "accepted": True,
    "duplicate_delivery": False,
    "return_type": "bool",
    "mapping_return_forbidden": True,
}


def stage_contract(stage: int) -> dict[str, Any]:
    """Return cumulative requirements disclosed by this stage, never future ones."""
    _stage(stage)
    return json.loads(
        json.dumps(
            {
                "id": MEDIUM_CONTRACT_ID,
                "disclosed_through_stage": stage,
                "requirements": [
                    {"stage": number, **DISCLOSED_CONTRACT["stages"][number]}
                    for number in range(1, stage + 1)
                ],
            }
        )
    )


def stage_contract_v3(stage: int) -> dict[str, Any]:
    """Return cumulative v3 requirements while preserving the v2 value."""
    _stage(stage)
    return json.loads(
        json.dumps(
            {
                "id": MEDIUM_V3_CONTRACT_ID,
                "disclosed_through_stage": stage,
                "requirements": [
                    {"stage": number, **DISCLOSED_V3_CONTRACT["stages"][number]}
                    for number in range(1, stage + 1)
                ],
            }
        )
    )


def _renewed(value: Mapping[str, Any]) -> bool:
    return is_renewed_medium(value)


def _v3(value: Mapping[str, Any]) -> bool:
    return is_v3_medium(value)


def _scope(value: Mapping[str, Any]) -> str:
    return (
        MEDIUM_V3_SCOPE
        if _v3(value)
        else MEDIUM_SCOPE
        if _renewed(value)
        else HISTORICAL_MEDIUM_SCOPE
    )


def operator_scope(value: Mapping[str, Any]) -> str:
    return _scope(value)


def _run_prefix(value: Mapping[str, Any]) -> str:
    return (
        "medium002-disclosed-v3"
        if _v3(value)
        else "medium002-disclosed-v2"
        if _renewed(value)
        else "medium002"
    )


def _producer_instruction(stage: int) -> bytes:
    details = json.dumps(stage_contract(stage), sort_keys=True, separators=(",", ":"))
    return (
        "Implement only the current disclosed medium002 contract. The contract "
        f"identity is {MEDIUM_CONTRACT_ID}. The JSON requirements are cumulative "
        f"through stage {stage}. Human-readable behavior:\n"
        "- Initial state: balance=0, closed=false, next_sequence=1, and no seen event IDs.\n"
        "- Event values are typed: an object with non-empty string id, integer sequence and version, string type, and positive integer amount for deposit or withdraw.\n"
        "- Duplicate event IDs are checked before sequence or other validation and return False without changing state.\n"
        "- Accepted events update state, advance next_sequence, and record the ID. Every rejected event is atomic and leaves the snapshot unchanged.\n"
        "- The snapshot is UTF-8 compact sorted-key JSON bytes. seen_event_ids is sorted lexicographically in the snapshot.\n"
        "- restore validates UTF-8 JSON object state and rejects invalid state or unsupported versions.\n"
        f"Cumulative JSON requirements: {details}\n\n"
        "Use a fresh-context session and work only on /app/projection.py. No prior conversation is retained. "
        "Independent grading is deferred until submission.\n"
    ).encode()


def _producer_instruction_v3(stage: int) -> bytes:
    details = json.dumps(
        stage_contract_v3(stage), sort_keys=True, separators=(",", ":")
    )
    return (
        "Implement only the current disclosed medium002 contract. The contract "
        f"identity is {MEDIUM_V3_CONTRACT_ID}. The JSON requirements are cumulative "
        f"through stage {stage}. Human-readable behavior:\n"
        "- Initial state: balance=0, closed=false, next_sequence=1, and no seen event IDs.\n"
        "- Event values are typed: an object with non-empty string id, integer sequence and version, string type, and positive integer amount for deposit or withdraw.\n"
        "- Duplicate event IDs are checked before sequence or other validation and return the JSON boolean False without changing state.\n"
        "- Accepted events update state, advance next_sequence, and record the ID. Every rejected event is atomic and leaves the snapshot unchanged.\n"
        "- apply(event) must return the JSON boolean True for an accepted event or False for an already-seen duplicate. It must never return a mapping or object for either result.\n"
        "- The snapshot is UTF-8 compact sorted-key JSON bytes. seen_event_ids is sorted lexicographically in the snapshot.\n"
        "- restore validates UTF-8 JSON object state and rejects invalid state or unsupported versions.\n"
        f"Cumulative JSON requirements: {details}\n\n"
        "Use a fresh-context session and work only on /app/projection.py. No prior conversation is retained. "
        "Independent grading is deferred until submission.\n"
    ).encode()


def limitations_for(value: Mapping[str, Any]) -> dict[str, Any]:
    return (
        RENEWED_V3_LIMITATIONS
        if _v3(value)
        else RENEWED_LIMITATIONS
        if _renewed(value)
        else HISTORICAL_LIMITATIONS
    )


def state_root() -> Path:
    return Path.home() / ".local/state/factoryflowbench" / MEDIUM_NAME


def state_root_for(value: Mapping[str, Any]) -> Path:
    if _v3(value):
        return Path.home() / ".local/state/factoryflowbench" / MEDIUM_V3_NAME
    if _renewed(value):
        return state_root()
    return Path.home() / ".local/state/factoryflowbench" / HISTORICAL_MEDIUM_NAME


def _binding(value: Mapping[str, Any]) -> str:
    return digest(json.dumps(dict(value), sort_keys=True).encode())


def _pair_controls(value: Mapping[str, Any]) -> dict[str, Any]:
    excluded = {"evidence_root"}
    if _v3(value):
        excluded.add("attempt_id")
    controls = {key: item for key, item in value.items() if key not in excluded}
    controls["limits"] = {
        key: item for key, item in value["limits"].items() if key != "reasoning_effort"
    }
    return {"scope": _scope(value), "controls_digest": _binding(controls)}


def _pair_record(value: Mapping[str, Any]) -> dict[str, Any]:
    controls = _pair_controls(value)
    if not _renewed(value) and not _v3(value):
        return controls
    if _v3(value):
        admission = {
            "admission_kind": "exactly-one-renewed-v3-pair-with-three-attempts",
            "contract_id": MEDIUM_V3_CONTRACT_ID,
            "controls_digest": controls["controls_digest"],
            "max_attempts_per_effort": MEDIUM_V3_MAX_ATTEMPTS,
            "renewed_from": MEDIUM_SCOPE,
            "scope": MEDIUM_V3_SCOPE,
        }
        return {
            **controls,
            **admission,
            "admission_id": digest(json.dumps(admission, sort_keys=True).encode()),
        }
    admission = {
        "admission_kind": "exactly-one-renewed-immutable-pair",
        "contract_id": MEDIUM_CONTRACT_ID,
        "controls_digest": controls["controls_digest"],
        "renewed_from": HISTORICAL_MEDIUM_SCOPE,
        "scope": MEDIUM_SCOPE,
    }
    return {
        **controls,
        **admission,
        "admission_id": digest(json.dumps(admission, sort_keys=True).encode()),
    }


def _v3_successor_verifier_is_pinned() -> bool:
    return all(
        digest(verifier_script(stage, renewed_v3_successor=True).encode())
        == MEDIUM_V3_SUCCESSOR_VERIFIER_DIGESTS[stage]
        for stage in (1, 2, 3)
    )


def _v3_successor_binding(value: Mapping[str, Any]) -> str | None:
    if not _v3(value) or value.get("revision") == MEDIUM_V3_PAIR_PREDECESSOR_REVISION:
        return None
    return MEDIUM_V3_APPROVED_SUCCESSOR_REVISION


def _v3_successor_source_is_approved(repository: Path, revision: str) -> bool:
    if not _v3_successor_verifier_is_pinned():
        return False
    if revision == MEDIUM_V3_APPROVED_SUCCESSOR_REVISION:
        return True
    try:
        subprocess.run(
            [
                "git",
                "-C",
                str(repository),
                "merge-base",
                "--is-ancestor",
                MEDIUM_V3_APPROVED_SUCCESSOR_REVISION,
                revision,
            ],
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return False
    return True


def _pair_matches(
    value: Mapping[str, Any],
    pair: Mapping[str, Any],
    *,
    successor_revision: str | None = None,
) -> bool:
    if pair == _pair_record(value):
        return True
    if not _v3(value) or not _v3_successor_verifier_is_pinned():
        return False
    revision_key = successor_revision
    if revision_key is None:
        candidate = value.get("revision")
        if not isinstance(candidate, str):
            return False
        revision_key = candidate
    predecessor_revision = MEDIUM_V3_REVISION_SUCCESSORS.get(revision_key)
    if predecessor_revision is None:
        return False
    predecessor = dict(value)
    predecessor["revision"] = predecessor_revision
    return pair == _pair_record(predecessor)


def _stage(stage: int) -> None:
    if type(stage) is not int or stage not in (1, 2, 3):
        raise ValueError("exact canonical medium stage required")


def run_directory(value: Mapping[str, Any], stage: int) -> Path:
    _stage(stage)
    attempt = ""
    if _v3(value):
        attempt_id = value["attempt_id"]
        attempt = "-" + attempt_id.rsplit("/", 1)[1]
    return (
        Path(value["evidence_root"])
        / f"{_run_prefix(value)}-{value['limits']['reasoning_effort']}{attempt}-s{stage}"
    )


def _v3_attempt_ordinal(value: Mapping[str, Any]) -> int:
    if not _v3(value):
        raise ValueError("v3 attempt identity required")
    match = re.fullmatch(
        rf"{re.escape(MEDIUM_V3_SCOPE)}/(?:low|xhigh)/attempt-(\d{{4}})",
        str(value["attempt_id"]),
    )
    if match is None:
        raise ValueError("v3 immutable attempt identity is required")
    ordinal = int(match.group(1))
    if not 1 <= ordinal <= MEDIUM_V3_MAX_ATTEMPTS:
        raise ValueError("v3 attempt limit exceeded")
    if value["attempt_id"].split("/")[-2] != value["limits"]["reasoning_effort"]:
        raise ValueError("v3 attempt effort binding mismatch")
    return ordinal


def _v3_attempt_directory(permanent: Path, value: Mapping[str, Any]) -> Path:
    ordinal = _v3_attempt_ordinal(value)
    return permanent / value["limits"]["reasoning_effort"] / f"attempt-{ordinal:04d}"


def _v3_marker_path(permanent: Path, value: Mapping[str, Any], stage: int) -> Path:
    _stage(stage)
    return _v3_attempt_directory(permanent, value) / f"stage-{stage}.json"


def fixture(repository: Path, value: Mapping[str, Any]) -> dict[str, Any]:
    from codequalitybench.pilot.local_operator import _load

    task = repository / "benchmarks/tasks" / MEDIUM_TASK
    path = task / "manifest.json"
    if (
        path.resolve() != path
        or digest(path.read_bytes()) != value["task_manifest_digest"]
    ):
        raise ValueError("medium manifest identity mismatch")
    manifest = _load(path)
    if manifest["task_slug"] != MEDIUM_TASK:
        raise ValueError("medium task mismatch")
    expected = {
        "visible/TASK.md",
        "visible/repository/projection.py",
        "visible/tests/test_projection.py",
        "sealed/stage-2/TASK.md",
        "sealed/stage-2/cases.json",
        "sealed/stage-3/TASK.md",
        "sealed/stage-3/cases.json",
        "lifecycle.yaml",
    }
    if set(manifest["visible_paths"]) | set(manifest["sealed_paths"]) != expected - {
        "lifecycle.yaml"
    }:
        raise ValueError("medium canonical source set mismatch")
    for name in expected:
        path = task / name
        if (
            path.resolve() != path
            or digest(path.read_bytes()) != manifest["file_digests"][name]
        ):
            raise ValueError("medium fixture bytes mismatch")
    # This canonical file is JSON-compatible YAML. No source is imported.
    lifecycle = _load(task / "lifecycle.yaml")
    stages = lifecycle["stages"]
    record = lifecycle["lifecycle"]
    if (
        len(stages) != 3
        or not verify_identity(record, expected_kind="task-lifecycle")
        or record["id"] != manifest["lifecycle_id"]
        or record["stage_ids"] != [item["id"] for item in stages]
    ):
        raise ValueError("medium canonical lifecycle mismatch")
    for number, item in enumerate(stages, 1):
        if (
            not verify_identity(item, expected_kind="lifecycle-stage")
            or item["sequence"] != number
            or item["visibility"] != ("visible" if number == 1 else "sealed")
            or item["disclosure_rule"]["kind"]
            != ("initially_visible" if number == 1 else "after_prior_stage_pass")
        ):
            raise ValueError("medium canonical disclosure mismatch")
    return lifecycle


def _marker_path(permanent: Path, effort: str, stage: int) -> Path:
    _stage(stage)
    if effort not in {"low", "xhigh"}:
        raise ValueError("medium effort mismatch")
    return permanent / effort / f"stage-{stage}.json"


def reserve_stage(
    repository: Path, value: dict[str, Any], permanent: Path, stage: int
) -> dict[str, Any]:
    from codequalitybench.pilot.local_operator import _exclusive_json, _load, _private

    _stage(stage)
    lifecycle = fixture(repository, value)
    effort = value["limits"]["reasoning_effort"]
    scope = _scope(value)
    renewed = _renewed(value)
    v3 = _v3(value)
    cell = _v3_attempt_directory(permanent, value) if v3 else permanent / effort
    _private(cell, directory=True)
    approval = cell / "cell.json"
    _private(approval)
    expected_approval = {
        "scope": scope,
        "binding": _binding(value),
        "non_resumable": True,
    }
    if renewed or v3:
        expected_approval.update(
            admission_id=_load(permanent / "pair.json")["admission_id"],
            attempt_id=value.get("attempt_id", f"{scope}/{effort}/attempt-0001"),
            **({"attempt_ordinal": _v3_attempt_ordinal(value)} if v3 else {}),
        )
    if _load(approval) != expected_approval:
        raise ValueError("medium cell reservation mismatch")
    if (permanent / "REVOKED").exists() or (cell / "REVOKED").exists():
        raise ValueError("medium revoked")
    marker: dict[str, Any] = {
        "scope": scope,
        "binding": _binding(value),
        "non_resumable": True,
        "evidence": str(run_directory(value, stage)),
        "stage": stage,
        "stage_identity": lifecycle["stages"][stage - 1]["id"],
        "lifecycle_identity": lifecycle["lifecycle"]["id"],
        "conversation_mode": "fresh-context-with-retained-source",
        "container_owner": secrets.token_hex(16),
    }
    if renewed or v3:
        pair = _load(permanent / "pair.json")
        marker.update(
            contract_id=MEDIUM_V3_CONTRACT_ID if v3 else MEDIUM_CONTRACT_ID,
            admission_id=pair["admission_id"],
            attempt_id=value.get("attempt_id", f"{scope}/{effort}/attempt-0001"),
            **({"attempt_ordinal": _v3_attempt_ordinal(value)} if v3 else {}),
        )
    if stage > 1:
        prior = run_directory(value, stage - 1)
        marker_path = (
            _v3_marker_path(permanent, value, stage - 1)
            if v3
            else _marker_path(permanent, effort, stage - 1)
        )
        _private(marker_path)
        old = _load(marker_path)
        if old["binding"] != _binding(value) or old["evidence"] != str(prior):
            raise ValueError("medium predecessor identity mismatch")
        paths = [
            prior / name
            for name in (
                "outcome.json",
                "grade.json",
                "artifacts/retention.json",
                "artifacts/final-source",
            )
        ]
        for path in paths:
            _private(path)
        outcome, grade, retention = [_load(path) for path in paths[:3]]
        source_digest = digest(paths[-1].read_bytes())
        if (
            outcome.get("outcome") != "completed"
            or outcome.get("agent_exit_status") != "Submitted"
            or outcome.get("stage_identity") != old["stage_identity"]
            or outcome.get("cleanup_status") != "owned-container-absence-verified"
            or outcome.get("owned_network_status") != "absence-verified"
            or retention.get("source_status") != "retained-not-executed"
            or grade.get("status") != "passed"
            or grade.get("owned_cleanup_confirmed") is not True
            or grade.get("source_digest") != source_digest
            or grade.get("stage_identity") != old["stage_identity"]
            or grade.get("outcome_digest") != digest(paths[0].read_bytes())
        ):
            raise ValueError("independently passed retained predecessor required")
        marker["previous"] = {
            "run_dir": str(prior),
            "source_digest": source_digest,
            "marker_digest": digest(marker_path.read_bytes()),
            "grade_digest": digest(paths[1].read_bytes()),
        }
    _exclusive_json(
        _v3_marker_path(permanent, value, stage)
        if v3
        else _marker_path(permanent, effort, stage),
        marker,
    )
    return marker


def runtime_fields(
    value: dict[str, Any], permanent: Path, stage: int, marker: dict[str, Any]
) -> dict[str, Any]:
    limits = value["limits"]
    renewed = _renewed(value)
    if _v3(value):
        return {
            "run_id": run_directory(value, stage).name,
            "reasoning": limits["reasoning_effort"],
            "step_limit": 99,
            "max_wall_seconds": limits["wall_seconds"],
            "max_cost_usd": 20.0,
            "max_output_tokens_per_request": limits["max_output_tokens_per_request"],
            "stage_id": f"stage-{stage}",
            "medium_stage": stage,
            "medium_marker": marker,
            "medium_marker_digest": digest(
                _v3_marker_path(permanent, value, stage).read_bytes()
            ),
            "permanent_state": str(permanent),
            "cumulative_usage_path": str(
                permanent / f"cumulative-usage-{limits['reasoning_effort']}.jsonl"
            ),
            "container_owner": marker["container_owner"],
            "operator_scope": MEDIUM_V3_SCOPE,
            "contract_id": MEDIUM_V3_CONTRACT_ID,
            "revision_successor": _v3_successor_binding(value),
            "attempt_id": value["attempt_id"],
            "attempt_ordinal": _v3_attempt_ordinal(value),
            "command_timeout_seconds": limits["command_timeout_seconds"],
            "verifier_timeout_seconds": limits["verifier_timeout_seconds"],
            "cleanup_timeout_seconds": limits["cleanup_timeout_seconds"],
        }
    return {
        "run_id": run_directory(value, stage).name,
        "reasoning": limits["reasoning_effort"],
        "max_wall_seconds": limits["wall_seconds"],
        "stage_id": f"stage-{stage}",
        "medium_stage": stage,
        "medium_marker": marker,
        "medium_marker_digest": digest(
            _marker_path(
                permanent, value["limits"]["reasoning_effort"], stage
            ).read_bytes()
        ),
        "permanent_state": str(permanent),
        "container_owner": marker["container_owner"],
        "operator_scope": _scope(value),
        **(
            {
                "contract_id": MEDIUM_CONTRACT_ID,
                "command_timeout_seconds": limits["command_timeout_seconds"],
                "verifier_timeout_seconds": limits["verifier_timeout_seconds"],
                "cleanup_timeout_seconds": limits["cleanup_timeout_seconds"],
            }
            if renewed
            else {}
        ),
    }


def validate_binding(
    runtime: Mapping[str, Any],
    permanent: Path,
    *,
    allow_historical_stage: bool = False,
) -> None:
    from codequalitybench.pilot.local_operator import _load, _private

    stage = runtime["medium_stage"]
    _stage(stage)
    value = runtime["operator_input"]
    effort = value["limits"]["reasoning_effort"]
    scope = _scope(value)
    renewed = _renewed(value)
    v3 = _v3(value)
    cell = _v3_attempt_directory(permanent, value) if v3 else permanent / effort
    _private(permanent, directory=True)
    _private(cell, directory=True)
    _private(permanent / "pair.json")
    pair = _load(permanent / "pair.json")
    if not _pair_matches(
        value,
        pair,
        successor_revision=runtime.get("revision_successor"),
    ):
        raise ValueError("medium matched pair controls mismatch")
    if (permanent / "REVOKED").exists() or (cell / "REVOKED").exists():
        raise ValueError("medium revoked")
    approval = cell / "cell.json"
    _private(approval)
    expected_approval = {
        "scope": scope,
        "binding": _binding(value),
        "non_resumable": True,
    }
    if renewed or v3:
        expected_approval.update(
            admission_id=pair["admission_id"],
            attempt_id=value.get("attempt_id", f"{scope}/{effort}/attempt-0001"),
            **({"attempt_ordinal": _v3_attempt_ordinal(value)} if v3 else {}),
        )
    if _load(approval) != expected_approval:
        raise ValueError("medium cell binding mismatch")
    path = (
        _v3_marker_path(permanent, value, stage)
        if v3
        else _marker_path(permanent, effort, stage)
    )
    _private(path)
    marker = _load(path)
    if (
        marker != runtime["medium_marker"]
        or digest(path.read_bytes()) != runtime["medium_marker_digest"]
        or marker["scope"] != scope
        or marker["binding"] != _binding(value)
        or marker["evidence"] != runtime["run_dir"]
        or marker["stage"] != stage
        or marker["container_owner"] != runtime["container_owner"]
        or marker["non_resumable"] is not True
    ):
        raise ValueError("medium permanent runtime binding mismatch")
    if (renewed or v3) and (
        marker.get("contract_id")
        != (MEDIUM_V3_CONTRACT_ID if v3 else MEDIUM_CONTRACT_ID)
        or marker.get("admission_id") != pair["admission_id"]
        or marker.get("attempt_id")
        != value.get("attempt_id", f"{scope}/{effort}/attempt-0001")
        or (v3 and marker.get("attempt_ordinal") != _v3_attempt_ordinal(value))
    ):
        raise ValueError("medium renewed admission binding mismatch")
    if not allow_historical_stage:
        for later in range(stage + 1, 4):
            later_path = (
                _v3_marker_path(permanent, value, later)
                if v3
                else _marker_path(permanent, effort, later)
            )
            if later_path.exists():
                raise ValueError("medium stage is no longer current")
    if stage > 1:
        previous = (
            _v3_marker_path(permanent, value, stage - 1)
            if v3
            else _marker_path(permanent, effort, stage - 1)
        )
        _private(previous)
        if marker["previous"]["marker_digest"] != digest(previous.read_bytes()):
            raise ValueError("medium predecessor changed")


def validate_runtime(
    runtime: Mapping[str, Any], *, allow_historical_stage: bool = False
) -> None:
    value = runtime["operator_input"]
    stage = runtime["medium_stage"]
    _stage(stage)
    v3 = _v3(value)
    expected = {
        "model": "gpt-5.6-luna",
        "reasoning": value["limits"]["reasoning_effort"],
        "attempt": 1,
        "step_limit": 99 if v3 else 9,
        "max_wall_seconds": value["limits"]["wall_seconds"],
        "max_cost_usd": 20.0 if v3 else 5.0,
        "max_output_tokens_per_request": (
            MEDIUM_V3_MAX_OUTPUT_TOKENS_PER_REQUEST if v3 else 8192
        ),
        "provider_mode": "oauth",
        "stage_id": f"stage-{stage}",
        "lifecycle_complete": False,
        "verification_disabled": True,
        "run_id": run_directory(value, stage).name,
        "run_dir": str(run_directory(value, stage)),
        "manifest_digest": _binding(value),
        "readiness_digest": _binding(value),
        "operator_scope": _scope(value),
    }
    if v3:
        expected.update(
            contract_id=MEDIUM_V3_CONTRACT_ID,
            revision_successor=_v3_successor_binding(value),
            attempt_id=value["attempt_id"],
            attempt_ordinal=_v3_attempt_ordinal(value),
            cumulative_usage_path=str(
                Path(runtime["permanent_state"])
                / f"cumulative-usage-{value['limits']['reasoning_effort']}.jsonl"
            ),
            command_timeout_seconds=value["limits"]["command_timeout_seconds"],
            verifier_timeout_seconds=value["limits"]["verifier_timeout_seconds"],
            cleanup_timeout_seconds=value["limits"]["cleanup_timeout_seconds"],
        )
    elif _renewed(value):
        expected.update(
            contract_id=MEDIUM_CONTRACT_ID,
            command_timeout_seconds=value["limits"]["command_timeout_seconds"],
            verifier_timeout_seconds=value["limits"]["verifier_timeout_seconds"],
            cleanup_timeout_seconds=value["limits"]["cleanup_timeout_seconds"],
        )
    if any(
        type(runtime.get(key)) is not type(wanted) or runtime[key] != wanted
        for key, wanted in expected.items()
    ):
        raise ValueError("medium runtime scope mismatch")
    if any(
        key in runtime
        for key in (
            "future_stage",
            "future_marker_digest",
            "prior_run_dir",
            "prior_source_digest",
            "previous_marker_digest",
        )
    ):
        raise ValueError("legacy continuation metadata on medium runtime")
    if not re.fullmatch(r"[0-9a-f]{32}", runtime["container_owner"]):
        raise ValueError("medium ownership missing")
    permanent = runtime.get("permanent_state")
    if not isinstance(permanent, str) or not Path(permanent).is_absolute():
        raise ValueError("medium permanent state missing")
    if v3 and (
        not isinstance(runtime.get("cumulative_usage_path"), str)
        or Path(runtime["cumulative_usage_path"])
        != Path(permanent)
        / f"cumulative-usage-{value['limits']['reasoning_effort']}.jsonl"
    ):
        raise ValueError("medium cumulative usage binding mismatch")
    validate_binding(
        runtime,
        Path(permanent),
        allow_historical_stage=allow_historical_stage,
    )


def materialize(
    repository: Path,
    destination: Path,
    *,
    stage: int,
    previous: Mapping[str, Any] | None,
    value: Mapping[str, Any] | None = None,
) -> Path:
    from codequalitybench.pilot.live_runner import PYTHON_IMAGE
    from codequalitybench.pilot.local_operator import _private

    _stage(stage)
    v3 = value is not None and _v3(value)
    renewed = value is None or _renewed(value) or v3
    limits = (
        value["limits"]
        if value is not None
        else {
            "wall_seconds": DEFAULT_STAGE_WALL_SECONDS,
            "command_timeout_seconds": MEDIUM_COMMAND_TIMEOUT_SECONDS,
            "verifier_timeout_seconds": MEDIUM_VERIFIER_TIMEOUT_SECONDS,
            "cleanup_timeout_seconds": MEDIUM_CLEANUP_TIMEOUT_SECONDS,
        }
    )
    if (stage > 1) != (previous is not None):
        raise ValueError("medium predecessor source required only for continuation")
    source = repository / "benchmarks/tasks" / MEDIUM_TASK
    raw = (source / "visible/repository/projection.py").read_bytes()
    if previous is not None:
        path = Path(previous["run_dir"]) / "artifacts/final-source"
        _private(path)
        raw = path.read_bytes()
        if digest(raw) != previous["source_digest"]:
            raise ValueError("medium predecessor source changed")
    destination.mkdir()
    environment = destination / "environment"
    (environment / "repository").mkdir(parents=True)
    (environment / "repository/projection.py").write_bytes(raw)
    (environment / "repository/test_projection.py").write_bytes(
        (source / "visible/tests/test_projection.py").read_bytes()
    )
    tests = destination / "tests"
    tests.mkdir()
    dockerfile = f'FROM {PYTHON_IMAGE}\nWORKDIR /app\nCOPY repository/ /app/\nRUN cp -a /app /opt/pristine\nCMD ["sleep", "infinity"]\n'
    (environment / "Dockerfile").write_text(dockerfile)
    # Harbor requires a verifier definition, but this producer never starts it.
    (tests / "Dockerfile").write_text(
        f'FROM {PYTHON_IMAGE}\nCMD ["sleep", "infinity"]\n'
    )
    (tests / "test.sh").write_text("#!/bin/sh\nexit 1\n")
    if v3:
        instruction = _producer_instruction_v3(stage)
    elif renewed:
        instruction = _producer_instruction(stage)
    else:
        instruction = (source / "visible/TASK.md").read_bytes()
        for number in range(2, stage + 1):
            instruction += (
                b"\n\n" + (source / f"sealed/stage-{number}/TASK.md").read_bytes()
            )
        instruction += b"\n\nPrivate experimental adapter: fresh-context continuation with retained prior source. Work only on /app/projection.py. No prior conversation is retained. Independent grading is deferred until submission.\n"
    (destination / "instruction.md").write_bytes(instruction)
    contract_id = (
        MEDIUM_V3_CONTRACT_ID
        if v3
        else (MEDIUM_CONTRACT_ID if renewed else "historical-medium002-v1")
    )
    (destination / "task.toml").write_text(f'''schema_version = "1.3"
[task]
name = "factoryflowbench/{MEDIUM_TASK}"
description = "Private experimental medium stage, not corpus acceptance."
authors = [{{ name = "FactoryFlowBench" }}]
keywords = ["private-pilot-v1"]
[metadata]
task_id = "{MEDIUM_TASK}"
stage_id = "stage-{stage}"
lifecycle_complete = false
contract_id = "{contract_id}"
[agent]
network_mode = "no-network"
timeout_sec = {float(limits["wall_seconds"])}
[environment]
build_timeout_sec = {float(limits["command_timeout_seconds"])}
os = "linux"
cpus = 1
memory_mb = 1024
storage_mb = 2048
gpus = 0
mcp_servers = []
[verifier]
network_mode = "no-network"
environment_mode = "separate"
timeout_sec = {float(limits["verifier_timeout_seconds"])}
[verifier.environment]
build_timeout_sec = {float(limits["command_timeout_seconds"])}
cpus = 1
memory_mb = 256
storage_mb = 2048
''')
    return destination


HISTORICAL_INITIAL_CHECKS = """
def test_initial_projection():
    projection = AccountProjection()
    deposit = {"id": "e1", "sequence": 1, "version": 1, "type": "deposit", "amount": 10}
    assert projection.apply(deposit) is True
    before = projection.snapshot()
    assert projection.apply(dict(deposit)) is False
    assert projection.snapshot() == before
    rejected(projection, {"id": "e3", "sequence": 3, "version": 1, "type": "withdraw", "amount": 1}, "out_of_order")
    rejected(projection, {"id": "e2", "sequence": 2, "version": 1, "type": "withdraw", "amount": 11}, "insufficient_funds")
    assert projection.apply({"id": "e2", "sequence": 2, "version": 1, "type": "withdraw", "amount": 4}) is True
    assert projection.balance == 6
    snapshot = projection.snapshot()
    assert isinstance(snapshot, bytes)
    assert json.dumps(json.loads(snapshot), sort_keys=True, separators=(",", ":")).encode() == snapshot
    assert AccountProjection.restore(snapshot).snapshot() == snapshot
    assert projection.apply({"id": "e3", "sequence": 3, "version": 1, "type": "close"}) is True
    assert projection.closed is True
    closed = projection.snapshot()
    try:
        projection.apply({"id": "e4", "sequence": 4, "version": 1, "type": "deposit", "amount": 1})
    except ProjectionError:
        pass
    else:
        raise AssertionError("closed account accepted deposit")
    assert projection.snapshot() == closed
"""


RENEWED_INITIAL_CHECKS = """
def test_initial_projection():
    rejected(AccountProjection(), {"sequence": 1, "version": 1, "type": "deposit", "amount": 1}, "event_id_required")
    rejected(AccountProjection(), {"id": "bad", "sequence": 1, "version": 1, "type": "deposit", "amount": 0}, "amount_must_be_positive")
    rejected(AccountProjection(), {"id": "bad", "sequence": 1, "version": 99, "type": "unknown"}, "unsupported_event")
    projection = AccountProjection()
    deposit = {"id": "e1", "sequence": 1, "version": 1, "type": "deposit", "amount": 10}
    assert projection.apply(deposit) is True
    before = projection.snapshot()
    assert projection.apply(dict(deposit)) is False
    assert projection.snapshot() == before
    rejected(projection, {"id": "e3", "sequence": 3, "version": 1, "type": "withdraw", "amount": 1}, "out_of_order")
    rejected(projection, {"id": "e2", "sequence": 2, "version": 1, "type": "withdraw", "amount": 11}, "insufficient_funds")
    assert projection.apply({"id": "e2", "sequence": 2, "version": 1, "type": "withdraw", "amount": 4}) is True
    assert projection.balance == 6
    snapshot = projection.snapshot()
    assert isinstance(snapshot, bytes)
    assert json.dumps(json.loads(snapshot), sort_keys=True, separators=(",", ":")).encode() == snapshot
    assert snapshot == b'{"balance":6,"closed":false,"next_sequence":3,"schema_version":2,"seen_event_ids":["e1","e2"]}'
    assert AccountProjection.restore(snapshot).snapshot() == snapshot
    assert projection.apply({"id": "e3", "sequence": 3, "version": 1, "type": "close"}) is True
    assert projection.closed is True
    closed = projection.snapshot()
    try:
        projection.apply({"id": "e4", "sequence": 4, "version": 1, "type": "deposit", "amount": 1})
    except ProjectionError:
        pass
    else:
        raise AssertionError("closed account accepted deposit")
    assert projection.snapshot() == closed
    rejected(projection, {"id": "e4", "sequence": 4, "version": 1, "type": "close"}, "account_already_closed")
"""

V3_INITIAL_CHECKS = RENEWED_INITIAL_CHECKS.replace(
    "assert projection.apply(deposit) is True",
    "accepted = projection.apply(deposit)\n"
    "    assert type(accepted) is bool and accepted is True",
    1,
)

# The consumed v3 verifier above is immutable. This successor keeps the same
# behavioral assertions while observing state only through documented snapshots.
V3_SUCCESSOR_INITIAL_CHECKS = RENEWED_INITIAL_CHECKS.replace(
    "assert projection.balance == 6",
    'snapshot = projection.snapshot()\n    assert json.loads(snapshot)["balance"] == 6',
).replace(
    "assert projection.closed is True",
    'closed = projection.snapshot()\n    assert json.loads(closed)["closed"] is True',
)


def expected_tests(stage: int) -> list[str]:
    _stage(stage)
    return (
        ["test_initial_projection"]
        + (["test_schema_evolution"] if stage >= 2 else [])
        + (["test_recovery"] if stage == 3 else [])
    )


def verifier_script(
    stage: int,
    *,
    renewed: bool = False,
    renewed_v3: bool = False,
    renewed_v3_successor: bool = False,
) -> str:
    from codequalitybench.pilot.live_runner import EVENT_VERIFIER

    _stage(stage)
    # Reuse the real task-level cumulative assertions, never the comment-only
    # visible test file or unittest discovery that could silently run zero tests.
    helper = EVENT_VERIFIER.split("def rejected", 1)[1].split(
        "projection = AccountProjection()", 1
    )[0]
    initial_checks = (
        V3_SUCCESSOR_INITIAL_CHECKS
        if renewed_v3_successor
        else V3_INITIAL_CHECKS
        if renewed_v3
        else RENEWED_INITIAL_CHECKS
        if renewed
        else HISTORICAL_INITIAL_CHECKS
    )
    script = (
        'import json\nimport sys\nimport unittest\nsys.path.insert(0, "/inputs")\nfrom projection import AccountProjection, ProjectionError\n\ndef rejected'
        + helper
        + initial_checks
    )
    if renewed_v3 and not renewed_v3_successor:
        script = "# medium002-disclosed-v3-verifier-v1\n" + script
    elif renewed:
        script = "# medium002-disclosed-v2-verifier-v1\n" + script
    if stage >= 2:
        body = (
            "projection = AccountProjection()"
            + EVENT_VERIFIER.split("projection = AccountProjection()", 1)[1].split(
                "events = [", 1
            )[0]
        )
        script += (
            "\ndef test_schema_evolution():\n"
            + "\n".join("    " + line for line in body.splitlines())
            + "\n"
        )
        if renewed_v3_successor:
            script = script.replace(
                "    assert legacy.balance == 8",
                '    assert json.loads(legacy.snapshot())["balance"] == 8',
            )
    if stage == 3:
        body = "events = [" + EVENT_VERIFIER.split("events = [", 1)[1]
        if renewed_v3_successor:
            body = body.replace(
                "    assert replay_recovery.balance == 3\n"
                "    assert replay_recovery.closed is True\n"
                "    assert replay_recovery.next_sequence == 4",
                "    recovered = json.loads(replay_recovery.snapshot())\n"
                '    assert recovered["balance"] == 3\n'
                '    assert recovered["closed"] is True\n'
                '    assert recovered["next_sequence"] == 4',
            )
        script += (
            "\ndef test_recovery():\n"
            + "\n".join("    " + line for line in body.splitlines())
            + "\n"
        )
        script += """    recovered = AccountProjection.recover(None, events)
    assert AccountProjection.restore(recovered.snapshot()).snapshot() == recovered.snapshot()
    try:
        AccountProjection.restore(b'{"schema_version":99}')
    except ProjectionError:
        pass
    else:
        raise AssertionError("corrupt snapshot accepted")
"""
    names = expected_tests(stage)
    script += f"""\nnames = {names!r}
suite = unittest.TestSuite(unittest.FunctionTestCase(globals()[name]) for name in names)
result = unittest.TextTestRunner(verbosity=2).run(suite)
print(json.dumps({{"test_names": names, "discovered": len(names), "tests_run": result.testsRun,
    "failures": len(result.failures), "errors": len(result.errors), "skipped": len(result.skipped)}}, sort_keys=True))
sys.exit(0 if names and result.wasSuccessful() and not result.skipped else 1)
"""
    if renewed_v3_successor:
        script = (
            f"# {MEDIUM_V3_SUCCESSOR_VERIFIER_ID}\n"
            f"# verifier_sha256={digest(script.encode())}\n" + script
        )
    return script


def parse_grade(output: bytes, returncode: int, stage: int) -> dict[str, Any]:
    from codequalitybench.pilot.local_grading import parse_verifier_result

    return parse_verifier_result(
        output, returncode, "medium", names=expected_tests(stage)
    )


def grade(
    repository: Path,
    run_dir: Path,
    stage: int,
    *,
    output_path: Path | None = None,
    regrade: bool = False,
) -> dict[str, Any]:
    from codequalitybench.pilot.local_grading import verify_files
    from codequalitybench.pilot.local_operator import _exclusive_json, _load, _private

    runtime = _load(run_dir / "runtime.json")
    validate_operator_input(
        runtime["operator_input"], policy=(repository / "docs/safety.md").read_bytes()
    )
    if regrade and output_path is None:
        raise ValueError("regrade requires a new output path")
    validate_runtime(runtime, allow_historical_stage=regrade)
    fixture(repository, runtime["operator_input"])
    if runtime["medium_stage"] != stage or runtime["run_dir"] != str(run_dir):
        raise ValueError("medium grade stage mismatch")
    source = run_dir / "artifacts/final-source"
    _private(source)
    raw = source.read_bytes()
    if not raw or len(raw) > 1_048_576:
        raise ValueError("medium source missing or oversized")
    successor = _v3(runtime["operator_input"])
    script = verifier_script(
        stage,
        renewed=is_renewed_medium(runtime["operator_input"]),
        renewed_v3=False,
        renewed_v3_successor=successor,
    )
    verifier_digest = digest(script.encode())
    if successor and verifier_digest != MEDIUM_V3_SUCCESSOR_VERIFIER_DIGESTS[stage]:
        raise ValueError("v3 successor verifier identity drift")
    result = verify_files(
        source=raw,
        source_name="projection.py",
        tests={},
        script=script,
        names=expected_tests(stage),
        root=run_dir,
        verifier_timeout_seconds=runtime.get(
            "verifier_timeout_seconds", MEDIUM_VERIFIER_TIMEOUT_SECONDS
        ),
        cleanup_timeout_seconds=runtime.get(
            "cleanup_timeout_seconds", MEDIUM_CLEANUP_TIMEOUT_SECONDS
        ),
    )
    result.update(
        source_digest=digest(raw),
        stage_identity=runtime["medium_marker"]["stage_identity"],
        outcome_digest=digest((run_dir / "outcome.json").read_bytes()),
        experimental=True,
        contract_id=runtime.get("contract_id", "historical-medium002-v1"),
        **(
            {"admission_id": runtime["medium_marker"]["admission_id"]}
            if "admission_id" in runtime["medium_marker"]
            else {}
        ),
        limitations=limitations_for(runtime["operator_input"]),
        **(
            {
                "verifier_id": MEDIUM_V3_SUCCESSOR_VERIFIER_ID,
                "verifier_digest": verifier_digest,
            }
            if successor
            else {}
        ),
    )
    destination = output_path or run_dir / "grade.json"
    _private(destination.parent, directory=True)
    _exclusive_json(destination, result)
    return result


def execute_cell(
    *, repository: Path, input_path: Path, auth_file: Path, runtime: Any = None
) -> dict[str, Any]:
    from codequalitybench.pilot.local_operator import (
        _load,
        _private,
        _revision,
    )

    repository = repository.resolve()
    _private(input_path)
    value = _load(input_path)
    validate_operator_input(value, policy=(repository / "docs/safety.md").read_bytes())
    current_revision = _revision(repository)
    successor_revision = None
    if _v3(value) and _v3_successor_source_is_approved(repository, current_revision):
        successor_revision = MEDIUM_V3_APPROVED_SUCCESSOR_REVISION
    revision_ok = value["revision"] == current_revision or (
        _v3(value)
        and value["revision"] == MEDIUM_V3_APPROVED_SUCCESSOR_REVISION
        and successor_revision is not None
    )
    if not is_medium(value) or value["owner_uid"] != os.getuid() or not revision_ok:
        raise ValueError("medium owner, scope or clean revision mismatch")
    fixture(repository, value)
    evidence = Path(value["evidence_root"])
    _private(evidence, directory=True)
    permanent = state_root_for(value)
    if (
        input_path.parent != evidence
        or evidence.is_relative_to(repository)
        or evidence.is_relative_to(permanent)
        or permanent.is_relative_to(evidence)
    ):
        raise ValueError("medium external evidence binding mismatch")
    permanent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _private(permanent, directory=True)
    if (permanent / "REVOKED").exists():
        raise ValueError("medium revoked")
    # Keep both effort cells serial across independent CLI invocations. The lock
    # is not attempt authority and does not replace the permanent O_EXCL markers.
    fd = os.open(
        permanent / "controller.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(fd, "r+") as lock:
        _private(permanent / "controller.lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return _execute_reserved_cell(
            repository,
            input_path,
            auth_file,
            runtime,
            value,
            evidence,
            permanent,
            successor_revision,
        )


def _execute_reserved_cell(
    repository: Path,
    input_path: Path,
    auth_file: Path,
    runtime: Any,
    value: dict[str, Any],
    evidence: Path,
    permanent: Path,
    successor_revision: str | None,
) -> dict[str, Any]:
    from codequalitybench.pilot.local_operator import (
        _exclusive_json,
        _load,
        _private,
        execute,
    )

    v3 = _v3(value)
    attempt_ordinal = _v3_attempt_ordinal(value) if v3 else None
    if v3 and attempt_ordinal is not None and attempt_ordinal > 1:
        prior_attempt = (
            permanent
            / value["limits"]["reasoning_effort"]
            / f"attempt-{attempt_ordinal - 1:04d}"
        )
        if not prior_attempt.is_dir() or prior_attempt.is_symlink():
            raise ValueError("v3 retry requires the immediately prior failed attempt")
        _private(prior_attempt, directory=True)
        prior_result_path = prior_attempt / "attempt-result.json"
        if not prior_result_path.is_file() or prior_result_path.is_symlink():
            raise ValueError("v3 retry requires the immediately prior failed attempt")
        _private(prior_result_path)
        prior_result = _load(prior_result_path)
        if (
            prior_result.get("attempt_id")
            != f"{MEDIUM_V3_SCOPE}/{value['limits']['reasoning_effort']}/attempt-"
            f"{attempt_ordinal - 1:04d}"
            or prior_result.get("outcome") != "failed"
        ):
            raise ValueError("v3 retry requires the immediately prior failed attempt")

    pair = permanent / "pair.json"
    if pair.exists() or pair.is_symlink():
        _private(pair)
        if not _pair_matches(
            value,
            _load(pair),
            successor_revision=successor_revision,
        ):
            raise ValueError("medium matched pair controls mismatch")
    else:
        _exclusive_json(pair, _pair_record(value))

    effort = value["limits"]["reasoning_effort"]
    cell = _v3_attempt_directory(permanent, value) if v3 else permanent / effort
    if v3:
        cell.parent.mkdir(mode=0o700, exist_ok=True)
        _private(cell.parent, directory=True)
        cell.mkdir(mode=0o700, exist_ok=False)
    else:
        cell.mkdir(mode=0o700, exist_ok=True)
    _private(cell, directory=True)
    if (cell / "REVOKED").exists():
        raise ValueError("medium cell revoked")
    # Exclusive once for the cell, even if stage setup fails before a request.
    cell_record = {
        "scope": _scope(value),
        "binding": _binding(value),
        "non_resumable": True,
    }
    if _renewed(value) or v3:
        pair_record = _load(pair)
        cell_record.update(
            admission_id=pair_record["admission_id"],
            attempt_id=value.get(
                "attempt_id", f"{_scope(value)}/{effort}/attempt-0001"
            ),
            **({"attempt_ordinal": attempt_ordinal} if v3 else {}),
        )
    _exclusive_json(cell / "cell.json", cell_record)
    pair_value = _load(pair)
    summary: dict[str, Any] = {
        "scope": _scope(value),
        "effort": effort,
        "contract_id": value["limits"].get("contract_id", "historical-medium002-v1"),
        **(
            {"admission_id": pair_value["admission_id"]}
            if _renewed(value) or v3
            else {}
        ),
        **(
            {"attempt_id": value["attempt_id"], "attempt_ordinal": attempt_ordinal}
            if v3
            else {}
        ),
        "experimental": True,
        "limitations": limitations_for(value),
        "outcome": "failed",
        "lifecycle_complete": False,
        "stages": [{"stage": number, "status": "not-reached"} for number in (1, 2, 3)],
    }
    try:
        for stage in (1, 2, 3):
            observation = summary["stages"][stage - 1]
            observation["status"] = "failed"
            result = execute(
                repository=repository,
                input_path=input_path,
                auth_file=auth_file,
                runtime=runtime,
                medium_stage=stage,
            )
            observation["producer_outcome"] = result["outcome"]
            if (
                result["outcome"] != "completed"
                or result.get("agent_exit_status") != "Submitted"
                or result.get("cleanup_status") != "owned-container-absence-verified"
                or result.get("owned_network_status") != "absence-verified"
                or result.get("accounting", {}).get("accounting_status")
                not in ({"reported", "interval"} if v3 else {"reported"})
                or type(result.get("provider_requests")) is not int
                or result["provider_requests"] < 2
            ):
                break
            verification = grade(repository, run_directory(value, stage), stage)
            observation["grade_status"] = verification["status"]
            if verification["status"] != "passed":
                break
            observation["status"] = "completed"
        else:
            summary.update(outcome="completed", lifecycle_complete=True)
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001 - retain sanitized failure and no retry
        summary["error_type"] = type(error).__name__
    finally:
        if v3:
            _exclusive_json(cell / "attempt-result.json", summary)
            _exclusive_json(
                evidence / f"medium-cell-attempt-{attempt_ordinal:04d}.json", summary
            )
        else:
            _exclusive_json(evidence / "medium-cell.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Private medium002 three-stage cell, one explicit attempt per invocation"
    )
    parser.add_argument(
        "--repository", type=Path, default=Path(__file__).resolve().parents[3]
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--auth-file", type=Path, required=True)
    args = parser.parse_args(argv)
    from codequalitybench.pilot.local_operator import _cancel_local_operator

    previous = signal.signal(signal.SIGTERM, _cancel_local_operator)
    try:
        result = execute_cell(
            repository=args.repository, input_path=args.input, auth_file=args.auth_file
        )
        print(json.dumps(result, sort_keys=True))
        return 0 if result["outcome"] == "completed" else 1
    finally:
        signal.signal(signal.SIGTERM, previous)
