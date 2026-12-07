"""Private local adapter for the three-stage medium001 TypeScript task.

The adapter only materializes and grades immutable task-linked source. Provider
execution remains in the shared local operator and is exercised through its
injected runtime boundary in offline tests.
"""

from __future__ import annotations

import copy
import fcntl
import json
import math
import os
import re
import secrets
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from codequalitybench.identity import verify_identity
from codequalitybench.pilot.local_luna_contract import (
    DAG_CONTRACT_ID,
    DAG_NAME,
    DAG_SCOPE,
    DAG_TASK,
    DEFAULT_STAGE_WALL_SECONDS,
    OPERATOR_VERSION,
    digest,
    is_dag,
    validate_operator_input,
)

TASK = DAG_TASK
CONTRACT_ID = DAG_CONTRACT_ID
RUN_NAME = DAG_NAME
SCOPE = DAG_SCOPE
SOURCE_NAME = "scheduler.ts"
_SUPPORTED_EFFORTS = ("low", "xhigh", "max")
_RUNTIME_STATE_MOUNT = Path("/run/local-state")
RECOVERY_ID = "medium001-pre-broker-r1"
_RECOVERY_LAUNCH_ORDER = ["bwrap", "broker-ready", "harbor"]
_RECOVERY_FAILURE_SHAPE = {
    "error_type": "RuntimeError",
    "agent_exit_status": "Unknown",
    "agent_terminal_reason": "missing-or-invalid-agent-outcome",
}
LIMITATIONS = {
    "task_contract_underspecified": False,
    "quality_comparison_supported": False,
    "verifier_only_expectations": [
        "deterministic topological waves and diagnostics",
        "per-resource capacities and incremental replanning",
    ],
    "interpretation": "Observed verifier outcomes only, not model-quality rankings.",
}

STAGE_NAMES = {
    1: [
        "topological-order",
        "canonical-diagnostics",
        "permutation-invariance",
        "fixed-seed-generated-dags",
    ],
    2: [
        "resource-capacity",
        "invalid-capacity",
        "prior-behavior-regression",
    ],
    3: [
        "incremental-replan",
        "unknown-completed",
        "prior-behavior-regression",
    ],
}

_COMPLETION_VERIFIER_FIELDS = (
    "status",
    "returncode",
    "test_names",
    "discovered",
    "tests_run",
    "failures",
    "errors",
    "skipped",
    "failure_events",
    "owned_cleanup_confirmed",
    "expected_tests",
    "verifier_identity",
)


def _stage(stage: int) -> None:
    if type(stage) is not int or stage not in (1, 2, 3):
        raise ValueError("medium001 stage must be 1, 2 or 3")


def _load(path: Path) -> dict[str, Any]:
    from codequalitybench.pilot.local_operator import _load as load

    return load(path)


def _private(path: Path, *, directory: bool = False) -> None:
    from codequalitybench.pilot.local_operator import _private as private

    private(path, directory=directory)


def _exclusive_json(path: Path, value: object) -> None:
    from codequalitybench.pilot.local_operator import _exclusive_json as exclusive

    exclusive(path, value)


def expected_tests(stage: int) -> list[str]:
    _stage(stage)
    return [name for number in range(1, stage + 1) for name in STAGE_NAMES[number]]


def _task_dir(repository: Path) -> Path:
    return repository / "benchmarks/tasks" / TASK


def fixture(repository: Path, value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the complete immutable task package without importing source."""
    task = _task_dir(repository)
    manifest_path = task / "manifest.json"
    manifest_bytes = manifest_path.read_bytes()
    if digest(manifest_bytes) != value.get("task_manifest_digest"):
        raise ValueError("medium001 manifest identity mismatch")
    manifest = json.loads(manifest_bytes)
    if manifest.get("task_slug") != TASK or manifest.get("task_id") is None:
        raise ValueError("medium001 task identity mismatch")
    if set(manifest.get("visible_paths", ())) != {
        "visible/TASK.md",
        "visible/repository/scheduler.ts",
        "visible/tests/visible-cases.json",
    } or set(manifest.get("sealed_paths", ())) != {
        "sealed/stage-2/TASK.md",
        "sealed/stage-2/cases.json",
        "sealed/stage-3/TASK.md",
        "sealed/stage-3/cases.json",
    }:
        raise ValueError("medium001 canonical source set mismatch")
    file_digests = manifest.get("file_digests")
    if not isinstance(file_digests, dict):
        raise TypeError("medium001 file identities missing")
    for relative, expected in file_digests.items():
        path = task / relative
        if path.resolve() != path or digest(path.read_bytes()) != expected:
            raise ValueError("medium001 fixture bytes mismatch")

    lifecycle = json.loads((task / "lifecycle.yaml").read_bytes())
    stages = lifecycle.get("stages")
    record = lifecycle.get("lifecycle")
    if (
        not isinstance(stages, list)
        or len(stages) != 3
        or not isinstance(record, dict)
        or not verify_identity(record, expected_kind="task-lifecycle")
        or record.get("id") != manifest.get("lifecycle_id")
        or record.get("stage_ids") != [item.get("id") for item in stages]
    ):
        raise ValueError("medium001 lifecycle identity mismatch")
    for number, item in enumerate(stages, 1):
        canonical_checks = STAGE_NAMES[1].copy()
        for prior in range(2, number + 1):
            canonical_checks.extend(STAGE_NAMES[prior])
        if (
            not isinstance(item, dict)
            or not verify_identity(item, expected_kind="lifecycle-stage")
            or item.get("sequence") != number
            or item.get("visibility") != ("visible" if number == 1 else "sealed")
            or item.get("disclosure_rule", {}).get("kind")
            != ("initially_visible" if number == 1 else "after_prior_stage_pass")
            or item.get("cumulative_checks") != canonical_checks
        ):
            raise ValueError("medium001 lifecycle disclosure mismatch")
    return lifecycle


def state_root() -> Path:
    return Path.home() / ".local" / "state" / "factoryflowbench" / RUN_NAME


def state_root_for(value: Mapping[str, Any]) -> Path:
    if not is_dag(value):
        raise ValueError("medium001 state requested for another task")
    limits = value.get("limits", value)
    effort = limits.get("reasoning_effort")
    if effort not in _SUPPORTED_EFFORTS:
        raise ValueError("medium001 effort must be low, xhigh or max")
    return state_root() / CONTRACT_ID / effort


def run_directory(
    value: Mapping[str, Any], stage: int, *, recovery_id: str | None = None
) -> Path:
    _stage(stage)
    if not is_dag(value):
        raise ValueError("medium001 run requested for another task")
    if recovery_id not in {None, RECOVERY_ID}:
        raise ValueError("medium001 recovery identity mismatch")
    effort = value["limits"]["reasoning_effort"]
    suffix = "-r1" if recovery_id == RECOVERY_ID else ""
    return Path(value["evidence_root"]) / f"{RUN_NAME}-{effort}-stage-{stage}{suffix}"


def _binding(value: Mapping[str, Any]) -> str:
    return digest(json.dumps(value, sort_keys=True).encode())


def operator_scope(value: Mapping[str, Any]) -> str:
    if not is_dag(value):
        raise ValueError("medium001 scope requested for another task")
    return SCOPE


def _marker_path(
    permanent: Path, effort: str, stage: int, *, recovery_id: str | None = None
) -> Path:
    _stage(stage)
    if effort not in _SUPPORTED_EFFORTS:
        raise ValueError("medium001 effort mismatch")
    if recovery_id not in {None, RECOVERY_ID}:
        raise ValueError("medium001 recovery identity mismatch")
    marker_name = f"stage-{stage}{'-r1' if recovery_id == RECOVERY_ID else ''}.json"
    if permanent == _RUNTIME_STATE_MOUNT or (
        permanent.name == effort and permanent.parent.name == CONTRACT_ID
    ):
        return permanent / marker_name
    return permanent / effort / marker_name


def _cell_path(permanent: Path, effort: str, *, recovery_id: str | None = None) -> Path:
    if effort not in _SUPPORTED_EFFORTS:
        raise ValueError("medium001 effort mismatch")
    if recovery_id not in {None, RECOVERY_ID}:
        raise ValueError("medium001 recovery identity mismatch")
    if permanent == _RUNTIME_STATE_MOUNT or (
        permanent.name == effort and permanent.parent.name == CONTRACT_ID
    ):
        return permanent
    return permanent / effort


def _legacy_state_has_reservation() -> bool:
    legacy = state_root()
    if not legacy.exists() and not legacy.is_symlink():
        return False
    _private(legacy, directory=True)
    return any(entry.name != CONTRACT_ID for entry in legacy.iterdir())


def _prepare_state_dirs(permanent: Path) -> None:
    base = state_root()
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    _private(base, directory=True)
    contract_root = base / CONTRACT_ID
    contract_root.mkdir(mode=0o700, exist_ok=True)
    _private(contract_root, directory=True)
    permanent.mkdir(mode=0o700, exist_ok=True)
    _private(permanent, directory=True)


def _recovery_path_exists(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def _recovery_hashes(paths: Mapping[str, Path]) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, path in paths.items():
        _private(path)
        result[name] = digest(path.read_bytes())
    return result


def _validate_recovery_observation(
    observation: Mapping[str, Any],
    *,
    original: Mapping[str, Any],
    value: Mapping[str, Any],
    original_input: Path,
    input_path: Path,
    permanent: Path,
    original_hashes: Mapping[str, str],
    runtime_owner: str,
    runtime: Mapping[str, Any],
    clock: Callable[[], float],
) -> tuple[float, int]:
    original_evidence = Path(original["evidence_root"])
    new_evidence = Path(value["evidence_root"])
    protected_origin = observation.get("protected_origin")
    max_wall_seconds = observation.get("max_wall_seconds")
    observed_at = observation.get("observed_at_unix")
    if (
        not isinstance(protected_origin, (int, float))
        or isinstance(protected_origin, bool)
        or not math.isfinite(protected_origin)
        or type(max_wall_seconds) is not int
        or not isinstance(observed_at, (int, float))
        or isinstance(observed_at, bool)
        or not math.isfinite(observed_at)
    ):
        raise ValueError("medium001 recovery clock observation mismatch")
    protected_origin_value = float(protected_origin)
    max_wall_seconds_value = int(max_wall_seconds)
    observed_at_value = float(observed_at)
    if (
        observation.get("schema") != "medium001-dag-recovery-observation-v1"
        or observation.get("original_input") != str(original_input)
        or observation.get("new_input") != str(input_path)
        or observation.get("owner_uid") != os.getuid()
        or observation.get("original_input_digest") != original_hashes["input"]
        or observation.get("new_input_binding") != _binding(value)
        or observation.get("original_hashes") != dict(original_hashes)
        or observation.get("source_revision") != original["revision"]
        or observation.get("source_proof")
        != {
            "revision": original["revision"],
            "launch_order": ["bwrap", "broker-ready", "harbor"],
        }
        or observation.get("observed_runtime_owner") != runtime_owner
        or observation.get("failure_shape")
        != {
            "error_type": "RuntimeError",
            "agent_exit_status": "Unknown",
            "agent_terminal_reason": "missing-or-invalid-agent-outcome",
        }
        or protected_origin_value > clock()
        or type(max_wall_seconds) is not int
        or max_wall_seconds != original["limits"]["wall_seconds"]
        or max_wall_seconds_value != value["limits"]["wall_seconds"]
        or max_wall_seconds_value != runtime.get("max_wall_seconds")
        or runtime.get("protected_origin") != protected_origin_value
        or not 0 <= time.time() - observed_at_value <= 300
        or observation.get("controller_absent") is not True
        or observation.get("broker_absent") is not True
        or observation.get("containers_absent") is not True
        or observation.get("networks_absent") is not True
        or observation.get("launch_order") != ["bwrap", "broker-ready", "harbor"]
        or observation.get("mount_proof")
        != {
            "source": str(permanent),
            "target": "/run/local-state",
            "readonly": True,
            "before_ready": True,
        }
        or not isinstance(observation.get("observation_reference"), str)
        or not observation["observation_reference"].strip()
        or original_input.parent != original_evidence
        or input_path.parent != new_evidence
    ):
        raise ValueError("medium001 recovery absence or mount observation mismatch")
    return protected_origin_value, max_wall_seconds_value


def _validate_recovery_binding(
    value: Mapping[str, Any],
    permanent: Path,
    *,
    input_path: Path | None = None,
    state_root_path: Path | None = None,
    receipt_path: Path | None = None,
    clock: Callable[[], float] | None = None,
    enforce_deadline: bool = True,
) -> dict[str, Any]:
    """Validate the immutable recovery record at every recovered boundary."""
    recovery_path = permanent / "recovery.json"
    _private(recovery_path)
    recovery = _load(recovery_path)
    effort = value["limits"]["reasoning_effort"]
    original_input = Path(recovery.get("original_input", ""))
    new_input = Path(recovery.get("new_input", ""))
    original_evidence = Path(recovery.get("original_evidence_root", ""))
    new_evidence = Path(recovery.get("new_evidence_root", ""))
    observation_path = receipt_path or Path(recovery.get("receipt_path", ""))
    expected_state_root = state_root_path or state_root_for(value)
    expected_source_proof = {
        "revision": recovery.get("source_revision"),
        "launch_order": _RECOVERY_LAUNCH_ORDER,
    }
    expected_mount_proof = {
        "source": recovery.get("permanent_state"),
        "target": "/run/local-state",
        "readonly": True,
        "before_ready": True,
    }
    now = (clock or time.monotonic)()
    recovery_origin = recovery.get("protected_origin")
    recovery_wall = recovery.get("max_wall_seconds")
    if (
        not isinstance(recovery_origin, (int, float))
        or isinstance(recovery_origin, bool)
        or not math.isfinite(recovery_origin)
        or type(recovery_wall) is not int
    ):
        raise ValueError("medium001 recovery clock binding mismatch")
    recovery_origin_value = float(recovery_origin)
    recovery_wall_value = int(recovery_wall)
    if (
        recovery.get("schema") != "medium001-dag-recovery-v1"
        or recovery.get("recovery_id") != RECOVERY_ID
        or recovery.get("scope") != SCOPE
        or recovery.get("contract_id") != CONTRACT_ID
        or recovery.get("effort") != effort
        or recovery.get("owner_uid") != os.getuid()
        or expected_state_root != Path(recovery.get("permanent_state", ""))
        or (permanent != _RUNTIME_STATE_MOUNT and expected_state_root != permanent)
        or recovery.get("new_input_binding") != _binding(value)
        or recovery.get("new_evidence_root") != str(Path(value["evidence_root"]))
        or new_evidence != original_evidence / "r1"
        or input_path is not None
        and recovery.get("new_input") != str(input_path)
        or new_input.parent != new_evidence
        or original_input.parent != original_evidence
        or recovery_origin_value > now
        or recovery_wall_value <= 0
        or recovery_wall_value != value["limits"]["wall_seconds"]
        or not isinstance(recovery.get("source_revision"), str)
        or recovery.get("source_proof") != expected_source_proof
        or recovery.get("launch_order") != _RECOVERY_LAUNCH_ORDER
        or recovery.get("mount_proof") != expected_mount_proof
        or not isinstance(recovery.get("container_owner"), str)
        or re.fullmatch(r"[0-9a-f]{32}", recovery["container_owner"]) is None
        or not isinstance(recovery.get("observed_runtime_owner"), str)
        or recovery.get("observed_runtime_owner") != recovery.get("container_owner")
        or recovery.get("failure_shape") != _RECOVERY_FAILURE_SHAPE
        or not isinstance(recovery.get("original_binding"), str)
        or not isinstance(recovery.get("observation_digest"), str)
        or not isinstance(recovery.get("observation_reference"), str)
        or not isinstance(recovery.get("receipt_path"), str)
        or not observation_path.is_absolute()
    ):
        raise ValueError("medium001 recovery binding mismatch")
    if enforce_deadline and now >= recovery_origin_value + recovery_wall_value:
        raise ValueError("medium001 original stage deadline expired")
    _private(observation_path)
    observation_raw = observation_path.read_bytes()
    if digest(observation_raw) != recovery["observation_digest"]:
        raise ValueError("medium001 recovery receipt digest mismatch")
    observation = _load(observation_path)
    if (
        observation.get("schema") != "medium001-dag-recovery-observation-v1"
        or observation.get("original_input") != recovery.get("original_input")
        or observation.get("new_input") != recovery.get("new_input")
        or observation.get("original_input_digest")
        != recovery.get("original_hashes", {}).get("input")
        or observation.get("new_input_binding") != recovery.get("new_input_binding")
        or observation.get("original_hashes") != recovery.get("original_hashes")
        or observation.get("owner_uid") != recovery.get("owner_uid")
        or observation.get("source_revision") != recovery.get("source_revision")
        or observation.get("source_proof") != recovery.get("source_proof")
        or observation.get("observed_runtime_owner")
        != recovery.get("observed_runtime_owner")
        or observation.get("failure_shape") != recovery.get("failure_shape")
        or observation.get("protected_origin") != recovery.get("protected_origin")
        or observation.get("max_wall_seconds") != recovery.get("max_wall_seconds")
        or observation.get("observation_reference")
        != recovery.get("observation_reference")
        or observation.get("launch_order") != recovery.get("launch_order")
        or observation.get("mount_proof") != recovery.get("mount_proof")
        or observation.get("controller_absent") is not True
        or observation.get("broker_absent") is not True
        or observation.get("containers_absent") is not True
        or observation.get("networks_absent") is not True
    ):
        raise ValueError("medium001 recovery receipt binding mismatch")
    return recovery


def _reserve_recovery(
    repository: Path,
    input_path: Path,
    value: dict[str, Any],
    receipt_path: Path,
    permanent: Path,
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Consume the one fixed pre-broker recovery slot for one effort cell."""
    from codequalitybench.pilot.local_operator import _load as load

    _private(receipt_path)
    observation = load(receipt_path)
    if observation.get("schema") != "medium001-dag-recovery-observation-v1":
        raise ValueError("medium001 recovery observation schema mismatch")
    original_input_path = Path(observation.get("original_input", ""))
    if (
        not original_input_path.is_absolute()
        or observation.get("new_input") != str(input_path)
        or observation.get("owner_uid") != os.getuid()
    ):
        raise ValueError("medium001 recovery input binding mismatch")
    _private(original_input_path)
    original = load(original_input_path)
    validate_operator_input(
        original, policy=(repository / "docs/safety.md").read_bytes()
    )
    if not is_dag(original) or not is_dag(value):
        raise ValueError("medium001 DAG recovery required")
    if set(original) != set(value) or any(
        original[key] != value[key]
        for key in original
        if key not in {"revision", "evidence_root"}
    ):
        raise ValueError("medium001 recovery input changes are too broad")
    original_evidence = Path(original["evidence_root"])
    new_evidence = Path(value["evidence_root"])
    if (
        new_evidence != original_evidence / "r1"
        or original_input_path.parent != original_evidence
        or input_path.parent != new_evidence
    ):
        raise ValueError("medium001 recovery evidence binding mismatch")
    effort = original["limits"]["reasoning_effort"]
    if value["limits"]["reasoning_effort"] != effort:
        raise ValueError("medium001 recovery effort mismatch")
    if state_root_for(original) != permanent or _is_revoked(permanent, effort):
        raise ValueError("medium001 recovery state binding mismatch")
    if value["revision"] != original["revision"] and not value["revision"]:
        raise ValueError("medium001 recovery revision missing")
    recovery_path = permanent / "recovery.json"
    if _recovery_path_exists(recovery_path):
        raise FileExistsError("medium001 recovery already reserved")

    original_run = run_directory(original, 1)
    original_stage = _marker_path(permanent, effort, 1)
    cell_path = permanent / "cell.json"
    pair_path = permanent / "pair.json"
    runtime_path = original_run / "runtime.json"
    outcome_path = original_run / "outcome.json"
    cleanup_path = original_run / "cleanup.json"
    owned_ids_path = original_run / "cleanup-owned-ids.json"
    summary_path = original_evidence / "medium001-cell.json"
    original_paths = {
        "input": original_input_path,
        "cell": cell_path,
        "pair": pair_path,
        "stage": original_stage,
        "runtime": runtime_path,
        "outcome": outcome_path,
        "cleanup": cleanup_path,
        "owned_ids": owned_ids_path,
        "summary": summary_path,
    }
    hashes = _recovery_hashes(original_paths)
    supplied_hashes = observation.get("original_hashes")
    if supplied_hashes != hashes:
        raise ValueError("medium001 recovery original hashes mismatch")
    if observation.get("original_input_digest") != hashes["input"]:
        raise ValueError("medium001 recovery input digest mismatch")
    if observation.get("new_input_binding") != _binding(value):
        raise ValueError("medium001 recovery new input binding mismatch")

    marker = load(original_stage)
    runtime = load(runtime_path)
    outcome = load(outcome_path)
    cleanup = load(cleanup_path)
    summary = load(summary_path)
    stages = summary.get("stages")
    if (
        not isinstance(stages, list)
        or len(stages) != 3
        or not all(isinstance(stage, dict) for stage in stages)
    ):
        raise ValueError("medium001 original lifecycle summary mismatch")
    runtime_expected = {
        "operator_policy_version": OPERATOR_VERSION,
        "operator_input": original,
        "manifest_digest": _binding(original),
        "readiness_digest": _binding(original),
        "run_id": original_run.name,
        "attempt": 1,
        "model": "gpt-5.6-luna",
        "reasoning": effort,
        "requested_effort": "low",
        "effective_effort": "unknown",
        "operator_scope": SCOPE,
        "step_limit": 9,
        "max_wall_seconds": original["limits"]["wall_seconds"],
        "max_cost_usd": 5.0,
        "max_output_tokens_per_request": original["limits"][
            "max_output_tokens_per_request"
        ],
        "provider_mode": "oauth",
        "stage_id": "stage-1",
        "medium_stage": 1,
        "run_dir": str(original_run),
        "socket_path": str(original_run / "ipc/broker.sock"),
        "capability_file": str(original_run / "broker-private/capability"),
        "contract_id": CONTRACT_ID,
        "command_timeout_seconds": original["limits"]["command_timeout_seconds"],
        "verifier_timeout_seconds": original["limits"]["verifier_timeout_seconds"],
        "cleanup_timeout_seconds": original["limits"]["cleanup_timeout_seconds"],
    }
    if (
        load(cell_path)
        != {
            "scope": SCOPE,
            "binding": _binding(original),
            "non_resumable": True,
        }
        or load(pair_path) != _pair_record(original)
        or marker.get("scope") != SCOPE
        or marker.get("binding") != _binding(original)
        or marker.get("stage") != 1
        or marker.get("evidence") != str(original_run)
        or marker.get("contract_id") != CONTRACT_ID
        or marker.get("non_resumable") is not True
        or "recovery_id" in marker
        or any(
            runtime.get(key) != expected for key, expected in runtime_expected.items()
        )
        or runtime.get("verification_disabled") is not True
        or runtime.get("lifecycle_complete") is not False
        or runtime.get("medium_marker") != marker
        or runtime.get("medium_marker_digest") != digest(original_stage.read_bytes())
        or "recovery_id" in runtime
        or outcome.get("outcome") != "failed"
        or outcome.get("error_type") != "RuntimeError"
        or outcome.get("attempt_reserved") is not True
        or outcome.get("provider_requests") != "unknown-until-journal-read"
        or "accounting" in outcome
        or outcome.get("agent_exit_status") != "Unknown"
        or outcome.get("agent_terminal_reason") != "missing-or-invalid-agent-outcome"
        or summary.get("outcome") != "failed"
        or summary.get("lifecycle_complete") is not False
        or stages[0].get("status") != "failed"
        or any(stages[stage].get("status") != "not-reached" for stage in (1, 2))
        or cleanup.get("owner") != runtime.get("container_owner")
        or cleanup.get("status") != "unverified-no-project-binding"
        or cleanup.get("owned_network_status") != "unverified"
        or load(owned_ids_path).get("owner") != runtime.get("container_owner")
        or load(owned_ids_path).get("containers") != []
        or not isinstance(runtime.get("container_owner"), str)
        or runtime.get("container_owner") != marker.get("container_owner")
        or not re.fullmatch(r"[0-9a-f]{32}", runtime["container_owner"])
    ):
        raise ValueError("medium001 original is not an exact pre-broker failure")

    forbidden = (
        "ipc/broker.sock",
        "broker-private/broker.ready",
        "broker-private/requests.jsonl",
        "broker-private/dispatch-owner.json",
        "broker-private/agent-outcome.json",
        "broker-private/terminal.json",
        "broker-private/local-containment.json",
        "controller.stdout.log",
        "controller.stderr.log",
        "owned-containers.json",
        "harbor-jobs",
        "artifacts",
        "grade.json",
        "completion.json",
    )
    if any(_recovery_path_exists(original_run / name) for name in forbidden) or any(
        _recovery_path_exists(run_directory(original, stage))
        or _recovery_path_exists(_marker_path(permanent, effort, stage))
        for stage in (2, 3)
    ):
        raise ValueError("medium001 recovery launch or continuation artifacts exist")

    protected_origin, max_wall_seconds = _validate_recovery_observation(
        observation,
        original=original,
        value=value,
        original_input=original_input_path,
        input_path=input_path,
        permanent=permanent,
        original_hashes=hashes,
        runtime_owner=runtime["container_owner"],
        runtime=runtime,
        clock=clock,
    )
    if clock() > protected_origin + max_wall_seconds:
        raise ValueError("medium001 original stage deadline expired")
    if _recovery_path_exists(new_evidence / "medium001-cell.json") or any(
        _recovery_path_exists(run_directory(value, stage, recovery_id=RECOVERY_ID))
        for stage in (1, 2, 3)
    ):
        raise ValueError("medium001 recovery evidence is not fresh")

    recovery = {
        "schema": "medium001-dag-recovery-v1",
        "recovery_id": RECOVERY_ID,
        "scope": SCOPE,
        "contract_id": CONTRACT_ID,
        "effort": effort,
        "original_binding": _binding(original),
        "new_input_binding": _binding(value),
        "original_input": str(original_input_path),
        "new_input": str(input_path),
        "original_evidence_root": str(original_evidence),
        "new_evidence_root": str(new_evidence),
        "permanent_state": str(permanent),
        "original_hashes": hashes,
        "observation_digest": digest(receipt_path.read_bytes()),
        "receipt_path": str(receipt_path),
        "observation_reference": observation["observation_reference"],
        "container_owner": runtime["container_owner"],
        "protected_origin": protected_origin,
        "max_wall_seconds": max_wall_seconds,
        "source_revision": original["revision"],
        "source_proof": observation["source_proof"],
        "launch_order": observation["launch_order"],
        "mount_proof": observation["mount_proof"],
        "observed_runtime_owner": observation["observed_runtime_owner"],
        "failure_shape": observation["failure_shape"],
        "owner_uid": os.getuid(),
    }
    _exclusive_json(recovery_path, recovery)
    return recovery


def _revocation_paths(permanent: Path, effort: str) -> tuple[Path, ...]:
    cell = _cell_path(permanent, effort)
    return (
        state_root() / "REVOKED",
        permanent.parent / "REVOKED",
        permanent / "REVOKED",
        cell / "REVOKED",
    )


def _is_revoked(permanent: Path, effort: str) -> bool:
    return any(
        path.exists() or path.is_symlink()
        for path in _revocation_paths(permanent, effort)
    )


def _validate_auth_metadata(
    auth_file: Path,
    repository: Path,
    evidence: Path,
    permanent: Path,
    *,
    required: bool,
) -> None:
    if not isinstance(auth_file, Path) or not auth_file.is_absolute():
        raise ValueError("medium001 auth path must be absolute")
    if (
        auth_file.is_relative_to(repository)
        or auth_file.is_relative_to(evidence)
        or auth_file.is_relative_to(permanent)
    ):
        raise ValueError("medium001 auth path binding mismatch")
    if required and not auth_file.exists() and not auth_file.is_symlink():
        raise ValueError("medium001 auth metadata missing")
    if auth_file.exists() or auth_file.is_symlink():
        _private(auth_file)


def _completion_path(run_dir: Path) -> Path:
    return run_dir / "completion.json"


def _completion_verifier(result: Mapping[str, Any]) -> dict[str, Any] | None:
    if any(field not in result for field in _COMPLETION_VERIFIER_FIELDS):
        return None
    return {
        field: copy.deepcopy(result[field]) for field in _COMPLETION_VERIFIER_FIELDS
    }


def _trusted_predecessor(
    repository: Path,
    value: Mapping[str, Any],
    permanent: Path,
    stage: int,
    previous: Mapping[str, Any],
    *,
    destination: Path | None = None,
    recovery_id: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    if stage <= 1 or not is_dag(value) or not isinstance(previous, Mapping):
        raise ValueError("medium001 trusted predecessor required")
    fixture(repository, value)
    effort = value["limits"]["reasoning_effort"]
    prior = run_directory(value, stage - 1, recovery_id=recovery_id)
    current = run_directory(value, stage, recovery_id=recovery_id)
    if destination is not None and destination != current / "task":
        raise ValueError("medium001 materialization destination mismatch")
    prior_marker_path = _marker_path(
        permanent, effort, stage - 1, recovery_id=recovery_id
    )
    paths = [prior_marker_path]
    if destination is not None:
        paths.insert(0, _marker_path(permanent, effort, stage, recovery_id=recovery_id))
    for path in paths:
        _private(path)
    prior_marker = _load(prior_marker_path)
    if (
        prior_marker.get("scope") != SCOPE
        or prior_marker.get("binding") != _binding(value)
        or prior_marker.get("contract_id") != CONTRACT_ID
        or prior_marker.get("non_resumable") is not True
        or prior_marker.get("evidence") != str(prior)
        or previous.get("run_dir") != str(prior)
        or previous.get("stage") != stage - 1
        or previous.get("stage_identity") != prior_marker.get("stage_identity")
        or previous.get("marker_digest") != digest(prior_marker_path.read_bytes())
    ):
        raise ValueError("medium001 predecessor reservation mismatch")
    if destination is not None:
        current_marker = _load(paths[0])
        if (
            current_marker.get("scope") != SCOPE
            or current_marker.get("binding") != _binding(value)
            or current_marker.get("contract_id") != CONTRACT_ID
            or current_marker.get("non_resumable") is not True
            or current_marker.get("stage") != stage
            or current_marker.get("evidence") != str(current)
            or current_marker.get("previous") != dict(previous)
        ):
            raise ValueError("medium001 predecessor reservation mismatch")

    runtime_path = prior / "runtime.json"
    outcome_path = prior / "outcome.json"
    grade_path = prior / "grade.json"
    retention_path = prior / "artifacts/retention.json"
    cleanup_path = prior / "cleanup.json"
    source_path = prior / "artifacts/final-source"
    completion_path = _completion_path(prior)
    for path in (
        runtime_path,
        outcome_path,
        grade_path,
        retention_path,
        cleanup_path,
        source_path,
        completion_path,
    ):
        _private(path)
    runtime = _load(runtime_path)
    outcome = _load(outcome_path)
    grade = _load(grade_path)
    retention = _load(retention_path)
    cleanup = _load(cleanup_path)
    completion = _load(completion_path)
    source = source_path.read_bytes()
    source_digest = digest(source)
    grade_digest = digest(grade_path.read_bytes())
    outcome_digest = digest(outcome_path.read_bytes())
    retention_digest = digest(retention_path.read_bytes())
    cleanup_digest = digest(cleanup_path.read_bytes())
    runtime_digest = digest(runtime_path.read_bytes())
    completion_digest = digest(completion_path.read_bytes())
    if (
        previous.get("source_digest") != source_digest
        or previous.get("grade_digest") != grade_digest
        or previous.get("outcome_digest") != outcome_digest
        or previous.get("retention_digest") != retention_digest
        or previous.get("cleanup_digest") != cleanup_digest
        or previous.get("runtime_digest") != runtime_digest
        or previous.get("completion_digest") != completion_digest
    ):
        raise ValueError("medium001 predecessor artifact binding mismatch")
    expected_tests_for_prior = expected_tests(stage - 1)
    verifier = _completion_verifier(grade)
    if (
        runtime.get("run_dir") != str(prior)
        or runtime.get("medium_stage") != stage - 1
        or runtime.get("stage_id") != f"stage-{stage - 1}"
        or runtime.get("medium_marker") != prior_marker
        or outcome.get("outcome") != "completed"
        or outcome.get("agent_exit_status") != "Submitted"
        or outcome.get("stage_identity") != prior_marker.get("stage_identity")
        or outcome.get("cleanup_status") != "owned-container-absence-verified"
        or outcome.get("owned_network_status") != "absence-verified"
        or outcome.get("cleanup_status") != cleanup.get("status")
        or outcome.get("owned_network_status") != cleanup.get("owned_network_status")
        or cleanup.get("owner") != runtime.get("container_owner")
        or cleanup.get("status") != "owned-container-absence-verified"
        or cleanup.get("owned_network_status") != "absence-verified"
        or outcome.get("accounting", {}).get("accounting_status") != "reported"
        or type(outcome.get("provider_requests")) is not int
        or outcome["provider_requests"] < 2
        or retention.get("source_status") != "retained-not-executed"
        or not isinstance(verifier, dict)
        or grade.get("status") != "passed"
        or grade.get("returncode") != 0
        or grade.get("test_names") != expected_tests_for_prior
        or grade.get("expected_tests") != expected_tests_for_prior
        or grade.get("discovered") != len(expected_tests_for_prior)
        or grade.get("tests_run") != len(expected_tests_for_prior)
        or grade.get("failures") != 0
        or grade.get("errors") != 0
        or type(grade.get("skipped")) is not int
        or grade.get("skipped") != 0
        or grade.get("failure_events") != []
        or grade.get("owned_cleanup_confirmed") is not True
        or not isinstance(grade.get("verifier_identity"), str)
        or not grade["verifier_identity"].startswith("sha256:")
        or completion.get("schema") != "medium001-stage-completion-v1"
        or completion.get("scope") != SCOPE
        or completion.get("binding") != _binding(value)
        or completion.get("task_id") != TASK
        or completion.get("contract_id") != CONTRACT_ID
        or completion.get("stage") != stage - 1
        or completion.get("stage_identity") != prior_marker.get("stage_identity")
        or completion.get("run_dir") != str(prior)
        or completion.get("source_digest") != source_digest
        or completion.get("grade_digest") != grade_digest
        or completion.get("outcome_digest") != outcome_digest
        or completion.get("retention_digest") != retention_digest
        or completion.get("cleanup_digest") != cleanup_digest
        or completion.get("runtime_digest") != runtime_digest
        or completion.get("stage_marker_digest")
        != digest(prior_marker_path.read_bytes())
        or completion.get("verifier") != verifier
    ):
        raise ValueError("independently passed immutable predecessor required")
    return prior_marker, source


def reserve_stage(
    repository: Path,
    value: dict[str, Any],
    permanent: Path,
    stage: int,
    *,
    recovery_id: str | None = None,
) -> dict[str, Any]:
    """Consume one immutable stage marker and verify its predecessor evidence."""
    _stage(stage)
    lifecycle = fixture(repository, value)
    effort = value["limits"]["reasoning_effort"]
    cell = _cell_path(permanent, effort, recovery_id=recovery_id)
    _private(cell, directory=True)
    approval = cell / "cell.json"
    _private(approval)
    expected_binding = _binding(value)
    if recovery_id is not None:
        recovery_path = permanent / "recovery.json"
        _private(recovery_path)
        expected_binding = _load(recovery_path)["original_binding"]
    expected_approval = {
        "scope": SCOPE,
        "binding": expected_binding,
        "non_resumable": True,
    }
    if _load(approval) != expected_approval:
        raise ValueError("medium001 cell reservation mismatch")
    if _is_revoked(permanent, effort):
        raise ValueError("medium001 revoked")
    marker: dict[str, Any] = {
        "scope": SCOPE,
        "binding": _binding(value),
        "non_resumable": True,
        "evidence": str(run_directory(value, stage, recovery_id=recovery_id)),
        "stage": stage,
        "stage_identity": lifecycle["stages"][stage - 1]["id"],
        "lifecycle_identity": lifecycle["lifecycle"]["id"],
        "conversation_mode": "fresh-context-with-retained-source",
        "container_owner": secrets.token_hex(16),
        "contract_id": CONTRACT_ID,
    }
    if stage > 1:
        prior = run_directory(value, stage - 1, recovery_id=recovery_id)
        prior_marker_path = _marker_path(
            permanent, effort, stage - 1, recovery_id=recovery_id
        )
        completion_path = _completion_path(prior)
        runtime_path = prior / "runtime.json"
        outcome_path = prior / "outcome.json"
        grade_path = prior / "grade.json"
        retention_path = prior / "artifacts/retention.json"
        cleanup_path = prior / "cleanup.json"
        source_path = prior / "artifacts/final-source"
        for path in (
            prior_marker_path,
            completion_path,
            runtime_path,
            outcome_path,
            grade_path,
            retention_path,
            cleanup_path,
            source_path,
        ):
            _private(path)
        previous = {
            "run_dir": str(prior),
            "source_digest": digest(source_path.read_bytes()),
            "stage": stage - 1,
            "stage_identity": _load(prior_marker_path)["stage_identity"],
            "marker_digest": digest(prior_marker_path.read_bytes()),
            "grade_digest": digest(grade_path.read_bytes()),
            "outcome_digest": digest(outcome_path.read_bytes()),
            "retention_digest": digest(retention_path.read_bytes()),
            "cleanup_digest": digest(cleanup_path.read_bytes()),
            "runtime_digest": digest(runtime_path.read_bytes()),
            "completion_digest": digest(completion_path.read_bytes()),
        }
        if recovery_id is not None:
            previous["recovery_id"] = recovery_id
        _trusted_predecessor(
            repository,
            value,
            permanent,
            stage,
            previous,
            recovery_id=recovery_id,
        )
        marker["previous"] = previous
    if recovery_id is not None:
        recovery_path = permanent / "recovery.json"
        _private(recovery_path)
        recovery = _load(recovery_path)
        marker.update(
            recovery_id=recovery_id,
            original_binding=recovery["original_binding"],
            recovery_marker_digest=digest(recovery_path.read_bytes()),
        )
    _exclusive_json(
        _marker_path(permanent, effort, stage, recovery_id=recovery_id), marker
    )
    return marker


def runtime_fields(
    value: dict[str, Any],
    permanent: Path,
    stage: int,
    marker: dict[str, Any],
    *,
    recovery_id: str | None = None,
) -> dict[str, Any]:
    _stage(stage)
    limits = value["limits"]
    marker_path = _marker_path(
        permanent, limits["reasoning_effort"], stage, recovery_id=recovery_id
    )
    fields = {
        "run_id": run_directory(value, stage).name,
        "reasoning": limits["reasoning_effort"],
        "step_limit": 9,
        "max_wall_seconds": limits["wall_seconds"],
        "max_cost_usd": 5.0,
        "max_output_tokens_per_request": limits["max_output_tokens_per_request"],
        "stage_id": f"stage-{stage}",
        "medium_stage": stage,
        "medium_marker": marker,
        "medium_marker_digest": digest(marker_path.read_bytes()),
        "permanent_state": str(permanent),
        "container_owner": marker["container_owner"],
        "operator_scope": SCOPE,
        "contract_id": CONTRACT_ID,
        "command_timeout_seconds": limits["command_timeout_seconds"],
        "verifier_timeout_seconds": limits["verifier_timeout_seconds"],
        "cleanup_timeout_seconds": limits["cleanup_timeout_seconds"],
    }
    if recovery_id is not None:
        recovery = _load(permanent / "recovery.json")
        fields.update(
            recovery_id=recovery_id,
            run_id=run_directory(value, stage, recovery_id=recovery_id).name,
            recovery_receipt=recovery["receipt_path"],
            recovery_permanent_state=recovery["permanent_state"],
        )
    return fields


def validate_binding(
    runtime: Mapping[str, Any],
    permanent: Path,
    *,
    allow_historical_stage: bool = False,
    enforce_deadline: bool = True,
) -> None:
    from codequalitybench.pilot.local_operator import _load as load

    value = runtime["operator_input"]
    stage_value = runtime.get("medium_stage")
    if type(stage_value) is not int:
        raise ValueError("medium001 stage is missing")
    stage = stage_value
    _stage(stage)
    effort = value["limits"]["reasoning_effort"]
    recovery_id = runtime.get("recovery_id")
    if recovery_id is not None and recovery_id != RECOVERY_ID:
        raise ValueError("medium001 recovery identity mismatch")
    _private(permanent, directory=True)
    cell = _cell_path(permanent, effort, recovery_id=recovery_id)
    _private(cell, directory=True)
    approval = cell / "cell.json"
    _private(approval)
    expected_binding = _binding(value)
    recovery: dict[str, Any] | None = None
    if recovery_id is not None:
        recovery_path = cell / "recovery.json"
        _private(recovery_path)
        recovery_permanent = runtime.get("recovery_permanent_state")
        recovery_receipt = runtime.get("recovery_receipt")
        recovery = _validate_recovery_binding(
            value,
            permanent,
            state_root_path=(
                Path(recovery_permanent)
                if isinstance(recovery_permanent, str)
                else None
            ),
            receipt_path=(
                Path(recovery_receipt) if isinstance(recovery_receipt, str) else None
            ),
            enforce_deadline=enforce_deadline
            and not allow_historical_stage
            and stage == 1,
        )
        recovery_binding = recovery.get("original_binding")
        if not isinstance(recovery_binding, str):
            raise ValueError("medium001 recovery binding missing")
        expected_binding = recovery_binding
    if load(approval) != {
        "scope": SCOPE,
        "binding": expected_binding,
        "non_resumable": True,
    }:
        raise ValueError("medium001 cell binding mismatch")
    marker_path = _marker_path(permanent, effort, stage, recovery_id=recovery_id)
    _private(marker_path)
    marker = load(marker_path)
    if (
        marker != runtime.get("medium_marker")
        or digest(marker_path.read_bytes()) != runtime.get("medium_marker_digest")
        or marker.get("scope") != SCOPE
        or marker.get("binding") != _binding(value)
        or marker.get("evidence") != runtime.get("run_dir")
        or marker.get("stage") != stage
        or marker.get("container_owner") != runtime.get("container_owner")
        or marker.get("contract_id") != CONTRACT_ID
        or marker.get("non_resumable") is not True
        or marker.get("recovery_id") != recovery_id
        or (
            recovery_id is not None
            and marker.get("original_binding") != expected_binding
        )
        or (
            recovery is not None
            and marker.get("recovery_marker_digest")
            != digest((permanent / "recovery.json").read_bytes())
        )
    ):
        raise ValueError("medium001 permanent runtime binding mismatch")
    if recovery is not None and (
        runtime.get("max_wall_seconds") != recovery.get("max_wall_seconds")
        or (
            stage == 1
            and runtime.get("protected_origin") != recovery.get("protected_origin")
        )
    ):
        raise ValueError("medium001 recovery runtime clock mismatch")
    if not allow_historical_stage:
        for later in range(stage + 1, 4):
            later_path = _marker_path(permanent, effort, later, recovery_id=recovery_id)
            if later_path.exists():
                raise ValueError("medium001 stage is no longer current")
    if stage > 1:
        previous = _marker_path(permanent, effort, stage - 1, recovery_id=recovery_id)
        _private(previous)
        if marker.get("previous", {}).get("marker_digest") != digest(
            previous.read_bytes()
        ):
            raise ValueError("medium001 predecessor changed")


def validate_runtime(
    runtime: Mapping[str, Any],
    *,
    allow_historical_stage: bool = False,
    enforce_deadline: bool = True,
) -> None:
    value = runtime["operator_input"]
    stage_value = runtime.get("medium_stage")
    if type(stage_value) is not int:
        raise ValueError("medium001 stage is missing")
    stage = stage_value
    _stage(stage)
    limits = value["limits"]
    expected = {
        "model": "gpt-5.6-luna",
        "reasoning": limits["reasoning_effort"],
        "attempt": 1,
        "step_limit": 9,
        "max_wall_seconds": limits["wall_seconds"],
        "max_cost_usd": 5.0,
        "max_output_tokens_per_request": limits["max_output_tokens_per_request"],
        "provider_mode": "oauth",
        "stage_id": f"stage-{stage}",
        "lifecycle_complete": False,
        "verification_disabled": True,
        "run_id": run_directory(
            value, stage, recovery_id=runtime.get("recovery_id")
        ).name,
        "run_dir": str(
            run_directory(value, stage, recovery_id=runtime.get("recovery_id"))
        ),
        "manifest_digest": _binding(value),
        "readiness_digest": _binding(value),
        "operator_scope": SCOPE,
        "contract_id": CONTRACT_ID,
        "command_timeout_seconds": limits["command_timeout_seconds"],
        "verifier_timeout_seconds": limits["verifier_timeout_seconds"],
        "cleanup_timeout_seconds": limits["cleanup_timeout_seconds"],
    }
    if any(
        type(runtime.get(key)) is not type(wanted) or runtime.get(key) != wanted
        for key, wanted in expected.items()
    ):
        raise ValueError("medium001 runtime scope mismatch")
    if any(
        key in runtime
        for key in (
            "future_stage",
            "future_marker_digest",
            "prior_run_dir",
            "prior_source_digest",
        )
    ):
        raise ValueError("legacy continuation metadata on medium001 runtime")
    owner = runtime.get("container_owner")
    if not isinstance(owner, str) or re.fullmatch(r"[0-9a-f]{32}", owner) is None:
        raise ValueError("medium001 ownership missing")
    permanent = runtime.get("permanent_state")
    if not isinstance(permanent, str) or not Path(permanent).is_absolute():
        raise ValueError("medium001 permanent state missing")
    recovery_id = runtime.get("recovery_id")
    if recovery_id is not None and recovery_id != RECOVERY_ID:
        raise ValueError("medium001 recovery identity mismatch")
    validate_binding(
        runtime,
        Path(permanent),
        allow_historical_stage=allow_historical_stage,
        enforce_deadline=enforce_deadline,
    )


def _producer_instruction(lifecycle: Mapping[str, Any], stage: int) -> bytes:
    item = lifecycle["stages"][stage - 1]
    checks = ", ".join(expected_tests(stage))
    return (
        "You are in a fresh context. Implement only the disclosed medium001 stage.\n"
        f"Task: {item['instruction']}\n"
        f"Required cumulative checks: {checks}\n"
        "Do not inspect host files, reference material, or undisclosed test inputs.\n"
        "The scheduler must be deterministic and must not execute jobs, spawn processes, use network, or use randomness.\n"
        f"Local contract: {CONTRACT_ID}\n"
    ).encode()


def materialize(
    repository: Path,
    destination: Path,
    *,
    stage: int,
    previous: Mapping[str, Any] | None,
    value: Mapping[str, Any] | None = None,
) -> Path:
    """Materialize the visible task and exact source predecessor for one stage."""
    _stage(stage)
    if (stage > 1) != (previous is not None):
        raise ValueError("medium001 predecessor source required only for continuation")
    source = _task_dir(repository)
    recovery_id = previous.get("recovery_id") if isinstance(previous, Mapping) else None
    if stage > 1:
        if value is None or not isinstance(previous, Mapping):
            raise ValueError("medium001 trusted predecessor required")
        permanent = state_root_for(value)
        _old, raw = _trusted_predecessor(
            repository,
            value,
            permanent,
            stage,
            previous,
            destination=destination,
            recovery_id=recovery_id,
        )
        lifecycle = fixture(repository, value)
    else:
        lifecycle = fixture(
            repository,
            value
            or {
                "task_manifest_digest": digest((source / "manifest.json").read_bytes())
            },
        )
        raw = (source / "visible/repository/scheduler.ts").read_bytes()
    destination.mkdir(mode=0o700)
    environment = destination / "environment"
    (environment / "repository").mkdir(parents=True, mode=0o700)
    (environment / "repository/scheduler.ts").write_bytes(raw)
    tests = destination / "tests"
    tests.mkdir(mode=0o700)
    (destination / "instruction.md").write_bytes(
        _producer_instruction(lifecycle, stage)
    )
    image = "node:22-slim@sha256:dd9d21971ec4395903fa6143c2b9267d048ae01ca6d3ea96f16cb30df6187d94"
    (destination / "environment" / "Dockerfile").write_text(
        f"FROM {image}\nWORKDIR /app\nCOPY repository/ /app/\n"
        'RUN cp -a /app /opt/pristine\nCMD ["sleep", "infinity"]\n'
    )
    (destination / "tests" / "Dockerfile").write_text(
        f"FROM {image}\nWORKDIR /app\nCOPY test.sh /tests/test.sh\n"
        'RUN chmod 0555 /tests/test.sh\nCMD ["sleep", "infinity"]\n'
    )
    test_script = destination / "tests" / "test.sh"
    test_script.write_text("#!/bin/sh\nset -eu\nexit 0\n")
    test_script.chmod(0o755)
    (destination / "task.toml").write_text(
        f'''schema_version = "1.3"

[task]
name = "factoryflowbench/{TASK}"
description = "Private experimental initial-stage fixture, not corpus acceptance."
authors = [{{ name = "FactoryFlowBench" }}]
keywords = ["private-pilot-v1", "medium001"]

[metadata]
task_id = "{TASK}"
stage_id = "stage-{stage}"
lifecycle_complete = false
contract_id = "{CONTRACT_ID}"

[agent]
network_mode = "no-network"
timeout_sec = {float(DEFAULT_STAGE_WALL_SECONDS)}

[environment]
build_timeout_sec = 300.0
os = "linux"
cpus = 1
memory_mb = 1024
storage_mb = 2048
gpus = 0
mcp_servers = []

[verifier]
network_mode = "no-network"
environment_mode = "separate"
timeout_sec = 300.0

[verifier.environment]
build_timeout_sec = 300.0
cpus = 1
memory_mb = 1024
storage_mb = 2048

[[verifier.collect]]
command = "mkdir -p /logs/artifacts && cp /app/scheduler.ts /logs/artifacts/final-source"
timeout_sec = 30.0
'''
    )
    return destination


def verifier_script(stage: int) -> str:
    """Return independent cumulative Node assertions for the retained source."""
    _stage(stage)
    names = expected_tests(stage)
    script = r"""import assert from "node:assert/strict";
import { schedule, replan, ScheduleError } from "/inputs/scheduler.ts";

const tests = new Map();
const expectError = (fn, code) => {
  assert.throws(fn, (error) => error instanceof ScheduleError && error.code === code);
};
const chain = (size) => Array.from({length: size}, (_, index) => ({
  id: `t${index}`,
  dependsOn: index === 0 ? [] : [`t${index - 1}`],
}));

tests.set("topological-order", () => {
  const tasks = [
    {id: "d", dependsOn: ["b", "c"]},
    {id: "c", dependsOn: ["a"]},
    {id: "b", dependsOn: ["a"]},
    {id: "a", dependsOn: []},
  ];
  assert.deepEqual(schedule(tasks), [["a"], ["b", "c"], ["d"]]);
});

tests.set("canonical-diagnostics", () => {
  expectError(() => schedule([{id: "a"}, {id: "a"}]), "duplicate_task");
  expectError(() => schedule([{id: "a", dependsOn: ["missing"]}]), "missing_dependency");
  expectError(() => schedule([{id: "a", dependsOn: ["b"]}, {id: "b", dependsOn: ["a"]}]), "cycle");
});

tests.set("permutation-invariance", () => {
  const tasks = [
    {id: "c", dependsOn: ["a"]},
    {id: "a", dependsOn: []},
    {id: "b", dependsOn: ["a"]},
  ];
  assert.deepEqual(schedule(tasks), schedule([...tasks].reverse()));
});

tests.set("fixed-seed-generated-dags", () => {
  for (let size = 1; size <= 12; size += 1) {
    const tasks = chain(size);
    assert.deepEqual(schedule([...tasks].reverse()), tasks.map((task) => [task.id]));
  }
});

if (__STAGE__ >= 2) {
  tests.set("resource-capacity", () => {
    const tasks = [
      {id: "cpu-a", resource: "cpu"},
      {id: "cpu-b", resource: "cpu"},
      {id: "io-a", resource: "io"},
    ];
    assert.deepEqual(schedule(tasks, {cpu: 1, io: 1}), [["cpu-a", "io-a"], ["cpu-b"]]);
  });
  tests.set("invalid-capacity", () => {
    expectError(() => schedule([{id: "a"}], {cpu: 0}), "invalid_capacity");
    expectError(() => schedule([{id: "a"}], {cpu: 1.5}), "invalid_capacity");
  });
  tests.set("prior-behavior-regression", () => {
    assert.deepEqual(schedule([{id: "b", dependsOn: ["a"]}, {id: "a"}]), [["a"], ["b"]]);
  });
}

if (__STAGE__ >= 3) {
  tests.set("incremental-replan", () => {
    const tasks = [
      {id: "a"},
      {id: "b", dependsOn: ["a"]},
      {id: "c", dependsOn: ["b"]},
    ];
    assert.deepEqual(replan(tasks, ["a"]), [["b"], ["c"]]);
  });
  tests.set("unknown-completed", () => {
    expectError(() => replan([{id: "a"}], ["missing"]), "unknown_completed_task");
  });
}

const expected = __NAMES__;
const failures = [];
for (const name of expected) {
  try { tests.get(name)(); } catch (error) { failures.push({name, message: String(error)}); }
}
console.log(JSON.stringify({
  test_names: expected,
  discovered: expected.length,
  tests_run: expected.length,
  failures: failures.length,
  errors: 0,
  skipped: 0,
  failure_events: failures,
}));
process.exitCode = failures.length === 0 ? 0 : 1;
"""
    return script.replace("__STAGE__", str(stage)).replace(
        "__NAMES__", json.dumps(names)
    )


def parse_grade(output: bytes, returncode: int, stage: int) -> dict[str, Any]:
    from codequalitybench.pilot.local_grading import parse_dag_verifier_result

    return parse_dag_verifier_result(output, returncode, names=expected_tests(stage))


def _producer_provenance(
    run_dir: Path, runtime: Mapping[str, Any], stage: int
) -> dict[str, str]:
    outcome_path = run_dir / "outcome.json"
    retention_path = run_dir / "artifacts/retention.json"
    cleanup_path = run_dir / "cleanup.json"
    source_path = run_dir / "artifacts/final-source"
    for path in (outcome_path, retention_path, cleanup_path, source_path):
        _private(path)
    outcome = _load(outcome_path)
    retention = _load(retention_path)
    cleanup = _load(cleanup_path)
    accounting = outcome.get("accounting")
    marker = runtime.get("medium_marker")
    if not isinstance(accounting, Mapping) or not isinstance(marker, Mapping):
        raise TypeError("medium001 producer provenance missing")
    if (
        outcome.get("outcome") != "completed"
        or outcome.get("agent_exit_status") != "Submitted"
        or outcome.get("stage_identity") != marker.get("stage_identity")
        or outcome.get("stage_id") != f"stage-{stage}"
        or outcome.get("cleanup_status") != "owned-container-absence-verified"
        or outcome.get("owned_network_status") != "absence-verified"
        or outcome.get("cleanup_status") != cleanup.get("status")
        or outcome.get("owned_network_status") != cleanup.get("owned_network_status")
        or cleanup.get("owner") != runtime.get("container_owner")
        or accounting.get("accounting_status") != "reported"
        or type(outcome.get("provider_requests")) is not int
        or outcome["provider_requests"] < 2
        or cleanup.get("status") != "owned-container-absence-verified"
        or cleanup.get("owned_network_status") != "absence-verified"
        or retention.get("source_status") != "retained-not-executed"
    ):
        raise ValueError("medium001 completed retained producer required")
    return {
        "source_digest": digest(source_path.read_bytes()),
        "outcome_digest": digest(outcome_path.read_bytes()),
        "retention_digest": digest(retention_path.read_bytes()),
        "runtime_digest": digest((run_dir / "runtime.json").read_bytes()),
        "cleanup_digest": digest(cleanup_path.read_bytes()),
    }


def grade(
    repository: Path,
    run_dir: Path,
    stage: int,
    *,
    output_path: Path | None = None,
    regrade: bool = False,
) -> dict[str, Any]:
    from codequalitybench.pilot.local_grading import verify_files

    _stage(stage)
    runtime = _load(run_dir / "runtime.json")
    validate_operator_input(
        runtime["operator_input"], policy=(repository / "docs/safety.md").read_bytes()
    )
    if regrade and output_path is None:
        raise ValueError("regrade requires a new output path")
    validate_runtime(
        runtime,
        allow_historical_stage=regrade,
        enforce_deadline=False,
    )
    fixture(repository, runtime["operator_input"])
    if runtime.get("medium_stage") != stage or runtime.get("run_dir") != str(run_dir):
        raise ValueError("medium001 grade stage mismatch")
    provenance = _producer_provenance(run_dir, runtime, stage)
    source = run_dir / "artifacts/final-source"
    _private(source)
    raw = source.read_bytes()
    if not raw or len(raw) > 1_048_576:
        raise ValueError("medium001 source missing or oversized")
    source_digest = provenance["source_digest"]
    outcome_path = run_dir / "outcome.json"
    outcome_digest = provenance["outcome_digest"]
    retention_path = run_dir / "artifacts/retention.json"
    cleanup_path = run_dir / "cleanup.json"
    runtime_path = run_dir / "runtime.json"
    marker_path = _marker_path(
        Path(runtime["permanent_state"]),
        runtime["operator_input"]["limits"]["reasoning_effort"],
        stage,
        recovery_id=runtime.get("recovery_id"),
    )
    _private(marker_path)
    marker_digest = digest(marker_path.read_bytes())
    retention_digest = provenance["retention_digest"]
    runtime_digest = provenance["runtime_digest"]
    cleanup_digest = provenance["cleanup_digest"]
    script = verifier_script(stage)
    try:
        result = verify_files(
            source=raw,
            source_name=SOURCE_NAME,
            tests={},
            script=script,
            names=expected_tests(stage),
            root=run_dir,
            verifier_timeout_seconds=runtime["verifier_timeout_seconds"],
            cleanup_timeout_seconds=runtime["cleanup_timeout_seconds"],
        )
    finally:
        _private(source)
        if digest(source.read_bytes()) != source_digest:
            raise ValueError("medium001 source changed during verification")
        _private(outcome_path)
        if digest(outcome_path.read_bytes()) != outcome_digest:
            raise ValueError("medium001 outcome changed during verification")
        for path, expected, label in (
            (retention_path, retention_digest, "retention"),
            (runtime_path, runtime_digest, "runtime"),
            (cleanup_path, cleanup_digest, "cleanup"),
            (marker_path, marker_digest, "stage marker"),
        ):
            _private(path)
            if digest(path.read_bytes()) != expected:
                raise ValueError(f"medium001 {label} changed during verification")
    result.update(
        source_digest=source_digest,
        stage_identity=runtime["medium_marker"]["stage_identity"],
        outcome_digest=outcome_digest,
        experimental=True,
        task_id=TASK,
        contract_id=CONTRACT_ID,
        limitations=copy.deepcopy(LIMITATIONS),
        verifier_id="medium001-dag-verifier-v1",
        verifier_digest=digest(script.encode()),
    )
    destination = output_path or run_dir / "grade.json"
    _private(destination.parent, directory=True)
    _exclusive_json(destination, result)
    verifier = _completion_verifier(result)
    if not regrade and destination == run_dir / "grade.json" and verifier is not None:
        _exclusive_json(
            _completion_path(run_dir),
            {
                "schema": "medium001-stage-completion-v1",
                "scope": SCOPE,
                "binding": _binding(runtime["operator_input"]),
                "task_id": TASK,
                "contract_id": CONTRACT_ID,
                "stage": stage,
                "stage_identity": runtime["medium_marker"]["stage_identity"],
                "run_dir": str(run_dir),
                "source_digest": source_digest,
                "grade_digest": digest((run_dir / "grade.json").read_bytes()),
                "outcome_digest": outcome_digest,
                "retention_digest": retention_digest,
                "cleanup_digest": cleanup_digest,
                "runtime_digest": runtime_digest,
                "stage_marker_digest": marker_digest,
                "verifier": verifier,
            },
        )
    return result


def _pair_record(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "scope": SCOPE,
        "binding": _binding(value),
        "contract_id": CONTRACT_ID,
        "efforts": [value["limits"]["reasoning_effort"]],
        "admission_kind": "exactly-one-medium001-stage-lifecycle",
    }


def _execute_reserved_cell(
    repository: Path,
    input_path: Path,
    auth_file: Path,
    runtime: Any,
    value: dict[str, Any],
    evidence: Path,
    permanent: Path,
    *,
    recovery_id: str | None = None,
    protected_origin: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    from codequalitybench.pilot.local_operator import _exclusive_json, _load, execute

    effort = value["limits"]["reasoning_effort"]
    pair = permanent / "pair.json"
    cell = _cell_path(permanent, effort, recovery_id=recovery_id)
    cell_record_path = cell / "cell.json"
    if recovery_id is not None:
        recovery_path = permanent / "recovery.json"
        _private(recovery_path)
        recovery = _load(recovery_path)
        _private(cell_record_path)
        _private(pair)
        if (
            recovery.get("recovery_id") != recovery_id
            or _load(cell_record_path).get("binding")
            != recovery.get("original_binding")
            or _load(pair).get("binding") != recovery.get("original_binding")
        ):
            raise ValueError("medium001 recovery controls mismatch")
    elif cell_record_path.exists() or cell_record_path.is_symlink():
        _private(cell_record_path)
        raise FileExistsError("medium001 effort cell already reserved")
    elif pair.exists():
        _private(pair)
        if _load(pair) != _pair_record(value):
            raise ValueError("medium001 pair controls mismatch")
    else:
        _exclusive_json(pair, _pair_record(value))
    if cell == permanent:
        _private(cell, directory=True)
    else:
        cell.mkdir(mode=0o700, exist_ok=False)
        _private(cell, directory=True)
    if recovery_id is None:
        cell_record = {
            "scope": SCOPE,
            "binding": _binding(value),
            "non_resumable": True,
        }
        _exclusive_json(cell / "cell.json", cell_record)
    summary: dict[str, Any] = {
        "scope": SCOPE,
        "task_id": TASK,
        "contract_id": CONTRACT_ID,
        "effort": effort,
        "experimental": True,
        "limitations": copy.deepcopy(LIMITATIONS),
        "outcome": "failed",
        "lifecycle_complete": False,
        "stages": [{"stage": number, "status": "not-reached"} for number in (1, 2, 3)],
    }
    if recovery_id is not None:
        summary["recovery_id"] = recovery_id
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
                recovery_id=recovery_id,
                protected_origin=protected_origin if stage == 1 else None,
                clock=clock,
            )
            observation["producer_outcome"] = result.get("outcome")
            if (
                result.get("outcome") != "completed"
                or result.get("agent_exit_status") != "Submitted"
                or result.get("cleanup_status") != "owned-container-absence-verified"
                or result.get("owned_network_status") != "absence-verified"
                or result.get("accounting", {}).get("accounting_status") != "reported"
                or type(result.get("provider_requests")) is not int
                or result["provider_requests"] < 2
            ):
                break
            verification = grade(
                repository,
                run_directory(value, stage, recovery_id=recovery_id),
                stage,
            )
            observation["grade_status"] = verification["status"]
            if verification.get("status") != "passed":
                break
            observation["status"] = "completed"
        else:
            summary.update(outcome="completed", lifecycle_complete=True)
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001
        summary["error_type"] = type(error).__name__
    finally:
        _exclusive_json(evidence / "medium001-cell.json", summary)
    return summary


def execute_cell(
    *,
    repository: Path,
    input_path: Path,
    auth_file: Path,
    runtime: Any = None,
    recovery_receipt: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute all three stages through local_operator's injected process seam."""
    from codequalitybench.pilot.local_operator import _load, _private, _revision

    repository = repository.resolve()
    _private(input_path)
    value = _load(input_path)
    validate_operator_input(value, policy=(repository / "docs/safety.md").read_bytes())
    if (
        not is_dag(value)
        or value["owner_uid"] != os.getuid()
        or value["revision"] != _revision(repository)
    ):
        raise ValueError("medium001 owner, scope or clean revision mismatch")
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
        raise ValueError("medium001 external evidence binding mismatch")
    from codequalitybench.pilot.broker import validate_unix_socket_path

    for stage in (1, 2, 3):
        validate_unix_socket_path(
            run_directory(
                value, stage, recovery_id=RECOVERY_ID if recovery_receipt else None
            )
            / "ipc"
            / "broker.sock"
        )
    _validate_auth_metadata(
        auth_file, repository, evidence, permanent, required=runtime is None
    )
    effort = value["limits"]["reasoning_effort"]
    if _is_revoked(permanent, effort):
        raise ValueError("medium001 revoked")
    if _legacy_state_has_reservation():
        raise ValueError("medium001 legacy state reservation exists")
    _prepare_state_dirs(permanent)
    lock_fd = os.open(
        permanent / "controller.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(lock_fd, "r+") as lock:
        _private(permanent / "controller.lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        recovery = (
            _reserve_recovery(
                repository,
                input_path,
                value,
                recovery_receipt,
                permanent,
                clock=clock,
            )
            if recovery_receipt is not None
            else None
        )
        return _execute_reserved_cell(
            repository,
            input_path,
            auth_file,
            runtime,
            value,
            evidence,
            permanent,
            recovery_id=recovery["recovery_id"] if recovery else None,
            protected_origin=recovery["protected_origin"] if recovery else None,
            clock=clock,
        )
