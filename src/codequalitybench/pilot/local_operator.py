"""Private, singular local operator. Not imported or exposed by the public CLI.

All external effects are in LocalRuntime and broker_main. Tests substitute the
process/transport boundary only, never an activation flag or legacy receipt.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import re
import secrets
import shlex
import signal
import socket
import stat
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from codequalitybench.pilot.broker import (
    BrokerClient,
    BrokerServer,
    ProviderAccountingIncomplete,
    ProviderDiagnosticFailure,
    peer_credentials,
    validate_unix_socket_path,
)
from codequalitybench.pilot.local_luna_contract import (
    OPERATOR_VERSION,
    SCOPE,
    SIMPLE001_TASK,
    SIMPLE002_TASK,
    SIMPLE002_THREE_EFFORTS,
    SIMPLE002_THREE_EFFORTS_CONTRACT_ID,
    SIMPLE002_THREE_EFFORTS_SCOPE,
    LocalLunaAccounting,
    LocalLunaStop,
    digest,
    is_dag,
    is_medium,
    is_simple002_three_effort,
    is_v3_medium,
    pricing_for_limits,
    run_name_for_task,
    simple002_effort_run_name,
    simple002_effort_scope,
    validate_local_runtime,
    validate_operator_input,
)

RUN_NAME = "local-luna-low-0001"
BROKER_SHUTDOWN_TIMEOUT_SECONDS = 5
# Agent command bounds. Runs whose contract names no command limit (public
# bounded-cli-v1 stages) get this default; every command is also capped by the
# remaining stage wall time. The sandbox-side GNU ``timeout`` kills the whole
# process group (Modal's own exec timeout returns but leaves it running).
DEFAULT_COMMAND_TIMEOUT_SECONDS = 600
COMMAND_KILL_AFTER_SECONDS = 5
# Host backstop beyond TERM+KILL, in case the sandbox exec itself is wedged.
COMMAND_RETURN_GRACE_SECONDS = 10
COMMAND_TIMEOUT_RETURN_CODE = 124
# Past the stage deadline the controller terminates the sandbox so a blocked
# exec returns; the host allows this long for that before killing the controller.
STAGE_DEADLINE_WATCHDOG_SECONDS = 30
CONTROLLER_DEADLINE_GRACE_SECONDS = 90
_DEADLINE_REASONS = frozenset({"public-deadline", "local-deadline"})
COMPOSE = """services:
  main:
    network_mode: none
    privileged: false
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    pids_limit: 128
"""


def _private(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    if (
        path.resolve() != path
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
        or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
        or (not directory and info.st_nlink != 1)
    ):
        raise ValueError("private operator path ownership denied")
    for parent in path.parents:
        entry = parent.stat()
        if entry.st_mode & 0o022 and not (
            entry.st_uid == 0 and entry.st_mode & stat.S_ISVTX
        ):
            raise ValueError("writable operator path ancestor denied")


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _exclusive_json(path: Path, value: object) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(value, handle, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    _sync_directory(path.parent)


def _ensure_private_append_file(path: Path) -> None:
    """Atomically reserve an owned append-only file without replacing history."""
    try:
        fd = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
    except FileExistsError:
        pass
    else:
        os.close(fd)
        _sync_directory(path.parent)
    _private(path)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate operator input field")
        result[key] = value
    return result


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_bytes(), object_pairs_hook=_unique)
    if not isinstance(value, dict):
        raise TypeError("operator object required")
    return value


def state_root() -> Path:
    # Deliberately not configurable per invocation. Changing output directories
    # cannot buy another attempt. Never remove this marker during cleanup.
    return Path.home() / ".local" / "state" / "factoryflowbench" / RUN_NAME


def _state_root_for_task(task_id: str) -> Path:
    """Keep simple001's existing state path and isolate simple002 state."""
    base = state_root()
    if task_id == SIMPLE001_TASK:
        return base
    if task_id == SIMPLE002_TASK:
        return base / run_name_for_task(task_id)
    raise ValueError("unsupported local simple task")


def _run_name_for_input(value: Mapping[str, Any]) -> str:
    limits = value["limits"]
    if is_simple002_three_effort(value):
        return simple002_effort_run_name(limits["reasoning_effort"])
    return run_name_for_task(limits["task_id"])


def _state_root_for_input(value: Mapping[str, Any]) -> Path:
    task_id = value["limits"]["task_id"]
    if is_simple002_three_effort(value):
        effort = value["limits"]["reasoning_effort"]
        return state_root() / SIMPLE002_THREE_EFFORTS_CONTRACT_ID / effort
    return _state_root_for_task(task_id)


def validate_attempt_binding(runtime: Mapping[str, Any], permanent: Path) -> None:
    """Select only the permanently reserved input, never resume the original."""
    if is_dag(runtime["operator_input"]):
        from codequalitybench.pilot.local_dag import (
            validate_binding as validate_dag_binding,
        )

        validate_dag_binding(runtime, permanent)
        return
    if is_medium(runtime["operator_input"]):
        from codequalitybench.pilot.local_medium import (
            validate_binding as validate_medium_binding,
        )

        validate_medium_binding(runtime, permanent)
        return
    from codequalitybench.pilot.local_future import FUTURE_NAME, validate_future_binding
    from codequalitybench.pilot.local_iteration import (
        BATCH_NAME,
        validate_iteration_binding,
    )

    if (permanent / FUTURE_NAME).exists() or (permanent / FUTURE_NAME).is_symlink():
        validate_future_binding(runtime, permanent)
        return
    if (permanent / BATCH_NAME).exists() or (permanent / BATCH_NAME).is_symlink():
        validate_iteration_binding(runtime, permanent)
        return
    if (permanent / "REVOKED").exists():
        raise ValueError("local scope revoked")
    original = permanent / "attempt.json"
    _private(original)
    marker = _load(original)
    recovery = permanent / "recovery.json"
    if recovery.exists():
        _private(recovery)
        marker = _load(recovery)
        if marker.get("recovery_of") != digest(original.read_bytes()):
            raise ValueError("recovery original marker mismatch")
    second = permanent / "second-attempt.json"
    if second.exists() or second.is_symlink():
        _private(second)
        marker = _load(second)
        if (
            marker.get("original_attempt_of") != digest(original.read_bytes())
            or marker.get("second_attempt_of") != digest(recovery.read_bytes())
            or type(marker.get("attempt_ordinal")) is not int
            or marker["attempt_ordinal"] != 2
        ):
            raise ValueError("second attempt predecessor mismatch")
    if (
        marker.get("scope")
        != (
            simple002_effort_scope(
                runtime["operator_input"]["limits"]["reasoning_effort"]
            )
            if is_simple002_three_effort(runtime["operator_input"])
            else SCOPE
        )
        or marker.get("non_resumable") is not True
        or marker.get("binding") != runtime["manifest_digest"]
        or marker.get("evidence") != runtime["run_dir"]
    ):
        raise ValueError("permanent attempt binding mismatch")


def _recovery_marker(
    path: Path, value: dict[str, Any], permanent: Path, policy: Path
) -> dict[str, Any]:
    """Bind trusted operator observations to the exact failed mount-check run.

    The coordinator supplies fresh process/resource observations, not task input
    or a self-authenticating signature. Missing journal alone is never proof.
    Nothing in the original evidence or permanent reservation is rewritten.
    """
    _private(path)
    observation = _load(path)
    original_path = permanent / "attempt.json"
    _private(original_path)
    original = _load(original_path)
    old = Path(original["evidence"])
    _private(old, directory=True)
    input_path = Path(observation["original_input"])
    _private(input_path)
    previous = _load(input_path)
    validate_operator_input(previous, policy=policy.read_bytes())
    binding = digest(json.dumps(value, sort_keys=True).encode())
    observed = observation.get("observed_at_unix")
    if (
        original.get("scope") != SCOPE
        or original.get("non_resumable") is not True
        or observation.get("original_marker_digest")
        != digest(original_path.read_bytes())
        or observation.get("original_input_digest") != digest(input_path.read_bytes())
        or original.get("binding")
        != digest(json.dumps(previous, sort_keys=True).encode())
        or old != Path(previous["evidence_root"]) / RUN_NAME
        or input_path.parent != old.parent
        or Path(value["evidence_root"]).is_relative_to(old.parent)
        or old.parent.is_relative_to(Path(value["evidence_root"]))
        or observation.get("new_input_binding") != binding
        or observation.get("conversation_reference") != value["conversation_reference"]
        or previous["conversation_reference"] == value["conversation_reference"]
        or any(
            previous[key] != value[key]
            for key in previous
            if key not in {"revision", "evidence_root", "conversation_reference"}
        )
        or not isinstance(observed, (int, float))
        or isinstance(observed, bool)
        or not math.isfinite(observed)
        or not 0 <= time.time() - observed <= 300
        or not isinstance(observation.get("observation_reference"), str)
        or not observation["observation_reference"].strip()
        or any(
            observation.get(key) is not True
            for key in (
                "controller_absent",
                "broker_absent",
                "containers_absent",
                "networks_absent",
            )
        )
    ):
        raise ValueError("pre-provider recovery observation mismatch")
    if (permanent / "REVOKED").exists() or any(
        (old / "broker-private" / name).exists()
        or (old / "broker-private" / name).is_symlink()
        for name in (
            "requests.jsonl",
            "local-containment.json",
            "REVOKED",
            "terminal.json",
        )
    ):
        raise ValueError(
            "original dispatch, containment, terminal or revocation evidence"
        )
    trials = list((old / "harbor-jobs").glob("*/*/result.json"))
    if len(trials) != 1:
        raise ValueError("exact original failed trial required")
    trial_name = str(trials[0].relative_to(old))
    names = {
        "runtime.json",
        "outcome.json",
        "cleanup.json",
        "broker-private/dispatch-owner.json",
        "broker-private/agent-outcome.json",
        trial_name,
    }
    hashes = observation.get("original_evidence_digests")
    if not isinstance(hashes, dict) or set(hashes) != names:
        raise ValueError("complete original evidence binding required")
    evidence = {}
    for name in names:
        source = old / name
        # Harbor's controller result is 0644 beneath the private run directory.
        # It must still be an owned, non-writable, non-linked regular file.
        info = source.lstat()
        if (
            source.resolve() != source
            or info.st_uid != os.getuid()
            or info.st_mode & 0o022
            or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or hashes[name] != digest(source.read_bytes())
        ):
            raise ValueError("original evidence identity mismatch")
        evidence[name] = _load(source)
    runtime = evidence["runtime.json"]
    validate_local_runtime(runtime | {"policy_path": str(policy)})
    owner = runtime["container_owner"]
    outcome = evidence["outcome.json"]
    trial = evidence[trial_name]
    exception = trial.get("exception_info") or {}
    if (
        runtime["operator_input"] != previous
        or runtime["manifest_digest"] != original["binding"]
        or runtime["run_dir"] != str(old)
        or observation.get("container_owner") != owner
        or evidence["cleanup.json"].get("owner") != owner
        or evidence["broker-private/dispatch-owner.json"]
        != {"binding": original["binding"], "non_resumable": True}
        or evidence["broker-private/agent-outcome.json"]
        != {"container_owner": owner, "exit_status": "AgentError"}
        or outcome.get("outcome") != "failed"
        or outcome.get("attempt_reserved") is not True
        or outcome.get("scope") != SCOPE
        or outcome.get("revision") != previous["revision"]
        or outcome.get("conversation_reference") != previous["conversation_reference"]
        or outcome.get("agent_exit_status") != "AgentError"
        or outcome.get("provider_requests") != "unknown-until-journal-read"
        or "accounting" in outcome
        or not trial.get("finished_at")
        or exception.get("exception_type") != "ValueError"
        or exception.get("exception_message")
        != "task filesystem or control socket mount denied"
        or any(
            name not in exception.get("exception_traceback", "")
            for name in ("inspect_local_environment", "validate_container_inspect")
        )
        or not isinstance(trial.get("agent_result"), dict)
        or any(item is not None for item in trial["agent_result"].values())
    ):
        raise ValueError("original failure does not prove pre-provider rejection")
    return {
        "scope": SCOPE,
        "binding": binding,
        "evidence": str(Path(value["evidence_root"]) / RUN_NAME),
        "non_resumable": True,
        "recovery_of": digest(original_path.read_bytes()),
        "observation": observation,
        "observation_digest": digest(path.read_bytes()),
    }


def _second_attempt_marker(
    path: Path, value: dict[str, Any], permanent: Path, policy: Path
) -> dict[str, Any]:
    """Admit one renewed attempt after the retained failed recovery preflight.

    Fresh trusted coordinator absence observations, not an unfinished Harbor job
    or missing trial, establish that the old producers have stopped. The fixed
    permanent reservation consumes this additional attempt even if it fails.
    """
    _private(path)
    observation = _load(path)
    original_path = permanent / "attempt.json"
    recovery_path = permanent / "recovery.json"
    _private(original_path)
    _private(recovery_path)
    original = _load(original_path)
    recovery = _load(recovery_path)
    original_digest = digest(original_path.read_bytes())
    recovery_digest = digest(recovery_path.read_bytes())
    prior = Path(recovery["evidence"])
    old = Path(original["evidence"])
    _private(prior, directory=True)
    _private(old, directory=True)
    input_path = Path(observation["prior_input"])
    _private(input_path)
    previous = _load(input_path)
    validate_operator_input(previous, policy=policy.read_bytes())
    binding = digest(json.dumps(value, sort_keys=True).encode())
    observed = observation.get("observed_at_unix")
    if (
        any(
            marker.get("scope") != SCOPE or marker.get("non_resumable") is not True
            for marker in (original, recovery)
        )
        or recovery.get("recovery_of") != original_digest
        or observation.get("original_marker_digest") != original_digest
        or observation.get("recovery_marker_digest") != recovery_digest
        or observation.get("prior_input_digest") != digest(input_path.read_bytes())
        or recovery.get("binding")
        != digest(json.dumps(previous, sort_keys=True).encode())
        or prior != Path(previous["evidence_root"]) / RUN_NAME
        or input_path.parent != prior.parent
        or any(
            Path(value["evidence_root"]).is_relative_to(root.parent)
            or root.parent.is_relative_to(Path(value["evidence_root"]))
            for root in (old, prior)
        )
        or observation.get("new_input_binding") != binding
        or observation.get("conversation_reference") != value["conversation_reference"]
        or previous["conversation_reference"] == value["conversation_reference"]
        or any(
            previous[key] != value[key]
            for key in previous
            if key not in {"revision", "evidence_root", "conversation_reference"}
        )
        or type(observation.get("additional_attempts")) is not int
        or observation["additional_attempts"] != 1
        or not isinstance(observed, (int, float))
        or isinstance(observed, bool)
        or not math.isfinite(observed)
        or not 0 <= time.time() - observed <= 300
        or not isinstance(observation.get("observation_reference"), str)
        or not observation["observation_reference"].strip()
        or any(
            observation.get(key) is not True
            for key in (
                "controller_absent",
                "broker_absent",
                "containers_absent",
                "networks_absent",
            )
        )
    ):
        raise ValueError("second attempt observation mismatch")
    if any(
        revoked.exists() or revoked.is_symlink()
        for revoked in (
            permanent / "REVOKED",
            old / "broker-private/REVOKED",
            prior / "broker-private/REVOKED",
        )
    ):
        raise ValueError("prior or global scope revoked")
    names = {
        "runtime.json",
        "outcome.json",
        "cleanup.json",
        "broker-private/dispatch-owner.json",
        "broker-private/agent-outcome.json",
        "broker-private/terminal.json",
        "broker-private/requests.jsonl",
        "harbor-jobs/task/result.json",
    }
    hashes = observation.get("prior_evidence_digests")
    if not isinstance(hashes, dict) or set(hashes) != names:
        raise ValueError("complete prior evidence binding required")
    evidence = {}
    for name in names:
        source = prior / name
        info = source.lstat()
        if (
            source.resolve() != source
            or info.st_uid != os.getuid()
            or info.st_mode & 0o022
            or not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or hashes[name] != digest(source.read_bytes())
        ):
            raise ValueError("prior evidence identity mismatch")
        if name != "broker-private/requests.jsonl":
            evidence[name] = _load(source)
    journal = [
        json.loads(line, object_pairs_hook=_unique)
        for line in (prior / "broker-private/requests.jsonl").read_text().splitlines()
    ]
    if (
        len(journal) != 2
        or any(
            not isinstance(row, dict)
            or row.get("scope") != SCOPE
            or type(row.get("provider_requests")) is not int
            or row["provider_requests"] != 1
            or row.get("durable_attempt_reserved") is not True
            or row.get("accounting_status") != "incomplete"
            for row in journal
        )
        or journal[0].get("status") != "reserved-before-transport"
        or journal[0].get("stop_reason") is not None
        or journal[1].get("status") != "terminal-denial"
        or journal[1].get("stop_reason") != "transport-failed"
        or journal[1].get("missingness") != ["provider-usage"]
    ):
        raise ValueError("prior consumed terminal preflight mismatch")
    runtime = evidence["runtime.json"]
    validate_local_runtime(runtime | {"policy_path": str(policy)})
    owner = runtime["container_owner"]
    outcome = evidence["outcome.json"]
    cleanup = evidence["cleanup.json"]
    if (
        runtime["operator_input"] != previous
        or runtime["manifest_digest"] != recovery["binding"]
        or runtime["run_dir"] != str(prior)
        or observation.get("container_owner") != owner
        or cleanup.get("owner") != owner
        or cleanup.get("status") != "owned-container-absence-verified"
        or cleanup.get("owned_network_status") != "absence-verified"
        or evidence["broker-private/dispatch-owner.json"]
        != {"binding": recovery["binding"], "non_resumable": True}
        or evidence["broker-private/agent-outcome.json"]
        != {"container_owner": owner, "exit_status": "AgentError"}
        or evidence["broker-private/terminal.json"] != {"reason": "transport-failed"}
        or outcome.get("outcome") != "failed"
        or outcome.get("attempt_reserved") is not True
        or outcome.get("scope") != SCOPE
        or outcome.get("revision") != previous["revision"]
        or outcome.get("conversation_reference") != previous["conversation_reference"]
        or outcome.get("recovery_of") != original_digest
        or outcome.get("agent_exit_status") != "AgentError"
        or type(outcome.get("provider_requests")) is not int
        or outcome["provider_requests"] != 1
        or outcome.get("accounting") != journal[-1]
        or outcome.get("terminal_reason") != "transport-failed"
        or outcome.get("cleanup_status") != cleanup["status"]
        or outcome.get("owned_network_status") != cleanup["owned_network_status"]
    ):
        raise ValueError("prior terminal failure evidence mismatch")
    return {
        "scope": SCOPE,
        "binding": binding,
        "evidence": str(Path(value["evidence_root"]) / RUN_NAME),
        "non_resumable": True,
        "original_attempt_of": original_digest,
        "second_attempt_of": recovery_digest,
        "attempt_ordinal": 2,
        "observation": observation,
        "observation_digest": digest(path.read_bytes()),
    }


def _revision(repository: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(repository), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    dirty = subprocess.run(
        [
            "git",
            "-C",
            str(repository),
            "status",
            "--porcelain",
            "--untracked-files=all",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    if dirty.stdout.strip():
        raise ValueError("run requires the exact clean reviewed source revision")
    return result.stdout.strip()


def _fixture(repository: Path, value: Mapping[str, Any]) -> None:
    if is_dag(value):
        from codequalitybench.pilot.local_dag import fixture

        fixture(repository, value)
        return
    if is_medium(value):
        from codequalitybench.pilot.local_medium import fixture

        fixture(repository, value)
        return
    task_id = value["limits"]["task_id"]
    if task_id not in {SIMPLE001_TASK, SIMPLE002_TASK}:
        raise ValueError("unsupported local simple task")
    source = repository / "benchmarks/tasks" / task_id
    raw = (source / "manifest.json").read_bytes()
    if digest(raw) != value["task_manifest_digest"]:
        raise ValueError("fixture manifest mismatch")
    manifest = json.loads(raw)
    if manifest["task_slug"] != task_id:
        raise ValueError("fixture identity mismatch")
    expected = (
        {
            "visible/TASK.md",
            "visible/repository/diagnostic_bag.py",
            "visible/tests/test_diagnostic_bag.py",
        }
        if task_id == SIMPLE001_TASK
        else {
            "visible/TASK.md",
            "visible/repository/go.mod",
            "visible/repository/headermap.go",
            "visible/repository/headermap_test.go",
        }
    )
    if set(manifest["visible_paths"]) != expected:
        raise ValueError("initial fixture file set mismatch")
    for name in expected:
        path = source / name
        if (
            path.resolve() != path
            or digest(path.read_bytes()) != manifest["file_digests"][name]
        ):
            raise ValueError("initial fixture source mismatch")
    actual = {
        str(p.relative_to(source))
        for p in (source / "visible").rglob("*")
        if p.is_file()
    }
    if actual != expected:
        raise ValueError("unexpected task source files")


def runtime_config(
    value: dict[str, Any], *, run_dir: Path, policy: Path, origin: float
) -> dict[str, Any]:
    binding = digest(json.dumps(value, sort_keys=True).encode())
    limits = value["limits"]
    effort = limits["reasoning_effort"] if is_simple002_three_effort(value) else "low"
    run_name = RUN_NAME if is_medium(value) else _run_name_for_input(value)
    scope = (
        simple002_effort_scope(effort) if is_simple002_three_effort(value) else SCOPE
    )
    return {
        "operator_policy_version": OPERATOR_VERSION,
        "operator_input": value,
        "policy_path": str(policy),
        "manifest_digest": binding,
        "readiness_digest": binding,
        "run_id": run_name,
        "attempt": 1,
        "model": "gpt-5.6-luna",
        "reasoning": effort,
        "requested_effort": effort,
        "effective_effort": "unknown",
        "operator_scope": scope,
        "step_limit": 9,
        "max_wall_seconds": 900,
        "max_cost_usd": 5.0,
        "max_output_tokens_per_request": 8192,
        "provider_mode": "oauth",
        "stage_id": "initial",
        "lifecycle_complete": False,
        "verification_disabled": True,
        "socket_path": str(run_dir / "ipc/broker.sock"),
        "capability_file": str(run_dir / "broker-private/capability"),
        "protected_origin": origin,
        "container_owner": secrets.token_hex(16),
        "run_dir": str(run_dir),
    }


class LocalBroker(BrokerServer):
    """Explicit current-policy adapter. Legacy dispatch/credit paths stay intact."""

    def __init__(
        self,
        runtime: dict[str, Any],
        *,
        private_dir: Path,
        provider: Any,
        monotonic=time.monotonic,
    ) -> None:
        validate_local_runtime(runtime)
        _private(private_dir, directory=True)
        self.runtime = runtime
        self.private_dir = private_dir
        self.clock = monotonic
        limits = runtime["operator_input"]["limits"]
        self.accounting = LocalLunaAccounting(
            started=runtime["protected_origin"],
            limits=limits,
            cumulative_usage_path=(
                Path(runtime["cumulative_usage_path"]) if is_v3_medium(limits) else None
            ),
        )
        self.finished = False
        self.journal = private_dir / "requests.jsonl"
        _exclusive_json(
            private_dir / "dispatch-owner.json",
            {
                "binding": runtime["manifest_digest"],
                "non_resumable": True,
            },
        )
        super().__init__(
            socket_path=Path(runtime["socket_path"]),
            audit_path=self.journal,
            ready_path=private_dir / "broker.ready",
            capability=Path(runtime["capability_file"]).read_text().strip(),
            manifest_digest=runtime["manifest_digest"],
            readiness_digest=runtime["readiness_digest"],
            allowed_uid=os.getuid(),
            allowed_gid=os.getgid(),
            provider=provider,
            max_requests=int(runtime["operator_input"]["limits"]["provider_requests"]),
            max_total_tokens=int(
                runtime["operator_input"]["limits"]["total_reported_tokens"]
            ),
            max_output_tokens=int(
                runtime["operator_input"]["limits"]["output_plus_reasoning_tokens"]
            ),
            max_output_tokens_per_request=int(
                runtime["operator_input"]["limits"]["max_output_tokens_per_request"]
            ),
            allowed_reasoning=runtime["reasoning"],
            max_wall_seconds=int(runtime["max_wall_seconds"]),
            max_cost_usd=Decimal(
                str(runtime["operator_input"]["limits"]["api_equivalent_usd"])
            ),
            allow_preflight=True,
            expected_run_id=runtime["run_id"],
        )

    def _record(self, status: str) -> None:
        fd = os.open(
            self.journal, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "a") as handle:
            json.dump(
                {
                    "status": status,
                    **self.accounting.snapshot(),
                    "durable_attempt_reserved": True,
                },
                handle,
                sort_keys=True,
            )
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        _sync_directory(self.private_dir)

    def dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate and journal before transport, including preflight. Never retry."""
        if self.finished:
            raise LocalLunaStop("local-attempt-terminal")
        try:
            local_guard(self.runtime, private_dir=self.private_dir)
            self._validate(payload)
            if payload["method"] == "finish":
                self.finished = True
                self._record("finished")
                return {"status": "finished"}
            self.accounting.before_dispatch(payload["method"], now=self.clock())
            self._record("reserved-before-transport")
            try:
                response = self.provider(
                    payload
                    | {
                        "operator_scope": self.runtime.get("operator_scope", SCOPE),
                        "protected_deadline": self.accounting.started
                        + self.runtime["max_wall_seconds"],
                        "pricing": pricing_for_limits(
                            self.runtime["operator_input"]["limits"]
                        ),
                    }
                )
            except ProviderAccountingIncomplete as error:
                self.accounting.observe_incomplete(error.accounting)
            except Exception as error:  # noqa: BLE001 - terminal private RPC/transport boundary
                self.accounting.transport_failed(
                    dict(error.diagnostic)
                    if isinstance(error, ProviderDiagnosticFailure)
                    else None
                )
                raise LocalLunaStop("transport-failed") from None
            self.accounting.observe_response(response, now=self.clock())
            local_guard(self.runtime, private_dir=self.private_dir)
            self._record("response-accounted")
            return response
        except Exception as error:
            self.finished = True
            reason = (
                str(error)
                if isinstance(error, LocalLunaStop)
                else "local-contract-denied"
            )
            self.accounting.halt(reason)
            try:
                diagnostic = self.accounting.snapshot().get("provider_diagnostic")
                _exclusive_json(
                    self.private_dir / "terminal.json",
                    {
                        "reason": reason,
                        **(
                            {"provider_diagnostic": diagnostic}
                            if diagnostic is not None
                            else {}
                        ),
                    },
                )
            except FileExistsError:
                pass
            self._record("terminal-denial")
            raise

    def _handle(self, connection: socket.socket) -> bool:
        connection.settimeout(5)
        try:
            peer = peer_credentials(connection)
            if peer.uid != self.allowed_uid or peer.gid != self.allowed_gid:
                raise PermissionError("local broker peer mismatch")
            response = self.dispatch(self._receive(connection))
            self._send(connection, {"ok": True, "response": response})
        except Exception:  # noqa: BLE001 - terminal private RPC/transport boundary
            # Raw exception/provider strings must never reach logs or model context.
            self.finished = True
            self._send(connection, {"ok": False, "error": "local-attempt-stopped"})
        return self.finished


def broker_main(config: dict[str, Any]) -> None:
    """Only invoked inside the trusted bwrap namespace after operator admission."""
    from codequalitybench.pilot.broker_service import NodeOAuthProvider

    config["permanent_state"] = "/run/local-state"
    validate_local_runtime(config)
    validate_attempt_binding(config, Path(config["permanent_state"]))
    server = LocalBroker(
        config,
        private_dir=Path("/run/ffb"),
        provider=NodeOAuthProvider(
            node_script=Path("/opt/broker/provider.mjs"),
            auth_file=Path("/run/secrets/openai-auth.json"),
        ),
    )
    server.serve(
        max_connections=int(config["operator_input"]["limits"]["provider_requests"]) + 1
    )


@dataclass(frozen=True, slots=True)
class Simple002EffortCell:
    """Immutable input bundle for one fixed simple002 effort cell."""

    effort: str
    initial_input_path: Path
    future_input_path: Path
    future_receipt_factory: Callable[[Path, Path], Path]
    initial_grade_dir: Path
    cumulative_grade_dir: Path


class LocalRuntime:
    """Existing real bwrap broker and Harbor/miniSWE composition, no fake mode."""

    def run(
        self,
        *,
        repository: Path,
        run_dir: Path,
        task_dir: Path,
        runtime: dict[str, Any],
        auth_file: Path,
    ) -> dict[str, Any]:
        from codequalitybench.pilot.launcher import build_broker_sandbox_command
        from codequalitybench.pilot.live_runner import (
            _wait_for_broker_ready,
            build_harbor_command,
        )
        from codequalitybench.pilot.orchestrator import resolve_project_environment
        from codequalitybench.validation.private_pilot_contract import AuthorizedCell

        public_runtime = runtime.get("public_policy_version") == "bounded-cli-v1"
        if public_runtime:
            from codequalitybench.pilot.public_operator import validate_public_runtime

            validate_public_runtime(runtime)
        else:
            validate_local_runtime(runtime)
            if "task_backend" in runtime:
                raise ValueError("private runtime task backend is fixed")
        # Absent means the local Docker backend; public validation admits only
        # an explicit "modal" binding for static no-network tasks.
        task_backend = runtime.get("task_backend", "local")
        private = run_dir / "broker-private"
        ipc = Path(runtime["socket_path"]).parent
        validate_unix_socket_path(ipc / "broker.sock")
        if ipc.exists() or ipc.is_symlink():
            _private(ipc, directory=True)
        else:
            ipc.mkdir(mode=0o700)
        _private(auth_file)
        v3_ledger: tuple[Path, Path] | None = None
        if is_v3_medium(runtime["operator_input"]):
            ledger_host = Path(runtime["cumulative_usage_path"])
            _ensure_private_append_file(ledger_host)
            v3_ledger = (
                ledger_host,
                Path("/run/local-state") / ledger_host.name,
            )
        if public_runtime:
            from codequalitybench.pilot.public_operator import (
                project_public_broker_config,
            )

            # The host guard owns this deadline. It is not a v2 capability
            # binding and must not enter the public broker config projection.
            sandbox = project_public_broker_config(runtime)
        else:
            sandbox = dict(runtime) | {
                "policy_path": "/run/current-docs/safety.md",
                "socket_path": "/run/ffb-socket/broker.sock",
                "capability_file": "/run/ffb/capability",
            }
        if not public_runtime and v3_ledger is not None:
            sandbox.update(
                permanent_state="/run/local-state",
                cumulative_usage_path=str(v3_ledger[1]),
            )
        recovery_receipt = runtime.get("recovery_receipt")
        if recovery_receipt is not None:
            if public_runtime:
                raise ValueError("public runtime recovery binding is unsupported")
            if not isinstance(recovery_receipt, str):
                raise ValueError("recovery receipt path binding mismatch")
            _private(Path(recovery_receipt))
            sandbox["recovery_receipt"] = "/run/recovery-observation.json"
        _exclusive_json(private / "broker-config.json", sandbox)
        command = build_broker_sandbox_command(
            python_package=repository / "src/codequalitybench",
            python_environment=resolve_project_environment(),
            node_package=repository / "pilot/broker",
            auth_file=auth_file,
            run_dir=private,
            socket_dir=ipc,
            config_file=private / "broker-config.json",
        )
        position = command.index("/opt/python/bin/python3.13")
        command[position:position] = [
            "--ro-bind",
            str(repository / "docs"),
            "/run/current-docs",
        ]
        if not public_runtime:
            position = command.index("/opt/python/bin/python3.13")
            command[position:position] = [
                "--ro-bind",
                str(runtime.get("permanent_state", state_root())),
                "/run/local-state",
            ]
            if recovery_receipt is not None:
                position = command.index("/opt/python/bin/python3.13")
                command[position:position] = [
                    "--ro-bind",
                    str(recovery_receipt),
                    "/run/recovery-observation.json",
                ]
        if v3_ledger is not None:
            position = command.index("/opt/python/bin/python3.13")
            command[position:position] = [
                "--bind",
                str(v3_ledger[0]),
                str(v3_ledger[1]),
            ]
        controller = None
        broker = subprocess.Popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
        try:
            _wait_for_broker_ready(
                ipc / "broker.sock", private / "broker.ready", broker
            )
            remaining = (
                runtime["protected_origin"]
                + runtime["max_wall_seconds"]
                - time.monotonic()
            )
            if remaining <= 0:
                raise LocalLunaStop("local-deadline")
            harbor, environment = build_harbor_command(
                repository=repository,
                run_dir=run_dir,
                task_dir=task_dir,
                runtime_config=run_dir / "runtime.json",
                # Command-builder metadata only. The defaults stay prospective/
                # pending, and no legacy cell receipt or digest admits this run.
                cell=AuthorizedCell(
                    policy_id=(
                        "bounded-cli-v1" if public_runtime else "private-pilot-v1"
                    ),
                    task_id=runtime["operator_input"]["limits"]["task_id"],
                    profile_id=runtime["run_id"],
                    model=runtime["model"],
                    reasoning_effort=runtime["reasoning"],
                ),
                task_backend=task_backend,
                agent=(
                    "codequalitybench.pilot.claude_code_agent:ClaudeCodeAgent"
                    if public_runtime and runtime.get("provider") == "claude-code"
                    else "codequalitybench.pilot.harbor_agent:FactoryFlowPilotAgent"
                ),
            )
            # Supported by the installed Harbor jobs CLI and SingleStepTrial.
            # This experimental run never starts a separate verifier.
            harbor.append("--disable-verification")
            local_guard(runtime)
            # Do not inherit remote Docker contexts/control endpoints.
            for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "XDG_RUNTIME_DIR"):
                environment.pop(key, None)
            environment["DOCKER_HOST"] = "unix:///var/run/docker.sock"
            with (
                (run_dir / "controller.stdout.log").open("x") as stdout,
                (run_dir / "controller.stderr.log").open("x") as stderr,
            ):
                controller = subprocess.Popen(
                    harbor,
                    env=environment,
                    stdout=stdout,
                    stderr=stderr,
                    start_new_session=True,
                )
                code = wait_local_controller(controller, runtime)
            # A broker that exited before host shutdown died mid-run; its exit
            # status is host evidence for the public stage-redo classifier.
            broker_code = broker.poll()
            return {
                "controller_returncode": code,
                **(
                    {"broker_returncode": broker_code}
                    if broker_code is not None
                    else {}
                ),
            }
        finally:
            # Stop the producer before inspecting/removing containers. This also
            # runs for KeyboardInterrupt, SIGTERM and non-timeout wait failures.
            producer_stopped = controller is None
            try:
                if controller is not None:
                    stop_owned_controller(controller)
                    producer_stopped = True
            finally:
                try:
                    stop_owned_broker(broker, runtime)
                finally:
                    if task_backend == "modal":
                        from codequalitybench.pilot.static_modal import (
                            cleanup_owned_modal_sandboxes,
                        )

                        cleanup_owned_modal_sandboxes(
                            runtime, run_dir, producer_stopped=producer_stopped
                        )
                    else:
                        cleanup_owned_containers(
                            runtime, run_dir, producer_stopped=producer_stopped
                        )


def execute(
    *,
    repository: Path,
    input_path: Path,
    auth_file: Path,
    runtime: LocalRuntime | None = None,
    recover_pre_provider: Path | None = None,
    second_attempt_receipt: Path | None = None,
    iteration_receipt: Path | None = None,
    future_stage_receipt: Path | None = None,
    medium_stage: int | None = None,
    recovery_id: str | None = None,
    protected_origin: float | None = None,
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Reserve one admitted stage, materialize, run and retain failed outcomes too."""
    if (
        sum(
            item is not None
            for item in (
                recover_pre_provider,
                second_attempt_receipt,
                iteration_receipt,
                future_stage_receipt,
            )
        )
        > 1
    ):
        raise ValueError("admission receipts are mutually exclusive")
    repository = repository.resolve()
    _private(input_path)
    value = _load(input_path)
    policy = repository / "docs/safety.md"
    validate_operator_input(value, policy=policy.read_bytes())
    clock_fn = clock or time.monotonic
    if recover_pre_provider is not None and is_dag(value) and medium_stage is None:
        from codequalitybench.pilot.local_dag import execute_cell

        return execute_cell(
            repository=repository,
            input_path=input_path,
            auth_file=auth_file,
            runtime=runtime,
            recovery_receipt=recover_pre_provider,
            clock=clock_fn,
        )
    staged_task = is_medium(value) or is_dag(value)
    if staged_task != (medium_stage is not None) or (
        medium_stage is not None
        and any(
            item is not None
            for item in (
                recover_pre_provider,
                second_attempt_receipt,
                iteration_receipt,
                future_stage_receipt,
            )
        )
    ):
        raise ValueError("medium stages require their exclusive private composition")
    current_revision = _revision(repository)
    revision_ok = value["revision"] == current_revision
    if not revision_ok and medium_stage is not None and is_v3_medium(value):
        from codequalitybench.pilot import local_medium

        revision_ok = (
            value["revision"] == local_medium.MEDIUM_V3_APPROVED_SUCCESSOR_REVISION
            and local_medium._v3_successor_source_is_approved(
                repository, current_revision
            )
        )
    if value["owner_uid"] != os.getuid() or not revision_ok:
        raise ValueError("operator owner or clean revision mismatch")
    _fixture(repository, value)
    evidence = Path(value["evidence_root"])
    _private(evidence, directory=True)
    if evidence.is_relative_to(repository) or input_path.parent != evidence:
        raise ValueError(
            "operator input and evidence must be private outside repository"
        )
    task_id = value["limits"]["task_id"]
    operator_scope = (
        simple002_effort_scope(value["limits"]["reasoning_effort"])
        if is_simple002_three_effort(value)
        else SCOPE
    )
    if medium_stage is not None:
        stage_adapter: Any
        if is_dag(value):
            from codequalitybench.pilot import local_dag

            stage_adapter = local_dag
        else:
            from codequalitybench.pilot import local_medium

            stage_adapter = local_medium

        permanent = stage_adapter.state_root_for(value)
        run_dir = (
            stage_adapter.run_directory(value, medium_stage, recovery_id=recovery_id)
            if is_dag(value)
            else stage_adapter.run_directory(value, medium_stage)
        )
    else:
        permanent = _state_root_for_input(value)
        run_dir = evidence / _run_name_for_input(value)
    if recovery_id is not None:
        if not is_dag(value) or medium_stage is None:
            raise ValueError("unsupported DAG recovery identity")
        from codequalitybench.pilot import local_dag

        recovery = local_dag._validate_recovery_binding(
            value,
            permanent,
            input_path=input_path,
            clock=clock_fn,
            enforce_deadline=medium_stage == 1,
        )
        protected_origin = recovery["protected_origin"] if medium_stage == 1 else None
    validate_unix_socket_path(run_dir / "ipc" / "broker.sock")
    permanent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _private(permanent, directory=True)
    binding = digest(json.dumps(value, sort_keys=True).encode())
    marker: dict[str, Any] = {
        "scope": operator_scope,
        "binding": binding,
        "evidence": str(run_dir),
        "non_resumable": True,
    }
    marker_name = "attempt.json"
    if recover_pre_provider is not None:
        if (permanent / "recovery.json").exists():
            raise FileExistsError("pre-provider recovery already reserved")
        marker = _recovery_marker(recover_pre_provider, value, permanent, policy)
        marker_name = "recovery.json"
    elif second_attempt_receipt is not None:
        if (permanent / "second-attempt.json").exists():
            raise FileExistsError("second attempt already reserved")
        marker = _second_attempt_marker(
            second_attempt_receipt, value, permanent, policy
        )
        marker_name = "second-attempt.json"
    if (permanent / "REVOKED").exists():
        raise ValueError("local scope revoked")
    if medium_stage is not None:
        marker = (
            stage_adapter.reserve_stage(
                repository,
                value,
                permanent,
                medium_stage,
                recovery_id=recovery_id,
            )
            if is_dag(value)
            else stage_adapter.reserve_stage(repository, value, permanent, medium_stage)
        )
    elif future_stage_receipt is not None:
        from codequalitybench.pilot.local_future import reserve_future

        marker = reserve_future(
            future_stage_receipt, value, permanent, policy, repository
        )
    elif iteration_receipt is not None:
        from codequalitybench.pilot.local_iteration import reserve_iteration

        marker = reserve_iteration(iteration_receipt, value, permanent, policy)
    else:
        _exclusive_json(permanent / marker_name, marker)
    run_dir.mkdir(mode=0o700)
    origin = protected_origin if protected_origin is not None else clock_fn()
    result: dict[str, Any] = {
        "scope": operator_scope,
        "revision": value["revision"],
        "conversation_reference": value["conversation_reference"],
        "experimental": True,
        "grade_status": "ungraded",
        "stage_id": "initial",
        "lifecycle_complete": False,
        "task_id": task_id,
        "requested_effort": value["limits"]["reasoning_effort"],
        "effective_effort": "unknown",
        "attempt_reserved": True,
        "cleanup_status": "not-started",
        "provider_requests": "unknown-until-journal-read",
        "unsupported_hard_bounds": [
            "subscription-quota",
            "billing-cap",
            "pre-dispatch-tokens",
            "remote-cancellation",
        ],
    }
    if medium_stage is not None:
        result.update(
            scope=stage_adapter.operator_scope(value),
            stage_id=f"stage-{medium_stage}",
            stage_identity=marker["stage_identity"],
            conversation_mode=marker["conversation_mode"],
            contract_id=value["limits"].get("contract_id", "historical-medium002-v1"),
            **(
                {"admission_id": marker["admission_id"]}
                if "admission_id" in marker
                else {}
            ),
            **({"attempt_id": value["attempt_id"]} if is_v3_medium(value) else {}),
        )
        if recovery_id is not None:
            result["recovery_id"] = recovery_id
    if recover_pre_provider is not None:
        result["recovery_of"] = marker["recovery_of"]
    if second_attempt_receipt is not None:
        result["second_attempt_of"] = marker["second_attempt_of"]
        result["attempt_ordinal"] = marker["attempt_ordinal"]
    if iteration_receipt is not None:
        result["iteration_ordinal"] = marker["iteration_ordinal"]
        result["batch_approval"] = marker["batch_approval"]
        result["previous_marker_digest"] = marker["previous_marker_digest"]
    if future_stage_receipt is not None:
        from codequalitybench.pilot.local_future import LINK_FIELDS

        result.update(
            stage_id="future",
            future_stage=marker["future_stage"],
            future_marker_digest=digest((permanent / "future-stage.json").read_bytes()),
            prior_grade_digest=marker["future_stage"]["prior_grade_digest"],
        )
        result.update((key, marker["future_stage"][key]) for key in LINK_FIELDS)
    try:
        from codequalitybench.pilot.live_runner import materialize_harbor_task

        private = run_dir / "broker-private"
        private.mkdir(mode=0o700)
        capability = private / "capability"
        capability.write_text(secrets.token_urlsafe(32))
        capability.chmod(0o600)
        if medium_stage is not None:
            task = stage_adapter.materialize(
                repository,
                run_dir / "task",
                stage=medium_stage,
                previous=marker.get("previous"),
                value=value,
            )
        else:
            task = materialize_harbor_task(
                repository,
                task_id,
                run_dir / "task",
                mode="initial_simple",
            )
        if future_stage_receipt is not None:
            from codequalitybench.pilot.local_future import materialize_future

            materialize_future(task, repository, marker)
        task_text = (
            (task / "task.toml")
            .read_text()
            .replace(
                'description = "Private-pilot-v1 accepted fixture."',
                'description = "Private experimental initial-stage fixture, not corpus acceptance."',
            )
        )
        if medium_stage is None:
            task_text = task_text.replace("timeout_sec = 3600.0", "timeout_sec = 900.0")
        # Even disabled verification leaves Harbor artifact collection enabled.
        # Remove its shell collector too. Source retention uses a trusted download.
        task_text = task_text.split("[[verifier.collect]]", 1)[0]
        if future_stage_receipt is not None:
            task_text = task_text.replace(
                'stage_id = "initial"', 'stage_id = "future"'
            ).replace("initial-stage fixture", "future-stage fixture")
        (task / "task.toml").write_text(task_text)
        config = runtime_config(value, run_dir=run_dir, policy=policy, origin=origin)
        config["permanent_state"] = str(permanent)
        if medium_stage is not None:
            runtime_fields = (
                stage_adapter.runtime_fields(
                    value,
                    permanent,
                    medium_stage,
                    marker,
                    recovery_id=recovery_id,
                )
                if is_dag(value)
                else stage_adapter.runtime_fields(
                    value, permanent, medium_stage, marker
                )
            )
            config.update(runtime_fields)
        if future_stage_receipt is not None:
            config.update(
                stage_id="future",
                future_stage=marker["future_stage"],
                permanent_state=str(permanent),
                future_marker_digest=result["future_marker_digest"],
            )
            config.update((key, marker["future_stage"][key]) for key in LINK_FIELDS)
        for directory in (task / "environment", task / "tests"):
            (directory / "docker-compose.yaml").write_text(
                COMPOSE
                + f'    labels:\n      io.factoryflowbench.owner: "{config["container_owner"]}"\n'
                + "  harbor-docker-egress-control-sidecar:\n    labels:\n"
                + f'      io.factoryflowbench.owner: "{config["container_owner"]}"\n'
            )
        validate_local_runtime(config)
        _exclusive_json(run_dir / "runtime.json", config)
        result.update(
            (runtime or LocalRuntime()).run(
                repository=repository,
                run_dir=run_dir,
                task_dir=task,
                runtime=config,
                auth_file=auth_file,
            )
        )
        # Verification is deliberately disabled. A process exit or stray reward
        # file must not turn this run into grading evidence.
        result["verification_status"] = "disabled-deferred"
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001 - retain sanitized terminal evidence
        result["error_type"] = type(error).__name__
        result["outcome"] = "failed"
    finally:
        result["elapsed_seconds"] = clock_fn() - origin
        journal = run_dir / "broker-private/requests.jsonl"
        if journal.exists():
            try:
                result["accounting"] = json.loads(journal.read_text().splitlines()[-1])
                result["provider_requests"] = result["accounting"]["provider_requests"]
                if (
                    result["accounting"]["accounting_status"] == "incomplete"
                    or result["accounting"].get("stop_reason")
                    or result["accounting"].get("status") == "terminal-denial"
                ):
                    result["outcome"] = "failed"
            except (ValueError, IndexError, KeyError):
                result["accounting_status"] = "incomplete-unreadable-journal"
                result["outcome"] = "failed"
        terminal = run_dir / "broker-private/terminal.json"
        if terminal.exists():
            result["terminal_reason"] = _load(terminal)["reason"]
            result["outcome"] = "failed"
        cleanup = run_dir / "cleanup.json"
        if cleanup.exists():
            cleanup_value = _load(cleanup)
            result["cleanup_status"] = cleanup_value["status"]
            result["owned_network_status"] = cleanup_value.get(
                "owned_network_status", "unverified"
            )
            if result["cleanup_status"] != "owned-container-absence-verified":
                result["outcome"] = "failed"
        agent_evidence = read_agent_outcome(run_dir)
        result.update(agent_evidence)
        if agent_evidence.get("agent_terminal_reason"):
            result.setdefault(
                "terminal_reason", agent_evidence["agent_terminal_reason"]
            )
            result["outcome"] = "failed"
        result.setdefault(
            "outcome",
            "completed" if result.get("controller_returncode") == 0 else "failed",
        )
        _exclusive_json(run_dir / "outcome.json", result)
    return result


def _source_identity(run_dir: Path) -> dict[str, str]:
    source = run_dir / "artifacts/final-source"
    _private(source)
    return {
        "run_dir": str(run_dir),
        "path": str(source),
        "digest": digest(source.read_bytes()),
    }


def _grade_identity(output_dir: Path) -> dict[str, str]:
    path = output_dir / "grading.json"
    _private(path)
    return {"path": str(path), "digest": digest(path.read_bytes())}


def _grade_passed(report: Mapping[str, Any], stage_ids: tuple[str, ...]) -> bool:
    from codequalitybench.pilot import local_grading

    stages = report.get("stages")
    task_id = report.get("task_id")
    if task_id not in {SIMPLE001_TASK, SIMPLE002_TASK}:
        return False
    expected_by_stage = {
        stage_id: local_grading.expected_tests(stage_id, task_id=task_id)
        for stage_id in stage_ids
    }

    def stage_passed(stage: Any) -> bool:
        if not isinstance(stage, dict):
            return False
        stage_id = stage.get("stage_id")
        if not isinstance(stage_id, str):
            return False
        expected = expected_by_stage.get(stage_id)
        verification = stage.get("verification")
        if expected is None or not isinstance(verification, dict):
            return False
        return (
            verification.get("status") == "passed"
            and verification.get("returncode") == 0
            and verification.get("discovered") == len(expected)
            and verification.get("tests_run") == len(expected)
            and verification.get("test_names") == expected
            and verification.get("failures") == 0
            and verification.get("errors") == 0
            and verification.get("skipped") == 0
            and verification.get("owned_cleanup_confirmed") is True
            and verification.get("expected_tests") == expected
            and isinstance(verification.get("verifier_identity"), str)
            and verification["verifier_identity"].startswith("sha256:")
        )

    return bool(
        report.get("status") == "completed"
        and report.get("lifecycle_complete") is (len(stage_ids) == 2)
        and isinstance(stages, list)
        and tuple(stage.get("stage_id") for stage in stages if isinstance(stage, dict))
        == stage_ids
        and all(stage_passed(stage) for stage in stages)
    )


def _execute_simple_lifecycle(
    *,
    task_id: str,
    repository: Path,
    initial_input_path: Path,
    future_input_path: Path,
    future_receipt_factory: Callable[[Path, Path], Path],
    auth_file: Path,
    initial_grade_dir: Path,
    cumulative_grade_dir: Path,
    runtime: LocalRuntime | None = None,
    run_name: str | None = None,
) -> dict[str, Any]:
    """Run one simple task's initial and sealed future through local seams.

    The initial stage must receive an independent passing local grade before
    ``execute`` is allowed to consume the future reservation. The returned
    identities point at the retained source bytes and immutable grade files.
    ``future_receipt_factory`` is a trusted operator callback. It must return a
    receipt built from fresh, actual owned-resource absence observations after
    the initial grade. It must not fabricate absence, approval, or cleanup
    claims from model output or configuration metadata.
    """
    from codequalitybench.pilot import local_grading

    selected_run_name = run_name or run_name_for_task(task_id)
    if (
        _load(initial_input_path).get("limits", {}).get("task_id") != task_id
        or _load(future_input_path).get("limits", {}).get("task_id") != task_id
    ):
        raise ValueError("lifecycle input task mismatch")
    initial = execute(
        repository=repository,
        input_path=initial_input_path,
        auth_file=auth_file,
        runtime=runtime,
    )
    partial: dict[str, Any] = {
        "scope": SCOPE,
        "task_id": task_id,
        "stage_id": "lifecycle",
        "lifecycle_complete": False,
        "initial": initial,
        "initial_grade": None,
        "future": None,
        "cumulative_grade": None,
    }
    if initial.get("outcome") != "completed":
        return {**partial, "outcome": "failed"}

    try:
        initial_run = (
            Path(_load(initial_input_path)["evidence_root"]) / selected_run_name
        )
        initial_grade = local_grading.grade(initial_run, output_dir=initial_grade_dir)
    except Exception as error:  # noqa: BLE001 - retain sanitized lifecycle failure
        return {**partial, "outcome": "failed", "error_type": type(error).__name__}
    partial["initial_grade"] = initial_grade
    if not _grade_passed(initial_grade, ("initial",)):
        return {**partial, "outcome": "failed"}

    try:
        future_stage_receipt = future_receipt_factory(
            initial_run, initial_grade_dir / "grading.json"
        )
        if not isinstance(future_stage_receipt, Path):
            raise TypeError("future receipt factory must return a path")
        future = execute(
            repository=repository,
            input_path=future_input_path,
            auth_file=auth_file,
            runtime=runtime,
            future_stage_receipt=future_stage_receipt,
        )
    except Exception as error:  # noqa: BLE001 - retain sanitized lifecycle failure
        return {**partial, "outcome": "failed", "error_type": type(error).__name__}
    partial["future"] = future
    if future.get("outcome") != "completed":
        return {**partial, "outcome": "failed"}

    try:
        initial_run = (
            Path(_load(initial_input_path)["evidence_root"]) / selected_run_name
        )
        future_run = Path(_load(future_input_path)["evidence_root"]) / selected_run_name
        cumulative_grade = local_grading.grade(
            initial_run, future_run=future_run, output_dir=cumulative_grade_dir
        )
        source_identities = {
            "initial": _source_identity(initial_run),
            "future": _source_identity(future_run),
        }
        grade_identities = {
            "initial": _grade_identity(initial_grade_dir),
            "cumulative": _grade_identity(cumulative_grade_dir),
        }
    except Exception as error:  # noqa: BLE001 - retain sanitized lifecycle failure
        return {**partial, "outcome": "failed", "error_type": type(error).__name__}
    partial["cumulative_grade"] = cumulative_grade
    partial["source_identities"] = source_identities
    partial["grade_identities"] = grade_identities
    if not _grade_passed(cumulative_grade, ("initial", "future")):
        return {**partial, "outcome": "failed"}
    return {**partial, "outcome": "completed", "lifecycle_complete": True}


def execute_simple001_lifecycle(
    *,
    repository: Path,
    initial_input_path: Path,
    future_input_path: Path,
    future_receipt_factory: Callable[[Path, Path], Path],
    auth_file: Path,
    initial_grade_dir: Path,
    cumulative_grade_dir: Path,
    runtime: LocalRuntime | None = None,
) -> dict[str, Any]:
    """Preserve the original simple001 lifecycle entrypoint."""
    return _execute_simple_lifecycle(
        task_id=SIMPLE001_TASK,
        repository=repository,
        initial_input_path=initial_input_path,
        future_input_path=future_input_path,
        future_receipt_factory=future_receipt_factory,
        auth_file=auth_file,
        initial_grade_dir=initial_grade_dir,
        cumulative_grade_dir=cumulative_grade_dir,
        runtime=runtime,
    )


def execute_simple002_lifecycle(
    *,
    repository: Path,
    initial_input_path: Path,
    future_input_path: Path,
    future_receipt_factory: Callable[[Path, Path], Path],
    auth_file: Path,
    initial_grade_dir: Path,
    cumulative_grade_dir: Path,
    runtime: LocalRuntime | None = None,
) -> dict[str, Any]:
    """Run simple002's initial gate and sealed cumulative Go lifecycle."""
    return _execute_simple_lifecycle(
        task_id=SIMPLE002_TASK,
        repository=repository,
        initial_input_path=initial_input_path,
        future_input_path=future_input_path,
        future_receipt_factory=future_receipt_factory,
        auth_file=auth_file,
        initial_grade_dir=initial_grade_dir,
        cumulative_grade_dir=cumulative_grade_dir,
        runtime=runtime,
    )


def execute_simple002_three_effort_cohort(
    *,
    repository: Path,
    cells: Sequence[Simple002EffortCell],
    auth_file: Path,
    runtime: LocalRuntime | None = None,
    runtime_factory: Callable[[str], LocalRuntime] | None = None,
) -> dict[str, Any]:
    """Run exactly low, xhigh, and max simple002 cells in parallel.

    Each worker invokes the existing sequential initial-grade/future-grade
    lifecycle. The fixed cohort contract, profile names, permanent paths, and
    three-worker limit are not caller-selectable.
    """
    if (runtime is None) == (runtime_factory is None):
        raise ValueError("provide exactly one cohort runtime source")
    selected = tuple(cells)
    if tuple(cell.effort for cell in selected) != SIMPLE002_THREE_EFFORTS:
        raise ValueError("simple002 cohort must contain low, xhigh, and max in order")
    _private(auth_file)
    repository = repository.resolve()
    policy = repository / "docs/safety.md"
    policy_bytes = policy.read_bytes()
    current_revision = _revision(repository)
    seen_evidence: set[Path] = set()
    seen_grade_dirs: set[Path] = set()
    evidence_by_effort: dict[str, tuple[Path, Path]] = {}
    grade_dirs_by_effort: dict[str, tuple[Path, Path]] = {}
    for cell in selected:
        initial_path = cell.initial_input_path.resolve()
        future_path = cell.future_input_path.resolve()
        _private(initial_path)
        _private(future_path)
        initial = _load(initial_path)
        future = _load(future_path)
        for value in (initial, future):
            validate_operator_input(value, policy=policy_bytes)
            if not is_simple002_three_effort(value):
                raise ValueError("simple002 cohort contract is required")
            if value["limits"]["task_id"] != SIMPLE002_TASK:
                raise ValueError("simple002 cohort task mismatch")
            if value["limits"]["reasoning_effort"] != cell.effort:
                raise ValueError("simple002 cohort effort mismatch")
            if (
                value["owner_uid"] != os.getuid()
                or value["revision"] != current_revision
            ):
                raise ValueError("simple002 cohort owner or revision mismatch")
            evidence = Path(value["evidence_root"])
            _private(evidence, directory=True)
            if evidence.is_relative_to(repository):
                raise ValueError("simple002 cohort evidence must be private")
            _fixture(repository, value)
        if initial_path.parent != Path(initial["evidence_root"]):
            raise ValueError("simple002 initial input root mismatch")
        if future_path.parent != Path(future["evidence_root"]):
            raise ValueError("simple002 future input root mismatch")
        for path in (Path(initial["evidence_root"]), Path(future["evidence_root"])):
            if path in seen_evidence:
                raise ValueError("simple002 cohort evidence roots must be independent")
            seen_evidence.add(path)
        evidence_by_effort[cell.effort] = (
            Path(initial["evidence_root"]),
            Path(future["evidence_root"]),
        )
        grade_dirs = (
            cell.initial_grade_dir.resolve(),
            cell.cumulative_grade_dir.resolve(),
        )
        grade_dirs_by_effort[cell.effort] = grade_dirs
        for path in grade_dirs:
            if not path.is_absolute() or path.is_relative_to(repository):
                raise ValueError("simple002 cohort grade roots must be private")
            if path.exists() or path.is_symlink():
                raise ValueError("simple002 cohort grade root must be fresh")
            if path in seen_grade_dirs:
                raise ValueError("simple002 cohort grade roots must be independent")
            seen_grade_dirs.add(path)
        run_dir = Path(initial["evidence_root"]) / simple002_effort_run_name(
            cell.effort
        )
        validate_unix_socket_path(run_dir / "ipc" / "broker.sock")
        future_run_dir = Path(future["evidence_root"]) / simple002_effort_run_name(
            cell.effort
        )
        validate_unix_socket_path(future_run_dir / "ipc" / "broker.sock")
        permanent = _state_root_for_input(initial)
        if permanent.exists() or permanent.is_symlink():
            _private(permanent, directory=True)
        if any(
            (permanent / name).exists() or (permanent / name).is_symlink()
            for name in (
                "attempt.json",
                "recovery.json",
                "second-attempt.json",
                "iteration-batch.json",
                "iteration-1.json",
                "iteration-2.json",
                "iteration-3.json",
                "future-stage.json",
                "REVOKED",
            )
        ):
            raise ValueError("simple002 cohort cell reservation already exists")
        if run_dir.exists() or run_dir.is_symlink():
            raise ValueError("simple002 cohort evidence run must be fresh")
        if future_run_dir.exists() or future_run_dir.is_symlink():
            raise ValueError("simple002 cohort future evidence run must be fresh")
    for effort, roots in evidence_by_effort.items():
        for other_effort, other_roots in evidence_by_effort.items():
            if effort == other_effort:
                continue
            if any(
                root.is_relative_to(other) or other.is_relative_to(root)
                for root in roots
                for other in other_roots
            ):
                raise ValueError("simple002 cohort evidence roots must be isolated")
        grade_dirs = grade_dirs_by_effort[effort]
        for grade_dir in grade_dirs:
            if any(
                grade_dir.is_relative_to(other) or other.is_relative_to(grade_dir)
                for other_effort, other_roots in evidence_by_effort.items()
                if other_effort != effort
                for other in other_roots
            ):
                raise ValueError("simple002 cohort grade roots must be isolated")
        for other_effort, other_grade_dirs in grade_dirs_by_effort.items():
            if effort == other_effort:
                continue
            if any(
                grade_dir.is_relative_to(other) or other.is_relative_to(grade_dir)
                for grade_dir in grade_dirs
                for other in other_grade_dirs
            ):
                raise ValueError("simple002 cohort grade roots must be isolated")

    def run_cell(cell: Simple002EffortCell) -> dict[str, Any]:
        try:
            cell_runtime = (
                runtime_factory(cell.effort) if runtime_factory is not None else runtime
            )
            result = _execute_simple_lifecycle(
                task_id=SIMPLE002_TASK,
                repository=repository,
                initial_input_path=cell.initial_input_path,
                future_input_path=cell.future_input_path,
                future_receipt_factory=cell.future_receipt_factory,
                auth_file=auth_file,
                initial_grade_dir=cell.initial_grade_dir,
                cumulative_grade_dir=cell.cumulative_grade_dir,
                runtime=cell_runtime,
                run_name=simple002_effort_run_name(cell.effort),
            )
        except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001
            result = {"outcome": "failed", "error_type": type(error).__name__}
        return result | {
            "scope": simple002_effort_scope(cell.effort),
            "effort": cell.effort,
            "requested_effort": cell.effort,
            "effective_effort": "unknown",
            "contract_id": SIMPLE002_THREE_EFFORTS_CONTRACT_ID,
            "run_id": simple002_effort_run_name(cell.effort),
            "operator_scope": simple002_effort_scope(cell.effort),
            "permanent_state": str(
                _state_root_for_input(_load(cell.initial_input_path))
            ),
        }

    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="simple002") as executor:
        results = tuple(executor.map(run_cell, selected))
    by_effort = {result["effort"]: result for result in results}
    return {
        "scope": SIMPLE002_THREE_EFFORTS_SCOPE,
        "task_id": SIMPLE002_TASK,
        "contract_id": SIMPLE002_THREE_EFFORTS_CONTRACT_ID,
        "efforts": list(SIMPLE002_THREE_EFFORTS),
        "concurrency": 3,
        "group_limits": {
            "cells": 3,
            "stages_per_cell": 2,
            "provider_requests": 60,
            "api_equivalent_usd": "30.00",
        },
        "cells": by_effort,
        "outcome": (
            "completed"
            if all(result.get("outcome") == "completed" for result in results)
            else "failed"
        ),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--operator-input", type=Path, required=True)
    parser.add_argument("--auth-file", type=Path, required=True)
    admission = parser.add_mutually_exclusive_group()
    admission.add_argument("--recover-pre-provider", type=Path)
    admission.add_argument("--second-attempt-receipt", type=Path)
    admission.add_argument("--iteration-receipt", type=Path)
    admission.add_argument("--future-stage-receipt", type=Path)
    args = parser.parse_args(argv)
    previous = signal.signal(signal.SIGTERM, _cancel_local_operator)
    try:
        result = execute(
            repository=args.repository,
            input_path=args.operator_input,
            auth_file=args.auth_file,
            recover_pre_provider=args.recover_pre_provider,
            second_attempt_receipt=args.second_attempt_receipt,
            iteration_receipt=args.iteration_receipt,
            future_stage_receipt=args.future_stage_receipt,
        )
    except Exception as error:  # noqa: BLE001 - retain sanitized terminal evidence
        print(json.dumps({"admission": "denied", "error_type": type(error).__name__}))
        return 2
    finally:
        signal.signal(signal.SIGTERM, previous)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["outcome"] == "completed" else 1


def validate_container_inspect(
    value: Mapping[str, Any], *, run_dir: Path, owner: str, logs_dir: Path
) -> None:
    """Check actual Docker inspect output, not an operator's containment boolean."""
    host = value["HostConfig"]
    if (
        host.get("NetworkMode") != "none"
        or host.get("Privileged") is not False
        or set(host.get("CapDrop") or []) != {"ALL"}
        or not any(
            option in {"no-new-privileges", "no-new-privileges:true"}
            for option in host.get("SecurityOpt") or []
        )
        or host.get("PidMode") not in {"", "private"}
        or host.get("Devices")
        or host.get("CapAdd")
        or any(
            host.get(name) == "host"
            for name in ("IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode")
        )
        or value["Config"].get("Labels", {}).get("io.factoryflowbench.owner") != owner
    ):
        raise ValueError("actual local container isolation mismatch")
    for entry in value["Config"].get("Env", []):
        name = entry.split("=", 1)[0].upper()
        if name.startswith(("AWS_", "OPENAI_", "ANTHROPIC_", "FFB_")) or any(
            marker in name for marker in ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
        ):
            raise ValueError("task environment credential name denied")
    relative_logs = logs_dir.relative_to(run_dir / "harbor-jobs")
    if (
        len(relative_logs.parts) != 3
        or relative_logs.name != "agent"
        or ".." in relative_logs.parts
        or logs_dir.resolve() != logs_dir
    ):
        raise ValueError("exact current trial log directory required")
    trial_dir = logs_dir.parent
    allowed = {
        "/logs/agent": logs_dir,
        "/logs/verifier": trial_dir / "verifier",
        "/logs/artifacts": trial_dir / "artifacts/logs/artifacts",
    }
    destinations: set[str] = set()
    for mount in value["Mounts"]:
        source = Path(mount["Source"])
        destination = mount["Destination"]
        if (
            mount["Type"] != "bind"
            or source != allowed.get(destination)
            or ".." in source.parts
            or source.resolve() != source
            or destination in destinations
        ):
            raise ValueError("task filesystem or control socket mount denied")
        destinations.add(destination)


def _docker(arguments: list[str]) -> str:
    completed = subprocess.run(
        ["docker", "--host", "unix:///var/run/docker.sock", *arguments],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode:
        raise RuntimeError("owned local Docker operation failed")
    return completed.stdout


async def inspect_local_environment(
    environment: Any, runtime: dict[str, Any], logs_dir: Path
) -> None:
    """Trusted controller checks the actual container before its first model step."""
    local_guard(runtime)
    result = await environment._run_docker_compose_command(["ps", "--quiet", "main"])
    container_id = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{64}", container_id):
        raise ValueError("exact owned task container not found")
    raw = await asyncio.to_thread(_docker, ["inspect", container_id])
    records = json.loads(raw)
    if len(records) != 1 or records[0].get("Id") != container_id:
        raise ValueError("task container inspection identity mismatch")
    if (
        records[0]["Config"].get("Labels", {}).get("io.factoryflowbench.owner")
        != runtime["container_owner"]
    ):
        raise ValueError("task container ownership mismatch")
    project = records[0]["Config"].get("Labels", {}).get("com.docker.compose.project")
    if not isinstance(project, str) or not re.fullmatch(
        r"[a-z0-9][a-z0-9_-]{0,127}", project
    ):
        raise ValueError("owned Compose project identity missing")
    ids = await asyncio.to_thread(
        _docker,
        [
            "ps",
            "--all",
            "--quiet",
            "--no-trunc",
            "--filter",
            "label=com.docker.compose.project=" + project,
        ],
    )
    expected_ids = _container_ids(ids)
    project_records = json.loads(
        await asyncio.to_thread(_docker, ["inspect", *expected_ids])
    )
    if {item["Id"] for item in project_records} != set(
        expected_ids
    ) or container_id not in expected_ids:
        raise ValueError("owned project observation is incomplete")
    retain_owned_containers(runtime, project_records, project=project)
    # Observation is not acceptance. Retain only ownership and mount metadata,
    # never environment values, before a rejected container can be torn down.
    _exclusive_json(
        Path(runtime["run_dir"]) / "container-observations.json",
        {
            "owner": runtime["container_owner"],
            "project": project,
            "containment_accepted": False,
            "containers": [
                {
                    "id": item["Id"],
                    "service": item["Config"]["Labels"]["com.docker.compose.service"],
                    "mounts": [
                        {
                            "type": mount["Type"],
                            "source": mount["Source"],
                            "destination": mount["Destination"],
                        }
                        for mount in item["Mounts"]
                    ],
                }
                for item in project_records
            ],
        },
    )
    main = next(item for item in project_records if item["Id"] == container_id)
    validate_container_inspect(
        main,
        run_dir=Path(runtime["run_dir"]),
        owner=runtime["container_owner"],
        logs_dir=logs_dir,
    )
    local_guard(runtime)
    _exclusive_json(
        Path(runtime["run_dir"]) / "broker-private/local-containment.json",
        {
            "container_id": container_id,
            "network_mode": "none",
            "cap_drop": ["ALL"],
            "control_socket_mounts": [],
            "stage_id": "initial",
            "lifecycle_complete": False,
            "evidence_source": "actual-docker-inspect-before-model-step",
        },
    )


def _container_ids(raw: str) -> list[str]:
    ids = raw.split()
    if any(not re.fullmatch(r"[0-9a-f]{64}", entry) for entry in ids) or len(
        ids
    ) != len(set(ids)):
        raise ValueError("owned container discovery mismatch")
    return ids


def retain_owned_containers(
    runtime: dict[str, Any], records: list[dict[str, Any]], *, project: str
) -> None:
    """Bind the observed complete project before the agent can finish/teardown."""
    if not records:
        raise ValueError("owned project has no observed services")
    identities = []
    for item in records:
        labels = item["Config"].get("Labels", {})
        if (
            labels.get("io.factoryflowbench.owner") != runtime["container_owner"]
            or labels.get("com.docker.compose.project") != project
            or labels.get("com.docker.compose.service")
            not in {"main", "harbor-docker-egress-control-sidecar"}
            or not re.fullmatch(r"[0-9a-f]{64}", item["Id"])
        ):
            raise ValueError("owned project service binding mismatch")
        identities.append(
            {"id": item["Id"], "service": labels["com.docker.compose.service"]}
        )
    if sum(item["service"] == "main" for item in identities) != 1:
        raise ValueError("exactly one owned task container required")
    _exclusive_json(
        Path(runtime["run_dir"]) / "owned-containers.json",
        {
            "owner": runtime["container_owner"],
            "project": project,
            "containers": identities,
            "verification_disabled": True,
        },
    )


def cleanup_owned_containers(
    runtime: dict[str, Any], run_dir: Path, *, producer_stopped: bool = True
) -> str:
    """Discover the complete bound project, including sidecars and replacement IDs.

    Owner labels cover startup failures before inspection. Retained project labels
    cover auxiliary survivors after normal teardown removed the main container.
    Shared images, volumes and networks are never globally pruned.
    """
    from codequalitybench.repository_task_drafts import STATIC_NO_NETWORK_TASK_IDS

    owner = runtime["container_owner"]
    static_no_network = (
        runtime.get("public_policy_version") == "bounded-cli-v1"
        and runtime.get("task_id") in STATIC_NO_NETWORK_TASK_IDS
    )
    result: dict[str, Any] = {"owner": owner, "containers": [], "status": "unverified"}
    try:
        selectors = ["label=io.factoryflowbench.owner=" + owner]
        retained = run_dir / "owned-containers.json"
        projects = set()
        if retained.exists():
            value = _load(retained)
            if value["owner"] != owner:
                raise ValueError("cleanup retained ownership mismatch")
            projects.add(value["project"])
        ids = set(
            _container_ids(
                _docker(
                    ["ps", "--all", "--quiet", "--no-trunc", "--filter", selectors[0]]
                )
            )
        )
        if ids:
            for item in json.loads(_docker(["inspect", *sorted(ids)])):
                labels = item["Config"].get("Labels", {})
                if labels.get("io.factoryflowbench.owner") != owner:
                    raise ValueError("cleanup discovery owner mismatch")
                projects.add(labels["com.docker.compose.project"])
        for project in sorted(projects):
            if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", project):
                raise ValueError("cleanup project mismatch")
            selector = "label=com.docker.compose.project=" + project
            selectors.append(selector)
            ids.update(
                _container_ids(
                    _docker(
                        ["ps", "--all", "--quiet", "--no-trunc", "--filter", selector]
                    )
                )
            )
        identities = []
        if ids:
            inspected = json.loads(_docker(["inspect", *sorted(ids)]))
            if {item["Id"] for item in inspected} != ids:
                raise ValueError("cleanup inspected identity mismatch")
            for item in inspected:
                labels = item["Config"].get("Labels", {})
                if static_no_network and (
                    labels.get("io.factoryflowbench.owner") != owner
                    or labels.get("com.docker.compose.service") != "main"
                ):
                    raise ValueError("static cleanup requires exact task ownership")
                if (
                    labels.get("com.docker.compose.project") not in projects
                    or labels.get("com.docker.compose.service")
                    not in {"main", "harbor-docker-egress-control-sidecar"}
                    or labels.get("io.factoryflowbench.owner") not in {None, owner}
                ):
                    raise ValueError("cleanup contains an unrelated service")
                identities.append(
                    {
                        "id": item["Id"],
                        "project": labels["com.docker.compose.project"],
                        "service": labels["com.docker.compose.service"],
                    }
                )
        _exclusive_json(
            run_dir / "cleanup-owned-ids.json",
            {"owner": owner, "containers": identities},
        )
        result["containers"] = identities
        if ids:
            _docker(["rm", "--force", *sorted(ids)])
        remaining = []
        for selector in selectors:
            remaining.extend(
                _container_ids(
                    _docker(
                        ["ps", "--all", "--quiet", "--no-trunc", "--filter", selector]
                    )
                )
            )
        if remaining:
            result["status"] = "owned-containers-remain"
        elif not producer_stopped:
            result["status"] = "unverified-controller-not-reaped"
        elif not projects:
            result["status"] = "unverified-no-project-binding"
        elif not cleanup_owned_networks(
            projects, run_dir, remove=not static_no_network
        ):
            result["status"] = "owned-networks-remain"
        else:
            result["status"] = "owned-container-absence-verified"
        result["owned_network_status"] = (
            "absence-verified"
            if result["status"] == "owned-container-absence-verified"
            else "unverified"
        )
        result["shared_images_volumes"] = "not-pruned"

    except Exception as error:  # noqa: BLE001 - retain sanitized cleanup failures
        result["error_type"] = type(error).__name__
    _exclusive_json(run_dir / "cleanup.json", result)
    return result["status"]


def local_guard(runtime: dict[str, Any], *, private_dir: Path | None = None) -> None:
    """One guard at dispatch, post-response, generated-exec and controller wait."""
    private = private_dir or Path(runtime["run_dir"]) / "broker-private"
    if runtime.get("public_policy_version") == "bounded-cli-v1":
        from codequalitybench.pilot.public_operator import public_guard

        public_guard(runtime, private_dir=private)
        return
    terminal = private / "terminal.json"
    reason = None
    if terminal.exists():
        raise LocalLunaStop("local-attempt-terminal")
    if (private / "REVOKED").exists():
        reason = "user-revoked"
    else:
        try:
            validate_local_runtime(runtime)
            if "permanent_state" in runtime:
                validate_attempt_binding(runtime, Path(runtime["permanent_state"]))
        except (ValueError, TypeError, KeyError, OSError):
            reason = "current-operator-policy-mismatch"
    if (
        reason is None
        and time.monotonic() - runtime["protected_origin"]
        >= runtime["max_wall_seconds"]
    ):
        reason = "local-deadline"
    if reason is not None:
        try:
            _exclusive_json(terminal, {"reason": reason})
        except FileExistsError:
            pass
        raise LocalLunaStop(reason)


class GuardedLocalEnvironment:
    """Local-only wrapper. Legacy HarborSyncEnvironment semantics are untouched."""

    def __init__(self, environment: Any, runtime: dict[str, Any]) -> None:
        self.environment = environment
        self.runtime = runtime

    async def exec(self, command: str, cwd: str | None = None, **kwargs: Any) -> Any:
        """Run one agent command with a finite, sandbox-enforced time limit.

        GNU ``timeout`` runs inside the task sandbox and signals the command's
        whole process group (TERM, then KILL). The host ``wait_for`` is only a
        backstop for a wedged sandbox exec. A timed-out command returns an
        observation (exit 124 plus a note) instead of ending the agent.
        """
        local_guard(self.runtime)
        remaining = (
            self.runtime["protected_origin"]
            + self.runtime["max_wall_seconds"]
            - time.monotonic()
        )
        limit = max(
            1,
            math.ceil(
                min(
                    self.runtime.get(
                        "command_timeout_seconds", DEFAULT_COMMAND_TIMEOUT_SECONDS
                    ),
                    remaining,
                )
            ),
        )
        bounded = shlex.join(
            [
                "timeout",
                f"--kill-after={COMMAND_KILL_AFTER_SECONDS}",
                str(limit),
                "bash",
                "-c",
                command,
            ]
        )
        started = time.monotonic()
        try:
            result = await asyncio.wait_for(
                self.environment.exec(bounded, cwd=cwd, **kwargs),
                timeout=limit
                + COMMAND_KILL_AFTER_SECONDS
                + COMMAND_RETURN_GRACE_SECONDS,
            )
        except TimeoutError:
            result = None
        except Exception:
            # A sandbox stopped at the wall deadline fails its exec; report the
            # deadline, not the resulting Modal/Docker error.
            local_guard(self.runtime)
            raise
        local_guard(self.runtime)
        # 124: TERM ended it; 137: KILL was needed after --kill-after.
        if result is None or (
            result.return_code in (COMMAND_TIMEOUT_RETURN_CODE, 137)
            and time.monotonic() - started >= limit
        ):
            return _timed_out_result(result, limit)
        return result


def _timed_out_result(result: Any, limit: int) -> Any:
    from harbor.environments.base import ExecResult  # type: ignore[import-untyped]

    note = f"Command timed out after {limit} seconds and was killed."
    stderr = getattr(result, "stderr", None)
    return ExecResult(
        stdout=getattr(result, "stdout", None),
        stderr=f"{stderr}\n{note}" if stderr else note,
        return_code=COMMAND_TIMEOUT_RETURN_CODE,
    )


def _terminal_marker_reason(private: Path) -> object:
    try:
        marker = json.loads((private / "terminal.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return marker.get("reason") if isinstance(marker, dict) else None


def _is_deadline_stop(runtime: Mapping[str, Any], stop: RuntimeError) -> bool:
    reason = stop.args[0] if stop.args else None
    if reason in ("public-attempt-terminal", "local-attempt-terminal"):
        reason = _terminal_marker_reason(Path(runtime["run_dir"]) / "broker-private")
    return reason in _DEADLINE_REASONS


def wait_local_controller(controller: Any, runtime: dict[str, Any]) -> int:
    # Runtime supervision, not a tool/harness polling loop. Each bounded wait
    # permits prompt revocation and current-policy checks while Harbor is active.
    code: int | None = None
    while True:
        try:
            local_guard(runtime)
        except RuntimeError as stop:
            if not _is_deadline_stop(runtime, stop):
                raise
            # Hard wall deadline: the controller kills its command, retains the
            # source and terminates the sandbox (its watchdog does so even when
            # an exec is blocked). Past this grace the caller kills it.
            grace_end = (
                runtime["protected_origin"]
                + runtime["max_wall_seconds"]
                + CONTROLLER_DEADLINE_GRACE_SECONDS
            )
            try:
                return controller.wait(timeout=max(0.0, grace_end - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise stop from None
        if code is not None:
            return code
        remaining = (
            runtime["protected_origin"] + runtime["max_wall_seconds"] - time.monotonic()
        )
        try:
            code = controller.wait(timeout=min(0.25, max(0.01, remaining)))
        except subprocess.TimeoutExpired:
            continue


async def enforce_stage_deadline(
    environment: Any, runtime: dict[str, Any], fired: asyncio.Event
) -> None:
    """Controller watchdog: terminate the sandbox once the wall deadline passed.

    The agent runs in a thread that cannot be cancelled; stopping the task
    environment makes any exec it is blocked on return. The deadline marker is
    written first, so the stage records ``limits_exceeded``.
    """
    deadline = (
        runtime["protected_origin"]
        + runtime["max_wall_seconds"]
        + STAGE_DEADLINE_WATCHDOG_SECONDS
    )
    await asyncio.sleep(max(0.0, deadline - time.monotonic()))
    fired.set()
    try:
        local_guard(runtime)
    except RuntimeError:
        pass  # The guard wrote (or found) the terminal deadline marker.
    await environment.stop(delete=True)


def stop_owned_controller(controller: Any) -> None:
    """Always kill the owned session group, even when its leader already exited."""
    try:
        os.killpg(controller.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        controller.wait(timeout=5)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        pass
    finally:
        try:
            os.killpg(controller.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        controller.wait(timeout=5)


def stop_owned_broker(broker: Any, runtime: Mapping[str, Any]) -> None:
    """Finalize broker-owned accounting, then terminate and kill if needed."""
    if broker.poll() is not None:
        return

    graceful_shutdown = False
    try:
        capability_file = Path(str(runtime["capability_file"]))
        _private(capability_file)
        capability = capability_file.read_text(encoding="utf-8").strip()
        if runtime.get("provider") == "claude-code":
            from codequalitybench.pilot.claude_gateway import finish_gateway

            finish_gateway(
                Path(str(runtime["socket_path"])),
                capability,
                timeout=BROKER_SHUTDOWN_TIMEOUT_SECONDS,
            )
        else:
            BrokerClient(
                socket_path=Path(str(runtime["socket_path"])),
                capability=capability,
                manifest_digest=str(runtime["manifest_digest"]),
                readiness_digest=str(runtime["readiness_digest"]),
                run_id=str(runtime["run_id"]) + "-finish",
                attempt=1,
                model=str(runtime["model"]),
                reasoning=str(runtime["reasoning"]),
                max_output_tokens=int(runtime["max_output_tokens_per_request"]),
                timeout_seconds=BROKER_SHUTDOWN_TIMEOUT_SECONDS,
            ).finish()
    except Exception:  # noqa: BLE001 - finalization failure must fail closed
        graceful_shutdown = False
    else:
        graceful_shutdown = True

    if graceful_shutdown:
        try:
            broker.wait(timeout=BROKER_SHUTDOWN_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            graceful_shutdown = False
        else:
            return

    if broker.poll() is None:
        broker.terminate()
        try:
            broker.wait(timeout=BROKER_SHUTDOWN_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            broker.kill()
            broker.wait(timeout=BROKER_SHUTDOWN_TIMEOUT_SECONDS)


def _cancel_local_operator(signum: int, frame: Any) -> None:
    del signum, frame
    # A second SIGTERM must not interrupt the finite owned cleanup.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise LocalLunaStop("operator-sigterm")


async def retain_local_source(environment: Any, runtime: dict[str, Any]) -> None:
    """Read-only artifact download, never import/execute the generated source."""
    from codequalitybench.repository_task_drafts import (
        DRAFT_TASK_IDS,
        LIFECYCLE_TASK_IDS,
    )
    from codequalitybench.repository_tasks import REPOSITORY_TASK_IDS

    destination = Path(runtime["run_dir"]) / "artifacts"
    destination.mkdir(mode=0o700, exist_ok=True)
    status = {"source_status": "missing", "grade_status": "ungraded"}
    if runtime["operator_input"]["limits"]["task_id"] in (
        REPOSITORY_TASK_IDS | DRAFT_TASK_IDS | LIFECYCLE_TASK_IDS
    ):
        from codequalitybench.pilot.repository_runtime import retain_repository_source

        try:
            repository_status = await retain_repository_source(environment, destination)
        except Exception as error:  # noqa: BLE001 - retain truthful sanitized missingness
            repository_status = {**status, "error_type": type(error).__name__}
        _exclusive_json(destination / "retention.json", repository_status)
        return
    try:
        await asyncio.wait_for(
            environment.download_file(
                "/app/scheduler.ts"
                if is_dag(runtime["operator_input"])
                else "/app/projection.py"
                if is_medium(runtime["operator_input"])
                else "/app/headermap.go"
                if runtime["operator_input"]["limits"]["task_id"] == SIMPLE002_TASK
                else "/app/diagnostic_bag.py",
                destination / "final-source",
            ),
            timeout=5,
        )
        source = destination / "final-source"
        if source.is_symlink() or not source.is_file():
            raise ValueError("source artifact is not a regular file")
        source.chmod(0o600)
        status["source_status"] = "retained-not-executed"
    except Exception as error:  # noqa: BLE001 - sanitized artifact missingness
        status["error_type"] = type(error).__name__
    _exclusive_json(destination / "retention.json", status)


def cleanup_owned_networks(
    projects: set[str], run_dir: Path, *, remove: bool = True
) -> bool:
    """Remove legacy empty project networks, or only verify static-mode absence."""
    networks = []
    for project in sorted(projects):
        raw = _docker(
            [
                "network",
                "ls",
                "--quiet",
                "--no-trunc",
                "--filter",
                "label=com.docker.compose.project=" + project,
            ]
        )
        ids = _container_ids(raw)
        if not ids:
            continue
        if not remove:
            return False
        values = json.loads(_docker(["network", "inspect", *ids]))
        if {value["Id"] for value in values} != set(ids):
            raise ValueError("owned network inspection identity mismatch")
        for value in values:
            if value.get("Labels", {}).get("com.docker.compose.project") != project:
                raise ValueError("unrelated network denied")
            if value.get("Containers") != {}:
                return False
            networks.append({"id": value["Id"], "project": project})
    _exclusive_json(run_dir / "cleanup-owned-networks.json", {"networks": networks})
    if networks:
        _docker(["network", "rm", *(item["id"] for item in networks)])
    for project in sorted(projects):
        if _docker(
            [
                "network",
                "ls",
                "--quiet",
                "--no-trunc",
                "--filter",
                "label=com.docker.compose.project=" + project,
            ]
        ).strip():
            return False
    return True


_LOCAL_EXIT_STATUSES = frozenset(
    {"Submitted", "LimitsExceeded", "TimeExceeded", "RepeatedFormatError", "AgentError"}
)


def retain_agent_outcome(runtime: dict[str, Any], status: object) -> None:
    """Host controller evidence, never the task-writable agent-log summary."""
    safe_status = (
        status
        if isinstance(status, str) and status in _LOCAL_EXIT_STATUSES
        else "Unknown"
    )
    _exclusive_json(
        Path(runtime["run_dir"]) / "broker-private/agent-outcome.json",
        {"container_owner": runtime["container_owner"], "exit_status": safe_status},
    )


def read_agent_outcome(run_dir: Path) -> dict[str, Any]:
    evidence: dict[str, Any] = {"agent_exit_status": "Unknown"}
    try:
        path = run_dir / "broker-private/agent-outcome.json"
        _private(path)
        agent = _load(path)
        runtime = _load(run_dir / "runtime.json")
        if agent.get("container_owner") != runtime["container_owner"]:
            raise ValueError("unbound-agent-outcome")
        status = agent.get("exit_status")
        if not isinstance(status, str) or status not in _LOCAL_EXIT_STATUSES:
            raise ValueError("unknown-agent-outcome")
        evidence["agent_exit_status"] = status
        if status != "Submitted":
            evidence["agent_terminal_reason"] = f"agent-{status}"
            return evidence
        # Harbor CLI exit zero is not trial success. Read only the controller's
        # trial result, outside the task-writable logs/artifact mount subtrees.
        trials = list((run_dir / "harbor-jobs").glob("*/*/result.json"))
        if len(trials) != 1:
            raise ValueError("missing-or-ambiguous-trial-outcome")
        trial_path = trials[0]
        if any(p.is_symlink() for p in (trial_path, *trial_path.parents)):
            raise ValueError("unsafe-trial-outcome")
        trial = _load(trial_path)
        if trial.get("exception_info") is not None:
            evidence["agent_terminal_reason"] = "harbor-trial-error"
        elif (
            "exception_info" not in trial
            or not trial.get("finished_at")
            or (trial.get("agent_result") or {}).get("metadata", {}).get("exit_status")
            != "Submitted"
        ):
            raise ValueError("incomplete-trial-outcome")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        evidence["agent_terminal_reason"] = "missing-or-invalid-agent-outcome"
    return evidence
