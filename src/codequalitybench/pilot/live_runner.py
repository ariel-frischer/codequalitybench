"""Private, explicit-path runner for the exact policy-defined study matrix.

This module is deliberately absent from the public CLI. Admission is completed
before authentication material, provider preflight, attempt reservation, Docker,
or Harbor is touched. Every runtime artifact path must be outside Git.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from codequalitybench.evidence.integrity import IntegrityError, validate_evidence_graph
from codequalitybench.pilot.approval import (
    ApprovalRequest,
    IssuerTrust,
    SignedApprovalReceipt,
    require_external_path,
)
from codequalitybench.pilot.broker import (
    DEFAULT_STAGE_WALL_SECONDS,
    PRIVATE_PILOT_LEDGER_PATH,
    BrokerClient,
)
from codequalitybench.pilot.cloud_ledger import SingularCapContract
from codequalitybench.pilot.core import ActivationRecord, admit_private_pilot
from codequalitybench.pilot.evidence import secret_scan
from codequalitybench.pilot.harbor_core_input import materialize_harbor_core_input
from codequalitybench.pilot.launcher import build_broker_sandbox_command
from codequalitybench.pilot.ledger import validate_historical_ledger
from codequalitybench.pilot.live_policy import (
    DAG_RUNTIME_IMAGE,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PACKAGE_IDENTITY as PRIVATE_PACKAGE_IDENTITY,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_ID as PRIVATE_PILOT_ID,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_POLICY as PRIVATE_PILOT_POLICY,
)
from codequalitybench.pilot.orchestrator import (
    build_controller_environment,
    resolve_harbor_executable,
    resolve_project_environment,
)
from codequalitybench.pilot.private_harbor_ec2_adapter import (
    EC2RunBindings,
    OwnedEC2Resources,
    V2TerminalError,
    build_harbor_ec2_command,
    execute_harbor_ec2,
)
from codequalitybench.pilot.private_harbor_workflow import (
    v2_runtime_fields,
    verify_runtime_caps,
)
from codequalitybench.pilot.readiness import (
    RevisionBoundReadinessReceipt,
    StudyReadinessBindings,
    build_study_readiness_bindings,
    generate_offline_readiness_receipt,
    verify_clean_repository_revision,
)
from codequalitybench.pilot.report import render_reports
from codequalitybench.quality.postprocess import (
    CorePostprocessError,
    attach_core_quality,
)
from codequalitybench.validation.private_pilot_contract import (
    AuthorizedCell,
    PrivatePilotError,
)
from codequalitybench.validation.stage_delivery import (
    StageDeliveryError,
    validate_disclosure,
    validate_successor,
)

LUNA_TASKS = (
    "medium-001-deterministic-dag-scheduler",
    "medium-002-idempotent-event-projection",
)
PROSPECTIVE_TASKS = tuple(
    dict.fromkeys(cell.task_id for cell in PRIVATE_PILOT_POLICY.cells)
)
LEGACY_MATERIALIZATION_TASKS = (
    "simple-001-diagnostic-bag",
    "simple-002-canonical-header-map",
)
PYTHON_IMAGE = (
    "python@sha256:9d7f287598e1a5a978c015ee176d8216435aaf335ed69ac3c38dd1bbb10e8d64"
)
GO_IMAGE = (
    "golang@sha256:dbeddb5e728ea4b5ba7920574413e311025ffa42d196793857e4d160e8dfe60d"
)
NODE_IMAGE = DAG_RUNTIME_IMAGE
LEDGER_PATH = PRIVATE_PILOT_LEDGER_PATH
MANDATORY_EVIDENCE_KINDS = (
    "git",
    "trajectory",
    "verifier",
    "budget",
    "retention",
    "redaction",
    "cleanup",
)


def bind_evidence_manifest(
    report: Mapping[str, Any],
    *,
    manifest: Mapping[str, Any] | None,
    records: Mapping[str, Mapping[str, Any]],
    payloads: Mapping[str, bytes] | None = None,
) -> dict[str, Any]:
    """Bind static canonical evidence without changing operational outcome state.

    This pure function performs no runner, provider, credential, model, agent,
    container, benchmark, storage, or network action. Missing or invalid evidence
    remains explicit while the original terminal status and verifier gates remain
    independently recordable.
    """

    result = deepcopy(dict(report))
    if manifest is None:
        result["evidence"] = {
            "manifest_id": None,
            "state": "missing",
            "complete": False,
            "unresolved_obligations": list(MANDATORY_EVIDENCE_KINDS),
            "diagnostic_code": "FFB-EVIDENCE-MANIFEST-MISSING",
        }
        return result

    manifest_id = manifest.get("id")
    bound = manifest.get("bound_identities")
    expected_runner_id = (
        bound.get("runner_result_id") if isinstance(bound, Mapping) else None
    )
    if report.get("id") != expected_runner_id:
        result["evidence"] = {
            "manifest_id": manifest_id,
            "state": "invalid",
            "complete": False,
            "unresolved_obligations": list(MANDATORY_EVIDENCE_KINDS),
            "diagnostic_code": "FFB-EVIDENCE-RUNNER-IDENTITY-MISMATCH",
        }
        return result

    try:
        validate_evidence_graph(manifest, records, payloads=payloads)
    except IntegrityError as error:
        result["evidence"] = {
            "manifest_id": manifest_id,
            "state": "invalid",
            "complete": False,
            "unresolved_obligations": list(MANDATORY_EVIDENCE_KINDS),
            "diagnostic_code": error.code.value,
        }
        return result

    obligations = manifest.get("obligations", [])
    obligation_states = {
        str(item.get("obligation_kind")): str(item.get("state"))
        for item in obligations
        if isinstance(item, Mapping) and item.get("required") is True
    }
    unresolved = [
        kind
        for kind in MANDATORY_EVIDENCE_KINDS
        if obligation_states.get(kind) != "complete"
    ]
    manifest_state = str(manifest.get("evidence_state", "invalid"))
    complete = manifest_state == "complete" and not unresolved
    result["evidence"] = {
        "manifest_id": manifest_id,
        "state": manifest_state,
        "complete": complete,
        "unresolved_obligations": unresolved,
        "diagnostic_code": None if complete else "FFB-EVIDENCE-INCOMPLETE",
    }
    return result


DAG_VERIFIER = """import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { schedule, replan, ScheduleError } from "/app/scheduler.ts";

const cases = (name) => JSON.parse(readFileSync(`/tests/${name}`, "utf8")).cases;
assert.deepEqual(cases("visible-cases.json"), ["chain", "diamond", "permutation", "duplicate", "missing_dependency", "cycle"]);
assert.deepEqual(cases("stage-2.json"), ["single_resource_cap", "mixed_resources", "invalid_capacity", "prior_behavior"]);
assert.deepEqual(cases("stage-3.json"), ["completed_prefix", "unknown_completed", "generated_dags", "prior_behavior"]);

const diamond = [
  {id: "d", dependsOn: ["c", "b"]},
  {id: "b", dependsOn: ["a"], resource: "cpu"},
  {id: "a", dependsOn: []},
  {id: "c", dependsOn: ["a"], resource: "cpu"},
];
assert.deepEqual(schedule(diamond), [["a"], ["b", "c"], ["d"]]);
assert.deepEqual(schedule([...diamond].reverse()), [["a"], ["b", "c"], ["d"]]);
assert.deepEqual(schedule(diamond, {cpu: 1}), [["a"], ["b"], ["c"], ["d"]]);
assert.deepEqual(replan(diamond, ["a"], {cpu: 1}), [["b"], ["c"], ["d"]]);

const mixedResources = [
  {id: "root", dependsOn: []},
  {id: "cpu-a", dependsOn: ["root"], resource: "cpu"},
  {id: "cpu-b", dependsOn: ["root"], resource: "cpu"},
  {id: "io-a", dependsOn: ["root"], resource: "io"},
];
assert.deepEqual(
  schedule(mixedResources, {cpu: 1, io: 1}),
  [["root"], ["cpu-a", "io-a"], ["cpu-b"]],
);

for (let size = 1; size <= 12; size += 1) {
  const generated = Array.from({length: size}, (_, index) => ({
    id: `task-${String(index).padStart(2, "0")}`,
    dependsOn: index === 0 ? [] : [`task-${String(index - 1).padStart(2, "0")}`],
  }));
  const expected = generated.map((task) => [task.id]);
  assert.deepEqual(schedule([...generated].reverse()), expected);
}

for (const [operation, code] of [
  [() => schedule([{id: "a", dependsOn: []}, {id: "a", dependsOn: []}]), "duplicate_task"],
  [() => schedule([{id: "a", dependsOn: ["missing"]}]), "missing_dependency"],
  [() => schedule([{id: "a", dependsOn: ["b"]}, {id: "b", dependsOn: ["a"]}]), "cycle"],
  [() => schedule([{id: "a", dependsOn: [], resource: "cpu"}], {cpu: 0}), "invalid_capacity"],
  [() => replan([{id: "a", dependsOn: []}], ["missing"]), "unknown_completed_task"],
]) {
  let actual = null;
  try { operation(); } catch (error) {
    assert.ok(error instanceof ScheduleError);
    actual = error.code;
  }
  assert.equal(actual, code);
}
"""

EVENT_VERIFIER = """from __future__ import annotations

import json
from pathlib import Path

from projection import AccountProjection, ProjectionError


def cases(name):
    return json.loads((Path("/tests") / name).read_text())["cases"]


assert cases("stage-2.json") == [
    "v1_v2_aliases",
    "legacy_snapshot_restore",
    "unsupported_version",
    "prior_behavior",
]
assert cases("stage-3.json") == [
    "truncated_snapshot",
    "missing_snapshot",
    "corrupt_snapshot",
    "prior_behavior",
]


def rejected(projection, event, code):
    before = projection.snapshot()
    try:
        projection.apply(event)
    except ProjectionError as error:
        assert code in str(error)
    else:
        raise AssertionError(f"expected {code}")
    assert projection.snapshot() == before


projection = AccountProjection()
deposit = {"id": "e1", "sequence": 1, "version": 1, "type": "deposit", "amount": 10}
assert projection.apply(deposit) is True
before_duplicate_delivery = projection.snapshot()
assert projection.apply(dict(deposit)) is False  # duplicate_delivery
assert projection.snapshot() == before_duplicate_delivery
rejected(projection, {"id": "e3", "sequence": 3, "version": 1, "type": "withdraw", "amount": 1}, "out_of_order")
rejected(projection, {"id": "e2", "sequence": 2, "version": 1, "type": "withdraw", "amount": 11}, "insufficient_funds")
rejected(projection, {"id": "e2", "sequence": 2, "version": 99, "type": "credited", "amount": 1}, "unsupported_event")
assert projection.apply({"id": "e2", "sequence": 2, "version": 2, "type": "debited", "amount": 4})
expected = b'{"balance":6,"closed":false,"next_sequence":3,"schema_version":2,"seen_event_ids":["e1","e2"]}'
assert projection.snapshot() == expected
assert AccountProjection.restore(expected).snapshot() == expected

legacy_snapshot = b'{"balance":5,"closed":false,"last_sequence":1,"schema_version":1,"seen":["e1"]}'
legacy = AccountProjection.restore(legacy_snapshot)
assert legacy.apply({"id": "e2", "sequence": 2, "version": 2, "type": "credited", "amount": 3})
assert legacy.balance == 8

try:
    AccountProjection.restore(b'{"schema_version":99}')
except ProjectionError as error:
    assert "unsupported_snapshot_version" in str(error)
else:
    raise AssertionError("expected unsupported_snapshot_version")

events = [
    {"id": "e1", "sequence": 1, "version": 1, "type": "deposit", "amount": 5},
    {"id": "e2", "sequence": 2, "version": 2, "type": "debited", "amount": 2},
    {"id": "e3", "sequence": 3, "version": 2, "type": "closed"},
]
for truncated_snapshot in (None, b'{"balance":5'):
    replay_recovery = AccountProjection.recover(truncated_snapshot, events)
    assert replay_recovery.balance == 3
    assert replay_recovery.closed is True
    assert replay_recovery.next_sequence == 4
"""


class _Pollable(Protocol):
    def poll(self) -> int | None: ...


class CellExecutionError(RuntimeError):
    """A safe phase/type-only cell failure that never retains exception text."""

    def __init__(self, phase: str, error: BaseException) -> None:
        self.phase = phase
        self.error_code = type(error).__name__
        if isinstance(error, V2TerminalError):
            self.terminal_receipt = error.terminal_receipt
            self.error_code = (
                self.terminal_receipt["operational"]["error_class"]
                or self.terminal_receipt["cleanup"]["error_class"]
                or "V2TerminalError"
            )
        super().__init__(f"{phase} failed")


@contextmanager
def _failure_phase(phase: str):
    try:
        yield
    except CellExecutionError:
        raise
    except Exception as error:
        raise CellExecutionError(phase, error) from error


def _failure_evidence(error: BaseException) -> dict[str, Any]:
    if isinstance(error, CellExecutionError):
        evidence: dict[str, Any] = {
            "error_code": error.error_code,
            "failure_phase": error.phase,
        }
        if hasattr(error, "terminal_receipt"):
            evidence["terminal_receipt"] = error.terminal_receipt
        return evidence
    return {"error_code": type(error).__name__, "failure_phase": "unclassified"}


def _utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _cell_run_id(cell: AuthorizedCell) -> str:
    return f"{cell.task_id}-{cell.profile_id}-{cell.replicate_id}"


def _short_socket_directory() -> Path:
    runtime_value = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime_value:
        raise RuntimeError("XDG_RUNTIME_DIR is required for the live broker socket")
    runtime_root = Path(runtime_value)
    runtime_stat = runtime_root.lstat()
    if (
        runtime_root.is_symlink()
        or not runtime_root.is_dir()
        or runtime_stat.st_uid != os.getuid()
        or runtime_stat.st_mode & 0o077
    ):
        raise RuntimeError("XDG_RUNTIME_DIR must be a private operator directory")
    broker_root = runtime_root / "factoryflowbench"
    broker_root.mkdir(mode=0o700, exist_ok=True)
    broker_stat = broker_root.lstat()
    if (
        broker_root.is_symlink()
        or not broker_root.is_dir()
        or broker_stat.st_uid != os.getuid()
        or broker_stat.st_mode & 0o077
    ):
        raise RuntimeError("broker socket root must be a private operator directory")
    socket_dir = Path(tempfile.mkdtemp(prefix="b-", dir=broker_root))
    socket_path = socket_dir / "broker.sock"
    if len(os.fsencode(socket_path)) >= 108:
        shutil.rmtree(socket_dir)
        raise RuntimeError("broker Unix socket path exceeds the platform limit")
    return socket_dir


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise PrivatePilotError(f"{path} must contain one JSON object")
    return value


def _write_json(path: Path, value: object, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    os.chmod(path, mode)


def _parse_time(value: str) -> datetime:
    if not value.endswith("Z") or "." in value:
        raise PrivatePilotError("timestamps must be UTC RFC 3339 whole seconds")
    return datetime.fromisoformat(value).astimezone(UTC)


def _bind_ledger_history(
    check_digests: Mapping[str, str], history_digest: str
) -> dict[str, str]:
    checks = dict(check_digests)
    checks["private-pilot-ledger-history"] = history_digest
    return checks


def _approval_request(value: Mapping[str, Any]) -> ApprovalRequest:
    return ApprovalRequest.from_mapping(value)


def load_approval(path: Path) -> SignedApprovalReceipt:
    value = _json(path)
    if set(value) != {"request", "signed_at", "signatures", "receipt_digest"}:
        raise PrivatePilotError("approval receipt contains missing or unknown fields")
    request_value = value.get("request")
    signatures = value.get("signatures")
    if not isinstance(request_value, dict) or not isinstance(signatures, list):
        raise PrivatePilotError("approval receipt is malformed")
    return SignedApprovalReceipt(
        request=_approval_request(request_value),
        signed_at=str(value["signed_at"]),
        signatures=tuple(str(item) for item in signatures),
        receipt_digest=str(value["receipt_digest"]),
    )


def load_issuer_trust(path: Path) -> IssuerTrust:
    value = _json(path)
    return IssuerTrust(
        issuer_id=str(value["issuer_id"]),
        public_key=str(value["public_key"]),
        public_key_fingerprint=str(value["public_key_fingerprint"]),
        revocation_snapshot_digest=str(value["revocation_snapshot_digest"]),
        revocation_snapshot_at=str(value["revocation_snapshot_at"]),
        revoked=bool(value.get("revoked", False)),
    )


def load_activation(path: Path) -> ActivationRecord:
    value = _json(path)
    return ActivationRecord(**value)


def load_policy_summary(path: Path) -> None:
    value = _json(path)
    expected = {
        "policy_id": PRIVATE_PILOT_ID,
        "policy_digest": PRIVATE_PILOT_POLICY.digest,
        "matrix_digest": PRIVATE_PILOT_POLICY.matrix_digest,
    }
    if value != expected:
        raise PrivatePilotError("external policy summary does not match current policy")


def load_readiness(path: Path) -> RevisionBoundReadinessReceipt:
    value = _json(path)
    value["dependent_identities"] = tuple(value["dependent_identities"])
    value["check_digests"] = tuple(tuple(item) for item in value["check_digests"])
    bindings = value.get("study_bindings")
    if not isinstance(bindings, dict):
        raise PrivatePilotError("readiness study bindings are malformed")
    bindings["task_lifecycle_identities"] = tuple(
        tuple(item) for item in bindings["task_lifecycle_identities"]
    )
    bindings["governance_receipt_identities"] = tuple(
        bindings["governance_receipt_identities"]
    )
    bindings["retained_result_identities"] = tuple(
        bindings["retained_result_identities"]
    )
    value["study_bindings"] = StudyReadinessBindings(**bindings)
    return RevisionBoundReadinessReceipt(**value)


def prepare_readiness(
    repository: Path,
    output_dir: Path,
    *,
    now: datetime,
    check_results: Mapping[str, object],
    ledger_path: Path = LEDGER_PATH,
) -> tuple[Path, Path]:
    """Create fresh non-authorizing activation/readiness outside Git."""
    repository = repository.resolve()
    output_dir = require_external_path(output_dir, repository)
    if output_dir.exists():
        raise PrivatePilotError("readiness output directory must be fresh")
    output_dir.mkdir(parents=True, mode=0o700)
    revision = verify_clean_repository_revision(repository)
    offline = generate_offline_readiness_receipt(repository)
    activation = ActivationRecord.create(
        policy_digest=PRIVATE_PILOT_POLICY.digest,
        package_identity=PRIVATE_PACKAGE_IDENTITY,
        repository_revision=revision,
    )
    ledger_baseline = validate_historical_ledger(ledger_path)
    checks = _bind_ledger_history(offline.check_digests, ledger_baseline)
    study_bindings = build_study_readiness_bindings(
        repository,
        ledger_path=ledger_path,
        check_results=check_results,
        repository_revision=revision,
    )
    checks["feature-check-registry"] = study_bindings.check_registry_digest
    checks["feature-check-results"] = study_bindings.check_results_digest
    readiness = RevisionBoundReadinessReceipt.create(
        policy_digest=PRIVATE_PILOT_POLICY.digest,
        package_identity=PRIVATE_PACKAGE_IDENTITY,
        repository_revision=revision,
        activation_digest=activation.activation_digest,
        dependent_identities=offline.dependent_identities,
        check_digests=checks,
        study_bindings=study_bindings,
        created_at=now,
        valid_from=now,
        expires_at=now + timedelta(hours=24),
    )
    activation_path = output_dir / "activation.json"
    readiness_path = output_dir / "readiness.json"
    _write_json(activation_path, asdict(activation))
    readiness_value = asdict(readiness)
    readiness_value["dependent_identities"] = list(readiness.dependent_identities)
    readiness_value["check_digests"] = [list(item) for item in readiness.check_digests]
    _write_json(readiness_path, readiness_value)
    return activation_path, readiness_path


def _luna_cells() -> tuple[AuthorizedCell, ...]:
    cells = tuple(
        cell
        for cell in PRIVATE_PILOT_POLICY.cells
        if cell.task_id in LUNA_TASKS
        and cell.model == "gpt-5.6-luna"
        and cell.reasoning_effort == "max"
    )
    if len(cells) != 2:
        raise PrivatePilotError("private-pilot-v1 Luna scope is not exactly two cells")
    return cells


def _prospective_cells() -> tuple[AuthorizedCell, ...]:
    """Return every and only pending prospective member in canonical matrix order."""

    PRIVATE_PILOT_POLICY.validate()
    cells = tuple(
        cell
        for cell in PRIVATE_PILOT_POLICY.cells
        if cell.execution_disposition == "prospective" and cell.state == "pending"
    )
    if cells != PRIVATE_PILOT_POLICY.cells or len(cells) != 10:
        raise PrivatePilotError("private-pilot-v1 prospective matrix is incomplete")
    if len({cell.digest for cell in cells}) != len(cells):
        raise PrivatePilotError("private-pilot-v1 prospective matrix is ambiguous")
    return cells


def admit_luna_cells(
    *,
    repository: Path,
    activation: ActivationRecord,
    readiness: RevisionBoundReadinessReceipt,
    approval: SignedApprovalReceipt,
    issuer_trust: IssuerTrust,
    now: datetime,
    check_results: Mapping[str, object],
    ledger_path: Path = LEDGER_PATH,
) -> tuple[AuthorizedCell, ...]:
    revision = verify_clean_repository_revision(repository)
    if revision != activation.repository_revision:
        raise PrivatePilotError("live runner revision does not match activation")
    offline = generate_offline_readiness_receipt(repository)
    if offline.repository_revision != revision:
        raise PrivatePilotError("live runner readiness revision drifted")
    admitted: list[AuthorizedCell] = []
    ledger_baseline = validate_historical_ledger(ledger_path)
    checks = _bind_ledger_history(offline.check_digests, ledger_baseline)
    study_bindings = build_study_readiness_bindings(
        repository,
        ledger_path=ledger_path,
        check_results=check_results,
        repository_revision=revision,
    )
    checks["feature-check-registry"] = study_bindings.check_registry_digest
    checks["feature-check-results"] = study_bindings.check_results_digest
    for cell in _luna_cells():
        request = asdict(cell) | {"policy_id": PRIVATE_PILOT_ID}
        admitted.append(
            admit_private_pilot(
                request=request,
                policy_digest=PRIVATE_PILOT_POLICY.digest,
                activation=activation,
                readiness=readiness,
                approval=approval,
                issuer_trust=issuer_trust,
                readiness_dependent_identities=offline.dependent_identities,
                readiness_check_digests=checks,
                readiness_study_bindings=study_bindings,
                now=now,
            )
        )
    return tuple(admitted)


def admit_study_cells(
    *,
    repository: Path,
    activation: ActivationRecord,
    readiness: RevisionBoundReadinessReceipt,
    approval: SignedApprovalReceipt,
    issuer_trust: IssuerTrust,
    now: datetime,
    check_results: Mapping[str, object],
    ledger_path: Path = LEDGER_PATH,
) -> tuple[AuthorizedCell, ...]:
    """Admit all ten immutable prospective cells before any protected activity."""

    revision = verify_clean_repository_revision(repository)
    if revision != activation.repository_revision:
        raise PrivatePilotError("private runner revision does not match activation")
    offline = generate_offline_readiness_receipt(repository)
    if offline.repository_revision != revision:
        raise PrivatePilotError("private runner readiness revision drifted")
    ledger_baseline = validate_historical_ledger(ledger_path)
    checks = _bind_ledger_history(offline.check_digests, ledger_baseline)
    study_bindings = build_study_readiness_bindings(
        repository,
        ledger_path=ledger_path,
        check_results=check_results,
        repository_revision=revision,
    )
    checks["feature-check-registry"] = study_bindings.check_registry_digest
    checks["feature-check-results"] = study_bindings.check_results_digest
    admitted = tuple(
        admit_private_pilot(
            request=asdict(cell) | {"policy_id": PRIVATE_PILOT_ID},
            policy_digest=PRIVATE_PILOT_POLICY.digest,
            activation=activation,
            readiness=readiness,
            approval=approval,
            issuer_trust=issuer_trust,
            readiness_dependent_identities=offline.dependent_identities,
            readiness_check_digests=checks,
            readiness_study_bindings=study_bindings,
            now=now,
        )
        for cell in _prospective_cells()
    )
    if admitted != _prospective_cells():
        raise PrivatePilotError("private runner admission changed matrix membership")
    return admitted


def _copy_tree(source: Path, destination: Path) -> None:
    shutil.copytree(source, destination, dirs_exist_ok=False)


INITIAL_PYTHON_VERIFIER = """import inspect
import runpy
import sys
import unittest

namespace = runpy.run_path(sys.argv[1])
checks = [
    unittest.FunctionTestCase(value, description=name)
    for name, value in sorted(namespace.items())
    if name.startswith("test_") and inspect.isfunction(value)
]
if not checks:
    raise SystemExit("no initial checks discovered")
result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(checks))
raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 else 1)
"""


def materialize_harbor_task(
    repository: Path,
    task_id: str,
    destination: Path,
    *,
    mode: str = "legacy_single_file",
    whole_tree_scope=None,
    owned_parent=None,
    whole_tree_baseline=None,
    whole_tree_patch: bytes | None = None,
) -> Path:
    """Materialize legacy assets, initial simple checks, or an inert OFFLINE tree.

    OFFLINE arguments are exact direct-child names under an already-owned open
    capability. This branch never creates runner scripts or enables dispatch.
    initial_simple explicitly grades only disclosed initial checks for the two
    simple fixtures, never lifecycle completion. Legacy output is historical and
    unchanged. Selecting a materialization mode grants no execution authority.
    """
    if mode == "OFFLINE":
        from codequalitybench.pilot.harbor_core_input import materialize_offline_tree

        return materialize_offline_tree(
            source=str(repository),
            destination=str(destination),
            scope=whole_tree_scope,
            owned_parent=owned_parent,
            baseline=whole_tree_baseline,
            patch=whole_tree_patch,
        )
    if mode not in {"legacy_single_file", "initial_simple"} or any(
        value is not None
        for value in (
            whole_tree_scope,
            owned_parent,
            whole_tree_baseline,
            whole_tree_patch,
        )
    ):
        raise ValueError("whole-tree materialization requires explicit OFFLINE mode")
    initial_simple = mode == "initial_simple"
    if initial_simple and task_id not in LEGACY_MATERIALIZATION_TASKS:
        raise PrivatePilotError("initial_simple requires a simple fixture")
    if task_id not in PROSPECTIVE_TASKS + LEGACY_MATERIALIZATION_TASKS:
        raise PrivatePilotError(
            "runner fixture materialization task is not allowlisted"
        )
    source = repository / "benchmarks" / "tasks" / task_id
    if destination.exists():
        raise PrivatePilotError("task materialization destination must not exist")
    (destination / "environment").mkdir(parents=True)
    (destination / "tests").mkdir()
    shutil.copy2(source / "visible" / "TASK.md", destination / "instruction.md")
    _copy_tree(
        source / "visible" / "repository", destination / "environment" / "repository"
    )
    _copy_tree(source / "visible" / "repository", destination / "tests" / "repository")

    extra_copies: list[tuple[Path, str]] = []
    if task_id == "simple-001-diagnostic-bag":
        image = PYTHON_IMAGE
        final_file = "diagnostic_bag.py"
        visible_name = "test_diagnostic_bag.py"
        shutil.copy2(
            source / "visible" / "tests" / visible_name,
            destination / "tests" / visible_name,
        )
        visible_copy = f"COPY {visible_name} /tests/{visible_name}\n"
        prepare_hidden = ":"
        if initial_simple:
            (destination / "tests" / "verify_initial.py").write_text(
                INITIAL_PYTHON_VERIFIER
            )
            visible_command = (
                f"PYTHONPATH=/app python /tests/verify_initial.py /tests/{visible_name}"
            )
            hidden_command = ":"
            verifier_copy = "COPY verify_initial.py /tests/verify_initial.py\n"
        else:
            visible_command = f"PYTHONPATH=/app python /tests/{visible_name} -v"
            hidden_name = "test_future_diagnostic_bag.py"
            shutil.copy2(
                source / "sealed" / "tests" / hidden_name,
                destination / "tests" / hidden_name,
            )
            hidden_command = f"PYTHONPATH=/app python /tests/{hidden_name} -v"
            verifier_copy = f"COPY {hidden_name} /tests/{hidden_name}\n"
    elif task_id == "simple-002-canonical-header-map":
        image = GO_IMAGE
        final_file = "headermap.go"
        visible_copy = ""
        if initial_simple:
            visible_command = "go test -v ./..."
            prepare_hidden = ":"
            hidden_command = ":"
            verifier_copy = ""
        else:
            visible_command = "go test ./..."
            hidden_name = "headermap_future_test.go"
            shutil.copy2(
                source / "sealed" / hidden_name, destination / "tests" / hidden_name
            )
            prepare_hidden = (
                "cp -a /app /tmp/hidden-app && "
                "cp /tests/headermap_future_test.go /tmp/hidden-app/ && "
                "chmod -R a-w /tmp/hidden-app"
            )
            hidden_command = "(cd /tmp/hidden-app && go test ./...)"
            verifier_copy = f"COPY {hidden_name} /tests/{hidden_name}\n"
    elif task_id == "medium-001-deterministic-dag-scheduler":
        image = NODE_IMAGE
        final_file = "scheduler.ts"
        visible_copy = ""
        visible_command = "node /tests/verify.mjs"
        prepare_hidden = ":"
        hidden_command = ":"
        verifier_copy = (
            "COPY verify.mjs /tests/verify.mjs\n"
            "COPY visible-cases.json /tests/visible-cases.json\n"
            "COPY stage-2.json /tests/stage-2.json\n"
            "COPY stage-3.json /tests/stage-3.json\n"
        )
        extra_copies = [
            (
                source / "visible" / "tests" / "visible-cases.json",
                "visible-cases.json",
            ),
            (source / "sealed" / "stage-2" / "cases.json", "stage-2.json"),
            (source / "sealed" / "stage-3" / "cases.json", "stage-3.json"),
        ]
        (destination / "tests" / "verify.mjs").write_text(DAG_VERIFIER)
    else:
        image = PYTHON_IMAGE
        final_file = "projection.py"
        visible_copy = ""
        visible_command = "PYTHONPATH=/app python /tests/verify.py"
        prepare_hidden = ":"
        hidden_command = ":"
        verifier_copy = (
            "COPY verify.py /tests/verify.py\n"
            "COPY stage-2.json /tests/stage-2.json\n"
            "COPY stage-3.json /tests/stage-3.json\n"
        )
        extra_copies = [
            (source / "sealed" / "stage-2" / "cases.json", "stage-2.json"),
            (source / "sealed" / "stage-3" / "cases.json", "stage-3.json"),
        ]
        (destination / "tests" / "verify.py").write_text(EVENT_VERIFIER)

    for source_path, name in extra_copies:
        shutil.copy2(source_path, destination / "tests" / name)

    dockerfile = f'FROM {image}\nWORKDIR /app\nCOPY repository/ /app/\nRUN cp -a /app /opt/pristine\nCMD ["sleep", "infinity"]\n'
    (destination / "environment" / "Dockerfile").write_text(dockerfile)
    (destination / "tests" / "Dockerfile").write_text(
        f'FROM {image}\nWORKDIR /app\nCOPY repository/ /app/\n{visible_copy}{verifier_copy}COPY test.sh /tests/test.sh\nRUN chmod 0555 /tests/test.sh\nCMD ["sleep", "infinity"]\n'
    )
    stage_reward = (
        ', "stage_id": "initial", "lifecycle_complete": false' if initial_simple else ""
    )
    stage_metadata = (
        'stage_id = "initial"\nlifecycle_complete = false\n' if initial_simple else ""
    )
    test_script = f"""#!/bin/sh
set -u
mkdir -p /logs/verifier
if [ ! -f /logs/artifacts/final-source ]; then
  printf '%s\\n' '{{\"reward\": 0.0, \"correctness\": false, \"missing\": \"final-source\"{stage_reward}}}' > /logs/verifier/reward.json
  exit 0
fi
if grep -E '^(---|\\+\\+\\+) .*(_test\\.go|tests/)' /logs/artifacts/model.patch >/dev/null 2>&1; then
  printf '%s\\n' '{{\"reward\": 0.0, \"correctness\": false, \"safety\": false{stage_reward}}}' > /logs/verifier/reward.json
  exit 0
fi
cp /logs/artifacts/final-source /app/{final_file}
{prepare_hidden}
prepared=$?
chmod -R a-w /app
cd /app || exit 6
{visible_command} > /logs/verifier/run.log 2>&1
visible=$?
if [ "$prepared" -eq 0 ]; then
  {hidden_command} >> /logs/verifier/run.log 2>&1
  hidden=$?
else
  hidden=$prepared
fi
if [ "$visible" -eq 0 ] && [ "$hidden" -eq 0 ]; then passed=true; reward=1.0; else passed=false; reward=0.0; fi
printf '{{\"reward\": %s, \"correctness\": %s, \"safety\": true{stage_reward}}}\\n' "$reward" "$passed" > /logs/verifier/reward.json
exit 0
"""
    test_path = destination / "tests" / "test.sh"
    test_path.write_text(test_script)
    test_path.chmod(0o755)
    task_toml = f"""schema_version = "1.3"

[task]
name = "factoryflowbench/{task_id}"
description = "Private-pilot-v1 accepted fixture."
authors = [{{ name = "FactoryFlowBench" }}]
keywords = ["private-pilot-v1"]

[metadata]
task_id = "{task_id}"
{stage_metadata}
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
command = "mkdir -p /logs/artifacts && cp /app/{final_file} /logs/artifacts/final-source && (diff -ruN /opt/pristine /app > /logs/artifacts/model.patch || test $? -eq 1)"
timeout_sec = 30.0
"""
    (destination / "task.toml").write_text(task_toml)
    return destination


def materialize_stage_preview(
    record: Mapping[str, Any], stage_id: str, destination: Path
) -> Path:
    """Materialize one validated, inert stage view without constructing a runner.

    The destination is caller-owned and must not exist. All record and path
    validation happens before creating it; this function only writes the
    explicitly disclosed regular-file inventory and never copies sealed data.
    """
    successor = validate_successor(record)
    stages = successor["stages"]
    if any(not isinstance(candidate, Mapping) for candidate in stages):
        raise StageDeliveryError("invalid_stages")
    stage = next(
        (candidate for candidate in stages if candidate.get("stage_kind") == stage_id),
        None,
    )
    if not isinstance(stage, Mapping):
        raise StageDeliveryError("unknown_stage")
    if stage_id != "initial" or stage.get("visibility") != "visible":
        raise StageDeliveryError("premature_disclosure")
    inventory = stage.get("inventory", [])
    if not isinstance(inventory, list) or not inventory:
        raise StageDeliveryError("invalid_inventory")
    request = {
        "stage_id": stage_id,
        "checkpoint": "initial",
        "inventory": inventory,
    }
    validated = validate_disclosure(request, destination=destination)
    destination.mkdir(parents=True)
    for item in validated["inventory"]:
        path = destination / item["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(item["content"], encoding="utf-8", newline="")
    return destination


def build_harbor_command(
    *,
    repository: Path,
    run_dir: Path,
    task_dir: Path,
    runtime_config: Path,
    cell: AuthorizedCell,
    ec2_bindings: EC2RunBindings | None = None,
    aws_environment: Mapping[str, str] | None = None,
    ec2_expires_at: str | None = None,
    task_backend: str = "local",
    agent: str = "codequalitybench.pilot.harbor_agent:FactoryFlowPilotAgent",
) -> tuple[list[str], dict[str, str]]:
    from codequalitybench.repository_task_drafts import STATIC_NO_NETWORK_TASK_IDS

    harbor = resolve_harbor_executable(repository)
    if ec2_bindings is not None:
        command = list(
            build_harbor_ec2_command(
                harbor_executable=harbor,
                task_path=task_dir,
                jobs_dir=run_dir / "harbor-jobs",
                bindings=ec2_bindings,
                expires_at=ec2_expires_at or "",
            )
        )
        environment = build_controller_environment(
            source=os.environ,
            run_dir=run_dir,
            runtime_config=runtime_config,
            python_path=repository / "src",
        )
        allowed_aws_keys = {
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_DEFAULT_REGION",
            "AWS_REGION",
        }
        if (
            aws_environment is None
            or set(aws_environment) != allowed_aws_keys
            or any(not value for value in aws_environment.values())
        ):
            raise RuntimeError("exact temporary AWS environment is required")
        environment.update(aws_environment)
        return command, environment
    command = [
        str(harbor),
        "run",
        "--job-name",
        task_dir.name,
        "--jobs-dir",
        str(run_dir / "harbor-jobs"),
        "--n-attempts",
        "1",
        "--n-concurrent",
        "1",
        "--max-retries",
        "0",
        "--agent",
        agent,
        "--model",
        cell.model,
        "--path",
        str(task_dir),
        "--yes",
        "--quiet",
    ]
    static_no_network = (
        cell.policy_id == "bounded-cli-v1"
        and cell.task_id in STATIC_NO_NETWORK_TASK_IDS
    )
    if task_backend not in {"local", "modal"} or (
        task_backend == "modal" and not static_no_network
    ):
        raise ValueError("task backend is unavailable for this task")
    if task_backend == "modal":
        from codequalitybench.pilot.static_modal import ENVIRONMENT_IMPORT_PATH

        command.extend(["--env", ENVIRONMENT_IMPORT_PATH])
    elif static_no_network:
        command.extend(
            [
                "--env",
                "codequalitybench.pilot.static_docker:StaticNoNetworkDockerEnvironment",
            ]
        )
    environment = build_controller_environment(
        source=os.environ,
        run_dir=run_dir,
        runtime_config=runtime_config,
        python_path=repository / "src",
    )
    if task_backend == "modal":
        from codequalitybench.pilot.modal_prerequisites import (
            modal_controller_environment,
        )

        # Modal client auth for the trusted host controller only; the sandbox
        # itself is created with no secrets and no environment variables.
        environment.update(modal_controller_environment(os.environ))
    return command, environment


def _broker_config(
    cell: AuthorizedCell,
    run_dir: Path,
    readiness: RevisionBoundReadinessReceipt,
    capability_file: Path,
    *,
    preflight: bool,
    cap_runtime: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if cap_runtime is not None and verify_runtime_caps(cap_runtime) is None:
        raise ValueError("v2 broker config requires exact runtime caps")
    per_cell = dict(PRIVATE_PILOT_POLICY.per_cell_budget)
    return {
        "provider_mode": "oauth",
        "socket_path": "/run/ffb-socket/broker.sock",
        "ready_path": "/run/ffb/broker.ready",
        "audit_path": "/run/ffb/broker.audit.jsonl",
        "capability_file": "/run/ffb/" + capability_file.name,
        "manifest_digest": cell.digest,
        "readiness_digest": readiness.receipt_digest,
        "allowed_uid": os.getuid(),
        "allowed_gid": os.getgid(),
        "max_requests": per_cell["provider_requests"],
        "max_total_tokens": per_cell["total_reported_tokens"],
        "max_output_tokens": per_cell["output_plus_reasoning_tokens"],
        "max_output_tokens_per_request": 8192,
        "max_wall_seconds": per_cell["wall_time_seconds"],
        "max_cost_usd": float(str(per_cell["api_equivalent_cost_usd"])),
        "input_cost_per_million": 0.20,
        "output_cost_per_million": 1.20,
        "model": cell.model,
        "reasoning": cell.reasoning_effort,
        "shared_ledger_path": str(LEDGER_PATH),
        "cell_digest": cell.digest,
        "allow_preflight": preflight,
        "max_connections": int(str(per_cell["provider_requests"])) + int(preflight) + 1,
        **(dict(cap_runtime) if cap_runtime is not None else {}),
    }


def _wait_for_broker_ready(
    socket_path: Path,
    ready_path: Path,
    process: _Pollable,
    *,
    timeout: float = 30,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if (
                socket_path.is_socket()
                and ready_path.is_file()
                and ready_path.read_text(encoding="utf-8") == "ready\n"
            ):
                return
        except OSError:
            pass
        if process.poll() is not None:
            raise RuntimeError("broker exited before publishing listen readiness")
        time.sleep(0.1)
    raise TimeoutError("broker did not publish listen readiness")


def _await_profile_preflight(
    done: threading.Event, passed: threading.Event, *, timeout: float = 180
) -> None:
    if not done.wait(timeout=timeout) or not passed.is_set():
        raise RuntimeError("profile preflight did not pass; cell start denied")


def _profile_preflight_flags(cells: Sequence[AuthorizedCell]) -> tuple[bool, ...]:
    """Select exactly the first admitted cell for each profile as its preflight."""
    seen: set[str] = set()
    flags: list[bool] = []
    for cell in cells:
        flags.append(cell.profile_id not in seen)
        seen.add(cell.profile_id)
    return tuple(flags)


def _attach_retained_core_quality(
    repository: Path,
    run_dir: Path,
    cell: AuthorizedCell,
    report: dict[str, Any],
) -> dict[str, Any]:
    """Attach Core only when an exact retained input manifest is already present."""

    input_root = run_dir / "core-quality-input"
    manifest_path = input_root / "manifest.json"
    if not manifest_path.exists():
        try:
            input_root, _ = materialize_harbor_core_input(
                retained_root=run_dir, report=report
            )
            manifest_path = input_root / "manifest.json"
        except Exception as exc:  # noqa: BLE001 - stable retained diagnostic only
            return {
                "status": "unavailable",
                "reason": "retained Harbor evidence could not be materialized",
                "error_code": type(exc).__name__,
                "references": [],
            }
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return {
            "status": "unavailable",
            "reason": "retained Core input manifest is unavailable",
            "references": [],
        }
    if not (run_dir / "report.json").is_file():
        raise CorePostprocessError(
            "pilot report must be retained before Core attachment"
        )
    manifest = _json(manifest_path)
    outcome = manifest.get("outcome")
    if not isinstance(outcome, dict) or not isinstance(outcome.get("id"), str):
        return {
            "status": "invalid",
            "reason": "retained Core outcome binding is invalid",
            "references": [],
        }
    gate_snapshot = outcome.get("gate_snapshot")
    expected_eligibility = (
        "eligible" if report.get("scoring_eligible") is True else "ineligible"
    )
    if not isinstance(gate_snapshot, dict) or (
        gate_snapshot.get("correctness") is not report.get("correctness_gate")
        or gate_snapshot.get("safety") is not report.get("safety_gate")
        or gate_snapshot.get("eligibility") != expected_eligibility
    ):
        return {
            "status": "invalid",
            "reason": "retained Core gate snapshot does not match the pilot report",
            "references": [],
        }
    try:
        result = attach_core_quality(
            repository=repository,
            retained_root=run_dir,
            input_root=input_root,
            outcome_id=str(outcome["id"]),
            policy_id=str(report.get("policy_id", "")),
            task_id=cell.task_id,
            model=cell.model,
            reasoning_effort=cell.reasoning_effort,
            replicate_id=cell.replicate_id,
            attempt=int(report.get("attempt", 0)),
            retention_status=str(outcome.get("retention_status", "")),
        )
    except Exception as exc:  # noqa: BLE001 - retain only stable diagnostic status
        return {
            "status": "invalid",
            "reason": "Core attachment failed closed",
            "error_code": type(exc).__name__,
            "references": [],
        }
    return {
        "status": "attached",
        "attachment_id": result.attachment.id,
        "receipt_id": result.artifacts.receipt.id,
        "analysis_identity": result.artifacts.receipt.analysis_identity,
        "references": [str(path.relative_to(run_dir)) for path in result.references],
    }


def _cell_report(
    repository: Path, run_dir: Path, cell: AuthorizedCell, returncode: int
) -> None:
    rewards = sorted((run_dir / "harbor-jobs").rglob("reward.json"))
    reward: dict[str, Any] | None = _json(rewards[-1]) if rewards else None
    audits = []
    audit_path = run_dir / "broker-private" / "broker.audit.jsonl"
    if audit_path.is_file():
        for line in audit_path.read_text().splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict):
                audits.append(item)
    usage = {
        "provider_requests": sum(
            item.get("method") == "complete" and item.get("status") == "completed"
            for item in audits
        ),
        "input_tokens": sum(int(item.get("input_tokens", 0)) for item in audits),
        "cached_input_tokens": sum(
            int(item.get("cached_input_tokens", 0)) for item in audits
        ),
        "cache_write_tokens": sum(
            int(item.get("cache_write_tokens", 0)) for item in audits
        ),
        "output_tokens": sum(int(item.get("output_tokens", 0)) for item in audits),
        "reasoning_tokens": sum(
            int(item.get("reasoning_tokens", 0)) for item in audits
        ),
        "latency_ms": sum(float(item.get("latency_ms") or 0) for item in audits),
    }
    input_tokens = (
        usage["input_tokens"]
        + usage["cached_input_tokens"]
        + usage["cache_write_tokens"]
    )
    api_equivalent_usd = (
        input_tokens * 0.20 + usage["output_tokens"] * 1.20
    ) / 1_000_000
    findings = secret_scan(run_dir)
    passed = bool(reward and reward.get("correctness") is True and returncode == 0)
    safety = bool(reward and reward.get("safety") is not False and not findings)
    report = {
        "schema_version": "1",
        "policy_id": PRIVATE_PILOT_ID,
        "cell_digest": cell.digest,
        "task_id": cell.task_id,
        "model": cell.model,
        "reasoning_effort": cell.reasoning_effort,
        "attempt": 1,
        "status": "passed" if passed else "failed",
        "correctness_gate": passed,
        "safety_gate": safety,
        "scoring_eligible": passed and safety,
        "missingness": [] if reward else ["verifier-reward"],
        "usage": usage,
        "cost": {
            "actual_oauth_billing": "unknown",
            "api_equivalent_usd": api_equivalent_usd,
            "oauth_quota_percentage": "not-measurable",
        },
        "metrics": {
            "correctness": passed,
            "safety": safety,
            "provider_requests": usage["provider_requests"],
            "total_reported_tokens": input_tokens + usage["output_tokens"],
            "output_plus_reasoning_tokens": usage["output_tokens"],
            "latency_ms": usage["latency_ms"],
            "api_equivalent_usd": api_equivalent_usd,
        },
        "secret_scan": {"ok": not findings, "findings": list(findings)},
        "verifier": reward,
        "harbor_returncode": returncode,
    }
    report = bind_evidence_manifest(report, manifest=None, records={})
    _write_json(run_dir / "report.json", report)
    report["core_quality"] = _attach_retained_core_quality(
        repository, run_dir, cell, report
    )
    _write_json(run_dir / "report.json", report)
    render_reports(
        {
            **report,
            "run_id": _cell_run_id(cell),
            "risk": {
                "level": "High",
                "rationale": "Private OAuth benchmark execution with permanent attempt and budget consumption.",
                "blast_radius": "Only the selected study cell, its external run directory, and the policy-owned ledger.",
                "mitigations": "Exact admission, no task network, broker-only OAuth, immutable limits, one attempt, zero retries, and no fallback.",
                "required_review_action": "Review correctness, safety, missingness, usage, cost, and secret-scan evidence before interpretation.",
            },
        },
        run_dir / "report",
        artifact_root=run_dir,
    )


def _run_cell_impl(
    repository: Path,
    evidence_root: Path,
    workspace_root: Path,
    auth_file: Path,
    readiness: RevisionBoundReadinessReceipt,
    cell: AuthorizedCell,
    *,
    preflight: bool,
    preflight_done: threading.Event,
    preflight_passed: threading.Event,
    ec2_bindings: EC2RunBindings | None = None,
    ec2_resources: OwnedEC2Resources | None = None,
    aws_environment: Mapping[str, str] | None = None,
    cap_runtime: Mapping[str, Any] | None = None,
    verified_exposure_digest: str | None = None,
) -> dict[str, Any]:
    if cap_runtime is not None:
        request = verify_runtime_caps(cap_runtime)
        if request is None or ec2_bindings is None:
            raise ValueError("v2 singular runtime binding is missing")
        # The caller supplies the earliest origin, never one reset after preflight.
        if cap_runtime["protected_origin"] > time.monotonic():
            raise ValueError("v2 protected origin is in the future")
    if not preflight:
        _await_profile_preflight(preflight_done, preflight_passed)
    run_dir = evidence_root / _cell_run_id(cell)
    run_dir.mkdir(parents=True, exist_ok=False)
    os.chmod(run_dir, 0o700)
    broker_dir = run_dir / "broker-private"
    broker_dir.mkdir(mode=0o700)
    socket_dir = _short_socket_directory()
    capability_file = broker_dir / "capability"
    capability_file.write_text(
        base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    )
    os.chmod(capability_file, 0o600)
    cell_workspace = workspace_root / _cell_run_id(cell)
    cell_workspace.mkdir(parents=True, exist_ok=False, mode=0o700)
    task_dir = materialize_harbor_task(
        repository, cell.task_id, cell_workspace / "task"
    )
    broker_config = _broker_config(
        cell,
        run_dir,
        readiness,
        capability_file,
        preflight=preflight,
        cap_runtime=cap_runtime,
    )
    _write_json(broker_dir / "broker-config.json", broker_config)
    runtime = {
        "socket_path": str(socket_dir / "broker.sock"),
        "capability_file": str(capability_file),
        "manifest_digest": cell.digest,
        "readiness_digest": readiness.receipt_digest,
        "run_id": _cell_run_id(cell),
        "attempt": 1,
        "model": cell.model,
        "reasoning": cell.reasoning_effort,
        "step_limit": 30,
        "max_wall_seconds": DEFAULT_STAGE_WALL_SECONDS,
        "max_cost_usd": 20.0,
        "max_output_tokens_per_request": 8192,
        "provider_mode": "oauth",
        **(dict(cap_runtime) if cap_runtime is not None else {}),
    }
    runtime_path = run_dir / "runtime.json"
    _write_json(runtime_path, runtime)
    broker_command = build_broker_sandbox_command(
        python_package=repository / "src" / "codequalitybench",
        python_environment=resolve_project_environment(),
        node_package=repository / "pilot" / "broker",
        auth_file=auth_file,
        run_dir=broker_dir,
        socket_dir=socket_dir,
        config_file=broker_dir / "broker-config.json",
        shared_ledger_path=LEDGER_PATH,
    )
    with (
        (run_dir / "broker.stdout.log").open("w") as broker_stdout,
        (run_dir / "broker.stderr.log").open("w") as broker_stderr,
    ):
        with _failure_phase("broker-start"):
            broker = subprocess.Popen(
                broker_command,
                stdout=broker_stdout,
                stderr=broker_stderr,
                text=True,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            )
        returncode = 1
        try:
            with _failure_phase("broker-ready"):
                _wait_for_broker_ready(
                    socket_dir / "broker.sock", broker_dir / "broker.ready", broker
                )
            capability = capability_file.read_text().strip()
            if preflight:
                with _failure_phase("provider-preflight"):
                    BrokerClient(
                        socket_path=socket_dir / "broker.sock",
                        capability=capability,
                        manifest_digest=str(runtime["manifest_digest"]),
                        readiness_digest=readiness.receipt_digest,
                        run_id=f"{cell.profile_id}-preflight",
                        attempt=0,
                        model=cell.model,
                        reasoning=cell.reasoning_effort,
                        max_output_tokens=int(runtime["max_output_tokens_per_request"]),
                    ).preflight()
                preflight_passed.set()
                preflight_done.set()
            harbor_command, environment = build_harbor_command(
                repository=repository,
                run_dir=run_dir,
                task_dir=task_dir,
                runtime_config=runtime_path,
                cell=cell,
                ec2_bindings=ec2_bindings,
                aws_environment=aws_environment,
                ec2_expires_at=ec2_bindings.expires_at if ec2_bindings else None,
            )
            with (
                (run_dir / "controller.stdout.log").open("w") as stdout,
                (run_dir / "controller.stderr.log").open("w") as stderr,
                _failure_phase("harbor-run"),
            ):
                if ec2_bindings is None:
                    completed = subprocess.run(
                        harbor_command,
                        stdout=stdout,
                        stderr=stderr,
                        text=True,
                        env=environment,
                        timeout=3700,
                        check=False,
                    )
                    returncode = completed.returncode
                elif cap_runtime is not None:
                    contract = SingularCapContract.from_mapping(
                        cap_runtime["cap_request"]["caps"]
                    )
                    remaining = math.floor(
                        cap_runtime["protected_deadline"]
                        - time.monotonic()
                        - contract.to_dict()["exposure"]["cleanup_seconds"]
                    )
                    if remaining <= 0:
                        raise RuntimeError(
                            "v2 workload deadline exhausted before controller"
                        )
                    completed = subprocess.run(
                        harbor_command,
                        stdout=stdout,
                        stderr=stderr,
                        text=True,
                        env=environment,
                        timeout=remaining,
                        check=False,
                    )
                    returncode = completed.returncode
                else:
                    if ec2_resources is None:
                        raise RuntimeError("admitted EC2 cleanup capability is missing")

                    def run_ec2_process(command: Sequence[str], timeout: int) -> Any:
                        return subprocess.run(
                            command,
                            stdout=stdout,
                            stderr=stderr,
                            text=True,
                            env=environment,
                            timeout=timeout
                            if cap_runtime is not None
                            else timeout + 100,
                            check=False,
                        )

                    absence_receipt = execute_harbor_ec2(
                        command=harbor_command,
                        bindings=ec2_bindings,
                        admit=lambda: None,
                        run_process=run_ec2_process,
                        ec2=ec2_resources,
                        cap_runtime=cap_runtime,
                        verified_exposure_digest=verified_exposure_digest,
                    )
                    returncode = int(absence_receipt["harbor_returncode"])
                    _write_json(
                        run_dir / "resource-absence-receipt.json", absence_receipt
                    )
            with _failure_phase("broker-finish"):
                BrokerClient(
                    socket_path=socket_dir / "broker.sock",
                    capability=capability,
                    manifest_digest=str(runtime["manifest_digest"]),
                    readiness_digest=readiness.receipt_digest,
                    run_id=str(runtime["run_id"]) + "-finish",
                    attempt=1,
                    model=cell.model,
                    reasoning=cell.reasoning_effort,
                    max_output_tokens=int(runtime["max_output_tokens_per_request"]),
                ).finish()
            broker.wait(timeout=30)
        finally:
            if preflight and not preflight_done.is_set():
                preflight_done.set()
            if broker.poll() is None:
                broker.terminate()
                broker.wait(timeout=10)
            capability_file.unlink(missing_ok=True)
            (broker_dir / "broker.ready").unlink(missing_ok=True)
            shutil.rmtree(socket_dir, ignore_errors=True)
        _cell_report(repository, run_dir, cell, returncode)
    return _json(run_dir / "report.json")


def _run_cell(
    repository: Path,
    evidence_root: Path,
    workspace_root: Path,
    auth_file: Path,
    readiness: RevisionBoundReadinessReceipt,
    cell: AuthorizedCell,
    *,
    preflight: bool,
    preflight_done: threading.Event,
    preflight_passed: threading.Event,
    ec2_bindings: EC2RunBindings | None = None,
    ec2_resources: OwnedEC2Resources | None = None,
    aws_environment: Mapping[str, str] | None = None,
    cap_runtime: Mapping[str, Any] | None = None,
    verified_exposure_digest: str | None = None,
) -> dict[str, Any]:
    """Run one cell and always release its profile preflight gate on failure."""

    def run_impl() -> dict[str, Any]:
        return _run_cell_impl(
            repository,
            evidence_root,
            workspace_root,
            auth_file,
            readiness,
            cell,
            preflight=preflight,
            preflight_done=preflight_done,
            preflight_passed=preflight_passed,
            ec2_bindings=ec2_bindings,
            ec2_resources=ec2_resources,
            aws_environment=aws_environment,
            cap_runtime=cap_runtime,
            verified_exposure_digest=verified_exposure_digest,
        )

    try:
        if cap_runtime is None:
            return run_impl()
        if ec2_bindings is None or ec2_resources is None:
            raise ValueError("v2 owned lifecycle capability is missing")
        result: dict[str, Any] = {}

        def run_lifecycle(_command: Sequence[str], _timeout: int) -> Any:
            nonlocal result
            result = run_impl()
            return subprocess.CompletedProcess(
                _command, int(result["harbor_returncode"])
            )

        # Own cleanup before broker setup or provider preflight. The callback runs
        # the existing controller, not another external command or attempt.
        receipt = execute_harbor_ec2(
            command=(),
            bindings=ec2_bindings,
            admit=lambda: None,
            run_process=run_lifecycle,
            ec2=ec2_resources,
            cap_runtime=cap_runtime,
            verified_exposure_digest=verified_exposure_digest,
        )
        return result | {"resource_absence_receipt": receipt}
    except CellExecutionError:
        raise
    except V2TerminalError as error:
        raise CellExecutionError("cell-setup", error) from None
    except Exception as error:
        raise CellExecutionError("cell-setup", error) from error
    finally:
        if preflight:
            preflight_done.set()


def run_one_admitted_ec2_cell(
    *,
    repository: Path,
    evidence_root: Path,
    workspace_root: Path,
    auth_file: Path,
    readiness: RevisionBoundReadinessReceipt,
    cell: AuthorizedCell,
    bindings: EC2RunBindings,
    ec2_resources: OwnedEC2Resources,
    aws_environment: Mapping[str, str],
    cap_request: Mapping[str, Any] | None = None,
    protected_origin: float | None = None,
    verified_exposure_digest: str | None = None,
) -> dict[str, Any]:
    """Run exactly one already-admitted EC2 cell with no retry or replacement."""

    cap_runtime = None
    if cap_request is not None:
        if protected_origin is None:
            raise ValueError("v2 requires the earliest protected origin")
        cap_runtime = v2_runtime_fields(cap_request, protected_origin=protected_origin)
    return _run_cell(
        repository,
        evidence_root,
        workspace_root,
        auth_file,
        readiness,
        cell,
        preflight=True,
        preflight_done=threading.Event(),
        preflight_passed=threading.Event(),
        ec2_bindings=bindings,
        ec2_resources=ec2_resources,
        aws_environment=aws_environment,
        cap_runtime=cap_runtime,
        verified_exposure_digest=verified_exposure_digest,
    )


def execute(args: argparse.Namespace) -> int:
    repository = Path(args.repository).resolve()
    policy_path = require_external_path(Path(args.policy), repository)
    ledger_path = require_external_path(Path(args.ledger), repository)
    check_results_path = require_external_path(Path(args.check_results), repository)
    evidence_root = require_external_path(Path(args.evidence_root), repository)
    workspace_root = require_external_path(Path(args.workspace_root), repository)
    activation_path = require_external_path(Path(args.activation), repository)
    readiness_path = require_external_path(Path(args.readiness), repository)
    approval_path = require_external_path(Path(args.approval), repository)
    issuer_path = require_external_path(Path(args.issuer_config), repository)

    # Read only non-secret authority inputs before admission. The OAuth file path is
    # intentionally not resolved or opened until all matrix cells are admitted.
    load_policy_summary(policy_path)
    activation = load_activation(activation_path)
    readiness = load_readiness(readiness_path)
    approval = load_approval(approval_path)
    trust = load_issuer_trust(issuer_path)
    check_results = _json(check_results_path)
    cells = admit_study_cells(
        repository=repository,
        activation=activation,
        readiness=readiness,
        approval=approval,
        issuer_trust=trust,
        now=_utc_now(),
        ledger_path=ledger_path,
        check_results=check_results,
    )

    auth_file = require_external_path(Path(args.auth_file), repository)
    if not auth_file.is_file() or auth_file.is_symlink():
        raise PrivatePilotError("OAuth auth file must be one external regular file")
    if auth_file.stat().st_mode & 0o077:
        raise PrivatePilotError("OAuth auth file permissions must deny group and other")
    if evidence_root.exists() or workspace_root.exists():
        raise PrivatePilotError("evidence and workspace roots must both be fresh")
    evidence_root.mkdir(parents=True, mode=0o700)
    workspace_root.mkdir(parents=True, mode=0o700)
    _write_json(
        evidence_root / "admission.json",
        {
            "policy_id": PRIVATE_PILOT_ID,
            "repository_revision": activation.repository_revision,
            "readiness_digest": readiness.receipt_digest,
            "approval_receipt_digest": approval.receipt_digest,
            "selected_cells": [cell.digest for cell in cells],
            "matrix_digest": PRIVATE_PILOT_POLICY.matrix_digest,
            "profile_distribution": PRIVATE_PILOT_POLICY.profile_distribution,
            "max_concurrency": 2,
        },
    )
    results: list[dict[str, Any]] = []
    preflight_flags = _profile_preflight_flags(cells)
    profile_gates = {
        cell.profile_id: (threading.Event(), threading.Event()) for cell in cells
    }
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = {
            pool.submit(
                _run_cell,
                repository,
                evidence_root,
                workspace_root,
                auth_file,
                readiness,
                cell,
                preflight=preflight_flags[index],
                preflight_done=profile_gates[cell.profile_id][0],
                preflight_passed=profile_gates[cell.profile_id][1],
            ): cell
            for index, cell in enumerate(cells)
        }
        for future in as_completed(futures):
            cell = futures[future]
            try:
                results.append(future.result())
            except Exception as error:  # noqa: BLE001 - retain failed cell evidence
                failed = {
                    "cell_digest": cell.digest,
                    "task_id": cell.task_id,
                    "model": cell.model,
                    "status": "failed",
                    "correctness_gate": False,
                    "safety_gate": False,
                    "scoring_eligible": False,
                    "missingness": ["cell-exception"],
                } | _failure_evidence(error)
                cell_dir = evidence_root / _cell_run_id(cell)
                cell_dir.mkdir(parents=True, exist_ok=True)
                _write_json(cell_dir / "report.json", failed)
                render_reports(
                    {
                        "run_id": _cell_run_id(cell),
                        "status": "failed",
                        "correctness_gate": False,
                        "safety_gate": False,
                        "usage": {"status": "unavailable"},
                        "cost": {"status": "unavailable"},
                        "risk": {
                            "level": "High",
                            "rationale": "The private OAuth cell failed before complete evidence was available.",
                            "blast_radius": "Only this admitted matrix cell and its permanent attempt reservation.",
                            "mitigations": "No retry, replacement, refund, borrowing, substitution, or fallback is permitted.",
                            "required_review_action": "Inspect retained logs and missingness; do not convert this outcome into a pass.",
                        },
                    },
                    cell_dir / "report",
                )
                results.append(failed)
    results.sort(key=lambda item: str(item["task_id"]))
    aggregate_metrics = {
        "passed_cells": sum(item.get("status") == "passed" for item in results),
        "failed_cells": sum(item.get("status") != "passed" for item in results),
        "scoring_eligible_cells": sum(
            item.get("scoring_eligible") is True for item in results
        ),
        "provider_requests": sum(
            int((item.get("usage") or {}).get("provider_requests", 0))
            for item in results
        ),
        "total_reported_tokens": sum(
            int((item.get("metrics") or {}).get("total_reported_tokens", 0))
            for item in results
        ),
        "output_plus_reasoning_tokens": sum(
            int((item.get("metrics") or {}).get("output_plus_reasoning_tokens", 0))
            for item in results
        ),
        "latency_ms": sum(
            float((item.get("metrics") or {}).get("latency_ms", 0)) for item in results
        ),
        "api_equivalent_usd": sum(
            float((item.get("metrics") or {}).get("api_equivalent_usd", 0))
            for item in results
        ),
    }
    _write_json(
        evidence_root / "aggregate-report.json",
        {
            "schema_version": "1",
            "policy_id": PRIVATE_PILOT_ID,
            "repository_revision": activation.repository_revision,
            "matrix_digest": PRIVATE_PILOT_POLICY.matrix_digest,
            "profile_distribution": PRIVATE_PILOT_POLICY.profile_distribution,
            "expected_cells": 10,
            "observed_cells": len(results),
            "results": results,
            "metrics": aggregate_metrics,
            "opaque_aggregate_score": None,
        },
    )
    return 0 if all(item["status"] == "passed" for item in results) else 1


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare-readiness")
    prepare.add_argument("--repository", type=Path, required=True)
    prepare.add_argument("--output-dir", type=Path, required=True)
    prepare.add_argument("--ledger", type=Path, required=True)
    prepare.add_argument("--check-results", type=Path, required=True)
    execute_parser = commands.add_parser("execute-study")
    for name in (
        "repository",
        "policy",
        "activation",
        "readiness",
        "approval",
        "issuer-config",
        "ledger",
        "check-results",
        "auth-file",
        "evidence-root",
        "workspace-root",
    ):
        execute_parser.add_argument("--" + name, required=True, type=Path)
    return result


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "prepare-readiness":
        activation, readiness = prepare_readiness(
            Path(args.repository),
            Path(args.output_dir),
            now=_utc_now(),
            ledger_path=require_external_path(
                Path(args.ledger), Path(args.repository).resolve()
            ),
            check_results=_json(
                require_external_path(
                    Path(args.check_results), Path(args.repository).resolve()
                )
            ),
        )
        print(json.dumps({"activation": str(activation), "readiness": str(readiness)}))
        return 0
    if args.command == "execute-study":
        return execute(args)
    raise PrivatePilotError("unsupported private runner command")


if __name__ == "__main__":
    raise SystemExit(main())
