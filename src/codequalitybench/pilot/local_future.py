"""One private future-stage continuation, not a new authorization framework.

Host admission consumes an immutable reservation. Broker validation reads only
permanent sandbox-visible state and runtime, never predecessor host evidence.
"""

from __future__ import annotations

import math
import os
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from codequalitybench.identity import verify_identity
from codequalitybench.pilot.local_iteration import (
    _binding,
    _chain,
    _present,
    _prior_evidence,
    _prior_roots,
)
from codequalitybench.pilot.local_luna_contract import (
    SCOPE,
    SIMPLE001_TASK,
    SIMPLE002_TASK,
    digest,
    is_simple002_three_effort,
    run_name_for_task,
    simple002_effort_run_name,
    simple002_effort_scope,
    validate_operator_input,
)

FUTURE_NAME = "future-stage.json"
LINK_FIELDS = ("prior_source_digest", "prior_run_dir", "previous_marker_digest")


def _future_chain(
    permanent: Path,
    task_id: str = SIMPLE001_TASK,
    expected_scope: str = SCOPE,
) -> tuple[list[tuple[Path, dict[str, Any]]], dict[str, Any] | None]:
    """Use the one initial attempt for a simple task, or the legacy chain."""
    from codequalitybench.pilot.local_operator import _load, _private

    if any(
        _present(permanent / name)
        for name in (
            "recovery.json",
            "second-attempt.json",
            "iteration-batch.json",
            "iteration-1.json",
        )
    ):
        return _chain(permanent)
    attempt = permanent / "attempt.json"
    _private(attempt)
    marker = _load(attempt)
    if (
        marker.get("scope") != expected_scope
        or marker.get("non_resumable") is not True
        or task_id not in {SIMPLE001_TASK, SIMPLE002_TASK}
    ):
        raise ValueError("simple initial marker mismatch")
    return [(attempt, marker)], None


def _scope_for_value(value: Mapping[str, Any]) -> str:
    if is_simple002_three_effort(value):
        return simple002_effort_scope(value["limits"]["reasoning_effort"])
    return SCOPE


def _run_name_for_value(value: Mapping[str, Any]) -> str:
    if is_simple002_three_effort(value):
        return simple002_effort_run_name(value["limits"]["reasoning_effort"])
    return run_name_for_task(value["limits"]["task_id"])


def future_fixture(repository: Path, value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the canonical two-stage fixture before disclosing its one change."""
    from codequalitybench.pilot.local_operator import _fixture, _load

    task_id = value["limits"]["task_id"]
    _fixture(repository, value)
    task = repository / "benchmarks/tasks" / task_id
    manifest = _load(task / "manifest.json")
    records = {}
    for name, kind in (
        ("lifecycle", "task-lifecycle"),
        ("stage-initial", "lifecycle-stage"),
        ("stage-future", "lifecycle-stage"),
    ):
        path = task / "metadata" / (name + ".json")
        if path.resolve() != path:
            raise ValueError("future metadata path mismatch")
        record = _load(path)
        if not verify_identity(record, expected_kind=kind):
            raise ValueError("future metadata identity mismatch")
        records[name] = record
    lifecycle, initial, future = (
        records[name] for name in ("lifecycle", "stage-initial", "stage-future")
    )
    expected_sealed = (
        {"sealed/FUTURE_TASK.md", "sealed/tests/test_future_diagnostic_bag.py"}
        if task_id == SIMPLE001_TASK
        else {"sealed/FUTURE_TASK.md", "sealed/headermap_future_test.go"}
    )
    if (
        lifecycle["id"] != manifest["lifecycle_id"]
        or lifecycle["stage_ids"] != [initial["id"], future["id"]]
        or lifecycle["repository_snapshot_id"] != manifest["snapshot_id"]
        or future["sequence"] != 2
        or future["stage_kind"] != "future_change"
        or future["visibility"] != "sealed"
        or future["cumulative"] is not True
        or future["disclosure_checkpoint"] != "after-initial-gate"
        or future["verifier_id"] != manifest["sealed_verifier_id"]
        or set(manifest["sealed_paths"]) != expected_sealed
    ):
        raise ValueError("canonical future stage mismatch")
    for name in manifest["sealed_paths"]:
        path = task / name
        if (
            path.resolve() != path
            or digest(path.read_bytes()) != manifest["file_digests"][name]
        ):
            raise ValueError("future fixture file hash mismatch")
    return {
        "lifecycle_id": lifecycle["id"],
        "stage_identity": future["id"],
        "task_id": task_id,
        "future_task_digest": manifest["file_digests"]["sealed/FUTURE_TASK.md"],
        "stage_id": "future",
        "conversation_mode": "fresh-context-with-retained-source",
    }


def validate_future_binding(runtime: Mapping[str, Any], permanent: Path) -> None:
    """Sandbox-safe newest selector. Prior root strings are data, never reads."""
    from codequalitybench.pilot.local_operator import _load, _private

    task_id = runtime["operator_input"]["limits"]["task_id"]
    expected_scope = _scope_for_value(runtime["operator_input"])
    chain, _ = _future_chain(permanent, task_id, expected_scope)
    path = permanent / FUTURE_NAME
    _private(path)
    marker = _load(path)
    metadata = marker.get("future_stage")
    observation = marker.get("observation")
    if (
        runtime.get("future_marker_digest") != digest(path.read_bytes())
        or marker.get("scope") != expected_scope
        or marker.get("non_resumable") is not True
        or marker.get("binding") != runtime.get("manifest_digest")
        or marker.get("binding") != _binding(runtime["operator_input"])
        or marker.get("evidence") != runtime.get("run_dir")
        or marker.get("previous_marker_digest") != digest(chain[-1][0].read_bytes())
        or runtime.get("stage_id") != "future"
        or not isinstance(metadata, dict)
        or runtime.get("future_stage") != metadata
        or not isinstance(observation, dict)
        or metadata.get("stage_id") != "future"
        or metadata.get("task_id") != task_id
        or metadata.get("prior_run_dir") != chain[-1][1]["evidence"]
        or metadata.get("prior_source_digest") != observation.get("prior_source_digest")
        or metadata.get("previous_marker_digest") != marker["previous_marker_digest"]
        or any(runtime.get(key) != metadata.get(key) for key in LINK_FIELDS)
        or observation.get("new_input_binding") != marker["binding"]
        or observation.get("prior_marker_digest") != marker["previous_marker_digest"]
        or observation.get("conversation_reference")
        != runtime["operator_input"]["conversation_reference"]
    ):
        raise ValueError("latest future binding mismatch")


def _validate_prior_grade(
    observation: Mapping[str, Any], prior: Path, source_digest: str, task_id: str
) -> None:
    """Bind future disclosure to an external, source-bound initial grade."""
    from codequalitybench.pilot.local_operator import _load, _private

    if not isinstance(observation.get("prior_grade_path"), str):
        raise TypeError("initial grade receipt path required")
    grade_path = Path(observation["prior_grade_path"])
    try:
        _private(grade_path)
    except OSError as error:
        raise ValueError("initial grade receipt missing") from error
    if grade_path.is_relative_to(prior):
        raise ValueError("initial grade must be external to the run evidence")
    if observation["prior_grade_digest"] != digest(grade_path.read_bytes()):
        raise ValueError("initial grade receipt hash mismatch")
    report = _load(grade_path)
    stages = report.get("stages")
    if (
        report.get("schema_version") != "private-local-grading-v1"
        or report.get("task_id") != task_id
        or report.get("status") != "completed"
        or report.get("lifecycle_complete") is not False
        or not isinstance(stages, list)
        or len(stages) != 1
        or not isinstance(stages[0], dict)
    ):
        raise ValueError("independent initial grade required")
    stage = stages[0]
    evidence_digests = stage.get("evidence_digests")
    if not isinstance(evidence_digests, dict) or not evidence_digests:
        raise ValueError("initial grade evidence bindings required")
    from codequalitybench.pilot.local_grading import _read, expected_tests

    grade_bound_names = (
        "runtime.json",
        "outcome.json",
        "cleanup.json",
        "broker-private/dispatch-owner.json",
        "broker-private/agent-outcome.json",
    )

    for name, expected in evidence_digests.items():
        if (
            not isinstance(name, str)
            or name.startswith("/")
            or ".." in Path(name).parts
            or not isinstance(expected, str)
        ):
            raise ValueError("initial grade evidence path mismatch")
        evidence_path = prior / name
        if digest(_read(evidence_path, private=False)) != expected:
            raise ValueError("initial grade evidence hash mismatch")
    verification = stage.get("verification")
    names = expected_tests("initial", task_id=task_id)
    if (
        not isinstance(verification, dict)
        or verification.get("status") != "passed"
        or type(verification.get("returncode")) is not int
        or verification["returncode"] != 0
        or not isinstance(verification.get("output"), str)
        or not isinstance(verification.get("output_digest"), str)
        or not verification["output_digest"].startswith("sha256:")
        or verification.get("discovered") != len(names)
        or verification.get("tests_run") != len(names)
        or verification.get("test_names") != names
        or verification.get("failures") != 0
        or verification.get("errors") != 0
        or verification.get("skipped", 0) != 0
        or verification.get("owned_cleanup_confirmed") is not True
        or verification.get("expected_tests") != names
        or not isinstance(verification.get("verifier_identity"), str)
        or not verification["verifier_identity"].startswith("sha256:")
    ):
        raise ValueError("complete passing initial verifier receipt required")
    prior_evidence = observation["prior_evidence_digests"]
    if (
        stage.get("stage_id") != "initial"
        or stage.get("run_dir") != str(prior)
        or stage.get("source_digest") != source_digest
        or any(
            evidence_digests.get(name) != expected
            for name, expected in prior_evidence.items()
            if name in grade_bound_names and expected is not None
        )
    ):
        raise ValueError("initial grade is not bound to retained evidence")


def reserve_future(
    receipt_path: Path,
    value: dict[str, Any],
    permanent: Path,
    policy: Path,
    repository: Path,
) -> dict[str, Any]:
    """Consume future-stage.json with O_EXCL after trusted fresh observations.

    Receipt exact fields: scope, conversation_reference, stage_id (future),
    prior_marker_digest, prior_input, prior_input_digest, prior_evidence_digests
    (local_iteration.EVIDENCE_NAMES), prior_source_digest, prior_retention_digest,
    prior_grade_path, prior_grade_digest,
    new_input_binding, container_owner, observed_at_unix (age 0..300 seconds),
    observation_reference, controller_absent, broker_absent, containers_absent,
    networks_absent (all true). Digests are sha256:hex; source is fixed to prior
    artifacts/final-source. Caller owns actual approval/absence observations.
    """
    from codequalitybench.pilot.local_operator import _exclusive_json, _load, _private

    if _present(permanent / FUTURE_NAME):
        raise FileExistsError("future stage already reserved")
    task_id = value.get("limits", {}).get("task_id")
    if task_id not in {SIMPLE001_TASK, SIMPLE002_TASK}:
        raise ValueError("unsupported simple future task")
    expected_scope = _scope_for_value(value)
    run_name = _run_name_for_value(value)
    chain, _ = _future_chain(permanent, task_id, expected_scope)
    _prior_roots(chain)
    _private(receipt_path)
    observation = _load(receipt_path)
    fields = {
        "scope",
        "conversation_reference",
        "stage_id",
        "prior_marker_digest",
        "prior_input",
        "prior_input_digest",
        "prior_evidence_digests",
        "prior_source_digest",
        "prior_retention_digest",
        "prior_grade_path",
        "prior_grade_digest",
        "new_input_binding",
        "container_owner",
        "observed_at_unix",
        "observation_reference",
        "controller_absent",
        "broker_absent",
        "containers_absent",
        "networks_absent",
    }
    if set(observation) != fields:
        raise ValueError("future receipt fields mismatch")
    validate_operator_input(value, policy=policy.read_bytes())
    metadata = future_fixture(repository, value)
    new_root = Path(value["evidence_root"])
    _private(new_root, directory=True)
    prior_path, marker = chain[-1]
    input_path = Path(observation["prior_input"])
    _private(input_path)
    previous = _load(input_path)
    validate_operator_input(previous, policy=policy.read_bytes())
    observed = observation["observed_at_unix"]
    if (
        observation["scope"] != expected_scope
        or observation["stage_id"] != "future"
        or observation["conversation_reference"] != value["conversation_reference"]
        or observation["prior_marker_digest"] != digest(prior_path.read_bytes())
        or observation["prior_input_digest"] != digest(input_path.read_bytes())
        or marker["binding"] != _binding(previous)
        or marker["evidence"] != str(Path(previous["evidence_root"]) / run_name)
        or input_path.parent != Path(previous["evidence_root"])
        or receipt_path.parent != new_root
        or observation["new_input_binding"] != _binding(value)
        or value["owner_uid"] != os.getuid()
        or any(
            previous[key] != value[key]
            for key in previous
            if key not in {"revision", "evidence_root", "conversation_reference"}
        )
        or any(
            new_root.is_relative_to(Path(old["evidence"]).parent)
            or Path(old["evidence"]).parent.is_relative_to(new_root)
            for _, old in chain
        )
        or new_root.is_relative_to(permanent)
        or permanent.is_relative_to(new_root)
        or new_root.is_relative_to(repository)
        or not isinstance(observed, (int, float))
        or isinstance(observed, bool)
        or not math.isfinite(observed)
        or not 0 <= time.time() - observed <= 300
        or not isinstance(observation["observation_reference"], str)
        or not observation["observation_reference"].strip()
        or any(
            observation[key] is not True
            for key in (
                "controller_absent",
                "broker_absent",
                "containers_absent",
                "networks_absent",
            )
        )
    ):
        raise ValueError("future observation, source or scope mismatch")
    prior = Path(marker["evidence"])
    _prior_evidence(observation, previous, marker, policy)
    outcome = _load(prior / "outcome.json")
    runtime = _load(prior / "runtime.json")
    artifacts = prior / "artifacts"
    _private(artifacts, directory=True)
    source, retention = artifacts / "final-source", artifacts / "retention.json"
    _private(source)
    _private(retention)
    if (
        runtime["stage_id"] != "initial"
        or outcome.get("outcome") != "completed"
        or outcome.get("agent_exit_status") != "Submitted"
        or outcome.get("stage_id") != "initial"
        or outcome.get("lifecycle_complete") is not False
        or digest(source.read_bytes()) != observation["prior_source_digest"]
        or digest(retention.read_bytes()) != observation["prior_retention_digest"]
        or _load(retention).get("source_status") != "retained-not-executed"
    ):
        raise ValueError("successful initial source retention required")
    _validate_prior_grade(
        observation, prior, observation["prior_source_digest"], task_id
    )
    metadata.update(
        prior_source_digest=observation["prior_source_digest"],
        prior_run_dir=str(prior),
        previous_marker_digest=observation["prior_marker_digest"],
        prior_grade_digest=observation["prior_grade_digest"],
    )
    result = {
        "scope": expected_scope,
        "non_resumable": True,
        "binding": _binding(value),
        "evidence": str(new_root / run_name),
        "previous_marker_digest": observation["prior_marker_digest"],
        "future_stage": metadata,
        "observation": observation,
        "observation_digest": digest(receipt_path.read_bytes()),
    }
    current, _ = _future_chain(permanent, task_id, expected_scope)
    _prior_roots(current)
    if (
        current != chain
        or digest(prior_path.read_bytes()) != observation["prior_marker_digest"]
    ):
        raise ValueError("future predecessor changed")
    _exclusive_json(permanent / FUTURE_NAME, result)
    return result


def materialize_future(task: Path, repository: Path, marker: Mapping[str, Any]) -> None:
    """Only copy submitted source and append the disclosed requirement, no tests."""
    from codequalitybench.pilot.local_operator import _private

    metadata = marker["future_stage"]
    task_id = metadata.get("task_id")
    if task_id not in {SIMPLE001_TASK, SIMPLE002_TASK}:
        raise ValueError("unsupported simple future task")
    source = Path(metadata["prior_run_dir"]) / "artifacts/final-source"
    _private(source)
    raw = source.read_bytes()
    task_root = repository / "benchmarks/tasks" / task_id
    requirement = (task_root / "sealed/FUTURE_TASK.md").read_bytes()
    if (
        digest(raw) != metadata["prior_source_digest"]
        or digest(requirement) != metadata["future_task_digest"]
    ):
        raise ValueError("future materialization source changed")
    source_name = "diagnostic_bag.py" if task_id == SIMPLE001_TASK else "headermap.go"
    (task / "environment/repository" / source_name).write_bytes(raw)
    instruction = task / "instruction.md"
    instruction.write_bytes(instruction.read_bytes() + b"\n\n" + requirement)
