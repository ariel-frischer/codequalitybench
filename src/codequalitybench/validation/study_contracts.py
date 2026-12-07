from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from itertools import pairwise
from pathlib import Path
from typing import Any

from codequalitybench.identity import (
    make_comparison_run_identity,
    make_treatment_outcome_identity,
    verify_identity,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)


class StudyContractError(ValueError):
    """Raised when a canonical study instance violates semantic invariants."""


def _validate_schema(
    schema_root: Path, schema_name: str, document: dict[str, Any]
) -> None:
    try:
        validate_schema_instance(schema_root, schema_name, document)
    except SchemaContractError as exc:
        raise StudyContractError(str(exc)) from exc


def _require_identity(document: Mapping[str, Any], kind: str) -> None:
    if not verify_identity(document, expected_kind=kind):
        raise StudyContractError(f"{kind} identity does not match canonical content")


def canonical_round_trip(document: Mapping[str, Any]) -> dict[str, Any]:
    """Round-trip one canonical document through deterministic JSON encoding."""

    try:
        encoded = json.dumps(
            document,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        value = json.loads(encoded)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise StudyContractError(f"document is not canonical JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise StudyContractError("canonical study document must be an object")
    return value


def validate_submission_comparison(submission: Mapping[str, Any]) -> None:
    """Check declared control drift without confusing portability with matching."""

    comparison = submission["comparison"]
    arms = comparison["arms"]
    if len({arm["id"] for arm in arms}) != len(arms):
        raise StudyContractError("submission comparison arm IDs must be unique")
    baseline = arms[0]["controls"]
    differences = {
        dimension
        for arm in arms[1:]
        for dimension, value in baseline.items()
        if arm["controls"][dimension] != value
    }
    treatment_dimensions = set(comparison.get("treatment_dimensions", ()))
    unequal = differences - treatment_dimensions
    if comparison["kind"] == "artifact_adaptability":
        if any(arm["controls"]["context"] != "fresh_stage" for arm in arms):
            raise StudyContractError("artifact extender requires a fresh stage context")
        if comparison["handoff"] != "requirements_and_stage_prompt_only":
            raise StudyContractError(
                "artifact handoff must exclude producer traces and ratings"
            )
        if differences:
            raise StudyContractError(
                "artifact extender controls must be fixed across arms"
            )
    elif comparison["handoff"] != "declared_workflow_context":
        raise StudyContractError("workflow handoff must declare workflow context")
    if set(comparison["unequal_controls"]) != unequal:
        raise StudyContractError(
            "unequal_controls must list exactly the differing non-treatment controls"
        )
    if comparison["matched"] != (not unequal):
        raise StudyContractError(
            "matched must be false when non-treatment controls differ"
        )


def validate_workflow_neutral_submission(
    document: dict[str, Any], *, schema_root: Path
) -> None:
    """Validate an offline submission declaration, not the source archive."""

    _validate_schema(schema_root, "workflow-neutral-submission.schema.json", document)
    if "comparison" in document:
        validate_submission_comparison(document)


def validate_analysis_plan_instance(
    document: dict[str, Any], *, schema_root: Path
) -> None:
    _validate_schema(schema_root, "analysis-plan.schema.json", document)
    _require_identity(document, "analysis-plan")
    pairs = [
        (item["treatment_kind"], item["treatment_id"])
        for item in document["treatments"]
    ]
    if len(pairs) != len(set(pairs)):
        raise StudyContractError("analysis plan treatments must be unique")
    expected_treatment_kind = {
        "workflow_comparison": "outer_workflow",
        "model_comparison": "model",
        "harness_comparison": "inner_harness",
        "interaction_generalization": "multiple",
    }[document["study_kind"]]
    if any(kind != expected_treatment_kind for kind, _ in pairs):
        raise StudyContractError(
            "analysis plan treatment kind does not match its study kind"
        )


def validate_experiment_instance(
    document: dict[str, Any],
    analysis_plan: dict[str, Any],
    *,
    schema_root: Path,
) -> None:
    validate_analysis_plan_instance(analysis_plan, schema_root=schema_root)
    _validate_schema(schema_root, "experiment.schema.json", document)
    _require_identity(document, "experiment")
    if document["analysis_plan_id"] != analysis_plan["id"]:
        raise StudyContractError("experiment does not reference its analysis plan")
    if document["study_kind"] != analysis_plan["study_kind"]:
        raise StudyContractError("experiment study kind differs from analysis plan")
    if document["replicate_id"] not in analysis_plan["replicate_ids"]:
        raise StudyContractError("experiment replicate was not in the analysis plan")
    if document["task_lifecycle_id"] not in analysis_plan["task_lifecycle_ids"]:
        raise StudyContractError("experiment lifecycle was not in the analysis plan")
    declared_treatments = {
        (item["treatment_kind"], item["treatment_id"])
        for item in analysis_plan["treatments"]
    }
    if (
        document["treatment_kind"],
        document["treatment_id"],
    ) not in declared_treatments:
        raise StudyContractError("experiment treatment was not in the analysis plan")
    expected_run = make_comparison_run_identity(
        str(document["task_lifecycle_id"]), str(document["replicate_id"])
    )
    if document["run_id"] != expected_run:
        raise StudyContractError("run identity does not match lifecycle and replicate")
    controls = document["controls"]
    if controls["task_lifecycle_id"] != document["task_lifecycle_id"]:
        raise StudyContractError("control lifecycle must equal top-level lifecycle")
    expected_outcome = make_treatment_outcome_identity(
        expected_run,
        study_kind=str(document["study_kind"]),
        treatment_kind=str(document["treatment_kind"]),
        treatment_id=str(document["treatment_id"]),
        technical_seed=int(document["technical_seed"]),
    )
    if document["treatment_outcome_id"] != expected_outcome:
        raise StudyContractError("treatment outcome identity does not match treatment")


def validate_matched_run_instance(
    document: dict[str, Any],
    analysis_plan: dict[str, Any],
    experiments: Sequence[dict[str, Any]],
    *,
    schema_root: Path,
) -> None:
    validate_analysis_plan_instance(analysis_plan, schema_root=schema_root)
    _validate_schema(schema_root, "matched-run.schema.json", document)
    expected_run = make_comparison_run_identity(
        str(document["task_lifecycle_id"]), str(document["replicate_id"])
    )
    if document["id"] != expected_run:
        raise StudyContractError(
            "matched-run identity does not match lifecycle and replicate"
        )
    if document["analysis_plan_id"] != analysis_plan["id"]:
        raise StudyContractError("matched run does not reference its analysis plan")
    if document["replicate_id"] not in analysis_plan["replicate_ids"]:
        raise StudyContractError("matched run replicate was not predeclared")
    if document["task_lifecycle_id"] not in analysis_plan["task_lifecycle_ids"]:
        raise StudyContractError("matched run lifecycle was not predeclared")

    experiments_by_id: dict[str, dict[str, Any]] = {}
    for experiment in experiments:
        validate_experiment_instance(experiment, analysis_plan, schema_root=schema_root)
        experiment_id = str(experiment["id"])
        if experiment_id in experiments_by_id:
            raise StudyContractError("matched run experiments must be unique")
        experiments_by_id[experiment_id] = experiment

    expected_pairs = {
        (item["treatment_kind"], item["treatment_id"])
        for item in analysis_plan["treatments"]
    }
    arm_pairs = [
        (item["treatment_kind"], item["treatment_id"]) for item in document["arms"]
    ]
    if (
        len(arm_pairs) != len(set(arm_pairs))
        or set(arm_pairs) != expected_pairs
        or document["predeclared_arm_count"] != len(expected_pairs)
    ):
        raise StudyContractError(
            "matched run must retain every predeclared arm exactly once"
        )
    arm_experiment_ids = {str(arm["experiment_id"]) for arm in document["arms"]}
    if arm_experiment_ids != set(experiments_by_id):
        raise StudyContractError(
            "matched run must reference exactly one experiment for every arm"
        )

    control_snapshots: list[dict[str, Any]] = []

    for arm in document["arms"]:
        experiment = experiments_by_id[str(arm["experiment_id"])]
        if (
            arm["treatment_kind"],
            arm["treatment_id"],
        ) != (
            experiment["treatment_kind"],
            experiment["treatment_id"],
        ):
            raise StudyContractError("matched-run arm does not match its experiment")
        if experiment["run_id"] != document["id"]:
            raise StudyContractError("matched-run experiment belongs to another run")
        control_snapshots.append(experiment["controls"])
        outcome_id = arm.get("treatment_outcome_id")
        if outcome_id is None:
            continue
        expected_outcome = make_treatment_outcome_identity(
            expected_run,
            study_kind=str(analysis_plan["study_kind"]),
            treatment_kind=str(arm["treatment_kind"]),
            treatment_id=str(arm["treatment_id"]),
            technical_seed=int(experiment["technical_seed"]),
        )
        if outcome_id != expected_outcome:
            raise StudyContractError("matched-run outcome identity is invalid")
    if any(controls != control_snapshots[0] for controls in control_snapshots[1:]):
        raise StudyContractError(
            "matched-run experiments must have identical non-treatment controls"
        )


def validate_review_protocol_instance(
    document: dict[str, Any], *, schema_root: Path
) -> None:
    _validate_schema(schema_root, "review-protocol.schema.json", document)
    _require_identity(document, "review-protocol")


def validate_treatment_result_instance(
    document: dict[str, Any],
    analysis_plan: dict[str, Any],
    matched_run: dict[str, Any],
    experiment: dict[str, Any],
    experiments: Sequence[dict[str, Any]],
    task_lifecycle: dict[str, Any],
    review_protocol: dict[str, Any],
    *,
    schema_root: Path,
) -> None:
    from codequalitybench.graders.contracts import (
        ContractError,
        validate_result_gate_order,
    )

    validate_analysis_plan_instance(analysis_plan, schema_root=schema_root)
    validate_task_lifecycle_instance(task_lifecycle, schema_root=schema_root)
    validate_review_protocol_instance(review_protocol, schema_root=schema_root)
    validate_experiment_instance(experiment, analysis_plan, schema_root=schema_root)
    validate_matched_run_instance(
        matched_run, analysis_plan, experiments, schema_root=schema_root
    )
    try:
        validate_result_gate_order(document, schema_root=schema_root)
    except ContractError as exc:
        raise StudyContractError(str(exc)) from exc
    _require_identity(document, "result")

    if document["analysis_plan_id"] != analysis_plan["id"]:
        raise StudyContractError("result does not reference its analysis plan")
    if document["matched_run_id"] != matched_run["id"]:
        raise StudyContractError("result does not reference its matched run")
    if document["experiment_id"] != experiment["id"]:
        raise StudyContractError("result does not reference its experiment")
    if document["treatment_outcome_id"] != experiment["treatment_outcome_id"]:
        raise StudyContractError("result does not reference its treatment outcome")
    if experiment["task_lifecycle_id"] != task_lifecycle["id"]:
        raise StudyContractError("result experiment belongs to another lifecycle")

    matching_arms = [
        arm for arm in matched_run["arms"] if arm["experiment_id"] == experiment["id"]
    ]
    if (
        len(matching_arms) != 1
        or matching_arms[0].get("treatment_outcome_id")
        != document["treatment_outcome_id"]
    ):
        raise StudyContractError("result outcome is not retained by its matched run")

    required_stage_ids = analysis_plan["required_lifecycle_stage_ids"]
    if any(
        stage_id not in task_lifecycle["stage_ids"] for stage_id in required_stage_ids
    ):
        raise StudyContractError(
            "analysis plan references a stage outside its lifecycle"
        )
    result_stage_ids = [
        stage["lifecycle_stage_id"] for stage in document["stage_outcomes"]
    ]
    if result_stage_ids != required_stage_ids:
        raise StudyContractError(
            "result must contain exactly the predeclared lifecycle stages in order"
        )
    lifecycle_indexes = {
        stage_id: index for index, stage_id in enumerate(task_lifecycle["stage_ids"])
    }
    if any(
        stage["stage_index"] != lifecycle_indexes[stage["lifecycle_stage_id"]]
        for stage in document["stage_outcomes"]
    ):
        raise StudyContractError("result stage index does not match its lifecycle")

    if analysis_plan["review_protocol_id"] != review_protocol["id"]:
        raise StudyContractError("analysis plan does not reference its review protocol")
    review = document["maintainer_acceptance"]
    if review["review_protocol_id"] != review_protocol["id"]:
        raise StudyContractError("result does not use its predeclared review protocol")
    if not set(review_protocol["rubric_ids"]).issubset(analysis_plan["rubric_ids"]):
        raise StudyContractError(
            "review protocol uses a rubric outside the analysis plan"
        )

    artifacts_by_stage = {
        stage["lifecycle_stage_id"]: stage["artifact_id"]
        for stage in document["stage_outcomes"]
    }
    effective_counts = dict.fromkeys(required_stage_ids, 0)
    for assessment in review["assessments"]:
        stage_id = assessment["lifecycle_stage_id"]
        if stage_id not in artifacts_by_stage:
            raise StudyContractError(
                "maintainer assessment references an unplanned stage"
            )
        if assessment["reviewed_artifact_id"] != artifacts_by_stage[stage_id]:
            raise StudyContractError(
                "maintainer assessment artifact does not match its lifecycle stage"
            )
        if (
            assessment["decision"] != "abstain"
            and assessment["conflict_disposition"] != "excluded"
            and assessment["compromised_review_disposition"] == "not_compromised"
        ):
            effective_counts[stage_id] += 1
    required_reviews = review_protocol["minimum_effective_assessments_per_stage"]
    if any(count < required_reviews for count in effective_counts.values()):
        raise StudyContractError(
            "every predeclared lifecycle stage requires effective maintainer review"
        )


def validate_task_lifecycle_instance(
    document: dict[str, Any], *, schema_root: Path
) -> None:
    _validate_schema(schema_root, "task-lifecycle.schema.json", document)
    _require_identity(document, "task-lifecycle")


def validate_agent_execution_trajectory_instance(
    document: dict[str, Any], *, schema_root: Path
) -> None:
    _validate_schema(schema_root, "agent-execution-trajectory.schema.json", document)
    _require_identity(document, "agent-execution-trajectory")
    sequences = [event["sequence"] for event in document["events"]]
    if any(current >= following for current, following in pairwise(sequences)):
        raise StudyContractError("execution event sequence must be strictly increasing")
