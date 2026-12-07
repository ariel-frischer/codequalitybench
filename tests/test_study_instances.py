from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any, cast

import pytest

from codequalitybench.identity import (
    make_comparison_run_identity,
    make_identity,
    make_treatment_outcome_identity,
)
from codequalitybench.validation.study_contracts import (
    StudyContractError,
    canonical_round_trip,
    validate_agent_execution_trajectory_instance,
    validate_analysis_plan_instance,
    validate_experiment_instance,
    validate_matched_run_instance,
    validate_task_lifecycle_instance,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"
LIFECYCLE_ID = "ffb:task-lifecycle:sha256:" + "1" * 64
STAGE_ID = "ffb:lifecycle-stage:sha256:" + "2" * 64
SNAPSHOT_ID = "ffb:repository-snapshot:sha256:" + "3" * 64


def immutable(kind: str, digit: str) -> str:
    return f"ffb:{kind}:sha256:{digit * 64}"


def analysis_plan(study_kind: str = "workflow_comparison") -> dict:
    treatment_kind = {
        "workflow_comparison": "outer_workflow",
        "model_comparison": "model",
        "harness_comparison": "inner_harness",
        "interaction_generalization": "multiple",
    }[study_kind]
    identity_kind = treatment_kind.replace("_", "-")
    document = {
        "schema_version": "1.0.0",
        "created_before_outcomes": True,
        "selection_locked": True,
        "study_kind": study_kind,
        "task_lifecycle_ids": [LIFECYCLE_ID],
        "replicate_ids": ["replicate-0"],
        "required_lifecycle_stage_ids": [STAGE_ID],
        "metric_ids": [immutable("metric-definition", "4")],
        "rubric_ids": [immutable("review-rubric", "5")],
        "review_protocol_id": immutable("review-protocol", "6"),
        "exclusion_rules": [
            {
                "rule_id": immutable("exclusion-rule", "7"),
                "condition": "deterministic verifier infrastructure failure",
                "disposition": "retain_as_missing",
            }
        ],
        "missingness_policy": "retain_all_predeclared_arms_with_explicit_disposition",
        "treatments": [
            {
                "treatment_kind": treatment_kind,
                "treatment_id": immutable(identity_kind, "8"),
            },
            {
                "treatment_kind": treatment_kind,
                "treatment_id": immutable(identity_kind, "9"),
            },
        ],
        "non_executable": True,
    }
    document["id"] = make_identity("analysis-plan", document)
    return document


def experiment(study_kind: str, plan: dict) -> dict:
    treatment_kinds = {
        "workflow_comparison": "outer_workflow",
        "model_comparison": "model",
        "harness_comparison": "inner_harness",
        "interaction_generalization": "multiple",
    }
    treatment_kind = treatment_kinds[study_kind]
    run_id = make_comparison_run_identity(LIFECYCLE_ID, "replicate-0")
    treatment_id = plan["treatments"][0]["treatment_id"]
    controls = {
        "task_lifecycle_id": LIFECYCLE_ID,
        "repository_snapshot": SNAPSHOT_ID,
        "environment": {"image": "sha256:" + "a" * 64},
        "tools": ["bash"],
        "permissions": ["workspace-write"],
        "budgets": {"turns": 20},
    }
    if study_kind == "workflow_comparison":
        controls.update(model="fixed-model", inner_harness="mini-swe-agent-v2")
    elif study_kind == "model_comparison":
        controls.update(
            outer_workflow={
                "id": "direct_single_agent",
                "context_strategy": "single_session",
            },
            inner_harness="mini-swe-agent-v2",
        )
    elif study_kind == "harness_comparison":
        controls.update(
            outer_workflow={
                "id": "direct_single_agent",
                "context_strategy": "single_session",
            },
            model="fixed-model",
        )
    else:
        controls.update(inner_harness="fixed-harness")
    document = {
        "schema_version": "2.0.0",
        "analysis_plan_id": plan["id"],
        "study_kind": study_kind,
        "treatment_kind": treatment_kind,
        "treatment_id": treatment_id,
        "task_lifecycle_id": LIFECYCLE_ID,
        "replicate_id": "replicate-0",
        "run_id": run_id,
        "technical_seed": 0,
        "treatment_outcome_id": make_treatment_outcome_identity(
            run_id,
            study_kind=study_kind,
            treatment_kind=treatment_kind,
            treatment_id=treatment_id,
            technical_seed=0,
        ),
        "task_kind": "benchmark_task",
        "controls": controls,
        "execution_status": "future_only",
    }
    if study_kind == "interaction_generalization":
        document["varied_factors"] = ["outer_workflow", "model"]
        document["interpretation_limit"] = (
            "interaction_only_no_isolated_treatment_effect"
        )
    document["id"] = make_identity("experiment", document)
    return document


def experiments_for_plan(plan: dict) -> list[dict]:
    documents = []
    for treatment in plan["treatments"]:
        document = experiment(plan["study_kind"], plan)
        document["treatment_id"] = treatment["treatment_id"]
        document["treatment_outcome_id"] = make_treatment_outcome_identity(
            document["run_id"],
            study_kind=document["study_kind"],
            treatment_kind=document["treatment_kind"],
            treatment_id=document["treatment_id"],
            technical_seed=document["technical_seed"],
        )
        document["id"] = make_identity("experiment", document)
        documents.append(document)
    return documents


@pytest.mark.parametrize(
    "study_kind",
    [
        "workflow_comparison",
        "model_comparison",
        "harness_comparison",
        "interaction_generalization",
    ],
)
def test_canonical_experiment_adapter_enforces_phase_and_derived_identities(
    study_kind: str,
) -> None:
    plan = analysis_plan(study_kind)
    document = experiment(study_kind, plan)
    validate_experiment_instance(document, plan, schema_root=SCHEMAS)
    assert canonical_round_trip(document) == document

    for mutation in ("run", "outcome", "control"):
        invalid = deepcopy(document)
        if mutation == "run":
            invalid["run_id"] = immutable("comparison-run", "0")
            invalid["treatment_outcome_id"] = make_treatment_outcome_identity(
                invalid["run_id"],
                study_kind=invalid["study_kind"],
                treatment_kind=invalid["treatment_kind"],
                treatment_id=invalid["treatment_id"],
                technical_seed=invalid["technical_seed"],
            )
        elif mutation == "outcome":
            invalid["treatment_outcome_id"] = immutable("treatment-outcome", "0")
        else:
            invalid["controls"]["task_lifecycle_id"] = immutable("task-lifecycle", "0")
        invalid["id"] = make_identity("experiment", invalid)
        with pytest.raises(StudyContractError):
            validate_experiment_instance(invalid, plan, schema_root=SCHEMAS)

    changed_plan = deepcopy(plan)
    changed_plan["replicate_ids"] = ["replicate-1"]
    changed_plan["id"] = make_identity("analysis-plan", changed_plan)
    with pytest.raises(StudyContractError, match="analysis plan"):
        validate_experiment_instance(document, changed_plan, schema_root=SCHEMAS)


def test_analysis_plan_is_immutable_and_predeclares_selection_rules() -> None:
    document = analysis_plan()
    validate_analysis_plan_instance(document, schema_root=SCHEMAS)

    changed = deepcopy(document)
    changed["metric_ids"].append(immutable("metric-definition", "f"))
    with pytest.raises(StudyContractError, match="identity"):
        validate_analysis_plan_instance(changed, schema_root=SCHEMAS)

    mismatched = analysis_plan()
    mismatched["treatments"][0]["treatment_kind"] = "model"
    mismatched["id"] = make_identity("analysis-plan", mismatched)
    with pytest.raises(StudyContractError, match="study kind"):
        validate_analysis_plan_instance(mismatched, schema_root=SCHEMAS)


def test_matched_run_retains_every_predeclared_arm_and_missing_disposition() -> None:
    plan = analysis_plan()
    experiments = experiments_for_plan(plan)
    run_id = make_comparison_run_identity(LIFECYCLE_ID, "replicate-0")
    first, second = plan["treatments"]
    document = {
        "id": run_id,
        "schema_version": "1.0.0",
        "analysis_plan_id": plan["id"],
        "task_lifecycle_id": LIFECYCLE_ID,
        "replicate_id": "replicate-0",
        "predeclared_arm_count": 2,
        "replacement_policy": "prohibited",
        "arms": [
            {
                **first,
                "experiment_id": experiments[0]["id"],
                "disposition": "completed",
                "treatment_outcome_id": make_treatment_outcome_identity(
                    run_id,
                    study_kind=plan["study_kind"],
                    treatment_kind=first["treatment_kind"],
                    treatment_id=first["treatment_id"],
                    technical_seed=experiments[0]["technical_seed"],
                ),
            },
            {
                **second,
                "experiment_id": experiments[1]["id"],
                "disposition": "missing",
                "failure_provenance_id": immutable("failure-provenance", "b"),
            },
        ],
        "non_executable": True,
    }
    validate_matched_run_instance(document, plan, experiments, schema_root=SCHEMAS)

    omitted = deepcopy(document)
    omitted["arms"].pop()
    with pytest.raises(StudyContractError):
        validate_matched_run_instance(omitted, plan, experiments, schema_root=SCHEMAS)
    replaced = deepcopy(document)
    replaced["replacement_replicate_id"] = "replicate-1"
    with pytest.raises(StudyContractError):
        validate_matched_run_instance(replaced, plan, experiments, schema_root=SCHEMAS)

    mismatched_experiments = deepcopy(experiments)
    mismatched_experiments[1]["controls"]["model"] = "different-fixed-model"
    mismatched_experiments[1]["id"] = make_identity(
        "experiment", mismatched_experiments[1]
    )
    mismatched = deepcopy(document)
    mismatched["arms"][1]["experiment_id"] = mismatched_experiments[1]["id"]
    with pytest.raises(StudyContractError, match="identical non-treatment controls"):
        validate_matched_run_instance(
            mismatched, plan, mismatched_experiments, schema_root=SCHEMAS
        )


def test_lifecycle_and_execution_trajectory_adapters_verify_identity_and_order() -> (
    None
):
    lifecycle = {
        "schema_version": "1.0.0",
        "repository_snapshot_id": SNAPSHOT_ID,
        "seal_policy": "withhold_sealed_stages_until_declared_disclosure",
        "stage_ids": [STAGE_ID],
        "non_executable": True,
    }
    lifecycle["id"] = make_identity("task-lifecycle", lifecycle)
    validate_task_lifecycle_instance(lifecycle, schema_root=SCHEMAS)
    invalid_lifecycle = deepcopy(lifecycle)
    invalid_lifecycle["stage_ids"] = [immutable("lifecycle-stage", "f")]
    with pytest.raises(StudyContractError, match="identity"):
        validate_task_lifecycle_instance(invalid_lifecycle, schema_root=SCHEMAS)

    trajectory = {
        "schema_version": "1.0.0",
        "treatment_outcome_id": immutable("treatment-outcome", "c"),
        "identity_role": "provenance_only",
        "events": [
            {
                "sequence": 1,
                "kind": "observation",
                "source_event_id": "event-1",
                "payload_digest": "sha256:" + "d" * 64,
            },
            {
                "sequence": 2,
                "kind": "decision",
                "source_event_id": "event-2",
                "payload_digest": "sha256:" + "e" * 64,
            },
        ],
    }
    trajectory["id"] = make_identity("agent-execution-trajectory", trajectory)
    validate_agent_execution_trajectory_instance(trajectory, schema_root=SCHEMAS)

    invalid = deepcopy(trajectory)
    cast(list[dict[str, Any]], invalid["events"])[1]["sequence"] = 1
    invalid["id"] = make_identity("agent-execution-trajectory", invalid)
    with pytest.raises(StudyContractError, match="strictly increasing"):
        validate_agent_execution_trajectory_instance(invalid, schema_root=SCHEMAS)
