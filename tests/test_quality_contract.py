from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from codequalitybench.graders.contracts import (
    ContractError,
    GateDecision,
)
from codequalitybench.graders.contracts import (
    validate_result_gate_order as _validate_result_gate_order,
)
from codequalitybench.graders.contracts import (
    validate_scoring_contract as _validate_scoring_contract,
)
from codequalitybench.identity import (
    make_comparison_run_identity,
    make_identity,
    make_treatment_outcome_identity,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)
from codequalitybench.validation.study_contracts import (
    StudyContractError,
    validate_treatment_result_instance,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"


class LinkedStudy(NamedTuple):
    result: dict[str, Any]
    plan: dict[str, Any]
    matched_run: dict[str, Any]
    experiment: dict[str, Any]
    experiments: list[dict[str, Any]]
    lifecycle: dict[str, Any]
    review_protocol: dict[str, Any]


def validate_result_gate_order(result: dict[str, Any]) -> None:
    _validate_result_gate_order(result, schema_root=SCHEMAS)


def validate_scoring_contract(contract: dict[str, Any]) -> None:
    _validate_scoring_contract(contract, schema_root=SCHEMAS)


QUALITY_DIMENSIONS = (
    "stage_outcomes",
    "change_efficiency",
    "test_strength",
    "static_diagnostics",
    "simplicity",
    "readability",
    "reviewability",
    "maintainer_acceptance",
    "review_burden",
    "evidence_quality",
    "cost",
    "latency",
    "human_effort",
)
WEAK_PROXIES = (
    "raw_loc",
    "diff_size",
    "complexity",
    "duplication",
    "coupling",
    "cohesion",
    "coverage",
    "test_count",
    "style_grade",
    "maintainability_index",
)
PARETO_AXES = ("quality", "cost", "latency", "human_effort")


def observed(
    value: Any, source_id: str = "ffb:evidence:sha256:" + "a" * 64
) -> dict[str, Any]:
    return {"status": "observed", "value": value, "source_id": source_id}


def missing(reason: str) -> dict[str, str]:
    return {"status": "missing", "reason": reason}


def scoring_contract() -> dict[str, Any]:
    return {
        "id": "ffb:scoring:sha256:" + "0" * 64,
        "schema_version": "2.0.0",
        "gate_order": ["correctness", "safety"],
        "lifecycle_indexed": True,
        "diagnostic_dimensions": list(QUALITY_DIMENSIONS),
        "weak_proxies": {
            proxy: {
                "diagnostic_only": True,
                "limitations_required": True,
            }
            for proxy in WEAK_PROXIES
        },
        "qualitative_review": {
            "primary_signal": "blinded_maintainer_review",
            "arm_identity_concealed": True,
        },
        "llm_judge": {
            "optional": True,
            "diagnostic_only": True,
            "can_set_gates": False,
            "can_replace_maintainers": False,
            "calibration_required": True,
        },
        "aggregate_score_required": False,
    }


def complete_result(*, correctness: bool = True, safety: bool = True) -> dict[str, Any]:
    scoring_eligible = correctness and safety
    document = {
        "id": "ffb:result:sha256:" + "4" * 64,
        "schema_version": "2.0.0",
        "analysis_plan_id": "ffb:analysis-plan:sha256:" + "a" * 64,
        "experiment_id": "ffb:experiment:sha256:" + "5" * 64,
        "matched_run_id": "ffb:comparison-run:sha256:" + "b" * 64,
        "treatment_outcome_id": "ffb:treatment-outcome:sha256:" + "f" * 64,
        "verifier_id": "ffb:verifier:sha256:" + "6" * 64,
        "scoring_id": "ffb:scoring:sha256:" + "0" * 64,
        "gates": {
            "correctness": correctness,
            "safety": safety,
            "scoring_eligible": scoring_eligible,
        },
        "stage_outcomes": [
            {
                "artifact_id": "ffb:artifact:sha256:" + "4" * 64,
                "lifecycle_stage_id": "ffb:lifecycle-stage:sha256:" + "1" * 64,
                "stage_index": 0,
                "gates": {"correctness": correctness, "safety": safety},
                "cumulative_survival": correctness and safety,
                "new_change_success": observed(correctness),
                "prior_behavior_preservation": observed(correctness),
            }
        ],
        "change_efficiency": {
            "effort": observed(42),
            "rework": observed(3),
            "touched_files": observed(2),
            "touched_modules": observed(1),
            "dependency_churn": observed(0),
            "architecture_churn": observed(0),
            "public_api_compatibility": observed(True),
            "prior_state_id": "ffb:repository-snapshot:sha256:" + "2" * 64,
        },
        "test_strength": {
            "behavioral_discrimination": observed(True),
            "new_tests_fail_pre_change": observed(True),
            "mutation_testing": missing("not available for this language adapter"),
            "coverage": {
                **observed(91.2),
                "diagnostic_only": True,
                "limitations": "Coverage does not prove behavioral discrimination.",
            },
            "tool": "pytest",
            "tool_version": "9.1.1",
        },
        "static_diagnostics": [
            {
                "metric": "complexity",
                "raw_observation": 7,
                "baseline": 8,
                "delta": -1,
                "scope": "touched_code",
                "language": "python",
                "tool": "ruff",
                "tool_version": "0.16.4",
                "configuration_id": "ffb:analyzer-config:sha256:" + "3" * 64,
                "source_id": "ffb:analyzer-receipt:sha256:" + "9" * 64,
                "diagnostic_only": True,
                "limitations": "Language-specific proxy that cannot decide acceptance.",
            }
        ],
        "simplicity": observed({"unnecessary_complexity_flags": []}),
        "readability": observed({"deterministic_findings": []}),
        "reviewability": observed({"deterministic_findings": []}),
        "maintainer_acceptance": {
            "primary_qualitative_signal": True,
            "blinded": True,
            "arm_identity_visible": False,
            "review_protocol_id": "ffb:review-protocol:sha256:" + "c" * 64,
            "assessments": [
                {
                    "assessment_id": "ffb:review-assessment:sha256:" + "1" * 64,
                    "assignment_id": "ffb:review-assignment:sha256:" + "d" * 64,
                    "reviewer_id": "ffb:reviewer:sha256:" + "e" * 64,
                    "review_order": 1,
                    "conflict_disposition": "none",
                    "abstention_disposition": "not_applicable",
                    "blinding_status": "intact",
                    "unblinding_timing": "not_unblinded",
                    "reassignment_id": None,
                    "compromised_review_disposition": "not_compromised",
                    "replacement_assessment_id": None,
                    "lifecycle_stage_id": "ffb:lifecycle-stage:sha256:" + "1" * 64,
                    "stage_kind": "initial",
                    "decision": "accept",
                    "rationale": "The change is understandable and appropriately scoped.",
                    "uncertainty": "low",
                    "reviewed_artifact_id": "ffb:artifact:sha256:" + "4" * 64,
                }
            ],
        },
        "review_burden": {
            "reviewer_time_seconds": observed(180),
            "review_actions": observed(4),
            "requested_changes": observed(0),
            "unresolved_concerns": missing("reviewer did not record this observation"),
        },
        "evidence_quality": {
            name: observed(True)
            for name in (
                "completeness",
                "traceability",
                "reproducibility",
                "integrity",
                "relevance",
            )
        },
        "cost": {
            "amount": observed(0),
            "boundary": "validation only",
            "included_stage_ids": ["ffb:lifecycle-stage:sha256:" + "1" * 64],
        },
        "latency": {
            "seconds": observed(2.5),
            "boundary": "stage validation",
            "included_stage_ids": ["ffb:lifecycle-stage:sha256:" + "1" * 64],
        },
        "human_effort": {
            "minutes": observed(5),
            "boundary": "review",
            "included_stage_ids": ["ffb:lifecycle-stage:sha256:" + "1" * 64],
        },
        "llm_judge": {
            "diagnostic_only": True,
            "can_set_gates": False,
            "can_replace_maintainers": False,
            "model_id": "fixed-model",
            "prompt_id": "ffb:judge-prompt:sha256:" + "5" * 64,
            "rubric_id": "ffb:judge-rubric:sha256:" + "6" * 64,
            "calibration_id": "ffb:judge-calibration:sha256:" + "7" * 64,
            "repetitions": 3,
            "position_order_checks": ["original", "reversed"],
            "uncertainty": observed(0.2),
            "agreement": observed(0.8),
            "disagreements": observed([]),
            "provenance_id": "ffb:judge-receipt:sha256:" + "8" * 64,
        },
        "pareto_axes": list(PARETO_AXES),
    }
    document["id"] = make_identity("result", document)
    return document


def linked_study_documents() -> LinkedStudy:
    result = complete_result()
    first_stage = result["stage_outcomes"][0]["lifecycle_stage_id"]
    second_stage = "ffb:lifecycle-stage:sha256:" + "2" * 64
    lifecycle: dict[str, Any] = {
        "schema_version": "1.0.0",
        "repository_snapshot_id": "ffb:repository-snapshot:sha256:" + "3" * 64,
        "seal_policy": "withhold_sealed_stages_until_declared_disclosure",
        "stage_ids": [first_stage, second_stage],
        "non_executable": True,
    }
    lifecycle["id"] = make_identity("task-lifecycle", lifecycle)
    review_protocol: dict[str, Any] = {
        "schema_version": "1.0.0",
        "assignment_method": "deterministic_balanced_rotation",
        "reviewer_eligibility_rule_id": (
            "ffb:reviewer-eligibility-rule:sha256:" + "4" * 64
        ),
        "rubric_ids": ["ffb:review-rubric:sha256:" + "5" * 64],
        "minimum_effective_assessments_per_stage": 1,
        "blinding_policy": "conceal_treatment_identity_until_decision_lock",
        "conflict_policy": "disclose_before_assignment_and_reassign_if_excluded",
        "compromised_review_policy": "exclude_or_repeat_with_linked_replacement",
        "non_executable": True,
    }
    review_protocol["id"] = make_identity("review-protocol", review_protocol)
    treatments = [
        {
            "treatment_kind": "outer_workflow",
            "treatment_id": "ffb:outer-workflow:sha256:" + digit * 64,
        }
        for digit in ("6", "7")
    ]
    plan: dict[str, Any] = {
        "schema_version": "1.0.0",
        "created_before_outcomes": True,
        "selection_locked": True,
        "study_kind": "workflow_comparison",
        "task_lifecycle_ids": [lifecycle["id"]],
        "replicate_ids": ["replicate-0"],
        "required_lifecycle_stage_ids": [first_stage, second_stage],
        "metric_ids": ["ffb:metric-definition:sha256:" + "8" * 64],
        "rubric_ids": list(review_protocol["rubric_ids"]),
        "review_protocol_id": review_protocol["id"],
        "exclusion_rules": [],
        "missingness_policy": ("retain_all_predeclared_arms_with_explicit_disposition"),
        "treatments": treatments,
        "non_executable": True,
    }
    plan["id"] = make_identity("analysis-plan", plan)
    run_id = make_comparison_run_identity(lifecycle["id"], "replicate-0")
    controls = {
        "task_lifecycle_id": lifecycle["id"],
        "repository_snapshot": lifecycle["repository_snapshot_id"],
        "model": "fixed-model",
        "inner_harness": "mini-swe-agent-v2",
        "environment": {"image": "sha256:" + "9" * 64},
        "tools": ["bash"],
        "permissions": ["workspace-write"],
        "budgets": {"turns": 20},
    }
    experiments = []
    for treatment in treatments:
        experiment = {
            "schema_version": "2.0.0",
            "analysis_plan_id": plan["id"],
            "study_kind": plan["study_kind"],
            **treatment,
            "task_lifecycle_id": lifecycle["id"],
            "replicate_id": "replicate-0",
            "run_id": run_id,
            "technical_seed": 0,
            "treatment_outcome_id": make_treatment_outcome_identity(
                run_id,
                study_kind=plan["study_kind"],
                treatment_kind=treatment["treatment_kind"],
                treatment_id=treatment["treatment_id"],
                technical_seed=0,
            ),
            "task_kind": "benchmark_task",
            "controls": deepcopy(controls),
            "execution_status": "future_only",
        }
        experiment["id"] = make_identity("experiment", experiment)
        experiments.append(experiment)
    matched_run = {
        "id": run_id,
        "schema_version": "1.0.0",
        "analysis_plan_id": plan["id"],
        "task_lifecycle_id": lifecycle["id"],
        "replicate_id": "replicate-0",
        "predeclared_arm_count": 2,
        "replacement_policy": "prohibited",
        "arms": [
            {
                **treatment,
                "experiment_id": experiment["id"],
                "disposition": "completed",
                "treatment_outcome_id": experiment["treatment_outcome_id"],
            }
            for treatment, experiment in zip(treatments, experiments, strict=True)
        ],
        "non_executable": True,
    }

    second_artifact = "ffb:artifact:sha256:" + "5" * 64
    second_outcome = deepcopy(result["stage_outcomes"][0])
    second_outcome.update(
        artifact_id=second_artifact,
        lifecycle_stage_id=second_stage,
        stage_index=1,
    )
    result["stage_outcomes"].append(second_outcome)
    second_assessment = deepcopy(result["maintainer_acceptance"]["assessments"][0])
    second_assessment.update(
        assessment_id="ffb:review-assessment:sha256:" + "2" * 64,
        assignment_id="ffb:review-assignment:sha256:" + "2" * 64,
        review_order=2,
        lifecycle_stage_id=second_stage,
        stage_kind="future_change",
        reviewed_artifact_id=second_artifact,
    )
    result["maintainer_acceptance"]["assessments"].append(second_assessment)
    for dimension in ("cost", "latency", "human_effort"):
        result[dimension]["included_stage_ids"] = [first_stage, second_stage]
    result.update(
        analysis_plan_id=plan["id"],
        experiment_id=experiments[0]["id"],
        matched_run_id=matched_run["id"],
        treatment_outcome_id=experiments[0]["treatment_outcome_id"],
    )
    result["maintainer_acceptance"]["review_protocol_id"] = review_protocol["id"]
    result["id"] = make_identity("result", result)
    return LinkedStudy(
        result,
        plan,
        matched_run,
        experiments[0],
        experiments,
        lifecycle,
        review_protocol,
    )


def test_canonical_result_adapter_binds_plan_controls_stages_and_reviews() -> None:
    documents = linked_study_documents()
    validate_treatment_result_instance(
        documents.result,
        documents.plan,
        documents.matched_run,
        documents.experiment,
        documents.experiments,
        documents.lifecycle,
        documents.review_protocol,
        schema_root=SCHEMAS,
    )

    for mutation in ("plan", "outcome", "stage", "review", "artifact", "identity"):
        mutated = deepcopy(documents)
        result = mutated.result
        if mutation == "plan":
            result["analysis_plan_id"] = "ffb:analysis-plan:sha256:" + "0" * 64
        elif mutation == "outcome":
            result["treatment_outcome_id"] = "ffb:treatment-outcome:sha256:" + "0" * 64
        elif mutation == "stage":
            result["stage_outcomes"].pop()
        elif mutation == "review":
            result["maintainer_acceptance"]["assessments"].pop()
        elif mutation == "artifact":
            result["maintainer_acceptance"]["assessments"][1][
                "reviewed_artifact_id"
            ] = "ffb:artifact:sha256:" + "0" * 64
        else:
            result["readability"] = observed({"changed": True})
        if mutation != "identity":
            result["id"] = make_identity("result", result)
        with pytest.raises(StudyContractError):
            validate_treatment_result_instance(
                mutated.result,
                mutated.plan,
                mutated.matched_run,
                mutated.experiment,
                mutated.experiments,
                mutated.lifecycle,
                mutated.review_protocol,
                schema_root=SCHEMAS,
            )


def test_check_gate_first_requires_both_hard_gates() -> None:
    assert GateDecision(True, True).scoring_eligible
    assert not GateDecision(True, False).scoring_eligible
    assert not GateDecision(False, True).scoring_eligible


@pytest.mark.parametrize("failed_gate", ["correctness", "safety"])
def test_check_gate_first_retains_diagnostics_on_failed_outcomes(
    failed_gate: str,
) -> None:
    result = complete_result()
    result["gates"][failed_gate] = False
    result["gates"]["scoring_eligible"] = False
    result["stage_outcomes"][0]["gates"][failed_gate] = False
    result["stage_outcomes"][0]["cumulative_survival"] = False

    validate_result_gate_order(result)
    assert result["change_efficiency"]
    assert result["maintainer_acceptance"]


def test_check_gate_first_rejects_positive_eligibility_after_failure() -> None:
    result = complete_result(safety=False)
    result["gates"]["scoring_eligible"] = True

    with pytest.raises(ContractError, match="correctness AND safety"):
        validate_result_gate_order(result)


@pytest.mark.parametrize(
    "field",
    ["gates", "cumulative_survival"],
)
def test_check_quality_vector_requires_complete_stage_outcomes(field: str) -> None:
    result = complete_result()
    del result["stage_outcomes"][0][field]

    with pytest.raises(ContractError, match="stage outcome|required property"):
        validate_result_gate_order(result)


def test_check_gate_first_rejects_cumulative_survival_after_a_failed_stage() -> None:
    result = complete_result(safety=False)
    result["stage_outcomes"][0]["cumulative_survival"] = True

    with pytest.raises(ContractError, match="cumulative survival"):
        validate_result_gate_order(result)


@pytest.mark.parametrize(
    "field",
    ["effort", "prior_state_id"],
)
def test_check_change_efficiency_requires_raw_stage_evidence(field: str) -> None:
    result = complete_result()
    del result["change_efficiency"][field]

    with pytest.raises(ContractError, match="change efficiency"):
        validate_result_gate_order(result)


def test_check_test_strength_requires_discrimination_and_tool_provenance() -> None:
    for field in (
        "behavioral_discrimination",
        "new_tests_fail_pre_change",
        "tool_version",
    ):
        result = complete_result()
        del result["test_strength"][field]
        with pytest.raises(ContractError, match="test strength"):
            validate_result_gate_order(result)


def test_check_static_diagnostics_requires_versioned_source_traceability() -> None:
    for field in ("raw_observation", "tool_version", "source_id"):
        result = complete_result()
        del result["static_diagnostics"][0][field]
        with pytest.raises(ContractError, match="static diagnostic"):
            validate_result_gate_order(result)


def test_check_review_protocol_requires_assignment_and_compromise_dispositions() -> (
    None
):
    for mutation in (
        "unblind",
        "remove_artifact",
        "remove_assignment",
        "duplicate_order",
        "unrecorded_compromise",
        "abstain_without_reassignment",
        "repeat_without_replacement",
        "self_reassignment",
        "self_replacement",
        "intact_accidental_timing",
        "excluded_acceptance",
    ):
        result = complete_result()
        if mutation == "unblind":
            result["maintainer_acceptance"]["arm_identity_visible"] = True
        elif mutation == "remove_artifact":
            del result["maintainer_acceptance"]["assessments"][0][
                "reviewed_artifact_id"
            ]
        elif mutation == "remove_assignment":
            del result["maintainer_acceptance"]["assessments"][0]["assignment_id"]
        elif mutation == "duplicate_order":
            duplicate = dict(result["maintainer_acceptance"]["assessments"][0])
            duplicate["assignment_id"] = "ffb:review-assignment:sha256:" + "f" * 64
            result["maintainer_acceptance"]["assessments"].append(duplicate)
        elif mutation == "unrecorded_compromise":
            assessment = result["maintainer_acceptance"]["assessments"][0]
            assessment["blinding_status"] = "accidentally_unblinded"
            assessment["unblinding_timing"] = "accidental_before_decision"
        elif mutation == "abstain_without_reassignment":
            assessment = result["maintainer_acceptance"]["assessments"][0]
            assessment["decision"] = "abstain"
            assessment["abstention_disposition"] = "accepted_and_reassigned"
        elif mutation == "repeat_without_replacement":
            assessment = result["maintainer_acceptance"]["assessments"][0]
            assessment["blinding_status"] = "accidentally_unblinded"
            assessment["unblinding_timing"] = "accidental_before_decision"
            assessment["compromised_review_disposition"] = "repeated"
        elif mutation == "self_reassignment":
            assessment = result["maintainer_acceptance"]["assessments"][0]
            assessment["decision"] = "abstain"
            assessment["abstention_disposition"] = "accepted_and_reassigned"
            assessment["reassignment_id"] = assessment["assignment_id"]
        elif mutation == "self_replacement":
            assessment = result["maintainer_acceptance"]["assessments"][0]
            assessment["blinding_status"] = "accidentally_unblinded"
            assessment["unblinding_timing"] = "accidental_before_decision"
            assessment["compromised_review_disposition"] = "repeated"
            assessment["replacement_assessment_id"] = assessment["assessment_id"]
        elif mutation == "intact_accidental_timing":
            result["maintainer_acceptance"]["assessments"][0]["unblinding_timing"] = (
                "accidental_before_decision"
            )
        else:
            assessment = result["maintainer_acceptance"]["assessments"][0]
            assessment["blinding_status"] = "accidentally_unblinded"
            assessment["unblinding_timing"] = "accidental_before_decision"
            assessment["compromised_review_disposition"] = "excluded"
        with pytest.raises(ContractError, match="maintainer review"):
            validate_result_gate_order(result)


@pytest.mark.parametrize(
    "disposition",
    [
        "abstention_reassignment",
        "conflict_reassignment",
        "compromise_exclusion",
        "compromise_repetition",
    ],
)
def test_check_review_protocol_accepts_explicit_governed_dispositions(
    disposition: str,
) -> None:
    result = complete_result()
    first = result["maintainer_acceptance"]["assessments"][0]
    second = {
        **first,
        "assessment_id": "ffb:review-assessment:sha256:" + "2" * 64,
        "assignment_id": "ffb:review-assignment:sha256:" + "2" * 64,
        "review_order": 2,
    }
    if disposition == "abstention_reassignment":
        first["decision"] = "abstain"
        first["abstention_disposition"] = "accepted_and_reassigned"
        first["reassignment_id"] = second["assignment_id"]
        result["maintainer_acceptance"]["assessments"].append(second)
    elif disposition == "conflict_reassignment":
        first["decision"] = "abstain"
        first["conflict_disposition"] = "excluded"
        first["abstention_disposition"] = "accepted_and_reassigned"
        first["reassignment_id"] = second["assignment_id"]
        result["maintainer_acceptance"]["assessments"].append(second)
    else:
        first["blinding_status"] = "accidentally_unblinded"
        first["unblinding_timing"] = "accidental_before_decision"
        first["compromised_review_disposition"] = (
            "excluded" if disposition == "compromise_exclusion" else "repeated"
        )
        if disposition == "compromise_exclusion":
            first["decision"] = "abstain"
            first["abstention_disposition"] = "accepted_and_reassigned"
            first["reassignment_id"] = second["assignment_id"]
            result["maintainer_acceptance"]["assessments"].append(second)
        else:
            first["replacement_assessment_id"] = second["assessment_id"]
            result["maintainer_acceptance"]["assessments"].append(second)

    validate_result_gate_order(result)


def test_check_missingness_distinguishes_unavailable_observations_from_zero() -> None:
    result = complete_result()
    result["review_burden"]["unresolved_concerns"] = 0

    with pytest.raises(ContractError, match="missing"):
        validate_result_gate_order(result)


def test_check_judge_calibration_is_bounded_separate_and_reproducible() -> None:
    for field in ("model_id", "repetitions", "provenance_id"):
        result = complete_result()
        del result["llm_judge"][field]
        with pytest.raises(ContractError, match="judge calibration"):
            validate_result_gate_order(result)


def test_check_scoring_dimensions_reject_non_list_input_cleanly() -> None:
    contract = scoring_contract()
    contract["diagnostic_dimensions"] = None

    with pytest.raises(ContractError, match="diagnostic dimensions must be a list"):
        validate_scoring_contract(contract)


def test_check_scoring_dimensions_reject_non_strings_and_duplicates() -> None:
    non_string = scoring_contract()
    non_string["diagnostic_dimensions"][0] = {}
    with pytest.raises(ContractError, match="must be strings"):
        validate_scoring_contract(non_string)

    duplicate = scoring_contract()
    duplicate["diagnostic_dimensions"].append(duplicate["diagnostic_dimensions"][0])
    with pytest.raises(ContractError, match="must not repeat"):
        validate_scoring_contract(duplicate)


def test_check_weak_proxy_names_reject_non_strings_cleanly() -> None:
    contract = scoring_contract()
    policy = contract["weak_proxies"].pop("raw_loc")
    contract["weak_proxies"][1] = policy

    with pytest.raises(ContractError, match="names must be strings"):
        validate_scoring_contract(contract)


def test_check_resource_boundaries_require_included_lifecycle_stages() -> None:
    result = complete_result()
    result["cost"]["included_stage_ids"] = []

    with pytest.raises(ContractError, match="included lifecycle stage"):
        validate_result_gate_order(result)


def test_check_judge_calibration_requires_repeated_judgments() -> None:
    for repetitions in (1, True):
        result = complete_result()
        result["llm_judge"]["repetitions"] = repetitions

        with pytest.raises(ContractError, match="at least two"):
            validate_result_gate_order(result)


def test_check_anti_gaming_rejects_a_weak_proxy_as_a_quality_decider() -> None:
    contract = scoring_contract()
    contract["weak_proxies"]["complexity"]["diagnostic_only"] = False

    with pytest.raises(ContractError, match="weak prox"):
        validate_scoring_contract(contract)


def test_canonical_schema_and_python_validators_share_acceptance_contract() -> None:
    result = complete_result()
    scoring = scoring_contract()

    validate_schema_instance(SCHEMAS, "result.schema.json", result)
    validate_schema_instance(SCHEMAS, "scoring.schema.json", scoring)
    validate_result_gate_order(result)
    validate_scoring_contract(scoring)

    result["unexpected"] = True
    with pytest.raises(SchemaContractError, match="Additional properties"):
        validate_schema_instance(SCHEMAS, "result.schema.json", result)
    with pytest.raises(ContractError, match="Additional properties"):
        validate_result_gate_order(result)


def test_check_anti_gaming_scoring_schema_documents_every_weak_proxy() -> None:
    schema = json.loads((ROOT / "schemas" / "scoring.schema.json").read_text())
    weak_proxy_schema = schema["properties"]["weak_proxies"]

    assert set(WEAK_PROXIES) <= set(weak_proxy_schema["properties"])
    assert weak_proxy_schema["additionalProperties"] is False
