from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

DIAGNOSTIC_DIMENSIONS = (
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

_STAGE_OUTCOME_FIELDS = (
    "lifecycle_stage_id",
    "stage_index",
    "gates",
    "cumulative_survival",
    "new_change_success",
    "prior_behavior_preservation",
)
_CHANGE_EFFICIENCY_FIELDS = (
    "effort",
    "rework",
    "touched_files",
    "touched_modules",
    "dependency_churn",
    "architecture_churn",
    "public_api_compatibility",
    "prior_state_id",
)
_TEST_STRENGTH_FIELDS = (
    "behavioral_discrimination",
    "new_tests_fail_pre_change",
    "tool",
    "tool_version",
)
_STATIC_DIAGNOSTIC_FIELDS = (
    "metric",
    "raw_observation",
    "baseline",
    "delta",
    "scope",
    "language",
    "tool",
    "tool_version",
    "configuration_id",
    "source_id",
    "diagnostic_only",
    "limitations",
)
_MAINTAINER_REVIEW_FIELDS = (
    "assessment_id",
    "assignment_id",
    "reviewer_id",
    "review_order",
    "conflict_disposition",
    "abstention_disposition",
    "blinding_status",
    "unblinding_timing",
    "reassignment_id",
    "compromised_review_disposition",
    "replacement_assessment_id",
    "lifecycle_stage_id",
    "stage_kind",
    "decision",
    "rationale",
    "uncertainty",
    "reviewed_artifact_id",
)
_JUDGE_CALIBRATION_FIELDS = (
    "model_id",
    "prompt_id",
    "rubric_id",
    "calibration_id",
    "repetitions",
    "position_order_checks",
    "uncertainty",
    "agreement",
    "disagreements",
    "provenance_id",
)


@dataclass(frozen=True)
class GateDecision:
    correctness: bool
    safety: bool

    @property
    def scoring_eligible(self) -> bool:
        return self.correctness and self.safety


class ContractError(ValueError):
    """Raised when a scoring or result artifact violates the quality contract."""


def _fail(message: str) -> NoReturn:
    raise ContractError(message)


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(f"{label} must be an object")
    return value


def _sequence(value: object, label: str) -> Sequence[Any]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        _fail(f"{label} must be a list")
    return value


def _require_fields(
    value: Mapping[str, Any], fields: Sequence[str], label: str
) -> None:
    missing = [field for field in fields if field not in value]
    if missing:
        _fail(f"{label} is missing required fields: {', '.join(missing)}")


def _boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        _fail(f"{label} must be boolean")
    return value


def _evidence(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(f"{label} must record observed or missing evidence")
    evidence = value
    status = evidence.get("status")
    if status == "observed":
        _require_fields(evidence, ("value", "source_id"), label)
    elif status == "missing":
        _require_fields(evidence, ("reason",), label)
        if "value" in evidence:
            _fail(f"{label} marked missing cannot contain a value")
    else:
        _fail(f"{label} must distinguish observed evidence from missing evidence")
    return evidence


def _validate_canonical_schema(
    schema_root: Path, schema_name: str, document: dict[str, Any]
) -> None:
    try:
        validate_schema_instance(schema_root, schema_name, document)
    except SchemaContractError as exc:
        _fail(str(exc))


def validate_scoring_contract(contract: dict[str, Any], *, schema_root: Path) -> None:
    """Validate the gate-first, non-aggregate scoring policy."""

    if contract.get("gate_order") != ["correctness", "safety"]:
        _fail("correctness and safety must be evaluated first")
    if contract.get("lifecycle_indexed") is not True:
        _fail("quality evidence must be lifecycle indexed")
    dimensions = _sequence(
        contract.get("diagnostic_dimensions"), "diagnostic dimensions"
    )
    if not all(isinstance(name, str) for name in dimensions):
        _fail("diagnostic dimensions must be strings")
    if len(set(dimensions)) != len(dimensions):
        _fail("diagnostic dimensions must not repeat")
    if set(dimensions) != set(DIAGNOSTIC_DIMENSIONS):
        _fail("diagnostic dimensions are incomplete or contain legacy scalar signals")
    if contract.get("aggregate_score_required") is not False:
        _fail("an opaque aggregate score cannot be required")

    proxies = _mapping(contract.get("weak_proxies"), "weak proxies")
    proxy_names = tuple(proxies)
    if not all(isinstance(name, str) for name in proxy_names):
        _fail("weak proxy names must be strings")
    if set(proxy_names) != set(WEAK_PROXIES):
        _fail("weak proxies must be explicit and complete")
    for name in WEAK_PROXIES:
        policy = _mapping(proxies[name], f"weak proxy {name}")
        if policy.get("diagnostic_only") is not True:
            _fail(f"weak proxy {name} must remain diagnostic-only")
        if policy.get("limitations_required") is not True:
            _fail(f"weak proxy {name} must document its limitations")

    review = _mapping(contract.get("qualitative_review"), "qualitative review")
    if review.get("primary_signal") != "blinded_maintainer_review":
        _fail("blinded maintainer review must remain the primary qualitative signal")
    if review.get("arm_identity_concealed") is not True:
        _fail("qualitative review must conceal treatment-arm identity")

    judge = contract.get("llm_judge")
    if judge is not None:
        judge_policy = _mapping(judge, "LLM judge policy")
        restrictions = {
            "optional": True,
            "diagnostic_only": True,
            "can_set_gates": False,
            "can_replace_maintainers": False,
            "calibration_required": True,
        }
        if any(
            judge_policy.get(key) is not expected
            for key, expected in restrictions.items()
        ):
            _fail(
                "LLM judge data must remain optional, calibrated, and diagnostic-only"
            )

    _validate_canonical_schema(schema_root, "scoring.schema.json", contract)


def _validate_stage_outcomes(result: Mapping[str, Any]) -> GateDecision:
    outcomes = _sequence(result.get("stage_outcomes"), "stage outcomes")
    if not outcomes:
        _fail("stage outcomes must include at least one lifecycle stage")

    correctness_survived = True
    safety_survived = True
    for index, raw_outcome in enumerate(outcomes):
        outcome = _mapping(raw_outcome, "stage outcome")
        _require_fields(outcome, _STAGE_OUTCOME_FIELDS, "stage outcome")
        stage_index = outcome["stage_index"]
        if (
            not isinstance(stage_index, int)
            or isinstance(stage_index, bool)
            or stage_index != index
        ):
            _fail("stage outcome indices must be ordered and contiguous")
        stage_gates = _mapping(outcome["gates"], "stage outcome gates")
        _require_fields(stage_gates, ("correctness", "safety"), "stage outcome gates")
        stage_decision = GateDecision(
            _boolean(stage_gates["correctness"], "stage correctness gate"),
            _boolean(stage_gates["safety"], "stage safety gate"),
        )
        correctness_survived = correctness_survived and stage_decision.correctness
        safety_survived = safety_survived and stage_decision.safety
        survived = correctness_survived and safety_survived
        cumulative_survival = _boolean(
            outcome["cumulative_survival"], "stage cumulative survival"
        )
        if cumulative_survival is not survived:
            _fail("cumulative survival must remain false after any failed stage")
        _evidence(outcome["new_change_success"], "stage new-change success")
        _evidence(
            outcome["prior_behavior_preservation"],
            "stage prior-behavior preservation",
        )
    return GateDecision(correctness_survived, safety_survived)


def _validate_change_efficiency(result: Mapping[str, Any]) -> None:
    change = _mapping(result.get("change_efficiency"), "change efficiency")
    _require_fields(change, _CHANGE_EFFICIENCY_FIELDS, "change efficiency")
    for field in _CHANGE_EFFICIENCY_FIELDS[:-1]:
        _evidence(change[field], f"change efficiency {field}")


def _validate_test_strength(result: Mapping[str, Any]) -> None:
    strength = _mapping(result.get("test_strength"), "test strength")
    _require_fields(strength, _TEST_STRENGTH_FIELDS, "test strength")
    for field in ("behavioral_discrimination", "new_tests_fail_pre_change"):
        _evidence(strength[field], f"test strength {field}")
    for optional_evidence in ("mutation_testing", "coverage"):
        if optional_evidence in strength:
            observation = _evidence(
                strength[optional_evidence], f"test strength {optional_evidence}"
            )
            if (
                optional_evidence == "coverage"
                and observation.get("status") == "observed"
                and (
                    observation.get("diagnostic_only") is not True
                    or not observation.get("limitations")
                )
            ):
                _fail("test strength coverage must remain a limited diagnostic")


def _validate_static_diagnostics(result: Mapping[str, Any]) -> None:
    diagnostics = _sequence(result.get("static_diagnostics"), "static diagnostics")
    for raw_diagnostic in diagnostics:
        diagnostic = _mapping(raw_diagnostic, "static diagnostic")
        _require_fields(diagnostic, _STATIC_DIAGNOSTIC_FIELDS, "static diagnostic")
        if diagnostic.get("diagnostic_only") is not True:
            _fail("static diagnostic proxies cannot decide quality or gates")
        if not diagnostic.get("limitations"):
            _fail("static diagnostic limitations must be explicit")


def _validate_maintainer_review(result: Mapping[str, Any]) -> None:
    review = _mapping(result.get("maintainer_acceptance"), "maintainer review")
    if review.get("primary_qualitative_signal") is not True:
        _fail("maintainer review must be the primary qualitative signal")
    if (
        review.get("blinded") is not True
        or review.get("arm_identity_visible") is not False
    ):
        _fail("maintainer review must conceal treatment-arm identity")
    if not review.get("review_protocol_id"):
        _fail("maintainer review requires a predeclared review protocol")
    assessments = _sequence(review.get("assessments"), "maintainer review assessments")
    if not assessments:
        _fail("maintainer review requires at least one assessment")
    review_records = [
        _mapping(raw_assessment, "maintainer review assessment")
        for raw_assessment in assessments
    ]
    for assessment in review_records:
        _require_fields(assessment, _MAINTAINER_REVIEW_FIELDS, "maintainer review")
    assignment_ids = {assessment.get("assignment_id") for assessment in review_records}
    assessment_ids = {assessment.get("assessment_id") for assessment in review_records}
    if len(assignment_ids) != len(review_records) or len(assessment_ids) != len(
        review_records
    ):
        _fail("maintainer review assignment and assessment identities must be unique")
    review_orders: list[int] = []
    assessments_by_id = {
        assessment["assessment_id"]: assessment for assessment in review_records
    }
    assignments_by_id = {
        assessment["assignment_id"]: assessment for assessment in review_records
    }
    for assessment in review_records:
        review_order = assessment["review_order"]
        if not isinstance(review_order, int) or isinstance(review_order, bool):
            _fail("maintainer review order must be an integer")
        review_orders.append(review_order)
        reassignment_id = assessment["reassignment_id"]
        replacement_id = assessment["replacement_assessment_id"]
        if assessment["decision"] == "abstain" and (
            assessment["abstention_disposition"] != "accepted_and_reassigned"
            or reassignment_id is None
        ):
            _fail("maintainer review abstention requires explicit reassignment")
        if assessment["decision"] != "abstain" and (
            assessment["abstention_disposition"] != "not_applicable"
        ):
            _fail("non-abstaining maintainer review cannot claim reassignment")
        if assessment["conflict_disposition"] == "excluded" and reassignment_id is None:
            _fail("excluded maintainer conflict requires reassignment")
        if reassignment_id is not None and reassignment_id not in assignment_ids:
            _fail("maintainer review reassignment must reference a recorded assignment")
        if reassignment_id is not None:
            reassigned = assignments_by_id[reassignment_id]
            if (
                reassignment_id == assessment["assignment_id"]
                or reassigned["review_order"] <= review_order
            ):
                _fail(
                    "maintainer review reassignment must reference a later assignment"
                )
        compromised = assessment["blinding_status"] == "accidentally_unblinded"
        disposition = assessment["compromised_review_disposition"]
        if compromised and disposition not in {"excluded", "repeated"}:
            _fail("compromised maintainer review must be excluded or repeated")
        if not compromised and disposition != "not_compromised":
            _fail("intact maintainer review cannot have a compromise disposition")
        if (
            not compromised
            and assessment["unblinding_timing"] == "accidental_before_decision"
        ):
            _fail("intact maintainer review cannot record accidental unblinding")
        if disposition == "excluded" and assessment["decision"] != "abstain":
            _fail("excluded maintainer review cannot contribute an ordinary decision")
        if disposition == "repeated" and replacement_id is None:
            _fail("repeated maintainer review requires a replacement assessment")
        if replacement_id is not None and replacement_id not in assessment_ids:
            _fail("replacement maintainer review must reference a recorded assessment")
        if replacement_id is not None:
            replacement = assessments_by_id[replacement_id]
            if (
                replacement_id == assessment["assessment_id"]
                or replacement["review_order"] <= review_order
            ):
                _fail("replacement maintainer review must be a later assessment")
        if (
            compromised
            and assessment["unblinding_timing"] != "accidental_before_decision"
        ):
            _fail("accidental unblinding timing must be explicit")
    if len(review_orders) != len(set(review_orders)):
        _fail("maintainer review order must be unique")


def _validate_missingness(result: Mapping[str, Any]) -> None:
    review_burden = _mapping(result.get("review_burden"), "review burden")
    for name, value in review_burden.items():
        _evidence(value, f"review burden {name}")
    evidence_quality = _mapping(result.get("evidence_quality"), "evidence quality")
    for name, value in evidence_quality.items():
        _evidence(value, f"evidence quality {name}")
    for dimension, field in (
        ("cost", "amount"),
        ("latency", "seconds"),
        ("human_effort", "minutes"),
    ):
        boundary = _mapping(result.get(dimension), dimension)
        _require_fields(boundary, (field, "boundary", "included_stage_ids"), dimension)
        _evidence(boundary[field], f"{dimension} {field}")
        included_stages = _sequence(
            boundary["included_stage_ids"], f"{dimension} included stage identities"
        )
        if not included_stages:
            _fail(f"{dimension} must identify at least one included lifecycle stage")


def _validate_judge(result: Mapping[str, Any]) -> None:
    raw_judge = result.get("llm_judge")
    if raw_judge is None:
        return
    judge = _mapping(raw_judge, "judge calibration")
    restrictions = {
        "diagnostic_only": True,
        "can_set_gates": False,
        "can_replace_maintainers": False,
    }
    if any(judge.get(key) is not expected for key, expected in restrictions.items()):
        _fail("judge calibration must remain separate and diagnostic-only")
    _require_fields(judge, _JUDGE_CALIBRATION_FIELDS, "judge calibration")
    if (
        not isinstance(judge["repetitions"], int)
        or isinstance(judge["repetitions"], bool)
        or judge["repetitions"] < 2
    ):
        _fail("judge calibration repetitions must be an integer of at least two")
    if not _sequence(
        judge["position_order_checks"], "judge calibration position order"
    ):
        _fail("judge calibration must include position-order checks")
    for field in ("uncertainty", "agreement", "disagreements"):
        _evidence(judge[field], f"judge calibration {field}")


def validate_result_gate_order(result: dict[str, Any], *, schema_root: Path) -> None:
    """Validate hard gates and the independent evidence retained after them."""

    gates = _mapping(result.get("gates"), "result gates")
    _require_fields(
        gates, ("correctness", "safety", "scoring_eligible"), "result gates"
    )
    decision = GateDecision(
        _boolean(gates["correctness"], "correctness gate"),
        _boolean(gates["safety"], "safety gate"),
    )
    scoring_eligible = _boolean(gates["scoring_eligible"], "scoring eligibility")
    if scoring_eligible is not decision.scoring_eligible:
        _fail("scoring eligibility must equal correctness AND safety")

    missing_dimensions = [name for name in DIAGNOSTIC_DIMENSIONS if name not in result]
    if missing_dimensions:
        _fail(f"quality dimensions are incomplete: {', '.join(missing_dimensions)}")

    lifecycle_decision = _validate_stage_outcomes(result)
    if lifecycle_decision != decision:
        _fail("result gates must equal cumulative lifecycle stage gates")
    _validate_change_efficiency(result)
    _validate_test_strength(result)
    _validate_static_diagnostics(result)
    _validate_maintainer_review(result)
    _validate_missingness(result)
    _validate_judge(result)

    for dimension in ("simplicity", "readability", "reviewability"):
        _evidence(result[dimension], dimension)
    if result.get("pareto_axes") != list(PARETO_AXES):
        _fail("quality, cost, latency, and human effort must remain separate")
    if any(
        name in result for name in ("aggregate_score", "quality_score", "scalar_score")
    ):
        _fail("a scalar quality score cannot replace independent evidence dimensions")

    _validate_canonical_schema(schema_root, "result.schema.json", result)
