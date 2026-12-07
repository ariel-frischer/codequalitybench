from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from codequalitybench.observability.aggregate import (
    AggregationError,
    aggregate_distribution,
    aggregate_lifecycle_survival,
    aggregate_matched_and_stage,
    aggregate_matched_population,
    aggregate_reviewer_agreement,
    compute_pareto_relations,
    matched_difference_uncertainty,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

ROOT = Path(__file__).parents[1]
CORE_MATCHED_FIXTURE = ROOT / "examples" / "observability" / "core" / "matched"
FULL_RECEIPTS = ROOT / "examples" / "observability" / "full" / "receipts"
FULL_AGGREGATES = ROOT / "examples" / "observability" / "full-valid" / "aggregates"
SCHEMAS = ROOT / "schemas"


def _id(kind: str, character: str) -> str:
    return f"ffb:{kind}:sha256:{character * 64}"


STUDY = _id("study", "1")
TASK_LIFECYCLE = _id("task-lifecycle", "9")
TREATMENT_A = _id("treatment", "a")
TREATMENT_B = _id("treatment", "b")
STAGE_ZERO = _id("lifecycle-stage", "c")
STAGE_ONE = _id("lifecycle-stage", "d")


def _outcome(
    outcome_id: str,
    run_id: str,
    treatment_id: str,
    stage_ids: list[str],
    attempt_ids: list[str],
    *,
    correctness: bool = True,
    safety: bool = True,
    primary_attempt_id: str | None = None,
) -> dict[str, Any]:
    return {
        "record_kind": "treatment-outcome",
        "schema_version": "1.0.0",
        "id": outcome_id,
        "study_id": STUDY,
        "matched_replicate_id": run_id,
        "treatment_id": treatment_id,
        "technical_seed": 0,
        "eligibility": {
            "correctness": correctness,
            "safety": safety,
            "state": "eligible" if correctness and safety else "ineligible",
            "eligible": correctness and safety,
        },
        "stage_observation_ids": stage_ids,
        "attempt_ids": attempt_ids,
        "primary_attempt_rule": "lowest_ordinal_eligible_attempt",
        "primary_attempt_id": primary_attempt_id or attempt_ids[0],
    }


def _stage(
    stage_id: str,
    outcome_id: str,
    order: int,
    *,
    entry: str = "entered",
    completion: str = "completed",
    survival: str = "survived",
    censoring: str = "not_censored",
    correctness: bool = True,
    safety: bool = True,
    attempt_ids: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "record_kind": "stage-observation",
        "schema_version": "1.0.0",
        "id": stage_id,
        "study_id": STUDY,
        "treatment_outcome_id": outcome_id,
        "lifecycle_stage_id": STAGE_ZERO if order == 0 else STAGE_ONE,
        "stage_order": order,
        "disclosure_state": "disclosed",
        "entry_state": entry,
        "completion_state": completion,
        "survival_state": survival,
        "censoring_state": censoring,
        "eligibility": {
            "correctness": correctness,
            "safety": safety,
            "state": "eligible" if correctness and safety else "ineligible",
            "eligible": correctness and safety,
        },
        "attempt_ids": attempt_ids or [],
        "evidence_ids": [],
    }


def _attempt(
    attempt_id: str,
    outcome_id: str,
    ordinal: int,
    *,
    selection: str = "non_primary",
    terminal: str = "completed",
    trajectory_id: str | None = None,
) -> dict[str, Any]:
    return {
        "record_kind": "attempt",
        "schema_version": "1.0.0",
        "id": attempt_id,
        "study_id": STUDY,
        "treatment_outcome_id": outcome_id,
        "stage_observation_id": "not_applicable",
        "ordinal": ordinal,
        "selection_disposition": selection,
        "start_state": "started",
        "terminal_state": terminal,
        "trajectory_ids": [trajectory_id] if trajectory_id else [],
    }


def _fixture_records() -> list[dict[str, Any]]:
    run_one = _id("matched-replicate", "2")
    run_two = _id("matched-replicate", "3")
    outcome_a_one = _id("treatment-outcome", "4")
    outcome_b_one = _id("treatment-outcome", "5")
    outcome_a_two = _id("treatment-outcome", "6")
    attempt_a_one = _id("attempt", "7")
    retry_a_one = _id("attempt", "8")
    attempt_b_one = _id("attempt", "9")
    attempt_a_two = _id("attempt", "a")
    return [
        {
            "record_kind": "study",
            "schema_version": "1.0.0",
            "id": STUDY,
            "experiment_id": _id("experiment", "e"),
            "analysis_plan_id": _id("analysis-plan", "f"),
            "profile": {"level": "core", "version": "1.0.0"},
            "expected_treatment_ids": [TREATMENT_A, TREATMENT_B],
            "matched_replicate_ids": [run_one, run_two],
            "expected_stage_count": 2,
        },
        {
            "record_kind": "matched-replicate",
            "schema_version": "1.0.0",
            "id": run_one,
            "study_id": STUDY,
            "task_lifecycle_id": TASK_LIFECYCLE,
            "replicate_id": "replicate-0001",
            "expected_arms": [
                {
                    "treatment_id": TREATMENT_A,
                    "outcome_id": outcome_a_one,
                    "disposition": "observed",
                },
                {
                    "treatment_id": TREATMENT_B,
                    "outcome_id": outcome_b_one,
                    "disposition": "observed",
                },
            ],
        },
        {
            "record_kind": "matched-replicate",
            "schema_version": "1.0.0",
            "id": run_two,
            "study_id": STUDY,
            "task_lifecycle_id": TASK_LIFECYCLE,
            "replicate_id": "replicate-0002",
            "expected_arms": [
                {
                    "treatment_id": TREATMENT_A,
                    "outcome_id": outcome_a_two,
                    "disposition": "observed",
                },
                {
                    "treatment_id": TREATMENT_B,
                    "outcome_id": None,
                    "disposition": "missing",
                },
            ],
        },
        _outcome(
            outcome_a_one,
            run_one,
            TREATMENT_A,
            [_id("stage-observation", "b"), _id("stage-observation", "c")],
            [attempt_a_one, retry_a_one],
            primary_attempt_id=attempt_a_one,
        ),
        _outcome(
            outcome_b_one,
            run_one,
            TREATMENT_B,
            [_id("stage-observation", "d"), _id("stage-observation", "e")],
            [attempt_b_one],
            correctness=False,
        ),
        _outcome(
            outcome_a_two,
            run_two,
            TREATMENT_A,
            [_id("stage-observation", "f"), _id("stage-observation", "0")],
            [attempt_a_two],
            primary_attempt_id=attempt_a_two,
        ),
        _stage(
            _id("stage-observation", "b"),
            outcome_a_one,
            0,
            attempt_ids=[attempt_a_one, retry_a_one],
        ),
        _stage(
            _id("stage-observation", "c"), outcome_a_one, 1, attempt_ids=[attempt_a_one]
        ),
        _stage(
            _id("stage-observation", "d"),
            outcome_b_one,
            0,
            completion="failed",
            survival="failed",
            correctness=False,
            attempt_ids=[attempt_b_one],
        ),
        _stage(
            _id("stage-observation", "e"),
            outcome_b_one,
            1,
            entry="not_entered",
            completion="not_applicable",
            survival="not_observed",
            attempt_ids=[],
        ),
        _stage(
            _id("stage-observation", "f"), outcome_a_two, 0, attempt_ids=[attempt_a_two]
        ),
        _stage(
            _id("stage-observation", "0"),
            outcome_a_two,
            1,
            completion="not_completed",
            survival="censored",
            censoring="censored",
            attempt_ids=[attempt_a_two],
        ),
        _attempt(
            attempt_a_one,
            outcome_a_one,
            0,
            selection="primary",
            trajectory_id=_id("execution-trajectory", "1"),
        ),
        _attempt(
            retry_a_one,
            outcome_a_one,
            1,
            selection="retry",
            terminal="failed",
            trajectory_id=_id("execution-trajectory", "2"),
        ),
        _attempt(
            attempt_b_one, outcome_b_one, 0, selection="primary", terminal="failed"
        ),
        _attempt(attempt_a_two, outcome_a_two, 0, selection="primary"),
    ]


def test_matched_population_preserves_declared_arms_and_all_attempts() -> None:
    summary = aggregate_matched_population(_fixture_records())

    assert summary["study_id"] == STUDY
    assert summary["matched_replicate_ids"] == [
        _id("matched-replicate", "2"),
        _id("matched-replicate", "3"),
    ]
    assert summary["expected_replicates"] == 2
    assert summary["expected_arms"] == 4
    assert summary["accounted_arms"] == 4
    assert summary["arm_dispositions"] == {"missing": 1, "observed": 3}
    assert summary["complete_pairs"] == 1
    assert summary["incomplete_pairs"] == 1
    assert summary["all_attempt_ids"] == [
        _id("attempt", "7"),
        _id("attempt", "8"),
        _id("attempt", "9"),
        _id("attempt", "a"),
    ]
    assert summary["primary_attempt_ids"] == [
        _id("attempt", "7"),
        _id("attempt", "9"),
        _id("attempt", "a"),
    ]
    assert summary["arms"][-1]["outcome_id"] is None
    assert summary["arms"][-1]["disposition"] == "missing"


def test_lifecycle_survival_keeps_failures_and_structural_missingness_visible() -> None:
    summary = aggregate_lifecycle_survival(_fixture_records())

    assert summary["expected_population"] == 4
    assert summary["stage_orders"] == [0, 1]
    stage_zero, stage_one = summary["stages"]
    assert {
        "stage_order": stage_zero["stage_order"],
        "expected": stage_zero["expected"],
        "entered": stage_zero["entered"],
        "completed": stage_zero["completed"],
        "correctness_failed": stage_zero["correctness_failed"],
        "safety_failed": stage_zero["safety_failed"],
        "censored": stage_zero["censored"],
        "not_entered": stage_zero["not_entered"],
        "structurally_missing": stage_zero["structurally_missing"],
        "survived": stage_zero["survived"],
        "observations": stage_zero["observations"],
    } == {
        "stage_order": 0,
        "expected": 4,
        "entered": 3,
        "completed": 2,
        "correctness_failed": 1,
        "safety_failed": 0,
        "censored": 0,
        "not_entered": 1,
        "structurally_missing": 1,
        "survived": 2,
        "observations": 3,
    }
    assert stage_one["expected"] == 4
    assert stage_one["entered"] == 2
    assert stage_one["completed"] == 1
    assert stage_one["censored"] == 1
    assert stage_one["not_entered"] == 2
    assert stage_one["structurally_missing"] == 2
    assert stage_one["survived"] == 1
    assert {
        (item["stage_order"], item["outcome_id"], item["reason"])
        for item in summary["structural_missingness"]
    } == {
        (1, _id("treatment-outcome", "5"), "prior lifecycle stage failed"),
        (0, None, "matched arm is missing"),
        (1, None, "matched arm is missing"),
    }


def test_combined_aggregation_exposes_matching_and_stage_views() -> None:
    result = aggregate_matched_and_stage(_fixture_records())

    assert set(result) == {"matched_population", "lifecycle_survival"}
    assert result["matched_population"]["accounted_arms"] == 4
    assert result["lifecycle_survival"]["stages"][1]["censored"] == 1


@pytest.mark.parametrize(
    "mutation, message",
    [
        (
            lambda records: records[1]["expected_arms"].__setitem__(
                1,
                {
                    "treatment_id": TREATMENT_B,
                    "outcome_id": records[3]["id"],
                    "disposition": "observed",
                },
            ),
            "replaces more than one arm",
        ),
        (
            lambda records: records[3]["matched_replicate_id"].__class__,
            "unused",
        ),
    ],
)
def test_matched_population_rejects_replacement_and_invalid_requests(
    mutation: Any, message: str
) -> None:
    records = _fixture_records()
    if message == "unused":
        records[3]["matched_replicate_id"] = _id("matched-replicate", "z")
        expected_message = "same matched replicate"
    else:
        mutation(records)
        expected_message = message
    with pytest.raises(AggregationError, match=expected_message):
        aggregate_matched_population(records)


def test_lifecycle_survival_rejects_late_evidence_after_an_early_failure() -> None:
    records = _fixture_records()
    late_stage = next(
        record
        for record in records
        if record["record_kind"] == "stage-observation"
        and record["treatment_outcome_id"] == _id("treatment-outcome", "5")
        and record["stage_order"] == 1
    )
    late_stage["entry_state"] = "entered"

    with pytest.raises(AggregationError, match="later lifecycle stage"):
        aggregate_lifecycle_survival(records)


def test_primary_attempt_must_be_declared_without_hiding_retries() -> None:
    records = _fixture_records()
    outcome = next(
        record
        for record in records
        if record["record_kind"] == "treatment-outcome"
        and record["treatment_id"] == TREATMENT_A
        and record["matched_replicate_id"] == _id("matched-replicate", "2")
    )
    outcome["primary_attempt_id"] = _id("attempt", "z")

    with pytest.raises(AggregationError, match="primary attempt"):
        aggregate_matched_population(records)


def test_core_matched_fixture_reproduces_exact_summaries_and_distinct_identities() -> (
    None
):
    manifest = json.loads((CORE_MATCHED_FIXTURE / "manifest.json").read_text())
    records = json.loads((CORE_MATCHED_FIXTURE / manifest["records_path"]).read_text())
    expected_matched = json.loads(
        (CORE_MATCHED_FIXTURE / manifest["expected_matched_summary_path"]).read_text()
    )
    expected_stages = json.loads(
        (CORE_MATCHED_FIXTURE / manifest["expected_stage_summary_path"]).read_text()
    )

    schema_by_kind = {
        "study": "study-evidence.schema.json",
        "matched-replicate": "matched-replicate.schema.json",
        "treatment-outcome": "treatment-outcome.schema.json",
        "stage-observation": "stage-observation.schema.json",
        "attempt": "attempt.schema.json",
    }
    for record in records:
        validate_schema_instance(SCHEMAS, schema_by_kind[record["record_kind"]], record)

    assert aggregate_matched_population(records) == expected_matched
    assert aggregate_lifecycle_survival(records) == expected_stages
    assert aggregate_matched_and_stage(records) == {
        "matched_population": expected_matched,
        "lifecycle_survival": expected_stages,
    }

    outcomes = [
        record for record in records if record["record_kind"] == "treatment-outcome"
    ]
    attempts = [record for record in records if record["record_kind"] == "attempt"]
    matched_ids = {
        record["id"]
        for record in records
        if record["record_kind"] == "matched-replicate"
    }
    outcome_ids = {record["id"] for record in outcomes}
    attempt_ids = {record["id"] for record in attempts}
    trajectory_ids = {
        trajectory_id
        for attempt in attempts
        for trajectory_id in attempt["trajectory_ids"]
    }
    assert len(matched_ids | outcome_ids | attempt_ids | trajectory_ids) == (
        len(matched_ids) + len(outcome_ids) + len(attempt_ids) + len(trajectory_ids)
    )
    assert sorted(outcome["technical_seed"] for outcome in outcomes) == [11, 12, 13]
    assert {"stopped_attempt", "censored", "unmatched"} <= set(
        manifest["covered_cases"]
    )


def test_aggregation_does_not_mutate_input_records() -> None:
    records = _fixture_records()
    before = deepcopy(records)

    aggregate_matched_and_stage(records)

    assert records == before


def test_explicit_record_collections_match_combined_input() -> None:
    records = _fixture_records()
    matched = [
        record for record in records if record["record_kind"] == "matched-replicate"
    ]
    outcomes = [
        record for record in records if record["record_kind"] == "treatment-outcome"
    ]
    attempts = [record for record in records if record["record_kind"] == "attempt"]
    stages = [
        record for record in records if record["record_kind"] == "stage-observation"
    ]

    assert aggregate_matched_population(records) == aggregate_matched_population(
        matched, outcomes, attempts
    )
    assert aggregate_lifecycle_survival(records) == aggregate_lifecycle_survival(
        matched, outcomes, attempts, stages
    )


def _metric_observation(
    receipt: str,
    replicate: str,
    treatment: str,
    value: str | None,
    *,
    missingness: str = "observed",
    units: str = "seconds",
) -> dict[str, Any]:
    observation: dict[str, Any] = {
        "receipt_id": receipt,
        "matched_replicate_id": replicate,
        "treatment_id": treatment,
        "units": units,
        "missingness": {"state": missingness, "reason": "fixture disposition"},
    }
    if value is not None:
        observation["value"] = value
    return observation


def test_distribution_preserves_zero_counts_receipts_and_missingness() -> None:
    observations = [
        _metric_observation(_id("metric-receipt", "1"), "pair-2", TREATMENT_A, "2"),
        _metric_observation(_id("metric-receipt", "2"), "pair-1", TREATMENT_A, "0"),
        _metric_observation(
            _id("metric-receipt", "3"),
            "pair-3",
            TREATMENT_A,
            None,
            missingness="unavailable",
        ),
        _metric_observation(
            _id("metric-receipt", "4"),
            "pair-4",
            TREATMENT_A,
            None,
            missingness="censored",
        ),
    ]

    summary = aggregate_distribution(
        observations, metric_id="latency", population="eligible_core_outcomes"
    )

    assert summary["expected_count"] == 4
    assert summary["observed_count"] == 2
    assert summary["missing_count"] == 2
    assert summary["missingness_counts"] == {"censored": 1, "unavailable": 1}
    assert summary["values"] == ["0", "2"]
    assert (summary["minimum"], summary["maximum"]) == ("0", "2")
    assert (summary["median"], summary["mean"]) == ("1", "1")
    assert summary["receipt_ids"] == sorted(item["receipt_id"] for item in observations)


def test_matched_uncertainty_is_deterministic_and_retains_partial_pairs() -> None:
    observations = [
        _metric_observation(_id("metric-receipt", "1"), "pair-1", TREATMENT_A, "4"),
        _metric_observation(_id("metric-receipt", "2"), "pair-1", TREATMENT_B, "2"),
        _metric_observation(_id("metric-receipt", "3"), "pair-2", TREATMENT_A, "6"),
        _metric_observation(_id("metric-receipt", "4"), "pair-2", TREATMENT_B, "4"),
        _metric_observation(_id("metric-receipt", "5"), "pair-3", TREATMENT_A, "8"),
        _metric_observation(
            _id("metric-receipt", "6"),
            "pair-3",
            TREATMENT_B,
            None,
            missingness="structurally_missing",
        ),
    ]
    kwargs = {
        "treatment_a_id": TREATMENT_A,
        "treatment_b_id": TREATMENT_B,
        "method": "paired_mean_difference_normal_95",
    }

    first = matched_difference_uncertainty(observations, **kwargs)
    second = matched_difference_uncertainty(reversed(observations), **kwargs)

    assert first == second
    assert first["pairing"] == "matched_replicate_id"
    assert first["effective_sample_size"] == 2
    assert first["expected_pairs"] == 3
    assert first["estimate"] == "2"
    assert first["interval"] == ["2", "2"]
    assert first["partial_pairs"] == [
        {
            "matched_replicate_id": "pair-3",
            "missing_treatment_ids": [TREATMENT_B],
            "missingness_states": ["structurally_missing"],
        }
    ]
    assert first["assumptions"] == [
        "predeclared matched pairs",
        "complete-pair analysis with partial pairs retained diagnostically",
        "fixed two-sided normal critical value 1.96",
    ]


def test_uncertainty_rejects_unsupported_methods_and_duplicate_pair_arms() -> None:
    observations = [
        _metric_observation(_id("metric-receipt", "1"), "pair-1", TREATMENT_A, "4"),
        _metric_observation(_id("metric-receipt", "2"), "pair-1", TREATMENT_A, "5"),
        _metric_observation(_id("metric-receipt", "3"), "pair-1", TREATMENT_B, "2"),
    ]
    with pytest.raises(AggregationError, match="duplicate treatment observation"):
        matched_difference_uncertainty(
            observations,
            treatment_a_id=TREATMENT_A,
            treatment_b_id=TREATMENT_B,
            method="paired_mean_difference_normal_95",
        )
    with pytest.raises(AggregationError, match="unsupported uncertainty method"):
        matched_difference_uncertainty(
            observations[:1],
            treatment_a_id=TREATMENT_A,
            treatment_b_id=TREATMENT_B,
            method="bootstrap-whenever-convenient",
        )


def test_reviewer_agreement_retains_receipts_and_excludes_unusable_reviews() -> None:
    names = (
        "human-review-a.json",
        "human-review-b.json",
        "human-abstained.json",
        "human-conflicted.json",
        "human-compromised.json",
    )
    receipts = [json.loads((FULL_RECEIPTS / name).read_text()) for name in names]

    summary = aggregate_reviewer_agreement(receipts)

    assert summary["total_receipts"] == 5
    assert summary["effective_reviewer_count"] == 2
    assert summary["agreement_method"] == "exact_pairwise_judgment_agreement"
    assert summary["agreement"] == "0"
    assert (summary["agreement_pairs"], summary["disagreement_pairs"]) == (0, 1)
    assert (summary["abstention_count"], summary["conflict_count"]) == (1, 1)
    assert summary["compromised_count"] == 1
    assert summary["judgment_counts"] == {
        "acceptable_with_notes": 1,
        "needs_changes": 1,
    }
    assert summary["receipt_ids"] == sorted(receipt["id"] for receipt in receipts)
    assert summary["effective_receipt_ids"] == sorted(
        receipt["id"] for receipt in receipts[:2]
    )


def test_reviewer_agreement_reports_insufficient_reviews() -> None:
    receipt = json.loads((FULL_RECEIPTS / "human-review-a.json").read_text())
    summary = aggregate_reviewer_agreement([receipt])
    assert summary["effective_reviewer_count"] == 1
    assert summary["agreement"] is None
    assert summary["agreement_status"] == "insufficient_reviews"


def _pareto_axes() -> list[dict[str, str]]:
    return [
        {
            "axis_id": "survival",
            "direction": "maximize",
            "units": "proportion",
            "population": "matched_core_pairs",
            "missingness_policy": "require_observed_for_comparison",
        },
        {
            "axis_id": "review_burden",
            "direction": "minimize",
            "units": "minutes",
            "population": "matched_core_pairs",
            "missingness_policy": "require_observed_for_comparison",
        },
    ]


def _pareto_subject(
    subject: str,
    receipt: str,
    survival: str,
    burden: str | None,
) -> dict[str, Any]:
    burden_value: dict[str, Any] = {
        "units": "minutes",
        "missingness": {"state": "unavailable", "reason": "not reported"},
    }
    if burden is not None:
        burden_value = {
            "value": burden,
            "units": "minutes",
            "missingness": {"state": "observed", "reason": "measured"},
        }
    return {
        "subject_id": subject,
        "receipt_ids": [receipt],
        "axes": {
            "survival": {
                "value": survival,
                "units": "proportion",
                "missingness": {"state": "observed", "reason": "measured"},
            },
            "review_burden": burden_value,
        },
    }


def test_pareto_relations_preserve_dominance_ties_and_missing_axes() -> None:
    treatment_c = _id("treatment", "c")
    treatment_d = _id("treatment", "d")
    subjects = [
        _pareto_subject(TREATMENT_A, _id("metric-receipt", "1"), "0.9", "10"),
        _pareto_subject(TREATMENT_B, _id("metric-receipt", "2"), "0.8", "12"),
        _pareto_subject(treatment_c, _id("metric-receipt", "3"), "0.9", "10"),
        _pareto_subject(treatment_d, _id("metric-receipt", "4"), "0.95", None),
    ]

    result = compute_pareto_relations(subjects, axes=_pareto_axes())

    assert result["dominance"] == [
        {"dominant_subject_id": TREATMENT_A, "dominated_subject_id": TREATMENT_B},
        {"dominant_subject_id": treatment_c, "dominated_subject_id": TREATMENT_B},
    ]
    assert result["ties"] == [[TREATMENT_A, treatment_c]]
    assert result["incomparable"] == [
        [TREATMENT_A, treatment_d],
        [TREATMENT_B, treatment_d],
        [treatment_c, treatment_d],
    ]
    assert not ({"score", "winner", "ranking"} & result.keys())


def test_pareto_rejects_universal_scoring_fields() -> None:
    subject = _pareto_subject(TREATMENT_A, _id("metric-receipt", "1"), "0.9", "10")
    subject["overall_score"] = 1
    with pytest.raises(AggregationError, match="universal scoring field"):
        compute_pareto_relations([subject], axes=_pareto_axes())


def test_aggregate_report_schema_requires_receipt_lineage_and_no_score() -> None:
    report = {
        "schema_version": "1.0.0",
        "record_kind": "aggregate-report",
        "id": _id("aggregate-report", "e"),
        "study_id": STUDY,
        "analysis_plan_id": _id("analysis-plan", "f"),
        "profile": {"level": "full", "version": "1.0.0"},
        "scope": {"expected_replicates": 2, "expected_arms": 4},
        "evidence_completeness": {"required": 12, "present": 11, "missing": 1},
        "hard_gates": {
            "eligible": 2,
            "ineligible": 2,
            "receipt_ids": [_id("metric-receipt", "1")],
        },
        "matched_population": {
            "expected": 4,
            "observed": 3,
            "receipt_ids": [_id("metric-receipt", "2")],
        },
        "stage_survival": [
            {
                "stage_order": 0,
                "entered": 3,
                "survived": 2,
                "receipt_ids": [_id("metric-receipt", "3")],
            }
        ],
        "distributions": [
            {
                "metric_id": "latency",
                "units": "seconds",
                "population": "eligible",
                "expected_count": 3,
                "observed_count": 2,
                "values": ["0", "2"],
                "receipt_ids": [_id("metric-receipt", "4")],
            }
        ],
        "uncertainty": [
            {
                "metric_id": "latency_difference",
                "method": "paired_mean_difference_normal_95",
                "assumptions": ["predeclared matched pairs"],
                "effective_sample_size": 2,
                "interval": ["2", "2"],
                "receipt_ids": [_id("metric-receipt", "5")],
            }
        ],
        "missingness": {"unavailable": 1, "receipt_ids": [_id("metric-receipt", "6")]},
        "reviewer_agreement": [
            {
                "rubric_id": _id("rubric", "7"),
                "effective_reviewer_count": 2,
                "agreement": "0",
                "receipt_ids": [_id("metric-receipt", "7")],
            }
        ],
        "pareto_views": [
            {
                "axis_ids": ["survival", "latency"],
                "population": "matched_core_pairs",
                "dominance": [],
                "receipt_ids": [_id("metric-receipt", "9")],
            }
        ],
        "compatibility": {"disposition": "supported", "warnings": []},
        "drill_down": [
            {
                "claim_id": _id("aggregate-claim", "a"),
                "source_ids": [_id("metric-receipt", "1")],
            }
        ],
    }
    validate_schema_instance(SCHEMAS, "aggregate-report.schema.json", report)

    for prohibited in ("overall_score", "universal_winner", "weights", "ranking"):
        invalid = deepcopy(report)
        invalid[prohibited] = "forbidden"
        with pytest.raises(SchemaContractError):
            validate_schema_instance(SCHEMAS, "aggregate-report.schema.json", invalid)


def test_full_aggregate_fixture_reproduces_all_declared_summaries() -> None:
    root = FULL_AGGREGATES
    manifest = json.loads((root / "manifest.json").read_text())
    inputs = json.loads((root / manifest["inputs_path"]).read_text())
    expected = json.loads((root / manifest["expected_path"]).read_text())

    distribution = inputs["distribution"]
    assert (
        aggregate_distribution(
            distribution["observations"],
            metric_id=distribution["metric_id"],
            population=distribution["population"],
        )
        == expected["distribution"]
    )

    uncertainty = inputs["uncertainty"]
    assert (
        matched_difference_uncertainty(
            uncertainty["observations"],
            treatment_a_id=uncertainty["treatment_a_id"],
            treatment_b_id=uncertainty["treatment_b_id"],
            method=uncertainty["method"],
        )
        == expected["uncertainty"]
    )

    pareto = inputs["pareto"]
    assert (
        compute_pareto_relations(pareto["subjects"], axes=pareto["axes"])
        == expected["pareto"]
    )

    receipts = [
        json.loads((root / path).read_text()) for path in inputs["review_receipt_paths"]
    ]
    assert aggregate_reviewer_agreement(receipts) == expected["reviewer_agreement"]
    assert inputs["stage_cases"] == expected["stage_cases"]
    assert set(manifest["covered_cases"]) >= {
        "censored",
        "conflicting_tradeoffs",
        "disagreement",
        "missing_axis",
        "no_universal_score",
        "sparse_stage",
        "tie",
    }
