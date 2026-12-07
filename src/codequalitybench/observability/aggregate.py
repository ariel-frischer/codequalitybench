"""Deterministic matched-population and lifecycle-survival aggregation.

This module consumes only explicitly supplied, trusted canonical mappings. It does
not discover evidence, read files, use clocks or randomness, or invoke any live
capability. Aggregates preserve every predeclared arm and attempt before computing
stage counts, so failures and structural missingness cannot disappear through
survivor-only filtering.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from decimal import Decimal, InvalidOperation, localcontext
from typing import Any

type Record = Mapping[str, Any]


def _materialize_records(records: Iterable[Record] | Record) -> tuple[Record, ...]:
    if isinstance(records, Mapping):
        if "record_kind" in records:
            return (records,)
        return tuple(value for value in records.values() if isinstance(value, Mapping))
    return tuple(records)


def _partition_records(
    records: Iterable[Record] | Record,
) -> tuple[
    tuple[Record, ...],
    tuple[Record, ...],
    tuple[Record, ...],
    tuple[Record, ...],
    tuple[Record, ...],
]:
    """Split one trusted record collection into its aggregation record kinds.

    The public functions accept either the explicit, dependency-friendly
    collections used by callers that already loaded a graph or one iterable of
    canonical records.  Supporting both forms keeps aggregation independent of
    a filesystem loader while making the fixture contract convenient to use.
    """

    source = _materialize_records(records)
    return (
        tuple(record for record in source if record.get("record_kind") == "study"),
        tuple(
            record
            for record in source
            if record.get("record_kind") == "matched-replicate"
        ),
        tuple(
            record
            for record in source
            if record.get("record_kind") == "treatment-outcome"
        ),
        tuple(record for record in source if record.get("record_kind") == "attempt"),
        tuple(
            record
            for record in source
            if record.get("record_kind") == "stage-observation"
        ),
    )


def _split_explicit_or_combined(
    matched_replicates: Iterable[Record] | Record,
    treatment_outcomes: Iterable[Record] | None,
    attempts: Iterable[Record] | None,
) -> tuple[
    tuple[Record, ...],
    tuple[Record, ...],
    tuple[Record, ...],
    tuple[Record, ...],
    tuple[Record, ...],
]:
    if treatment_outcomes is None and attempts is None:
        return _partition_records(matched_replicates)
    if treatment_outcomes is None or attempts is None:
        raise AggregationError(
            "treatment outcomes and attempts must both be supplied, or neither"
        )
    return (
        (),
        _materialize_records(matched_replicates),
        tuple(treatment_outcomes),
        tuple(attempts),
        (),
    )


_OUTCOME_DISPOSITIONS = frozenset({"observed", "completed", "partially_observed"})
_ABSENT_DISPOSITIONS = frozenset({"failed", "missing", "unmatched", "censored"})
_ALL_ARM_DISPOSITIONS = _OUTCOME_DISPOSITIONS | _ABSENT_DISPOSITIONS


class AggregationError(ValueError):
    """Raised when predeclared populations or lifecycle evidence do not reconcile."""


_MISSINGNESS_STATES = frozenset(
    {
        "observed",
        "not_collected",
        "unavailable",
        "not_applicable",
        "invalid",
        "redacted",
        "censored",
        "structurally_missing",
    }
)


def _decimal_value(value: object, *, context: str) -> Decimal:
    if not isinstance(value, str) or not value:
        raise AggregationError(f"{context} requires a decimal-string value")
    try:
        parsed = Decimal(value)
    except InvalidOperation as exc:
        raise AggregationError(f"{context} has invalid decimal value") from exc
    if not parsed.is_finite():
        raise AggregationError(f"{context} requires a finite decimal value")
    return parsed


def _decimal_text(value: Decimal, *, places: int | None = None) -> str:
    if places is not None:
        quantum = Decimal(1).scaleb(-places)
        value = value.quantize(quantum)
    if value == 0:
        return "0"
    rendered = format(value, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered


def _observation_missingness(record: Record, *, context: str) -> str:
    missingness = record.get("missingness")
    if not isinstance(missingness, Mapping):
        raise AggregationError(f"{context} requires explicit missingness")
    state = missingness.get("state")
    reason = missingness.get("reason")
    if state not in _MISSINGNESS_STATES or not isinstance(reason, str) or not reason:
        raise AggregationError(f"{context} has invalid missingness disposition")
    return str(state)


def _string(record: Record, field: str, *, context: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value:
        raise AggregationError(f"{context} requires non-empty {field}")
    return value


def _integer(record: Record, field: str, *, context: str) -> int:
    value = record.get(field)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise AggregationError(f"{context} requires non-negative integer {field}")
    return value


def _string_sequence(record: Record, field: str, *, context: str) -> tuple[str, ...]:
    value = record.get(field)
    if not isinstance(value, Sequence) or isinstance(value, str | bytes):
        raise AggregationError(f"{context} requires an ordered {field} array")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise AggregationError(f"{context} has invalid {field} identity")
        result.append(item)
    if len(result) != len(set(result)):
        raise AggregationError(f"{context} has duplicate {field} identities")
    return tuple(result)


def _mapping_sequence(
    record: Record, field: str, *, context: str
) -> tuple[Record, ...]:
    value = record.get(field)
    if not isinstance(value, Sequence) or isinstance(value, str | bytes):
        raise AggregationError(f"{context} requires an ordered {field} array")
    result: list[Record] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise AggregationError(f"{context} has invalid {field} entry")
        result.append(item)
    return tuple(result)


def _index(records: Iterable[Record], *, kind: str) -> dict[str, Record]:
    indexed: dict[str, Record] = {}
    for record in records:
        if not isinstance(record, Mapping):
            raise AggregationError(f"{kind} collection contains a non-record value")
        record_id = _string(record, "id", context=kind)
        if record_id in indexed:
            raise AggregationError(f"duplicate {kind} identity: {record_id}")
        indexed[record_id] = record
    return indexed


def _eligibility(record: Record, *, context: str) -> dict[str, Any]:
    value = record.get("eligibility")
    if not isinstance(value, Mapping):
        raise AggregationError(f"{context} requires eligibility")
    correctness = value.get("correctness")
    safety = value.get("safety")
    eligible = value.get("eligible")
    state = value.get("state")
    if not isinstance(correctness, bool) or not isinstance(safety, bool):
        raise AggregationError(f"{context} eligibility requires boolean hard gates")
    expected = correctness and safety
    if eligible is not expected:
        raise AggregationError(f"{context} eligibility does not equal both hard gates")
    expected_state = "eligible" if expected else "ineligible"
    if state not in {
        expected_state,
        "indeterminate" if not expected else expected_state,
    }:
        raise AggregationError(f"{context} has inconsistent eligibility state")
    result: dict[str, Any] = {
        "correctness": correctness,
        "safety": safety,
        "state": state,
        "eligible": eligible,
    }
    reason = value.get("reason")
    if isinstance(reason, str) and reason:
        result["reason"] = reason
    return result


def _validate_attempts(
    outcome: Record,
    attempts_by_id: Mapping[str, Record],
    used_attempts: set[str],
) -> list[dict[str, Any]]:
    outcome_id = _string(outcome, "id", context="treatment outcome")
    study_id = _string(outcome, "study_id", context=outcome_id)
    attempt_ids = _string_sequence(outcome, "attempt_ids", context=outcome_id)
    attempts: list[tuple[int, dict[str, Any]]] = []
    primary_ids: list[str] = []
    ordinals: set[int] = set()
    used_trajectories: set[str] = set()

    for attempt_id in attempt_ids:
        attempt = attempts_by_id.get(attempt_id)
        if attempt is None:
            raise AggregationError(
                f"treatment outcome {outcome_id} is missing declared attempt {attempt_id}"
            )
        if attempt_id in used_attempts:
            raise AggregationError(
                f"attempt {attempt_id} is assigned to multiple outcomes"
            )
        if _string(attempt, "treatment_outcome_id", context=attempt_id) != outcome_id:
            raise AggregationError(
                f"attempt {attempt_id} has the wrong treatment outcome"
            )
        if _string(attempt, "study_id", context=attempt_id) != study_id:
            raise AggregationError(f"attempt {attempt_id} crosses the study boundary")
        ordinal = _integer(attempt, "ordinal", context=attempt_id)
        if ordinal in ordinals:
            raise AggregationError(
                f"outcome {outcome_id} has duplicate attempt ordinal {ordinal}"
            )
        ordinals.add(ordinal)
        selection = _string(attempt, "selection_disposition", context=attempt_id)
        if selection == "primary":
            primary_ids.append(attempt_id)
        trajectory_ids = sorted(
            _string_sequence(attempt, "trajectory_ids", context=attempt_id)
        )
        overlap = used_trajectories.intersection(trajectory_ids)
        if overlap:
            raise AggregationError(
                f"execution trajectory {min(overlap)} is assigned to multiple attempts"
            )
        used_trajectories.update(trajectory_ids)
        attempts.append(
            (
                ordinal,
                {
                    "id": attempt_id,
                    "ordinal": ordinal,
                    "selection_disposition": selection,
                    "start_state": _string(attempt, "start_state", context=attempt_id),
                    "terminal_state": _string(
                        attempt, "terminal_state", context=attempt_id
                    ),
                    "stage_observation_id": _string(
                        attempt, "stage_observation_id", context=attempt_id
                    ),
                    "trajectory_ids": trajectory_ids,
                },
            )
        )
        used_attempts.add(attempt_id)

    expected_ordinals = list(range(len(attempts)))
    if sorted(ordinals) != expected_ordinals:
        raise AggregationError(
            f"outcome {outcome_id} attempt ordinals must be contiguous from zero"
        )

    primary_attempt_id = outcome.get("primary_attempt_id")
    if primary_attempt_id is None:
        if primary_ids:
            raise AggregationError(
                f"outcome {outcome_id} has a selected primary attempt but no declaration"
            )
    elif (
        not isinstance(primary_attempt_id, str) or primary_attempt_id not in attempt_ids
    ):
        raise AggregationError(
            f"outcome {outcome_id} primary attempt is not a declared attempt"
        )
    elif primary_ids != [primary_attempt_id]:
        raise AggregationError(
            f"outcome {outcome_id} must have exactly one primary attempt matching the declaration"
        )

    return [
        item for _, item in sorted(attempts, key=lambda item: (item[0], item[1]["id"]))
    ]


def aggregate_matched_population(
    matched_replicates: Iterable[Record] | Record,
    treatment_outcomes: Iterable[Record] | None = None,
    attempts: Iterable[Record] | None = None,
) -> dict[str, Any]:
    """Close the predeclared matched population without dropping unfavorable arms."""

    _, matched_replicate_records, outcome_records, attempt_records, _ = (
        _split_explicit_or_combined(matched_replicates, treatment_outcomes, attempts)
    )
    if not matched_replicate_records:
        raise AggregationError(
            "matched population requires at least one matched replicate"
        )
    matched_by_id = _index(matched_replicate_records, kind="matched replicate")
    outcomes_by_id = _index(outcome_records, kind="treatment outcome")
    attempts_by_id = _index(attempt_records, kind="attempt")
    used_outcomes: set[str] = set()
    used_attempts: set[str] = set()
    population_keys: set[tuple[str, str, str]] = set()
    disposition_counts: Counter[str] = Counter()
    summaries: list[dict[str, Any]] = []

    for matched_id, matched in sorted(matched_by_id.items()):
        study_id = _string(matched, "study_id", context=matched_id)
        lifecycle_id = _string(matched, "task_lifecycle_id", context=matched_id)
        replicate_id = _string(matched, "replicate_id", context=matched_id)
        population_key = (study_id, lifecycle_id, replicate_id)
        if population_key in population_keys:
            raise AggregationError(
                "matched population contains more than one record for the same "
                "task lifecycle and replicate"
            )
        population_keys.add(population_key)

        expected_arms = _mapping_sequence(matched, "expected_arms", context=matched_id)
        treatments: set[str] = set()
        arm_summaries: list[dict[str, Any]] = []
        for arm in sorted(
            expected_arms,
            key=lambda value: _string(
                value, "treatment_id", context=f"expected arm in {matched_id}"
            ),
        ):
            treatment_id = _string(
                arm, "treatment_id", context=f"expected arm in {matched_id}"
            )
            if treatment_id in treatments:
                raise AggregationError(
                    f"matched replicate {matched_id} declares treatment {treatment_id} twice"
                )
            treatments.add(treatment_id)
            disposition = _string(
                arm, "disposition", context=f"expected arm {treatment_id}"
            )
            if disposition not in _ALL_ARM_DISPOSITIONS:
                raise AggregationError(
                    f"expected arm {treatment_id} has unsupported disposition {disposition}"
                )
            disposition_counts[disposition] += 1
            arm_summary: dict[str, Any] = {
                "treatment_id": treatment_id,
                "disposition": disposition,
                "outcome_id": None,
            }
            outcome_id = arm.get("outcome_id")
            if disposition in _OUTCOME_DISPOSITIONS:
                if not isinstance(outcome_id, str) or not outcome_id:
                    raise AggregationError(
                        f"expected arm {treatment_id} requires a treatment outcome"
                    )
                outcome = outcomes_by_id.get(outcome_id)
                if outcome is None:
                    raise AggregationError(
                        f"expected arm {treatment_id} references missing outcome {outcome_id}"
                    )
                if outcome_id in used_outcomes:
                    raise AggregationError(
                        f"expected arm outcome {outcome_id} replaces more than one arm; "
                        "it replaces more than one expected arm"
                    )
                if (
                    _string(outcome, "matched_replicate_id", context=outcome_id)
                    != matched_id
                ):
                    raise AggregationError(
                        f"expected arm outcome {outcome_id} must reference the same matched replicate"
                    )
                if _string(outcome, "study_id", context=outcome_id) != study_id:
                    raise AggregationError(
                        f"treatment outcome {outcome_id} crosses the study boundary"
                    )
                if _string(outcome, "treatment_id", context=outcome_id) != treatment_id:
                    raise AggregationError(
                        f"expected arm outcome {outcome_id} treatment does not match"
                    )
                outcome_attempts = _validate_attempts(
                    outcome, attempts_by_id, used_attempts
                )
                arm_summary.update(
                    {
                        "outcome_id": outcome_id,
                        "technical_seed": _integer(
                            outcome, "technical_seed", context=outcome_id
                        ),
                        "eligibility": _eligibility(outcome, context=outcome_id),
                        "primary_attempt_rule": _string(
                            outcome, "primary_attempt_rule", context=outcome_id
                        ),
                        "attempts": outcome_attempts,
                    }
                )
                if primary_attempt_id := outcome.get("primary_attempt_id"):
                    arm_summary["primary_attempt_id"] = primary_attempt_id
                used_outcomes.add(outcome_id)
            else:
                if outcome_id is not None:
                    raise AggregationError(
                        f"absent expected arm {treatment_id} cannot reference an outcome"
                    )
                arm_summary["missingness"] = {
                    "state": "structurally_missing",
                    "reason": (
                        "expected arm has no treatment outcome under disposition "
                        f"{disposition}"
                    ),
                    "expected_subject": treatment_id,
                }
            arm_summaries.append(arm_summary)

        summaries.append(
            {
                "matched_replicate_id": matched_id,
                "study_id": study_id,
                "task_lifecycle_id": lifecycle_id,
                "replicate_id": replicate_id,
                "arms": arm_summaries,
            }
        )

    unreferenced_outcomes = sorted(set(outcomes_by_id) - used_outcomes)
    if unreferenced_outcomes:
        raise AggregationError(
            f"treatment outcome {unreferenced_outcomes[0]} is not a predeclared expected arm"
        )
    unreferenced_attempts = sorted(set(attempts_by_id) - used_attempts)
    if unreferenced_attempts:
        raise AggregationError(
            f"attempt {unreferenced_attempts[0]} is not declared by an expected outcome"
        )

    arms = [arm for summary in summaries for arm in summary["arms"]]
    all_attempts = [attempt for arm in arms for attempt in arm.get("attempts", [])]
    all_attempt_ids = [attempt["id"] for attempt in all_attempts]
    primary_attempt_ids = [
        arm["primary_attempt_id"] for arm in arms if "primary_attempt_id" in arm
    ]
    complete_pairs = sum(
        all(arm["disposition"] in _OUTCOME_DISPOSITIONS for arm in summary["arms"])
        for summary in summaries
    )
    expected_arm_count = sum(len(summary["arms"]) for summary in summaries)
    return {
        "matched_replicate_count": len(summaries),
        "expected_arm_count": expected_arm_count,
        "observed_outcome_count": len(used_outcomes),
        "arm_disposition_counts": dict(sorted(disposition_counts.items())),
        "matched_replicates": summaries,
        # Stable, descriptive aliases are retained for report and fixture users.
        "study_id": next(summary["study_id"] for summary in summaries),
        "matched_replicate_ids": [
            summary["matched_replicate_id"] for summary in summaries
        ],
        "expected_replicates": len(summaries),
        "expected_arms": expected_arm_count,
        "accounted_arms": expected_arm_count,
        "arm_dispositions": dict(sorted(disposition_counts.items())),
        "complete_pairs": complete_pairs,
        "incomplete_pairs": len(summaries) - complete_pairs,
        "all_attempt_ids": all_attempt_ids,
        "primary_attempt_ids": primary_attempt_ids,
        "arms": arms,
    }


def _validate_stage_transition(
    outcome_id: str,
    stages: list[Record],
) -> None:
    previous: Record | None = None
    previous_order: int | None = None
    for stage in stages:
        stage_id = _string(stage, "id", context="stage observation")
        order = _integer(stage, "stage_order", context=stage_id)
        entry = _string(stage, "entry_state", context=stage_id)
        completion = _string(stage, "completion_state", context=stage_id)
        survival = _string(stage, "survival_state", context=stage_id)
        censoring = _string(stage, "censoring_state", context=stage_id)
        eligibility = _eligibility(stage, context=stage_id)

        if previous is None and order != 0:
            raise AggregationError(
                f"outcome {outcome_id} must begin at stage order zero"
            )
        if previous_order is not None and order <= previous_order:
            raise AggregationError(
                f"outcome {outcome_id} has duplicate stage order {order}"
            )
        if entry == "entered" and previous is not None:
            previous_survival = _string(
                previous,
                "survival_state",
                context=_string(previous, "id", context="stage observation"),
            )
            if previous_order != order - 1 or previous_survival != "survived":
                raise AggregationError(
                    f"outcome {outcome_id} has later lifecycle stage {order} evidence "
                    "after failure, censoring, or missing predecessor evidence"
                )
        if completion == "completed" and (entry != "entered" or survival != "survived"):
            raise AggregationError(
                f"completed stage {stage_id} must be entered and survived"
            )
        if survival == "survived" and not eligibility["eligible"]:
            raise AggregationError(
                f"survived stage {stage_id} cannot fail a correctness or safety gate"
            )
        if censoring == "censored" and survival != "censored":
            raise AggregationError(
                f"censored stage {stage_id} requires censored survival"
            )
        previous = stage
        previous_order = order


def aggregate_lifecycle_survival(
    matched_replicates: Iterable[Record] | Record,
    treatment_outcomes: Iterable[Record] | None = None,
    attempts: Iterable[Record] | None = None,
    stage_observations: Iterable[Record] | None = None,
) -> dict[str, Any]:
    """Aggregate stage entry and survival over the complete expected-arm denominator."""

    if treatment_outcomes is None and attempts is None and stage_observations is None:
        _, matched_records, outcome_records, attempt_records, stage_records = (
            _partition_records(matched_replicates)
        )
    elif (
        treatment_outcomes is not None
        and attempts is not None
        and stage_observations is not None
    ):
        matched_records = _materialize_records(matched_replicates)
        outcome_records = tuple(treatment_outcomes)
        attempt_records = tuple(attempts)
        stage_records = tuple(stage_observations)
    else:
        raise AggregationError(
            "treatment outcomes, attempts, and stage observations must all be supplied, or none"
        )
    population = aggregate_matched_population(
        matched_records, outcome_records, attempt_records
    )
    outcomes_by_id = _index(outcome_records, kind="treatment outcome")
    attempts_by_id = _index(attempt_records, kind="attempt")
    stages_by_id = _index(stage_records, kind="stage observation")
    used_stages: set[str] = set()
    order_to_lifecycle_stage: dict[int, str] = {}
    stages_by_outcome: dict[str, dict[int, Record]] = {}

    for outcome_id, outcome in sorted(outcomes_by_id.items()):
        expected_stage_ids = _string_sequence(
            outcome, "stage_observation_ids", context=outcome_id
        )
        outcome_stages: list[Record] = []
        by_order: dict[int, Record] = {}
        for stage_id in expected_stage_ids:
            stage = stages_by_id.get(stage_id)
            if stage is None:
                raise AggregationError(
                    f"outcome {outcome_id} references missing stage observation {stage_id}"
                )
            if _string(stage, "treatment_outcome_id", context=stage_id) != outcome_id:
                raise AggregationError(
                    f"stage observation {stage_id} has the wrong treatment outcome"
                )
            if _string(stage, "study_id", context=stage_id) != _string(
                outcome, "study_id", context=outcome_id
            ):
                raise AggregationError(
                    f"stage observation {stage_id} crosses the study boundary"
                )
            order = _integer(stage, "stage_order", context=stage_id)
            if order in by_order:
                raise AggregationError(
                    f"outcome {outcome_id} has duplicate stage order {order}"
                )
            lifecycle_stage_id = _string(stage, "lifecycle_stage_id", context=stage_id)
            previous_identity = order_to_lifecycle_stage.setdefault(
                order, lifecycle_stage_id
            )
            if previous_identity != lifecycle_stage_id:
                raise AggregationError(
                    f"stage order {order} maps to multiple lifecycle stage identities"
                )
            declared_attempt_ids = set(
                _string_sequence(stage, "attempt_ids", context=stage_id)
            )
            for attempt_id in declared_attempt_ids:
                attempt = attempts_by_id.get(attempt_id)
                if attempt is None:
                    raise AggregationError(
                        f"stage observation {stage_id} references missing attempt {attempt_id}"
                    )
                if _string(
                    attempt, "treatment_outcome_id", context=attempt_id
                ) != outcome_id or _string(
                    attempt, "stage_observation_id", context=attempt_id
                ) not in {stage_id, "not_applicable"}:
                    raise AggregationError(
                        f"stage observation {stage_id} has invalid attempt scope"
                    )
            by_order[order] = stage
            outcome_stages.append(stage)
            used_stages.add(stage_id)
        outcome_stages.sort(
            key=lambda value: (
                _integer(
                    value,
                    "stage_order",
                    context=_string(value, "id", context="stage observation"),
                ),
                _string(value, "id", context="stage observation"),
            )
        )
        _validate_stage_transition(outcome_id, outcome_stages)
        stages_by_outcome[outcome_id] = by_order

    unreferenced_stages = sorted(set(stages_by_id) - used_stages)
    if unreferenced_stages:
        raise AggregationError(
            f"stage observation {unreferenced_stages[0]} is not declared by an outcome"
        )

    arms: list[dict[str, Any]] = [
        arm
        for replicate in population["matched_replicates"]
        for arm in replicate["arms"]
    ]
    stage_summaries: list[dict[str, Any]] = []
    structural_missingness: list[dict[str, Any]] = []
    for order in sorted(order_to_lifecycle_stage):
        stage_ids: list[str] = []
        structural_treatments: list[str] = []
        entered = completed = correctness_failures = safety_failures = 0
        censored = survived = not_entered = 0
        for arm in arms:
            treatment_id = arm["treatment_id"]
            arm_outcome_id = arm.get("outcome_id")
            stage = (
                stages_by_outcome.get(arm_outcome_id, {}).get(order)
                if isinstance(arm_outcome_id, str)
                else None
            )
            if stage is None:
                structural_treatments.append(treatment_id)
                not_entered += 1
                reason = "matched arm is missing"
                if isinstance(arm_outcome_id, str):
                    previous_stages = stages_by_outcome.get(arm_outcome_id, {})
                    previous = previous_stages.get(order - 1)
                    if previous is not None:
                        previous_survival = _string(
                            previous,
                            "survival_state",
                            context=_string(
                                previous, "id", context="stage observation"
                            ),
                        )
                        reason = f"prior lifecycle stage {previous_survival}"
                    else:
                        reason = "stage observation is missing"
                structural_missingness.append(
                    {
                        "stage_order": order,
                        "outcome_id": arm_outcome_id,
                        "reason": reason,
                    }
                )
                continue
            stage_id = _string(stage, "id", context="stage observation")
            stage_ids.append(stage_id)
            entry = _string(stage, "entry_state", context=stage_id)
            completion = _string(stage, "completion_state", context=stage_id)
            survival = _string(stage, "survival_state", context=stage_id)
            censoring = _string(stage, "censoring_state", context=stage_id)
            eligibility = _eligibility(stage, context=stage_id)
            entered += entry == "entered"
            not_entered += entry == "not_entered"
            if entry == "not_entered":
                structural_treatments.append(treatment_id)
                previous = (
                    stages_by_outcome.get(arm_outcome_id, {}).get(order - 1)
                    if isinstance(arm_outcome_id, str)
                    else None
                )
                if previous is not None:
                    previous_survival = _string(
                        previous,
                        "survival_state",
                        context=_string(previous, "id", context="stage observation"),
                    )
                    reason = f"prior lifecycle stage {previous_survival}"
                else:
                    reason = "stage was not entered"
                structural_missingness.append(
                    {
                        "stage_order": order,
                        "outcome_id": arm_outcome_id,
                        "reason": reason,
                    }
                )
            completed += completion == "completed"
            correctness_failures += not eligibility["correctness"]
            safety_failures += not eligibility["safety"]
            censored += censoring == "censored" or survival == "censored"
            survived += survival == "survived"

        stage_summaries.append(
            {
                "stage_order": order,
                "lifecycle_stage_id": order_to_lifecycle_stage[order],
                "expected_arm_count": len(arms),
                "entered_count": entered,
                "completed_count": completed,
                "correctness_failure_count": correctness_failures,
                "safety_failure_count": safety_failures,
                "censored_count": censored,
                "not_entered_count": not_entered,
                "structurally_missing_count": len(structural_treatments),
                "survived_count": survived,
                "stage_observation_ids": sorted(stage_ids),
                "structurally_missing_treatment_ids": sorted(structural_treatments),
                "expected": len(arms),
                "entered": entered,
                "completed": completed,
                "correctness_failed": correctness_failures,
                "safety_failed": safety_failures,
                "censored": censored,
                "not_entered": not_entered,
                "structurally_missing": len(structural_treatments),
                "survived": survived,
                "observations": len(stage_ids),
            }
        )

    return {
        "matched_replicate_count": population["matched_replicate_count"],
        "expected_arm_count": population["expected_arm_count"],
        "observed_outcome_count": population["observed_outcome_count"],
        "stages": stage_summaries,
        "study_id": population["study_id"],
        "expected_population": population["expected_arm_count"],
        "stage_orders": [stage["stage_order"] for stage in stage_summaries],
        "structural_missingness": sorted(
            structural_missingness,
            key=lambda value: (
                value["outcome_id"] is None,
                value["stage_order"],
                value["outcome_id"] or "",
            ),
        ),
    }


def aggregate_matched_and_stage(
    records: Iterable[Record] | Record,
) -> dict[str, Any]:
    """Return the matched-arm and lifecycle views from one immutable record set."""

    return {
        "matched_population": aggregate_matched_population(records),
        "lifecycle_survival": aggregate_lifecycle_survival(records),
    }


def aggregate_distribution(
    observations: Iterable[Record], *, metric_id: str, population: str
) -> dict[str, Any]:
    """Summarize one declared metric without discarding missing observations."""

    if not metric_id or not population:
        raise AggregationError("distribution requires metric_id and population")
    records = tuple(observations)
    if not records:
        raise AggregationError("distribution requires at least one observation")
    units: str | None = None
    receipt_ids: set[str] = set()
    values: list[Decimal] = []
    missingness_counts: Counter[str] = Counter()
    for record in records:
        receipt_id = _string(record, "receipt_id", context="metric observation")
        if receipt_id in receipt_ids:
            raise AggregationError(
                f"duplicate metric receipt observation: {receipt_id}"
            )
        receipt_ids.add(receipt_id)
        observation_units = _string(record, "units", context=receipt_id)
        if units is None:
            units = observation_units
        elif observation_units != units:
            raise AggregationError("distribution observations must use identical units")
        state = _observation_missingness(record, context=receipt_id)
        if state == "observed":
            values.append(_decimal_value(record.get("value"), context=receipt_id))
        else:
            if "value" in record:
                raise AggregationError(
                    f"non-observed metric observation {receipt_id} cannot carry a value"
                )
            missingness_counts[state] += 1
    if not values:
        raise AggregationError("distribution requires at least one observed value")
    ordered = sorted(values)
    mean = sum(ordered, Decimal(0)) / Decimal(len(ordered))
    middle = len(ordered) // 2
    median = (
        ordered[middle]
        if len(ordered) % 2
        else (ordered[middle - 1] + ordered[middle]) / Decimal(2)
    )
    return {
        "metric_id": metric_id,
        "population": population,
        "units": units,
        "expected_count": len(records),
        "observed_count": len(ordered),
        "missing_count": len(records) - len(ordered),
        "missingness_counts": dict(sorted(missingness_counts.items())),
        "values": [_decimal_text(value) for value in ordered],
        "minimum": _decimal_text(ordered[0]),
        "maximum": _decimal_text(ordered[-1]),
        "median": _decimal_text(median),
        "mean": _decimal_text(mean),
        "receipt_ids": sorted(receipt_ids),
    }


def matched_difference_uncertainty(
    observations: Iterable[Record],
    *,
    treatment_a_id: str,
    treatment_b_id: str,
    method: str,
) -> dict[str, Any]:
    """Compute a fixed predeclared complete-pair mean-difference interval."""

    supported_method = "paired_mean_difference_normal_95"
    if method != supported_method:
        raise AggregationError(f"unsupported uncertainty method: {method}")
    if not treatment_a_id or not treatment_b_id or treatment_a_id == treatment_b_id:
        raise AggregationError("matched uncertainty requires two distinct treatments")
    records = tuple(observations)
    if not records:
        raise AggregationError("matched uncertainty requires observations")
    pairs: dict[str, dict[str, tuple[Decimal | None, str]]] = {}
    units: str | None = None
    receipt_ids: set[str] = set()
    for record in records:
        receipt_id = _string(record, "receipt_id", context="metric observation")
        if receipt_id in receipt_ids:
            raise AggregationError(
                f"duplicate metric receipt observation: {receipt_id}"
            )
        receipt_ids.add(receipt_id)
        replicate_id = _string(record, "matched_replicate_id", context=receipt_id)
        treatment_id = _string(record, "treatment_id", context=receipt_id)
        if treatment_id not in {treatment_a_id, treatment_b_id}:
            raise AggregationError(
                f"matched uncertainty received undeclared treatment {treatment_id}"
            )
        pair = pairs.setdefault(replicate_id, {})
        if treatment_id in pair:
            raise AggregationError(
                f"duplicate treatment observation for matched pair {replicate_id}"
            )
        observation_units = _string(record, "units", context=receipt_id)
        if units is None:
            units = observation_units
        elif observation_units != units:
            raise AggregationError("matched uncertainty requires identical units")
        state = _observation_missingness(record, context=receipt_id)
        value = None
        if state == "observed":
            value = _decimal_value(record.get("value"), context=receipt_id)
        elif "value" in record:
            raise AggregationError(
                f"non-observed metric observation {receipt_id} cannot carry a value"
            )
        pair[treatment_id] = (value, state)

    differences: list[Decimal] = []
    partial_pairs: list[dict[str, Any]] = []
    for replicate_id, pair in sorted(pairs.items()):
        missing_ids: list[str] = []
        missing_states: list[str] = []
        observed: dict[str, Decimal] = {}
        for treatment_id in (treatment_a_id, treatment_b_id):
            observation = pair.get(treatment_id)
            if observation is None:
                missing_ids.append(treatment_id)
                missing_states.append("not_collected")
            elif observation[0] is None:
                missing_ids.append(treatment_id)
                missing_states.append(observation[1])
            else:
                observed[treatment_id] = observation[0]
        if missing_ids:
            partial_pairs.append(
                {
                    "matched_replicate_id": replicate_id,
                    "missing_treatment_ids": sorted(missing_ids),
                    "missingness_states": sorted(missing_states),
                }
            )
        else:
            differences.append(observed[treatment_a_id] - observed[treatment_b_id])
    if len(differences) < 2:
        raise AggregationError(
            "paired normal uncertainty requires at least two complete matched pairs"
        )
    with localcontext() as context:
        context.prec = 40
        sample_size = Decimal(len(differences))
        estimate = sum(differences, Decimal(0)) / sample_size
        variance = sum((value - estimate) ** 2 for value in differences) / Decimal(
            len(differences) - 1
        )
        margin = Decimal("1.96") * (variance / sample_size).sqrt()
        interval = [estimate - margin, estimate + margin]
    return {
        "method": method,
        "pairing": "matched_replicate_id",
        "treatment_a_id": treatment_a_id,
        "treatment_b_id": treatment_b_id,
        "units": units,
        "expected_pairs": len(pairs),
        "effective_sample_size": len(differences),
        "estimate": _decimal_text(estimate, places=6),
        "interval": [_decimal_text(bound, places=6) for bound in interval],
        "assumptions": [
            "predeclared matched pairs",
            "complete-pair analysis with partial pairs retained diagnostically",
            "fixed two-sided normal critical value 1.96",
        ],
        "partial_pairs": partial_pairs,
        "receipt_ids": sorted(receipt_ids),
    }


def aggregate_reviewer_agreement(receipts: Iterable[Record]) -> dict[str, Any]:
    """Aggregate exact judgment agreement while retaining every review receipt."""

    records = tuple(receipts)
    if not records:
        raise AggregationError("reviewer agreement requires at least one receipt")
    receipt_ids: set[str] = set()
    effective: list[tuple[str, str, str, dict[str, str]]] = []
    abstentions = conflicts = compromised = 0
    study_id: str | None = None
    rubric_id: str | None = None
    rubric_version: str | None = None
    reviewed_artifact_id: str | None = None
    for receipt in records:
        receipt_id = _string(receipt, "id", context="human review receipt")
        if receipt_id in receipt_ids:
            raise AggregationError(f"duplicate human review receipt: {receipt_id}")
        receipt_ids.add(receipt_id)
        if (
            receipt.get("record_kind") != "metric-receipt"
            or receipt.get("source_kind") != "blinded_human_review"
        ):
            raise AggregationError(
                f"reviewer agreement accepts only blinded human review receipts: {receipt_id}"
            )
        current_study = _string(receipt, "study_id", context=receipt_id)
        if study_id is None:
            study_id = current_study
        elif current_study != study_id:
            raise AggregationError("reviewer agreement cannot cross study boundaries")
        method = receipt.get("method_contract")
        result = receipt.get("result")
        if not isinstance(method, Mapping) or not isinstance(result, Mapping):
            raise AggregationError(f"human review receipt {receipt_id} is incomplete")
        current_rubric = _string(method, "rubric_id", context=receipt_id)
        current_version = _string(method, "rubric_version", context=receipt_id)
        current_artifact = _string(method, "reviewed_artifact_id", context=receipt_id)
        for current, expected, field in (
            (current_rubric, rubric_id, "rubric"),
            (current_version, rubric_version, "rubric version"),
            (current_artifact, reviewed_artifact_id, "reviewed artifact"),
        ):
            if expected is not None and current != expected:
                raise AggregationError(
                    f"reviewer agreement requires one {field} population"
                )
        rubric_id = rubric_id or current_rubric
        rubric_version = rubric_version or current_version
        reviewed_artifact_id = reviewed_artifact_id or current_artifact
        abstention = method.get("abstention")
        if not isinstance(abstention, Mapping) or not isinstance(
            abstention.get("abstained"), bool
        ):
            raise AggregationError(
                f"human review receipt {receipt_id} lacks abstention"
            )
        conflict_status = _string(method, "conflict_status", context=receipt_id)
        blinding_status = _string(method, "blinding_status", context=receipt_id)
        compromise_disposition = _string(
            method, "compromise_disposition", context=receipt_id
        )
        is_abstention = bool(abstention["abstained"])
        is_conflicted = conflict_status != "none_declared"
        is_compromised = blinding_status != "blinded"
        abstentions += int(is_abstention)
        conflicts += int(is_conflicted)
        compromised += int(is_compromised)
        missingness_state = _observation_missingness(result, context=receipt_id)
        usable = (
            not is_abstention
            and not is_conflicted
            and not is_compromised
            and compromise_disposition == "usable"
            and missingness_state == "observed"
        )
        if not usable:
            continue
        judgment = _string(result, "judgment", context=receipt_id)
        reviewer_id = _string(method, "reviewer_id", context=receipt_id)
        answers = result.get("answers")
        if not isinstance(answers, Sequence) or isinstance(answers, str | bytes):
            raise AggregationError(f"human review receipt {receipt_id} lacks answers")
        answer_map: dict[str, str] = {}
        for answer in answers:
            if not isinstance(answer, Mapping):
                raise AggregationError(
                    f"human review receipt {receipt_id} has bad answer"
                )
            question_id = _string(answer, "question_id", context=receipt_id)
            if question_id in answer_map:
                raise AggregationError(
                    f"human review receipt {receipt_id} repeats question {question_id}"
                )
            answer_map[question_id] = _string(answer, "answer", context=receipt_id)
        effective.append((receipt_id, reviewer_id, judgment, answer_map))

    agreement_pairs = disagreement_pairs = 0
    question_counts: dict[str, Counter[str]] = {}
    for _, _, _, answers in effective:
        for question_id, answer in answers.items():
            question_counts.setdefault(question_id, Counter())[answer] += 1
    for left_index, left in enumerate(effective):
        for right in effective[left_index + 1 :]:
            if left[2] == right[2]:
                agreement_pairs += 1
            else:
                disagreement_pairs += 1
    pair_count = agreement_pairs + disagreement_pairs
    agreement = (
        None
        if pair_count == 0
        else _decimal_text(Decimal(agreement_pairs) / Decimal(pair_count), places=6)
    )
    return {
        "source_kind": "blinded_human_review",
        "study_id": study_id,
        "rubric_id": rubric_id,
        "rubric_version": rubric_version,
        "reviewed_artifact_id": reviewed_artifact_id,
        "total_receipts": len(records),
        "effective_reviewer_count": len(effective),
        "agreement_method": "exact_pairwise_judgment_agreement",
        "agreement_status": "computed" if pair_count else "insufficient_reviews",
        "agreement": agreement,
        "agreement_pairs": agreement_pairs,
        "disagreement_pairs": disagreement_pairs,
        "abstention_count": abstentions,
        "conflict_count": conflicts,
        "compromised_count": compromised,
        "judgment_counts": dict(sorted(Counter(item[2] for item in effective).items())),
        "question_answer_counts": {
            question: dict(sorted(counts.items()))
            for question, counts in sorted(question_counts.items())
        },
        "receipt_ids": sorted(receipt_ids),
        "effective_receipt_ids": sorted(item[0] for item in effective),
        "effective_reviewer_ids": sorted(item[1] for item in effective),
    }


_UNIVERSAL_SCORING_FIELDS = frozenset(
    {
        "overall_score",
        "score",
        "universal_winner",
        "winner",
        "weights",
        "rank",
        "ranking",
    }
)


def compute_pareto_relations(
    subjects: Iterable[Record], *, axes: Sequence[Record]
) -> dict[str, Any]:
    """Compare complete, unit-compatible axes without scalarization or ranking."""

    axis_contracts: list[dict[str, str]] = []
    axis_ids: set[str] = set()
    for axis in axes:
        prohibited = _UNIVERSAL_SCORING_FIELDS.intersection(axis)
        if prohibited:
            raise AggregationError(
                f"Pareto axis contains universal scoring field {min(prohibited)}"
            )
        axis_id = _string(axis, "axis_id", context="Pareto axis")
        if axis_id in axis_ids:
            raise AggregationError(f"duplicate Pareto axis: {axis_id}")
        axis_ids.add(axis_id)
        direction = _string(axis, "direction", context=axis_id)
        if direction not in {"minimize", "maximize"}:
            raise AggregationError(f"Pareto axis {axis_id} has invalid direction")
        axis_contracts.append(
            {
                "axis_id": axis_id,
                "direction": direction,
                "units": _string(axis, "units", context=axis_id),
                "population": _string(axis, "population", context=axis_id),
                "missingness_policy": _string(
                    axis, "missingness_policy", context=axis_id
                ),
            }
        )
    if not axis_contracts:
        raise AggregationError("Pareto comparison requires at least one axis")

    prepared: dict[str, dict[str, Decimal | None]] = {}
    receipt_lineage: dict[str, list[str]] = {}
    for subject in subjects:
        prohibited = _UNIVERSAL_SCORING_FIELDS.intersection(subject)
        if prohibited:
            raise AggregationError(
                f"subject contains universal scoring field {min(prohibited)}"
            )
        subject_id = _string(subject, "subject_id", context="Pareto subject")
        if subject_id in prepared:
            raise AggregationError(f"duplicate Pareto subject: {subject_id}")
        receipt_ids_value = subject.get("receipt_ids")
        if not isinstance(receipt_ids_value, Sequence) or isinstance(
            receipt_ids_value, str | bytes
        ):
            raise AggregationError(f"Pareto subject {subject_id} requires receipt_ids")
        receipt_ids = sorted(
            _string({"value": value}, "value", context=subject_id)
            for value in receipt_ids_value
        )
        if not receipt_ids or len(receipt_ids) != len(set(receipt_ids)):
            raise AggregationError(
                f"Pareto subject {subject_id} has invalid receipt_ids"
            )
        values = subject.get("axes")
        if not isinstance(values, Mapping):
            raise AggregationError(f"Pareto subject {subject_id} requires axes")
        subject_values: dict[str, Decimal | None] = {}
        for axis in axis_contracts:
            axis_id = axis["axis_id"]
            value = values.get(axis_id)
            if value is None:
                subject_values[axis_id] = None
                continue
            if not isinstance(value, Mapping):
                raise AggregationError(f"Pareto axis value {axis_id} must be an object")
            if _string(value, "units", context=axis_id) != axis["units"]:
                raise AggregationError(f"Pareto axis {axis_id} has incompatible units")
            state = _observation_missingness(value, context=f"{subject_id}:{axis_id}")
            if state == "observed":
                subject_values[axis_id] = _decimal_value(
                    value.get("value"), context=f"{subject_id}:{axis_id}"
                )
            else:
                if "value" in value:
                    raise AggregationError(
                        f"non-observed Pareto axis {axis_id} cannot carry a value"
                    )
                subject_values[axis_id] = None
        prepared[subject_id] = subject_values
        receipt_lineage[subject_id] = receipt_ids
    if not prepared:
        raise AggregationError("Pareto comparison requires at least one subject")

    dominance: list[dict[str, str]] = []
    ties: list[list[str]] = []
    incomparable: list[list[str]] = []
    non_dominated: list[list[str]] = []
    subject_ids = sorted(prepared)
    for left_index, left_id in enumerate(subject_ids):
        for right_id in subject_ids[left_index + 1 :]:
            left = prepared[left_id]
            right = prepared[right_id]
            if any(
                left[axis["axis_id"]] is None or right[axis["axis_id"]] is None
                for axis in axis_contracts
            ):
                incomparable.append([left_id, right_id])
                continue
            left_better = right_better = False
            for axis in axis_contracts:
                axis_id = axis["axis_id"]
                left_value = left[axis_id]
                right_value = right[axis_id]
                assert left_value is not None and right_value is not None
                if left_value == right_value:
                    continue
                if (axis["direction"] == "maximize" and left_value > right_value) or (
                    axis["direction"] == "minimize" and left_value < right_value
                ):
                    left_better = True
                else:
                    right_better = True
            if not left_better and not right_better:
                ties.append([left_id, right_id])
            elif left_better and not right_better:
                dominance.append(
                    {"dominant_subject_id": left_id, "dominated_subject_id": right_id}
                )
            elif right_better and not left_better:
                dominance.append(
                    {"dominant_subject_id": right_id, "dominated_subject_id": left_id}
                )
            else:
                non_dominated.append([left_id, right_id])
    return {
        "axes": axis_contracts,
        "subjects": [
            {"subject_id": subject_id, "receipt_ids": receipt_lineage[subject_id]}
            for subject_id in subject_ids
        ],
        "dominance": sorted(
            dominance,
            key=lambda item: (
                item["dominant_subject_id"],
                item["dominated_subject_id"],
            ),
        ),
        "ties": sorted(ties),
        "incomparable": sorted(incomparable),
        "non_dominated": sorted(non_dominated),
    }


# Explicit aliases make the stage terminology discoverable without duplicating logic.
aggregate_stage_survival = aggregate_lifecycle_survival
aggregate_matched_lifecycle = aggregate_matched_and_stage


__all__ = [
    "AggregationError",
    "aggregate_distribution",
    "aggregate_lifecycle_survival",
    "aggregate_matched_and_stage",
    "aggregate_matched_lifecycle",
    "aggregate_matched_population",
    "aggregate_reviewer_agreement",
    "aggregate_stage_survival",
    "compute_pareto_relations",
    "matched_difference_uncertainty",
]
