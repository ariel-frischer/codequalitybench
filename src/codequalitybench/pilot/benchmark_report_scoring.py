"""Deterministic correctness and display-score summaries for benchmark reports.

These projections summarize retained grader and judge records. They never
assign a canonical benchmark score.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Final, cast

from codequalitybench.pilot.benchmark_report_inputs import _MISSING, BenchmarkBundle
from codequalitybench.pilot.benchmark_report_values import (
    _lifecycle_state,
    _pick,
    _stage_grade_status,
    _stages,
    _status_text,
    _verification,
)
from codequalitybench.quality.erosion_share import erosion_series
from codequalitybench.quality.language_grading import grade_receipt, grade_receipt_v2

# v3 maps the judge onto 0–100 as (J − 1) × 25. v2 and v1 registrations stored
# J × 20; they stay readable and verifiable on that historical scale.
DISPLAY_SCORE_SUMMARY_SCHEMA: Final = "microbenchmark-display-score-v3"


HISTORICAL_DISPLAY_SCORE_SUMMARY_SCHEMA: Final = "microbenchmark-display-score-v2"


# Registrations made before correctness-first headlines carried a zero penalty for
# failed stages. They stay readable, unmodified, until explicitly re-registered.
LEGACY_DISPLAY_SCORE_SUMMARY_SCHEMA: Final = "microbenchmark-display-score-v1"


OBSERVED_STAGE_SCORE_SCHEMA: Final = "report-observed-stage-score-v3"


JUDGE_DIMENSION_ORDER: Final = (
    "readability",
    "simplicity",
    "boundaries",
    "abstraction_fit",
    "test_clarity",
    "flexibility",
    "scope_discipline",
)


CURRENT_SCORING_VERSION: Final = "0.4"
# Stored rows scored as v0.3 keep its final score: the same design and
# analyzer scores, blended 80% / 20% instead of the v0.4 capped penalty.
BLENDED_SCORING_VERSION: Final = "0.3"
BLENDED_JUDGE_SHARE: Final = Decimal("0.8")


# Design score since v0.3: share of J each reviewer rating carries. A rating
# outside this table (test_clarity) is shown but not scored.
JUDGE_WEIGHTS: Final[Mapping[str, Decimal]] = {
    "abstraction_fit": Decimal(25),
    "boundaries": Decimal(25),
    "simplicity": Decimal(20),
    "scope_discipline": Decimal(15),
    "readability": Decimal(10),
    "flexibility": Decimal(5),
}
# v0.4 final score: the design score minus this share of the points D is
# short of 100, so clean analyzers leave the design score unchanged and
# analyzer findings cost at most 10 points.
ANALYZER_PENALTY_SHARE: Final = Decimal("0.1")


def scoring_version(dimensions: Collection[str]) -> str:
    """Bench scoring version of a stored stage that records none.

    v0.2 reviews rate scope_discipline; every earlier review, including result
    files saved before versions existed, is v0.1. Later versions are recorded.
    """
    return "0.2" if "scope_discipline" in dimensions else "0.1"


def recorded_scoring_version(stage: Mapping[str, Any]) -> str:
    """Bench scoring version of one stored stage row."""
    recorded = stage.get("scoring_version")
    if recorded is not None:
        if recorded not in (CURRENT_SCORING_VERSION, BLENDED_SCORING_VERSION):
            raise ValueError("unsupported bench scoring version")
        return str(recorded)
    return scoring_version(stage.get("judge_dimensions") or {})


JUDGE_INTEGRITY_CONCERNS: Final = ("none", "suspected", "evident")


_DISPLAY_SCORE_STATES = frozenset({"complete", "failed-gate", "withheld"})


_LEGACY_DISPLAY_SCORE_SUMMARY_KEYS = frozenset(
    {
        "schema_version",
        "deterministic_100",
        "judge_5",
        "judge_100",
        "final_100",
        "state",
        "failed_stage_ids",
    }
)


_DISPLAY_SCORE_SUMMARY_KEYS = _LEGACY_DISPLAY_SCORE_SUMMARY_KEYS | {
    "correctness",
    "final_reason",
}


# Why the secondary quality composite F is withheld. Correctness is the headline;
# D and J remain diagnostics for every decided stage, including failed ones.
FINAL_WITHHELD_REASONS: Final = {
    "correctness-failed": "Correctness failed; quality composite ineligible",
    "correctness-missing": "Correctness not observed; quality composite withheld",
    "structural-missing": "Deterministic diagnostic unavailable; quality composite withheld",
    "judge-invalid": "Judge response invalid; quality composite withheld",
    "judge-missing": "Judge not assessed; quality composite withheld",
    "lifecycle-incomplete": "Lifecycle incomplete; all-stage quality composite withheld",
    "incomparable": "Stage evidence is not comparable; all-stage quality composite withheld",
    "judge-models-differ": "Judge scores come from different judge models; judge and quality composite withheld",
    "scoring-versions-differ": "Judge scores come from different bench scoring versions; judge and quality composite withheld",
}


CHECK_KINDS: Final = ("behavioral", "regression")


CHECK_COMPONENT_STATES: Final = frozenset(
    {
        "passed",
        "failed",
        "not-attributed",
        "not-declared",
        "not-recorded",
        "missing",
    }
)


LIFECYCLE_CORRECTNESS_STATES: Final = frozenset(
    {"passed", "failed", "incomplete", "missing"}
)


@dataclass(frozen=True, slots=True)
class _StageDisplayScore:
    stage_id: str
    stage_identity: str | None
    correctness: str
    correctness_detail: dict[str, Any]
    structural: Decimal | None
    structural_grade: str | None
    deterministic: Decimal | None
    judge: Decimal | None
    judge_rated: int
    judge_total: int
    judge_invalid: bool
    judge_dimension_names: frozenset[str]
    judge_levels: tuple[tuple[str, Decimal | None], ...]
    judge_integrity: str | None
    final: Decimal | None
    final_reason: str | None
    # Compatible repeat judge samples averaged into this stage (1 = current only).
    judge_samples: int = 1
    # Report-only: the producer-visible suite as submitted (passed/failed), and
    # whether it passed while correctness failed. ``None`` = no visible record.
    visible: str | None = None
    false_pass: bool | None = None


@dataclass(frozen=True, slots=True)
class _DisplayScoreSummary:
    stages: tuple[_StageDisplayScore, ...]
    complete_coverage: bool
    correctness: dict[str, Any]
    structural_overall: Decimal | None
    deterministic_overall: Decimal | None
    judge_overall: Decimal | None
    final_overall: Decimal | None
    final_reason: str | None
    scoring_version: str = "0.1"


def _positive_integer(value: object) -> int | None:
    if isinstance(value, bool) or value is _MISSING or value is None:
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    try:
        parsed = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None
    if not parsed.is_finite() or parsed != parsed.to_integral_value() or parsed <= 0:
        return None
    return int(parsed)


def _required_stage_count(
    bundle: BenchmarkBundle, stages: Sequence[Mapping[str, Any]]
) -> tuple[int, bool]:
    scope = _pick(bundle.manifest, "scope", "controls", "limits")
    if isinstance(scope, Mapping):
        declared = _positive_integer(_pick(scope, "stages", "stage_count"))
        if declared is not None:
            return declared, True
    return len(stages), False


def _stage_passed(stage: Mapping[str, Any]) -> bool:
    value = _stage_grade_status(stage)
    if value is _MISSING:
        return False
    return _status_text(value).lower().startswith(("pass", "complete"))


def _correctness_kind(stage: Mapping[str, Any]) -> str:
    value = _stage_grade_status(stage)
    if value is _MISSING:
        return "missing"
    normalized = _status_text(value).lower()
    if normalized.startswith(("pass", "complete")):
        return "passed"
    if normalized.startswith(("fail", "error", "denied")):
        return "failed"
    return "missing"


def _count(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _check_component(
    status: str, passed: int | None = None, total: int | None = None
) -> dict[str, Any]:
    return {"status": status, "passed": passed, "total": total}


def _check_counts(
    verification: Mapping[str, Any] | None,
) -> tuple[int | None, int | None]:
    """Return recorded (passed, total) checks without inventing missing counts."""
    if verification is None:
        return None, None
    total = next(
        (
            count
            for key in ("tests_run", "checks_total", "total_tests", "discovered")
            if (count := _count(verification.get(key))) is not None
        ),
        None,
    )
    passed = _count(_pick(verification, "checks_passed", "passed", "passed_tests"))
    if passed is None and total is not None:
        misses = [
            _count(verification.get(key)) for key in ("failures", "errors", "skipped")
        ]
        if all(miss is not None for miss in misses):
            passed = max(total - sum(miss for miss in misses if miss is not None), 0)
    if passed is not None and total is not None and passed > total:
        return None, None
    return passed, total


def _declared_check_results(
    stage: Mapping[str, Any],
) -> dict[str, dict[str, Any]] | None:
    """Per-check behavioral/regression evidence projected by repository grading."""
    grade = stage.get("grade")
    results = grade.get("check_results") if isinstance(grade, Mapping) else None
    if not isinstance(results, Mapping) or set(results) != set(CHECK_KINDS):
        return None
    parsed: dict[str, dict[str, Any]] = {}
    for kind in CHECK_KINDS:
        item = results[kind]
        if not isinstance(item, Mapping):
            return None
        passed, total = _count(item.get("passed")), _count(item.get("collected"))
        status = item.get("status")
        if (
            status not in ("passed", "failed")
            or passed is None
            or total is None
            or passed > total
            or (status == "passed") != (passed == total and total > 0)
        ):
            return None
        parsed[kind] = _check_component(status, passed, total)
    return parsed


def _expected_tests(stage: Mapping[str, Any]) -> list[str]:
    for source in (_verification(stage), stage.get("grade")):
        if isinstance(source, Mapping):
            names = source.get("expected_tests")
            if isinstance(names, list) and all(isinstance(n, str) for n in names):
                return list(names)
    return []


def _stage_correctness(
    stage: Mapping[str, Any], prior_tests: frozenset[str]
) -> dict[str, Any]:
    """Headline correctness: stage behavior plus preservation of prior behavior.

    Per-check repository evidence is used when retained. Otherwise cumulative
    lifecycle test names split new-stage (behavioral) from earlier-stage
    (regression) checks. A failed stage whose failures cannot be attributed to
    either side stays ``not-attributed`` instead of guessing.
    """
    status = _correctness_kind(stage)
    passed, total = _check_counts(_verification(stage))
    declared = _declared_check_results(stage)
    if declared is not None:
        behavioral, regression = declared["behavioral"], declared["regression"]
        passed = behavioral["passed"] + regression["passed"]
        total = behavioral["total"] + regression["total"]
    elif status == "missing":
        behavioral = regression = _check_component("missing")
    else:
        expected = _expected_tests(stage)
        if set(expected) == set(CHECK_KINDS):
            # Legacy repository projection: two check groups, per-group
            # outcome and counts were not retained.
            behavioral = regression = (
                _check_component("passed")
                if status == "passed"
                else _check_component("not-attributed")
            )
        elif expected:
            parts = (
                [name for name in expected if name not in prior_tests],
                [name for name in expected if name in prior_tests],
            )
            components = []
            for names in parts:
                if not names:
                    components.append(_check_component("not-declared"))
                elif status == "passed":
                    components.append(
                        _check_component("passed", len(names), len(names))
                    )
                elif passed == 0:
                    components.append(_check_component("failed", 0, len(names)))
                else:
                    components.append(
                        _check_component("not-attributed", None, len(names))
                    )
            behavioral, regression = components
        else:
            behavioral = regression = _check_component("not-recorded")
    return {
        "status": status,
        "checks_passed": passed,
        "checks_total": total,
        "behavioral": behavioral,
        "regression": regression,
    }


def _stage_identity(stage: Mapping[str, Any]) -> str | None:
    for key in ("outcome", "grade"):
        source = stage.get(key)
        value = source.get("stage_identity") if isinstance(source, Mapping) else None
        if isinstance(value, str) and value.strip():
            return value
    return None


def _visible_status(stage: Mapping[str, Any]) -> str | None:
    grade = stage.get("grade")
    visible = grade.get("visible_check") if isinstance(grade, Mapping) else None
    status = visible.get("status") if isinstance(visible, Mapping) else None
    return status if status in ("passed", "failed") else None


def _false_pass(visible: str | None, correctness: str) -> bool | None:
    """Visible suite green while hidden behavior or regression checks are red."""
    if visible is None or correctness not in ("passed", "failed"):
        return None
    return visible == "passed" and correctness == "failed"


def correctness_text(detail: Mapping[str, Any]) -> str:
    """Render one stage correctness headline, including check counts when known."""
    head = {"passed": "Passed", "failed": "Failed"}.get(
        str(detail.get("status")), "Not observed"
    )
    parts: list[str] = []
    split_counts = False
    for kind in CHECK_KINDS:
        component = detail.get(kind)
        if not isinstance(component, Mapping):
            continue
        state = component.get("status")
        counts = (
            f" {component['passed']}/{component['total']}"
            if component.get("passed") is not None
            and component.get("total") is not None
            else ""
        )
        if state in ("passed", "failed"):
            parts.append(f"{kind} {state}{counts}")
            split_counts = split_counts or bool(counts)
        elif state == "not-attributed":
            parts.append(f"{kind} not attributed")
        elif state == "not-declared":
            parts.append(f"no {kind} checks declared")
    if not split_counts:
        passed, total = detail.get("checks_passed"), detail.get("checks_total")
        if passed is not None and total is not None:
            parts.append(f"checks passed {passed}/{total}")
        elif total is not None:
            parts.append(f"{total} checks")
    return " · ".join([head, *parts])


def _complete_expected_stage_coverage(
    bundle: BenchmarkBundle, stages: Sequence[Mapping[str, Any]]
) -> bool:
    required, _ = _required_stage_count(bundle, stages)
    if not stages or len(stages) != required:
        return False
    lifecycle_complete = _pick(bundle.outcome, "lifecycle_complete")
    if lifecycle_complete is _MISSING:
        lifecycle_complete = _pick(bundle.grade, "lifecycle_complete")
    return lifecycle_complete is _MISSING or lifecycle_complete is True


def _all_stage_withheld_reason(
    bundle: BenchmarkBundle, stages: Sequence[Mapping[str, Any]]
) -> str:
    if not _complete_expected_stage_coverage(bundle, stages):
        return "All-stage aggregate withheld: lifecycle incomplete. Overall withheld."
    return "All-stage aggregate withheld: comparable evidence is unavailable. Overall withheld."


def _observed_initial_stage_score(
    bundle: BenchmarkBundle, summary: _DisplayScoreSummary
) -> _StageDisplayScore | None:
    if _lifecycle_state(bundle, _stages(bundle)) != "Initial-only":
        return None
    if len(summary.stages) != 1 or summary.stages[0].stage_id != "initial":
        return None
    return summary.stages[0]


def _rating_state(value: object) -> tuple[str, Decimal | None]:
    """Classify one recorded judge rating: absent, valid (1.0–5.0 in tenths) or invalid."""
    if value is _MISSING or value is None:
        return "absent", None
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        return "invalid", None
    try:
        rating = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return "invalid", None
    if (
        not rating.is_finite()
        or not Decimal(1) <= rating <= Decimal(5)
        or rating * 10 != (rating * 10).to_integral_value()
    ):
        return "invalid", None
    return "valid", rating


def _rating_decimal(value: object) -> Decimal | None:
    return _rating_state(value)[1]


def _format_rating_mean(value: Decimal | None) -> str:
    """Format a derived 1–5 mean; means are not restricted to tenths."""
    if value is None:
        return "Not assessed"
    rounded = value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    rendered = format(rounded, "f").rstrip("0").rstrip(".")
    if "." not in rendered:
        rendered += ".0"
    return f"{rendered} / 5"


def _format_rating(value: object) -> str:
    state, rating = _rating_state(value)
    if state == "invalid":
        return "Invalid rating"
    return _format_rating_mean(rating)


def _judge_stage_score(
    dimensions: Mapping[str, Any],
    excluded: frozenset[str] = frozenset(),
    weights: Mapping[str, Decimal] | None = None,
) -> tuple[Decimal | None, int, int, int]:
    """Return (mean, rated, total, invalid); any invalid rating invalidates J.

    Every rated dimension counts, equally unless ``weights`` is given; abstained
    (null) dimensions are excluded, never treated as zero.
    """
    rated: dict[str, Decimal] = {}
    total = 0
    invalid = 0
    for name, item in dimensions.items():
        if name in excluded or not isinstance(item, Mapping):
            continue
        total += 1
        state, rating = _rating_state(_pick(item, "level", "rating"))
        if state == "invalid":
            invalid += 1
        elif rating is not None:
            rated[str(name)] = rating
    if invalid or not rated:
        return None, len(rated), total, invalid
    return _weighted_mean(rated, weights), len(rated), total, 0


def _weighted_mean(
    ratings: Mapping[str, Decimal], weights: Mapping[str, Decimal] | None
) -> Decimal:
    if weights is None:
        return sum(ratings.values(), Decimal(0)) / Decimal(len(ratings))
    return sum(
        (weights[name] * rating for name, rating in ratings.items()), Decimal(0)
    ) / sum((weights[name] for name in ratings), Decimal(0))


_JudgeRecords = Sequence[tuple[str, object, Mapping[str, Any], object, object, object]]


def run_scoring_version(records: _JudgeRecords) -> str:
    """Formulas this build applies to one run.

    v0.3 unless a reviewed stage lacks scope_discipline: such a v0.1 review
    cannot carry the v0.3 weights and keeps the equal-weight formulas.
    """
    if all("scope_discipline" in dimensions for _, _, dimensions, _, _, _ in records):
        return CURRENT_SCORING_VERSION
    return "0.1"


def _judge_rules(
    records: _JudgeRecords,
) -> tuple[frozenset[str], Mapping[str, Decimal] | None]:
    """(dimensions left out of J, weights or None for equal weight) of one run."""
    excluded = _historical_excluded_dimensions(records)
    if run_scoring_version(records) != CURRENT_SCORING_VERSION:
        return excluded, None
    unweighted = {
        str(name)
        for _, _, dimensions, _, _, _ in records
        for name in dimensions
        if name not in JUDGE_WEIGHTS
    }
    return excluded | unweighted, JUDGE_WEIGHTS


def _historical_excluded_dimensions(
    records: Sequence[tuple[str, object, Mapping[str, Any], object, object, object]],
) -> frozenset[str]:
    """Dimensions left out of every stage mean of one run.

    Historical rule: v2 receipts added flexibility to the initial stage only,
    while v1 later stages carry five dimensions. When the judged stages of one
    run disagree on carrying flexibility, it is excluded for every stage of that
    run so stage means stay comparable (the previous behaviour). Otherwise (all
    v3 runs, single-stage runs) every rated dimension counts.
    """
    carries = {
        isinstance(dimensions.get("flexibility"), Mapping)
        for _, _, dimensions, _, _, _ in records
    }
    return frozenset({"flexibility"}) if len(carries) > 1 else frozenset()


def _judge_stage_score_map(
    records: Sequence[tuple[str, object, Mapping[str, Any], object, object, object]],
) -> dict[str, tuple[Decimal | None, int, int, int]]:
    excluded, weights = _judge_rules(records)
    return {
        stage_id: _judge_stage_score(dimensions, excluded, weights)
        for stage_id, _, dimensions, _, _, _ in records
    }


def _judge_stage_dimension_map(
    records: Sequence[tuple[str, object, Mapping[str, Any], object, object, object]],
) -> dict[str, frozenset[str]]:
    """Rated dimension names per stage, under the same run-wide exclusion."""
    excluded, _ = _judge_rules(records)
    return {
        stage_id: frozenset(
            str(name)
            for name, item in dimensions.items()
            if name not in excluded
            and isinstance(item, Mapping)
            and _rating_decimal(_pick(item, "level", "rating")) is not None
        )
        for stage_id, _, dimensions, _, _, _ in records
    }


def _ordered_dimension_names(names: Iterable[object]) -> list[str]:
    """Canonical rubric order first, then any other retained names sorted."""
    present = {str(name) for name in names}
    preferred = [name for name in JUDGE_DIMENSION_ORDER if name in present]
    return preferred + sorted(present - set(preferred))


def _judge_stage_levels(
    dimensions: Mapping[str, Any],
) -> tuple[tuple[str, Decimal | None], ...]:
    """Per-dimension levels in rubric order; abstained or invalid levels are None."""
    return tuple(
        (name, _rating_decimal(_pick(dimensions[name], "level", "rating")))
        for name in _ordered_dimension_names(
            name for name, item in dimensions.items() if isinstance(item, Mapping)
        )
    )


def _judge_stage_integrity(judge: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """Stage-local integrity assessments (v3 receipts); absent when not recorded."""
    raw = judge.get("stages")
    result: dict[str, Mapping[str, Any]] = {}
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, Mapping):
            continue
        stage_id = _pick(item, "stage_id", "stage", "id")
        integrity = item.get("integrity")
        evaluation = item.get("evaluation")
        if integrity is None and isinstance(evaluation, Mapping):
            integrity = evaluation.get("integrity")
        if (
            stage_id is not _MISSING
            and isinstance(integrity, Mapping)
            and integrity.get("concern") in JUDGE_INTEGRITY_CONCERNS
        ):
            result[str(stage_id)] = integrity
    return result


def _mean_decimal(values: Sequence[Decimal | None]) -> Decimal | None:
    if not values or any(value is None for value in values):
        return None
    return sum((value for value in values if value is not None), Decimal(0)) / Decimal(
        len(values)
    )


# Per stage, the (dimensions, integrity concern) of each compatible judge sample.
JudgeSamples = Mapping[str, Sequence[tuple[Mapping[str, Any], str | None]]]


def _average_judge_samples(
    samples: Sequence[tuple[Mapping[str, Any], str | None]],
    excluded: frozenset[str],
    weights: Mapping[str, Decimal] | None = None,
) -> tuple[
    tuple[Decimal | None, int, int, int],
    frozenset[str],
    tuple[tuple[str, Decimal | None], ...],
    str | None,
]:
    """Average each dimension over the samples that rated it, then score as usual.

    An abstained dimension in one sample is left out of that dimension's mean,
    never counted as zero. J is the (weighted) mean of the rated dimension means.
    The integrity concern is the most severe any sample recorded.
    """
    ratings: dict[str, list[Decimal]] = {}
    for dimensions, _ in samples:
        for name, item in dimensions.items():
            if not isinstance(item, Mapping):
                continue
            rating = _rating_decimal(_pick(item, "level", "rating"))
            ratings.setdefault(str(name), [])
            if rating is not None:
                ratings[str(name)].append(rating)
    means = {
        name: sum(values, Decimal(0)) / Decimal(len(values))
        for name, values in ratings.items()
        if values
    }
    scored = {
        name: mean
        for name, mean in means.items()
        if name not in excluded and (weights is None or name in weights)
    }
    total = sum(name not in excluded for name in ratings)
    judge = _weighted_mean(scored, weights) if scored else None
    levels = tuple(
        (name, means.get(name)) for name in _ordered_dimension_names(ratings)
    )
    concerns = [
        concern for _, concern in samples if concern in JUDGE_INTEGRITY_CONCERNS
    ]
    integrity = max(concerns, key=JUDGE_INTEGRITY_CONCERNS.index) if concerns else None
    return (judge, len(scored), total, 0), frozenset(scored), levels, integrity


def normalize_judge_score(
    value: Decimal | None, *, historical_scale: bool = False
) -> Decimal | None:
    """Map the native 1–5 judge scale onto 0–100: (J − 1) × 25 (1→0, 3→50, 5→100).

    ``historical_scale`` reproduces the J × 20 mapping stored by display
    projections registered before this change, so they stay verifiable.
    """
    if value is None:
        return None
    if historical_scale:
        return value * Decimal(20)
    return (value - Decimal(1)) * Decimal(25)


def _combine_display_scores(
    deterministic: Decimal | None,
    judge: Decimal | None,
    *,
    historical_scale: bool = False,
    version: str | None = None,
) -> Decimal | None:
    """F from D and J: J100 − 0.1 × (100 − D) in v0.4, 80/20 in v0.3, the mean before."""
    normalized_judge = normalize_judge_score(judge, historical_scale=historical_scale)
    if deterministic is None or normalized_judge is None:
        return None
    if version == CURRENT_SCORING_VERSION:
        penalty = ANALYZER_PENALTY_SHARE * (Decimal(100) - deterministic)
        return max(Decimal(0), normalized_judge - penalty)
    if version == BLENDED_SCORING_VERSION:
        return (
            BLENDED_JUDGE_SHARE * normalized_judge
            + (Decimal(1) - BLENDED_JUDGE_SHARE) * deterministic
        )
    return (deterministic + normalized_judge) / Decimal(2)


def current_scale_scores(
    deterministic: object, judge: object, final: object
) -> tuple[float | None, float | None]:
    """Re-express a stored (J100, F) pair on the current judge scale for display.

    Historical projections stored J × 20; charts and means must not mix scales.
    F stays withheld when it was withheld.
    """
    rating = _bounded_score(judge)  # stored means are not restricted to tenths
    measured = _bounded_score(deterministic)
    rescaled = _combine_display_scores(measured, rating) if final is not None else None
    return _summary_number(normalize_judge_score(rating)), _summary_number(rescaled)


def judge_dimensions_label(dimensions: Mapping[str, object]) -> str:
    """One-line per-dimension levels in rubric order, e.g. ``Readability 4 · …``.

    Sample means show at most two decimals; recorded tenths are unchanged.
    """
    parts = []
    for name in _ordered_dimension_names(dimensions):
        level = _bounded_score(dimensions[name])
        label = name.replace("_", " ").capitalize()
        if level is None:
            parts.append(f"{label} not assessed")
        else:
            shown = level.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
            parts.append(f"{label} {format(shown.normalize(), 'f')}")
    return " · ".join(parts)


def _bounded_score(value: object) -> Decimal | None:
    if value is _MISSING or value is None or isinstance(value, bool):
        return None
    if not isinstance(value, (int, float, Decimal)):
        return None
    try:
        score = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    if not score.is_finite() or not Decimal(0) <= score <= Decimal(100):
        return None
    return score


def _stage_language_receipt(stage: Mapping[str, Any]) -> dict[str, Any] | None:
    outcome = stage.get("outcome")
    if not isinstance(outcome, Mapping):
        return None
    receipt = outcome.get("language_metrics")
    if not isinstance(receipt, dict) or not receipt:
        return None
    return receipt


def _stage_language_grade(
    stage: Mapping[str, Any],
    version: str | None = None,
    previous: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    receipt = _stage_language_receipt(stage)
    if receipt is None:
        return None
    if version != CURRENT_SCORING_VERSION:
        return grade_receipt(receipt)
    outcome = stage["outcome"]
    return grade_receipt_v2(receipt, outcome.get("reference_size"), previous)


def _stage_final_reason(
    correctness: str, structural: Decimal | None, judge: Decimal | None, invalid: int
) -> str | None:
    if correctness == "failed":
        return "correctness-failed"
    if correctness == "missing":
        return "correctness-missing"
    if structural is None:
        return "structural-missing"
    if invalid:
        return "judge-invalid"
    if judge is None:
        return "judge-missing"
    return None


def _optional_sum(values: Sequence[int | None]) -> int | None:
    if not values or any(value is None for value in values):
        return None
    return sum(value for value in values if value is not None)


def _display_score_summary(
    bundle: BenchmarkBundle,
    records: Sequence[tuple[str, object, Mapping[str, Any], object, object, object]],
    judge_samples: JudgeSamples | None = None,
) -> _DisplayScoreSummary:
    stages = _stages(bundle)
    score_map = _judge_stage_score_map(records)
    dimension_names = _judge_stage_dimension_map(records)
    levels = {
        stage_id: _judge_stage_levels(dimensions)
        for stage_id, _, dimensions, _, _, _ in records
    }
    integrity: dict[str, str | None] = {
        stage_id: str(item["concern"])
        for stage_id, item in _judge_stage_integrity(bundle.judge or {}).items()
    }
    sample_counts: dict[str, int] = {}
    excluded, weights = _judge_rules(records)
    version = run_scoring_version(records)
    for stage_id, samples in (judge_samples or {}).items():
        # Only a judged stage with repeat samples changes; one sample is today's.
        if len(samples) < 2 or stage_id not in score_map:
            continue
        (
            score_map[stage_id],
            dimension_names[stage_id],
            levels[stage_id],
            integrity[stage_id],
        ) = _average_judge_samples(samples, excluded, weights)
        sample_counts[stage_id] = len(samples)
    display_stages: list[_StageDisplayScore] = []
    structural_profiles: set[str] = set()
    prior_tests: frozenset[str] = frozenset()
    prior_receipt: dict[str, Any] | None = None
    for stage in stages:
        stage_id = str(stage.get("stage_id"))
        grade = _stage_language_grade(stage, version, prior_receipt)
        prior_receipt = _stage_language_receipt(stage) or prior_receipt
        if grade is not None:
            structural_profiles.add(
                json.dumps(grade["comparison_profile"], sort_keys=True)
            )
        structural = _bounded_score(grade.get("overall")) if grade else None
        structural_grade = (
            grade.get("grade")
            if grade and isinstance(grade.get("grade"), str)
            else None
        )
        judge, rated, total, invalid = score_map.get(stage_id, (None, 0, 0, 0))
        correctness = _correctness_kind(stage)
        detail = _stage_correctness(stage, prior_tests)
        prior_tests = prior_tests | frozenset(_expected_tests(stage))
        # D is a diagnostic for every decided stage; a failed gate no longer
        # replaces it with a zero penalty. F stays ineligible on failure.
        deterministic = structural if correctness != "missing" else None
        reason = _stage_final_reason(correctness, structural, judge, invalid)
        final = (
            _combine_display_scores(deterministic, judge, version=version)
            if reason is None
            else None
        )
        visible = _visible_status(stage)
        display_stages.append(
            _StageDisplayScore(
                stage_id=stage_id,
                stage_identity=_stage_identity(stage),
                correctness=correctness,
                correctness_detail=detail,
                structural=structural,
                structural_grade=structural_grade,
                deterministic=deterministic,
                judge=judge,
                judge_rated=rated,
                judge_total=total,
                judge_invalid=bool(invalid),
                judge_dimension_names=dimension_names.get(stage_id, frozenset()),
                judge_levels=levels.get(stage_id, ()),
                judge_integrity=integrity.get(stage_id),
                final=final,
                final_reason=reason,
                judge_samples=sample_counts.get(stage_id, 1),
                visible=visible,
                false_pass=_false_pass(visible, correctness),
            )
        )

    complete_coverage = _complete_expected_stage_coverage(bundle, stages)
    structural_comparable = len(structural_profiles) <= 1
    structural_overall = (
        _mean_decimal([stage.structural for stage in display_stages])
        if complete_coverage and structural_comparable
        else None
    )
    deterministic_overall = (
        _mean_decimal([stage.deterministic for stage in display_stages])
        if complete_coverage and structural_comparable
        else None
    )
    rated_sets = {
        stage.judge_dimension_names
        for stage in display_stages
        if stage.judge is not None and stage.judge_rated
    }
    judge_complete = (
        complete_coverage
        and len(rated_sets) == 1
        and all(
            stage.judge is not None and stage.judge_rated for stage in display_stages
        )
    )
    judge_overall = (
        _mean_decimal([stage.judge for stage in display_stages])
        if judge_complete
        else None
    )
    final_overall = (
        _mean_decimal([stage.final for stage in display_stages])
        if judge_complete and structural_comparable
        else None
    )
    any_failed = any(stage.correctness == "failed" for stage in display_stages)
    final_reason: str | None = None
    if final_overall is None:
        if any_failed:
            final_reason = "correctness-failed"
        elif not complete_coverage:
            final_reason = "lifecycle-incomplete"
        else:
            final_reason = next(
                (
                    stage.final_reason
                    for stage in display_stages
                    if stage.final_reason is not None
                ),
                "incomparable",
            )
    stages_passed = sum(stage.correctness == "passed" for stage in display_stages)
    if not display_stages:
        lifecycle_status = "missing"
    elif any_failed:
        lifecycle_status = "failed"
    elif complete_coverage and stages_passed == len(display_stages):
        lifecycle_status = "passed"
    else:
        lifecycle_status = "incomplete"
    details = [stage.correctness_detail for stage in display_stages]
    return _DisplayScoreSummary(
        stages=tuple(display_stages),
        scoring_version=version,
        complete_coverage=complete_coverage,
        correctness={
            "status": lifecycle_status,
            "stages_passed": stages_passed,
            "stages_total": max(
                _required_stage_count(bundle, stages)[0], len(display_stages)
            ),
            "checks_passed": _optional_sum([d["checks_passed"] for d in details]),
            "checks_total": _optional_sum([d["checks_total"] for d in details]),
        },
        structural_overall=structural_overall,
        deterministic_overall=deterministic_overall,
        judge_overall=judge_overall,
        final_overall=final_overall,
        final_reason=final_reason,
    )


def _summary_decimal(
    value: object, *, label: str, minimum: Decimal, maximum: Decimal
) -> Decimal | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise TypeError(f"invalid display score summary {label}")
    try:
        parsed = Decimal(str(value))
    except (InvalidOperation, ValueError):
        raise ValueError(f"invalid display score summary {label}") from None
    if not parsed.is_finite() or parsed < minimum or parsed > maximum:
        raise ValueError(f"invalid display score summary {label}")
    return parsed


def _summary_number(value: Decimal | None) -> float | None:
    if value is None:
        return None
    return float(value)


def _summary_values_close(left: Decimal, right: Decimal) -> bool:
    return abs(left - right) <= Decimal("0.000001")


def validated_score_components(
    value: Mapping[str, Any], *, historical_scale: bool = False
) -> tuple[Decimal | None, Decimal | None, Decimal | None, Decimal | None]:
    """Validate D (0–100), J (1–5), J100 and F (0–100) consistency.

    J100 is (J − 1) × 25; ``historical_scale`` checks the J × 20 of v1/v2 records.
    """
    deterministic = _summary_decimal(
        value.get("deterministic_100"),
        label="deterministic_100",
        minimum=Decimal(0),
        maximum=Decimal(100),
    )
    judge = _summary_decimal(
        value.get("judge_5"),
        label="judge_5",
        minimum=Decimal(1),
        maximum=Decimal(5),
    )
    judge_normalized = _summary_decimal(
        value.get("judge_100"),
        label="judge_100",
        minimum=Decimal(0),
        maximum=Decimal(100),
    )
    final = _summary_decimal(
        value.get("final_100"),
        label="final_100",
        minimum=Decimal(0),
        maximum=Decimal(100),
    )
    if (judge is None) != (judge_normalized is None):
        raise ValueError("display score summary judge scales disagree")
    if judge is not None:
        expected_judge_normalized = normalize_judge_score(
            judge, historical_scale=historical_scale
        )
        if (
            expected_judge_normalized is None
            or judge_normalized is None
            or not _summary_values_close(expected_judge_normalized, judge_normalized)
        ):
            raise ValueError("display score summary judge normalization is invalid")
    if final is not None and (deterministic is None or judge is None):
        raise ValueError("display score summary final requires both components")
    return deterministic, judge, judge_normalized, final


def final_matches_components(
    deterministic: Decimal | None,
    judge: Decimal | None,
    final: Decimal,
    *,
    historical_scale: bool = False,
    version: str | None = None,
) -> bool:
    expected = _combine_display_scores(
        deterministic, judge, historical_scale=historical_scale, version=version
    )
    return expected is not None and _summary_values_close(expected, final)


def _validated_failed_stage_ids(value: Mapping[str, Any], state: str) -> list[str]:
    failed_stage_ids = value.get("failed_stage_ids")
    if not isinstance(failed_stage_ids, list) or len(failed_stage_ids) > 256:
        raise ValueError("invalid display score summary failed stages")
    if any(
        not isinstance(stage_id, str)
        or not stage_id.strip()
        or len(stage_id) > 128
        or any(ord(character) < 32 for character in stage_id)
        for stage_id in failed_stage_ids
    ):
        raise ValueError("invalid display score summary failed stages")
    if state == "failed-gate" and not failed_stage_ids:
        raise ValueError("failed display score summary has no failed stage")
    if state != "failed-gate" and failed_stage_ids:
        raise ValueError("non-failed display score summary lists failed stages")
    return list(failed_stage_ids)


def _validated_state(value: Mapping[str, Any]) -> str:
    state = value.get("state")
    if not isinstance(state, str) or state not in _DISPLAY_SCORE_STATES:
        raise ValueError("invalid display score summary state")
    return state


def _validate_legacy_display_score_summary(value: Mapping[str, Any]) -> dict[str, Any]:
    """Legacy v1 projections kept failed-stage zero penalties; read them unchanged."""
    if set(value) != _LEGACY_DISPLAY_SCORE_SUMMARY_KEYS:
        raise ValueError("invalid display score summary fields")
    state = _validated_state(value)
    deterministic, judge, judge_normalized, final = validated_score_components(
        value, historical_scale=True
    )
    if state == "withheld" and final is not None:
        raise ValueError("withheld display score summary has final value")
    if (
        state == "complete"
        and final is not None
        and not final_matches_components(
            deterministic, judge, final, historical_scale=True
        )
    ):
        raise ValueError("display score summary final value is invalid")
    failed_stage_ids = _validated_failed_stage_ids(value, state)
    if state == "complete" and (
        deterministic is None or judge is None or final is None
    ):
        raise ValueError("complete display score summary is incomplete")
    return {
        "schema_version": LEGACY_DISPLAY_SCORE_SUMMARY_SCHEMA,
        "deterministic_100": _summary_number(deterministic),
        "judge_5": _summary_number(judge),
        "judge_100": _summary_number(judge_normalized),
        "final_100": _summary_number(final),
        "state": state,
        "failed_stage_ids": failed_stage_ids,
    }


def _validated_count_pair(
    passed: object, total: object, *, label: str
) -> tuple[int | None, int | None]:
    if any(
        item is not None and (type(item) is not int or not 0 <= item <= 1_000_000)
        for item in (passed, total)
    ):
        raise ValueError(f"invalid {label} counts")
    if isinstance(passed, int) and isinstance(total, int) and passed > total:
        raise ValueError(f"invalid {label} counts")
    return cast(int | None, passed), cast(int | None, total)


def validate_lifecycle_correctness(value: object) -> dict[str, Any]:
    """Validate the lifecycle correctness headline stored beside quality values."""
    if not isinstance(value, Mapping) or set(value) != {
        "status",
        "stages_passed",
        "stages_total",
        "checks_passed",
        "checks_total",
    }:
        raise ValueError("invalid correctness headline fields")
    status = value["status"]
    if status not in LIFECYCLE_CORRECTNESS_STATES:
        raise ValueError("invalid correctness headline status")
    stages_passed, stages_total = value["stages_passed"], value["stages_total"]
    if (
        type(stages_passed) is not int
        or type(stages_total) is not int
        or not 0 <= stages_passed <= stages_total <= 256
        or (status == "passed" and not 0 < stages_passed == stages_total)
    ):
        raise ValueError("invalid correctness headline stage counts")
    checks_passed, checks_total = _validated_count_pair(
        value["checks_passed"],
        value["checks_total"],
        label="correctness headline check",
    )
    return {
        "status": status,
        "stages_passed": stages_passed,
        "stages_total": stages_total,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
    }


def validate_stage_correctness(value: object) -> dict[str, Any]:
    """Validate one stage correctness headline (behavioral + regression)."""
    if not isinstance(value, Mapping) or set(value) != {
        "status",
        "checks_passed",
        "checks_total",
        *CHECK_KINDS,
    }:
        raise ValueError("invalid stage correctness fields")
    status = value["status"]
    if status not in ("passed", "failed", "missing"):
        raise ValueError("invalid stage correctness status")
    checks_passed, checks_total = _validated_count_pair(
        value["checks_passed"], value["checks_total"], label="stage correctness"
    )
    result: dict[str, Any] = {
        "status": status,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
    }
    for kind in CHECK_KINDS:
        component = value[kind]
        if (
            not isinstance(component, Mapping)
            or set(component) != {"status", "passed", "total"}
            or component["status"] not in CHECK_COMPONENT_STATES
        ):
            raise ValueError(f"invalid stage {kind} correctness")
        if status == "passed" and component["status"] in ("failed", "not-attributed"):
            raise ValueError(f"passed stage has failing {kind} correctness")
        passed, total = _validated_count_pair(
            component["passed"], component["total"], label=f"stage {kind}"
        )
        result[kind] = {"status": component["status"], "passed": passed, "total": total}
    return result


def validate_display_score_summary(value: object) -> dict[str, Any]:
    """Validate the optional immutable score projection stored by the browser registry."""
    if (
        isinstance(value, Mapping)
        and value.get("schema_version") == LEGACY_DISPLAY_SCORE_SUMMARY_SCHEMA
    ):
        return _validate_legacy_display_score_summary(value)
    if not isinstance(value, Mapping) or set(value) - {"scoring_version"} != (
        _DISPLAY_SCORE_SUMMARY_KEYS
    ):
        raise ValueError("invalid display score summary fields")
    version = recorded_scoring_version(value) if "scoring_version" in value else None
    schema = value.get("schema_version")
    if schema not in (
        DISPLAY_SCORE_SUMMARY_SCHEMA,
        HISTORICAL_DISPLAY_SCORE_SUMMARY_SCHEMA,
    ):
        raise ValueError("unsupported display score summary schema")
    historical = schema == HISTORICAL_DISPLAY_SCORE_SUMMARY_SCHEMA
    state = _validated_state(value)
    deterministic, judge, judge_normalized, final = validated_score_components(
        value, historical_scale=historical
    )
    failed_stage_ids = _validated_failed_stage_ids(value, state)
    correctness = validate_lifecycle_correctness(value.get("correctness"))
    reason = value.get("final_reason")
    if reason is not None and reason not in FINAL_WITHHELD_REASONS:
        raise ValueError("invalid display score summary final reason")
    if (final is None) == (reason is None):
        raise ValueError("display score summary final reason mismatch")
    if state == "complete" and (
        final is None
        or correctness["status"] != "passed"
        or not final_matches_components(
            deterministic, judge, final, historical_scale=historical, version=version
        )
    ):
        raise ValueError("complete display score summary is invalid")
    if state != "complete" and final is not None:
        raise ValueError("quality composite requires a complete passing summary")
    if state == "failed-gate" and (
        reason != "correctness-failed" or correctness["status"] != "failed"
    ):
        raise ValueError("failed display score summary must withhold the composite")
    if state == "withheld" and correctness["status"] == "failed":
        raise ValueError("failed correctness must use the failed-gate state")
    return {
        "schema_version": schema,
        "correctness": correctness,
        "deterministic_100": _summary_number(deterministic),
        "judge_5": _summary_number(judge),
        "judge_100": _summary_number(judge_normalized),
        "final_100": _summary_number(final),
        "final_reason": reason,
        **({"scoring_version": version} if version is not None else {}),
        "state": state,
        "failed_stage_ids": failed_stage_ids,
    }


def _summary_state(summary: _DisplayScoreSummary, final: Decimal | None) -> str:
    if any(stage.correctness == "failed" for stage in summary.stages):
        return "failed-gate"
    return "complete" if final is not None else "withheld"


def _version_field(version: str) -> dict[str, str]:
    """Current rows record their version; earlier rows are recognised without one."""
    return {"scoring_version": version} if version == CURRENT_SCORING_VERSION else {}


def display_score_summary(bundle: BenchmarkBundle) -> dict[str, Any]:
    """Serialize the correctness-first report derivation for microbenchmark display."""
    summary = _display_score_summary(bundle, _judge_stage_records(bundle.judge or {}))
    return validate_display_score_summary(
        {
            "schema_version": DISPLAY_SCORE_SUMMARY_SCHEMA,
            "correctness": dict(summary.correctness),
            "deterministic_100": _summary_number(summary.deterministic_overall),
            "judge_5": _summary_number(summary.judge_overall),
            "judge_100": _summary_number(normalize_judge_score(summary.judge_overall)),
            "final_100": _summary_number(summary.final_overall),
            "final_reason": summary.final_reason,
            **_version_field(summary.scoring_version),
            "state": _summary_state(summary, summary.final_overall),
            "failed_stage_ids": [
                stage.stage_id
                for stage in summary.stages
                if stage.correctness == "failed"
            ],
        }
    )


def display_observed_stage_scores(
    bundle: BenchmarkBundle, judge_samples: JudgeSamples | None = None
) -> dict[str, Any]:
    """Expose the stage-local values used by current report score cards.

    ``display_score_summary`` intentionally serializes only a comparable lifecycle
    aggregate.  Initial-only reports still render their observed stage locally, so
    the browser needs that same derivation without parsing retained HTML.
    ``judge_samples`` averages compatible repeat judge samples per stage; a stage
    then also carries ``judge_samples`` (only when more than one was averaged).
    """

    stages = _stages(bundle)
    summary = _display_score_summary(
        bundle, _judge_stage_records(bundle.judge or {}), judge_samples
    )
    observed_stage = _observed_initial_stage_score(bundle, summary)
    # Diagnostic only: derived from retained receipts, never an input to a score.
    erosion = {
        str(stage.get("stage_id")): entry
        for stage, entry in zip(
            stages,
            erosion_series([_stage_language_receipt(stage) for stage in stages]),
            strict=True,
        )
    }
    lifecycle_state = _lifecycle_state(bundle, stages)
    if observed_stage is None:
        deterministic = summary.deterministic_overall
        judge = summary.judge_overall
        final = summary.final_overall
        final_reason = summary.final_reason
        structural = summary.structural_overall
        scope = "lifecycle-aggregate"
    else:
        deterministic = observed_stage.deterministic
        judge = observed_stage.judge
        final = observed_stage.final
        final_reason = observed_stage.final_reason
        structural = observed_stage.structural
        scope = "initial-stage"

    return {
        "schema_version": OBSERVED_STAGE_SCORE_SCHEMA,
        "scope": scope,
        "lifecycle_state": lifecycle_state,
        "lifecycle_complete": lifecycle_state == "Full lifecycle",
        "expected_stage_count": _required_stage_count(bundle, stages)[0],
        "complete_coverage": summary.complete_coverage,
        "correctness": dict(summary.correctness),
        "structural_100": _summary_number(structural),
        "deterministic_100": _summary_number(deterministic),
        "judge_5": _summary_number(judge),
        "judge_100": _summary_number(normalize_judge_score(judge)),
        "final_100": _summary_number(final),
        "final_reason": final_reason,
        **_version_field(summary.scoring_version),
        "state": _summary_state(summary, final),
        "failed_stage_ids": [
            stage.stage_id for stage in summary.stages if stage.correctness == "failed"
        ],
        "stages": [
            {
                "stage_id": stage.stage_id,
                "stage_identity": stage.stage_identity,
                "correctness": stage.correctness,
                "correctness_detail": dict(stage.correctness_detail),
                "structural_100": _summary_number(stage.structural),
                "structural_grade": stage.structural_grade,
                "deterministic_100": _summary_number(stage.deterministic),
                "judge_5": _summary_number(stage.judge),
                "judge_100": _summary_number(normalize_judge_score(stage.judge)),
                "judge_rated": stage.judge_rated,
                "judge_total": stage.judge_total,
                "judge_invalid": stage.judge_invalid,
                "judge_dimension_names": sorted(stage.judge_dimension_names),
                "judge_dimensions": {
                    name: _summary_number(level) for name, level in stage.judge_levels
                },
                "judge_integrity": stage.judge_integrity,
                "final_100": _summary_number(stage.final),
                "final_reason": stage.final_reason,
                **_version_field(summary.scoring_version),
                **(
                    {"judge_samples": stage.judge_samples}
                    if stage.judge_samples > 1
                    else {}
                ),
                # Report-only; present only when a visible record was retained.
                **({"visible": stage.visible} if stage.visible is not None else {}),
                "erosion_share": erosion[stage.stage_id],
            }
            for stage in summary.stages
        ],
    }


def _judge_stage_records(
    judge: Mapping[str, Any],
) -> list[tuple[str, object, Mapping[str, Any], object, object, object]]:
    raw = judge.get("stages")
    if not isinstance(raw, list):
        audit = judge.get("audit")
        dimensions = judge.get("dimensions")
        if (
            judge.get("schema_version") == "private-local-judge-diagnostics-v2"
            and isinstance(audit, Mapping)
            and audit.get("stage_id") == "initial"
            and isinstance(dimensions, Mapping)
        ):
            raw = [{"stage_id": "initial", "dimensions": dimensions}]
        else:
            return []
    result: list[tuple[str, object, Mapping[str, Any], object, object, object]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        stage_id = _pick(item, "stage_id", "stage", "id")
        if stage_id is _MISSING:
            continue
        dimensions = item.get("dimensions")
        evaluation = item.get("evaluation")
        if isinstance(evaluation, Mapping):
            dimensions = evaluation.get("dimensions", dimensions)
            evaluation = evaluation.get(
                "candidate_alias", evaluation.get("id", "stage-local evaluation")
            )
        if not isinstance(dimensions, Mapping):
            continue
        if evaluation is None:
            evaluation = "own evaluation"
        result.append(
            (
                str(stage_id),
                evaluation,
                dimensions,
                item.get("reference_compatibility"),
                item.get("reference_id"),
                item.get("limitations"),
            )
        )
    return result
