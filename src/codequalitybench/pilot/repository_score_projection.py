"""Source-bound repository stage diagnostics for the private browser, not rankings.

Correctness is the headline for every cell. D and J stay visible diagnostics for
passing and failing attempts; the quality composite F is computed only for
passing attempts with valid evidence. Attempts of one cell (same task revision,
stage, model, effort, provider and harness) aggregate into a pass rate and mean
diagnostics with an explicit attempt count.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Any

from codequalitybench.pilot.benchmark_report_inputs import BenchmarkBundle
from codequalitybench.pilot.benchmark_report_scoring import (
    FINAL_WITHHELD_REASONS,
    JUDGE_INTEGRITY_CONCERNS,
    LEGACY_DISPLAY_SCORE_SUMMARY_SCHEMA,
    JudgeSamples,
    _rating_decimal,
    current_scale_scores,
    display_observed_stage_scores,
    final_matches_components,
    recorded_scoring_version,
    validate_display_score_summary,
    validate_stage_correctness,
    validated_score_components,
)

# v3 stores J100 = (J − 1) × 25 plus per-dimension levels and the integrity
# concern. v2 registrations stored J × 20 without dimensions; they stay
# readable unchanged and are re-expressed on the current scale for display.
SCHEMA = "repository-stage-diagnostics-v3"
HISTORICAL_SCHEMA = "repository-stage-diagnostics-v2"
# v1 registrations stored a zero-penalty D/F for failed stages. They stay
# readable unchanged; rows render that penalty as unavailable, not measured.
LEGACY_SCHEMA = "repository-stage-diagnostics-v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_SCORES = ("deterministic_100", "judge_5", "judge_100", "final_100")
_LEGACY_STAGE = {"stage_id", "correctness", "judge_rated", "judge_total", *_SCORES}
_HISTORICAL_STAGE = _LEGACY_STAGE | {
    "stage_identity",
    "checks",
    "judge_invalid",
    "final_reason",
}
_STAGE = _HISTORICAL_STAGE | {"judge_dimensions", "judge_integrity"}
# A v3 stage averaged over compatible repeat judge samples also records their
# count; a single-sample stage omits it, so its projection is unchanged.
_SAMPLED_STAGE = _STAGE | {"judge_samples"}
_MAX_JUDGE_SAMPLES = 999
_LEGACY_FIELDS = {
    "schema_version",
    "input_digests",
    "source_digest",
    "run_id",
    "repository",
    "live_status",
    "lifecycle_complete",
    "stages",
}
_FIELDS = _LEGACY_FIELDS | {"task_revision", "provider", "harness"}
# v3 summaries projected after the GPT-6.2 Astra judge switch also name the
# judge model behind their judge scores; earlier v3 summaries omit it.
_JUDGED_FIELDS = _FIELDS | {"judge_model"}


def _text(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 512
        and not any(ord(c) < 32 for c in value)
    )


def _validate_common(value: Mapping[str, Any], fields: set[str]) -> None:
    if set(value) != fields:
        raise ValueError("invalid repository summary fields")
    digests = value["input_digests"]
    if not isinstance(digests, Mapping) or not 1 <= len(digests) <= 16:
        raise ValueError("repository input digests required")
    if any(
        not _text(k) or not isinstance(v, str) or not _DIGEST.fullmatch(v)
        for k, v in digests.items()
    ):
        raise ValueError("invalid repository input digest")
    source = value["source_digest"]
    if source is not None and (
        not isinstance(source, str) or not _DIGEST.fullmatch(source)
    ):
        raise ValueError("invalid repository source digest")
    identity_fields = ("run_id", "repository", *sorted(fields - _LEGACY_FIELDS))
    if any(value[k] is not None and not _text(value[k]) for k in identity_fields):
        raise ValueError("invalid repository identity")
    if (
        value["live_status"] not in ("completed", "failed", "unavailable")
        or type(value["lifecycle_complete"]) is not bool
    ):
        raise ValueError("invalid repository outcome")
    stages = value["stages"]
    if not isinstance(stages, list) or len(stages) > 256:
        raise ValueError("invalid repository stages")


def _validate_stage_common(stage: object, keys: set[str], ids: set[str]) -> None:
    if (
        not isinstance(stage, Mapping)
        or set(stage) != keys
        or not _text(stage["stage_id"])
        or stage["stage_id"] in ids
    ):
        raise ValueError("invalid repository stage identity")
    ids.add(stage["stage_id"])
    if stage["correctness"] not in ("passed", "failed", "missing"):
        raise ValueError("invalid repository correctness")
    if (
        any(type(stage[k]) is not int for k in ("judge_rated", "judge_total"))
        or not 0 <= stage["judge_rated"] <= stage["judge_total"] <= 256
    ):
        raise ValueError("invalid repository judge coverage")
    if stage["judge_5"] is not None and stage["judge_rated"] == 0:
        raise ValueError("repository judge has no coverage")


def _validate_legacy_summary(value: Mapping[str, Any]) -> dict[str, Any]:
    _validate_common(value, _LEGACY_FIELDS)
    ids: set[str] = set()
    checked = []
    for stage in value["stages"]:
        _validate_stage_common(stage, _LEGACY_STAGE, ids)
        failed = stage["correctness"] == "failed"
        validate_display_score_summary(
            {
                "schema_version": LEGACY_DISPLAY_SCORE_SUMMARY_SCHEMA,
                **{k: stage[k] for k in _SCORES},
                "state": "failed-gate"
                if failed
                else "complete"
                if stage["final_100"] is not None
                else "withheld",
                "failed_stage_ids": [stage["stage_id"]] if failed else [],
            }
        )
        if failed and stage["final_100"] not in (None, 0):
            raise ValueError("failed repository score must not be rescued")
        checked.append(dict(stage))
    return {**value, "input_digests": dict(value["input_digests"]), "stages": checked}


def _validate_judge_detail(stage: Mapping[str, Any]) -> dict[str, float | None]:
    dimensions = stage["judge_dimensions"]
    samples = stage.get("judge_samples")
    if samples is not None and (
        type(samples) is not int or not 2 <= samples <= _MAX_JUDGE_SAMPLES
    ):
        raise ValueError("invalid repository judge sample count")
    if (
        not isinstance(dimensions, Mapping)
        or len(dimensions) > 32
        or any(not _text(name) for name in dimensions)
        or any(
            level is not None
            and (
                _mean_level(level) is None
                if samples is not None
                else _rating_decimal(level) is None
            )
            for level in dimensions.values()
        )
    ):
        raise ValueError("invalid repository judge dimensions")
    if (
        stage["judge_integrity"] is not None
        and stage["judge_integrity"] not in JUDGE_INTEGRITY_CONCERNS
    ):
        raise ValueError("invalid repository judge integrity")
    return dict(dimensions)


def _mean_level(value: object) -> Decimal | None:
    """A dimension mean over samples: 1–5, not restricted to tenths."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    level = Decimal(str(value))
    return level if level.is_finite() and 1 <= level <= 5 else None


def validate_repository_summary(value: object) -> dict[str, Any]:
    """Validate saved metadata using the existing component-score contract."""
    if isinstance(value, Mapping) and value.get("schema_version") == LEGACY_SCHEMA:
        return _validate_legacy_summary(value)
    if not isinstance(value, Mapping) or value.get("schema_version") not in (
        SCHEMA,
        HISTORICAL_SCHEMA,
    ):
        raise ValueError("invalid repository summary fields")
    historical = value["schema_version"] == HISTORICAL_SCHEMA
    _validate_common(
        value, _JUDGED_FIELDS if not historical and "judge_model" in value else _FIELDS
    )
    ids: set[str] = set()
    checked = []
    for stage in value["stages"]:
        keys = (
            _HISTORICAL_STAGE
            if historical
            else _SAMPLED_STAGE
            if isinstance(stage, Mapping) and "judge_samples" in stage
            else _STAGE
        )
        if not historical and isinstance(stage, Mapping) and "visible" in stage:
            # Report-only visible-suite status; never part of correctness.
            if stage["visible"] not in ("passed", "failed"):
                raise ValueError("invalid repository visible status")
            keys = keys | {"visible"}
        version = None
        if not historical and isinstance(stage, Mapping) and "scoring_version" in stage:
            version = recorded_scoring_version(stage)
            keys = keys | {"scoring_version"}
        _validate_stage_common(stage, keys, ids)
        if stage["stage_identity"] is not None and not _text(stage["stage_identity"]):
            raise ValueError("invalid repository stage identity")
        checks = validate_stage_correctness(stage["checks"])
        if checks["status"] != stage["correctness"]:
            raise ValueError("repository correctness checks disagree")
        deterministic, judge, _, final = validated_score_components(
            stage, historical_scale=historical
        )
        reason = stage["final_reason"]
        if type(stage["judge_invalid"]) is not bool or (
            stage["judge_invalid"] and judge is not None
        ):
            raise ValueError("invalid repository judge validity")
        if final is not None:
            if (
                reason is not None
                or stage["correctness"] != "passed"
                or not final_matches_components(
                    deterministic,
                    judge,
                    final,
                    historical_scale=historical,
                    version=version,
                )
            ):
                raise ValueError("repository quality composite is ineligible")
        elif reason not in FINAL_WITHHELD_REASONS:
            raise ValueError("withheld repository composite needs a reason")
        if stage["correctness"] == "failed" and reason != "correctness-failed":
            raise ValueError("failed repository score must not be rescued")
        detail = (
            {} if historical else {"judge_dimensions": _validate_judge_detail(stage)}
        )
        checked.append({**stage, "checks": checks, **detail})
    return {**value, "input_digests": dict(value["input_digests"]), "stages": checked}


def _first_text(*values: object) -> str | None:
    return next((str(value) for value in values if _text(value)), None)


def repository_summary(
    bundle: BenchmarkBundle, judge_samples: JudgeSamples | None = None
) -> dict[str, Any]:
    """Reuse current report stage calculations, never incomplete lifecycle totals.

    ``judge_samples`` holds compatible repeat judge samples per stage; such a
    stage averages them and records ``judge_samples``. Without them (or with a
    single sample) the projection is exactly the current report's.
    """
    observed = display_observed_stage_scores(bundle, judge_samples)
    manifest, outcome = bundle.manifest, bundle.outcome
    archive = manifest.get("source_archive", {})
    provenance = manifest.get("provenance", {})
    runtime = manifest.get("runtime", {})
    if not isinstance(archive, Mapping) or not isinstance(provenance, Mapping):
        raise TypeError("invalid repository provenance")
    runtime = runtime if isinstance(runtime, Mapping) else {}
    source = archive.get("source_digest")
    run_ids: set[str] = set()
    for link in manifest.get("source_links", []):
        content = link.get("evidence", {}).get("content")
        if (
            isinstance(content, Mapping)
            and content.get("schema_version") == "retained-run-accounting-v1"
            and content.get("task_id") == manifest.get("task_id")
            and content.get("source_digest") == source
        ):
            run_id = content.get("run_id")
            if _text(run_id):
                run_ids.add(str(run_id))
    if not run_ids and _text(manifest.get("run_id")):
        # Public run bundles bind their run identity directly in the manifest.
        run_ids.add(str(manifest["run_id"]))
    statuses = (outcome.get("status"), outcome.get("outcome"))
    execution = outcome.get("execution_outcome")
    live = "unavailable"
    if isinstance(execution, str):
        # Public runs record the model run's own terminal state here; their
        # status/verdict fields also carry correctness, which is not a live failure.
        if execution != "completed":
            live = "failed"
        elif outcome.get("model_execution") is True:
            live = "completed"
    elif any(
        status in ("failed", "interrupted", "cancelled", "timed-out")
        for status in statuses
    ):
        live = "failed"
    elif outcome.get("model_execution") is True and "completed" in statuses:
        live = "completed"
    stages = [
        {
            **{k: stage[k] for k in _STAGE - {"checks", "final_reason"}},
            "checks": stage["correctness_detail"],
            "final_reason": stage["final_reason"],
            **(
                {"judge_samples": stage["judge_samples"]}
                if "judge_samples" in stage
                else {}
            ),
            **{
                key: stage[key]
                for key in ("visible", "scoring_version")
                if key in stage
            },
        }
        for stage in observed["stages"]
    ]
    judge = bundle.judge or {}
    judged = any(stage["judge_5"] is not None for stage in stages)
    return validate_repository_summary(
        {
            "schema_version": SCHEMA,
            "input_digests": dict(bundle.input_digests),
            "source_digest": source if len(run_ids) <= 1 else None,
            "run_id": next(iter(run_ids)) if len(run_ids) == 1 else None,
            "repository": provenance.get("upstream_repository"),
            # Only an immutable task identity may merge attempts across runs.
            "task_revision": _first_text(
                manifest.get("task_digest"),
                provenance.get("task_digest"),
                provenance.get("manifest_digest"),
            ),
            "provider": _first_text(
                manifest.get("provider"),
                runtime.get("provider"),
                outcome.get("provider"),
            ),
            "harness": _first_text(
                manifest.get("harness"), runtime.get("harness"), outcome.get("harness")
            ),
            # Judge scores are comparable only under the same judge model.
            "judge_model": _first_text(judge.get("model"), judge.get("model_id"))
            if judged
            else None,
            "live_status": live,
            "lifecycle_complete": observed["lifecycle_complete"],
            "stages": stages,
        }
    )


def _coverage(row: Mapping[str, Any]) -> tuple[int, int]:
    return sum(row.get(k) is not None for k in _SCORES), row.get("judge_rated", 0)


def _attempt_row(report: Mapping[str, Any], stage: Mapping[str, Any]) -> dict[str, Any]:
    summary = report.get("repository_summary", {})
    row = {
        "task_revision": None,
        "provider": None,
        "harness": None,
        "stage_identity": None,
        "checks": None,
        "judge_invalid": False,
        "judge_dimensions": {},
        "judge_integrity": None,
        "visible": None,
        "final_reason": None,
        "judge_model": None,
        **report,
        **summary,
        **stage,
        "stage_id": stage.get("stage_id", "Unavailable"),
    }
    if (
        summary.get("schema_version") == LEGACY_SCHEMA
        and row.get("correctness") == "failed"
    ):
        # Legacy zero penalty was never a measurement of the failing code.
        row.update(deterministic_100=None, final_100=None)
    if summary.get("schema_version") != SCHEMA:
        # Earlier projections stored J × 20; means and charts use one scale.
        row["judge_100"], row["final_100"] = current_scale_scores(
            row.get("deterministic_100"), row.get("judge_5"), row.get("final_100")
        )
    if row.get("final_100") is None and row.get("final_reason") is None:
        row["final_reason"] = (
            "correctness-failed"
            if row.get("correctness") == "failed"
            else "judge-missing"
            if row.get("deterministic_100") is not None
            else "structural-missing"
        )
    return row


def _dedupe_attempts(reports: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Pick one saved report version per attempt, preferring coverage, never score."""
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for report in reports:
        if report["benchmark_kind"] != "repository":
            continue
        summary = report.get("repository_summary", {})
        identity = (
            summary.get("run_id") or summary.get("source_digest") or report["report_id"]
        )
        for stage in summary.get("stages") or [{}]:
            row = _attempt_row(report, stage)
            groups[
                (
                    report["task_id"],
                    report["model"],
                    report["effort"],
                    identity,
                    row["stage_id"],
                )
            ].append(row)
    attempts = []
    for candidates in groups.values():
        best = max(_coverage(row) for row in candidates)
        richest = [row for row in candidates if _coverage(row) == best]
        chosen = dict(min(richest, key=lambda row: row["report_id"]))
        keys = (
            *_SCORES,
            "correctness",
            "source_digest",
            "live_status",
            "judge_rated",
            "judge_model",
            "judge_total",
        )
        conflict = len({tuple(row.get(k) for k in keys) for row in richest}) > 1
        reason = ""
        if not chosen.get("source_digest"):
            reason = "Source identity unavailable"
        elif len({row.get("source_digest") for row in candidates}) > 1:
            reason = "Conflicting source identities"
        elif any(row.get("live_status") == "failed" for row in candidates):
            reason = "Live run failed or interrupted"
        elif conflict:
            reason = "Conflicting saved projections"
        elif chosen.get("live_status") != "completed":
            reason = "Model execution unavailable or not observed"
        elif chosen.get("correctness") not in ("passed", "failed"):
            reason = "Correctness unavailable"
        chosen.update(
            reason=reason,
            versions=sorted(candidates, key=lambda row: row["report_id"]),
        )
        attempts.append(chosen)
    return attempts


def _mean(values: Sequence[object]) -> float | None:
    present = [Decimal(str(value)) for value in values if value is not None]
    if not present:
        return None
    return float(sum(present, Decimal(0)) / Decimal(len(present)))


def _cell_key(row: Mapping[str, Any]) -> tuple[object, ...]:
    if row["reason"] or (
        row["task_revision"] is None and row["stage_identity"] is None
    ):
        # Without an immutable task revision or stage identity, attempts cannot
        # be proven comparable; each stays its own cell.
        return ("attempt", row["report_id"], row["stage_id"])
    return (
        "cell",
        row["task_id"],
        row["task_revision"],
        row["stage_id"],
        row["stage_identity"],
        row["model"],
        row["effort"],
        row["provider"],
        row["harness"],
    )


def _checks_sum(attempts: Sequence[Mapping[str, Any]], field: str) -> int | None:
    values = [
        row["checks"].get(field) if isinstance(row.get("checks"), Mapping) else None
        for row in attempts
    ]
    if any(value is None for value in values):
        return None
    return sum(int(value) for value in values if value is not None)


def false_pass_count(stages: Sequence[Mapping[str, Any]]) -> tuple[int, int]:
    """``(false passes, n)`` over stages with a visible-suite record.

    A false pass is a decided stage whose producer-visible suite passed as
    submitted while its hidden behavior or regression checks failed. Report
    only: it never changes correctness, the composite or eligibility.
    """
    decided = [
        stage
        for stage in stages
        if stage.get("visible") in ("passed", "failed")
        and stage.get("correctness") in ("passed", "failed")
    ]
    count = sum(
        stage["visible"] == "passed" and stage["correctness"] == "failed"
        for stage in decided
    )
    return count, len(decided)


def _aggregate(attempts: Sequence[dict[str, Any]]) -> dict[str, Any]:
    ordered = sorted(attempts, key=lambda row: row["report_id"])
    row = dict(ordered[0])
    passed = sum(item["correctness"] == "passed" for item in ordered)
    eligible = [item for item in ordered if item["correctness"] == "passed"]
    judges = {
        item["judge_model"] for item in ordered if item.get("judge_5") is not None
    }
    versions = {
        recorded_scoring_version(item)
        for item in ordered
        if item.get("judge_5") is not None
    }
    # Judge scores from different judge models or bench scoring versions never
    # share one mean.
    mixed = len(judges) > 1 or len(versions) > 1
    judge = None if mixed else _mean([item.get("judge_5") for item in ordered])
    final = None if mixed else _mean([item.get("final_100") for item in eligible])
    row.update(
        attempts=len(ordered),
        attempts_passed=passed,
        pass_rate=100 * passed / len(ordered),
        # A single excluded attempt keeps its own (possibly missing) state so the
        # exclusion reason stays truthful; decided cells aggregate.
        correctness=(
            ordered[0].get("correctness")
            if len(ordered) == 1
            else "passed"
            if passed == len(ordered)
            else "failed"
            if passed == 0
            else "mixed"
        ),
        checks_passed=_checks_sum(ordered, "checks_passed"),
        checks_total=_checks_sum(ordered, "checks_total"),
        deterministic_100=_mean([item.get("deterministic_100") for item in ordered]),
        judge_5=judge,
        judge_100=None if mixed else _mean([item.get("judge_100") for item in ordered]),
        judge_model=None if mixed else next(iter(judges), None),
        final_100=final,
        final_attempts=0
        if mixed
        else sum(item.get("final_100") is not None for item in eligible),
        final_reason=(
            "judge-models-differ" if len(judges) > 1 else "scoring-versions-differ"
        )
        if mixed
        else None
        if final is not None
        else ordered[0]["final_reason"],
        false_pass=false_pass_count(ordered),
        attempt_reports=ordered,
        versions=sorted(
            (version for item in ordered for version in item["versions"]),
            key=lambda version: version["report_id"],
        ),
    )
    if len(ordered) > 1:
        row["checks"] = None
    return row


def repository_rows(reports: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One row per comparable cell: correctness first, then diagnostic means."""
    cells: dict[tuple[object, ...], list[dict[str, Any]]] = defaultdict(list)
    for attempt in _dedupe_attempts(reports):
        cells[_cell_key(attempt)].append(attempt)
    rows = []
    for attempts in cells.values():
        row = _aggregate(attempts)
        row["label"] = row.get("repository") or row["task_title"]
        row["correctness_label"] = _correctness_label(row)
        row["final_reason_text"] = FINAL_WITHHELD_REASONS.get(
            row["final_reason"] or "", ""
        )
        row["scores"] = [
            {"name": name, "value": row.get(key), "class": css}
            for name, key, css in (
                ("Deterministic diagnostic", "deterministic_100", "deterministic"),
                ("LLM judge diagnostic", "judge_100", "judge"),
                ("Quality composite (secondary)", "final_100", "combined"),
            )
        ]
        rows.append(row)
    return sorted(
        rows,
        key=lambda row: (
            row["model"],
            row["effort"],
            row["label"],
            row["stage_id"],
            row["report_id"],
        ),
    )


def _correctness_label(row: Mapping[str, Any]) -> str:
    label = {"passed": "Passed", "failed": "Failed", "mixed": "Mixed"}.get(
        row["correctness"], "Not graded"
    )
    label += f" · {row['attempts_passed']}/{row['attempts']} attempts passed"
    if row.get("checks_total") is not None:
        label += f" · checks passed {row['checks_passed']}/{row['checks_total']}"
    return label
