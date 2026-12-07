"""Homepage results chart: the latest run per model and effort on the current tasks.

Only the three current official repository tasks enter the chart. Runs on older
task revisions (different task IDs) and superseded runs on current tasks move
to the history list; they are never merged into the chart. History keeps only
earlier runs whose every stage passed: earlier failed or unscored runs came from
buggy or non-equivalent task revisions and are not trusted (``earlier_unpassed``
names them for archiving). Correctness is the
headline (tasks whose every stage passed). The quality composite stays secondary
and is averaged only when every stage of every task has one, so the mean always
covers the same comparable stage set; a missing judge or deterministic score
withholds it rather than counting as zero. The deterministic and LLM-judge
diagnostics behind the composite are shown alongside it under the same rule,
except that they do not require correctness: they describe the submitted code
whether or not it passed.

Agent cost (API-equivalent USD) comes from each selected run's own retained
accounting, supplied by the caller. A row's cost per task is the mean over its
costed tasks; a task without cost is left out and counted, never read as zero.
The score-versus-cost plot places one point per row from the same selection, once
per metric (combined diagnostic, tasks passed, deterministic, LLM judge).
Quality plots average available stage diagnostics, with explicit partial coverage;
combined includes only stages with both diagnostics. No scores or no cost means
no point, never zero. The table's complete-only and correctness gates stay intact.
Rows of the same model share a colour; only complete points join in effort order.
"""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from codequalitybench.pilot.benchmark_report_scoring import (
    ANALYZER_PENALTY_SHARE,
    BLENDED_JUDGE_SHARE,
    BLENDED_SCORING_VERSION,
    CURRENT_SCORING_VERSION,
    FINAL_WITHHELD_REASONS,
    JUDGE_DIMENSION_ORDER,
    judge_dimensions_label,
    recorded_scoring_version,
)
from codequalitybench.pilot.repository_agent_cost import REPRICED
from codequalitybench.pilot.repository_score_projection import (
    _dedupe_attempts,
    _mean,
    false_pass_count,
    repository_rows,
)
from codequalitybench.profiles import PROFILE_EFFORTS
from codequalitybench.repository_task_drafts import (
    BOLTONS_LIFECYCLE_V4_TASK_ID,
    TINYDB_LIFECYCLE_V5_TASK_ID,
    TINYDB_LIFECYCLE_V6_TASK_ID,
    WEBSOCKETS_LIFECYCLE_V4_TASK_ID,
)

# Ordered task families. Only TinyDB's diagnostic-only v6 successor shares its
# v5 slot; selected reports retain their actual evaluator identity.
CURRENT_TASKS: tuple[tuple[str, str, str], ...] = (
    (BOLTONS_LIFECYCLE_V4_TASK_ID, "Simple", "boltons"),
    (WEBSOCKETS_LIFECYCLE_V4_TASK_ID, "Medium", "websockets"),
    (TINYDB_LIFECYCLE_V5_TASK_ID, "Hard", "tinydb"),
)
# Diagnostics shown beside the composite, both on a 0-100 scale.
_DIAGNOSTICS = ("deterministic_100", "judge_100")
# Row judge label when its tasks were judged by different models (withheld).
_MIXED_JUDGES = "different judge models"
_MIXED_VERSIONS = "different scoring versions"
# Only this reason concerns a single stage; every other reason invalidates the run.
_STAGE_REASONS = frozenset({"Correctness unavailable"})
_STATUS_LABELS = {
    "passed": "Passed",
    "failed": "Failed",
    "incomplete": "Incomplete",
    "excluded": "Not scored",
    "not-run": "Not run",
}
# Point colours cycle through CSS series classes, one per model; labels carry
# the identity.
_SERIES = 6
# 1-2-5 cost ticks, from $0.0001 to $5000.
_COST_TICKS = tuple(m * 10.0**e for e in range(-4, 4) for m in (1, 2, 5))
# Plot height (px). Point labels are placed against a conservative reference
# plot width so they avoid every marker and each other at desktop widths.
_PLOT_HEIGHT = 420
_REF_WIDTH = 760.0
_LABEL_HEIGHT = 24.0
_CHAR_WIDTH = 8.6  # 15px sans label text
_MARKER = 12.0  # half the marker's keep-out box
_GAP = 22.0
# Plot modes: row metric on a 0-100 scale. Combined leads (quality first).
PLOT_MODES: tuple[tuple[str, str, str], ...] = (
    ("combined_100", "Combined", "Combined diagnostic (0-100)"),
    ("passed", "Tasks passed", "Tasks passed (%)"),
    ("deterministic_100", "Deterministic", "Deterministic score (0-100)"),
    ("judge_100", "LLM judge", "LLM judge score (0-100)"),
)

AgentCost = Callable[[Mapping[str, Any]], Mapping[str, Any]]


def _combined(stage: Mapping[str, Any]) -> float:
    """Combined diagnostic of one stage under its own bench scoring version."""
    judge, deterministic = stage["judge_100"], stage["deterministic_100"]
    version = stage["scoring_version"]
    if version == CURRENT_SCORING_VERSION:
        return max(0.0, judge - float(ANALYZER_PENALTY_SHARE) * (100 - deterministic))
    share = float(BLENDED_JUDGE_SHARE) if version == BLENDED_SCORING_VERSION else 0.5
    return share * judge + (1 - share) * deterministic


def _run_identity(row: Mapping[str, Any]) -> object:
    return row.get("run_id") or row.get("source_digest") or row["report_id"]


def _run_recency(stages: Sequence[Mapping[str, Any]]) -> tuple[float, str]:
    """When the run was first reported; re-rendered versions do not refresh it."""
    versions = [version for stage in stages for version in stage["versions"]]
    recency = min(float(version.get("report_recency") or 0) for version in versions)
    return recency, max(str(version["report_id"]) for version in versions)


def _checks(stages: Sequence[Mapping[str, Any]]) -> tuple[int | None, int | None]:
    counts = [
        stage["checks"] if isinstance(stage.get("checks"), Mapping) else {}
        for stage in stages
    ]
    passed = [count.get("checks_passed") for count in counts]
    total = [count.get("checks_total") for count in counts]
    if None in passed or None in total:
        return None, None
    return sum(int(value) for value in passed), sum(int(value) for value in total)


def _complete_mean(values: Sequence[Any]) -> float | None:
    """Mean over a full stage set; any missing value withholds it (never zero)."""
    return _mean(values) if values and None not in values else None


def _category_label(name: str) -> str:
    return name.replace("_", " ").capitalize()


def _judge_categories(cells: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Mean 1-5 level per rubric category over every stage of every task.

    A stage the judge rated without assessing a category (for example test
    clarity when no tests changed) is left out of that category's mean, never
    counted as zero; ``assessed`` says how many of ``stages`` contributed.
    """
    stages = [stage for cell in cells for stage in cell["stages"]]
    levels: dict[str, list[float]] = defaultdict(list)
    for stage in stages:
        for name, level in stage["judge_levels"].items():
            if level is not None:
                levels[name].append(float(level))
            else:
                levels.setdefault(name, [])
    return {
        name: {
            "level": _mean(values) if values else None,
            "assessed": len(values),
            "stages": len(stages),
        }
        for name, values in levels.items()
    }


def _category_columns(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """Rubric-ordered columns; also shades each level 0-1 from the table's
    lowest to highest level, since shared 1-5 bounds leave little contrast."""
    present = {name for row in rows for name in row["judge_categories"]}
    ordered = [name for name in JUDGE_DIMENSION_ORDER if name in present]
    ordered += sorted(present - set(ordered))
    categories = [
        category
        for row in rows
        for category in row["judge_categories"].values()
        if category["level"] is not None
    ]
    if categories:
        low = min(category["level"] for category in categories)
        span = max(category["level"] for category in categories) - low
        for category in categories:
            category["shade"] = (category["level"] - low) / span if span else 1.0
    return [{"name": name, "label": _category_label(name)} for name in ordered]


def _judge_models(cells: Sequence[Mapping[str, Any]]) -> set[str | None]:
    """Judge models behind a row's judge scores; None marks an unrecorded one."""
    return {
        stage["judge_model"]
        for cell in cells
        for stage in cell["stages"]
        if stage["judge_100"] is not None
    }


def _scoring_versions(cells: Sequence[Mapping[str, Any]]) -> set[str]:
    """Bench scoring versions behind a row's judge scores."""
    return {
        stage["scoring_version"]
        for cell in cells
        for stage in cell["stages"]
        if stage["judge_100"] is not None
    }


def _withhold_judge(cells: Sequence[dict[str, Any]], reason_id: str) -> None:
    """Judge scores from different judge models or bench scoring versions
    never share one row mean."""
    reason = FINAL_WITHHELD_REASONS[reason_id]
    for cell in cells:
        if all(stage["judge_100"] is None for stage in cell["stages"]):
            continue
        cell.update(judge_100=None, quality=None, quality_reason=reason)
        for stage in cell["stages"]:
            stage.update(judge_100=None, final_100=None)


def _judge_label(judges: set[str | None]) -> str:
    """The judge group of a row's judge-derived scores; empty when it has none."""
    if not judges:
        return ""
    if len(judges) > 1:
        return _MIXED_JUDGES
    return next(iter(judges)) or "unrecorded"


def _run_cost(
    stages: Sequence[Mapping[str, Any]], agent_cost: AgentCost | None
) -> tuple[float | None, str, bool]:
    """Agent cost of one selected run, its reason if missing, and whether it was
    repriced at list; every saved version describes that run."""
    if agent_cost is None:
        return None, "Agent cost unavailable", False
    seen: set[str] = set()
    reason = ""
    for stage in stages:
        for version in stage["versions"]:
            if version["report_id"] in seen:
                continue
            seen.add(version["report_id"])
            cost = agent_cost(version)
            if cost.get("usd") is not None:
                return float(cost["usd"]), "", cost.get("basis") == REPRICED
            reason = reason or str(cost.get("reason") or "")
    return None, reason or "Agent cost unavailable", False


def _task_cell(
    task: tuple[str, str, str],
    stages: Sequence[Mapping[str, Any]] | None,
    agent_cost: AgentCost | None = None,
) -> dict[str, Any]:
    task_id, difficulty, repository = task
    cell: dict[str, Any] = {
        "task_id": task_id,
        "difficulty": difficulty,
        "repository": repository,
        "status": "not-run",
        "reason": "",
        "report_href": None,
        "report_id": None,
        "stages": [],
        "checks_passed": None,
        "checks_total": None,
        "quality": None,
        "false_pass": (0, 0),
        "quality_reason": "",
        "deterministic_100": None,
        "judge_100": None,
        "cost_usd": None,
        "cost_reason": "Not run",
        "cost_repriced": False,
    }
    if not stages:
        cell["status_label"] = _STATUS_LABELS["not-run"]
        return cell
    ordered = sorted(stages, key=lambda stage: stage["stage_id"] != "initial")
    cell["task_id"] = ordered[0]["task_id"]
    run_reason = next(
        (
            s["reason"]
            for s in ordered
            if s["reason"] and s["reason"] not in _STAGE_REASONS
        ),
        "",
    )
    outcomes = {stage.get("correctness") for stage in ordered}
    if run_reason:
        status = "excluded"
    elif "failed" in outcomes:
        status = "failed"
    elif outcomes == {"passed"}:
        status = "passed"
    else:
        status = "incomplete"
    checks_passed, checks_total = _checks(ordered)
    composites = [stage.get("final_100") for stage in ordered]
    quality = (
        _mean(composites) if status == "passed" and None not in composites else None
    )
    withheld = next(
        (
            stage.get("final_reason")
            for stage in ordered
            if stage.get("final_100") is None
        ),
        None,
    )
    cell.update(
        status=status,
        reason=run_reason,
        report_href=ordered[0].get("report_href"),
        report_id=ordered[0]["report_id"],
        stages=[
            {
                "stage_id": stage["stage_id"],
                "correctness": stage.get("correctness") or "missing",
                "checks_passed": (stage.get("checks") or {}).get("checks_passed"),
                "checks_total": (stage.get("checks") or {}).get("checks_total"),
                "final_100": stage.get("final_100"),
                "judge_dimensions": judge_dimensions_label(
                    stage.get("judge_dimensions") or {}
                ),
                "judge_levels": dict(stage.get("judge_dimensions") or {}),
                "judge_integrity": stage.get("judge_integrity"),
                "judge_samples": stage.get("judge_samples", 1),
                "judge_model": stage.get("judge_model"),
                "scoring_version": recorded_scoring_version(stage),
                "visible": stage.get("visible"),
                **{key: stage.get(key) for key in _DIAGNOSTICS},
            }
            for stage in ordered
        ],
        # An excluded run (failed/unverified execution) is not a measurement.
        **{
            key: None
            if status == "excluded"
            else _complete_mean([stage.get(key) for stage in ordered])
            for key in _DIAGNOSTICS
        },
        checks_passed=checks_passed,
        checks_total=checks_total,
        quality=quality,
        false_pass=(0, 0) if status == "excluded" else false_pass_count(ordered),
        quality_reason=""
        if quality is not None
        else FINAL_WITHHELD_REASONS.get(withheld or "", "Quality composite withheld"),
    )
    cell["status_label"] = _STATUS_LABELS[status]
    cell["cost_usd"], cell["cost_reason"], cell["cost_repriced"] = _run_cost(
        ordered, agent_cost
    )
    cell["cost_label"] = _usd(cell["cost_usd"])
    return cell


def _usd(value: float | None) -> str | None:
    if value is None:
        return None
    if value < 0.1:
        return f"${value:.3f}"
    return f"${value:,.2f}" if value < 100 else f"${value:,.0f}"


def _tick_label(value: float) -> str:
    return (
        f"${value:g}"
        if value >= 1
        else f"${value:.2f}"
        if value >= 0.01
        else f"${value:g}"
    )


def _cost_axis(costs: Sequence[float]) -> list[float]:
    """1-2-5 log ticks bracketing every cost with some breathing room."""
    low, high = min(costs) / 1.4, max(costs) * 1.4
    start = max((t for t in _COST_TICKS if t <= low), default=_COST_TICKS[0])
    end = min((t for t in _COST_TICKS if t >= high), default=_COST_TICKS[-1])
    ticks = [t for t in _COST_TICKS if start <= t <= end]
    if len(ticks) > 7:  # Keep tick labels legible: decades only, plus both ends.
        decades = {start, end} | {
            t for t in ticks if f"{t:g}".lstrip("0.").startswith("1")
        }
        ticks = sorted(decades)
    return ticks


def _effort_rank(effort: str) -> tuple[int, str]:
    if effort in PROFILE_EFFORTS:
        return PROFILE_EFFORTS.index(effort), effort
    return len(PROFILE_EFFORTS), effort


def _model_lines(points: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """One polyline per model with two or more plotted points, in effort order."""
    by_model: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for point in points:
        by_model[point["model"]].append(point)
    return [
        {
            "model": model,
            "series": group[0]["series"],
            "points": " ".join(
                f"{p['x']:.3f},{p['y']:.3f}"
                for p in sorted(group, key=lambda p: _effort_rank(p["effort"]))
            ),
        }
        for model, group in by_model.items()
        if len(group) > 1
    ]


Box = tuple[float, float, float, float]


def _overlap(a: Box, b: Box) -> float:
    width = min(a[2], b[2]) - max(a[0], b[0])
    height = min(a[3], b[3]) - max(a[1], b[1])
    return width * height if width > 0 and height > 0 else 0.0


def _place_labels(points: list[dict[str, Any]]) -> None:
    """One-line labels that avoid every marker, earlier labels and the edges.

    Candidates are tried right, left, above and below the marker, then stepped
    further up or down; the least-overlapping candidate wins when none is clear.
    """
    centres = [(p["x"] * _REF_WIDTH / 100, p["y"] * _PLOT_HEIGHT / 100) for p in points]
    blocked: list[Box] = [
        (x - _MARKER, y - _MARKER, x + _MARKER, y + _MARKER) for x, y in centres
    ]
    for point, (x, y) in sorted(
        zip(points, centres, strict=True), key=lambda item: item[1]
    ):
        width = len(point["effort_label"]) * _CHAR_WIDTH
        half = _LABEL_HEIGHT / 2
        candidates: list[tuple[str, float, Box]] = []
        for dy in (0.0, -28.0, 28.0, -56.0, 56.0):
            candidates += [
                (
                    "right",
                    dy,
                    (x + _GAP, y + dy - half, x + _GAP + width, y + dy + half),
                ),
                (
                    "left",
                    dy,
                    (x - _GAP - width, y + dy - half, x - _GAP, y + dy + half),
                ),
            ]
            if dy:
                candidates.append(
                    (
                        "centre",
                        dy,
                        (x - width / 2, y + dy - half, x + width / 2, y + dy + half),
                    )
                )

        def cost(candidate: tuple[str, float, Box]) -> float:
            box = candidate[2]
            # Labels may run into the figure padding on the right, not off the plot.
            outside = max(0.0, -box[0]) + max(0.0, box[2] - _REF_WIDTH - 40)
            outside += max(0.0, -30 - box[1]) + max(0.0, box[3] - _PLOT_HEIGHT)
            return outside * _LABEL_HEIGHT + sum(_overlap(box, b) for b in blocked)

        side, dy, box = min(candidates, key=cost)  # min keeps the earliest clear one
        point["side"], point["dy"] = side, dy
        blocked.append(box)


def cost_plot(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Each row metric (0-100) against mean agent cost per task, one point per row.

    Quality modes expose available stage means with explicit coverage, while the
    table retains complete-only aggregates. Missing metrics and costs are never
    plotted at zero. Positions are percentages; x is logarithmic and shared.
    """
    costed = [row for row in rows if row["cost_usd"] is not None]
    ticks = _cost_axis([row["cost_usd"] for row in costed]) if costed else []
    plot: dict[str, Any] = {
        "x_ticks": [],
        "y_ticks": [0, 25, 50, 75, 100],
        "height": _PLOT_HEIGHT,
        "modes": [],
    }
    if ticks:
        low = math.log10(ticks[0])
        span = math.log10(ticks[-1]) - low

        def x_of(value: float) -> float:
            return (math.log10(value) - low) / span * 100

        plot["x_ticks"] = [{"x": x_of(t), "label": _tick_label(t)} for t in ticks]
    series = {
        model: i % _SERIES
        for i, model in enumerate(dict.fromkeys(r["model"] for r in rows))
    }
    plot["legend"] = [{"model": m, "series": s} for m, s in series.items()]
    for key, label, axis in PLOT_MODES:
        points = []
        for row in rows:
            value = row["passed"] * 100 / row["total"] if key == "passed" else row[key]
            coverage = row.get("plot_metrics", {}).get(key, {})
            if coverage:
                value = coverage["value"]
            if value is None or row["cost_usd"] is None:
                continue
            point = {
                "model": row["model"],
                "effort": row["effort"],
                "effort_label": "("
                + {
                    "low": "s",
                    "medium": "m",
                    "high": "h",
                    "xhigh": "xh",
                    "max": "mx",
                }.get(row["effort"], row["effort"])
                + ")",
                "series": series[row["model"]],
                "x": x_of(row["cost_usd"]),
                "y": 100 - value,
                "value": value,
                "row": row,
                **coverage,
            }
            points.append(point)
        _place_labels(points)
        plot["modes"].append(
            {
                "key": key,
                "label": label,
                "axis": axis,
                "points": points,
                "lines": _model_lines(points),
            }
        )
    return plot


def _selected_runs(
    reports: Sequence[Mapping[str, Any]],
) -> dict[tuple[str, str, str], list[dict[str, Any]]]:
    """The latest whole run per (model, effort, current task family)."""
    current = {task[0]: task for task in CURRENT_TASKS}
    current[TINYDB_LIFECYCLE_V6_TASK_ID] = current[TINYDB_LIFECYCLE_V5_TASK_ID]
    runs: dict[tuple[str, str, str], dict[object, list[dict[str, Any]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for stage in _dedupe_attempts(reports):
        if stage["task_id"] in current:
            key = (stage["model"], stage["effort"], current[stage["task_id"]][0])
            runs[key][(stage["task_id"], _run_identity(stage))].append(stage)
    return {key: max(by_run.values(), key=_run_recency) for key, by_run in runs.items()}


def _report_ids(stages: Sequence[Mapping[str, Any]]) -> set[str]:
    return {str(v["report_id"]) for stage in stages for v in stage["versions"]}


def earlier_unpassed(reports: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Earlier repository runs (outside the chart) that failed or were not scored.

    One entry per run: its ``report_ids`` (every saved version), identity fields
    and ``reason``. A run is kept out of this list only when every stage passed
    with no exclusion reason. Charted runs are never listed, whatever their state.
    """
    charted = {
        report_id
        for stages in _selected_runs(reports).values()
        for report_id in _report_ids(stages)
    }
    runs: dict[tuple[object, ...], list[dict[str, Any]]] = defaultdict(list)
    for stage in _dedupe_attempts(reports):
        key = (stage["task_id"], stage["model"], stage["effort"], _run_identity(stage))
        runs[key].append(stage)
    earlier = []
    for (task_id, model, effort, identity), stages in runs.items():
        report_ids = _report_ids(stages)
        if report_ids & charted:
            continue
        reason = next((stage["reason"] for stage in stages if stage["reason"]), "")
        outcomes = {stage.get("correctness") for stage in stages}
        if not reason and outcomes == {"passed"}:
            continue
        earlier.append(
            {
                "task_id": task_id,
                "model": model,
                "effort": effort,
                "run_identity": str(identity),
                "report_ids": sorted(report_ids),
                "reason": f"Not scored: {reason}"
                if reason
                else "Failed"
                if "failed" in outcomes
                else "Not scored: correctness incomplete",
            }
        )
    return sorted(earlier, key=lambda run: run["report_ids"])


def results_chart(
    reports: Sequence[Mapping[str, Any]], agent_cost: AgentCost | None = None
) -> dict[str, Any]:
    """Select the latest whole run per (model, effort) on each task family.

    ``reports`` are registry report records; each may carry ``report_recency``
    (when the report was written) because the registry stores no run timestamp.
    ``agent_cost`` maps a selected report record to ``{"usd", "reason"}``.
    Returns chart rows sorted by tasks passed, then the comparable quality mean,
    the score-versus-cost ``plot`` over those rows, plus ``history``: every
    passed repository cell outside the chart.
    """
    latest: dict[tuple[str, str], dict[str, list[dict[str, Any]]]] = defaultdict(dict)
    charted: set[str] = set()
    for (model, effort, task_id), stages in _selected_runs(reports).items():
        latest[(model, effort)][task_id] = stages
        charted.update(_report_ids(stages))
    rows = []
    for (model, effort), tasks in latest.items():
        cells = [
            _task_cell(task, tasks.get(task[0]), agent_cost) for task in CURRENT_TASKS
        ]
        judges = _judge_models(cells)
        versions = _scoring_versions(cells)
        if len(judges) > 1:
            _withhold_judge(cells, "judge-models-differ")
        elif len(versions) > 1:
            _withhold_judge(cells, "scoring-versions-differ")
        costs = [cell["cost_usd"] for cell in cells if cell["cost_usd"] is not None]
        cost = _mean(costs) if costs else None
        stage_composites = [
            stage["final_100"]
            for cell in cells
            for stage in cell["stages"]
            if cell["status"] == "passed"
        ]
        stage_total = sum(len(cell["stages"]) for cell in cells)
        # Diagnostics cover every stage of every task: a not-run or excluded task,
        # or any missing stage score, withholds them.
        diagnostics = {
            key: _complete_mean(
                [stage[key] for cell in cells for stage in cell["stages"]]
            )
            if all(cell[key] is not None for cell in cells)
            else None
            for key in _DIAGNOSTICS
        }
        # Plot diagnostics expose available evidence without relaxing table gates.
        # All current tasks have initial and future stages, including unrun tasks.
        expected_stages = 2 * len(cells)
        stages = [stage for cell in cells for stage in cell["stages"]]
        plot_metrics = {}
        for metric_key in (*_DIAGNOSTICS, "combined_100"):
            values = [
                _combined(stage) if metric_key == "combined_100" else stage[metric_key]
                for stage in stages
                if (
                    all(stage[metric] is not None for metric in _DIAGNOSTICS)
                    if metric_key == "combined_100"
                    else stage[metric_key] is not None
                )
            ]
            plot_metrics[metric_key] = {
                "value": _mean(values) if values else None,
                "scored_stages": len(values),
                "expected_stages": expected_stages,
                "partial": len(values) < expected_stages,
            }
        complete = (
            all(cell["status"] == "passed" for cell in cells)
            and None not in stage_composites
            and bool(stage_composites)
        )
        rows.append(
            {
                "model": model,
                "effort": effort,
                "cells": cells,
                "plot_metrics": plot_metrics,
                "passed": sum(cell["status"] == "passed" for cell in cells),
                "total": len(cells),
                "quality": _mean(stage_composites) if complete else None,
                "combined_100": None
                if None in diagnostics.values()
                else plot_metrics["combined_100"]["value"],
                "quality_available": sum(v is not None for v in stage_composites),
                "quality_stages": stage_total,
                # Report-only: excluded runs are not measurements.
                "false_pass": false_pass_count(
                    [
                        stage
                        for cell in cells
                        if cell["status"] != "excluded"
                        for stage in cell["stages"]
                    ]
                ),
                "cost_usd": cost,
                "cost_label": _usd(cost),
                # Tasks with a known cost, out of the tasks this row ran.
                "cost_tasks": len(costs),
                "cost_ran": sum(cell["status"] != "not-run" for cell in cells),
                # Any averaged cost repriced at list from its token audit.
                "cost_repriced": any(cell["cost_repriced"] for cell in cells),
                **diagnostics,
                # Same coverage as the row's judge score, or withheld entirely.
                "judge_categories": {}
                if diagnostics["judge_100"] is None
                else _judge_categories(cells),
                # The judge model behind this row's judge scores ("unrecorded"
                # for older registrations); rows compare only within one judge.
                "judge_label": _judge_label(judges),
                # Bench scoring version behind this row's judge scores; rows
                # compare only within one version.
                "scoring_version": ""
                if not versions
                else _MIXED_VERSIONS
                if len(versions) > 1
                else next(iter(versions)),
            }
        )
    # Quality ranks rows only within one judge model and one bench scoring
    # version: other rows sort as separate groups inside each tasks-passed tier.
    rows.sort(
        key=lambda row: (
            -row["passed"],
            row["judge_label"] in ("", _MIXED_JUDGES),
            row["judge_label"],
            row["scoring_version"],
            row["quality"] is None,
            -(row["quality"] or 0),
            row["model"],
            row["effort"],
        )
    )
    untrusted = {
        report_id
        for run in earlier_unpassed(reports)
        for report_id in run["report_ids"]
    }
    history = [
        row
        for row in repository_rows(
            [report for report in reports if report["report_id"] not in untrusted]
        )
        if not row["reason"]
        and not any(item["report_id"] in charted for item in row["attempt_reports"])
    ]
    return {
        "tasks": [
            {"task_id": task_id, "difficulty": difficulty, "repository": repository}
            for task_id, difficulty, repository in CURRENT_TASKS
        ],
        "rows": rows,
        "judge_models": sorted(
            {row["judge_label"] for row in rows} - {"", _MIXED_JUDGES}
        ),
        "scoring_versions": sorted(
            {row["scoring_version"] for row in rows} - {"", _MIXED_VERSIONS}
        ),
        "judge_categories": _category_columns(rows),
        "plot": cost_plot(rows),
        "history": history,
    }


__all__ = [
    "CURRENT_TASKS",
    "PLOT_MODES",
    "cost_plot",
    "earlier_unpassed",
    "results_chart",
]
