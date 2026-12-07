"""Repeated-run comparison of instruction-set and harness arms.

One run per arm cannot separate a treatment's effect from run-to-run variation.
``compare_runs`` groups retained lifecycle runs into arms of replicates, scores
each run on the design score, and withholds any verdict until both arms of a
comparable pair have ``MIN_RUNS_PER_ARM`` scored runs.
"""

from __future__ import annotations

import json
import math
import statistics
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, cast

from codequalitybench.instruction_sets import treatment_arms
from codequalitybench.pilot.benchmark_report_scoring import JUDGE_WEIGHTS

MIN_RUNS_PER_ARM = 3
JUDGE_RECEIPT = "scoring/completion/judge/stage-{:03d}/reference-judge-receipt.json"


def _level(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if math.isfinite(value) and 1 <= value <= 5 else None


def _stage_score(run_dir: Path, number: int) -> float | None:
    """Design score (0-100) of one judged stage, ``None`` when not fully rated."""
    try:
        receipt = json.loads(
            (run_dir / JUDGE_RECEIPT.format(number)).read_text(encoding="utf-8")
        )
        dimensions = receipt["dimensions"]
        weighted = 0.0
        for name, weight in JUDGE_WEIGHTS.items():
            level = _level(dimensions[name]["level"])
            if level is None:
                return None
            weighted += float(weight) * level
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return (weighted / 100 - 1) * 25


def run_score(label: str, record: Mapping[str, Any]) -> dict[str, Any]:
    """Score one retained run: ``scored``, ``failed`` or ``unscored``.

    ``label`` is the run directory. A run with any stage whose hidden checks did
    not pass is ``failed``; one whose judge receipts lack a numeric level for a
    scored dimension is ``unscored``. Neither carries a score.
    """
    run_dir = Path(label).expanduser()
    stages = record["stages"]
    failed = [
        number
        for number, stage in enumerate(stages, 1)
        if stage.get("correctness_outcome") != "pass"
    ]
    result: dict[str, Any] = {"run": label, "status": "scored", "score": None}
    if failed:
        return {**result, "status": "failed", "failed_stages": failed}
    scores = [_stage_score(run_dir, number) for number in range(1, len(stages) + 1)]
    if None in scores:
        return {**result, "status": "unscored"}
    return {**result, "score": statistics.fmean(cast(list[float], scores))}


def _summary(runs: list[dict[str, Any]]) -> dict[str, Any]:
    scores = [run["score"] for run in runs if run["status"] == "scored"]
    return {
        "n": len(runs),
        "scored": len(scores),
        "failed": sum(run["status"] == "failed" for run in runs),
        "unscored": sum(run["status"] == "unscored" for run in runs),
        "mean": statistics.fmean(scores) if scores else None,
        "sd": statistics.stdev(scores) if len(scores) >= 2 else None,
        "min": min(scores, default=None),
        "max": max(scores, default=None),
    }


def arm_label(arm: Mapping[str, Any], dimension: str | None = None) -> str:
    """Name of an arm; with ``dimension``, only that treatment dimension."""
    instruction_set = arm["instruction_set"]
    name = "none" if instruction_set is None else instruction_set["id"]
    harness = f"{arm['harness']['id']}=={arm['harness']['version']}"
    if dimension == "instruction_set":
        return name
    if dimension == "harness":
        return harness
    return f"instruction_set={name} harness={harness}"


def _verdict(left: Mapping[str, Any], right: Mapping[str, Any], differs: str) -> dict:
    withheld = {
        "difference": None,
        "standard_error": None,
        "verdict": f"withheld: fewer than {MIN_RUNS_PER_ARM} scored runs in an arm",
    }
    if min(left["scored"], right["scored"]) < MIN_RUNS_PER_ARM:
        return withheld
    difference = right["mean"] - left["mean"]
    error = math.sqrt(
        left["sd"] ** 2 / left["scored"] + right["sd"] ** 2 / right["scored"]
    )
    if abs(difference) < 2 * error:
        verdict = "no clear difference"
    else:
        higher = right if difference > 0 else left
        verdict = f"{arm_label(higher, differs)} higher"
    return {"difference": difference, "standard_error": error, "verdict": verdict}


def compare_runs(
    records: Iterable[tuple[str, Mapping[str, Any]]],
) -> dict[str, list[dict[str, Any]]]:
    """Per-arm statistics and verdicts for comparable arm pairs.

    ``records`` are ``(run directory, lifecycle record)`` items; a directory
    listed twice counts once. A comparison reports ``difference`` (second arm
    minus first) and its ``standard_error``, both ``None`` when withheld.
    """
    unique = list(dict(records).items())
    arms, pairs = treatment_arms(unique)
    by_label = dict(unique)
    for arm in arms:
        arm["runs"] = [run_score(label, by_label[label]) for label in arm["runs"]]
        arm.update(_summary(arm["runs"]))
        arm["label"] = arm_label(arm)
    comparisons = [
        {
            "task_id": arms[left]["task_id"],
            "differs": pair["differs"],
            "arms": [arms[left]["label"], arms[right]["label"]],
            **_verdict(arms[left], arms[right], pair["differs"]),
        }
        for pair in pairs
        for left, right in [pair["arms"]]
    ]
    return {"arms": arms, "comparisons": comparisons}


def _number(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1f}"


def format_comparison(result: Mapping[str, list[dict[str, Any]]]) -> str:
    """Human text of ``compare_runs``, numbers rounded to one decimal."""
    lines: list[str] = []
    for arm in result["arms"]:
        lines.append(
            f"{arm['task_id']} {arm['label']}: {arm['n']} runs, {arm['scored']} "
            f"scored, {arm['failed']} failed, {arm['unscored']} unscored; mean "
            f"{_number(arm['mean'])} sd {_number(arm['sd'])} "
            f"min {_number(arm['min'])} max {_number(arm['max'])}"
        )
        for run in arm["runs"]:
            detail = (
                _number(run["score"])
                if run["status"] == "scored"
                else run["status"]
                + (
                    " (stage " + ", ".join(map(str, run["failed_stages"])) + ")"
                    if run["status"] == "failed"
                    else ""
                )
            )
            lines.append(f"  {run['run']}: {detail}")
    for comparison in result["comparisons"]:
        left, right = comparison["arms"]
        lines.append(
            f"{comparison['task_id']} [{comparison['differs']}] {left} vs {right}: "
            f"difference {_number(comparison['difference'])} standard error "
            f"{_number(comparison['standard_error'])}: {comparison['verdict']}"
        )
    if not result["arms"]:
        return "No lifecycle runs to compare."
    if not result["comparisons"]:
        lines.append("No arms differ in exactly one of instruction set and harness.")
    return "\n".join(lines)
