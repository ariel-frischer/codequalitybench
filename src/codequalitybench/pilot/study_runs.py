"""Public run pages of a study: what each run changed and how it scored.

``export_runs`` is the operator side. It reads raw run folders and writes one
JSON file per run plus ``index.json`` into ``study-runs/<slug>/`` beside the
report registry. The browser serves only those files, through ``load_index``
and ``load_run``.

A run file carries the change each stage made (a unified diff), the reviewer's
rating per quality as a number, test counts, the analyzer scores, cost,
requests and time. It never carries the reviewer's written notes, the hidden
tests or the reference solution: those would give away what a task rewards.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from statistics import mean
from typing import Any

from codequalitybench.pilot.benchmark_report_scoring import (
    ANALYZER_PENALTY_SHARE,
    JUDGE_WEIGHTS,
)
from codequalitybench.pilot.featured_study import is_page_slug

RUNS_DIRNAME = "study-runs"
INDEX_SCHEMA = "public-study-runs-v1"
RUN_SCHEMA = "public-study-run-v1"

_QUALITY_LABELS = {
    "abstraction_fit": "Abstraction fit",
    "boundaries": "Boundaries",
    "simplicity": "Simplicity",
    "scope_discipline": "Scope discipline",
    "readability": "Readability",
    "flexibility": "Flexibility",
}
_ANALYZER_LABELS = {
    "findings": "Lint and type findings",
    "duplication": "Duplication",
    "complexity": "Complexity",
}
_SUMMARY_FIELDS = (
    "id",
    "task_id",
    "task",
    "setup",
    "repeat",
    "overall",
    "design",
    "checks",
    "stages_passed",
    "stage_count",
    "cost_usd",
    "requests",
    "seconds",
)
_HUNK = re.compile(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class RunsError(ValueError):
    """Run data cannot be exported or shown."""


def apply_study_checks(run: dict[str, Any], stages: list[dict[str, Any]]) -> None:
    """Project only the numeric checks from a bound offline rescore."""
    if (
        not stages
        or len(stages) != run["stage_count"]
        or run["stages_passed"] != run["stage_count"]
    ):
        raise RunsError("incomplete analyzer backfill")
    for stage, saved in zip(run["stages"], stages, strict=True):
        if (
            saved["diff"]
            != "sha256:" + hashlib.sha256(stage["diff"].encode()).hexdigest()
        ):
            raise RunsError("analyzer evidence belongs to another change")
        grade = saved["grade"]
        score = grade["overall"]
        if score is None or not 0 <= score <= 100:
            raise RunsError("unavailable analyzer score")
        stage["checks"] = score
        stage["analyzers"] = [
            {"name": label, "score": value}
            for key, label in _ANALYZER_LABELS.items()
            if (value := grade["categories"][key]["score"]) is not None
        ]
    # v0.6 has one terminal design review, but the checks cover every change.
    run["checks"] = mean(stage["checks"] for stage in run["stages"])
    run["overall"] = max(
        0.0, run["design"] - float(ANALYZER_PENALTY_SHARE) * (100 - run["checks"])
    )
    run["outcome"] = "passed"


def adjusted_scores(registry: Path, study: Mapping[str, Any]) -> dict[str, Any] | None:
    """Average attempts within each repository before averaging repositories."""
    if not study.get("runs"):
        return None
    slug = study["runs"]["slug"]
    try:
        runs = load_index(registry, slug)["runs"]
    except LookupError:
        return None
    legacy = slug == "v0-1"
    groups: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    passed: dict[str, int] = defaultdict(int)
    excluded = 0
    for run in runs:
        outcome = run.get("outcome")
        if outcome == "infrastructure":
            excluded += 1
            continue
        ok = (
            run["stages_passed"] == run["stage_count"]
            if outcome is None
            else outcome == "passed"
        )
        if outcome not in (None, "passed", "failed", "budget") or (
            ok and run["stages_passed"] != run["stage_count"]
        ):
            raise RunsError("unknown study outcome")
        score = run["design"] if legacy else run["overall"]
        if ok and score is None:
            # An older export with no analyzer backfill cannot supply a total.
            return None
        setup = run["setup"]
        passed[setup] += int(ok)
        groups[setup][run["task"]].append(float(score) if ok else 0.0)
    if not groups or len({frozenset(tasks) for tasks in groups.values()}) != 1:
        return None
    rows: list[dict[str, Any]] = [
        {
            "name": name,
            "score": mean(mean(values) for values in tasks.values()),
            "passed": passed[name],
            "total": sum(map(len, tasks.values())),
        }
        for name, tasks in groups.items()
    ]
    for row in rows:
        row["group"] = row["name"].split()[0] if slug == "v0-7" else ""
    for row in rows:
        row["leader"] = row["score"] == max(
            other["score"] for other in rows if other["group"] == row["group"]
        )
    return {
        "rows": sorted(rows, key=lambda row: (row["group"], -row["score"])),
        "excluded": excluded,
        "legacy": legacy,
    }


def _read(path: Path) -> Any:
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError) as error:
        raise RunsError(f"{path} cannot be read: {error}") from error


def _mean(values: list[float | None]) -> float | None:
    """The mean, or ``None`` when any stage has no value to average."""
    known = [value for value in values if value is not None]
    return sum(known) / len(known) if len(known) == len(values) else None


def _design(
    dimensions: Mapping[str, Any], where: str, plain: list[str] | None
) -> tuple[float, list[dict]]:
    """The 0 to 100 design score and its parts from one review's 1 to 5 levels.

    ``plain`` names the qualities of an older study that averaged them equally;
    without it the current weights apply.
    """
    weights = JUDGE_WEIGHTS if plain is None else dict.fromkeys(plain, Decimal(1))
    qualities, total = [], Decimal(0)
    for name, weight in weights.items():
        level = (dimensions.get(name) or {}).get("level")
        if not isinstance(level, (int, float)) or isinstance(level, bool):
            raise RunsError(f"{where} has no rating for {name}")
        total += weight * Decimal(str(level))
        qualities.append(
            {
                "name": _QUALITY_LABELS[name],
                "share": int(weight) if plain is None else None,
                "score": round((level - 1) * 25, 1),
            }
        )
    weighted = total / sum(weights.values())
    return float((weighted - 1) * 25), qualities


def _tests(checks: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Hidden-test and existing-test counts. Test names stay private."""
    groups = {"Hidden tests": [0, 0], "Tests the repository already had": [0, 0]}
    for name, check in checks.items():
        key = "Hidden tests" if name.endswith("behavioral") else None
        if name == "regression":
            key = "Tests the repository already had"
        if key is None:
            continue
        groups[key][0] += check["passed"]
        groups[key][1] += check["collected"]
    return [
        {"name": name, "passed": passed, "total": total}
        for name, (passed, total) in groups.items()
        if total
    ]


def _stage(
    run_dir: Path,
    number: int,
    directory: Path,
    analyzers: Mapping[str, Any] | None,
    plain: list[str] | None,
) -> dict[str, Any]:
    name = directory.name.split("-", 2)[2]
    result = _read(directory / "result.json")
    grading = _read(directory / "grading" / "grading.json")
    review = run_dir / "scoring" / "completion" / "judge" / f"stage-{number:03d}"
    packet = _read(review / "reference-judge-packet.json")
    diff = packet["masked_payload"]["files"].get("candidate-diff.patch")
    if not isinstance(diff, str) or not diff.strip():
        raise RunsError(f"{review} has no candidate diff")
    design, qualities = _design(
        _read(review / "response.json")["dimensions"], str(review), plain
    )
    # A study from before the automatic checks existed has no scores for them:
    # its stages carry the review alone, and no overall score.
    analyzer = None if analyzers is None else analyzers.get(name)
    if analyzers is not None and analyzer is None:
        raise RunsError(f"no analyzer scores for {run_dir.name} stage {name}")
    checks = None if analyzer is None else float(analyzer["overall"])
    accounting = result["accounting"]
    # A stage cut off by its limits can end without a recorded cost.
    cost = accounting["cost_usd"]
    return {
        "number": number,
        "passed": all(c["status"] == "passed" for c in grading["checks"].values()),
        "design": design,
        "checks": checks,
        "overall": None
        if checks is None
        else max(0.0, design - float(ANALYZER_PENALTY_SHARE) * (100 - checks)),
        "qualities": qualities,
        "tests": _tests(grading["checks"]),
        "analyzers": []
        if analyzer is None
        else [
            {"name": label, "score": round(float(analyzer["scores"][key]), 1)}
            for key, label in _ANALYZER_LABELS.items()
            if key in analyzer["scores"]
        ],
        "cost_usd": None if cost is None else float(cost),
        "requests": int(accounting["request_count"]),
        "seconds": float(result["elapsed_seconds"]),
        "diff": diff,
    }


def _run(
    entry: Mapping[str, Any],
    analyzer_scores: Mapping[str, Any] | None,
    plain: list[str] | None,
) -> dict:
    if not is_page_slug(entry.get("id")):
        raise RunsError(f"run id {entry.get('id')!r} must be letters, digits, hyphens")
    run_dir = Path(entry["dir"])
    directories = sorted(
        (path for path in run_dir.glob("stage-*-*") if path.is_dir()),
        key=lambda path: int(path.name.split("-")[1]),
    )
    if not directories:
        raise RunsError(f"{run_dir} has no stage folders")
    stages = [
        _stage(
            run_dir,
            number,
            directory,
            None if analyzer_scores is None else analyzer_scores.get(run_dir.name, {}),
            plain,
        )
        for number, directory in enumerate(directories, 1)
    ]
    return {
        "schema_version": RUN_SCHEMA,
        "id": entry["id"],
        "task_id": entry["task_id"],
        "task": entry["task"],
        "setup": entry["setup"],
        "repeat": int(entry["repeat"]),
        "overall": _mean([stage["overall"] for stage in stages]),
        "design": _mean([stage["design"] for stage in stages]),
        "checks": _mean([stage["checks"] for stage in stages]),
        "stages_passed": sum(stage["passed"] for stage in stages),
        # A run cut off early has fewer stage folders than the task has stages.
        "stage_count": int(entry.get("stage_count", len(stages))),
        "note": entry.get("note"),
        "cost_usd": None
        if any(stage["cost_usd"] is None for stage in stages)
        else sum(stage["cost_usd"] for stage in stages),
        "requests": sum(stage["requests"] for stage in stages),
        "seconds": sum(stage["seconds"] for stage in stages),
        "stages": stages,
    }


def export_runs(manifest_path: Path, registry_dir: Path) -> Path:
    """Write the public files for every run the manifest lists; return their folder.

    The manifest is private operator data: ``slug``, ``analyzer_scores`` (a JSON
    file mapping run folder name, then stage name, to ``overall`` and
    ``scores``; ``null`` for a study that has none), an optional ``note`` shown
    on every page, an optional ``plain_average`` (the qualities an older study
    averaged equally), and ``runs``, each ``id``, ``dir``, ``task_id``, ``task``,
    ``setup`` and ``repeat``, with an optional ``note`` and, for a run cut off
    early, the task's ``stage_count``.
    """
    manifest = _read(manifest_path)
    slug = manifest.get("slug")
    if not is_page_slug(slug):
        raise RunsError("manifest slug must be letters, digits and hyphens")
    scores_path = manifest.get("analyzer_scores")
    analyzer_scores = None if scores_path is None else _read(Path(scores_path))
    plain = manifest.get("plain_average")
    if plain is not None and not set(plain) <= set(_QUALITY_LABELS):
        raise RunsError("plain_average must name known qualities")
    runs = [_run(entry, analyzer_scores, plain) for entry in manifest["runs"]]
    return write_runs(registry_dir, slug, runs, manifest.get("note"))


def write_runs(
    registry_dir: Path, slug: str, runs: list[dict], note: str | None
) -> Path:
    """Write projected run data only, never raw review packets."""
    if not is_page_slug(slug) or not all(is_page_slug(run["id"]) for run in runs):
        raise RunsError("invalid study or run slug")
    if len({run["id"] for run in runs}) != len(runs):
        raise RunsError("run ids must be unique")
    documents = {f"{run['id']}.json": run for run in runs}
    documents["index.json"] = {
        "schema_version": INDEX_SCHEMA,
        "note": note,
        "runs": [
            {field: run[field] for field in _SUMMARY_FIELDS}
            | ({"outcome": run["outcome"]} if "outcome" in run else {})
            for run in runs
        ],
    }
    texts = {
        name: json.dumps(document, indent=1, ensure_ascii=False) + "\n"
        for name, document in documents.items()
    }
    # A local path in a diff would publish the operator's account name.
    home = str(Path.home())
    for name, text in texts.items():
        if home in text:
            raise RunsError(f"{name} would publish the local path {home}")
    target = registry_dir / RUNS_DIRNAME / slug
    target.mkdir(parents=True, exist_ok=True)
    for stale in target.glob("*.json"):
        stale.unlink()
    for name, text in texts.items():
        (target / name).write_text(text, encoding="utf-8")
    return target


def _load(registry_dir: Path, slug: str, name: str, schema: str) -> dict[str, Any]:
    root = registry_dir / RUNS_DIRNAME
    folder = root / slug
    path = folder / f"{name}.json"
    if not is_page_slug(name) or any(p.is_symlink() for p in (root, folder, path)):
        raise LookupError(name)
    try:
        document = json.loads(path.read_bytes())
    except FileNotFoundError:
        raise LookupError(name) from None
    except (OSError, ValueError) as error:
        raise RunsError(f"run data {slug}/{name} cannot be shown: {error}") from error
    if not isinstance(document, dict) or document.get("schema_version") != schema:
        raise RunsError(f"run data {slug}/{name} must have schema {schema!r}")
    return document


def load_index(registry_dir: Path, slug: str) -> dict[str, Any]:
    """One study's ``runs``, summarized, and its ``note``.

    ``LookupError`` when none is exported.
    """
    return _load(registry_dir, slug, "index", INDEX_SCHEMA)


def load_run(registry_dir: Path, slug: str, run_id: str) -> dict[str, Any]:
    """One exported run. ``LookupError`` when it does not exist."""
    if run_id == "index":
        raise LookupError(run_id)
    return _load(registry_dir, slug, run_id, RUN_SCHEMA)


def diff_files(diff: str) -> list[dict[str, Any]]:
    """Split a unified diff into files of numbered lines for display."""
    files: list[dict[str, Any]] = []
    old = new = 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[4:].split("\t")[0]
            files.append(
                {
                    "path": path.removeprefix("b/"),
                    "added": 0,
                    "removed": 0,
                    "lines": [],
                }
            )
            continue
        hunk = _HUNK.match(line)
        row: dict[str, Any]
        if not files or line.startswith(("--- ", "diff --git ", "index ")):
            continue
        current = files[-1]
        if hunk:
            old, new = int(hunk[1]), int(hunk[2])
            row = {"kind": "hunk", "old": None, "new": None, "text": line}
        elif line.startswith("+"):
            row = {"kind": "add", "old": None, "new": new, "text": line[1:]}
            new += 1
            current["added"] += 1
        elif line.startswith("-"):
            row = {"kind": "del", "old": old, "new": None, "text": line[1:]}
            old += 1
            current["removed"] += 1
        elif line.startswith("\\"):
            continue
        else:
            row = {"kind": "ctx", "old": old, "new": new, "text": line[1:]}
            old += 1
            new += 1
        current["lines"].append(row)
    return files
