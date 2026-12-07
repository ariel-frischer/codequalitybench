"""``cqb compare``: repeated-run arms, design score and the withheld verdict."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from codequalitybench import cli
from codequalitybench.compare import MIN_RUNS_PER_ARM, compare_runs, format_comparison

TASK = "repo-simple-001-boltons-queue-lifecycle-v4"
REQUEST = "sha256:" + "a" * 64
DIMENSIONS = (
    "abstraction_fit",
    "boundaries",
    "simplicity",
    "scope_discipline",
    "readability",
    "flexibility",
)


def _run(
    root: Path,
    name: str,
    level: float,
    *,
    instruction_set: str | None = None,
    request: str = REQUEST,
    failed_stage: int | None = None,
    missing_level: bool = False,
) -> tuple[str, dict[str, Any]]:
    """A retained two-stage run whose every rated dimension is ``level``."""
    directory = root / name
    stages = [
        {
            "lifecycle_stage_id": f"stage-{number}",
            "task_prompt_digest": REQUEST,
            "correctness_outcome": "fail" if number == failed_stage else "pass",
        }
        for number in (1, 2)
    ]
    record: dict[str, Any] = {
        "task_id": TASK,
        "request_digest": request,
        "stages": stages,
    }
    if instruction_set is not None:
        record["treatment"] = {
            "instruction_set": {
                "id": instruction_set,
                "digest": "sha256:" + "b" * 64,
                "delivery": "claude-md",
            }
        }
    for number in (1, 2):
        receipt = directory / f"scoring/completion/judge/stage-{number:03d}"
        receipt.mkdir(parents=True)
        dimensions: dict[str, Any] = {
            name: {"level": level, "rationale": "x"} for name in DIMENSIONS
        }
        dimensions["test_clarity"] = {"level": None}
        if missing_level and number == 2:
            dimensions["boundaries"] = {"level": None}
        (receipt / "reference-judge-receipt.json").write_text(
            json.dumps({"dimensions": dimensions})
        )
    (directory / "lifecycle.json").write_text(json.dumps(record))
    return str(directory), record


def _arm_runs(
    root: Path, prefix: str, levels: list[float], **options: Any
) -> list[tuple[str, dict[str, Any]]]:
    return [
        _run(root, f"{prefix}{index}", level, **options)
        for index, level in enumerate(levels)
    ]


def test_design_score_is_the_weighted_judge_mean_scaled_to_100(
    tmp_path: Path,
) -> None:
    label, record = _run(tmp_path, "r", 3.0)
    (run,) = compare_runs([(label, record)])["arms"][0]["runs"]
    assert run["score"] == pytest.approx(50.0)
    # Distinct levels per dimension and stage; weights 25/25/20/15/10/5.
    stage_levels = {
        1: (5.0, 5.0, 5.0, 3.0, 3.0, 5.0),  # J = 4.5 -> 87.5
        2: (1.0, 1.0, 1.0, 1.0, 1.0, 1.0),  # J = 1.0 -> 0
    }
    for number, levels in stage_levels.items():
        path = (
            Path(label)
            / f"scoring/completion/judge/stage-{number:03d}/reference-judge-receipt.json"
        )
        path.write_text(
            json.dumps(
                {
                    "dimensions": {
                        name: {"level": level}
                        for name, level in zip(DIMENSIONS, levels, strict=True)
                    }
                }
            )
        )
    (run,) = compare_runs([(label, record)])["arms"][0]["runs"]
    assert run["score"] == pytest.approx(43.75)


def test_two_runs_per_arm_withhold_the_verdict_but_keep_arm_numbers(
    tmp_path: Path,
) -> None:
    runs = _arm_runs(tmp_path, "plain", [2.0, 2.2]) + _arm_runs(
        tmp_path, "treated", [4.5, 4.7], instruction_set="principles"
    )
    result = compare_runs(runs)
    assert MIN_RUNS_PER_ARM == 3
    (comparison,) = result["comparisons"]
    assert comparison["verdict"].startswith("withheld")
    assert comparison["difference"] is None and comparison["standard_error"] is None
    plain, treated = result["arms"]
    assert (plain["scored"], plain["mean"]) == (2, pytest.approx(27.5))
    assert treated["sd"] == pytest.approx(3.536, abs=1e-3)
    text = format_comparison(result)
    assert "higher" not in text and "withheld" in text


def test_separated_arms_name_the_higher_one(tmp_path: Path) -> None:
    runs = _arm_runs(tmp_path, "plain", [2.0, 2.2, 2.1]) + _arm_runs(
        tmp_path, "treated", [4.4, 4.6, 4.5], instruction_set="principles"
    )
    (comparison,) = compare_runs(runs)["comparisons"]
    assert comparison["verdict"] == "principles higher"
    # second arm minus first
    assert comparison["difference"] == pytest.approx(60.0)
    assert comparison["standard_error"] == pytest.approx(2.041, abs=1e-3)
    reversed_runs = _arm_runs(tmp_path, "plain-b", [4.4, 4.6, 4.5]) + _arm_runs(
        tmp_path, "treated-b", [2.0, 2.2, 2.1], instruction_set="principles"
    )
    (flipped,) = compare_runs(reversed_runs)["comparisons"]
    assert flipped["verdict"] == "none higher"


def test_overlapping_arms_have_no_clear_difference(tmp_path: Path) -> None:
    runs = _arm_runs(tmp_path, "plain", [2.0, 3.0, 4.0]) + _arm_runs(
        tmp_path, "treated", [2.4, 3.4, 4.4], instruction_set="principles"
    )
    (comparison,) = compare_runs(runs)["comparisons"]
    assert comparison["difference"] == pytest.approx(10.0)
    assert comparison["verdict"] == "no clear difference"


def test_a_failed_stage_or_missing_level_excludes_the_run_and_is_counted(
    tmp_path: Path,
) -> None:
    runs = [
        *_arm_runs(tmp_path, "ok", [3.0, 3.0, 3.0]),
        _run(tmp_path, "failed", 5.0, failed_stage=2),
        _run(tmp_path, "gap", 5.0, missing_level=True),
    ]
    (arm,) = compare_runs(runs)["arms"]
    assert (arm["n"], arm["scored"], arm["failed"], arm["unscored"]) == (5, 3, 1, 1)
    assert arm["mean"] == pytest.approx(50.0)
    assert arm["max"] == pytest.approx(50.0)
    by_run = {Path(run["run"]).name: run for run in arm["runs"]}
    assert by_run["failed"]["status"] == "failed"
    assert by_run["failed"]["failed_stages"] == [2]
    assert by_run["gap"]["status"] == "unscored"
    # A failed run does not count toward the three scored runs a verdict needs.
    treated = _arm_runs(tmp_path, "t", [4.0, 4.0], instruction_set="principles")
    treated.append(
        _run(tmp_path, "t-failed", 4.0, instruction_set="principles", failed_stage=1)
    )
    (comparison,) = compare_runs([*runs, *treated])["comparisons"]
    assert comparison["verdict"].startswith("withheld")


def test_runs_with_different_controls_are_not_compared(tmp_path: Path) -> None:
    runs = _arm_runs(tmp_path, "plain", [2.0, 2.0, 2.0]) + _arm_runs(
        tmp_path,
        "other-model",
        [4.0, 4.0, 4.0],
        instruction_set="principles",
        request="sha256:" + "c" * 64,
    )
    result = compare_runs(runs)
    assert len(result["arms"]) == 2
    assert result["comparisons"] == []


def test_cli_compare_reads_run_directories_and_counts_a_directory_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = _arm_runs(tmp_path, "plain", [2.0, 2.0, 2.0]) + _arm_runs(
        tmp_path, "treated", [4.0, 4.0, 4.0], instruction_set="principles"
    )
    directories = [label for label, _ in runs]
    assert cli.main(["compare", *directories, directories[0], "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert [arm["n"] for arm in result["arms"]] == [3, 3]
    assert cli.main(["compare", *directories]) == 0
    assert "principles higher" in capsys.readouterr().out
    assert cli.main(["compare", str(tmp_path / "missing")]) == 2
