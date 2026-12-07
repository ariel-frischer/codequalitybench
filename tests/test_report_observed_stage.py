from __future__ import annotations

from typing import Any

import pytest

from codequalitybench.pilot.benchmark_report import render_benchmark_report
from codequalitybench.pilot.benchmark_report_inputs import _as_bundle
from codequalitybench.pilot.benchmark_report_scoring import display_score_summary
from codequalitybench.quality.language_metrics import build_receipt

pytestmark = pytest.mark.maintainer_full


def _language_receipt() -> dict[str, Any]:
    measurements = {
        "cyclomatic_complexity": {
            "state": "observed",
            "value": {"max": 20},
            "unit": "fixture",
            "tool": "fixture",
            "reason": "Report display fixture",
            "ranges": [],
        },
        "duplication": {
            "state": "observed",
            "value": {"percentage": 10},
            "unit": "fixture",
            "tool": "fixture",
            "reason": "Report display fixture",
            "ranges": [],
        },
        "lint_findings": {
            "state": "observed",
            "value": {"count": 4},
            "unit": "fixture",
            "tool": "fixture",
            "reason": "Report display fixture",
            "ranges": [],
        },
        "type_findings": {
            "state": "observed",
            "value": {"count": 2},
            "unit": "fixture",
            "tool": "fixture",
            "reason": "Report display fixture",
            "ranges": [],
        },
    }
    return build_receipt(
        files={"sample.py": "value = 1\n"},
        language="python",
        context={
            "task_id": "fixture-initial-only",
            "lifecycle_id": "fixture-lifecycle",
            "stage_id": "initial",
            "stage_identity": "fixture-initial",
        },
        collection={
            "tools": {
                "fixture": {"version": "1.0.0", "configuration": {}, "output": {}}
            },
            "metrics": measurements,
        },
    )


def _initial_only_judged_bundle() -> dict[str, Any]:
    receipt = _language_receipt()
    source_digest = next(iter(receipt["files"].values()))["digest"]
    return {
        "manifest": {
            "title": "Initial-only report fixture",
            "task_id": "fixture-initial-only",
            "model": "fixture-model",
            "effort": "offline",
            "agent": "fixture-agent",
            "scope": {"stages": 2},
            "cost": {
                "estimated_usd": "1.25",
                "successful_api_equivalent_usd": "0.90",
                "billed_usd": None,
                "billing_status": "Not observed",
            },
        },
        "outcome": {
            "status": "completed",
            "lifecycle_complete": False,
            "stages": [
                {
                    "stage_id": "initial",
                    "sequence": 1,
                    "outcome": "completed",
                    "language_metrics": receipt,
                    # One new over-limit function: the fixture's one v0.3 analyzer group.
                    "reference_size": {
                        "schema_version": "reference-size-v2",
                        "candidate_added_lines": 200,
                        "new_over_limit_functions": 1,
                        "reference_added_lines": 100,
                    },
                    "source_digest": source_digest,
                }
            ],
        },
        "grade": {
            "status": "passed",
            "lifecycle_complete": False,
            "stages": [
                {
                    "stage_id": "initial",
                    "sequence": 1,
                    "status": "passed",
                    "tests_run": 4,
                    "failures": 0,
                    "errors": 0,
                    "skipped": 0,
                }
            ],
        },
        "cleanup": {"status": "not-started"},
        "judge": {
            "status": "experimental-uncalibrated",
            "gate_authority": "none",
            "calibration_complete": False,
            "review_count": 1,
            "stages": [
                {
                    "stage_id": "initial",
                    "dimensions": {
                        "readability": {"level": 4},
                        "simplicity": {"level": 3},
                    },
                }
            ],
        },
    }


def test_initial_only_headlines_show_stage_local_diagnostics_but_not_aggregates() -> (
    None
):
    bundle = _initial_only_judged_bundle()

    page = render_benchmark_report(bundle).decode("utf-8")
    projection = display_score_summary(_as_bundle(bundle))

    score_deck = page[
        page.index('<section class="score-deck"') : page.index(
            "</section>", page.index('<section class="score-deck"')
        )
    ]
    assert '<span class="score-value">80 / 100</span>' in score_deck
    assert '<span class="score-value">62.5 / 100</span>' in score_deck
    assert '<span class="score-value">71.25 / 100</span>' in score_deck
    assert projection == {
        "schema_version": "microbenchmark-display-score-v3",
        "correctness": {
            "status": "incomplete",
            "stages_passed": 1,
            "stages_total": 2,
            "checks_passed": 4,
            "checks_total": 4,
        },
        "deterministic_100": None,
        "judge_5": None,
        "judge_100": None,
        "final_100": None,
        "final_reason": "lifecycle-incomplete",
        "state": "withheld",
        "failed_stage_ids": [],
    }


def test_initial_only_missing_stage_local_evidence_stays_withheld() -> None:
    bundle = _initial_only_judged_bundle()
    outcome = bundle["outcome"]
    assert isinstance(outcome, dict)
    stage = outcome["stages"][0]
    assert isinstance(stage, dict)
    stage.pop("language_metrics")

    page = render_benchmark_report(bundle).decode("utf-8")
    score_deck = page[
        page.index('<section class="score-deck"') : page.index(
            "</section>", page.index('<section class="score-deck"')
        )
    ]

    assert '<span class="score-value">Withheld</span>' in score_deck
    assert '<span class="score-value">62.5 / 100</span>' in score_deck
    assert "71.25 / 100" not in score_deck


def test_failed_initial_stage_keeps_diagnostics_and_withholds_composite() -> None:
    bundle = _initial_only_judged_bundle()
    outcome = bundle["outcome"]
    grade = bundle["grade"]
    assert isinstance(outcome, dict)
    assert isinstance(grade, dict)
    outcome_stage = outcome["stages"][0]
    grade_stage = grade["stages"][0]
    assert isinstance(outcome_stage, dict)
    assert isinstance(grade_stage, dict)
    outcome_stage["outcome"] = "failed"
    grade_stage["status"] = "failed"

    page = render_benchmark_report(bundle).decode("utf-8")
    projection = display_score_summary(_as_bundle(bundle))
    score_deck = page[
        page.index('<section class="score-deck"') : page.index(
            "</section>", page.index('<section class="score-deck"')
        )
    ]

    assert '<span class="score-value">Failed</span>' in score_deck
    assert '<span class="score-value">80 / 100</span>' in score_deck
    assert '<span class="score-value">62.5 / 100</span>' in score_deck
    assert ">0 / 100<" not in score_deck
    assert projection["state"] == "failed-gate"
    assert projection["failed_stage_ids"] == ["initial"]
    assert projection["final_100"] is None
    assert projection["final_reason"] == "correctness-failed"
