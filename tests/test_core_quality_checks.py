from __future__ import annotations

from codequalitybench.quality.checks import analyze_checks


def test_native_checks_test_strength_and_lifecycle_stay_separate() -> None:
    result = analyze_checks(
        {
            "checks": [
                {"name": "lint", "status": "pass"},
                {"name": "tests", "status": "fail"},
            ]
        },
        {"stages": [{"id": "initial", "correctness": False, "safety": True}]},
        test_changed_lines=3,
    )
    assert [item.name for item in result.native_checks] == ["lint", "tests"]
    assert result.test_strength.test_changed_lines == 3
    assert (
        "failure-sensitivity evidence unavailable" in result.test_strength.blind_spots
    )
    assert result.lifecycle[0].new_change_success is False
    assert result.lifecycle[0].cumulative_survival is False


def test_unavailable_evidence_is_explicit() -> None:
    result = analyze_checks(None, None, test_changed_lines=0)
    assert result.native_checks == ()
    assert result.lifecycle == ()
    assert result.limitations
