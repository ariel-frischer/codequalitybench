"""Offline checks of the negative-control matrix summary, using a fake grader."""

from pathlib import Path

import pytest

from codequalitybench.pilot import negative_controls
from codequalitybench.pilot.negative_controls import MatrixResult, check_matrix

STAGES = ("initial", "future", "stage3")


def fake_grade(passing: set[tuple[str, str]]):
    """A grader whose only correct variants are the listed (stage, variant) pairs."""
    return lambda stage, variant: (stage, variant) in passing


REFERENCES = {(stage, "reference") for stage in STAGES}


def test_summary_reports_counts_when_references_pass_and_negatives_fail() -> None:
    result = check_matrix(
        "fake", STAGES, ["wrong-a", "wrong-b"], fake_grade(REFERENCES)
    )
    assert result.ok
    assert result.line() == ("ok fake: reference pass 3/3, negatives rejected 2/2")


def test_a_negative_that_passes_every_stage_fails_the_matrix() -> None:
    passing = REFERENCES | {(stage, "negative:wrong-b") for stage in STAGES}
    result = check_matrix("fake", STAGES, ["wrong-a", "wrong-b"], fake_grade(passing))
    assert not result.ok
    assert (result.negatives_rejected, result.negatives_total) == (1, 2)
    assert result.failures == ("negative wrong-b passes initial/future/stage3",)
    assert result.line().startswith("FAIL fake:")


def test_a_failing_reference_fails_the_matrix() -> None:
    passing = REFERENCES - {("future", "reference")}
    result = check_matrix("fake", STAGES, ["wrong-a"], fake_grade(passing))
    assert not result.ok
    assert (result.references_passed, result.references_total) == (2, 3)
    assert result.failures == ("reference fails future",)


def test_a_stage_targeted_negative_must_fail_its_own_stage() -> None:
    # It fails only at stage "initial" (for instance by lacking later features),
    # which must not count as rejection by the stage-3 verifier.
    passing = REFERENCES | {
        ("future", "negative:stage3-no-restore"),
        ("stage3", "negative:stage3-no-restore"),
    }
    result = check_matrix("fake", STAGES, ["stage3-no-restore"], fake_grade(passing))
    assert result.failures == ("negative stage3-no-restore passes stage3",)


def test_an_untargeted_negative_is_rejected_by_any_stage() -> None:
    passing = REFERENCES | {("initial", "negative:wrong-a")}
    result = check_matrix("fake", STAGES, ["wrong-a"], fake_grade(passing))
    assert result.ok


def test_a_draft_without_negatives_fails() -> None:
    result = check_matrix("fake", STAGES, [], fake_grade(REFERENCES))
    assert not result.ok
    assert result.failures == ("draft has no negative controls",)


def test_main_exits_nonzero_and_names_the_failure_when_any_draft_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    results = {
        "good": MatrixResult("good", 2, 2, 3, 3, ()),
        "bad": MatrixResult("bad", 2, 2, 2, 3, ("negative x passes initial/future",)),
    }
    monkeypatch.setattr(negative_controls, "CURRENT_DRAFTS", tuple(results))
    monkeypatch.setattr(
        negative_controls,
        "check_draft",
        lambda repository, task_id, output: results[task_id],
    )
    code = negative_controls.main(
        ["--repository", str(Path.cwd()), "--execute-authoring-checks"]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out.splitlines() == [results["good"].line(), results["bad"].line()]
    assert "bad: negative x passes initial/future" in captured.err
