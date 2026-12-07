from copy import deepcopy

import pytest

from codequalitybench.quality.language_grading import (
    _introduced_duplication,
    grade_receipt,
    grade_receipt_v2,
    letter,
    new_duplicated_lines,
    new_findings,
    over_limit_functions,
    pushed_over_limit,
    silencing_comments,
    summarize_grades,
)
from codequalitybench.quality.language_metrics import build_receipt


def receipt(*, complexity=10, duplication=0, lint=0, types=0, missing=False):
    measurements = {}
    for name, value in {
        "cyclomatic_complexity": {"max": complexity},
        "duplication": {"percentage": duplication},
        "lint_findings": {"count": lint},
        "type_findings": {"count": types},
    }.items():
        absent = missing and name == "type_findings"
        measurements[name] = {
            "state": "error" if absent else "observed",
            "value": None if absent else value,
            "unit": "fixture",
            "tool": "fixture",
            "reason": "Unit fixture, not real tool evidence",
            "ranges": [],
        }
    return build_receipt(
        files={"sample.py": "value = 1\n"},
        language="python",
        context={
            "task_id": "fixture",
            "lifecycle_id": "fixture",
            "stage_id": "initial",
            "stage_identity": "initial",
        },
        collection={
            "tools": {
                "fixture": {"version": "1.0.0", "configuration": {}, "output": {}}
            },
            "metrics": measurements,
        },
    )


def test_exact_grade_formulas_and_equal_weights_do_not_mutate_receipt():
    source = receipt(complexity=20, duplication=10, lint=4, types=2)
    before = deepcopy(source)
    grade = grade_receipt(source)
    assert [item["score"] for item in grade["categories"].values()] == [80, 80, 80, 80]
    assert grade["overall"] == 80
    assert grade["grade"] == "B"
    assert source == before
    assert "overall" not in source


def test_missing_metric_withholds_overall_instead_of_imputing_zero():
    grade = grade_receipt(receipt(missing=True))
    assert grade["overall"] is None
    assert grade["categories"]["types"]["score"] is None
    assert grade["categories"]["complexity"]["score"] == 100


def test_scores_are_clamped_and_stage_mean_is_not_a_sum():
    perfect = grade_receipt(receipt())
    poor = grade_receipt(receipt(complexity=100, duplication=100, lint=100, types=100))
    assert poor["overall"] == 0
    assert summarize_grades([perfect, poor])["overall"] == 50
    assert (
        summarize_grades([perfect, grade_receipt(receipt(missing=True))])["overall"]
        is None
    )
    changed = deepcopy(perfect)
    changed["comparison_profile"]["language"] = "go"
    assert summarize_grades([perfect, changed])["overall"] is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [(90, "A"), (89.9, "B"), (80, "B"), (70, "C"), (60, "D"), (0, "F")],
)
def test_letter_boundaries(value, expected):
    assert letter(value) == expected


def _size(candidate: int, reference: int = 100, **more: int) -> dict:
    return {
        "schema_version": "reference-size-v2",
        "candidate_added_lines": candidate,
        "reference_added_lines": reference,
        **more,
    }


def test_v2_groups_are_weighted_and_an_unmeasured_group_shares_its_weight():
    grade = grade_receipt_v2(receipt(), _size(200, new_over_limit_functions=1))
    scores = {name: item["score"] for name, item in grade["categories"].items()}
    # No duplicated code at all is 100; one new over-limit function of five.
    assert scores == {
        "findings": None,
        "duplication": 100,
        "complexity": 80,
    }
    assert grade["missing"] == ["findings"]
    assert grade["overall"] == pytest.approx((26 * 100 + 21 * 80) / 47)


def _functions(*rows: tuple[str, int, int], language: str = "python") -> dict:
    return {
        "language": language,
        "tools": {
            "lizard": {
                "output": {
                    "functions": [
                        {
                            "path": "client.py",
                            "function": name,
                            "cyclomatic": cyclomatic,
                            "length": length,
                            "nloc": length,
                        }
                        for name, cyclomatic, length in rows
                    ]
                }
            }
        },
    }


def _pushed(start: dict, current: dict) -> int:
    before, after = over_limit_functions(start), over_limit_functions(current)
    assert before is not None and after is not None
    return sum(pushed_over_limit(after, before).values())


def test_python_function_length_leaves_out_docstrings_and_comments():
    # 70 lines with its docstring, 20 of code: over the limit only in Go.
    documented = _functions(("connect", 3, 20))
    row = documented["tools"]["lizard"]["output"]["functions"][0]
    row["length"] = 70
    assert _pushed(_functions(), documented) == 0
    assert _pushed(_functions(language="go"), {**documented, "language": "go"}) == 1


def test_a_function_pushed_over_a_limit_counts_even_when_another_total_is_larger():
    # Three long functions and one branchy one, as upstream has them.
    start = _functions(
        ("__init__", 10, 90), ("read", 4, 70), ("write", 4, 70), ("parse", 12, 30)
    )
    # The long constructor gains a branch: over complexity 10 for the first time.
    assert (
        _pushed(
            start,
            _functions(
                ("__init__", 11, 92),
                ("read", 4, 70),
                ("write", 4, 70),
                ("parse", 12, 30),
            ),
        )
        == 1
    )
    # One function crossing a limit is not cancelled by another dropping under.
    assert (
        _pushed(
            start,
            _functions(
                ("__init__", 10, 90),
                ("read", 4, 70),
                ("write", 4, 40),
                ("parse", 12, 30),
                ("connect", 3, 61),
            ),
        )
        == 1
    )
    # Crossing both limits is one function; growing further past one is none.
    assert (
        _pushed(
            start,
            _functions(
                ("__init__", 10, 120),
                ("read", 4, 70),
                ("write", 4, 70),
                ("parse", 12, 30),
                ("handshake", 15, 80),
            ),
        )
        == 1
    )
    assert over_limit_functions({"tools": {}}) is None


def test_silencing_comments_are_counted_in_comments_only():
    source = (
        "value = compute()  # type: ignore[arg-type]\n"
        "import legacy  # noqa: F401\n"
        'HINT = "add # type: ignore to silence it"\n'
        "# an ordinary comment\n"
    )
    assert silencing_comments({"a.py": source, "b.py": "x = 1\n"}) == 2
    assert silencing_comments({"broken.py": "value = (\n"}) is None


def test_v2_does_not_charge_what_it_cannot_attribute_to_the_change():
    # 10% of the measured source is duplicated, but nothing compares it with the
    # untouched repository, so the change is not blamed for it. Over-limit
    # functions likewise need the count from the untouched files.
    grade = grade_receipt_v2(receipt(duplication=10), _size(100))
    assert grade["missing"] == ["findings", "duplication", "complexity"]
    assert grade["overall"] is None
    with pytest.raises(ValueError, match="reference size"):
        grade_receipt_v2(receipt(), {**_size(150), "candidate_added_lines": -1})


def _finding(path: str, message: str = "undefined name") -> dict:
    return {"path": path, "line": 1, "rule": "F821", "message": message}


def test_a_finding_counts_once_however_many_files_repeat_it():
    mirrored = {
        "introduced": [_finding("sync.py"), _finding("asyncio.py")],
        "resolved": [],
    }
    assert new_findings(mirrored) == 1
    moved = {"introduced": [_finding("b.py")], "resolved": [_finding("a.py")]}
    assert new_findings(moved) == 0
    added = {
        "introduced": [_finding("a.py"), _finding("a.py", "unused")],
        "resolved": [],
    }
    assert new_findings(added) == 2
    # A later stage answers only for what the earlier one did not already have.
    assert new_findings(added, mirrored) == 1
    assert new_findings(added, moved) == 2
    assert new_findings(added, added) == 0


def _clone(left: str, right: str, lines: int) -> dict:
    return {
        "fragment": [
            {"path": left, "start_line": 1},
            {"path": right, "start_line": 1},
        ],
        "lines": lines,
    }


def test_a_clone_that_only_changed_partner_file_is_not_new_duplication():
    repaired = {
        "introduced": [_clone("a.py", "c.py", 16)],
        "resolved": [_clone("a.py", "b.py", 16)],
    }
    assert new_duplicated_lines(repaired) == 0
    grown = {
        "introduced": [_clone("a.py", "b.py", 26)],
        "resolved": [_clone("a.py", "b.py", 20)],
    }
    assert new_duplicated_lines(grown) == 6
    # Removing more duplication than was added never earns credit.
    assert new_duplicated_lines({"introduced": [], "resolved": grown["resolved"]}) == 0
    assert new_duplicated_lines(grown, repaired) == 6
    assert new_duplicated_lines(grown, grown) == 0


def _compared(name: str, items: list[dict], duplication: float = 5) -> dict:
    scope = {"state": "comparable", "introduced": items, "resolved": []}
    return {
        "upstream_comparison": {"scopes": {name: scope}},
        "metrics": {
            "duplication": {
                "state": "observed",
                "value": {"percentage": duplication},
            }
        },
    }


def test_duplication_is_charged_per_stage_beyond_the_reference_solution():
    def clones(lines: int) -> dict:
        return _compared("duplication", [_clone("a.py", "b.py", lines)])

    # 30 new duplicated lines against a 100-line reference solution: 30%.
    assert _introduced_duplication(clones(30), _size(50), None) == pytest.approx(30)
    # The reference solution duplicates 25 lines itself, so 5 count: 5%.
    offset = _size(50, reference_duplicated_lines=25)
    assert _introduced_duplication(clones(30), offset, None) == pytest.approx(5)
    # A short solution that duplicates fewer lines than the reference owes nothing.
    heavy = _size(40, reference_duplicated_lines=60)
    assert _introduced_duplication(clones(30), heavy, None) == 0
    # Stage 1 already had 20 of the 30 lines; stage 2 answers for the other 10.
    assert _introduced_duplication(clones(30), _size(200), clones(20)) == (
        pytest.approx(10)
    )
    # An earlier stage that cannot be compared leaves the stage unmeasured.
    unknown = {"upstream_comparison": {"scopes": {}}}
    assert _introduced_duplication(clones(30), _size(200), unknown) is None


def test_reference_over_limit_functions_are_an_allowance_not_a_credit():
    def complexity(new: int, reference: int) -> float:
        size = _size(
            200,
            new_over_limit_functions=new,
            reference_new_over_limit_functions=reference,
        )
        return grade_receipt_v2(receipt(), size)["categories"]["complexity"]["score"]

    assert complexity(2, 1) == 80
    assert complexity(1, 1) == 100
    # Pushing over fewer functions than the reference earns no more than 100.
    assert complexity(0, 3) == 100
