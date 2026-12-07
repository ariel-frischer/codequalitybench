"""Test-fairness label: does the task text decide what a failed hidden test checks?

This grades the task and its hidden tests, never the candidate. Every hidden
test of a task with a frozen requirement list carries one label:

``stated``
    A requirement of this or an earlier stage cites the test, so the task
    text says what it checks. The requirement's quote is the cited sentence.
``implied``
    The test checks behaviour the upstream code already had and the task
    text does not name.
``not-determined``
    The task text does not decide the outcome the test asserts.

The labels live beside the requirements in ``requirements.json``: a test in a
requirement's ``hidden_tests`` is ``stated``, and a stage's optional
``test_fairness`` map labels the others. A failed test with neither is
``unlabelled``. Labels are fixed per task, so they cannot follow a candidate's
result, and they never change a grade or a score.

A failure is also flagged when the verifier output shows a missing name or a
wrong call signature whose name the task text never mentions.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final

RESULT_SCHEMA: Final = "test-fairness-result-v1"
UNSTATED: Final = ("implied", "not-determined")
LABELS: Final = ("stated", *UNSTATED, "unlabelled")

_BLOCK_RE: Final = re.compile(
    r"^(?:ERROR|FAIL): \S+ \(([\w.]+)\).*?\n-{20,}\n(.*?)(?=^={20,}$|^-{20,}$|\Z)",
    re.MULTILINE | re.DOTALL,
)
_INTERFACE_RES: Final = (
    (
        "missing-name",
        re.compile(r"^AttributeError: .*has no attribute '(\w+)'", re.MULTILINE),
    ),
    (
        "missing-name",
        re.compile(r"^ImportError: cannot import name '(\w+)'", re.MULTILINE),
    ),
    (
        "missing-name",
        re.compile(r"^NameError: name '(\w+)' is not defined", re.MULTILINE),
    ),
    (
        "wrong-signature",
        re.compile(r"^TypeError: .*unexpected keyword argument '(\w+)'", re.MULTILINE),
    ),
    (
        "wrong-signature",
        re.compile(
            r"^TypeError: .*missing \d+ required .*?argument\w*: '(\w+)'", re.MULTILINE
        ),
    ),
    (
        "wrong-signature",
        re.compile(
            r"^TypeError: (?:\w+\.)*(\w+)\(\) takes .* positional argument",
            re.MULTILINE,
        ),
    ),
)


class TestFairnessError(ValueError):
    """A requirement list carries malformed fairness labels."""

    __test__ = False


def task_labels(
    document: Mapping[str, Any], stage_id: str
) -> dict[str, dict[str, Any]]:
    """Label of every hidden test known up to and including ``stage_id``.

    Stages are cumulative, so a later stage's failure of an earlier stage's
    test keeps the label and citation that earlier stage gave it.
    """
    stages = document["stages"]
    if stage_id not in stages:
        raise TestFairnessError(f"no requirement list for stage {stage_id}")
    labels: dict[str, dict[str, Any]] = {}
    for name, stage in stages.items():
        for requirement in stage["requirements"]:
            for test in requirement["hidden_tests"]:
                labels.setdefault(
                    test,
                    {
                        "label": "stated",
                        "cited": requirement["quote"],
                        "requirement": f"{name} {requirement['id']}",
                    },
                )
        extra = stage.get("test_fairness", {})
        if not isinstance(extra, Mapping):
            raise TestFairnessError(f"stage {name} has a malformed test_fairness map")
        for test, entry in extra.items():
            if (
                not isinstance(entry, Mapping)
                or set(entry) != {"label", "note"}
                or entry["label"] not in UNSTATED
                or not isinstance(entry["note"], str)
                or not entry["note"].strip()
            ):
                raise TestFairnessError(f"malformed fairness label for {test}")
            if test in labels:
                raise TestFairnessError(f"{test} is labelled twice")
            labels[test] = {
                "label": entry["label"],
                "cited": "none",
                "note": entry["note"],
            }
        if name == stage_id:
            break
    return labels


def interface_flags(output: str, requirements_text: str) -> dict[str, dict[str, str]]:
    """Failed tests whose error is a name or signature the task never mentions."""
    flags: dict[str, dict[str, str]] = {}
    for match in _BLOCK_RE.finditer(output):
        test, body = match.group(1), match.group(2)
        for kind, pattern in _INTERFACE_RES:
            found = pattern.search(body)
            if found is None:
                continue
            if not re.search(rf"\b{re.escape(found.group(1))}\b", requirements_text):
                flags.setdefault(test, {"kind": kind, "name": found.group(1)})
            break
    return flags


def stage_fairness(
    document: Mapping[str, Any],
    stage_id: str,
    record: Mapping[str, Any],
    output: str | None,
) -> dict[str, Any]:
    """Fairness labels for the hidden failures of one judged stage.

    ``record`` is the stage's judge input, ``output`` the retained verifier
    output when there is one. Upstream regression checks are not hidden tests
    of the task and are left out.
    """
    labels = task_labels(document, stage_id)
    checks = (record.get("outcome") or {}).get("checks")
    failing: dict[str, None] = {}
    for check in checks if isinstance(checks, list) else []:
        if isinstance(check, Mapping) and check.get("check") != "regression":
            for test in check.get("failing_tests") or []:
                failing[str(test)] = None
    flags = interface_flags(output or "", str(record["requirements"]["text"]))
    rows = []
    for test in failing:
        row = {
            "test": test,
            **labels.get(test, {"label": "unlabelled", "cited": "none"}),
        }
        if test in flags:
            row["interface_not_in_task"] = flags[test]
        rows.append(row)
    readings = [row["label"] for row in rows]
    known = [entry["label"] for entry in labels.values()]
    return {
        "schema_version": RESULT_SCHEMA,
        "stage_id": stage_id,
        "failures": rows,
        "counts": {label: readings.count(label) for label in LABELS},
        "unstated_failures": sum(reading in UNSTATED for reading in readings),
        "task_tests": {
            "labelled": len(known),
            **{label: known.count(label) for label in ("stated", *UNSTATED)},
        },
    }
