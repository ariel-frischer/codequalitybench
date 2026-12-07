"""Transparent display-only grading of source-bound analyzer evidence.

This heuristic rubric is not calibrated benchmark quality or gate authority.
Canonical Core evidence and correctness/safety decisions remain unchanged.
"""

from __future__ import annotations

import io
import json
import re
import tokenize
from collections import Counter
from typing import Any

from codequalitybench.quality.language_metrics import validate_receipt

RUBRIC_VERSION = "static-quality-display-v1"
CATEGORIES = ("complexity", "duplication", "lint", "types")
FORMULAS = {
    "complexity": "100 minus 2 points per maximum function complexity above 10",
    "duplication": "100 minus 2 points per percentage point of duplicated code",
    "lint": "100 minus 5 points per finding under the pinned lint rules",
    "types": "100 minus 10 points per native type-check finding",
}

# Bench scoring v0.3. Each group is 0–100 on a straight line between a value
# that earns 100 and a value that earns 0; weights are shares of the total.
RUBRIC_VERSION_V2 = "static-quality-display-v4"
GROUP_WEIGHTS = {"findings": 53, "duplication": 26, "complexity": 21}
GROUPS = tuple(GROUP_WEIGHTS)
FORMULAS_V2 = {
    "findings": (
        "distinct lint and type findings the stage introduced against the "
        "untouched repository; the same rule and message in several files "
        "counts once, and one that only moved or that an earlier stage already "
        "introduced does not count (the increase since the previous stage when "
        "the repository comparison is unavailable); each comment the stage "
        "added that silences a checker, such as `# type: ignore`, counts as "
        "one more finding: 0 earns 100, 6 or more earn 0"
    ),
    "duplication": (
        "duplicated lines the stage added, net of duplicated lines it removed, "
        "beyond those the reference solution added, as a share of the lines "
        "of code the reference solution added: 0% earns 100, 20% or more earns 0; "
        "a submission with no duplicated code at all earns 100"
    ),
    "complexity": (
        "functions the stage pushed over cyclomatic complexity 10 or over 60 "
        "lines in the files it changed, each function counted once; a function "
        "that was already over the same limit does not count, nor do as many as "
        "the reference solution pushed over in the same stage: 0 earns 100, "
        "5 or more earn 0"
    ),
}
REFERENCE_SIZE_SCHEMA = "reference-size-v2"
_MAX_FINDINGS = 6
_MAX_DUPLICATION = 20.0
_COMPLEXITY_LIMIT, _LENGTH_LIMIT, _MAX_NEW_OVER_LIMIT = 10, 60, 5
_SILENCER = re.compile(
    r"#\s*(type:\s*ignore|noqa|pylint:\s*disable|pyright:\s*ignore|mypy:\s*ignore|nosec)"
)


def letter(score: float) -> str:
    for minimum, grade in ((90, "A"), (80, "B"), (70, "C"), (60, "D")):
        if score >= minimum:
            return grade
    return "F"


def _comparison_profile(receipt: dict[str, Any]) -> dict[str, Any]:
    return {
        "language": receipt["language"],
        "tools": {
            name: {
                "version": tool["version"],
                "configuration_digest": tool["configuration_digest"],
            }
            for name, tool in receipt["tools"].items()
        },
    }


def grade_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    """Apply equal-weight, bounded diagnostic rules without imputing missing data."""
    validate_receipt(receipt)
    rules = {
        "complexity": ("cyclomatic_complexity", "max", 10, 2),
        "duplication": ("duplication", "percentage", 0, 2),
        "lint": ("lint_findings", "count", 0, 5),
        "types": ("type_findings", "count", 0, 10),
    }
    categories: dict[str, dict[str, Any]] = {}
    for name, (metric, field, allowance, penalty) in rules.items():
        measurement = receipt["metrics"][metric]
        value = measurement["value"]
        number = value.get(field) if isinstance(value, dict) else None
        score: float | None = None
        if (
            measurement["state"] == "observed"
            and isinstance(number, (int, float))
            and not isinstance(number, bool)
        ):
            score = max(0.0, 100.0 - penalty * max(0.0, number - allowance))
        observed = score is not None
        categories[name] = {
            "score": score,
            "grade": letter(score) if score is not None else None,
            "state": "graded" if observed else measurement["state"],
        }
    scores = [item["score"] for item in categories.values()]
    overall = (
        sum(scores) / len(scores)
        if all(value is not None for value in scores)
        else None
    )
    return {
        "rubric_version": RUBRIC_VERSION,
        "comparison_profile": _comparison_profile(receipt),
        "receipt_id": receipt["id"],
        "categories": categories,
        "overall": overall,
        "grade": letter(overall) if overall is not None else None,
        "status": "diagnostic-only" if overall is not None else "incomplete",
    }


def _line(value: float, best: float, worst: float) -> float:
    """100 at ``best`` or better, 0 at ``worst`` or worse, linear between."""
    return 100.0 * min(1.0, max(0.0, (worst - value) / (worst - best)))


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def validate_reference_size(value: Any) -> dict[str, Any]:
    """Added lines of one stage and of its reference solution.

    ``reference_duplicated_lines`` is present when the reference solution's
    own new duplication was measured, ``new_over_limit_functions`` when the
    stage's functions could be compared with the untouched repository,
    ``reference_new_over_limit_functions`` when the reference solution's own
    stage was measured the same way, and ``new_silencing_comments`` when the
    stage's start files were available.
    """
    counts = ("candidate_added_lines", "reference_added_lines")
    optional = {
        "reference_duplicated_lines",
        "new_over_limit_functions",
        "reference_new_over_limit_functions",
        "new_silencing_comments",
    }
    if (
        not isinstance(value, dict)
        or set(value) - optional != {"schema_version", *counts}
        or value["schema_version"] != REFERENCE_SIZE_SCHEMA
        or any(
            _count(value[name]) is None for name in (*counts, *(set(value) & optional))
        )
    ):
        raise ValueError("invalid reference size record")
    return dict(value)


def _net(scope: dict[str, Any]) -> Counter[str]:
    """Introduced findings per rule and message, less resolved ones.

    The path is left out: a finding that moved, or the same finding in a
    mirrored file, is one finding.
    """
    net: Counter[str] = Counter()
    for sign, items in ((1, scope["introduced"]), (-1, scope["resolved"])):
        for item in items:
            key = json.dumps([item.get(name) for name in ("rule", "code", "message")])
            net[key] += sign
    return net


def new_findings(scope: dict[str, Any], earlier: dict[str, Any] | None = None) -> int:
    """Distinct findings a comparable scope introduced beyond ``earlier``'s."""
    known = +_net(earlier) if earlier is not None else {}
    return sum(
        1 for key, count in _net(scope).items() if count > 0 and key not in known
    )


def _net_lines(scope: dict[str, Any]) -> int:
    return sum(int(item["lines"]) for item in scope["introduced"]) - sum(
        int(item["lines"]) for item in scope["resolved"]
    )


def new_duplicated_lines(
    scope: dict[str, Any], earlier: dict[str, Any] | None = None
) -> int:
    """Duplicated lines a comparable scope added, net of those it removed.

    Netting over the whole stage keeps a clone that only changed partner file
    from counting as new.
    """
    return max(0, _net_lines(scope) - (_net_lines(earlier) if earlier else 0))


def _comparable_scope(receipt: dict[str, Any], name: str) -> dict[str, Any] | None:
    # Only repository receipts compare against the untouched repository.
    scope = receipt.get("upstream_comparison", {}).get("scopes", {}).get(name, {})
    return scope if scope.get("state") == "comparable" else None


def _new_in_stage(
    receipt: dict[str, Any], previous: dict[str, Any] | None, name: str
) -> int | None:
    """What this stage introduced; None when it cannot be told apart."""
    scope = _comparable_scope(receipt, name)
    earlier = _comparable_scope(previous, name) if previous else None
    if scope is None or (previous is not None and earlier is None):
        return None
    count = new_duplicated_lines if name == "duplication" else new_findings
    return count(scope, earlier)


def _introduced_findings(
    receipt: dict[str, Any], previous: dict[str, Any] | None
) -> int | None:
    names = ("lint_findings", "type_findings")
    counts = [_new_in_stage(receipt, previous, name) for name in names]
    if None not in counts:
        return sum(count for count in counts if count is not None)
    total = 0
    for name in names:
        delta = receipt["deltas"][name]
        value = delta["value"]
        count = value.get("count") if isinstance(value, dict) else None
        if delta["state"] != "observed" or type(count) is not int:
            return None
        total += max(0, count)
    return total


def _introduced_duplication(
    receipt: dict[str, Any],
    size: dict[str, Any] | None,
    previous: dict[str, Any] | None,
) -> float | None:
    """New duplicated lines beyond the reference solution's, as a percent of
    the lines the reference solution added.

    Measuring against the reference's size keeps a short solution from being
    charged for duplicating fewer lines than the reference did.
    """
    lines = _new_in_stage(receipt, previous, "duplication")
    # No duplicated code at all means none was added, whatever is comparable.
    if lines == 0 or _observed(receipt, "duplication", "percentage") == 0:
        return 0.0
    if not lines or not size or not size["reference_added_lines"]:
        return None
    excess = max(0, lines - size.get("reference_duplicated_lines", 0))
    return 100.0 * min(1.0, excess / size["reference_added_lines"])


def _observed(receipt: dict[str, Any], metric: str, field: str) -> Any:
    measurement = receipt["metrics"][metric]
    value = measurement["value"]
    if measurement["state"] != "observed" or not isinstance(value, dict):
        return None
    return value.get(field)


def silencing_comments(files: dict[str, str]) -> int | None:
    """Comments in Python sources that tell a linter or type checker to stay quiet.

    None when a source cannot be tokenized, so the count is never a guess.
    """
    total = 0
    for content in files.values():
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(content).readline))
        except (tokenize.TokenError, SyntaxError):
            return None
        total += sum(
            token.type == tokenize.COMMENT and bool(_SILENCER.search(token.string))
            for token in tokens
        )
    return total


OverLimit = tuple[Counter[tuple[str, str]], Counter[tuple[str, str]]]


def over_limit_functions(receipt: dict[str, Any]) -> OverLimit | None:
    """Per file and function name, how many functions are over each limit.

    Python length is Lizard's code-line count, which leaves out comments,
    docstrings and blank lines.
    """
    output = receipt["tools"].get("lizard", {}).get("output")
    rows = output.get("functions") if isinstance(output, dict) else None
    if not isinstance(rows, list):
        return None
    complexity: Counter[tuple[str, str]] = Counter()
    length: Counter[tuple[str, str]] = Counter()
    size = "nloc" if receipt["language"] == "python" else "length"
    for row in rows:
        key = (row["path"], row["function"])
        complexity[key] += row["cyclomatic"] > _COMPLEXITY_LIMIT
        length[key] += row[size] > _LENGTH_LIMIT
    return complexity, length


def pushed_over_limit(current: OverLimit, start: OverLimit) -> Counter[tuple[str, str]]:
    """Functions over a limit now that were not over that limit at ``start``.

    A function that crossed both limits counts once. Comparing per function
    keeps one function crossing a limit from being cancelled by another
    dropping under it, or hidden behind the larger of two totals.
    """
    return (current[0] - start[0]) | (current[1] - start[1])


def grade_receipt_v2(
    receipt: dict[str, Any],
    reference_size: dict[str, Any] | None = None,
    previous: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Weighted v0.3 groups; an unmeasured group is left out, its weight shared.

    ``previous`` is the receipt of the stage this one was built on, so findings
    and duplication an earlier stage introduced are not counted again.
    ``reference_size`` carries the reference solution's counts and the stage's
    new over-limit functions.
    """
    validate_receipt(receipt)
    size = None if reference_size is None else validate_reference_size(reference_size)
    scores: dict[str, float | None] = dict.fromkeys(GROUPS)
    findings = _introduced_findings(receipt, previous)
    if findings is not None:
        findings += size.get("new_silencing_comments", 0) if size else 0
        scores["findings"] = _line(findings, 0, _MAX_FINDINGS)
    duplicated = _introduced_duplication(receipt, size, previous)
    if duplicated is not None:
        scores["duplication"] = _line(duplicated, 0, _MAX_DUPLICATION)
    if size and "new_over_limit_functions" in size:
        # The reference solution's own new over-limit functions are an
        # allowance, as its duplicated lines are.
        scores["complexity"] = _line(
            max(
                0,
                size["new_over_limit_functions"]
                - size.get("reference_new_over_limit_functions", 0),
            ),
            0,
            _MAX_NEW_OVER_LIMIT,
        )
    counted = {name: score for name, score in scores.items() if score is not None}
    weight = sum(GROUP_WEIGHTS[name] for name in counted)
    overall = (
        sum(GROUP_WEIGHTS[name] * score for name, score in counted.items()) / weight
        if counted
        else None
    )
    return {
        "rubric_version": RUBRIC_VERSION_V2,
        "comparison_profile": _comparison_profile(receipt),
        "receipt_id": receipt["id"],
        "categories": {
            name: {
                "score": score,
                "grade": letter(score) if score is not None else None,
                "state": "graded" if score is not None else "not-measured",
                "weight": GROUP_WEIGHTS[name],
            }
            for name, score in scores.items()
        },
        "missing": [name for name, score in scores.items() if score is None],
        "overall": overall,
        "grade": letter(overall) if overall is not None else None,
        "status": "diagnostic-only" if overall is not None else "incomplete",
    }


def summarize_grades(stages: list[dict[str, Any]]) -> dict[str, float | None]:
    """Equal-stage means require every stage, never a best-case partial average."""
    if not stages:
        return {name: None for name in (*CATEGORIES, "overall")}
    names = (*stages[0]["categories"], "overall")
    if any(
        stage.get("comparison_profile") != stages[0].get("comparison_profile")
        or stage.get("rubric_version") != stages[0].get("rubric_version")
        for stage in stages
    ):
        return dict.fromkeys(names)
    result: dict[str, float | None] = {}
    for name in names:
        values = [
            stage["overall"]
            if name == "overall"
            else stage["categories"][name]["score"]
            for stage in stages
        ]
        result[name] = (
            sum(values) / len(values)
            if values and all(value is not None for value in values)
            else None
        )
    return result
