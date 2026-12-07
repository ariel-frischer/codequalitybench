"""Report-only erosion share computed from retained Lizard function rows.

The erosion share is the fraction of complexity mass held by functions above
cyclomatic complexity 10 (the SlopCodeBench structural-erosion definition).
Each function weighs ``cyclomatic * sqrt(nloc)``::

    erosion_share = sum(weight of functions with cyclomatic > 10)
                    / sum(weight of all functions)

It is a diagnostic only: it reads existing analyzer receipts at report time,
never enters a display score, rubric or gate, and never alters receipt bytes.
Every case that cannot yield an honest 0..1 value abstains with ``value=None``,
a ``state`` from the analyzer-receipt vocabulary and a reason string.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from typing import Any

EROSION_THRESHOLD = 10
# Mirrors language_tools._MAX_DIAGNOSTICS (asserted equal by a test): the Lizard
# parser stops at this many rows and records ``count == len(rows)``, so a row
# list this long may have been truncated and cannot be trusted.
ROW_CAP = 1000
REFERENCE_UNAVAILABLE = (
    "reference-solution analyzer receipts are not retained in report inputs"
)

_ROW_FIELDS = ("cyclomatic", "nloc")


def _abstain(state: str, reason: str) -> dict[str, Any]:
    return {
        "state": state,
        "value": None,
        "unit": "share",
        "reason": reason,
        "scored": False,
    }


def _is_count(value: Any) -> bool:
    return type(value) is int and value >= 0


def _lizard_rows(
    receipt: Mapping[str, Any],
) -> tuple[list[Any] | None, dict[str, Any] | None]:
    """Return ``(rows, None)`` or ``(None, abstention)``."""
    metrics = receipt.get("metrics")
    metric = (
        metrics.get("cyclomatic_complexity") if isinstance(metrics, Mapping) else None
    )
    if isinstance(metric, Mapping) and metric.get("state") != "observed":
        state = metric.get("state")
        return None, _abstain(
            state if state in {"unsupported", "error", "not_requested"} else "error",
            "cyclomatic_complexity was not observed: "
            f"{metric.get('reason', 'no reason recorded')}",
        )
    tools = receipt.get("tools")
    tool = tools.get("lizard") if isinstance(tools, Mapping) else None
    if not isinstance(tool, Mapping):
        return None, _abstain(
            "unsupported", "receipt records no Lizard function rows for this language"
        )
    output = tool.get("output")
    if not isinstance(output, Mapping):
        return None, _abstain("error", "Lizard output is not a record")
    if output.get("state") == "error":
        return None, _abstain(
            "error", f"Lizard failed: {output.get('reason', 'no reason recorded')}"
        )
    rows = output.get("functions")
    if not isinstance(rows, list):
        return None, _abstain("unsupported", "Lizard output retains no function rows")
    count = output.get("count")
    if len(rows) >= ROW_CAP or (type(count) is int and count != len(rows)):
        return None, _abstain(
            "error",
            f"function rows were truncated at {ROW_CAP}; "
            "a share over a partial list is not reported",
        )
    return rows, None


def erosion_share(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Measure one receipt: ``value`` in 0..1, or ``None`` with state and reason.

    Zero functions abstain rather than report 0.0: a stage with no analyzable
    functions has no complexity mass to be eroded, and 0.0 would read as "clean".
    """
    rows, abstention = _lizard_rows(receipt)
    if abstention is not None:
        return abstention
    assert rows is not None
    if not rows:
        return _abstain("unsupported", "no functions were analyzed; share is undefined")
    total: list[float] = []
    eroded: list[float] = []
    for row in rows:
        if not isinstance(row, Mapping) or not all(
            _is_count(row.get(field)) for field in _ROW_FIELDS
        ):
            return _abstain(
                "error", "a Lizard function row lacks integer cyclomatic and nloc"
            )
        weight = row["cyclomatic"] * math.sqrt(row["nloc"])
        total.append(weight)
        if row["cyclomatic"] > EROSION_THRESHOLD:
            eroded.append(weight)
    mass = math.fsum(total)
    if mass == 0:
        return _abstain(
            "unsupported", "total complexity weight is 0; share is undefined"
        )
    return {
        "state": "observed",
        "value": math.fsum(eroded) / mass,
        "unit": "share",
        "reason": (
            "complexity mass (cyclomatic * sqrt(nloc)) held by functions with "
            f"cyclomatic > {EROSION_THRESHOLD}"
        ),
        "scored": False,
        "functions": len(rows),
        "eroded_functions": len(eroded),
    }


def _profile(receipt: Mapping[str, Any]) -> tuple[Any, ...] | None:
    tools = receipt.get("tools")
    tool = tools.get("lizard") if isinstance(tools, Mapping) else None
    if not isinstance(tool, Mapping):
        return None
    return (
        receipt.get("language"),
        tool.get("version"),
        tool.get("configuration_digest", tool.get("configuration")),
    )


def _difference(
    current: Mapping[str, Any],
    other: Mapping[str, Any] | None,
    current_receipt: Mapping[str, Any] | None,
    other_receipt: Mapping[str, Any] | None,
    *,
    missing_reason: str,
    label: str,
) -> dict[str, Any]:
    """Share points of ``current`` minus ``other``, abstaining unless comparable."""
    if other is None:
        return {"state": "not_requested", "value": None, "reason": missing_reason}
    if current["state"] != "observed" or other["state"] != "observed":
        return {
            "state": "unsupported",
            "value": None,
            "reason": f"{label} or current erosion share is not observed",
        }
    if (
        current_receipt is None
        or other_receipt is None
        or _profile(current_receipt) != _profile(other_receipt)
    ):
        return {
            "state": "unsupported",
            "value": None,
            "reason": f"{label} used a different language or Lizard version/configuration",
        }
    return {
        "state": "observed",
        "value": current["value"] - other["value"],
        "reason": f"current minus {label}, in share points",
    }


def erosion_series(
    receipts: Sequence[Mapping[str, Any] | None],
    *,
    references: Sequence[Mapping[str, Any] | None] | None = None,
) -> list[dict[str, Any]]:
    """Per-stage measurements, in stage order, with change from the prior stage.

    ``receipts`` holds one analyzer receipt (or ``None``) per stage. The prior
    stage is the immediately preceding entry; if it abstained, the change does
    too. ``references`` optionally supplies same-stage reference-solution
    receipts; report inputs do not retain them today, so ``None`` yields an
    explicit "not available" rather than a computed difference.
    """
    if references is not None and len(references) != len(receipts):
        raise ValueError("references must align one-to-one with stage receipts")
    results: list[dict[str, Any]] = []
    for index, receipt in enumerate(receipts):
        current = (
            _abstain("not_requested", "static metrics not observed for this stage")
            if receipt is None
            else erosion_share(receipt)
        )
        delta = (
            {"state": "not_requested", "value": None, "reason": "no previous stage"}
            if index == 0
            else _difference(
                current,
                results[index - 1],
                receipt,
                receipts[index - 1],
                missing_reason="no previous stage",
                label="previous-stage erosion share",
            )
        )
        if references is None:
            reference: dict[str, Any] = {
                "state": "unsupported",
                "value": None,
                "difference": None,
                "reason": REFERENCE_UNAVAILABLE,
            }
        else:
            reference_receipt = references[index]
            reference_measure = (
                erosion_share(reference_receipt)
                if reference_receipt is not None
                else None
            )
            difference = _difference(
                current,
                reference_measure,
                receipt,
                reference_receipt,
                missing_reason="no reference receipt for this stage",
                label="reference erosion share",
            )
            reference = {
                "state": difference["state"],
                "value": reference_measure["value"] if reference_measure else None,
                "difference": difference["value"],
                "reason": difference["reason"],
            }
        results.append(
            {**current, "change_from_previous": delta, "reference": reference}
        )
    return results
