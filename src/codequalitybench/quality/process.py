"""Bounded deterministic derivation of retained trajectory process evidence."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ProcessAnalysis:
    edit_attempts: int | None
    repeated_edits: int | None
    reversals: int | None
    corrections: int | None
    rework_cycles: int | None
    coverage: str
    event_references: tuple[str, ...]
    limitations: tuple[str, ...]


def analyze_process(trajectory: dict[str, Any] | None) -> ProcessAnalysis:
    if not isinstance(trajectory, dict) or not isinstance(
        trajectory.get("events"), list
    ):
        return ProcessAnalysis(
            None,
            None,
            None,
            None,
            None,
            "unavailable",
            (),
            ("trajectory evidence unavailable",),
        )
    valid: list[dict[str, Any]] = []
    limitations: list[str] = []
    for event in trajectory["events"]:
        if (
            not isinstance(event, dict)
            or not isinstance(event.get("id"), str)
            or not isinstance(event.get("sequence"), int)
        ):
            limitations.append("unsupported trajectory event omitted")
            continue
        valid.append(event)
    valid.sort(key=lambda item: (item["sequence"], item["id"]))
    ids = [item["id"] for item in valid]
    if len(ids) != len(set(ids)):
        return ProcessAnalysis(
            None,
            None,
            None,
            None,
            None,
            "invalid",
            tuple(sorted(set(ids))),
            ("duplicate event identities",),
        )
    edit_paths: list[str] = []
    edits = reversals = corrections = 0
    for event in valid:
        kind = event.get("kind")
        if kind == "edit":
            edits += 1
            if isinstance(event.get("path"), str):
                edit_paths.append(event["path"])
        elif kind in {"revert", "reversal"}:
            reversals += 1
        elif kind in {"correction", "fix"}:
            corrections += 1
    repeated = len(edit_paths) - len(set(edit_paths))
    coverage = "complete" if trajectory.get("complete") is True else "truncated"
    if coverage == "truncated":
        limitations.append(
            "trajectory is truncated; unobserved activity is not inferred"
        )
    return ProcessAnalysis(
        edits,
        repeated,
        reversals,
        corrections,
        reversals + corrections,
        coverage,
        tuple(ids),
        tuple(sorted(set(limitations))),
    )
