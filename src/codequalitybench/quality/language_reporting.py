"""Shared-receipt static metric tables for private benchmark reports."""

from __future__ import annotations

import html
import json
from collections import defaultdict
from typing import Any

from codequalitybench.quality.erosion_share import EROSION_THRESHOLD, erosion_series
from codequalitybench.quality.language_grading import (
    CATEGORIES,
    FORMULAS,
    FORMULAS_V2,
    GROUP_WEIGHTS,
    GROUPS,
    RUBRIC_VERSION,
    RUBRIC_VERSION_V2,
    grade_receipt,
    grade_receipt_v2,
    letter,
    summarize_grades,
)
from codequalitybench.quality.language_metrics import (
    METRICS,
    evidence_projection,
    evidence_text,
    validate_receipt,
)


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _numbers(value: Any) -> dict[str, int | float]:
    if type(value) in (int, float):
        return {"value": value}
    if isinstance(value, dict):
        return {key: item for key, item in value.items() if type(item) in (int, float)}
    return {}


def _value(measurement: dict[str, Any]) -> str:
    if measurement["state"] != "observed":
        return _escape(measurement["state"])
    value = measurement["value"]
    numbers = _numbers(value)
    if numbers:
        return _escape(
            ", ".join(f"{key}: {number:g}" for key, number in sorted(numbers.items()))
        )
    if isinstance(value, list):
        return f"{len(value)} records; inspect evidence"
    return "Inspect structured evidence"


def _grade_cell(score: float | None) -> str:
    if score is None:
        return '<td><span class="status-muted">Not graded</span></td>'
    status = "positive" if score >= 80 else "caution" if score >= 60 else "negative"
    return f'<td><strong class="status-{status}">{letter(score)}</strong> <small>{score:.0f}/100</small></td>'


def _grade_table(stages: list[dict[str, Any]], weighted: bool) -> str:
    names = GROUPS if weighted else CATEGORIES
    grades: list[dict[str, Any]] = []
    rows = []
    previous: dict[str, Any] | None = None
    for stage in stages:
        outcome = stage.get("outcome", {})
        receipt = outcome.get("language_metrics")
        grade: dict[str, Any] = (
            {
                "categories": {name: {"score": None} for name in names},
                "overall": None,
            }
            if not receipt
            else grade_receipt_v2(receipt, outcome.get("reference_size"), previous)
            if weighted
            else grade_receipt(receipt)
        )
        grades.append(grade)
        previous = receipt or previous
        scores = [grade["categories"][name]["score"] for name in names]
        rows.append(
            f'<tr><th scope="row">{_escape(stage["stage_id"])}</th>'
            + "".join(_grade_cell(value) for value in (*scores, grade["overall"]))
            + "</tr>"
        )
    combined = summarize_grades(grades)
    rows.append(
        '<tr><th scope="row">All stages</th>'
        + "".join(_grade_cell(combined[name]) for name in (*names, "overall"))
        + "</tr>"
    )
    headings = (
        (
            f"New lint and type findings ({GROUP_WEIGHTS['findings']})",
            f"New duplication ({GROUP_WEIGHTS['duplication']})",
            f"New over-limit functions ({GROUP_WEIGHTS['complexity']})",
        )
        if weighted
        else ("Complexity", "Duplication", "Lint", "Type checks")
    )
    return (
        '<div class="data-table-wrap"><table><thead><tr><th>Stage</th>'
        + "".join(f"<th>{_escape(heading)}</th>" for heading in headings)
        + "<th>Overall</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div>"
    )


def _upstream_comparison(receipt: dict[str, Any]) -> str:
    comparison = receipt.get("upstream_comparison")
    if not isinstance(comparison, dict):
        return ""
    scopes = comparison.get("scopes")
    if not isinstance(scopes, dict):
        return ""
    rows: list[str] = []
    for name, scope in sorted(scopes.items()):
        if not isinstance(scope, dict):
            continue
        if scope.get("state") == "comparable":
            counts = ", ".join(
                f"{key} {len(scope.get(key, []))}"
                for key in ("unchanged", "introduced", "resolved")
            )
            detail = f"Comparable: {counts}"
        else:
            detail = f"Withheld: {scope.get('reason', 'scope unavailable')}"
        rows.append(
            f'<tr><th scope="row">{_escape(name)}</th><td>{_escape(detail)}</td></tr>'
        )
    if not rows:
        return ""
    return (
        "<details><summary>Scope and unavailable evidence</summary>"
        "<p>Pinned-upstream finding changes are diagnostic only. Incomparable analyzer, path, or missingness scopes are withheld.</p>"
        '<div class="data-table-wrap"><table><thead><tr><th>Finding scope</th><th>Comparison</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></div></details>"
    )


def _stage_receipt(stage: dict[str, Any]) -> dict[str, Any] | None:
    outcome = stage.get("outcome", {})
    receipt = outcome.get("language_metrics") if isinstance(outcome, dict) else None
    return receipt if isinstance(receipt, dict) else None


def _erosion_paragraph(entry: dict[str, Any]) -> str:
    """Diagnostic-only erosion share line for one stage card."""
    if entry["state"] == "observed":
        observed = (
            f"{entry['value'] * 100:.1f}% "
            f"({entry['eroded_functions']} of {entry['functions']} functions above "
            f"complexity {EROSION_THRESHOLD})"
        )
    else:
        observed = f"withheld ({entry['state']}: {entry['reason']})"
    change = entry["change_from_previous"]
    if change["state"] == "observed":
        change_text = f"{change['value'] * 100:+.1f} points"
    else:
        change_text = f"not available ({change['reason']})"
    reference = entry["reference"]
    if reference["difference"] is not None:
        reference_text = f"{reference['difference'] * 100:+.1f} points vs reference"
    else:
        reference_text = f"not available ({reference['reason']})"
    return (
        f"<p>Erosion share (diagnostic, not scored): {_escape(observed)}. "
        f"Change from prior stage: {_escape(change_text)}. "
        f"Reference: {_escape(reference_text)}.</p>"
    )


def render_language_metrics(
    stages: list[dict[str, Any]], *, task_id: str, weighted: bool = False
) -> str:
    """Render no new section for historical bundles without analyzer receipts.

    ``weighted`` selects the bench scoring v0.3 groups; otherwise the earlier
    four equal-weight categories.
    """
    if not any("language_metrics" in stage.get("outcome", {}) for stage in stages):
        return ""
    cards = []
    erosion = erosion_series([_stage_receipt(stage) for stage in stages])
    summaries: dict[tuple[str, ...], list[float | int]] = defaultdict(list)
    for stage, erosion_entry in zip(stages, erosion, strict=True):
        outcome = stage.get("outcome", {})
        receipt = outcome.get("language_metrics")
        title = _escape(stage["stage_id"])
        if receipt is None:
            cards.append(
                f"<h3>{title}</h3><p>Static metrics not observed for this stage.</p>"
            )
            continue
        source_digest = outcome.get("source_digest")
        binding = outcome.get("source_archive_binding")
        if (
            isinstance(binding, dict)
            and binding.get("schema_version") == "retained-source-archive-binding-v1"
            and binding.get("archive_digest") == source_digest
        ):
            # A stage recorded by its archive digest; the backfill verified the
            # selected files against that archive's members.
            source_digest = binding.get("selected_source_digest")
        if source_digest is None:
            raise ValueError(
                "analyzer report requires an independent stage source digest"
            )
        validate_receipt(receipt, source_digest=source_digest)
        context = receipt["context"]
        if context["task_id"] != task_id or context["stage_id"] != stage["stage_id"]:
            raise ValueError("analyzer report task/stage context mismatch")
        expected_identity = outcome.get("stage_identity") or stage.get("grade", {}).get(
            "stage_identity"
        )
        if (
            expected_identity is not None
            and expected_identity != context["stage_identity"]
        ):
            raise ValueError("analyzer report stage identity mismatch")
        projection = evidence_projection(receipt)
        rows = []
        for name in METRICS:
            measurement = projection["metrics"][name]
            tool = projection["tools"].get(measurement["tool"], {})
            tool_label = (
                f"{measurement['tool']} {tool.get('version', '')}"
                if tool
                else "Not applicable"
            )
            rows.append(
                f'<tr><th scope="row">{_escape(name)}</th><td>{_value(measurement)}</td>'
                f"<td>{_escape(measurement['unit'])}</td><td>{_value(projection['deltas'][name])}</td>"
                f"<td>{_escape(tool_label)}</td></tr>"
            )
            if measurement["state"] == "observed":
                for statistic, number in _numbers(measurement["value"]).items():
                    key = (
                        projection["language"],
                        name,
                        statistic,
                        measurement["unit"],
                        tool_label,
                        tool.get("configuration_digest", ""),
                    )
                    summaries[key].append(number)
        cards.append(
            f"<h3>{title} / {_escape(projection['language'])}</h3>"
            '<div class="data-table-wrap"><table><thead><tr><th>Metric</th><th>Observation</th><th>Unit</th><th>Change from prior stage</th><th>Analyzer</th></tr></thead><tbody>'
            + "".join(rows)
            + "</tbody></table></div>"
            + f"<p>Stage churn: {_value(projection['churn'])}</p>"
            + _erosion_paragraph(erosion_entry)
            + _upstream_comparison(receipt)
            + "<details><summary>Metric definitions, findings, ranges and shared judge evidence</summary><pre>"
            + _escape(evidence_text(receipt))
            + "</pre></details>"
            + "<details><summary>Versioned analyzer receipt</summary><pre>"
            + _escape(json.dumps(receipt, sort_keys=True, indent=2))
            + "</pre></details>"
        )
    summary_rows = []
    for (language, name, statistic, unit, tool, config), values in sorted(
        summaries.items()
    ):
        summary_rows.append(
            f"<tr><th>{_escape(language)} / {_escape(name)} / {_escape(statistic)}</th>"
            f"<td>{len(values)} / {len(stages)} stages</td><td>{min(values):g} to {max(values):g}</td>"
            f"<td>{_escape(unit)}</td><td>{_escape(tool)}<br><small>{_escape(config)}</small></td></tr>"
        )
    summary = (
        (
            "<h3>All-stage measurement ranges</h3><p>Ranges across observed stage snapshots, not summed code or quality scores. Different languages, analyzer versions and configurations remain separate. Missing stages are not zero.</p>"
            '<div class="data-table-wrap"><table><thead><tr><th>Metric / statistic</th><th>Observed coverage</th><th>Minimum to maximum</th><th>Unit</th><th>Comparable tool profile</th></tr></thead><tbody>'
            + "".join(summary_rows)
            + "</tbody></table></div>"
        )
        if summary_rows
        else "<p>No comparable numeric summaries were observed.</p>"
    )
    return (
        '<section class="report-section" aria-labelledby="static-metrics-heading"><p class="section-index">Deterministic analysis</p>'
        '<h2 id="static-metrics-heading">Code-quality grades</h2><p class="section-intro"><strong>Static-analysis heuristic (all stages).</strong> Rule-based grades are diagnostics, not change quality. '
        + (
            "Overall weights the groups by the number beside each heading; a group that was not measured is left out and the rest share its weight. "
            if weighted
            else "Overall gives each category equal weight. "
        )
        + "Correctness and optional LLM assessment remain separate.</p>"
        + _grade_table(stages, weighted)
        + "<details><summary>How these grades are calculated</summary>"
        + f"<p>Heuristic display rubric {_escape(RUBRIC_VERSION_V2 if weighted else RUBRIC_VERSION)}, not a calibrated benchmark score. Scores are clamped to 0–100. A ≥90, B ≥80, C ≥70, D ≥60, otherwise F. "
        + (
            "A missing measurement is not zero: its group is left out of that stage's overall. "
            if weighted
            else "Missing measurements are not zero and withhold the overall grade. "
        )
        + "All stages uses an equal-stage mean, not a sum.</p><ul>"
        + "".join(
            f"<li>{_escape(name.title())}: {_escape(formula)}.</li>"
            for name, formula in (FORMULAS_V2 if weighted else FORMULAS).items()
        )
        + "</ul><p>LOC and file size provide context only. These grades never change correctness, safety or eligibility.</p></details>"
        + "<p><strong>Erosion share (diagnostic, not scored).</strong> The share of complexity mass held by functions above cyclomatic complexity "
        + f"{EROSION_THRESHOLD}, where each function weighs cyclomatic complexity times the square root of its NLOC, computed from the retained Lizard function rows. It never enters a grade, correctness or safety gate. It is withheld when function rows are absent, truncated at the analyzer row cap, or carry no complexity weight.</p>"
        + "<details><summary>Detailed measurements, findings and provenance</summary>"
        + summary
        + "".join(cards)
        + "</details>"
        + "</section>"
    )
