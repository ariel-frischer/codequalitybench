"""HTML sections for benchmark report scores, scope, metrics and evidence."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from codequalitybench.pilot.benchmark_report_inputs import (
    _MISSING,
    BenchmarkBundle,
    ReportInputError,
    _pretty,
    _safe_relative_link,
)
from codequalitybench.pilot.benchmark_report_scoring import (
    CURRENT_SCORING_VERSION,
    FINAL_WITHHELD_REASONS,
    _all_stage_withheld_reason,
    _complete_expected_stage_coverage,
    _correctness_kind,
    _display_score_summary,
    _format_rating_mean,
    _judge_stage_records,
    _observed_initial_stage_score,
    _required_stage_count,
    _stage_passed,
    _StageDisplayScore,
    correctness_text,
    judge_dimensions_label,
    normalize_judge_score,
)
from codequalitybench.pilot.benchmark_report_values import (
    _checks_markup,
    _cleanup_status,
    _cleanup_text,
    _copy_panel,
    _count_with_unit,
    _display,
    _escape,
    _escape_text,
    _format_count,
    _format_duration,
    _format_usd,
    _humanize,
    _identity_value,
    _lifecycle_state,
    _pick,
    _stage_grade_status,
    _stage_measurement,
    _stages,
    _status_class,
    _status_markup,
    _status_text,
)
from codequalitybench.pilot.code_highlight import _highlight_code, _language_class
from codequalitybench.quality.language_grading import (
    RUBRIC_VERSION,
    RUBRIC_VERSION_V2,
)


def _current(version: str) -> bool:
    return version == CURRENT_SCORING_VERSION


def _rubric(version: str) -> str:
    return RUBRIC_VERSION_V2 if _current(version) else RUBRIC_VERSION


def _completion_label(status: object, stages: Sequence[Mapping[str, Any]]) -> str:
    count = len(stages)
    noun = "stage" if count == 1 else "stages"
    return f"{_status_text(status)} · {count} {noun}"


def _format_score_100(value: Decimal | None) -> str:
    if value is None:
        return "Withheld"
    rounded = value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    rendered = format(rounded, "f").rstrip("0").rstrip(".")
    return f"{rendered} / 100"


def _score_markup(value: Decimal | None) -> str:
    if value is None:
        return '<span class="score-withheld">Withheld</span>'
    return f'<span class="score-cell">{_escape(_format_score_100(value))}</span>'


def _structural_markup(score: _StageDisplayScore) -> str:
    if score.structural is None:
        return _score_markup(None)
    grade = f"{score.structural_grade} · " if score.structural_grade else ""
    return f'<span class="score-cell">{_escape(grade + _format_score_100(score.structural))}</span>'


def _judge_markup(score: _StageDisplayScore) -> str:
    if score.judge_invalid:
        value = '<span class="score-withheld">Invalid judge rating</span>'
    elif score.judge is None:
        value = '<span class="score-withheld">Withheld</span>'
    else:
        value = f'<span class="score-cell">{_escape(_format_rating_mean(score.judge))}</span>'
    if score.judge_total:
        value += (
            f'<span class="metric-note">{score.judge_rated}/{score.judge_total} '
            "dimensions assessed</span>"
        )
    if score.judge_levels:
        levels = judge_dimensions_label(
            {name: level for name, level in score.judge_levels}
        )
        value += f'<span class="metric-note judge-dimensions">{_escape(levels)}</span>'
    if score.judge_integrity is not None:
        value += (
            '<span class="metric-note judge-integrity">Integrity concern: '
            f"{_escape(score.judge_integrity)}</span>"
        )
    if score.false_pass:
        value += (
            '<span class="metric-note false-pass">False pass: visible tests '
            "passed, hidden checks failed (report only)</span>"
        )
    elif score.visible is not None:
        value += (
            '<span class="metric-note visible-tests">Visible tests: '
            f"{_escape(score.visible)}</span>"
        )
    return value


def _final_markup(value: Decimal | None, reason: str | None) -> str:
    markup = _score_markup(value)
    if value is None and reason in FINAL_WITHHELD_REASONS:
        markup += f'<span class="metric-note">{_escape(FINAL_WITHHELD_REASONS[reason])}</span>'
    return markup


def _coverage_label(
    bundle: BenchmarkBundle, stages: Sequence[Mapping[str, Any]]
) -> str:
    required, declared = _required_stage_count(bundle, stages)
    passed = sum(1 for stage in stages if _stage_passed(stage))
    missing = max(required - len(stages), 0)
    ungraded = sum(1 for stage in stages if _stage_grade_status(stage) is _MISSING)
    if missing:
        return (
            f"{passed}/{required} stages passed; "
            f"{missing} stage{'s' if missing != 1 else ''} not observed"
        )
    if ungraded:
        return (
            f"{passed}/{required} stages passed; "
            f"{ungraded} stage{'s' if ungraded != 1 else ''} not graded"
        )
    if not stages:
        return "Not observed"
    if declared or len(stages) == required:
        return f"{passed}/{required} stages passed"
    return f"{passed}/{len(stages)} stages passed"


def _render_stage_evolution(stages: Sequence[Mapping[str, Any]]) -> str:
    if not stages:
        return ""
    seen_checks: set[str] = set()
    items: list[str] = []
    for index, stage in enumerate(stages, 1):
        stage_id = str(stage.get("stage_id", index))
        outcome = stage.get("outcome")
        grade = stage.get("grade")
        outcome = outcome if isinstance(outcome, Mapping) else {}
        grade = grade if isinstance(grade, Mapping) else {}
        raw_checks = grade.get("expected_tests", [])
        checks = (
            [item for item in raw_checks if isinstance(item, str)]
            if isinstance(raw_checks, list)
            else []
        )
        added = [item for item in checks if item not in seen_checks]
        seen_checks.update(checks)
        label = _pick(outcome, "stage_title", "title", "name")
        if not isinstance(label, str) or not label.strip():
            names = [
                item.rsplit(".", 1)[-1]
                .removeprefix("test_")
                .replace("_", " ")
                .capitalize()
                for item in added
            ]
            label = (
                " + ".join(names[:2])
                if names
                else stage_id.replace("_", " ").capitalize()
            )
        state = _correctness_kind(stage)
        items.append(
            f'<li><a href="#stage-score-{index}" title="Stage {index}: {_escape(stage_id)} · {_escape(state)}">'
            f'<span class="stage-status is-{_escape(state)}" role="img" aria-label="{_escape(state)}"></span>'
            f"<strong>{_escape(label)}</strong></a></li>"
        )
    return (
        '<nav class="stage-evolution" aria-label="Task evolution"><ol>'
        + "".join(items)
        + "</ol></nav>"
    )


def _render_deterministic_summary(bundle: BenchmarkBundle) -> str:
    stages = _stages(bundle)
    records = _judge_stage_records(bundle.judge or {})
    summary = _display_score_summary(bundle, records)
    all_stages = _coverage_label(bundle, stages)
    rows: list[str] = []
    for index, score in enumerate(summary.stages, 1):
        detail = score.correctness_detail
        correctness = (
            f'<span class="status {_status_class(correctness_text(detail))}">'
            f"{_escape(correctness_text(detail))}</span>"
        )
        rows.append(
            f'<tr id="stage-score-{index}">'
            f'<th scope="row">{_escape(score.stage_id)}</th>'
            f"<td>{correctness}</td>"
            f"<td>{_structural_markup(score)}</td>"
            f"<td>{_score_markup(score.deterministic)}</td>"
            f"<td>{_judge_markup(score)}</td>"
            f"<td>{_final_markup(score.final, score.final_reason)}</td>"
            "</tr>"
        )
    complete_pass = bool(stages) and all(_stage_passed(stage) for stage in stages)
    summary_class = (
        "status-positive"
        if summary.complete_coverage and complete_pass
        else "status-caution"
    )
    all_status = f'<span class="status {summary_class}">{_escape(all_stages)}</span>'
    if not _complete_expected_stage_coverage(bundle, stages):
        all_status += (
            f'<span class="metric-note">{_escape(_all_stage_withheld_reason(bundle, stages))}'
            "</span>"
        )
    judge_overall = (
        _escape(_format_rating_mean(summary.judge_overall))
        if summary.judge_overall is not None
        else '<span class="score-withheld">Withheld</span>'
    )
    rows.append(
        f'<tr><th scope="row">All stages</th><td>{all_status}</td>'
        f"<td>{_score_markup(summary.structural_overall)}</td>"
        f"<td>{_score_markup(summary.deterministic_overall)}</td>"
        f"<td>{judge_overall}</td>"
        f"<td>{_final_markup(summary.final_overall, summary.final_reason)}</td></tr>"
    )
    if not stages:
        rows = [
            (
                '<tr><th scope="row">All stages</th><td>Not observed</td>'
                '<td colspan="4"><span class="score-withheld">All display scores withheld.</span></td></tr>'
            ),
        ]
    coverage_note = (
        "Correctness is the headline: stage behavioral checks and preservation of "
        "prior or declared regression checks, with counts. Deterministic (D) and LLM "
        "judge (J) values are diagnostics shown for passed and failed stages alike. "
        "The quality composite (F) is secondary and only computed for passing stages. "
        f"Structural subtotal is derived from the retained analyzer receipt via {_rubric(summary.scoring_version)}; "
        "native judge means remain on their original 1–5 scale. Missing evidence is withheld."
    )
    coverage_note = coverage_note + (
        " Required stages are counted when recorded; missing stages are not treated as passed."
        if _required_stage_count(bundle, stages)[1]
        else " Only observed stages are shown when an expected count is not declared."
    )
    return (
        '<section class="report-section" aria-labelledby="deterministic-heading">'
        '<p class="section-index">Grading summary</p>'
        '<h2 id="deterministic-heading">Stage scores</h2>'
        f'<p class="section-intro">{_escape(coverage_note)}</p>'
        '<div class="data-table-wrap"><table class="deterministic-summary">'
        "<caption>Per-stage correctness headline, then diagnostic quality, judge ratings "
        "and the secondary quality composite.</caption>"
        '<thead><tr><th scope="col">Stage</th><th scope="col">Correctness</th>'
        '<th scope="col">Structural subtotal</th><th scope="col">Deterministic diagnostic</th>'
        '<th scope="col">LLM judge</th><th scope="col">Quality composite (secondary)</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></div></section>"
    )


def _report_icon(kind: str) -> str:
    paths = {
        "task": '<rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 3h6v4H9zM9 12h6M9 16h4"/>',
        "model": '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4M10 10h4v4h-4z"/>',
        "effort": '<path d="M4 19a9 9 0 1 1 16 0M12 13l5-5M5 13h1M18 13h1M12 5v1"/><circle cx="12" cy="13" r="1.5"/>',
        "agent": '<rect x="4" y="7" width="16" height="13" rx="3"/><path d="M12 3v4M2 12h2M20 12h2M9 16h6"/><circle cx="9" cy="12" r=".8"/><circle cx="15" cy="12" r=".8"/>',
        "deterministic": '<path d="M4 12.5 9 17l11-12"/><path d="M5 4h4M5 8h3M5 12h2"/>',
        "judge": '<path d="M12 3 3.5 7.5 12 12l8.5-4.5L12 3Z"/><path d="M6 10.5V16c2.3 2.2 9.7 2.2 12 0v-5.5M20.5 8v6"/>',
        "combined": '<circle cx="12" cy="12" r="8.5"/><path d="m8 12 2.5 2.5L16.5 9"/>',
        "correctness": '<path d="M12 3 4.5 6v5.5c0 4.6 3.1 8.3 7.5 9.5 4.4-1.2 7.5-4.9 7.5-9.5V6L12 3Z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>',
    }
    path = paths[kind]
    return (
        '<svg class="score-card-icon" viewBox="0 0 24 24" fill="none" '
        'stroke="currentColor" stroke-width="1.7" stroke-linecap="round" '
        f'stroke-linejoin="round" aria-hidden="true" focusable="false">{path}</svg>'
    )


def _lifecycle_correctness_value(correctness: Mapping[str, Any]) -> tuple[str, str]:
    status = str(correctness.get("status"))
    label = {
        "passed": "Passed",
        "failed": "Failed",
        "incomplete": "Incomplete",
        "missing": "Not graded",
    }.get(status, "Not graded")
    note = f"{correctness.get('stages_passed')}/{correctness.get('stages_total')} stages passed"
    if correctness.get("checks_total") is not None:
        note += (
            f" · {correctness.get('checks_passed')}/{correctness.get('checks_total')} "
            "behavioral + regression checks"
        )
    return label, note


def _judge_card_value(judge: Decimal | None, invalid: bool) -> str:
    if invalid:
        return "Invalid"
    if judge is None:
        return "Withheld"
    return _format_score_100(normalize_judge_score(judge))


def _final_card_value(
    final: Decimal | None, reason: str | None, version: str
) -> tuple[str, str]:
    shares = (
        "judge − 10% of the deterministic shortfall"
        if _current(version)
        else "50% deterministic + 50% judge"
    )
    note = f"Secondary · {shares} · passing cells only"
    if final is None and reason in FINAL_WITHHELD_REASONS:
        return "Withheld", f"{note}; {FINAL_WITHHELD_REASONS[reason]}"
    return _format_score_100(final), note


def _render_score_cards(bundle: BenchmarkBundle) -> str:
    records = _judge_stage_records(bundle.judge or {})
    summary = _display_score_summary(bundle, records)
    observed_stage = _observed_initial_stage_score(bundle, summary)
    coverage = {(stage.judge_rated, stage.judge_total) for stage in summary.stages}
    judge_note = "Coverage varies or is missing · (native rating − 1) × 25; original /5 in details"
    if len(coverage) == 1:
        rated, total = next(iter(coverage))
        judge_note = (
            "No judge dimensions observed"
            if total == 0
            else f"{rated}/{total} dimensions per stage · (native rating − 1) × 25; original /5 in details"
        )
    if any(stage.judge_invalid for stage in summary.stages):
        judge_note = "Invalid recorded rating · judge score withheld"
    destinations = {
        "correctness": "deterministic-heading",
        "deterministic": "deterministic-heading",
        "judge": "judge-heading",
        "combined": "deterministic-heading",
    }
    correctness_value, correctness_note = _lifecycle_correctness_value(
        summary.correctness
    )
    if observed_stage is None:
        score_deck_label = "All-stage display scores"
        final_value, final_note = _final_card_value(
            summary.final_overall, summary.final_reason, summary.scoring_version
        )
        cards = (
            ("correctness", "Correctness", correctness_value, correctness_note),
            (
                "deterministic",
                "Deterministic diagnostic",
                _format_score_100(summary.deterministic_overall),
                "All expected stages · receipt-backed structural quality",
            ),
            (
                "judge",
                "LLM judge diagnostic",
                _judge_card_value(
                    summary.judge_overall,
                    any(stage.judge_invalid for stage in summary.stages),
                ),
                judge_note,
            ),
            ("combined", "Quality composite (secondary)", final_value, final_note),
        )
    else:
        score_deck_label = "Observed initial-stage diagnostic scores"
        scoped_note = (
            "Observed initial stage only · diagnostic; lifecycle aggregate withheld"
        )
        deterministic_note = scoped_note
        if observed_stage.structural is None:
            deterministic_note += "; Structural grade incomplete"
        elif observed_stage.deterministic is None:
            deterministic_note += "; Deterministic diagnostic unavailable"
        final_value, final_note = _final_card_value(
            observed_stage.final, observed_stage.final_reason, summary.scoring_version
        )
        cards = (
            (
                "correctness",
                "Correctness",
                correctness_value,
                f"{scoped_note}; {correctness_text(observed_stage.correctness_detail)}",
            ),
            (
                "deterministic",
                "Deterministic diagnostic",
                _format_score_100(observed_stage.deterministic),
                deterministic_note,
            ),
            (
                "judge",
                "LLM judge diagnostic",
                _judge_card_value(observed_stage.judge, observed_stage.judge_invalid),
                f"{scoped_note}; {judge_note}",
            ),
            (
                "combined",
                "Quality composite (secondary)",
                final_value,
                f"{scoped_note}; {final_note}",
            ),
        )
    return (
        f'<section class="score-deck" aria-label="{_escape(score_deck_label)}">'
        + "".join(
            f'<a class="score-card score-card-{kind}" href="#{destinations[kind]}">{_report_icon(kind)}'
            f"<div><h2>{_escape(title)}</h2>"
            f'<span class="score-value">{_escape(value)}</span>'
            f'<span class="metric-note">{_escape(note)}</span></div></a>'
            for kind, title, value, note in cards
        )
        + "</section>"
        '<details class="score-method"><summary>Display score method</summary>'
        f"<p>Heuristic display version correctness-first-display-v2, structural rubric {_escape(_rubric(summary.scoring_version))}, "
        f"bench scoring v{_escape(summary.scoring_version)}. "
        "Correctness is the headline: each stage must pass its behavioral checks and "
        "keep prior-stage or declared regression checks passing. Deterministic (D) "
        "equals the retained structural receipt overall and the LLM judge (J) is the "
        "native 1–5 mean; both are diagnostics shown for passing and failing stages. "
        + (
            "J weights the rated dimensions (abstraction fit 25, boundaries 25, "
            "simplicity 20, scope discipline 15, readability 10, flexibility 5; test "
            "clarity is shown, not scored). The secondary quality composite "
            "F = J100 − 0.10 × (100 − D), never below 0, where J100 = (J − 1) × 25 "
            if _current(summary.scoring_version)
            else "The secondary quality composite F = 50% D + 50% J100, where J100 = (J − 1) × 25 "
        )
        + "maps 1/5 to 0 and 5/5 to 100, is computed only for "
        "passing stages with valid evidence; a correctness failure, missing evidence or "
        "any judge rating that is not 1.0–5.0 in tenths withholds F with a reason. "
        "Abstained judge dimensions are excluded, never treated as zero. "
        "Incomparable analyzer profiles and incomplete expected-stage coverage withhold the "
        "affected all-stage value. "
        "When only the initial stage is observed, headline cards show its retained "
        "stage-local diagnostics with an explicit scope; all-stage aggregates remain withheld. "
        "This is a current display derivation, not a historical judge-authored "
        "aggregate or eligibility decision; ordinal rubric levels are not interval measurements. "
        "The arithmetic is not a v2 rubric aggregate or treatment comparison. "
        + (
            ""
            if _current(summary.scoring_version)
            else "Every rated dimension, flexibility included, counts in the stage "
            "mean; only when a run's judged stages disagree on carrying flexibility "
            "(historical receipts) is it excluded from every stage of that run."
        )
        + "</p></details>"
    )


def _render_identity(bundle: BenchmarkBundle) -> str:
    items = (
        ("Task", _identity_value(bundle, "task_id", "task", "benchmark_id")),
        ("Model", _identity_value(bundle, "model", "model_id")),
        ("Effort", _identity_value(bundle, "effort", "reasoning_effort")),
        (
            "Agent",
            _identity_value(
                bundle, "agent", "agent_profile", "runner", "inner_harness"
            ),
        ),
    )
    return (
        '<div id="run-identity" class="identity-bar compact-metadata" '
        'aria-label="Run identity">'
        + "".join(
            f'<div class="identity-item">{_report_icon(label.lower())}<span>{_escape(label)}</span><code>{_escape(_display(value))}</code></div>'
            for label, value in items
        )
        + "</div>"
    )


def _render_scope(bundle: BenchmarkBundle) -> str:
    scope = _pick(bundle.manifest, "scope", "controls", "limits")
    if scope is _MISSING:
        return '<p class="quiet">Scope and limits: Not observed</p>'
    if not isinstance(scope, Mapping):
        return f"<p>Scope and limits: <code>{_escape(_display(scope))}</code></p>"

    known_fields = (
        (("classification",), "Run type", "text"),
        (("authentication", "auth_route"), "Authentication", "text"),
        (("conversation_mode", "context_mode"), "Context", "text"),
        (("stages", "stage_count"), "Stages", "stages"),
        (("attempt", "attempt_number"), "Attempt", "attempt"),
        (
            ("stage_wall_seconds", "stage_timeout_seconds"),
            "Stage wall limit",
            "duration",
        ),
        (
            ("workload_timeout_seconds", "timeout_seconds"),
            "Workload timeout",
            "duration",
        ),
        (("agent_step_limit", "step_limit"), "Agent step limit", "steps"),
        (("requests_per_stage_limit",), "Requests per stage", "requests_per_stage"),
        (("request_limit",), "Request limit", "requests"),
        (
            (
                "per_effort_cumulative_api_equivalent_guard_usd",
                "api_equivalent_guard_usd",
            ),
            "API-equivalent spend guard",
            "usd",
        ),
    )
    rows: list[str] = []
    used: set[str] = set()
    for keys, label, kind in known_fields:
        value = _pick(scope, *keys)
        if value is _MISSING:
            continue
        used.update(key for key in keys if key in scope)
        rows.append(
            f"<div><dt>{_escape(label)}</dt><dd>{_escape(_scope_value(value, kind))}</dd></div>"
        )
    for key, value in sorted(scope.items(), key=lambda pair: str(pair[0])):
        if str(key) in used:
            continue
        rows.append(
            f"<div><dt>{_escape(_humanize(key))}</dt><dd>{_escape(_display(value))}</dd></div>"
        )
    return f'<dl class="detail-list">{"".join(rows) or "<div><dt>Recorded scope</dt><dd>Not observed</dd></div>"}</dl>'


def _scope_value(value: object, kind: str) -> str:
    if kind == "duration":
        return _format_duration(value)
    if kind == "usd":
        return _format_usd(value)
    if kind == "stages":
        return _count_with_unit(value, "stage")
    if kind == "attempt":
        return _format_count(value)
    if kind == "steps":
        return _count_with_unit(value, "step")
    if kind == "requests":
        return _count_with_unit(value, "request")
    if kind == "requests_per_stage":
        return _count_with_unit(value, "request", "requests per stage")
    return _humanize(value)


def _render_task_label(bundle: BenchmarkBundle) -> str:
    title = _pick(bundle.manifest, "task_title", "title", "benchmark_title")
    if title is _MISSING:
        return ""
    return f"<p><strong>Task label:</strong> {_escape(_display(title))}</p>"


def _render_report_navigation(bundle: BenchmarkBundle) -> str:
    """Render only explicitly supplied task/list/leaderboard links."""

    task_href = _pick(bundle.manifest, "task_href")
    tasks_href = _pick(bundle.manifest, "tasks_href")
    leaderboard_href = _pick(bundle.manifest, "leaderboard_href")
    links: list[str] = []
    if task_href is not _MISSING:
        title = _pick(bundle.manifest, "task_title", "title", "benchmark_title")
        task_name = (
            _display(title)
            if title is not _MISSING
            else _display(_identity_value(bundle, "task_id", "task", "benchmark_id"))
        )
        links.append(
            f'<a href="{_escape(_safe_relative_link(task_href))}">'
            f"Task: {_escape(task_name)}</a>"
        )
    if tasks_href is not _MISSING:
        links.append(
            f'<a href="{_escape(_safe_relative_link(tasks_href))}">Task list</a>'
        )
    if leaderboard_href is not _MISSING:
        links.append(
            f'<a href="{_escape(_safe_relative_link(leaderboard_href))}">'
            "Leaderboard</a>"
        )
    if not links:
        return ""
    return (
        '<nav class="report-nav" aria-label="Task and report navigation">'
        '<span class="report-nav-label">Navigate</span>' + "".join(links) + "</nav>"
    )


def _render_provenance(bundle: BenchmarkBundle) -> str:
    items = (
        ("Report ID", _identity_value(bundle, "report_id", "id")),
        ("Task", _identity_value(bundle, "task_id", "task", "benchmark_id")),
        ("Model", _identity_value(bundle, "model", "model_id")),
        ("Effort", _identity_value(bundle, "effort", "reasoning_effort")),
        (
            "Agent",
            _identity_value(
                bundle, "agent", "agent_profile", "runner", "inner_harness"
            ),
        ),
    )
    rows = "".join(
        f"<div><dt>{_escape(label)}</dt><dd>{_escape(_display(value))}</dd></div>"
        for label, value in items
        if value is not _MISSING
    )
    return f'<dl class="detail-list">{rows or "<div><dt>Recorded provenance</dt><dd>Not observed</dd></div>"}</dl>'


def _render_run_details(bundle: BenchmarkBundle) -> str:
    return (
        '<section class="report-section" aria-labelledby="details-heading">'
        '<p class="section-index">Run context</p>'
        '<h2 id="details-heading">Run details</h2>'
        '<p class="section-intro">Scope, limits, provenance, retained references, and cleanup remain available without competing with the results.</p>'
        '<details class="run-details"><summary>Run details</summary>'
        "<h3>Scope and limits</h3>"
        + _render_scope(bundle)
        + "<h3>Provenance</h3>"
        + _render_task_label(bundle)
        + _render_provenance(bundle)
        + "<h3>Retained references</h3>"
        + _render_links(bundle)
        + "<h3>Cleanup observation</h3>"
        + _render_cleanup(bundle)
        + "</details></section>"
    )


def _render_metrics(bundle: BenchmarkBundle) -> str:
    rows = []
    for stage in _stages(bundle):
        name = stage.get("stage_id", "unknown")
        rows.append(
            "<tr>"
            f'<th scope="row">{_escape(name)}</th>'
            f"<td>{_escape(_format_duration(_stage_measurement(stage, 'elapsed_seconds', 'duration_seconds', 'duration')))}</td>"
            f"<td>{_escape(_format_count(_stage_measurement(stage, 'provider_requests', 'requests_completed', 'request_count')))}</td>"
            f'<td><div class="metric-stack"><span><span class="metric-label">Input</span>{_escape(_format_count(_stage_measurement(stage, "input_tokens", "total_input_tokens")))}</span><span><span class="metric-label">Output</span>{_escape(_format_count(_stage_measurement(stage, "output_including_reasoning", "output_including_reasoning_tokens", "output_plus_reasoning_tokens")))}</span></div></td>'
            f"<td>{_escape(_format_usd(_stage_measurement(stage, 'stage_api_equivalent_usd', 'api_equivalent_usd')))}</td>"
            "</tr>"
        )
    if not rows:
        rows.append(
            '<tr><th scope="row">No stage</th><td colspan="4">Not observed</td></tr>'
        )
    return (
        '<div class="data-table-wrap"><table><caption>Stage measurements. '
        "Missing values are not treated as zero.</caption>"
        '<thead><tr><th scope="col">Stage</th><th scope="col">Duration</th>'
        '<th scope="col">Requests</th>'
        '<th scope="col">Input / output</th><th scope="col">Stage API USD</th>'
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def _render_measurement_evidence(bundle: BenchmarkBundle) -> str:
    stage_groups = []
    for stage in _stages(bundle):
        stage_id = _escape(stage.get("stage_id", "unknown"))
        values = (
            (
                "Reported tokens",
                _stage_measurement(
                    stage,
                    "total_reported_tokens",
                    "reported_tokens",
                    "total_tokens",
                    "tokens",
                ),
                "count",
            ),
            (
                "Cached input",
                _stage_measurement(
                    stage, "cached_input_tokens", "cache_read_tokens", "cached_tokens"
                ),
                "count",
            ),
            (
                "Output including reasoning",
                _stage_measurement(
                    stage,
                    "output_including_reasoning",
                    "output_including_reasoning_tokens",
                    "output_plus_reasoning_tokens",
                ),
                "count",
            ),
            (
                "Stage API USD",
                _stage_measurement(
                    stage, "stage_api_equivalent_usd", "api_equivalent_usd"
                ),
                "usd",
            ),
            ("Cleanup", _cleanup_status(stage, bundle), "cleanup"),
        )
        rendered_values = []
        for label, value, kind in values:
            if kind == "count":
                display = _format_count(value)
            elif kind == "usd":
                display = _format_usd(value)
            else:
                display = _display(value)
            rendered_values.append(
                f"<div><dt>{_escape(label)}</dt><dd>{_escape(display)}</dd></div>"
            )
        stage_groups.append(
            f'<section class="measurement-evidence-stage"><h3>Stage {stage_id}</h3>'
            f'<dl class="detail-list">{"".join(rendered_values)}</dl></section>'
        )
    return (
        '<details class="measurement-evidence"><summary>Raw usage and cleanup evidence</summary>'
        + "".join(stage_groups)
        + (_render_cleanup(bundle) if not stage_groups else "")
        + "</details>"
    )


def _render_retries(bundle: BenchmarkBundle) -> str:
    """Per-stage request retries by reason and stage attempts, when retained.

    Older bundles carry neither field and render nothing here.
    """
    rows = []
    for stage in _stages(bundle):
        outcome = stage.get("outcome")
        outcome = outcome if isinstance(outcome, Mapping) else {}
        retries = outcome.get("request_retries")
        attempts = outcome.get("stage_attempts")
        redone = isinstance(attempts, Mapping) and attempts.get("count") == 2
        # Results from before broker retries report neither; show nothing then.
        if not isinstance(retries, Mapping) and not redone:
            continue
        if isinstance(retries, Mapping):
            by_reason = retries.get("by_reason")
            reasons = (
                ", ".join(
                    f"{reason} × {count}" for reason, count in sorted(by_reason.items())
                )
                if isinstance(by_reason, Mapping) and by_reason
                else "none"
            )
            retry_text = f"{_format_count(retries.get('count'))} ({reasons})"
        else:
            retry_text = "Not observed"
        if isinstance(attempts, Mapping):
            attempt_text = _format_count(attempts.get("count"))
            if attempts.get("infra_reason"):
                attempt_text += f" (attempt 1 infra_error: {attempts['infra_reason']})"
        else:
            attempt_text = "Not observed"
        rows.append(
            "<tr>"
            f'<th scope="row">{_escape(stage.get("stage_id", "unknown"))}</th>'
            f"<td>{_escape(retry_text)}</td>"
            f"<td>{_escape(attempt_text)}</td>"
            "</tr>"
        )
    if not rows:
        return ""
    return (
        '<div class="data-table-wrap"><table><caption>Automatic retries. Every '
        "request retry was a separately counted provider request; a stage redo "
        "follows only a classified infrastructure failure.</caption>"
        '<thead><tr><th scope="col">Stage</th><th scope="col">Request retries</th>'
        '<th scope="col">Stage attempts</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></div>"
    )


def _render_cost(bundle: BenchmarkBundle) -> str:
    sources = (bundle.manifest, bundle.outcome, bundle.grade)

    def run_value(*keys: str) -> object:
        containers = (
            "run_accounting",
            "accounting",
            "usage",
            "metrics",
            "measurement",
            "cost",
            "costs",
            "billing",
        )
        for source in sources:
            for name in containers:
                value = source.get(name)
                if isinstance(value, Mapping):
                    found = _pick(value, *keys)
                    if found is not _MISSING:
                        return found
            found = _pick(source, *keys)
            if found is not _MISSING:
                return found
        return _MISSING

    estimated = run_value("estimated_usd", "estimate_usd", "estimated_cost")
    successful = run_value(
        "successful_api_equivalent_usd",
        "successful_api_cost_usd",
        "api_equivalent_usd",
    )
    all_attempts = run_value(
        "all_attempts_api_equivalent_usd",
        "all_attempt_api_equivalent_usd",
        "cumulative_api_equivalent_usd",
    )
    billed = run_value("billed_usd", "billed_cost", "actual_usd")
    billing_status = run_value("billing_status")
    input_tokens = run_value(
        "input_tokens", "total_input_tokens", "input_tokens_including_cache"
    )
    cached_input_tokens = run_value(
        "cached_input_tokens", "cache_read_tokens", "cached_tokens"
    )
    output_tokens = run_value(
        "output_including_reasoning",
        "output_including_reasoning_tokens",
        "output_plus_reasoning_tokens",
    )
    pricing_verified = run_value("current_model_pricing_verified", "pricing_verified")
    cards = (
        (
            "Estimated cost",
            estimated,
            "API-equivalent model-price estimate only; not actual OAuth/provider billing or a billing cap.",
            "usd",
        ),
        (
            "Successful API-equivalent cost",
            successful,
            "Successful provider attempts only; not inferred from missing data.",
            "usd",
        ),
        (
            "All-attempt API-equivalent cost",
            all_attempts,
            "Includes retained attempts when supplied; API-equivalent estimate, not an actual billing invoice.",
            "usd",
        ),
        (
            "Billed cost",
            billed,
            "Actual provider billing observation only; never inferred from an estimate.",
            "usd",
        ),
        (
            "Billing observation",
            billing_status,
            "Actual billing status is retained only when supplied; no charge is fabricated.",
            "text",
        ),
        (
            "Input tokens including cache",
            input_tokens,
            "Reported input usage, including cached reads, when supplied.",
            "count",
        ),
        (
            "Cached input tokens",
            cached_input_tokens,
            "A subset of input tokens; missing is not treated as zero.",
            "count",
        ),
        (
            "Output including reasoning",
            output_tokens,
            "Reported output measure with reasoning when supplied.",
            "count",
        ),
        (
            "Current pricing verified",
            pricing_verified,
            "Pricing provenance is displayed, not inferred.",
            "text",
        ),
    )
    return (
        '<div class="card-grid">'
        + "".join(
            f'<article class="info-card"><p class="card-kicker">Cost semantics</p><h3>{_escape(label)}</h3><span class="value">{_escape(_format_usd(value) if kind == "usd" else _format_count(value) if kind == "count" else _display(value))}</span><p>{_escape(detail)}</p></article>'
            for label, value, detail, kind in cards
        )
        + "</div>"
    )


def _render_cleanup(bundle: BenchmarkBundle) -> str:
    status = _pick(bundle.cleanup, "status", "cleanup_status")
    network = _pick(bundle.cleanup, "owned_network_status", "network_status")
    return (
        '<div class="card-grid">'
        + "".join(
            f'<article class="info-card"><p class="card-kicker">Cleanup observation</p><h3>{_escape(label)}</h3><span class="value">{_escape(_cleanup_text(value))}</span><p>Recorded at the run level; no stage result is inferred from this field.</p></article>'
            for label, value in (
                ("Owned resources", status),
                ("Owned network", network),
            )
        )
        + "</div>"
    )


def _link_items(
    bundle: BenchmarkBundle,
) -> list[tuple[str, str, Mapping[str, Any] | None]]:
    raw = _pick(
        bundle.manifest, "source_links", "evidence_links", "artifact_links", "links"
    )
    if raw is _MISSING:
        return []
    values = raw if isinstance(raw, list) else [raw]
    result: list[tuple[str, str, Mapping[str, Any] | None]] = []
    for item in values:
        if isinstance(item, Mapping):
            href = item.get("href", item.get("url"))
            label = item.get("label", href)
            evidence = item.get("evidence")
        else:
            href = item
            label = item
            evidence = None
        if href is None:
            continue
        safe = _safe_relative_link(href)
        result.append(
            (str(label), safe, evidence if isinstance(evidence, Mapping) else None)
        )
    return result


def _json_scalar(value: object) -> str:
    try:
        return _escape(_pretty(value))
    except (TypeError, ValueError) as error:
        raise ReportInputError("source evidence content must be JSON data") from error


def _structured_json(value: object) -> str:
    if isinstance(value, Mapping):
        if not value:
            return '<span class="json-empty">{}</span>'
        fields = []
        for key, item in sorted(value.items(), key=lambda pair: str(pair[0])):
            fields.append(
                f'<div class="json-field"><dt class="json-key">{_escape(key)}</dt>'
                f'<dd class="json-value">{_structured_json(item)}</dd></div>'
            )
        return '<dl class="json-object">' + "".join(fields) + "</dl>"
    if isinstance(value, list):
        if not value:
            return '<span class="json-empty">[]</span>'
        return (
            '<ol class="json-array">'
            + "".join(
                f'<li class="json-value">{_structured_json(item)}</li>'
                for item in value
            )
            + "</ol>"
        )
    return f'<code class="json-scalar">{_json_scalar(value)}</code>'


def _render_source_evidence(
    evidence: Mapping[str, Any] | None,
    *,
    copy_id: str = "benchmark-source-evidence",
) -> str:
    if evidence is None:
        return '<p class="quiet">Curated evidence: Not observed</p>'
    kind = evidence.get("kind")
    content = evidence.get("content", _MISSING)
    if content is _MISSING or (kind == "code" and content is None):
        return '<p class="quiet">Curated evidence: Not observed</p>'
    if kind == "json":
        return (
            '<div class="embedded-evidence"><p class="card-kicker">Structured JSON</p>'
            f'<div class="structured-json">{_structured_json(content)}</div>'
            '<details class="raw-json"><summary>Raw JSON</summary>'
            f"<pre>{_escape_text(_pretty(content))}</pre></details></div>"
        )
    if kind == "code":
        language = evidence.get("language")
        language_label = f" ({_escape(language)})" if language else ""
        language_class_name = _language_class(language) if language else ""
        language_class = (
            f' class="language-{_escape(language_class_name)}"'
            if language_class_name
            else ""
        )
        source_markup = (
            f'<pre class="source-code"><code{language_class}>'
            f"{_highlight_code(content, language)}</code></pre>"
        )
        return (
            '<details class="code-evidence"><summary>View source'
            + language_label
            + "</summary>"
            + _copy_panel(copy_id, source_markup, copy_text=content)
            + "</details>"
        )
    raise ReportInputError("source evidence kind must be json or code")


def _render_links(bundle: BenchmarkBundle) -> str:
    links = _link_items(bundle)
    if not links:
        return '<p class="quiet">No source links were retained.</p>'
    return (
        '<div class="source-links">'
        + "".join(
            '<details class="source-evidence"><summary>'
            f'{_escape(label)}</summary><p><a href="{_escape(href)}">'
            f"Open retained source</a></p>{_render_source_evidence(evidence, copy_id=f'benchmark-source-evidence-{index}')}</details>"
            for index, (label, href, evidence) in enumerate(links, 1)
        )
        + "</div>"
    )


def _limitations(bundle: BenchmarkBundle) -> list[str]:
    result: list[str] = []
    for source in (bundle.manifest, bundle.outcome, bundle.grade, bundle.judge or {}):
        values = source.get("limitations")
        if isinstance(values, list):
            result.extend(str(item) for item in values if item is not None)
        unsupported = source.get("unsupported_hard_bounds")
        if isinstance(unsupported, list):
            result.extend(f"Unsupported hard bound: {item}" for item in unsupported)
    return list(dict.fromkeys(result))


def _render_limitations(bundle: BenchmarkBundle) -> str:
    values = _limitations(bundle)
    if not values:
        return '<p class="quiet">No limitations were retained.</p>'
    return (
        '<ul class="limitations">'
        + "".join(f"<li>{_escape(item)}</li>" for item in values)
        + "</ul>"
    )


def _render_correctness_details(bundle: BenchmarkBundle) -> str:
    stages = _stages(bundle)
    rows = "".join(
        "<tr>"
        f'<th scope="row">{_escape(stage.get("stage_id", "unknown"))}</th>'
        f"<td>{_status_markup(_stage_grade_status(stage))}</td>"
        f"<td>{_escape(_checks_markup(stage))}</td>"
        "</tr>"
        for stage in stages
    )
    if not rows:
        rows = '<tr><th scope="row">No stage</th><td colspan="2">Not observed</td></tr>'
    return (
        '<section class="report-section" aria-labelledby="correctness-details-heading">'
        '<p class="section-index">Verification evidence</p>'
        '<h2 id="correctness-details-heading">Correctness evidence</h2>'
        '<details class="correctness-details"><summary>Correctness verification details</summary>'
        '<p class="section-intro">The compact breakdown above keeps correctness first. '
        "Detailed check counts remain retained here so they do not compete with the judge summary."
        "</p>"
        '<div class="data-table-wrap"><table class="correctness-details-table">'
        "<caption>Recorded verifier status and check counts. Missing values remain not observed.</caption>"
        '<thead><tr><th scope="col">Stage</th><th scope="col">Verification</th>'
        '<th scope="col">Checks</th></tr></thead><tbody>'
        + rows
        + "</tbody></table></div></details></section>"
    )


def _render_result_guide(
    bundle: BenchmarkBundle, stages: Sequence[Mapping[str, Any]]
) -> str:
    initial = "Not observed"
    if stages:
        initial = _status_text(_stage_grade_status(stages[0]))
    lifecycle = _lifecycle_state(bundle, stages)
    return (
        '<section class="report-section result-guide section-fold" aria-labelledby="results-guide-heading"><details><summary>'
        '<h2 id="results-guide-heading">How to read these results</h2></summary>'
        f'<p class="section-intro"><strong>Initial correctness:</strong> {_escape(initial)}. '
        "Functional correctness leads the interpretation; static metrics and optional review do not override it.</p>"
        f"<p><strong>Lifecycle coverage:</strong> {_escape(lifecycle)}; {_escape(_coverage_label(bundle, stages))}."
        " Missing stages and unavailable evidence remain visible rather than being treated as zero.</p>"
        "<h3>Scope and unavailable evidence</h3>"
        "<p>Only retained, comparable evidence is shown. Missing, setup-failed, or incomparable scopes are withheld.</p>"
        "<h3>Static-analysis heuristic (all stages)</h3>"
        "<p>Receipt-backed static-analysis grades are diagnostics, not change quality. They are not correctness, safety, eligibility, or calibrated benchmark scores.</p>"
        "<h3>Optional LLM assessment</h3>"
        "<p>LLM review is optional diagnostic evidence with its own coverage, calibration, and gate limitations. No judgment is inferred when it is absent.</p>"
        "<h3>Quality composite (secondary)</h3>"
        "<p>Correctness leads every result. The quality composite averages deterministic and optional review evidence only for passing stages; failing stages keep their diagnostics and show why the composite is withheld. It is not a canonical benchmark ordering.</p>"
        "</details></section>"
    )
