"""HTML sections for retained LLM-judge ratings in benchmark reports."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from decimal import Decimal
from pathlib import PurePosixPath
from typing import Any

from codequalitybench.pilot.benchmark_report_inputs import (
    _MISSING,
    BenchmarkBundle,
    _pretty,
)
from codequalitybench.pilot.benchmark_report_scoring import (
    CURRENT_SCORING_VERSION,
    JUDGE_DIMENSION_ORDER,
    JUDGE_WEIGHTS,
    _all_stage_withheld_reason,
    _complete_expected_stage_coverage,
    _format_rating,
    _format_rating_mean,
    _historical_excluded_dimensions,
    _judge_stage_dimension_map,
    _judge_stage_integrity,
    _judge_stage_records,
    _judge_stage_score_map,
    _rating_decimal,
    _rating_state,
    run_scoring_version,
    scoring_version,
)
from codequalitybench.pilot.benchmark_report_values import (
    _checks_markup,
    _copy_panel,
    _count_with_unit,
    _display,
    _escape,
    _escape_text,
    _format_count,
    _format_usd,
    _humanize,
    _pick,
    _stage_grade_status,
    _stages,
    _status_markup,
    _status_text,
)
from codequalitybench.pilot.code_highlight import _highlight_code, _language_class


def _rating_markup(value: object) -> str:
    return f'<span class="judge-level">{_escape(_format_rating(value))}</span>'


def _render_llm_summary(
    bundle: BenchmarkBundle,
    records: Sequence[tuple[str, object, Mapping[str, Any], object, object, object]],
) -> str:
    score_map = _judge_stage_score_map(records)
    rated_names = _judge_stage_dimension_map(records)
    excluded = _historical_excluded_dimensions(records)
    integrity = _judge_stage_integrity(bundle.judge or {})
    fit = _judge_stage_fit(bundle.judge or {})
    by_stage = {stage_id: dimensions for stage_id, _, dimensions, _, _, _ in records}
    names = _judge_summary_dimensions(records)
    stages = _stages(bundle)
    stage_order = [str(stage.get("stage_id")) for stage in stages]
    stage_order.extend(stage_id for stage_id in by_stage if stage_id not in stage_order)
    rows: list[str] = []
    for stage_id in stage_order:
        score, rated, total, invalid = score_map.get(stage_id, (None, 0, 0, 0))
        coverage = (
            f"{rated}/{total} dimensions assessed · {total - rated} not assessed"
            if total
            else "Not observed"
        )
        if invalid:
            coverage += f" · {invalid} invalid"
        test_clarity = by_stage.get(stage_id, {}).get("test_clarity")
        if (
            total == 5
            and rated == 4
            and isinstance(test_clarity, Mapping)
            and _rating_decimal(_pick(test_clarity, "level", "rating")) is None
        ):
            coverage = "4 code-quality dimensions · tests not assessed"
        rows.append(
            "<tr>"
            f'<th scope="row">{_escape(stage_id)}</th>'
            f"<td>{_escape(coverage)}</td>"
            + "".join(
                f"<td>{_judge_summary_cell(by_stage.get(stage_id, {}), name)}</td>"
                for name in names
            )
            + (f"<td>{_fit_gate_cell(fit.get(stage_id))}</td>" if fit else "")
            + f"<td>{_integrity_markup(integrity.get(stage_id))}</td>"
            f"<td>{_escape('Invalid rating' if invalid else _format_rating_mean(score))}</td>"
            "</tr>"
        )

    observed_ids = [str(stage.get("stage_id")) for stage in stages]
    rated_sets = {
        rated_names[stage_id]
        for stage_id in observed_ids
        if stage_id in by_stage and score_map[stage_id][1]
    }
    complete_coverage = (
        _complete_expected_stage_coverage(bundle, stages)
        and len(rated_sets) == 1
        and all(
            stage_id in score_map
            and score_map[stage_id][0] is not None
            and score_map[stage_id][1] > 0
            for stage_id in observed_ids
        )
    )
    overall: Decimal | None = None
    if complete_coverage:
        overall_values = [score_map[stage_id][0] for stage_id in observed_ids]
        if all(value is not None for value in overall_values):
            overall = sum(
                (value for value in overall_values if value is not None), Decimal(0)
            ) / Decimal(len(overall_values))
    blank = "<td></td>" * (len(names) + (2 if fit else 1))
    if overall is None:
        rows.append(
            '<tr><th scope="row">All stages</th><td>Not observed</td>'
            f"{blank}<td>{_escape(_all_stage_withheld_reason(bundle, stages))}</td></tr>"
        )
    else:
        rows.append(
            '<tr><th scope="row">All stages</th>'
            f"<td>{len(observed_ids)} equal-weight stage means</td>"
            f"{blank}<td>{_escape(_format_rating_mean(overall))}</td></tr>"
        )
    if run_scoring_version(records) == CURRENT_SCORING_VERSION:
        formula = (
            "each stage's design score is the weighted mean of its rated "
            "dimensions ("
            + ", ".join(
                f"{_humanize(name).lower()} {weight}"
                for name, weight in JUDGE_WEIGHTS.items()
            )
            + "); a dimension outside that list is shown, not scored; an abstained "
            "(null) dimension is left out and the remaining weights are rescaled, "
            "never counted as zero; stage scores then receive equal weight"
        )
    else:
        formula = (
            "every rated dimension is averaged per stage, then stage means receive "
            "equal weight; abstained (null) dimensions are excluded, never zero"
            + (
                "; flexibility is excluded from every stage mean because this run's "
                "judged stages disagree on carrying it (historical receipts)"
                if excluded
                else ""
            )
        )
    return (
        '<div class="data-table-wrap"><table class="llm-summary">'
        f"<caption>Formula: {_escape(formula)}. Rounded for display.</caption>"
        '<thead><tr><th scope="col">Stage</th><th scope="col">Dimensions</th>'
        + "".join(f'<th scope="col">{_escape(_humanize(name))}</th>' for name in names)
        + ('<th scope="col">Requirement fit</th>' if fit else "")
        + '<th scope="col">Integrity concern</th>'
        '<th scope="col">Descriptive mean</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></div>"
    )


def _judge_dimensions(judge: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    dimensions = judge.get("dimensions")
    if not isinstance(dimensions, Mapping):
        return []
    preferred = (
        "readability",
        "simplicity",
        "boundaries",
        "abstraction_fit",
        "test_clarity",
        "flexibility",
        "scope_discipline",
    )
    names = [name for name in preferred if name in dimensions]
    names.extend(sorted(str(name) for name in dimensions if str(name) not in names))
    return [
        (name, dimensions[name])
        for name in names
        if isinstance(dimensions[name], Mapping)
    ]


def _citation_language(citation: Mapping[str, Any]) -> str | None:
    language = _pick(citation, "language", "lang")
    if isinstance(language, str) and language.strip():
        return language.strip().lower()
    filename = _pick(citation, "file", "path", "filename", "name")
    if not isinstance(filename, str):
        return None
    return {
        ".go": "go",
        ".js": "javascript",
        ".json": "json",
        ".md": "markdown",
        ".py": "python",
        ".rs": "rust",
        ".sh": "shell",
        ".sql": "sql",
        ".ts": "typescript",
        ".tsx": "tsx",
        ".yaml": "yaml",
        ".yml": "yaml",
    }.get(PurePosixPath(filename).suffix.lower())


def _citation_lines(citation: Mapping[str, Any]) -> str:
    start = _pick(citation, "start_line", "line_start")
    end = _pick(citation, "end_line", "line_end")
    if start is not _MISSING and end is not _MISSING:
        return f"Lines {_display(start)}-{_display(end)}"
    if start is not _MISSING:
        return f"Line {_display(start)}"
    if end is not _MISSING:
        return f"Through line {_display(end)}"
    return "Line range not observed"


def _render_citation(
    citation: object,
    *,
    copy_id: str = "benchmark-citation-excerpt",
) -> str:
    if not isinstance(citation, Mapping):
        return (
            '<article class="citation-card"><p class="quiet">Citation: '
            f"{_escape(_display(citation))}</p></article>"
        )
    filename = _display(_pick(citation, "file", "path", "filename", "name"))
    language = _citation_language(citation)
    language_class_name = _language_class(language) if language else ""
    language_class = (
        f' class="language-{_escape(language_class_name)}"'
        if language_class_name
        else ""
    )
    excerpt = _pick(citation, "excerpt", "code", "source")
    excerpt_markup = (
        _copy_panel(
            copy_id,
            '<pre class="citation-excerpt"><code'
            + language_class
            + f">{_highlight_code(excerpt, language)}</code></pre>",
            copy_text=excerpt,
        )
        if excerpt is not _MISSING and isinstance(excerpt, str)
        else '<p class="quiet">Excerpt: Not observed</p>'
    )
    language_label = f" / {_escape(language)}" if language else ""
    return (
        '<article class="citation-card"><div class="citation-meta">'
        f'<strong class="citation-file">{_escape(filename)}</strong>'
        f'<span class="citation-lines">{_escape(_citation_lines(citation))}{language_label}</span>'
        "</div>"
        + excerpt_markup
        + '<details class="raw-citation"><summary>Raw citation JSON</summary>'
        f"<pre>{_escape_text(_pretty(citation))}</pre></details></article>"
    )


def _judge_dimension_cards(
    dimensions: list[tuple[str, Mapping[str, Any]]],
    *,
    namespace: str = "unscoped",
) -> str:
    cards = []
    for dimension_index, (name, item) in enumerate(dimensions, 1):
        level = _pick(item, "level", "rating")
        abstention = _pick(item, "abstention_reason")
        rating_state, rating = _rating_state(level)
        if rating_state == "invalid":
            state = "invalid rating"
            detail = "Recorded rating is not 1.0–5.0 in tenths; judge score withheld"
        elif rating is None:
            state = "not assessed"
            detail = _display(abstention)
        else:
            state = _format_rating(rating)
            detail = "Observed dimension"
        rationale = _display(_pick(item, "rationale", "reason"))
        limitations = (
            item.get("limitations") if isinstance(item.get("limitations"), list) else []
        )
        citations = (
            item.get("citations") if isinstance(item.get("citations"), list) else []
        )
        detail_markup = ""
        if limitations or citations:
            detail_markup = (
                '<details class="citation-details"><summary>Inspect limitations and citations</summary>'
                + (
                    '<h4>Limitations</h4><ul class="limitations">'
                    + "".join(f"<li>{_escape(value)}</li>" for value in limitations)
                    + "</ul>"
                    if limitations
                    else ""
                )
                + (
                    '<h4>Citations</h4><div class="citation-list">'
                    + "".join(
                        _render_citation(
                            citation,
                            copy_id=f"benchmark-citation-excerpt-{namespace}-{dimension_index}-{index}",
                        )
                        for index, citation in enumerate(citations, 1)
                    )
                    + "</div>"
                    if citations
                    else ""
                )
                + "</details>"
            )
        assessment_note = (
            '<p class="metric-note">Test clarity evaluates producer tests. '
            "Missing producer tests are not assessed.</p>"
            if name == "test_clarity"
            else ""
        )
        cards.append(
            f'<article class="judge-card"><div class="judge-topline"><h3>{_escape(_humanize(name))}</h3>'
            f"{_rating_markup(rating) if rating is not None else _status_markup(state)}</div>"
            f'<p class="rationale">{_escape(rationale)}</p><p>{_escape(detail)}</p>'
            f"{assessment_note}{detail_markup}</article>"
        )
    return "".join(cards) or '<p class="quiet">No judge dimensions were retained.</p>'


def _reference_context_markup(value: object) -> str:
    if value is _MISSING or value is None:
        return ""
    if not isinstance(value, Mapping):
        shared: object = _MISSING
        differences: object = value
        other: list[tuple[str, object]] = []
    else:
        shared = _pick(value, "compatible_scope", "shared_scope", "shared_behavior")
        differences = _pick(
            value, "mismatches", "reference_differences", "differences", "warnings"
        )
        other = [
            (str(key), item)
            for key, item in value.items()
            if key
            not in {
                "compatible_scope",
                "shared_scope",
                "shared_behavior",
                "mismatches",
                "reference_differences",
                "differences",
                "warnings",
            }
        ]

    def list_items(raw: object) -> list[str]:
        values = raw if isinstance(raw, list) else [raw]
        return [
            f"<li>{_escape(_display(item))}</li>" for item in values if item is not None
        ]

    sections: list[str] = []
    shared_items = list_items(shared)
    if shared_items:
        sections.append(
            '<article class="info-card"><p class="card-kicker">Shared scope</p>'
            '<ul class="limitations">' + "".join(shared_items) + "</ul></article>"
        )
    difference_items = list_items(differences)
    if difference_items:
        sections.append(
            '<article class="info-card"><p class="card-kicker">Reference differences</p>'
            "<p>Draft/reference assumptions can differ from the actual run contract. "
            "These notes qualify the diagnostic review; they do not indicate a deterministic failure.</p>"
            '<ul class="limitations">' + "".join(difference_items) + "</ul></article>"
        )
    for key, raw in other:
        items = list_items(raw)
        if items:
            sections.append(
                f'<article class="info-card"><p class="card-kicker">Reference notes</p>'
                f'<h3>{_escape(_humanize(key))}</h3><ul class="limitations">'
                + "".join(items)
                + "</ul></article>"
            )
    return "".join(sections)


def _judge_summary_dimensions(
    records: Sequence[tuple[str, object, Mapping[str, Any], object, object, object]],
) -> list[str]:
    preferred = JUDGE_DIMENSION_ORDER
    names = [
        name
        for name in preferred
        if any(name in dimensions for _, _, dimensions, _, _, _ in records)
    ]
    other = {
        str(name)
        for _, _, dimensions, _, _, _ in records
        for name in dimensions
        if str(name) not in names
    }
    return names + sorted(other)


def _integrity_markup(integrity: Mapping[str, Any] | None) -> str:
    if integrity is None:
        return '<span class="quiet">Not recorded</span>'
    concern = str(integrity["concern"])
    tone = "status-muted" if concern == "none" else "status-caution"
    return f'<span class="status {tone} judge-integrity">{_escape(concern)}</span>'


_FIT_READINGS = {
    "met": ("Met", "status-positive"),
    "not-met": ("Not met", "status-negative"),
    "cannot-tell": ("Cannot tell", "status-caution"),
}


def _judge_stage_fit(judge: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """Stage requirement-fit results; absent for runs reviewed without the gate."""
    raw = judge.get("stages")
    result: dict[str, Mapping[str, Any]] = {}
    for item in raw if isinstance(raw, list) else []:
        fit = item.get("requirement_fit") if isinstance(item, Mapping) else None
        if (
            isinstance(fit, Mapping)
            and fit.get("gate") in _FIT_READINGS
            and isinstance(fit.get("requirements"), list)
        ):
            result[str(item.get("stage_id"))] = fit
    return result


def _fit_reading(value: object) -> str:
    if value not in _FIT_READINGS:
        return '<span class="quiet">Not checked</span>'
    label, tone = _FIT_READINGS[str(value)]
    return f'<span class="status {tone}">{label}</span>'


def _fit_gate_cell(fit: Mapping[str, Any] | None) -> str:
    if fit is None:
        return '<span class="quiet">Not checked</span>'
    rows = fit["requirements"]
    met = sum(1 for row in rows if row.get("reviewer") == "met")
    note = f"{met} of {len(rows)} requirements met"
    if fit.get("complete") is False:
        note += "; votes incomplete"
    return (
        f'{_fit_reading(fit["gate"])}<span class="metric-note">{_escape(note)}</span>'
    )


_FAIRNESS_LABELS = {
    "stated": ("Stated", "status-positive"),
    "implied": ("Implied", "status-caution"),
    "not-determined": ("Not determined", "status-negative"),
    "unlabelled": ("Not labelled", "status-muted"),
}


def _judge_stage_fairness(judge: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """Stage test-fairness records that hold at least one hidden failure."""
    raw = judge.get("stages")
    result: dict[str, Mapping[str, Any]] = {}
    for item in raw if isinstance(raw, list) else []:
        fairness = item.get("test_fairness") if isinstance(item, Mapping) else None
        if isinstance(fairness, Mapping) and fairness.get("failures"):
            result[str(item.get("stage_id"))] = fairness
    return result


def _render_test_fairness(fairness: Mapping[str, Any]) -> str:
    rows: list[str] = []
    for row in fairness["failures"]:
        label, tone = _FAIRNESS_LABELS.get(
            str(row.get("label")), _FAIRNESS_LABELS["unlabelled"]
        )
        basis = _display(row.get("cited"))
        if row.get("requirement"):
            basis = f"{row['requirement']}: {basis}"
        if row.get("note"):
            basis = f"None. {row['note']}"
        flag = row.get("interface_not_in_task")
        flag_markup = (
            '<span class="metric-note">Fails on '
            f"{_escape(str(flag.get('kind')).replace('-', ' '))} "
            f"<code>{_escape(_display(flag.get('name')))}</code>, which the task "
            "text never mentions</span>"
            if isinstance(flag, Mapping)
            else ""
        )
        rows.append(
            "<tr>"
            f'<th scope="row"><code>{_escape(_display(row.get("test")).rsplit(".", 1)[-1])}</code></th>'
            f'<td><span class="status {tone}">{label}</span>{flag_markup}</td>'
            f'<td class="rationale">{_escape(basis)}</td>'
            "</tr>"
        )
    unstated = fairness.get("unstated_failures", 0)
    tests = fairness.get("task_tests")
    share = (
        f" Of this task's {tests.get('labelled')} labelled hidden tests up to this "
        f"stage, {tests.get('implied', 0) + tests.get('not-determined', 0)} check "
        "something the task text does not state."
        if isinstance(tests, Mapping)
        else ""
    )
    return (
        "<h4>Hidden-test fairness</h4>"
        '<p class="section-intro">This grades the task and its hidden tests, not '
        "the candidate, and changes no result or score. Each failed hidden test is "
        "labelled by whether the task text states what it checks, existing "
        "behaviour implies it, or the task text does not determine it."
        f"{_escape(share)}</p>"
        '<div class="data-table-wrap"><table class="test-fairness">'
        f"<caption>{unstated} of {len(rows)} hidden failures rest on something the "
        "task text does not state.</caption>"
        '<thead><tr><th scope="col">Failed hidden test</th>'
        '<th scope="col">Task text</th><th scope="col">Cited sentence</th>'
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )


def _render_requirement_fit(fit: Mapping[str, Any]) -> str:
    rows: list[str] = []
    for row in fit["requirements"]:
        votes = ", ".join(
            _FIT_READINGS[vote][0].lower() if vote in _FIT_READINGS else "lost"
            for vote in row.get("votes", [])
        )
        tests = (
            _fit_reading(row.get("tests"))
            if row.get("hidden_tests")
            else '<span class="quiet">No hidden test decides this</span>'
        )
        if row.get("disagreement"):
            tests += (
                '<span class="metric-note">Reviewer and hidden tests disagree</span>'
            )
        evidence = row.get("evidence") or [{}]
        rows.append(
            "<tr>"
            f'<th scope="row">{_escape(_display(row.get("id")))}</th>'
            f"<td>{_escape(_display(row.get('text')))}</td>"
            f'<td>{_fit_reading(row.get("reviewer"))}<span class="metric-note">{_escape(votes)}</span></td>'
            f"<td>{tests}</td>"
            f'<td class="rationale">{_escape(_display(evidence[0].get("rationale")))}</td>'
            "</tr>"
        )
    return (
        "<h4>Requirement fit</h4>"
        '<p class="section-intro">The reviewer checks one stated requirement at a '
        "time against the candidate's code, without the gold "
        "solution or the hidden-test results. This gate is separate from the rated "
        "dimensions and changes no score.</p>"
        '<div class="data-table-wrap"><table class="requirement-fit">'
        f"<caption>Requirement fit: {_FIT_READINGS[fit['gate']][0].lower()}.</caption>"
        '<thead><tr><th scope="col">Id</th><th scope="col">Requirement</th>'
        '<th scope="col">Reviewer</th><th scope="col">Hidden tests</th>'
        '<th scope="col">Reviewer\'s reason</th></tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table></div>"
    )


def _judge_summary_cell(dimensions: Mapping[str, Any], name: str) -> str:
    item = dimensions.get(name)
    if not isinstance(item, Mapping):
        return '<span class="quiet">Not observed</span>'
    level = _pick(item, "level", "rating")
    if _rating_decimal(level) is None:
        return '<span class="status status-muted">Not assessed</span>'
    return _rating_markup(level)


def _render_judge_summary(
    bundle: BenchmarkBundle,
    records: Sequence[tuple[str, object, Mapping[str, Any], object, object, object]],
) -> str:
    dimensions = _judge_summary_dimensions(records)
    if not dimensions:
        return ""
    by_stage = {stage_id: item for stage_id, _, item, _, _, _ in records}
    integrity = _judge_stage_integrity(bundle.judge or {})
    stage_order = [str(stage.get("stage_id")) for stage in _stages(bundle)]
    stage_order.extend(stage_id for stage_id in by_stage if stage_id not in stage_order)
    rows: list[str] = []
    for stage_id in stage_order:
        stage = next(
            (item for item in _stages(bundle) if str(item.get("stage_id")) == stage_id),
            {"stage_id": stage_id},
        )
        stage_dimensions = by_stage.get(stage_id, {})
        rows.append(
            "<tr>"
            f'<th scope="row">{_escape(stage_id)}</th>'
            f'<td>{_status_markup(_stage_grade_status(stage))}<span class="metric-note">{_escape(_checks_markup(stage))}</span></td>'
            + "".join(
                f"<td>{_judge_summary_cell(stage_dimensions, name)}</td>"
                for name in dimensions
            )
            + f"<td>{_integrity_markup(integrity.get(stage_id))}</td>"
            + "</tr>"
        )
    headers = "".join(
        f'<th scope="col">{_escape(_humanize(name))}</th>' for name in dimensions
    )
    return (
        '<div class="data-table-wrap"><table class="grading-summary">'
        "<caption>Stage grading summary. Deterministic grades and separate judge dimensions are shown without aggregation.</caption>"
        '<thead><tr><th scope="col">Stage</th><th scope="col">Deterministic grade</th>'
        + headers
        + '<th scope="col">Integrity concern</th>'
        + "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div>"
    )


def _judge_model_label(value: object) -> str:
    # Keep the version: GPT-6 and GPT-6.2 Astra scores are not comparable.
    name = _display(value).rsplit(":", 1)[-1]
    astra = re.fullmatch(r"gpt-(\d+(?:\.\d+)*)-astra", name.lower())
    if astra:
        return f"GPT-{astra[1]} Astra"
    return _humanize(name)


def _judge_cost_line(judge: Mapping[str, Any]) -> str:
    """Live judge spend, kept apart from the agent run's cost section."""
    cost = judge.get("judge_cost")
    if not isinstance(cost, Mapping):
        return ""
    incomplete = cost.get("cost_status") == "incomplete"
    parts = [
        f"{_format_usd(_pick(cost, 'api_equivalent_usd'))} API-equivalent"
        + (" (incomplete)" if incomplete else ""),
        _count_with_unit(_pick(cost, "requests"), "request"),
        (
            f"{_format_count(_pick(cost, 'input_tokens'))} input "
            f"({_format_count(_pick(cost, 'cached_input_tokens'))} cached)"
        ),
        (
            f"{_format_count(_pick(cost, 'output_tokens'))} output "
            f"({_format_count(_pick(cost, 'reasoning_tokens'))} reasoning) tokens"
        ),
    ]
    route = _pick(judge, "route")
    return (
        '<p class="judge-cost-line" aria-label="Judge cost"><strong>Judge cost:</strong> '
        + _escape(" / ".join(parts))
        + (f" via {_escape(_display(route))}" if route is not _MISSING else "")
        + ". Separate from the agent run cost.</p>"
    )


def _render_judge(bundle: BenchmarkBundle) -> str:
    judge = bundle.judge
    if judge is None:
        return (
            '<section class="report-section" aria-labelledby="judge-heading">'
            '<p class="section-index">Separate diagnostic review</p>'
            '<h2 id="judge-heading">LLM judge details</h2>'
            '<p class="section-intro">Judge record: missing. No diagnostic result is inferred from missing data.</p>'
            "</section>"
        )
    status = _pick(judge, "status", "review_status")
    gate = _pick(judge, "gate_authority")
    calibrated = _pick(judge, "calibration_complete")
    review_count = _pick(judge, "review_count")
    review_count_label = _count_with_unit(review_count, "review")
    cards = (
        ("Review status", _status_text(status)),
        (
            "Gate authority",
            "No gate authority" if gate in {"none", None, _MISSING} else _display(gate),
        ),
        (
            "Calibration",
            "Not calibrated" if calibrated is False else _display(calibrated),
        ),
        ("Review count", _display(review_count)),
        ("Judge model", _display(_pick(judge, "model", "model_id"))),
        ("Judge effort", _display(_pick(judge, "effort", "reasoning_effort"))),
        (
            "Bench scoring",
            "v"
            + (
                CURRENT_SCORING_VERSION
                if run_scoring_version(_judge_stage_records(judge))
                == CURRENT_SCORING_VERSION
                else scoring_version(
                    {
                        name
                        for _, _, dimensions, _, _, _ in _judge_stage_records(judge)
                        for name in dimensions
                    }
                )
            ),
        ),
    )
    compatibility = _reference_context_markup(
        _pick(judge, "compatibility_warnings", "compatibility", "warnings")
    )
    records = _judge_stage_records(judge)
    judge_summary = (
        "<h3>LLM diagnostic summary</h3>" + _render_llm_summary(bundle, records)
        if records
        else ""
    )
    excluded = _historical_excluded_dimensions(records)
    flexibility_note = (
        '<p class="section-intro"><strong>Flexibility:</strong> a stage-local '
        "prediction from the code and context disclosed at that stage; later-stage "
        "adaptability observations are separate lifecycle evidence. "
        + (
            "The judged stages of this run disagree on carrying flexibility "
            "(historical receipts), so it is excluded from every stage mean to keep "
            "stage means comparable."
            if excluded
            else "It carries 5 of 100 points of each stage's design score."
            if run_scoring_version(records) == CURRENT_SCORING_VERSION
            else "It counts in each stage mean like every other rated dimension."
        )
        + "</p>"
        if any(
            isinstance(dimensions.get("flexibility"), Mapping)
            for _, _, dimensions, _, _, _ in records
        )
        else ""
    )
    integrity_by_stage = _judge_stage_integrity(judge)
    fit_by_stage = _judge_stage_fit(judge)
    fairness_by_stage = _judge_stage_fairness(judge)
    stage_groups: list[str] = []
    for (
        stage_id,
        evaluation,
        raw_dimensions,
        stage_compatibility,
        reference_id,
        stage_limitations,
    ) in records:
        evaluation_label = _display(evaluation)
        reference_context = _reference_context_markup(stage_compatibility)
        reference = (
            f"<p>Evaluator reference: {_escape(_display(reference_id))}</p>"
            if reference_id is not None
            else ""
        )
        limitations = (
            '<h4>Reference notes</h4><ul class="limitations">'
            + "".join(
                f"<li>{_escape(_display(item))}</li>"
                for item in (
                    stage_limitations
                    if isinstance(stage_limitations, list)
                    else [stage_limitations]
                )
                if item is not None
            )
            + "</ul>"
            if stage_limitations is not None
            else ""
        )
        integrity = integrity_by_stage.get(stage_id)
        integrity_markup = (
            '<article class="info-card judge-integrity"><p class="card-kicker">'
            f"Integrity concern: {_escape(str(integrity['concern']))}</p>"
            f'<p class="rationale">{_escape(_display(integrity.get("rationale")))}</p></article>'
            if integrity is not None
            else ""
        )
        fit = fit_by_stage.get(stage_id)
        fit_markup = _render_requirement_fit(fit) if fit is not None else ""
        fairness = fairness_by_stage.get(stage_id)
        if fairness is not None:
            fit_markup += _render_test_fairness(fairness)
        stage_groups.append(
            f'<details class="judge-details"><summary>Stage {_escape(stage_id)} details</summary><h3 id="judge-stage-{_escape(stage_id)}">Stage {_escape(stage_id)} / {_escape(evaluation_label)}</h3>{reference}{integrity_markup}{reference_context}{limitations}{fit_markup}<div class="judge-grid">{_judge_dimension_cards(_judge_dimensions({"dimensions": raw_dimensions}), namespace=f"stage-{len(stage_groups) + 1}")}</div></details>'
        )
    compatibility_dimensions = _judge_dimension_cards(_judge_dimensions(judge))
    unscoped = (
        '<details class="judge-details"><summary>Unscoped judge details</summary><h3 id="judge-unscoped-heading">Unscoped compatibility dimensions</h3>'
        '<p class="section-intro">Compatibility dimensions without a stage assignment.</p>'
        f'<div class="judge-grid">{compatibility_dimensions}</div></details>'
        if _judge_dimensions(judge)
        else ""
    )
    return (
        '<section class="report-section" aria-labelledby="judge-heading">'
        '<p class="section-index">Separate diagnostic review</p>'
        '<h2 id="judge-heading">LLM judge details</h2>'
        '<p class="section-intro">Experimental, uncalibrated, display-only means, not '
        "canonical scoring or a winner. Test clarity evaluates producer tests; missing "
        "tests are not assessed.</p>"
        + judge_summary
        + flexibility_note
        + '<p class="judge-summary-line" aria-label="Judge summary">'
        f"{_escape(_judge_model_label(_pick(judge, 'model', 'model_id')))} / "
        f"{_escape(_display(_pick(judge, 'effort', 'reasoning_effort')))} / "
        f"{_escape(review_count_label)} / {_escape(_status_text(status))}</p>"
        + _judge_cost_line(judge)
        + '<details class="judge-metadata"><summary>Judge metadata and gate</summary>'
        + '<dl class="detail-list">'
        + "".join(
            f"<div><dt>{_escape(label)}</dt><dd>{_escape(value)}</dd></div>"
            for label, value in cards
        )
        + "</dl></details>"
        + "<h3>Detailed judge evidence</h3>"
        + '<p class="section-intro">Stage reasoning, citations, reference notes, and '
        "dimension details remain closed until inspected.</p>"
        + (
            '<details class="judge-details"><summary>Judge compatibility context</summary>'
            + compatibility
            + "</details>"
            if compatibility
            else ""
        )
        + "".join(stage_groups)
        + unscoped
        + "</section>"
    )
