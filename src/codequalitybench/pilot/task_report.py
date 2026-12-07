"""Bounded, human-readable private task pages over explicitly supplied JSON."""

from __future__ import annotations

import html
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from codequalitybench.pilot.benchmark_report import _document
from codequalitybench.pilot.benchmark_report_inputs import (
    MAX_EVIDENCE_CONTENT_BYTES,
    ReportInputError,
    _private_file,
    _read_json_file,
    _safe_relative_link,
    _validate_json_shape,
    _validate_links,
)
from codequalitybench.pilot.benchmark_report_values import _copy_panel
from codequalitybench.pilot.code_highlight import _highlight_code

MAX_TASKS: Final = 256
MAX_SOURCE_FILES: Final = 128
MAX_STAGES: Final = 64
MAX_REPORT_LINKS: Final = 128
MAX_TEXT_CHARS: Final = 1_048_576

_WITHHELD_VISIBILITY = frozenset(
    {"sealed", "withheld", "hidden", "not-disclosed", "not disclosed"}
)
_REPOSITORY_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$"
)
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


class TaskInputError(ReportInputError):
    """Raised when an explicit task envelope is malformed or unsafe."""


def _text(value: object, *, label: str, required: bool = False) -> str | None:
    if value is None:
        if required:
            raise TaskInputError(f"{label} is required")
        return None
    if not isinstance(value, str) or not value.strip():
        raise TaskInputError(f"{label} must be a nonblank string")
    if len(value) > MAX_TEXT_CHARS:
        raise TaskInputError(f"{label} exceeds the input bound")
    return value


def _optional_text(record: Mapping[str, Any], *keys: str) -> str | None:
    for key in keys:
        if key in record:
            return _text(record[key], label=key)
    return None


def _repository_context(task: Mapping[str, Any]) -> dict[str, str]:
    """Derive immutable GitHub links from reviewed repository identity fields."""

    provenance = task.get("provenance")
    provenance_mapping = provenance if isinstance(provenance, Mapping) else {}
    repository = _optional_text(task, "repository", "upstream_repository")
    if repository is None:
        repository = _optional_text(
            provenance_mapping, "repository", "upstream_repository"
        )
    commit = _optional_text(task, "upstream_commit", "repository_commit")
    if commit is None:
        commit = _optional_text(
            provenance_mapping, "upstream_commit", "repository_commit"
        )
    if repository is None:
        return {}
    if _REPOSITORY_RE.fullmatch(repository) is None:
        raise TaskInputError("repository must be an owner/name GitHub identity")
    if commit is not None and _COMMIT_RE.fullmatch(commit) is None:
        raise TaskInputError("upstream_commit must be a 40-character lowercase commit")
    result = {
        "repository": repository,
        "repository_href": f"https://github.com/{repository}",
    }
    if commit is not None:
        result.update(
            {
                "upstream_commit": commit,
                "commit_href": f"https://github.com/{repository}/commit/{commit}",
            }
        )
    return result


def _sequence_number(value: object, fallback: int) -> int:
    if value is None:
        return fallback
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise TaskInputError("stage sequence must be a positive integer")
    return value


def _validate_task(task: object) -> dict[str, Any]:
    if not isinstance(task, Mapping):
        raise TaskInputError("task records must be objects")
    task_record = dict(task)
    _text(task_record.get("task_id"), label="task_id", required=True)
    _text(task_record.get("title"), label="title", required=True)

    for key in ("summary", "goal", "prompt", "visible_prompt", "contract"):
        if key in task_record:
            _text(task_record[key], label=key)
    if "examples" in task_record:
        examples = task_record["examples"]
        if not isinstance(examples, str) or not examples.strip():
            raise TaskInputError("examples must be a nonblank Markdown string")
        if len(examples) > MAX_TEXT_CHARS:
            raise TaskInputError("examples exceeds the input bound")
    if "language" in task_record:
        _text(task_record["language"], label="language")

    source_files = task_record.get("source_files", task_record.get("starter_code"))
    if source_files is not None:
        if not isinstance(source_files, list):
            raise TaskInputError("source_files must be an array")
        if len(source_files) > MAX_SOURCE_FILES:
            raise TaskInputError("source file count exceeds the input bound")
        for source in source_files:
            if not isinstance(source, Mapping):
                raise TaskInputError("source_files entries must be objects")
            _text(source.get("path"), label="source file path", required=True)
            _text(source.get("language"), label="source file language", required=True)
            content = source.get("content")
            if not isinstance(content, str):
                raise TaskInputError("source file content must be a string")
            if len(content.encode("utf-8")) > MAX_EVIDENCE_CONTENT_BYTES:
                raise TaskInputError("source file content exceeds the input bound")

    stages = task_record.get("stages")
    if stages is not None:
        if not isinstance(stages, list):
            raise TaskInputError("stages must be an array")
        if len(stages) > MAX_STAGES:
            raise TaskInputError("stage count exceeds the input bound")
        seen_sequences: set[int] = set()
        for index, stage in enumerate(stages, 1):
            if not isinstance(stage, Mapping):
                raise TaskInputError("stage entries must be objects")
            sequence = _sequence_number(
                stage.get("sequence", stage.get("order")), index
            )
            if sequence in seen_sequences:
                raise TaskInputError("stage sequences must be unique")
            seen_sequences.add(sequence)
            for key in ("title", "kind", "visibility", "summary", "prompt"):
                if key in stage:
                    _text(stage[key], label=f"stage {sequence} {key}")
            checks = stage.get("checks", stage.get("check_summaries"))
            if checks is not None:
                if not isinstance(checks, list):
                    raise TaskInputError("stage checks must be an array")
                for check in checks:
                    _text(check, label=f"stage {sequence} check", required=True)

    limitations = task_record.get("limitations")
    if limitations is not None:
        values = limitations if isinstance(limitations, list) else [limitations]
        for limitation in values:
            _text(limitation, label="limitation", required=True)

    reports = task_record.get("reports")
    if reports is not None:
        if not isinstance(reports, list):
            raise TaskInputError("reports must be an array")
        if len(reports) > MAX_REPORT_LINKS:
            raise TaskInputError("report link count exceeds the input bound")
        for report in reports:
            if not isinstance(report, Mapping):
                raise TaskInputError("report links must be objects")
            _text(report.get("label"), label="report label", required=True)
            href = report.get("href", report.get("url"))
            if href is None:
                raise TaskInputError("report link href is required")
            _safe_relative_link(href)

    provenance = task_record.get("provenance")
    if provenance is not None and not isinstance(provenance, Mapping):
        raise TaskInputError("provenance must be an object")
    _repository_context(task_record)
    return task_record


def _validated_mapping(value: Mapping[str, Any]) -> dict[str, Any]:
    materialized = dict(value)
    try:
        _validate_json_shape(materialized)
        _validate_links(materialized)
    except ReportInputError as error:
        raise TaskInputError(str(error)) from error

    has_task = isinstance(materialized.get("task"), Mapping)
    has_tasks = isinstance(materialized.get("tasks"), list)
    if has_task == has_tasks:
        raise TaskInputError("envelope must contain exactly one task or tasks array")
    if has_task:
        materialized["task"] = _validate_task(materialized["task"])
    else:
        tasks = materialized["tasks"]
        if len(tasks) > MAX_TASKS:
            raise TaskInputError("task count exceeds the input bound")
        materialized["tasks"] = [_validate_task(task) for task in tasks]
    return materialized


def load_task_envelope_json(input_path: Path | str) -> dict[str, Any]:
    """Load one explicit task or task-list JSON envelope without filesystem discovery."""

    path = Path(input_path).expanduser()
    try:
        _private_file(path)
        value, _ = _read_json_file(path)
        return _validated_mapping(value)
    except TaskInputError:
        raise
    except ReportInputError as error:
        raise TaskInputError(str(error)) from error


def load_task_envelope(
    source: Mapping[str, Any] | Path | str,
) -> dict[str, Any]:
    """Validate a mapping or load one bounded absolute JSON file."""

    if isinstance(source, Mapping):
        return _validated_mapping(source)
    return load_task_envelope_json(source)


def _escape_text(value: object) -> str:
    return html.escape(str(value), quote=False)


def _inline_markdown(value: str) -> str:
    """Render inline code, bold, ``<br>`` and bare ``<url>`` in escaped text."""

    # Odd parts are code spans and stay literal.
    parts = re.split(r"`([^`\n]+)`", _escape_text(value))
    for index, part in enumerate(parts):
        if index % 2:
            parts[index] = f"<code>{part}</code>"
            continue
        part = re.sub(r"&lt;br\s*/?&gt;", "<br>", part)
        parts[index] = re.sub(r"&lt;(https?://[^\s&]+)&gt;", r"\1", part)
    # Bold may wrap code spans; asterisks inside a code span are never bold.
    return re.sub(
        r"(<code>.*?</code>)"
        r"|\*\*(?=\S)((?:<code>.*?</code>|[^<])+?)(?<=\S)\*\*",
        lambda match: match[1] or f"<strong>{match[2]}</strong>",
        "".join(parts),
    )


def _without_line_ending(value: str) -> str:
    if value.endswith("\r\n"):
        return value[:-2]
    if value.endswith(("\n", "\r")):
        return value[:-1]
    return value


def _render_markdown(value: str) -> str:
    """Render headings, lists, inline code and fenced code, escaping all input text."""

    lines = value.splitlines(keepends=True)
    output: list[str] = []
    paragraph: list[str] = []
    list_kind: str | None = None
    list_items: list[str] = []
    in_fence = False
    fence_language = ""
    fence_lines: list[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            output.append(f"<p>{_inline_markdown(' '.join(paragraph))}</p>")
            paragraph.clear()

    def flush_list() -> None:
        nonlocal list_kind
        if list_items:
            tag = "ol" if list_kind == "ordered" else "ul"
            output.append(
                f"<{tag}>"
                + "".join(f"<li>{_inline_markdown(item)}</li>" for item in list_items)
                + f"</{tag}>"
            )
            list_items.clear()
        list_kind = None

    def flush_fence() -> None:
        nonlocal fence_lines, fence_language
        language_class = _language_class(fence_language)
        class_attribute = (
            f' class="language-{language_class}"' if language_class else ""
        )
        source = "".join(fence_lines)
        output.append(
            f"<pre><code{class_attribute}>{_highlight_code(source, fence_language)}</code></pre>"
        )
        fence_lines = []
        fence_language = ""

    for raw_line in lines:
        line = _without_line_ending(raw_line)
        fence = re.fullmatch(r"```\s*([A-Za-z0-9_.+#-]*)\s*", line)
        if in_fence:
            if fence:
                in_fence = False
                flush_fence()
            else:
                fence_lines.append(raw_line)
            continue
        if fence:
            flush_paragraph()
            flush_list()
            in_fence = True
            fence_language = fence.group(1)
            continue
        heading = re.fullmatch(r"(#{1,4})\s+(.+?)\s*#*", line)
        if heading is not None:
            flush_paragraph()
            flush_list()
            level = min(6, max(3, len(heading.group(1))))
            output.append(f"<h{level}>{_inline_markdown(heading.group(2))}</h{level}>")
            continue
        unordered = re.fullmatch(r"\s*[-*+]\s+(.+)", line)
        ordered = re.fullmatch(r"\s*\d+[.)]\s+(.+)", line)
        if unordered or ordered:
            flush_paragraph()
            kind = "unordered" if unordered else "ordered"
            if list_kind not in {None, kind}:
                flush_list()
            list_kind = kind
            if unordered is not None:
                item = unordered.group(1)
            else:
                assert ordered is not None
                item = ordered.group(1)
            list_items.append(item)
            continue
        if not line.strip():
            flush_paragraph()
            flush_list()
            continue
        if list_kind is not None:
            if line[:1].isspace():
                # A wrapped list item continues on an indented line.
                list_items[-1] += " " + line.strip()
                continue
            flush_list()
        paragraph.append(line.strip())
    if in_fence:
        flush_fence()
    flush_paragraph()
    flush_list()
    return "".join(output)


def _language_class(value: object) -> str:
    language = str(value).strip().lower()
    return re.sub(r"[^a-z0-9_-]+", "-", language).strip("-")


def _display(value: object) -> str:
    if value is None:
        return "Not supplied"
    return str(value)


def _human_label(value: object) -> str:
    """Turn machine-oriented metadata keys into readable labels without changing values."""

    label = re.sub(r"[_-]+", " ", str(value)).strip()
    label = re.sub(r"\s+", " ", label)
    return label[:1].upper() + label[1:] if label else "Not supplied"


def _count_display(value: object, singular: str) -> str:
    if value is None:
        return "Not supplied"
    count = len(value) if isinstance(value, list) else 0
    suffix = "" if count == 1 else "s"
    return f"{count} {singular}{suffix}"


def _normalized_stages(task: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return ordered disclosed stages, deriving one initial stage from a visible prompt."""

    stages = task.get("stages")
    prompt = _optional_text(task, "prompt", "visible_prompt")
    if stages is None or (
        isinstance(stages, list) and not stages and prompt is not None
    ):
        if prompt is None:
            return []
        return [
            {
                "sequence": 1,
                "title": "Initial",
                "kind": "initial",
                "visibility": "visible",
                "prompt": prompt,
            }
        ]
    if not isinstance(stages, list):
        raise TaskInputError("stages must be an array")
    ordered = sorted(
        enumerate(stages, 1),
        key=lambda pair: _sequence_number(
            pair[1].get("sequence", pair[1].get("order")), pair[0]
        ),
    )
    result: list[dict[str, Any]] = []
    for fallback, stage in ordered:
        normalized = dict(stage)
        sequence = _sequence_number(stage.get("sequence", stage.get("order")), fallback)
        normalized["sequence"] = sequence
        if (
            len(ordered) == 1
            and prompt is not None
            and _optional_text(stage, "prompt") is None
            and str(stage.get("visibility", "")).strip().lower()
            not in _WITHHELD_VISIBILITY
        ):
            normalized["prompt"] = prompt
        result.append(normalized)
    return result


def _nav_link(label: object, href: object) -> str:
    safe = _safe_relative_link(href)
    return f'<a href="{html.escape(safe, quote=True)}">{html.escape(str(label), quote=True)}</a>'


def _external_link(label: object, href: str) -> str:
    return f'<a href="{html.escape(href, quote=True)}">{html.escape(str(label), quote=True)}</a>'


def _navigation(
    envelope: Mapping[str, Any], task: Mapping[str, Any] | None = None
) -> str:
    task = task or {}
    links: list[str] = []
    tasks_href = task.get("tasks_href", envelope.get("tasks_href"))
    if tasks_href is not None:
        links.append(_nav_link("Task list", tasks_href))
    leaderboard_href = task.get("leaderboard_href", envelope.get("leaderboard_href"))
    if leaderboard_href is not None:
        links.append(_nav_link("Leaderboard", leaderboard_href))
    reports = task.get("reports", [])
    if isinstance(reports, list):
        links.extend(
            _nav_link(
                report.get("label", "Saved report"),
                report.get("href", report.get("url")),
            )
            for report in reports
            if isinstance(report, Mapping)
            and report.get("href", report.get("url")) is not None
        )
    if not links:
        return ""
    return (
        '<nav class="task-nav" aria-label="Task and report navigation">'
        '<span class="task-nav-label">Navigate</span>' + "".join(links) + "</nav>"
    )


def _render_source_files(task: Mapping[str, Any]) -> str:
    source_files = task.get("source_files", task.get("starter_code"))
    if not source_files:
        return ""
    details: list[str] = []
    for index, source in enumerate(source_files, 1):
        language = source["language"]
        language_class = _language_class(language)
        class_attribute = (
            f' class="language-{language_class}"' if language_class else ""
        )
        content = source["content"]
        source_markup = (
            f'<pre class="source-code"><code{class_attribute}>'
            f"{_highlight_code(content, language)}</code></pre>"
        )
        details.append(
            '<details class="task-source"><summary>'
            f"{html.escape(str(source['path']))} · {html.escape(str(language))}</summary>"
            + _copy_panel(f"task-source-{index}", source_markup, copy_text=content)
            + "</details>"
        )
    return '<div class="task-source-list">' + "".join(details) + "</div>"


def _render_stages(task: Mapping[str, Any]) -> str:
    stages = _normalized_stages(task)
    if not stages:
        return ""
    items: list[str] = []
    for stage in stages:
        sequence = int(stage["sequence"])
        title = _display(stage.get("title", stage.get("stage_id", f"Stage {sequence}")))
        kind = _optional_text(stage, "kind")
        visibility = _optional_text(stage, "visibility")
        summary = _optional_text(stage, "summary")
        checks = stage.get("checks", stage.get("check_summaries"))
        check_markup = ""
        if checks:
            check_markup = (
                '<details class="task-stage-checks"><summary>Checks</summary><ul>'
                + "".join(
                    f"<li>{_inline_markdown(str(check))}</li>" for check in checks
                )
                + "</ul></details>"
            )
        prompt = _optional_text(stage, "prompt")
        normalized_visibility = (visibility or "").lower().strip()
        if normalized_visibility in _WITHHELD_VISIBILITY:
            prompt_markup = (
                f'<p class="quiet">Prompt withheld because supplied visibility is '
                f"{html.escape(visibility or 'withheld')}.</p>"
            )
        elif prompt is not None:
            prompt_markup = _copy_panel(
                f"task-stage-{sequence}-prompt",
                _render_markdown(prompt),
                copy_text=prompt,
            )
        else:
            prompt_markup = ""
        summary_markup = _render_markdown(summary) if summary is not None else ""
        prompt_section = (
            f'<div class="task-stage-prompt"><p class="field-label">Prompt</p>{prompt_markup}</div>'
            if prompt_markup
            else ""
        )
        meta = [f"<span>Stage {sequence}</span>"]
        if kind is not None:
            meta.append(f"<span>{html.escape(kind)}</span>")
        if visibility is not None:
            meta.append(f"<span>{html.escape(visibility)}</span>")
        items.append(
            '<li class="task-stage-item">'
            f'<div class="task-stage-meta">{"".join(meta)}</div>'
            f"<h3>{html.escape(title)}</h3>{summary_markup}"
            f"{prompt_section}"
            f"{check_markup}</li>"
        )
    return '<ol class="task-stages">' + "".join(items) + "</ol>"


def _render_limitations(task: Mapping[str, Any]) -> str:
    values = task.get("limitations")
    if values is None:
        return ""
    values = values if isinstance(values, list) else [values]
    if not values:
        return ""
    return (
        '<ul class="limitations">'
        + "".join(f"<li>{_inline_markdown(str(value))}</li>" for value in values)
        + "</ul>"
    )


def _render_reports(task: Mapping[str, Any]) -> str:
    reports = task.get("reports")
    if not isinstance(reports, list) or not reports:
        return ""
    links = "".join(
        f"<li>{_nav_link(report.get('label', 'Saved report'), report.get('href', report.get('url')))}</li>"
        for report in reports
        if isinstance(report, Mapping)
    )
    return f'<ul class="link-list">{links}</ul>'


def _render_task_metadata(task: Mapping[str, Any]) -> str:
    source_files = task.get("source_files", task.get("starter_code"))
    stages = _normalized_stages(task)
    language = _optional_text(task, "language")
    values = [
        "<div><dt>Task ID</dt><dd><code>"
        + html.escape(str(task["task_id"]))
        + "</code></dd></div>"
    ]
    if language is not None:
        values.append(f"<div><dt>Language</dt><dd>{html.escape(language)}</dd></div>")
    if "source_files" in task or "starter_code" in task:
        values.append(
            f"<div><dt>Starter files</dt><dd>{html.escape(_count_display(source_files, 'file'))}</dd></div>"
        )
    if stages or isinstance(task.get("stages"), list):
        values.append(
            f"<div><dt>Lifecycle stages</dt><dd>{html.escape(_count_display(stages, 'stage'))}</dd></div>"
        )
    difficulty = _optional_text(task, "difficulty")
    if difficulty is not None:
        values.append(
            f"<div><dt>Difficulty</dt><dd>{html.escape(difficulty)}</dd></div>"
        )
    return '<dl class="detail-list task-metadata">' + "".join(values) + "</dl>"


def _render_repository_context(task: Mapping[str, Any]) -> str:
    context = _repository_context(task)
    if not context:
        return ""
    commit = context.get("upstream_commit")
    commit_markup = (
        " · "
        + _external_link("pinned commit", context["commit_href"])
        + f" <code>{html.escape(commit[:12])}</code>"
        if commit is not None
        else ""
    )
    return (
        '<div class="task-repository"><p class="field-label">Repository</p>'
        + _external_link(context["repository"], context["repository_href"])
        + commit_markup
        + "</div>"
    )


def _render_requirements(task: Mapping[str, Any]) -> str:
    contract = _optional_text(task, "contract")
    if contract is None:
        return ""
    return (
        '<section class="report-section" aria-labelledby="requirements-heading">'
        '<p class="section-index">Task requirements</p>'
        '<h2 id="requirements-heading">Requirements</h2>'
        '<h3 id="contract-heading">Contract</h3>'
        + _copy_panel(
            "task-contract",
            _render_markdown(contract),
            copy_text=contract,
        )
        + "</section>"
    )


def _render_provenance(task: Mapping[str, Any]) -> str:
    provenance = task.get("provenance")
    if not isinstance(provenance, Mapping) or not provenance:
        return ""
    detail_markup = (
        '<dl class="detail-list">'
        + "".join(
            f"<div><dt>{html.escape(_human_label(key))}</dt>"
            f"<dd><code>{html.escape(_display(value))}</code></dd></div>"
            for key, value in sorted(provenance.items(), key=lambda pair: str(pair[0]))
        )
        + "</dl>"
    )
    return (
        '<section class="report-section" aria-labelledby="provenance-heading">'
        '<p class="section-index">Traceability</p><h2 id="provenance-heading">Provenance</h2>'
        '<details class="task-provenance"><summary>Show provenance</summary>'
        + detail_markup
        + "</details></section>"
    )


def render_task(
    source: Mapping[str, Any] | Path | str,
    *,
    base_href: str | None = None,
) -> bytes:
    """Render one explicit task record with overview first and details collapsed."""

    envelope = load_task_envelope(source)
    task = envelope.get("task")
    if not isinstance(task, Mapping):
        raise TaskInputError("task mode requires a task object")
    task_id = str(task["task_id"])
    title = str(task["title"])
    overview = _optional_text(task, "summary", "goal")
    examples = task.get("examples")
    body = _navigation(envelope, task) + '<div class="task-prose task-explainer">'
    body += (
        '<section class="task-overview report-section" aria-labelledby="overview-heading">'
        '<p class="section-index">Task overview</p><h2 id="overview-heading">Overview</h2>'
        + (_render_markdown(overview) if overview is not None else "")
        + _render_repository_context(task)
        + _render_task_metadata(task)
        + "</section>"
    )
    body += _render_requirements(task)
    if isinstance(examples, str):
        body += (
            '<section class="report-section" aria-labelledby="examples-heading">'
            '<p class="section-index">Supplied behavior</p><h2 id="examples-heading">Examples</h2>'
            + _copy_panel(
                "task-examples",
                _render_markdown(examples),
                copy_text=examples,
            )
            + "</section>"
        )
    source_markup = _render_source_files(task)
    if source_markup:
        body += (
            '<section class="report-section" aria-labelledby="source-heading">'
            '<p class="section-index">Starting point</p><h2 id="source-heading">Starter source</h2>'
            f"{source_markup}</section>"
        )
    stages_markup = _render_stages(task)
    if stages_markup:
        body += (
            '<section class="report-section" aria-labelledby="stages-heading">'
            '<p class="section-index">Lifecycle</p><h2 id="stages-heading">Lifecycle</h2>'
            f"{stages_markup}</section>"
        )
    limitations_markup = _render_limitations(task)
    if limitations_markup:
        body += (
            '<section class="report-section" aria-labelledby="limitations-heading">'
            '<p class="section-index">Interpretation boundary</p><h2 id="limitations-heading">Limitations</h2>'
            f"{limitations_markup}</section>"
        )
    reports_markup = _render_reports(task)
    if reports_markup:
        body += (
            '<section class="report-section" aria-labelledby="reports-heading">'
            '<p class="section-index">Retained evidence</p><h2 id="reports-heading">Saved reports</h2>'
            f"{reports_markup}</section>"
        )
    body += _render_provenance(task)
    body += "</div>"
    return _document(
        title=title,
        eyebrow=f"CodeQualityBench / Field Notes / task {task_id}",
        lede="Read the repository context, task prompt, and initial stage.",
        body=body,
        footer="Task explainer · supplied task details only.",
        leaderboard_href=task.get("leaderboard_href", envelope.get("leaderboard_href")),
        tasks_href=task.get("tasks_href", envelope.get("tasks_href")),
        ledger_href=task.get("ledger_href", envelope.get("ledger_href")),
        current_page="tasks",
        notice_primary="SUPPLIED TASK DATA ONLY · not a benchmark run",
        notice_secondary="LOCAL TASK LIBRARY / NO LIVE EXECUTION",
        base_href=base_href,
    )


def render_task_list(
    source: Mapping[str, Any] | Path | str,
    *,
    base_href: str | None = None,
) -> bytes:
    """Render a deterministic list of explicitly supplied tasks."""

    envelope = load_task_envelope(source)
    tasks = envelope.get("tasks")
    if not isinstance(tasks, list):
        raise TaskInputError("task list mode requires a tasks array")
    cards: list[str] = []
    for task in sorted(tasks, key=lambda item: str(item["task_id"])):
        task_id = str(task["task_id"])
        title = str(task["title"])
        href = task.get("task_href")
        title_markup = (
            _nav_link(title, href) if href is not None else html.escape(title)
        )
        summary = _optional_text(task, "summary", "goal")
        reports = task.get("reports")
        parts = [
            '<article class="task-card"><p class="card-kicker">Task</p>',
            f"<h2>{title_markup}</h2><p><code>{html.escape(task_id)}</code></p>",
        ]
        if summary:
            parts.append(_render_markdown(summary))
        repository_markup = _render_repository_context(task)
        if repository_markup:
            parts.append(repository_markup)
        if isinstance(reports, list) and reports:
            parts.append(
                '<ul class="link-list">'
                + "".join(
                    f"<li>{_nav_link(report.get('label', 'Saved report'), report.get('href', report.get('url')))}</li>"
                    for report in reports
                    if isinstance(report, Mapping)
                    and report.get("href", report.get("url")) is not None
                )
                + "</ul>"
            )
        parts.append("</article>")
        cards.append("".join(parts))
    body = _navigation(envelope)
    body += (
        '<section class="review-order" aria-labelledby="task-list-heading">'
        '<p class="section-index">Task library</p><h2 id="task-list-heading">Task list</h2>'
        "<p>Browse tasks and their saved benchmark runs.</p></section>"
        '<section class="report-section" aria-labelledby="tasks-heading">'
        '<p class="section-index">Task records</p><h2 id="tasks-heading">Available tasks</h2>'
        f'<div class="task-list">{"".join(cards) or '<p class="empty">No task records were supplied.</p>'}</div></section>'
    )
    return _document(
        title=str(envelope.get("title") or "CodeQualityBench tasks"),
        eyebrow="CodeQualityBench / Field Notes / task library",
        lede="Browse tasks and their saved benchmark runs.",
        body=body,
        footer="Task list · supplied task details only.",
        page_class="browse-page",
        main_class="browse-main",
        leaderboard_href=envelope.get("leaderboard_href"),
        tasks_href=envelope.get("tasks_href"),
        ledger_href=envelope.get("ledger_href"),
        current_page="tasks",
        notice_primary="SUPPLIED TASK RECORDS ONLY · not a ranking",
        notice_secondary="LOCAL TASK LIBRARY / NO LIVE EXECUTION",
        base_href=base_href,
    )


# Friendly aliases for callers that use the plural page terminology.
render_task_page = render_task
render_tasks = render_task_list

__all__ = [
    "TaskInputError",
    "load_task_envelope",
    "load_task_envelope_json",
    "render_task",
    "render_task_list",
    "render_task_page",
    "render_tasks",
]
