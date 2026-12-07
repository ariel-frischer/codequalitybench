"""Private, deterministic HTML views over retained benchmark result JSON.

This module only reads bounded JSON records. It never executes source files, invokes a
provider or judge, assigns a canonical benchmark score, or overwrites an existing report.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final, cast

from codequalitybench.pilot.benchmark_report_inputs import (
    _MISSING,
    BenchmarkBundle,
    ReportInputError,
    _as_bundle,
    _read_json_file,
    _safe_relative_link,
    _validate_json_shape,
    _validate_links,
)
from codequalitybench.pilot.benchmark_report_judge import _render_judge
from codequalitybench.pilot.benchmark_report_scoring import (
    CURRENT_SCORING_VERSION,
    _judge_stage_records,
    run_scoring_version,
)
from codequalitybench.pilot.benchmark_report_sections import (
    _completion_label,
    _render_correctness_details,
    _render_cost,
    _render_deterministic_summary,
    _render_identity,
    _render_limitations,
    _render_measurement_evidence,
    _render_metrics,
    _render_report_navigation,
    _render_result_guide,
    _render_retries,
    _render_run_details,
    _render_score_cards,
    _render_stage_evolution,
)
from codequalitybench.pilot.benchmark_report_values import (
    _display,
    _escape,
    _identity_value,
    _pick,
    _stages,
    _status_markup,
    _top_status,
)
from codequalitybench.pilot.report_theme import REPORT_THEME_CSS
from codequalitybench.pilot.site_header import render_site_header

_FORBIDDEN_LEADERBOARD_KEYS = frozenset(
    {
        "rank",
        "ranking",
        "rankings",
        "winner",
        "universal_winner",
        "overall_score",
        "universal_score",
        "aggregate_score",
        "composite_score",
    }
)


_REPORT_UI_CSS: Final = r"""
/* Compact report chrome for the result view. The source Field Notes theme remains shared. */
main { width: min(1344px, calc(100% - 40px)); padding: 28px 0 64px; }
.hero {
  grid-template-columns: 1fr;
  gap: 7px;
  align-items: start;
  padding: 0 0 18px;
}
.hero h1 {
  max-width: 100%;
  margin: 7px 0 0;
  font-size: clamp(1.5rem, 3vw, 2rem);
  letter-spacing: -.025em;
}
.hero .lede { margin: 0; font-size: .9rem; }
.hero-mark { display: none; }
.identity-bar.compact-metadata {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 20px;
  margin: 14px 0 18px;
  border: 0;
  background: transparent;
}
.compact-metadata .identity-item {
  display: flex;
  min-width: 0;
  gap: 6px;
  align-items: baseline;
  padding: 0;
  background: transparent;
}
.compact-metadata .identity-item + .identity-item { border-left: 0; }
.compact-metadata .identity-item span { display: inline; margin: 0; font-size: .68rem; }
.compact-metadata .identity-item code { display: inline; font-size: .78rem; }
.compact-metadata .score-card-icon { width: 14px; height: 14px; flex: none; align-self: center; margin: 0; }
.score-deck {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin: 0 0 18px;
}
.score-card {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: 10px;
  min-width: 0;
  padding: 13px 14px;
  border: 1px solid var(--line);
  background: var(--panel);
}
.score-card-icon {
  width: 20px;
  height: 20px;
  margin-top: 2px;
  color: var(--accent);
}
html { scroll-behavior: smooth; }
@media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } }
.score-card { color: inherit; text-decoration: none; }
.score-card:hover { border-color: var(--accent); }
.score-card:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
#deterministic-heading, #judge-heading { scroll-margin-top: var(--site-header-offset, 1rem); }
.score-card h2 { margin: 2px 0 4px; font: 700 .9rem/1.25 Arial, sans-serif; letter-spacing: 0; }
.score-value { display: block; color: var(--ink); font-size: clamp(1.35rem, 2.5vw, 1.9rem); font-weight: 800; line-height: 1.15; }
.score-card .metric-note { margin-top: 4px; }
.score-method { margin: 0 0 24px; padding: 0 12px; border: 1px solid var(--line); background: var(--panel); }
.score-method > summary { padding: 10px 0; }
.deterministic-summary { min-width: 980px; }
.deterministic-summary td { min-width: 9rem; }
.score-cell { white-space: nowrap; }
.score-withheld { color: var(--muted); }
.correctness-details { margin-top: 0; }
.correctness-details > summary { padding: 10px 0; }
.completion-strip > div { width: 100%; }
.stage-evolution ol { display: flex; flex-wrap: wrap; gap: .65rem; list-style: none; padding: 0; margin: .8rem 0 0; }
.stage-evolution li { display: flex; align-items: center; gap: .6rem; }
.stage-evolution li + li::before { content: "→"; color: var(--muted); }
.stage-evolution a { display: flex; align-items: center; gap: .5rem; text-decoration: none; color: inherit; min-height: 44px; }
.stage-status { display:inline-block; width:7px; height:7px; flex:none; border:1px solid var(--muted); border-radius:50%; }
.stage-status.is-passed { background:var(--accent); border-color:var(--accent); }
.stage-status.is-failed { background:#e5a093; border-color:#e5a093; border-radius:1px; }
.stage-evolution strong { font-size: .88rem; }
.stage-evolution a:focus-visible { outline: 2px solid currentColor; outline-offset: 3px; }
tr[id^="stage-score-"] { scroll-margin-top: var(--site-header-offset, 1rem); }
@media (max-width: 800px) {
  main { width: min(100% - 28px, 680px); padding-top: 20px; }
  .hero { padding-bottom: 14px; }
  .hero h1 { font-size: 1.5rem; }
  .score-deck { grid-template-columns: 1fr; gap: 8px; }
  .score-card { padding: 11px 12px; }
}
"""


_COPY_SCRIPT: Final = r"""
(function () {
  "use strict";

  var siteHeader = document.querySelector(".site-header");
  if (siteHeader) {
    function updateHeaderOffset() {
      document.documentElement.style.setProperty("--site-header-offset", (siteHeader.getBoundingClientRect().height + 16) + "px");
    }
    updateHeaderOffset();
    new ResizeObserver(updateHeaderOffset).observe(siteHeader);
  }

  function statusFor(button, message) {
    var statusId = button.getAttribute("data-copy-status");
    var status = statusId ? document.getElementById(statusId) : null;
    if (status) status.textContent = message;
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "true");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.focus();
    area.select();
    area.setSelectionRange(0, area.value.length);
    var copied = false;
    try {
      copied = document.execCommand("copy");
    } catch (error) {
      copied = false;
    }
    if (area.parentNode) area.parentNode.removeChild(area);
    return copied;
  }

  function copyTarget(button) {
    var targetId = button.getAttribute("data-copy-target");
    var target = targetId ? document.getElementById(targetId) : null;
    if (!target) {
      statusFor(button, "Copy unavailable");
      return;
    }
    var text = target.getAttribute("data-copy-text");
    if (text === null) text = target.textContent || "";
    statusFor(button, "Copying…");

    var clipboard = navigator.clipboard;
    if (clipboard && typeof clipboard.writeText === "function") {
      clipboard.writeText(text).then(
        function () { statusFor(button, "Copied"); },
        function () { statusFor(button, fallbackCopy(text) ? "Copied" : "Copy failed"); }
      );
      return;
    }
    statusFor(button, fallbackCopy(text) ? "Copied" : "Copy failed");
  }

  document.addEventListener("click", function (event) {
    var clicked = event.target;
    if (!clicked || typeof clicked.closest !== "function") return;
    var button = clicked.closest("button[data-copy-target]");
    if (button) copyTarget(button);
  });
})();
"""


def _render_site_header(
    leaderboard_href: object,
    *,
    tasks_href: object,
    ledger_href: object,
    current_page: str,
    notice_primary: str,
    notice_secondary: str,
) -> str:
    if all(
        value is _MISSING or value is None
        for value in (leaderboard_href, tasks_href, ledger_href)
    ):
        return ""
    try:
        return render_site_header(
            leaderboard_href=(
                None if leaderboard_href is _MISSING else leaderboard_href
            ),
            tasks_href=None if tasks_href is _MISSING else tasks_href,
            ledger_href=None if ledger_href is _MISSING else ledger_href,
            current_page=current_page,
            notice_primary=notice_primary,
            notice_secondary=notice_secondary,
        )
    except ValueError as exc:
        raise ReportInputError(str(exc).replace("header ", "")) from exc


def _document(
    *,
    title: str,
    eyebrow: str,
    lede: str,
    body: str,
    footer: str = "Generated offline from bounded retained data. This view is not a publication or admission decision.",
    page_class: str = "",
    main_class: str = "",
    leaderboard_href: object = _MISSING,
    tasks_href: object = _MISSING,
    ledger_href: object = _MISSING,
    current_page: str = "",
    notice_primary: str = "RETAINED DATA ONLY · no live execution",
    notice_secondary: str = "OFFLINE REPORT / NO NEW OBSERVATIONS",
    base_href: str | None = None,
) -> bytes:
    hero_lede = f'<p class="lede">{_escape(lede)}</p>' if lede else ""
    description = lede or "Offline retained benchmark result report."
    page_classes = "paper" + (f" {_escape(page_class)}" if page_class else "")
    main_attribute = f' class="{_escape(main_class)}"' if main_class else ""
    site_header = _render_site_header(
        leaderboard_href,
        tasks_href=tasks_href,
        ledger_href=ledger_href,
        current_page=current_page,
        notice_primary=notice_primary,
        notice_secondary=notice_secondary,
    )
    base_markup = f'<base href="{_escape(base_href)}">' if base_href is not None else ""
    page = (
        f'<!doctype html>\n<html lang="en" class="{page_classes}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="color-scheme" content="dark"><meta name="theme-color" content="#101713">'
        f'<meta name="description" content="{_escape(description)}"><title>{_escape(title)}</title>'
        + base_markup
        + f"<style>{REPORT_THEME_CSS}{_REPORT_UI_CSS}</style></head><body>"
        + site_header
        + '<a class="skip-link" href="#main-content">Skip to main content</a>'
        + f'<main id="main-content"{main_attribute}>'
        + f'<header class="hero"><div><p class="eyebrow">{_escape(eyebrow)}</p><h1>{_escape(title)}</h1>{hero_lede}</div></header>'
        + body
        + f"<footer>{_escape(footer)}</footer>"
        + f"</main><script>{_COPY_SCRIPT}</script></body></html>\n"
    )
    return page.encode("utf-8")


def render_benchmark_report(
    source: BenchmarkBundle | Mapping[str, Any] | Path | str,
    *,
    base_href: str | None = None,
) -> bytes:
    """Render one per-benchmark result page from a validated saved-data bundle."""

    from codequalitybench.quality.language_reporting import render_language_metrics

    bundle = _as_bundle(source)
    stages = _stages(bundle)
    task = _display(_identity_value(bundle, "task_id", "task", "benchmark_id"))
    status = _top_status(bundle)
    status_section = (
        '<section class="completion-strip" aria-labelledby="state-heading">'
        '<div><p class="section-index">Result state</p><h2 id="state-heading">'
        + _escape(_completion_label(status, stages))
        + "</h2>"
        + _render_stage_evolution(stages)
        + "</div></section>"
    )
    # Reference material stays one click away instead of lengthening the page.
    metrics_section = (
        '<section class="report-section section-fold" aria-labelledby="metrics-heading"><details><summary>'
        '<h2 id="metrics-heading">Stage measurements</h2></summary><p class="section-intro">Minimal input and output measurements for each stage. “Not observed” means the run did not save that measurement.</p>'
        + _render_metrics(bundle)
        + _render_retries(bundle)
        + _render_measurement_evidence(bundle)
        + "</details></section>"
    )
    cost_section = (
        '<section class="report-section section-fold" aria-labelledby="cost-heading"><details><summary>'
        '<h2 id="cost-heading">API-equivalent estimate vs actual billing</h2></summary><p class="section-intro">Retained API-equivalent estimates are not invoices; actual provider billing appears only when a retained billing observation is supplied. Missing values stay "Not observed", never fabricated or inferred.</p>'
        + _render_cost(bundle)
        + "</details></section>"
    )
    limitations_section = (
        '<section class="report-section section-fold" aria-labelledby="limitations-heading"><details><summary>'
        '<h2 id="limitations-heading">Limitations and missingness</h2></summary>'
        + _render_limitations(bundle)
        + "</details></section>"
    )
    return _document(
        title=str(bundle.manifest.get("title") or f"{task} benchmark results"),
        eyebrow="CodeQualityBench / Field Notes / per-benchmark results",
        lede="",
        body=_render_report_navigation(bundle)
        + _render_identity(bundle)
        + _render_score_cards(bundle)
        + status_section
        + _render_deterministic_summary(bundle)
        + render_language_metrics(
            stages,
            task_id=task,
            weighted=run_scoring_version(_judge_stage_records(bundle.judge or {}))
            == CURRENT_SCORING_VERSION,
        )
        + _render_judge(bundle)
        + _render_correctness_details(bundle)
        + metrics_section
        + cost_section
        + _render_run_details(bundle)
        + limitations_section
        + _render_result_guide(bundle, stages),
        leaderboard_href=_pick(bundle.manifest, "leaderboard_href"),
        tasks_href=_pick(bundle.manifest, "tasks_href"),
        ledger_href=_pick(bundle.manifest, "ledger_href"),
        current_page="benchmarks",
        notice_primary="RETAINED REPORT DATA · no live execution",
        notice_secondary="OFFLINE EVIDENCE VIEW / NO NEW OBSERVATIONS",
        base_href=base_href,
    )


def _leaderboard_payload(
    source: Sequence[Mapping[str, Any]] | Mapping[str, Any] | Path | str,
) -> tuple[object, dict[str, Any]]:
    navigation: dict[str, Any] = {}
    if isinstance(source, (str, Path)):
        path = Path(source).expanduser()
        if (
            path.is_symlink()
            or not path.is_file()
            or not path.is_absolute()
            or path != path.resolve()
        ):
            raise ReportInputError(
                "leaderboard input must be an absolute, real JSON file"
            )
        value, _ = _read_json_file(path)
        raw = value.get("records")
        navigation = {
            key: value[key]
            for key in ("tasks_href", "ledger_href", "leaderboard_href")
            if key in value
        }
    elif isinstance(source, Mapping):
        _validate_json_shape(source)
        _validate_links(source)
        raw = source.get("records")
        navigation = {
            key: source[key]
            for key in ("tasks_href", "ledger_href", "leaderboard_href")
            if key in source
        }
    else:
        raw = source
    return raw, navigation


def _leaderboard_records(
    source: Sequence[Mapping[str, Any]] | Mapping[str, Any] | Path | str,
) -> list[dict[str, Any]]:
    raw, _ = _leaderboard_payload(source)
    if not isinstance(raw, Sequence) or isinstance(raw, str):
        raise ReportInputError("leaderboard input must contain a records array")
    if len(raw) > 256:
        raise ReportInputError("leaderboard record count exceeds the input bound")
    records: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise ReportInputError("leaderboard records must be objects")
        _validate_json_shape(item)
        _validate_links(item)
        for key in item:
            if str(key).lower() in _FORBIDDEN_LEADERBOARD_KEYS:
                raise ReportInputError(f"unsupported leaderboard field: {key}")
        records.append(dict(item))
    return sorted(
        records,
        key=lambda item: (
            str(item.get("task_id", item.get("task", ""))),
            str(item.get("model", "")),
            str(item.get("effort", "")),
            str(item.get("id", "")),
        ),
    )


def _render_leaderboard_navigation(navigation: Mapping[str, Any]) -> str:
    links: list[str] = []
    if "tasks_href" in navigation:
        links.append(
            f'<a href="{_escape(_safe_relative_link(navigation["tasks_href"]))}">'
            "Task list</a>"
        )
    if "leaderboard_href" in navigation:
        links.append(
            f'<a href="{_escape(_safe_relative_link(navigation["leaderboard_href"]))}">'
            "Leaderboard</a>"
        )
    if not links:
        return ""
    return (
        '<nav class="report-nav" aria-label="Task and report navigation">'
        '<span class="report-nav-label">Navigate</span>' + "".join(links) + "</nav>"
    )


def render_leaderboard(
    source: Sequence[Mapping[str, Any]] | Mapping[str, Any] | Path | str,
    *,
    base_href: str | None = None,
    collection: str = "core",
) -> bytes:
    """Render core repository records, or explicitly request the historical ledger."""

    from codequalitybench.repository_tasks import REPOSITORY_TASK_IDS

    if collection not in {"core", "all"}:
        raise ReportInputError("unsupported leaderboard collection")
    raw, navigation = _leaderboard_payload(source)
    records = _leaderboard_records(cast(Sequence[Mapping[str, Any]], raw))
    if collection == "core":
        records = [
            record
            for record in records
            if isinstance(
                task_id := _pick(record, "task_id", "task", "benchmark_id"), str
            )
            and task_id in REPOSITORY_TASK_IDS
        ]
    cards = []
    for record in records:
        task = _display(_pick(record, "task_id", "task", "benchmark_id"))
        model = _display(_pick(record, "model", "model_id"))
        effort = _display(_pick(record, "effort", "reasoning_effort"))
        status = _pick(record, "status", "outcome")
        lifecycle = _pick(record, "lifecycle", "lifecycle_state")
        judge = _pick(record, "judge_status", "judge")
        task_href = record.get("task_href")
        report_href = record.get("report_href")
        title = f"{model} {effort} / {task}"
        task_markup = (
            f'<a href="{_escape(_safe_relative_link(report_href))}">{_escape(title)}</a>'
            if report_href is not None
            else _escape(title)
        )
        record_links: list[str] = []
        if task_href is not None:
            record_links.append(
                f'<a href="{_escape(_safe_relative_link(task_href))}">Task explainer</a>'
            )
        cards.append(
            '<article class="ledger-card"><div class="ledger-topline">'
            f'<div><p class="card-kicker">Benchmark report</p><h2>{task_markup}</h2></div>{_status_markup(status)}</div>'
            '<dl class="detail-list">'
            f"<div><dt>Model</dt><dd>{_escape(_display(model))}</dd></div>"
            f"<div><dt>Effort</dt><dd>{_escape(_display(effort))}</dd></div>"
            f"<div><dt>Lifecycle</dt><dd>{_escape(_display(lifecycle))}</dd></div>"
            f"<div><dt>Judge record</dt><dd>{_escape(_display(judge))}</dd></div>"
            "</dl>"
            + (
                f'<p class="ledger-links">{" · ".join(record_links)}</p>'
                if record_links
                else ""
            )
            + "</article>"
        )
    content = (
        "".join(cards) or '<p class="empty">No benchmark records were retained.</p>'
    )
    body = (
        _render_leaderboard_navigation(navigation)
        + '<section id="methodology" class="review-order" aria-labelledby="ledger-heading"><p class="section-index">Shared theme / separate information architecture</p>'
        '<h2 id="ledger-heading">No ranking is inferred</h2><p>This ledger is a navigational view of retained benchmark records. Display order is deterministic for repeatability, not a rank, winner claim or aggregate comparison.</p></section>'
        '<section id="leaderboard" class="report-section" aria-labelledby="records-heading"><p class="section-index">Retained records</p><h2 id="records-heading">Benchmark ledger</h2>'
        '<p class="section-intro">Each card preserves the supplied task, treatment, lifecycle and separate judge status. No aggregate score is rendered.</p>'
        f'<div id="models" class="ledger-grid">{content}</div></section>'
    )
    return _document(
        title="Benchmark leaderboard",
        eyebrow="CodeQualityBench / retained records",
        lede="A deterministic ledger of benchmark result records. It intentionally does not rank treatments or manufacture aggregate quality.",
        body=body,
        page_class="browse-page",
        main_class="browse-main",
        leaderboard_href=navigation.get("leaderboard_href", _MISSING),
        tasks_href=navigation.get("tasks_href", _MISSING),
        ledger_href=navigation.get("ledger_href", _MISSING),
        current_page="benchmarks",
        notice_primary="RETAINED REPORT RECORDS · no ranking",
        notice_secondary="OFFLINE LEDGER / NO NEW OBSERVATIONS",
        base_href=base_href,
    )


def write_report(data: bytes, output_path: Path | str) -> Path:
    """Create one new report file without overwriting or following a symlink."""

    output = Path(output_path).expanduser()
    if not output.is_absolute() or output != output.resolve():
        raise ReportInputError(
            "output path must be absolute and must not traverse symlinks"
        )
    if any(
        (parent / ".git").exists() and (parent / "pyproject.toml").is_file()
        for parent in (output.parent, *output.parents)
    ):
        raise ReportInputError("report output must be external to a repository")
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        fd = os.open(
            output,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError:
        raise
    except OSError as error:
        raise ReportInputError("unable to create report output") from error
    return output
