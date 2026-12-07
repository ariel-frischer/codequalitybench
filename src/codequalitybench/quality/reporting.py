"""Canonical JSON and deterministic accessible static HTML projections."""

from __future__ import annotations

import html
import json
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

from codequalitybench.quality.diagnostic_ratings import (
    build_diagnostic_projection,
    render_diagnostic_summary,
    serialize_diagnostic_projection,
)
from codequalitybench.quality.models import QualityReport

_START = '<script id="core-quality-semantics" type="application/json">'
_END = "</script>"
_DIAGNOSTIC_START = (
    '<script id="diagnostic-projection-semantics" type="application/json">'
)


def render_json(report: QualityReport) -> bytes:
    return json.dumps(
        report.to_dict(),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def _safe_navigation_href(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("unsafe navigation link")
    href = value.strip()
    if any(ord(char) < 0x20 for char in href) or "\\" in href:
        raise ValueError("unsafe navigation link")
    parsed = urlsplit(href)
    if parsed.scheme:
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("unsafe navigation link")
        if parsed.username or parsed.password:
            raise ValueError("unsafe navigation link")
        return href
    if href.startswith(("/", "//")) or any(
        part in {"", ".", ".."} for part in href.split("/")
    ):
        raise ValueError("unsafe navigation link")
    return href


def _navigation_markup(value: Mapping[str, object] | None) -> str:
    if not isinstance(value, Mapping):
        return ""
    links: list[str] = []
    task_href = value.get("task_href")
    if task_href is not None:
        task = value.get("task", value.get("task_id", "task"))
        links.append(
            f'<a href="{_escape(_safe_navigation_href(task_href))}">'
            f"Task: {_escape(task)}</a>"
        )
    for key, label in (
        ("tasks_href", "Task list"),
        ("leaderboard_href", "Leaderboard"),
    ):
        href = value.get(key)
        if href is not None:
            links.append(
                f'<a href="{_escape(_safe_navigation_href(href))}">{label}</a>'
            )
    if not links:
        return ""
    return (
        '<nav class="report-nav" aria-label="Task and report navigation">'
        '<span class="report-nav-label">Navigate</span>' + "".join(links) + "</nav>"
    )


def _pretty_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)


def _state_class(state: object) -> str:
    value = str(state).lower()
    if value in {"pass", "eligible", "observed"}:
        return "positive" if value != "observed" else "observed"
    if value in {"fail", "invalid"}:
        return "negative"
    if value in {"unsupported", "unavailable", "not_observed", "not_applicable"}:
        return "muted"
    return "caution"


def _gate_state(value: object) -> str:
    if value is True or str(value).lower() in {"pass", "passed", "eligible", "true"}:
        return "pass"
    if value is False or str(value).lower() in {
        "fail",
        "failed",
        "ineligible",
        "false",
    }:
        return "fail"
    return "unknown"


def _gate_card(label: str, value: object, detail: str) -> str:
    state = _gate_state(value)
    display = {"pass": "PASS", "fail": "FAIL", "unknown": "UNKNOWN"}[state]
    return f"""
      <article class="gate-card" data-state="{state}">
        <div class="card-kicker">Hard gate</div>
        <div class="gate-heading"><h3>{_escape(label)}</h3><span class="status">{display}</span></div>
        <p>{_escape(detail)}</p>
      </article>"""


def _value_summary(value: object) -> str:
    if value is None:
        return "No observation available"
    if isinstance(value, dict):
        count = len(value)
        return f"{count} named observation{'s' if count != 1 else ''}"
    if isinstance(value, list):
        count = len(value)
        return f"{count} recorded item{'s' if count != 1 else ''}"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value)


def _dimension_card(dimension: dict[str, Any]) -> str:
    name = str(dimension["name"])
    state = str(dimension["disposition"]["state"])
    slug = name.replace("_", "-")
    limitations = dimension.get("limitations", [])
    limitation_markup = (
        "<ul>" + "".join(f"<li>{_escape(item)}</li>" for item in limitations) + "</ul>"
        if limitations
        else '<p class="quiet">No additional limitations recorded.</p>'
    )
    return f"""
      <article class="dimension-card" id="dimension-{_escape(slug)}" data-state="{_escape(state)}">
        <div class="dimension-topline">
          <span class="dimension-type">Evidence dimension</span>
          <span class="status status-{_state_class(state)}">{_escape(state.replace("_", " "))}</span>
        </div>
        <h3>{_escape(name.replace("_", " ").title())}</h3>
        <p class="dimension-reason">{_escape(dimension["disposition"]["reason"])}</p>
        <p class="dimension-summary">{_escape(_value_summary(dimension.get("value")))}</p>
        <details>
          <summary>Inspect observation</summary>
          <dl class="detail-list">
            <div><dt>Derivation</dt><dd>{_escape(dimension["derivation"])}</dd></div>
            <div><dt>Evidence references</dt><dd>{_escape(", ".join(dimension.get("evidence_references", [])) or "None recorded")}</dd></div>
          </dl>
          <h4>Recorded value</h4>
          <pre>{_escape(_pretty_json(dimension.get("value")))}</pre>
          <h4>Limitations</h4>
          {limitation_markup}
        </details>
      </article>"""


def _dimension_section(
    heading: str,
    intro: str,
    dimensions: Iterable[dict[str, Any]],
    section_id: str,
) -> str:
    cards = "".join(_dimension_card(dimension) for dimension in dimensions)
    if not cards:
        cards = '<p class="empty">No dimensions were recorded in this group.</p>'
    return f"""
    <section class="report-section" aria-labelledby="{section_id}">
      <div class="section-heading">
        <div>
          <p class="section-index">Evidence family</p>
          <h2 id="{section_id}">{_escape(heading)}</h2>
        </div>
      </div>
      <p class="section-intro">{_escape(intro)}</p>
      <div class="dimension-grid">{cards}
      </div>
    </section>"""


def _lifecycle_section(dimension: dict[str, Any] | None) -> str:
    value = dimension.get("value", {}) if dimension else {}
    return render_lifecycle_section(value)


def render_lifecycle_section(value: object) -> str:
    """Render an already normalized projection without manufacturing observations."""
    if not isinstance(value, dict) or "mode" not in value:
        return ""
    mode = value["mode"]
    stages = value.get("stages", []) if isinstance(value, dict) else []
    rows = (
        "".join(
            f"<tr><td><code>{_escape(stage.get('stage_id', ''))}</code></td>"
            f"<td>{_escape(stage.get('disposition', 'unknown'))}</td>"
            f"<td>{_escape(stage.get('cumulative_survival', 'unknown'))}</td>"
            f"<td><pre>{_escape(_pretty_json(stage))}</pre></td></tr>"
            for stage in stages
            if isinstance(stage, dict)
        )
        or '<tr><td colspan="4">No lifecycle stages were observed.</td></tr>'
    )
    semantics = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    semantics = (
        semantics.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return f"""

  <section class="report-section" aria-labelledby="lifecycle-evidence-heading">
    <p class="section-index">Lifecycle evidence</p><h2 id="lifecycle-evidence-heading">Stage history</h2>
    <p class="section-intro">Mode: <code>{_escape(mode)}</code>. Missing and one-shot evidence remains explicit.</p>
    <table><thead><tr><th>Stage</th><th>Disposition</th><th>Cumulative survival</th><th>Identities, gates, tree closure, references and missingness</th></tr></thead><tbody>{rows}</tbody></table>
    <script id="sequential-evidence" type="application/json">{semantics}</script>
  </section>"""


def render_html(
    report: QualityReport,
    *,
    navigation: Mapping[str, object] | None = None,
) -> bytes:
    document = report.to_dict()
    semantic_json = (
        render_json(report)
        .decode("utf-8")
        .replace("</script>", "__FFB_SCRIPT_TAG__")
        .replace("</", "__FFB_SCRIPT_END__")
    )
    semantic_json = (
        semantic_json.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("__FFB_SCRIPT_END__", "<\\/")
        .replace("__FFB_SCRIPT_TAG__", "<\\/script>")
    )
    diagnostic_projection = build_diagnostic_projection(document)
    diagnostic_json = (
        serialize_diagnostic_projection(diagnostic_projection)
        .decode("utf-8")
        .replace("</script>", "__FFB_SCRIPT_TAG__")
        .replace("</", "__FFB_SCRIPT_END__")
    )
    diagnostic_json = (
        diagnostic_json.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("__FFB_SCRIPT_END__", "<\\/")
        .replace("__FFB_SCRIPT_TAG__", "<\\/script>")
    )
    diagnostic_summary = render_diagnostic_summary(diagnostic_projection)
    navigation_markup = _navigation_markup(navigation)
    dimensions = document["dimensions"]
    operational_names = {"resources", "evidence_quality", "limitations"}
    code_dimensions = [
        dimension
        for dimension in dimensions
        if dimension["name"] not in operational_names
    ]
    operational_dimensions = [
        dimension for dimension in dimensions if dimension["name"] in operational_names
    ]
    lifecycle_dimension = next(
        (dimension for dimension in dimensions if dimension["name"] == "lifecycle"),
        None,
    )
    gates = document["gate_snapshot"]
    inconsistencies = document.get("inconsistencies", [])
    inconsistency_markup = (
        "<ul>"
        + "".join(
            f"<li><strong>{_escape(item['code'])}</strong>: {_escape(item['description'])}</li>"
            for item in inconsistencies
        )
        + "</ul>"
        if inconsistencies
        else '<p class="quiet">No cross-source inconsistencies were recorded.</p>'
    )
    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="description" content="CodeQualityBench deterministic Core quality evidence report">
  <title>CodeQualityBench Core quality report</title>
  <style>
    :root {{
      color-scheme: light dark;
      --canvas: #eef2ed;
      --surface: #fffdf8;
      --surface-raised: #ffffff;
      --ink: #18221e;
      --muted: #627069;
      --faint: #87948e;
      --line: #d7dfd8;
      --accent: #176b52;
      --accent-soft: #e2f1e9;
      --positive: #1f7a50;
      --positive-soft: #e4f4ea;
      --negative: #a63b3b;
      --negative-soft: #fbe8e5;
      --caution: #95651a;
      --caution-soft: #fff2d6;
      --shadow: 0 18px 45px rgb(21 46 34 / 8%);
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --canvas: #101714;
        --surface: #18211d;
        --surface-raised: #202b26;
        --ink: #edf5ef;
        --muted: #b2c2b8;
        --faint: #91a297;
        --line: #35453c;
        --accent: #82d8b2;
        --accent-soft: #173b2e;
        --positive: #82d8a6;
        --positive-soft: #183d2a;
        --negative: #ffaaa2;
        --negative-soft: #482321;
        --caution: #ffd27d;
        --caution-soft: #48381c;
        --shadow: 0 18px 45px rgb(0 0 0 / 22%);
      }}
    }}
    * {{ box-sizing: border-box; }}
    html {{ scroll-behavior: smooth; }}
    body {{ margin: 0; background: var(--canvas); color: var(--ink); font: 16px/1.65 Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
    a {{ color: var(--accent); }}
    a:focus-visible, summary:focus-visible {{ outline: 3px solid var(--accent); outline-offset: 4px; border-radius: 5px; }}
    main {{ width: min(1180px, calc(100% - 36px)); margin: 0 auto; padding: 40px 0 90px; }}
    .skip-link {{ position: absolute; left: -9999px; }}
    .skip-link:focus {{ left: 18px; top: 18px; z-index: 2; background: var(--surface-raised); padding: 10px 14px; border-radius: 8px; }}
    .hero {{ display: grid; grid-template-columns: 1fr auto; gap: 28px; align-items: end; padding: 28px 0 34px; }}
    .eyebrow, .section-index, .card-kicker, .dimension-type {{ margin: 0; color: var(--accent); font-size: .74rem; font-weight: 800; letter-spacing: .13em; text-transform: uppercase; }}
    h1, h2, h3, h4 {{ line-height: 1.18; text-wrap: balance; }}
    h1 {{ max-width: 780px; margin: 10px 0 12px; font-size: clamp(2.2rem, 6vw, 4.7rem); letter-spacing: -.045em; }}
    h2 {{ margin: 0; font-size: clamp(1.55rem, 3vw, 2.25rem); letter-spacing: -.025em; }}
    h3 {{ margin: 0; font-size: 1.08rem; }}
    h4 {{ margin: 20px 0 8px; font-size: .88rem; color: var(--muted); }}
    .lede {{ max-width: 68ch; margin: 0; color: var(--muted); font-size: 1.08rem; }}
    .hero-mark {{ display: grid; place-items: center; width: 112px; height: 112px; border: 1px solid var(--line); border-radius: 30px; background: var(--accent-soft); color: var(--accent); font-size: 2.6rem; font-weight: 900; box-shadow: var(--shadow); }}
    .identity-bar, .report-section, .review-order {{ border: 1px solid var(--line); background: var(--surface); border-radius: 20px; box-shadow: var(--shadow); }}
    .identity-bar {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 1px; overflow: hidden; margin-bottom: 28px; }}
    .identity-item {{ min-width: 0; padding: 18px 20px; background: var(--surface-raised); }}
    .identity-item span {{ display: block; margin-bottom: 5px; color: var(--muted); font-size: .78rem; font-weight: 700; text-transform: uppercase; letter-spacing: .08em; }}
    code, pre {{ font-family: "SFMono-Regular", Consolas, "Liberation Mono", monospace; }}
    code {{ overflow-wrap: anywhere; font-size: .84em; }}
    .identity-item code {{ display: block; overflow-wrap: anywhere; color: var(--ink); }}
    .review-order {{ margin-bottom: 28px; padding: 24px; background: linear-gradient(135deg, var(--accent-soft), var(--surface)); }}
    .review-order h2 {{ margin-bottom: 8px; }}
    .review-order p {{ max-width: 76ch; margin: 0 0 18px; color: var(--muted); }}
    .review-steps {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 0; padding: 0; list-style: none; counter-reset: review; }}
    .review-steps li {{ counter-increment: review; min-height: 92px; padding: 13px; border: 1px solid var(--line); border-radius: 13px; background: var(--surface-raised); font-size: .9rem; }}
    .review-steps li::before {{ content: counter(review, decimal-leading-zero); display: block; margin-bottom: 12px; color: var(--accent); font: 800 .78rem/1 monospace; }}
    .gate-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 0 0 28px; }}
    .gate-card {{ min-height: 156px; padding: 20px; border: 1px solid var(--line); border-radius: 16px; background: var(--surface); box-shadow: var(--shadow); }}
    .gate-card[data-state="pass"] {{ border-top: 4px solid var(--positive); }}
    .gate-card[data-state="fail"] {{ border-top: 4px solid var(--negative); }}
    .gate-card[data-state="unknown"] {{ border-top: 4px solid var(--caution); }}
    .gate-heading {{ display: flex; gap: 10px; align-items: start; justify-content: space-between; margin: 10px 0 9px; }}
    .gate-card p {{ margin: 0; color: var(--muted); font-size: .92rem; }}
    .status {{ display: inline-flex; align-items: center; width: fit-content; padding: 4px 8px; border-radius: 999px; background: var(--caution-soft); color: var(--caution); font: 800 .68rem/1.2 monospace; letter-spacing: .05em; text-transform: uppercase; white-space: nowrap; }}
    .gate-card[data-state="pass"] .status, .status-positive {{ background: var(--positive-soft); color: var(--positive); }}
    .gate-card[data-state="fail"] .status, .status-negative {{ background: var(--negative-soft); color: var(--negative); }}
    .status-muted {{ background: color-mix(in srgb, var(--line) 42%, transparent); color: var(--muted); }}
    .rating-summary {{ display:grid; grid-template-columns:1fr 1fr 1.45fr; gap:14px; margin:20px 0; }}
    .rating-summary article {{ min-width:0; padding:18px; border:1px solid var(--line); border-radius:15px; background:var(--surface-raised); }}
    .rating-summary span,.rating-summary small {{ display:block; color:var(--muted); }}
    .rating-summary span {{ font-size:.72rem; font-weight:800; letter-spacing:.08em; text-transform:uppercase; }}
    .rating-summary strong {{ display:block; margin:7px 0 3px; color:var(--accent); font-size:1.7rem; line-height:1.1; }}
    .rating-summary .profile-id {{ font:750 .83rem/1.35 "SFMono-Regular",Consolas,monospace; overflow-wrap:anywhere; }}
    .rating-explanation,.rating-gates,.judge-status {{ padding:14px 16px; border-left:4px solid var(--accent); border-radius:9px; background:var(--accent-soft); color:var(--muted); }}
    .table-scroll {{ overflow-x:auto; }}
    .rating-table {{ width:100%; border-collapse:collapse; font-size:.88rem; }}
    .rating-table th,.rating-table td {{ padding:11px 12px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }}
    .rating-table thead th {{ color:var(--muted); font-size:.72rem; letter-spacing:.06em; text-transform:uppercase; }}
    .rating-table tbody th {{ min-width:175px; }}
    .rating-table th small {{ display:block; margin-top:3px; color:var(--faint); font:500 .7rem/1.3 monospace; }}
    .rating-value {{ color:var(--accent); font-size:1.05rem; font-weight:850; font-variant-numeric:tabular-nums; }}
    .rating-table tr[data-rating-status="unavailable"] .rating-value,.rating-table tr[data-rating-status="unsupported"] .rating-value {{ color:var(--faint); }}
    .report-section {{ margin: 28px 0; padding: clamp(22px, 4vw, 34px); }}
    .section-heading {{ display: flex; align-items: end; justify-content: space-between; gap: 18px; margin-bottom: 8px; }}
    .section-index {{ margin-bottom: 9px; color: var(--faint); }}
    .section-intro {{ max-width: 76ch; margin: 0 0 23px; color: var(--muted); }}
    .dimension-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(265px, 1fr)); gap: 14px; }}
    .dimension-card {{ min-width: 0; padding: 19px; border: 1px solid var(--line); border-radius: 15px; background: var(--surface-raised); }}
    .dimension-card[data-state="pass"], .dimension-card[data-state="observed"] {{ border-top: 3px solid var(--positive); }}
    .dimension-card[data-state="fail"], .dimension-card[data-state="invalid"] {{ border-top: 3px solid var(--negative); }}
    .dimension-card[data-state="unsupported"], .dimension-card[data-state="unavailable"], .dimension-card[data-state="not_observed"] {{ border-top: 3px solid var(--faint); }}
    .dimension-topline {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px; }}
    .dimension-type {{ color: var(--faint); font-size: .65rem; }}
    .dimension-card h3 {{ margin-bottom: 9px; }}
    .dimension-reason {{ min-height: 48px; margin: 0; color: var(--muted); font-size: .9rem; }}
    .dimension-summary {{ margin: 16px 0 0; color: var(--ink); font-weight: 750; font-variant-numeric: tabular-nums; }}
    details {{ margin-top: 17px; border-top: 1px solid var(--line); padding-top: 10px; }}
    summary {{ min-height: 36px; cursor: pointer; color: var(--accent); font-size: .86rem; font-weight: 750; }}
    .detail-list {{ margin: 0; }}
    .detail-list div {{ padding: 8px 0; border-bottom: 1px dashed var(--line); }}
    .detail-list dt {{ color: var(--muted); font-size: .75rem; font-weight: 750; text-transform: uppercase; letter-spacing: .06em; }}
    .detail-list dd {{ margin: 3px 0 0; overflow-wrap: anywhere; font-size: .86rem; }}
    pre {{ overflow: auto; max-height: 380px; margin: 0; padding: 14px; border: 1px solid var(--line); border-radius: 10px; background: var(--canvas); color: var(--ink); font-size: .78rem; line-height: 1.55; white-space: pre-wrap; overflow-wrap: anywhere; }}
    ul {{ padding-left: 1.25rem; }}
    .quiet, .empty {{ color: var(--muted); }}
    .empty {{ padding: 18px; border: 1px dashed var(--line); border-radius: 12px; }}
    .integrity-note {{ display: grid; grid-template-columns: auto 1fr; gap: 16px; align-items: start; padding: 18px; border-left: 4px solid var(--accent); border-radius: 10px; background: var(--accent-soft); }}
    .integrity-note strong {{ color: var(--accent); }}
    .footer-note {{ margin-top: 34px; color: var(--muted); font-size: .88rem; text-align: center; }}
    @media (max-width: 900px) {{ .review-steps, .gate-grid {{ grid-template-columns: repeat(2, 1fr); }} .rating-summary {{ grid-template-columns:1fr; }} .hero {{ grid-template-columns: 1fr; }} .hero-mark {{ display: none; }} }}
    @media (max-width: 600px) {{ main {{ width: min(100% - 20px, 1180px); padding-top: 20px; }} .identity-bar, .review-steps, .gate-grid {{ grid-template-columns: 1fr; }} .identity-item {{ padding: 14px 16px; }} .report-section, .review-order {{ border-radius: 15px; padding: 20px; }} h1 {{ font-size: 2.45rem; }} }}
    @media (prefers-reduced-motion: reduce) {{ html {{ scroll-behavior: auto; }} }}
  </style>
</head>
<body>
<a class="skip-link" href="#report">Skip to report</a>
<main id="report">
  {navigation_markup}
  <header class="hero">
    <div>
      <p class="eyebrow">CodeQualityBench / deterministic Core profile</p>
      <h1>Quality evidence with transparent ratings.</h1>
      <p class="lede">A retained-artifact analysis of one treatment outcome. Hard gates come first; a versioned diagnostic profile summarizes rateable evidence while preserving every component, weight, limitation, and missing value.</p>
    </div>
    <div class="hero-mark" aria-hidden="true">Q</div>
  </header>

  <div class="identity-bar" aria-label="Report identity">
    <div class="identity-item"><span>Report</span><code>{_escape(document["id"])}</code></div>
    <div class="identity-item"><span>Receipt</span><code>{_escape(document["receipt_id"])}</code></div>
    <div class="identity-item"><span>Outcome</span><code>{_escape(document["outcome_id"])}</code></div>
  </div>

  <section class="review-order" aria-labelledby="review-order-heading">
    <p class="section-index">Read this first</p>
    <h2 id="review-order-heading">Evidence review order</h2>
    <p>Do not interpret code-quality observations as a substitute for correctness or safety. This report records the evidence path, not a universal ranking.</p>
    <ol class="review-steps">
      <li>Check correctness for the retained lifecycle.</li>
      <li>Check safety and gate eligibility.</li>
      <li>Review missingness and evidence integrity.</li>
      <li>Inspect resource and usage boundaries.</li>
      <li>Interpret code-quality dimensions separately.</li>
    </ol>
  </section>

  <section class="gate-grid" aria-label="Gate status">
    {_gate_card("Correctness", gates["correctness"], "Deterministic behavioral gate. A failed gate remains a failure.")}
    {_gate_card("Safety", gates["safety"], "Safety gate is independent from code-shape and resource observations.")}
    {_gate_card("Eligibility", gates["eligibility"], "Eligibility is derived after the hard gates, never from an aggregate score.")}
    {_gate_card("Retention", gates["retention"], "Confirms that this analysis is bound to a retained outcome.")}
  </section>

  <section class="report-section" aria-labelledby="diagnostic-ratings-heading">
    <p class="section-index">Deterministic summary</p>
    <h2 id="diagnostic-ratings-heading">Quality ratings and component table</h2>
    <p class="section-intro">This optional composite is a transparent presentation aid, not a universal winner score. Failed gates block the composite while component diagnostics remain visible.</p>
    {diagnostic_summary}
  </section>

  {_dimension_section("Code-quality evidence", "These are the underlying quality metrics and diagnostics: change shape, classification, compatibility churn, tests, lifecycle behavior, static observations, and process effort. The table above summarizes only explicitly calibrated components; this drill-down remains authoritative.", code_dimensions, "code-quality-heading")}{_lifecycle_section(lifecycle_dimension)}

  {_dimension_section("Operational and evidence quality", "Resources, source completeness, explicit missingness, limitations, and cross-source consistency explain how much confidence the observations deserve. Missingness remains visible rather than becoming zero.", operational_dimensions, "operational-evidence-heading")}

      <section class="report-section" aria-labelledby="integrity-heading">
    <p class="section-index">Traceability</p>
    <h2 id="integrity-heading">Identity and consistency</h2>
    <div class="integrity-note">
      <strong>Immutable receipt</strong>
      <div><p>This presentation is a deterministic projection of the canonical receipt. The JSON payload embedded below is the same semantic document emitted by <code>render_json</code>.</p>{inconsistency_markup}</div>
    </div>
    <details>
      <summary>Show analysis configuration bindings</summary>
      <dl class="detail-list">
        <div><dt>Schema version</dt><dd>{_escape(document["schema_version"])}</dd></div>
        <div><dt>Analysis identity</dt><dd><code>{_escape(document["analysis_identity"])}</code></dd></div>
        <div><dt>Receipt identity</dt><dd><code>{_escape(document["receipt_id"])}</code></dd></div>
      </dl>
    </details>
  </section>

  <p class="footer-note">Core quality report · gate-first · multidimensional · deterministic · transparent diagnostic profile</p>
</main>
{_START}{semantic_json}{_END}
{_DIAGNOSTIC_START}{diagnostic_json}{_END}
</body>
</html>
"""
    return page.encode("utf-8")


def extract_html_semantics(content: bytes) -> dict:
    text = content.decode("utf-8")
    start = text.index(_START) + len(_START)
    end = text.index(_END, start)
    value = text[start:end].replace("<\\/", "</")
    document = json.loads(value)
    if not isinstance(document, dict):
        raise TypeError("HTML semantic payload must be an object")
    return document


def extract_diagnostic_html_semantics(content: bytes) -> dict:
    """Extract the shared non-canonical diagnostic projection from Core HTML."""

    text = content.decode("utf-8")
    start = text.index(_DIAGNOSTIC_START) + len(_DIAGNOSTIC_START)
    end = text.index(_END, start)
    value = text[start:end].replace("<\\/", "</")
    document = json.loads(value)
    if not isinstance(document, dict):
        raise TypeError("diagnostic HTML semantic payload must be an object")
    return document
