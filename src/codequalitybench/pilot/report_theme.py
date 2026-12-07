from __future__ import annotations

from codequalitybench.pilot.site_header import HEADER_MARK_SVG as _HEADER_MARK_SVG
from codequalitybench.pilot.site_header import STANDALONE_HEADER_CSS

HEADER_MARK_SVG = _HEADER_MARK_SVG

# This is the standalone report extraction of the selected homepage Field Notes
# theme.  It deliberately keeps the report self-contained: the homepage's local
# font files cannot be referenced from reports stored outside the repository.
REPORT_THEME_CSS = (
    r"""
:root {
  color-scheme: dark;
  --bg: #101713;
  --panel: #151f19;
  --surface: #151f19;
  --surface-raised: #1b281e;
  --ink: #e7e8dc;
  --muted: #a5b0a3;
  --faint: #718075;
  --line: #334236;
  --accent: #bdd49a;
  --soft: #202d23;
  --judge: #ddba8e;
  --positive: #bdd49a;
  --positive-soft: #202d23;
  --negative: #f0a4a4;
  --negative-soft: #42262b;
  --caution: #ddba8e;
  --caution-soft: #3b3024;
  --canvas: var(--bg);
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font: 16px/1.6 Source, "Trebuchet MS", sans-serif;
}
a { color: var(--accent); }
a:focus-visible, summary:focus-visible {
  outline: 3px solid var(--accent);
  outline-offset: 4px;
}
main { width: min(1344px, calc(100% - 56px)); margin: 0 auto; padding: 56px 0 90px; }
.skip-link { position: absolute; left: -9999px; top: 12px; }
.skip-link:focus {
  left: 16px;
  z-index: 2;
  padding: 10px 14px;
  background: var(--panel);
  color: var(--ink);
}
.hero {
  display: grid;
  grid-template-columns: 1.3fr auto;
  gap: 60px;
  align-items: end;
  padding: 18px 0 42px;
  border-bottom: 1px solid var(--line);
}
.eyebrow, .section-index, .card-kicker {
  margin: 0;
  color: var(--accent);
  font: 600 11px/1.4 Code, Consolas, monospace;
  letter-spacing: .13em;
  text-transform: uppercase;
}
h1, h2, h3, h4 { line-height: 1.18; text-wrap: balance; }
h1, h2 { font-family: Literary, Georgia, serif; font-weight: 400; }
h1 {
  max-width: 780px;
  margin: 18px 0 14px;
  color: var(--ink);
  font-size: clamp(2.6rem, 6vw, 4.8rem);
  letter-spacing: -.045em;
}
h2 { margin: 0; font-size: clamp(1.8rem, 3vw, 2.65rem); letter-spacing: -.025em; }
h3 { margin: 0; font-size: 1.08rem; }
h4 { margin: 20px 0 8px; font-size: .88rem; color: var(--muted); }
.lede { max-width: 68ch; margin: 0; color: var(--muted); font-size: 1.05rem; }
.hero-mark {
  display: grid;
  place-items: center;
  width: 112px;
  height: 112px;
  border: 1px solid var(--line);
  background: var(--soft);
  color: var(--accent);
  font: 600 1.8rem Code, Consolas, monospace;
  letter-spacing: .08em;
}
.identity-bar, .report-section, .review-order {
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
  background: var(--panel);
}
.identity-bar {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 0;
  overflow: hidden;
  margin-bottom: 42px;
}
.identity-item { min-width: 0; padding: 18px 20px; background: var(--panel); }
.identity-item + .identity-item { border-left: 1px solid var(--line); }
.identity-item span {
  display: block;
  margin-bottom: 5px;
  color: var(--muted);
  font-size: .75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: .08em;
}
.identity-item code { display: block; overflow-wrap: anywhere; color: var(--ink); }
code, pre { font-family: Code, Consolas, monospace; }
code { overflow-wrap: anywhere; font-size: .84em; }
.review-order {
  margin-bottom: 42px;
  padding: 24px 0;
  background: var(--soft);
}
.review-order h2 { margin: 8px 0; }
.review-order p { max-width: 76ch; margin: 0; color: var(--muted); }
.completion-strip {
  display: flex;
  justify-content: space-between;
  gap: 28px;
  align-items: end;
  margin-bottom: 42px;
  padding: 18px 20px;
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
  background: var(--soft);
}
.completion-strip .section-index { display: none; }
.completion-strip h2 { margin: 0; font: 600 1rem/1.4 Arial, sans-serif; }
.completion-strip { padding: 10px 16px; margin-bottom: 18px; }
.completion-strip > p { max-width: 58ch; margin: 0; color: var(--muted); }
.report-section { margin-bottom: 42px; padding: 28px 0; background: transparent; }
.section-heading { display: flex; justify-content: space-between; gap: 20px; align-items: end; margin-bottom: 14px; }
.section-intro { max-width: 76ch; margin: 0 0 20px; color: var(--muted); }
.card-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 22px; }
.info-card, .judge-card, .ledger-card {
  min-width: 0;
  padding: 18px 0;
  border-top: 1px solid var(--line);
  background: transparent;
}
.info-card h3, .judge-card h3 { margin: 6px 0 8px; overflow-wrap: anywhere; }
.info-card p, .judge-card p { margin: 0; color: var(--muted); }
.value { display: block; color: var(--ink); font-size: 1.28rem; font-weight: 750; overflow-wrap: anywhere; }
.quiet, .empty { color: var(--muted); }
.status {
  display: inline-block;
  padding: 3px 9px;
  border: 1px solid currentColor;
  border-radius: 0;
  font: 600 .7rem/1.35 Code, Consolas, monospace;
  letter-spacing: .07em;
  text-transform: uppercase;
}
.status-positive { color: var(--positive); background: var(--positive-soft); }
.status-negative { color: var(--negative); background: var(--negative-soft); }
.status-caution { color: var(--caution); background: var(--caution-soft); }
.status-muted { color: var(--muted); background: transparent; }
.data-table-wrap { overflow-x: auto; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); }
table { width: 100%; min-width: 860px; border-collapse: collapse; font-variant-numeric: tabular-nums; }
caption { padding: 12px 0; color: var(--muted); text-align: left; }
th, td { padding: 14px 12px; border-top: 1px solid var(--line); vertical-align: top; text-align: left; }
thead th { border-top: 0; color: var(--muted); font: 600 .7rem/1.4 Code, Consolas, monospace; letter-spacing: .06em; text-transform: uppercase; }
tbody th { color: var(--ink); font-weight: 750; }
.detail-list { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; margin: 0; }
.detail-list div { min-width: 0; padding: 12px 0; border-top: 1px solid var(--line); }
dt { color: var(--muted); font-size: .75rem; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; }
dd { margin: 3px 0 0; overflow-wrap: anywhere; }
.run-details { margin-top: 18px; padding: 0 16px; border: 1px solid var(--line); background: var(--panel); }
.run-details > summary { padding: 14px 0; }
.run-details > h3 { margin-top: 26px; }
.run-details > .source-links { margin-bottom: 24px; }
.metric-stack { display: flex; gap: 12px; min-width: max-content; }
.metric-stack .metric-label { display: inline; margin-right: 5px; }
.metric-note, .metric-label { display: block; color: var(--muted); font-size: .78rem; line-height: 1.4; }
.metric-label { margin-bottom: 1px; font-weight: 700; }
.judge-level { display: inline-block; font-weight: 750; white-space: nowrap; }
.judge-summary-line { margin: 18px 0 0; color: var(--accent); font: 600 .84rem/1.4 Code, Consolas, monospace; }
.grading-summary { min-width: 720px; }
.grading-summary td { min-width: 8rem; }
.deterministic-summary, .llm-summary { min-width: 680px; }
.measurement-evidence { margin-top: 18px; padding: 0 16px; border: 1px solid var(--line); background: var(--panel); }
.measurement-evidence > summary { padding: 14px 0; }
.measurement-evidence-stage { padding: 8px 0 18px; }
.measurement-evidence-stage + .measurement-evidence-stage { border-top: 1px solid var(--line); }
.measurement-evidence-stage h3 { margin: 10px 0 4px; }
.judge-details { margin: 18px 0 0; padding: 0 12px; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); }
.judge-details > summary { padding: 12px 0; }
.judge-details > h3 { margin-top: 20px; }
.link-list, .limitations { margin: 0; padding-left: 1.3rem; }
.link-list li, .limitations li { margin: 4px 0; overflow-wrap: anywhere; }
.source-links { display: grid; gap: 12px; }
.source-evidence, .citation-details, .raw-json, .code-evidence, .raw-citation {
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
}
.source-evidence > summary, .citation-details > summary,
.raw-json > summary, .code-evidence > summary, .raw-citation > summary {
  padding: 10px 0;
}
details > summary::after { content: " [closed]"; color: var(--faint); font: 600 .72em Code, Consolas, monospace; }
details[open] > summary::after { content: " [open]"; }
.source-evidence > p { margin: 0 0 12px; }
.embedded-evidence { margin: 4px 0 12px; }
.structured-json { padding: 10px 12px; background: var(--soft); overflow-x: auto; }
.json-object { margin: 0; }
.json-field { display: grid; grid-template-columns: minmax(8rem, .35fr) minmax(0, 1fr); gap: 12px; padding: 7px 0; border-top: 1px solid var(--line); }
.json-field:first-child { border-top: 0; }
.json-key { color: var(--muted); font: 600 .78rem/1.4 Code, Consolas, monospace; overflow-wrap: anywhere; }
.json-value { min-width: 0; margin: 0; overflow-wrap: anywhere; }
.json-array { margin: 0; padding-left: 1.5rem; }
.json-array li { padding: 4px 0; border-top: 1px solid var(--line); }
.json-array li:first-child { border-top: 0; }
.json-scalar, .json-empty { color: var(--ink); }
.raw-json, .code-evidence, .raw-citation { margin-top: 12px; }
.citation-list { display: grid; gap: 14px; }
.citation-card { min-width: 0; padding: 12px; border: 1px solid var(--line); background: var(--soft); }
.citation-meta { display: flex; justify-content: space-between; gap: 14px; align-items: baseline; }
.citation-file { min-width: 0; overflow-wrap: anywhere; }
.citation-lines { color: var(--muted); font: 600 .76rem/1.4 Code, Consolas, monospace; text-align: right; white-space: nowrap; }
.citation-excerpt, .source-code { max-height: 28rem; margin: 12px 0 0; overflow: auto; }
.citation-excerpt code, .source-code code { display: block; min-width: max-content; }
.judge-grid > *, .card-grid > *, .ledger-grid > * { align-self: start; }
.judge-grid, .ledger-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 22px; }
.judge-topline, .ledger-topline { display: flex; justify-content: space-between; gap: 12px; align-items: start; margin-bottom: 10px; }
.judge-card .rationale, .ledger-card p { margin-top: 10px; }
.judge-card details { margin-top: 14px; }
summary { cursor: pointer; color: var(--accent); font-weight: 700; }
pre { max-width: 100%; margin: 10px 0 0; padding: 12px; overflow-x: auto; background: var(--panel); color: var(--ink); white-space: pre-wrap; overflow-wrap: anywhere; }
.source-code, .citation-excerpt { white-space: pre; overflow-wrap: normal; }
.source-code .tok-comment, .citation-excerpt .tok-comment { color: #9eafa0; }
.source-code .tok-keyword, .citation-excerpt .tok-keyword { color: #d6b6f0; }
.source-code .tok-string, .citation-excerpt .tok-string { color: #c9df9f; }
.source-code .tok-number, .citation-excerpt .tok-number { color: #f0c27b; }
.source-code .tok-function, .citation-excerpt .tok-function { color: #9fd8d3; }
.source-code .tok-class, .citation-excerpt .tok-class,
.source-code .tok-type, .citation-excerpt .tok-type { color: #a9c7ee; }
.source-code .tok-builtin, .citation-excerpt .tok-builtin,
.source-code .tok-constant, .citation-excerpt .tok-constant { color: #e8b5a0; }
.source-code .tok-variable, .citation-excerpt .tok-variable { color: #d7c6ec; }
.source-code .tok-operator, .citation-excerpt .tok-operator { color: #f0a4b8; }
.source-code .tok-punctuation, .citation-excerpt .tok-punctuation { color: #c7cfc7; }
.source-code .tok-literal, .citation-excerpt .tok-literal { color: #e3c78f; }
.copy-panel { margin-top: 12px; padding: 12px; border: 1px solid var(--line); background: var(--panel); }
.copy-toolbar { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; min-height: 28px; }
.copy-button { min-height: 32px; padding: 5px 10px; border: 1px solid var(--accent); background: transparent; color: var(--accent); cursor: pointer; font: 600 .72rem/1.4 Code, Consolas, monospace; letter-spacing: .06em; text-transform: uppercase; }
.copy-button:hover { background: var(--soft); }
.copy-status { min-height: 1.4em; color: var(--muted); font: 600 .72rem/1.4 Code, Consolas, monospace; }
.copy-target { user-select: text; }
main [id] { scroll-margin-top: var(--site-header-offset, 24px); }
.browse-page main.browse-main { width: min(1344px, 100%); margin: 0 auto; padding: 0 48px 90px; }
.browse-page .hero { padding: 72px 0 52px; }
footer { margin-top: 34px; color: var(--faint); font-size: .84rem; }
@media (max-width: 800px) {
  main { width: min(100% - 28px, 680px); padding-top: 28px; }
  .hero { grid-template-columns: 1fr; gap: 22px; padding-top: 8px; }
  .hero-mark { width: 76px; height: 76px; font-size: 1.25rem; }
  .completion-strip { display: block; padding: 16px; }
  .completion-strip > p { margin-top: 12px; }
  .identity-bar, .card-grid, .judge-grid, .ledger-grid { grid-template-columns: 1fr; }
  .identity-item + .identity-item { border-left: 0; border-top: 1px solid var(--line); }
  .report-section { padding: 22px 0; }
  .detail-list { grid-template-columns: 1fr; }
  .json-field { grid-template-columns: 1fr; gap: 3px; }
  .citation-meta { display: block; }
  .citation-lines { display: block; margin-top: 4px; text-align: left; white-space: normal; }
.lede { font-size: 1rem; }
}
.task-nav, .report-nav {
  display: flex;
  flex-wrap: wrap;
  gap: 10px 18px;
  align-items: center;
  margin: 0 0 28px;
  padding: 12px 0;
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
  color: var(--muted);
}
.task-nav-label, .report-nav-label {
  color: var(--accent);
  font: 600 .72rem/1.4 Code, Consolas, monospace;
  letter-spacing: .08em;
  text-transform: uppercase;
}
.task-nav a { min-height: 44px; display: inline-flex; align-items: center; }
.report-nav a { min-height: 44px; display: inline-flex; align-items: center; }
.task-language { color: var(--muted); }
.task-explainer .report-section { padding: 28px 0; }
.task-explainer .field-label {
  margin: 0 0 6px;
  color: var(--accent);
  font: 600 .72rem/1.4 Code, Consolas, monospace;
  letter-spacing: .06em;
  text-transform: uppercase;
}
.task-explainer .task-repository {
  margin-top: 16px;
  padding-top: 14px;
  border-top: 1px solid var(--line);
}
.task-explainer .task-repository code { color: var(--muted); }
.task-prose p, .task-prose h3, .task-prose h4, .task-prose li,
.task-prose .task-prompt, .task-prose .task-provenance { max-width: 75ch; }
.task-source-list { display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; }
.task-source { min-width: 0; }
.task-source, .task-stage {
  margin-top: 14px;
  padding: 0 14px;
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
  background: var(--panel);
}
.task-source > summary, .task-stage > summary { padding: 12px 0; }
.task-source pre { margin-bottom: 14px; }
.task-stage-item { padding: 14px 0 4px; }
.task-stage-item + .task-stage-item { border-top: 1px solid var(--line); }
.task-stage-item h3 { margin: 5px 0 8px; }
.task-stage-prompt { margin-top: 14px; }
.task-stage-checks { margin-top: 14px; }
.task-stage-checks summary { min-height: 44px; padding: 10px 0; cursor: pointer; }
.task-stage-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
  color: var(--accent);
  font: 600 .72rem/1.4 Code, Consolas, monospace;
  letter-spacing: .04em;
  text-transform: uppercase;
}
.task-stage-meta span + span { color: var(--muted); }
.task-list { display: grid; grid-template-columns: repeat(2, 1fr); gap: 22px; }
.task-card { min-width: 0; padding: 18px 0; border-top: 1px solid var(--line); }
.task-card h2 { margin: 6px 0 4px; overflow-wrap: anywhere; }
.task-card h2 a { color: var(--ink); }
.task-card h2 a:hover { color: var(--accent); }
.task-card .link-list { margin-top: 12px; }
.ledger-links { margin: 14px 0 0; color: var(--muted); }
@media (max-width: 800px) {
  .task-list { grid-template-columns: 1fr; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; transition: none !important; }
}
@media (max-width: 1050px) {
  .browse-page main.browse-main { width: 100%; padding-right: 28px; padding-left: 28px; }
}
@media (max-width: 800px) {
  .browse-page .hero { padding: 42px 0 36px; }
}
@media (max-width: 480px) {
  .browse-page main.browse-main { padding-right: 18px; padding-left: 18px; }
}
"""
    + STANDALONE_HEADER_CSS
)

# Readability layer shared by new renders and, via the local browser, by retained
# reports whose embedded theme predates it: sans headings at real weights, body
# text at 17px or larger, no label below 14px, and wide containers.
READABLE_REPORT_CSS = r"""
body { font-size: 17px; font-weight: 400; line-height: 1.6; }
main, .browse-page main.browse-main { width: min(1600px, calc(100% - 64px)); }
.browse-page main.browse-main { padding-right: 0; padding-left: 0; }
h1, h2 { font-family: Source, "Trebuchet MS", sans-serif; font-weight: 700; letter-spacing: -.02em; }
h1 { max-width: 30ch; font-size: clamp(2.2rem, 4vw, 3.4rem); }
h2 { font-size: clamp(1.6rem, 2.4vw, 2.2rem); }
h3 { font-size: 1.2rem; font-weight: 700; }
.lede, .section-intro, .review-order p, .completion-strip > p { font-size: 1.05rem; max-width: 80ch; }
.eyebrow, .section-index, .card-kicker, .task-nav-label, .report-nav-label,
.task-explainer .field-label, .task-stage-meta, .judge-summary-line {
  font-size: 14px; font-weight: 600; letter-spacing: .06em;
}
.status { font-size: 14px; font-weight: 600; letter-spacing: .04em; }
thead th { font-size: 14px; font-weight: 600; letter-spacing: .04em; }
.identity-item span, dt { font-size: 14px; }
.metric-note, .metric-label, .citation-lines, .json-key, .copy-button, .copy-status { font-size: 15px; }
caption, footer { font-size: 15px; }
code { font-size: .9em; }
details > summary { list-style: none; display: flex; align-items: center; gap: 12px; min-height: 44px; }
details > summary::-webkit-details-marker { display: none; }
details > summary::after { content: none; }
details > summary::before {
  content: "+"; flex: none; display: inline-grid; place-items: center; width: 26px; height: 26px;
  border: 1px solid var(--line); border-radius: 6px; color: var(--accent); font: 700 16px/1 Source, sans-serif;
}
details[open] > summary::before { content: "−"; }
.section-fold { padding: 8px 0; }
.section-fold > details > summary h2 { font-size: clamp(1.3rem, 1.8vw, 1.6rem); color: var(--ink); }
.section-fold > details[open] > summary { margin-bottom: 14px; }
th, td { font-size: 16px; }
@media (max-width: 800px) {
  main, .browse-page main.browse-main { width: calc(100% - 32px); }
}
"""

# New renders carry the readability layer directly.
REPORT_THEME_CSS += READABLE_REPORT_CSS
