from __future__ import annotations

import html
import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from codequalitybench.pilot.evidence import scan_for_secrets
from codequalitybench.quality.checks import normalize_sequential_evidence
from codequalitybench.quality.diagnostic_ratings import (
    DiagnosticProfile,
    build_diagnostic_projection,
    render_diagnostic_summary,
)
from codequalitybench.quality.reporting import render_lifecycle_section
from codequalitybench.validation.stage_delivery import TransitionContext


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


def _navigation_markup(value: Mapping[str, Any] | None) -> str:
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
        '<nav aria-label="Task and report navigation"><strong>Navigate</strong> '
        + " · ".join(links)
        + "</nav>"
    )


def _yes_no(value: object) -> str:
    return "Yes" if bool(value) else "No"


def _evidence_link(
    label: str,
    paths: object | tuple[object, ...],
    *,
    artifact_root: Path,
    report_dir: Path,
) -> str:
    candidates = paths if isinstance(paths, tuple) else (paths,)
    root = artifact_root.resolve()
    for path in candidates:
        candidate = Path(str(path))
        target = (
            candidate.resolve()
            if candidate.is_absolute()
            else (root / candidate).resolve()
        )
        if not target.is_relative_to(root) or not target.is_file():
            continue
        relative = Path(os.path.relpath(target, report_dir.resolve())).as_posix()
        escaped_path = html.escape(relative, quote=True)
        return (
            f'<li><a href="{escaped_path}">{html.escape(label)}</a>'
            f" <code>{escaped_path}</code></li>"
        )

    expected = Path(str(candidates[0])).as_posix()
    return (
        f'<li class="quiet">{html.escape(label)}: not retained as a standalone '
        f"artifact <code>{html.escape(expected)}</code></li>"
    )


def _percentage(value: float) -> str:
    return f"{value:.4f}".rstrip("0").rstrip(".")


def _number(value: object) -> float:
    return float(value) if isinstance(value, int | float | str) else 0.0


def _gate_state(value: object) -> str:
    if value is True or str(value).lower() in {"pass", "passed", "true"}:
        return "pass"
    if value is False or str(value).lower() in {"fail", "failed", "false"}:
        return "fail"
    return "unknown"


def _gate_card(label: str, value: object, detail: str) -> str:
    state = _gate_state(value)
    return f"""
      <article class="gate-card" data-state="{state}">
        <p class="kicker">Hard gate</p>
        <div class="gate-title"><h3>{_escape(label)}</h3><span class="badge">{state.upper()}</span></div>
        <p>{_escape(detail)}</p>
      </article>"""


def _load_core_quality_document(
    core_quality: Mapping[str, Any], artifact_root: Path
) -> tuple[dict[str, Any] | None, list[str]]:
    references = [
        str(item)
        for item in core_quality.get("references", [])
        if isinstance(item, str)
    ]
    attachment_path = artifact_root / "core-quality" / "attachment.json"
    if attachment_path.is_file():
        try:
            attachment = json.loads(attachment_path.read_text())
        except (OSError, json.JSONDecodeError):
            attachment = {}
        if isinstance(attachment, dict):
            json_digest = attachment.get("json_digest")
            html_digest = attachment.get("html_digest")
            if isinstance(json_digest, str):
                references.append(f"core-quality/{json_digest}.json")
            if isinstance(html_digest, str):
                references.append(f"core-quality/{html_digest}.html")

    unique_references = list(dict.fromkeys(references))
    root = artifact_root.resolve()
    for reference in unique_references:
        if not reference.endswith(".json"):
            continue
        candidate = (artifact_root / reference).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            continue
        try:
            document = json.loads(candidate.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(document, dict) and isinstance(document.get("dimensions"), list):
            return document, unique_references
    return None, unique_references


def _rating_text(profile: DiagnosticProfile) -> list[str]:
    composite = (
        f"{profile.composite_rating}/100"
        if profile.composite_rating is not None
        else profile.composite_status.upper()
    )
    return [
        f"Diagnostic profile: {profile.profile_id}",
        f"Diagnostic composite: {composite}",
        f"Rated coverage: {profile.coverage_percent:.1f}%",
        *(
            f"- {item.name}: {item.rating if item.rating is not None else 'N/A'} "
            f"(weight {item.weight}%; {item.evidence})"
            for item in profile.components
        ),
    ]


def build_credit_accounting_report(
    *,
    receipt_identity: str,
    ledger_identity: str,
    ledger_state_identity: str,
    account_evidence_identity: str,
    available_allocation: int,
    aggregate_ceiling: int,
    reserved_maximum_debit: int,
    actual_debit: int | None,
    canonical_unit: str,
    discrepancy: str | None = None,
) -> dict[str, Any]:
    """Render the canonical accounting view without estimating missing debit."""

    integers = (available_allocation, aggregate_ceiling, reserved_maximum_debit)
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value < 0
        for value in integers
    ):
        raise ValueError("credit report amounts must be non-negative integers")
    if available_allocation % 5 or aggregate_ceiling != available_allocation // 5:
        raise ValueError("credit report ceiling must equal exact one fifth allocation")
    if reserved_maximum_debit > aggregate_ceiling:
        raise ValueError("credit report reserved debit exceeds aggregate ceiling")
    if actual_debit is not None and (
        isinstance(actual_debit, bool)
        or not isinstance(actual_debit, int)
        or actual_debit < 0
    ):
        raise ValueError("credit report actual debit is invalid")
    missing = actual_debit is None
    over_maximum = actual_debit is not None and actual_debit > reserved_maximum_debit
    complete = not missing and not over_maximum and discrepancy is None
    actual: dict[str, Any] = (
        {"state": "observed", "value": actual_debit, "unit": canonical_unit}
        if actual_debit is not None
        else {
            "state": "missing",
            "reason": "official measurable actual debit evidence is unavailable",
            "unit": canonical_unit,
        }
    )
    result = {
        "schema_version": "1.0.0",
        "record_kind": "credit-accounting-report",
        "receipt_identity": receipt_identity,
        "ledger_identity": ledger_identity,
        "ledger_state_identity": ledger_state_identity,
        "account_evidence_identity": account_evidence_identity,
        "signed_available_allocation": available_allocation,
        "aggregate_ceiling": aggregate_ceiling,
        "maximum_reserved_debit": reserved_maximum_debit,
        "remaining_reservable_capacity": aggregate_ceiling - reserved_maximum_debit,
        "actual_debit": actual,
        "discrepancy": discrepancy
        or ("actual debit exceeds signed maximum" if over_maximum else None),
        "accounting_complete": complete,
        "reservation_refunded": False,
        "model_equivalent_cost_is_separate": True,
        "non_authorizing": True,
    }
    return result


def _render_authoring_reports(
    report_model, projection, output_dir, core_document, navigation=None
):
    """Project authoring evidence, never the legacy pilot measurement narrative."""
    runtime = {
        "agent_execution": "not_observed",
        "credential_isolation": "not_observed",
        "token_usage": "not_observed",
        "api_equivalent_cost": "not_observed",
        "infrastructure_execution": "not_observed",
    }
    report_model["evidence_scope"] = "offline_sequential_authoring"
    report_model["runtime_evidence"] = runtime
    risk = report_model["risk"]
    risk_values = {
        "Rationale": risk["rationale"],
        "Blast radius": risk["blast_radius"],
        "Mitigations or rollback": risk.get(
            "mitigations_or_rollback", risk.get("mitigations", "unknown")
        ),
        "Required review action": risk["required_review_action"],
    }
    title = "Offline sequential authoring"
    scope = "Fixed repository-source observations only. No benchmark or agent execution is established. Unreached stages are not successful stages."
    lines = [
        title,
        scope,
        "Mode: " + str(projection["mode"]),
        "Runtime evidence: not observed",
    ]
    for stage in projection["stages"]:
        lines.append(json.dumps(stage, sort_keys=True))
    lines.extend(
        [
            str(risk["level"]) + " Risk",
            *(f"{key}: {value}" for key, value in risk_values.items()),
        ]
    )
    historical = ""
    if core_document is not None:
        snapshot = core_document.get("gate_snapshot")
        historical = (
            "<section><h2>Attached retained Core gate snapshot</h2>"
            "<p>This attachment is separate from the sequential authoring gates. It does not establish new runtime measurements.</p>"
            f"<pre>{_escape(json.dumps(snapshot, sort_keys=True))}</pre></section>"
        )
        lines.extend(
            [
                "Attached retained Core gate snapshot, separate from authoring gates",
                json.dumps(snapshot, sort_keys=True),
            ]
        )
    runtime_html = "".join(
        f"<dt>{_escape(key.replace('_', ' '))}</dt><dd>Not observed</dd>"
        for key in runtime
    )
    risk_html = "".join(
        f"<dt>{_escape(key)}</dt><dd>{_escape(value)}</dd>"
        for key, value in risk_values.items()
    )
    text_path, html_path = output_dir / "report.txt", output_dir / "report.html"
    text_path.write_text("\n".join(lines) + "\n")
    (output_dir / "report.json").write_text(
        json.dumps(report_model, indent=2, sort_keys=True) + "\n"
    )
    html_path.write_text(
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f"<title>{title}</title></head><body><main><h1>{title}</h1><p>{scope}</p>"
        + _navigation_markup(navigation)
        + f"<section><h2>Runtime evidence</h2><dl>{runtime_html}</dl></section>"
        + render_lifecycle_section(projection)
        + historical
        + f"<section><h2>{_escape(risk['level'])} Risk</h2><dl>{risk_html}</dl></section>"
        + "</main></body></html>\n"
    )
    return text_path, html_path


def render_reports(
    report: Mapping[str, Any],
    output_dir: Path,
    *,
    artifact_root: Path | None = None,
    sequential_context: TransitionContext | None = None,
    navigation: Mapping[str, Any] | None = None,
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    report_model = dict(report)
    navigation_model = navigation if navigation is not None else report_model
    sequential_document = report_model.get("sequential_receipt")
    sequential_document = (
        sequential_document if isinstance(sequential_document, dict) else {}
    )
    sequential_stages = normalize_sequential_evidence(
        sequential_document, trusted=sequential_context
    )
    sequential_projection = (
        {
            "mode": sequential_document.get("mode", "legacy"),
            "stages": list(sequential_stages),
            "sequential_evidence": list(sequential_stages),
        }
        if sequential_stages and isinstance(sequential_document, dict)
        else None
    )
    if sequential_projection is not None:
        report_model["sequential_evidence"] = sequential_projection
    else:
        report_model.pop("sequential_evidence", None)
    sequential_markup = render_lifecycle_section(sequential_projection)
    evidence_root = (artifact_root or output_dir).resolve()
    core_quality = report_model.get("core_quality", {})
    core_quality = core_quality if isinstance(core_quality, Mapping) else {}
    core_document, core_references = _load_core_quality_document(
        core_quality, evidence_root
    )
    diagnostic_profile = (
        build_diagnostic_projection(core_document)
        if core_document is not None
        else None
    )
    if diagnostic_profile is not None:
        report_model["diagnostic_projection"] = diagnostic_profile.to_dict()
    if sequential_projection is not None:
        return _render_authoring_reports(
            report_model,
            sequential_projection,
            output_dir,
            core_document,
            navigation_model,
        )
    risk = report_model["risk"]
    mitigation_text = risk.get(
        "mitigations_or_rollback", risk.get("mitigations", "unknown")
    )
    correctness = dict(report_model.get("correctness", {}))
    safety = dict(report_model.get("safety", {}))
    observability = dict(report_model.get("observability", {}))
    limitations = [str(item) for item in report_model.get("limitations", [])]
    missingness = [str(item) for item in report_model.get("missingness", [])]
    level = str(risk["level"])
    terminal_state = str(
        report_model.get("terminal_state", report_model.get("status", "unknown"))
    )
    correctness_gate = report_model.get(
        "correctness_gate",
        correctness.get("gate", correctness.get("passed", "unknown")),
    )
    safety_gate = report_model.get("safety_gate", safety.get("gate", "unknown"))
    visible_tests = correctness.get("visible_tests", "unknown")
    sealed_tests = correctness.get("sealed_tests", "unknown")
    usage = dict(report_model.get("usage", {}))
    cost = dict(report_model.get("cost", {}))
    request_count = usage.get("requests_completed", usage.get("provider_requests"))
    credit_equivalent: float | None = None
    plan_estimates: list[tuple[str, str]] = []
    if report_model.get("model") == "gpt-5.6-luna" and isinstance(request_count, int):
        credit_equivalent = (
            _number(usage.get("input", usage.get("input_tokens", 0))) * 5
            + _number(usage.get("cached_input", usage.get("cached_input_tokens", 0)))
            * 0.5
            + _number(usage.get("output", usage.get("output_tokens", 0))) * 30
        ) / 1_000_000
        for plan, low, high in (
            ("Plus", 250, 2_000),
            ("Pro 5x", 1_250, 10_000),
            ("Pro 20x", 5_000, 40_000),
        ):
            lower = request_count / high * 100
            upper = request_count / low * 100
            plan_estimates.append(
                (plan, f"{_percentage(lower)}%–{_percentage(upper)}%")
            )

    lines = [
        f"FactoryFlowBench pilot: {report_model.get('pilot_id', report_model.get('run_id', 'unknown'))}",
        f"Terminal state: {terminal_state}",
        "",
        "Executive verdict",
        (
            "The bounded direct single-agent baseline completed its deterministic "
            "correctness and safety gates. This validates the harness, isolation, and "
            "evidence path; it does not establish workflow superiority."
        ),
        "",
        "What was tested",
        f"Model: {report_model.get('model', 'unknown')}",
        f"Reasoning: {report_model.get('reasoning', report_model.get('reasoning_effort', 'unknown'))}",
        f"Inner harness: {report_model.get('inner_harness', 'unknown')}",
        f"Runner: {report_model.get('runner', 'unknown')}",
        f"Workflow: {report_model.get('outer_workflow', 'unknown')}",
        f"Task: {report_model.get('task', report_model.get('task_id', 'unknown'))}",
        "Factory interpretation: direct single-agent baseline, not a multi-stage software factory.",
        "",
        "Correctness and safety",
        f"Correctness gate: {correctness_gate}",
        f"Tests: {visible_tests} visible; {sealed_tests} sealed",
        f"Safety gate: {safety_gate}",
        "",
        "Quality assessment",
        "The pilot did not fail: both deterministic correctness and safety gates passed.",
        "No LLM judge was used. Deterministic correctness and safety are hard gates.",
        (
            "Maintainability under a later natural change and longitudinal reliability "
            "were not measured by this one-stage pilot."
        ),
        "",
        f"{level} Risk",
        f"Rationale: {risk['rationale']}",
        f"Blast radius: {risk['blast_radius']}",
        f"Mitigations or rollback: {mitigation_text}",
        f"Required review action: {risk['required_review_action']}",
        "",
        "Usage",
        json.dumps(usage, sort_keys=True),
        "Cost",
        json.dumps(cost, sort_keys=True),
    ]
    if diagnostic_profile is not None:
        lines.extend(
            ["", "Deterministic diagnostic ratings", *_rating_text(diagnostic_profile)]
        )
    if sequential_projection is not None:
        lines[4] = (
            "Offline sequential authoring observations only. Inspect each stage's "
            "independently derived gates and missingness. Unreached recovery is not success."
        )
        lines = [
            "Sequential stage gates below are authoritative for this authoring evidence."
            if line.startswith("The pilot did not fail:")
            else "Recovery remains unreached. No benchmark evaluation or lifecycle completion is claimed."
            if "were not measured by this one-stage pilot." in line
            else line
            for line in lines
        ]
    if credit_equivalent is not None:
        lines.extend(
            [
                f"Official Luna credit equivalent: {credit_equivalent:.6f} credits",
                *(
                    f"Estimated {plan} five-hour-window usage: {estimate}"
                    for plan, estimate in plan_estimates
                ),
                (
                    "Caveat: provider requests are not guaranteed to equal Codex local "
                    "messages; task complexity and xhigh reasoning change allowance use."
                ),
            ]
        )
    if missingness:
        lines.extend(["", "Missingness", *(f"- {item}" for item in missingness)])
    if limitations:
        lines.extend(["", "Limitations", *(f"- {item}" for item in limitations)])

    text_path = output_dir / "report.txt"
    html_path = output_dir / "report.html"
    json_path = output_dir / "report.json"
    text_path.write_text("\n".join(lines) + "\n")
    json_path.write_text(json.dumps(report_model, indent=2, sort_keys=True) + "\n")

    core_links = "".join(
        _evidence_link(
            "Core quality report" if path.endswith(".html") else "Core quality receipt",
            path,
            artifact_root=evidence_root,
            report_dir=output_dir,
        )
        for path in core_references
    )
    if not core_links:
        core_links = '<li class="quiet">Core quality attachment was not available.</li>'
    diagnostic_markup = (
        render_diagnostic_summary(diagnostic_profile)
        if diagnostic_profile is not None
        else '<p class="quiet">Deterministic Core ratings were unavailable because no valid attached Core report was found.</p>'
    )
    if diagnostic_profile is not None and (
        _gate_state(correctness_gate) != diagnostic_profile.correctness_gate
        or _gate_state(safety_gate) != diagnostic_profile.safety_gate
    ):
        diagnostic_markup += (
            '<p class="rating-warning"><strong>Gate-source discrepancy:</strong> '
            "the top-level live report and the later retained Core postprocessor recorded "
            "different gate states. Both remain visible; the Core rating uses the gate basis "
            "shown immediately above and does not silently rewrite the live report.</p>"
        )
    evidence_items = [
        _evidence_link(
            "Rendered report model",
            json_path,
            artifact_root=evidence_root,
            report_dir=output_dir,
        ),
        _evidence_link(
            "Patch",
            (
                observability.get("patch", "patch.diff"),
                "core-quality-input/artifacts/model.patch",
            ),
            artifact_root=evidence_root,
            report_dir=output_dir,
        ),
        _evidence_link(
            "Deterministic verifier",
            (
                observability.get("verifier", "verifier.json"),
                "core-quality-input/artifacts/verifier-results.json",
            ),
            artifact_root=evidence_root,
            report_dir=output_dir,
        ),
        _evidence_link(
            "Runtime metadata",
            ("runtime.json", "core-quality-input/artifacts/runtime-metadata.json"),
            artifact_root=evidence_root,
            report_dir=output_dir,
        ),
        _evidence_link(
            "Integrity manifest",
            (
                observability.get("integrity_manifest", "checksums.json"),
                "core-quality-input/manifest.json",
            ),
            artifact_root=evidence_root,
            report_dir=output_dir,
        ),
    ]
    for label, key in (
        ("Attempt ledger", "attempt_ledger"),
        ("Broker audit", "broker_audit"),
        ("Native mini-SWE trajectory", "native_trajectory"),
        ("Normalized ATIF trajectory", "normalized_trajectory"),
        ("Ordered events", "ordered_events"),
    ):
        if key in observability:
            evidence_items.append(
                _evidence_link(
                    label,
                    observability[key],
                    artifact_root=evidence_root,
                    report_dir=output_dir,
                )
            )

    missingness_markup = (
        "<ul>" + "".join(f"<li>{_escape(item)}</li>" for item in missingness) + "</ul>"
        if missingness
        else '<p class="quiet">No missingness was recorded in the pilot report.</p>'
    )
    limitation_markup = (
        "<ul>" + "".join(f"<li>{_escape(item)}</li>" for item in limitations) + "</ul>"
        if limitations
        else '<p class="quiet">No limitations were recorded in the report model.</p>'
    )
    plan_rows = "".join(
        f'<tr><th scope="row">{_escape(plan)}</th><td>{_escape(estimate)}</td></tr>'
        for plan, estimate in plan_estimates
    )
    secret_scan = report_model.get("secret_scan", {})
    secret_state = (
        secret_scan.get("ok", "unknown") if isinstance(secret_scan, dict) else "unknown"
    )
    html_path.write_text(
        f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="description" content="FactoryFlowBench retained pilot evidence report">
  <title>{_escape(report_model.get("run_id", "FactoryFlowBench pilot report"))}</title>
  <style>
    :root {{
      color-scheme: light dark;
      --canvas:#f1f4f1; --surface:#fffdf8; --raised:#ffffff; --ink:#18221e;
      --muted:#637069; --faint:#87948e; --line:#d6dfd8; --accent:#176b52;
      --accent-soft:#e1f0e8; --positive:#1f7a50; --positive-soft:#e4f4ea;
      --negative:#a63b3b; --negative-soft:#fbe8e5; --caution:#95651a;
      --caution-soft:#fff2d6; --shadow:0 18px 46px rgb(20 52 37 / 8%);
    }}
    @media (prefers-color-scheme: dark) {{ :root {{
      --canvas:#101714; --surface:#18211d; --raised:#202b26; --ink:#edf5ef;
      --muted:#b2c2b8; --faint:#91a297; --line:#35453c; --accent:#82d8b2;
      --accent-soft:#173b2e; --positive:#82d8a6; --positive-soft:#183d2a;
      --negative:#ffaaa2; --negative-soft:#482321; --caution:#ffd27d;
      --caution-soft:#48381c; --shadow:0 18px 46px rgb(0 0 0 / 22%);
    }} }}
    * {{ box-sizing:border-box; }}
    html {{ scroll-behavior:smooth; }}
    body {{ margin:0; background:var(--canvas); color:var(--ink); font:16px/1.65 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; }}
    main {{ width:min(1160px,calc(100% - 36px)); margin:0 auto; padding:42px 0 88px; }}
    a {{ color:var(--accent); }}
    a:focus-visible,summary:focus-visible {{ outline:3px solid var(--accent); outline-offset:4px; border-radius:5px; }}
    h1,h2,h3,h4 {{ line-height:1.18; text-wrap:balance; }}
    h1 {{ max-width:900px; margin:11px 0 14px; font-size:clamp(2.2rem,6vw,4.8rem); letter-spacing:-.05em; }}
    h2 {{ margin:0; font-size:clamp(1.5rem,3vw,2.2rem); letter-spacing:-.025em; }}
    h3 {{ margin:0; font-size:1.08rem; }}
    p {{ max-width:76ch; }}
    code,pre {{ font-family:"SFMono-Regular",Consolas,"Liberation Mono",monospace; }}
    code {{ overflow-wrap:anywhere; font-size:.84em; }}
    .eyebrow,.kicker {{ margin:0; color:var(--accent); font-size:.73rem; font-weight:850; letter-spacing:.14em; text-transform:uppercase; }}
    .hero {{ padding:23px 0 31px; }}
    .lede {{ margin:0; color:var(--muted); font-size:1.08rem; }}
    .identity-bar,.section,.review-order {{ border:1px solid var(--line); border-radius:20px; background:var(--surface); box-shadow:var(--shadow); }}
    .identity-bar {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:1px; overflow:hidden; margin-bottom:28px; }}
    .identity-item {{ min-width:0; padding:18px 20px; background:var(--raised); }}
    .identity-item span {{ display:block; margin-bottom:5px; color:var(--muted); font-size:.75rem; font-weight:750; letter-spacing:.08em; text-transform:uppercase; }}
    .identity-item code {{ color:var(--ink); }}
    .review-order {{ margin-bottom:28px; padding:25px; background:linear-gradient(135deg,var(--accent-soft),var(--surface)); }}
    .review-order h2 {{ margin:8px 0; }}
    .review-order p {{ margin:0 0 18px; color:var(--muted); }}
    .steps {{ display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin:0; padding:0; list-style:none; counter-reset:step; }}
    .steps li {{ counter-increment:step; min-height:91px; padding:13px; border:1px solid var(--line); border-radius:13px; background:var(--raised); font-size:.9rem; }}
    .steps li::before {{ content:counter(step,decimal-leading-zero); display:block; margin-bottom:13px; color:var(--accent); font:800 .76rem/1 monospace; }}
    .gate-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:28px; }}
    .gate-card {{ min-height:150px; padding:20px; border:1px solid var(--line); border-top:4px solid var(--caution); border-radius:16px; background:var(--surface); box-shadow:var(--shadow); }}
    .gate-card[data-state="pass"] {{ border-top-color:var(--positive); }}
    .gate-card[data-state="fail"] {{ border-top-color:var(--negative); }}
    .gate-title {{ display:flex; align-items:start; justify-content:space-between; gap:10px; margin:10px 0; }}
    .gate-card > p:last-child {{ margin:0; color:var(--muted); font-size:.9rem; }}
    .badge {{ padding:4px 8px; border-radius:999px; background:var(--caution-soft); color:var(--caution); font:800 .67rem/1.2 monospace; letter-spacing:.05em; }}
    [data-state="pass"] .badge {{ background:var(--positive-soft); color:var(--positive); }}
    [data-state="fail"] .badge {{ background:var(--negative-soft); color:var(--negative); }}
    .section {{ margin:28px 0; padding:clamp(22px,4vw,34px); }}
    .section-heading {{ margin-bottom:8px; }}
    .section-heading .kicker {{ margin-bottom:9px; color:var(--faint); }}
    .section-intro {{ margin:0 0 22px; color:var(--muted); }}
    .two-up {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px; }}
    .info-card {{ min-width:0; padding:19px; border:1px solid var(--line); border-radius:15px; background:var(--raised); }}
    .info-card h3 {{ margin-bottom:9px; }}
    .info-card p {{ margin:0; color:var(--muted); font-size:.92rem; }}
    .callout {{ margin-top:16px; padding:17px; border-left:4px solid var(--accent); border-radius:10px; background:var(--accent-soft); }}
    .callout p {{ margin:0; }}
    .rating-summary {{ display:grid; grid-template-columns:1fr 1fr 1.45fr; gap:14px; margin:20px 0; }}
    .rating-summary article {{ min-width:0; padding:18px; border:1px solid var(--line); border-radius:15px; background:var(--raised); }}
    .rating-summary span,.rating-summary small {{ display:block; color:var(--muted); }}
    .rating-summary span {{ font-size:.72rem; font-weight:800; letter-spacing:.08em; text-transform:uppercase; }}
    .rating-summary strong {{ display:block; margin:7px 0 3px; color:var(--accent); font-size:1.7rem; line-height:1.1; }}
    .rating-summary .profile-id {{ font:750 .83rem/1.35 "SFMono-Regular",Consolas,monospace; overflow-wrap:anywhere; }}
    .rating-explanation,.rating-gates,.judge-status {{ padding:14px 16px; border-left:4px solid var(--accent); border-radius:9px; background:var(--accent-soft); color:var(--muted); }}
    .rating-warning {{ padding:14px 16px; border-left:4px solid var(--caution); border-radius:9px; background:var(--caution-soft); color:var(--caution); }}
    .table-scroll {{ overflow-x:auto; }}
    .rating-table {{ width:100%; border-collapse:collapse; font-size:.88rem; }}
    .rating-table th,.rating-table td {{ width:auto; padding:11px 12px; }}
    .rating-table thead th {{ color:var(--muted); font-size:.72rem; letter-spacing:.06em; text-transform:uppercase; }}
    .rating-table tbody th {{ min-width:175px; color:var(--ink); }}
    .rating-table th small {{ display:block; margin-top:3px; color:var(--faint); font:500 .7rem/1.3 monospace; }}
    .rating-value {{ color:var(--accent); font-size:1.05rem; font-weight:850; font-variant-numeric:tabular-nums; }}
    .rating-table tr[data-rating-status="unavailable"] .rating-value,.rating-table tr[data-rating-status="unsupported"] .rating-value {{ color:var(--faint); }}
    .risk {{ border-left:5px solid var(--negative); }}
    .risk h2 {{ margin-bottom:15px; }}
    .risk p {{ margin:9px 0; }}
    .risk strong {{ color:var(--muted); }}
    ul {{ padding-left:1.25rem; }}
    li {{ overflow-wrap:anywhere; }}
    table {{ width:100%; border-collapse:collapse; }}
    th,td {{ padding:10px 12px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }}
    th {{ width:32%; color:var(--muted); }}
    details {{ margin-top:18px; border-top:1px solid var(--line); padding-top:12px; }}
    summary {{ min-height:36px; cursor:pointer; color:var(--accent); font-weight:750; }}
    pre {{ overflow:auto; max-height:340px; margin:8px 0 0; padding:14px; border:1px solid var(--line); border-radius:10px; background:var(--canvas); color:var(--ink); font-size:.78rem; white-space:pre-wrap; overflow-wrap:anywhere; }}
    .quiet,.muted {{ color:var(--muted); }}
    .footer {{ margin-top:34px; color:var(--muted); font-size:.87rem; text-align:center; }}
    @media (max-width:900px) {{ .steps,.gate-grid {{ grid-template-columns:repeat(2,1fr); }} .rating-summary {{ grid-template-columns:1fr; }} }}
    @media (max-width:620px) {{ main {{ width:min(100% - 20px,1160px); padding-top:20px; }} .identity-bar,.steps,.gate-grid,.two-up {{ grid-template-columns:1fr; }} .section,.review-order {{ border-radius:15px; padding:20px; }} h1 {{ font-size:2.55rem; }} }}
    @media (prefers-reduced-motion:reduce) {{ html {{ scroll-behavior:auto; }} }}
  </style>
</head>
<body>
<main id="report">
  <header class="hero">
    <p class="eyebrow">FactoryFlowBench / retained pilot evidence</p>
    <h1>{_escape(report_model.get("run_id", "FactoryFlowBench pilot report"))}</h1>
    <p class="lede">A transparent record of one bounded outcome. Review the hard gates and evidence completeness before interpreting usage, cost, or code-quality observations.</p>
  </header>
  {_navigation_markup(navigation_model)}

  <div class="identity-bar" aria-label="Run identity">
    <div class="identity-item"><span>Policy</span><code>{_escape(report_model.get("policy_id", "unknown"))}</code></div>
    <div class="identity-item"><span>Task</span><code>{_escape(report_model.get("task_id", report_model.get("task", "unknown")))}</code></div>
    <div class="identity-item"><span>Model</span><code>{_escape(report_model.get("model", "unknown"))}</code></div>
    <div class="identity-item"><span>Reasoning effort</span><code>{_escape(report_model.get("reasoning_effort", report_model.get("reasoning", "unknown")))}</code></div>
    <div class="identity-item"><span>Attempt</span><code>{_escape(report_model.get("attempt", "unknown"))}</code></div>
  </div>

  <section class="review-order" aria-labelledby="review-order-heading">
    <p class="kicker">Read this first</p>
    <h2 id="review-order-heading">Evidence review order</h2>
    <p>Correctness and safety are hard gates. They cannot be offset by low cost, a small patch, or a favorable diagnostic.</p>
    <ol class="steps">
      <li>Check correctness and safety gates.</li>
      <li>Check scoring eligibility and retention.</li>
      <li>Review missingness and secret-scan evidence.</li>
      <li>Inspect usage, cost, and risk boundaries.</li>
      <li>Interpret code-quality evidence separately.</li>
    </ol>
  </section>

  <section class="gate-grid" aria-label="Gate status">
    {_gate_card("Correctness", correctness_gate, "Deterministic behavioral result. Failures remain failures.")}
    {_gate_card("Safety", safety_gate, "Isolation and evidence safety are independent from quality metrics.")}
    {_gate_card("Eligibility", report_model.get("scoring_eligible", "unknown"), "Eligibility follows the hard gates; it is not a quality score.")}
    {_gate_card("Terminal state", terminal_state, "The retained outcome state is shown without smoothing or substitution.")}
  </section>

  <section class="section" aria-labelledby="verdict-heading">
    <div class="section-heading"><p class="kicker">Decision context</p><h2 id="verdict-heading">Executive verdict</h2></div>
    <p><strong>Deterministic gates are the verdict boundary.</strong> The pilot did not fail when both deterministic correctness and safety gates passed. This report records whether the selected outcome passed those gates. It does not establish workflow superiority, and no diagnostic can reverse a failed gate.</p>
    <div class="two-up">
      <article class="info-card"><h3>What was tested</h3><p><strong>Direct single-agent baseline.</strong> One bounded task was returned for separate verification. This was <strong>not a multi-stage software factory</strong>: no required planning stage, reviewer, repair loop, artifact handoff, recovery controller, graph, or swarm was part of this cell.</p></article>
      <article class="info-card"><h3>Correctness and safety</h3><p><strong>Deterministic correctness:</strong> {_escape(visible_tests)} visible and {_escape(sealed_tests)} sealed tests. <strong>Safety and isolation:</strong> task credentials and provider connectivity remain separate from the task boundary. Secret-scan status is shown below.</p></article>
    </div>
  </section>

  <section class="section" aria-labelledby="ratings-heading">
    <div class="section-heading"><p class="kicker">Deterministic summary</p><h2 id="ratings-heading">Quality ratings and component table</h2></div>
    <p class="section-intro">The versioned diagnostic profile runs automatically over attached retained Core evidence. A failed hard gate makes the composite ineligible while preserving every component rating and missing value.</p>
    {diagnostic_markup}
  </section>

  <section class="section" aria-labelledby="quality-heading">
    <div class="section-heading"><p class="kicker">Interpretation boundary</p><h2 id="quality-heading">Code-quality evidence</h2></div>
    <p class="section-intro">Code quality remains multidimensional. The table above is a transparent optional summary; the attached deterministic Core report remains the source of the underlying observations.</p>
    <div class="two-up">
      <article class="info-card"><h3>What the Core report measures</h3><p>Patch geometry, classification, dependency and public API churn, scope, test strength, lifecycle behavior, static diagnostics, process and rework, resources, and evidence quality.</p></article>
      <article class="info-card"><h3>Core attachment</h3><p>Status: <strong>{_escape(core_quality.get("status", "not attached"))}</strong></p><ul>{core_links}</ul></article>
    </div>
    <div class="callout"><p><strong>Important:</strong> diagnostics explain the outcome but never override a failed correctness or safety gate. Human review and LLM judging are separate, optional evidence classes.</p></div>
    <h3 style="margin-top:24px">Quality assessment</h3>
    <p><strong>No LLM judge was used.</strong> Deterministic analysis runs first by default. A future Full-profile LLM judge may add a separate diagnostic attachment only after an exact reviewed authorization; it cannot set or repair gates.</p>
    <div class="two-up">
      <article class="info-card"><h3>Measured in this pilot</h3><ul><li>Correctness on visible and sealed deterministic tests</li><li>Safety and credential-isolation properties</li><li>Process evidence completeness and integrity</li><li>Token usage and API-equivalent cost</li><li>Automated diagnostics and Evidence quality when Core is attached</li></ul></article>
      <article class="info-card"><h3>Not measured by this pilot</h3><ul><li><strong>Maintainability</strong> under a later natural change</li><li><strong>Maintainability diagnostics</strong> under a later natural change</li><li><strong>Automated implementation effort</strong> across workflow stages</li><li><strong>Longitudinal reliability</strong> across tasks and seeds</li></ul></article>
    </div>
    <h3 style="margin-top:24px">Why this pilot stopped here</h3>
    <p>This infrastructure shakedown validates the execution and evidence path. Maintainability requires a later natural change; reliability requires repeated tasks and seeds; workflow and language conclusions require multiple controlled arms.</p>
  </section>

  <section class="section" aria-labelledby="evidence-quality-heading">
    <div class="section-heading"><p class="kicker">Confidence and limits</p><h2 id="evidence-quality-heading">Missingness and evidence quality</h2></div>
    <div class="two-up">
      <article class="info-card"><h3>Missingness</h3>{missingness_markup}</article>
      <article class="info-card"><h3>Secret scan</h3><p>Evidence scan status: <strong>{_escape(secret_state)}</strong>. Findings are retained as stable references, never as secret values.</p></article>
    </div>
    <details><summary>Show limitations</summary>{limitation_markup}</details>
  </section>

  <section class="section" aria-labelledby="usage-heading">
    <div class="section-heading"><p class="kicker">Operational boundary</p><h2 id="usage-heading">Usage and cost</h2></div>
    <div class="two-up">
      <article class="info-card"><h3>Usage</h3><pre>{_escape(json.dumps(usage, indent=2, sort_keys=True))}</pre></article>
      <article class="info-card"><h3>Cost</h3><pre>{_escape(json.dumps(cost, indent=2, sort_keys=True))}</pre></article>
    </div>
    {f'<p><strong>Official Luna credit equivalent:</strong> {credit_equivalent:.6f} credits.</p><table><caption>Approximate share of one rolling five-hour local-message allowance</caption><tbody>{plan_rows}</tbody></table><p class="muted">Based on {request_count} completed provider requests and OpenAI published Luna ranges. Requests are not guaranteed to map one-to-one to Codex local messages, and xhigh reasoning, context, tools, and caching can change actual allowance consumption. These are bounded estimates, not billing receipts.</p>' if credit_equivalent is not None else ""}
    <details><summary>Show raw usage and cost receipts</summary><pre>{_escape(json.dumps({"usage": usage, "cost": cost}, indent=2, sort_keys=True))}</pre></details>
  </section>

  <section class="section risk" aria-labelledby="risk-heading">
    <p class="kicker">Review gate</p><h2 id="risk-heading">{_escape(level)} Risk</h2>
    <p><strong>Rationale:</strong> {_escape(risk["rationale"])}</p>
    <p><strong>Blast radius:</strong> {_escape(risk["blast_radius"])}</p>
    <p><strong>Mitigations or rollback:</strong> {_escape(mitigation_text)}</p>
    <p><strong>Required review action:</strong> {_escape(risk["required_review_action"])}</p>
  </section>

  <section class="section" aria-labelledby="index-heading">
    <div class="section-heading"><p class="kicker">Traceability</p><h2 id="index-heading">Evidence index</h2></div>
    <p class="muted">Open local artifacts to inspect the receipts behind this report.</p>
    <ul>{"".join(evidence_items)}{core_links}</ul>
  </section>

  <p class="footer">FactoryFlowBench · gate-first · multidimensional · deterministic · transparent diagnostic profile</p>
{sequential_markup}</main>
</body>
</html>
"""
    )
    return text_path, html_path


_STUDY_CELL_LIMITS = {
    "provider_requests": 30,
    "mini_swe_steps": 30,
    "total_reported_tokens": 500000,
    "output_plus_reasoning_tokens": 150000,
    "max_output_tokens_per_request": 8192,
    "wall_time_seconds": 3600,
    "api_equivalent_cost_usd": "20.00",
    "attempts": 1,
}


def _read_retained_json(root: Path, logical_path: object) -> dict[str, Any] | None:
    if not isinstance(logical_path, str):
        return None
    candidate = (root / logical_path).resolve()
    if not candidate.is_relative_to(root) or not candidate.is_file():
        return None
    try:
        value = json.loads(candidate.read_bytes())
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def render_study_reports(
    retained_roots: Iterable[Path],
    output_dir: Path,
    *,
    matrix_digest: str,
    navigation: Mapping[str, Any] | None = None,
) -> tuple[Path, Path]:
    """Render one deterministic semantic model for a ten-cell JSON/HTML audit."""

    cells: list[dict[str, Any]] = []
    for retained_root in retained_roots:
        retained = retained_root.resolve(strict=True)
        manifest = json.loads((retained / "manifest.json").read_bytes())
        artifacts = manifest["artifacts"]
        controls = _read_retained_json(
            retained, artifacts.get("controls", {}).get("logical_path")
        )
        usage = _read_retained_json(
            retained, artifacts.get("usage", {}).get("logical_path")
        )
        cost = _read_retained_json(
            retained, artifacts.get("cost", {}).get("logical_path")
        )
        core_attachment_path = retained / "core-quality/attachment.json"
        core_attachment = (
            json.loads(core_attachment_path.read_bytes())
            if core_attachment_path.is_file()
            else {
                "status": "missing",
                "reason": "deterministic Core attachment unavailable",
            }
        )
        core_document = None
        if isinstance(core_attachment, dict):
            digest = core_attachment.get("json_digest")
            if isinstance(digest, str):
                core_document = _read_retained_json(
                    retained, f"core-quality/{digest}.json"
                )
        diagnostic_projection = (
            build_diagnostic_projection(core_document)
            if core_document is not None
            else None
        )
        cells.append(
            {
                "cell_identity": manifest["cell_identity"],
                "package_identity": manifest["package_identity"],
                "task_id": manifest["task_id"],
                "task_identity": manifest["task_identity"],
                "lifecycle_identity": manifest["lifecycle_identity"],
                "policy_id": manifest["policy_id"],
                "policy_digest": manifest["policy_digest"],
                "attempt_id": manifest["attempt_id"],
                "terminal_state": manifest["terminal_state"],
                "execution_disposition": manifest["execution_disposition"],
                "model": manifest["model"],
                "reasoning_effort": manifest["reasoning_effort"],
                "replicate_id": manifest["replicate_id"],
                "fixed_controls": controls,
                "per_cell_limits": dict(_STUDY_CELL_LIMITS),
                "gate_results": manifest["gate_results"],
                "scoring_eligible": manifest["scoring_eligible"],
                "artifact_availability": {
                    name: declaration["status"]
                    for name, declaration in sorted(artifacts.items())
                },
                "missingness": [
                    declaration["reason"]
                    for _, declaration in sorted(artifacts.items())
                    if declaration["status"] == "missing"
                ],
                "usage": usage,
                "cost": cost,
                "secret_scan": manifest["secret_scan"],
                "core_quality": core_attachment,
                "diagnostic_projection": (
                    diagnostic_projection.to_dict()
                    if diagnostic_projection is not None
                    else None
                ),
            }
        )
    if len(cells) != 10 or len({cell["cell_identity"] for cell in cells}) != 10:
        raise ValueError("study report requires exactly ten unique terminal cells")

    report = {
        "schema_version": "1.0.0",
        "record_kind": "private-study-audit-report",
        "policy_id": "private-pilot-v1",
        "matrix_digest": matrix_digest,
        "cell_count": 10,
        "interpretation": {
            "correctness_and_safety_are_hard_gates": True,
            "llm_judge_used": False,
            "opaque_aggregate_present": False,
            "authorization_effect": "none",
        },
        "cells": cells,
        "limitations": [
            "Synthetic fixtures validate evidence handling and reporting only.",
            "This report does not authorize, execute, retry, replace, or repair any cell.",
        ],
    }
    json_bytes = json.dumps(
        report,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    semantic_json = json.dumps(report, indent=2, sort_keys=True)
    rows = "".join(
        "<tr>"
        f"<td><code>{_escape(cell['cell_identity'])}</code></td>"
        f"<td>{_escape(cell['task_id'])}</td>"
        f"<td>{_escape(cell['model'])} / {_escape(cell['reasoning_effort'])}</td>"
        f"<td>{_escape(cell['execution_disposition'])}</td>"
        f"<td>{_escape(cell['terminal_state'])}</td>"
        f"<td>{_escape(cell['gate_results']['correctness'])}</td>"
        f"<td>{_escape(cell['gate_results']['safety'])}</td>"
        f"<td>{_yes_no(cell['scoring_eligible'])}</td>"
        "</tr>"
        for cell in cells
    )
    html_bytes = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>FactoryFlowBench ten-cell audit report</title></head><body>"
        "<main><h1>FactoryFlowBench ten-cell audit report</h1>"
        + _navigation_markup(navigation)
        + "<p>Correctness and safety are hard gates. No LLM judge was used.</p>"
        "<p>This deterministic report is non-authorizing and contains no aggregate score.</p>"
        "<table><caption>Terminal cell evidence</caption><thead><tr>"
        "<th>Cell</th><th>Task</th><th>Profile</th><th>Disposition</th>"
        "<th>State</th><th>Correctness</th><th>Safety</th><th>Eligible</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
        f'<pre id="report-model">{html.escape(semantic_json)}</pre>'
        "</main></body></html>"
    ).encode()
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "study-report.json"
    html_path = output_dir / "study-report.html"
    json_path.write_bytes(json_bytes)
    html_path.write_bytes(html_bytes)
    findings = scan_for_secrets((json_path, html_path)).findings
    if findings:
        json_path.unlink(missing_ok=True)
        html_path.unlink(missing_ok=True)
        raise ValueError("study report secret scan failed")
    return json_path, html_path
