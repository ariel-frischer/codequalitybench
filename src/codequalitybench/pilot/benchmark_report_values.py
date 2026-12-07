"""Field access, escaping and formatting helpers for benchmark report views."""

from __future__ import annotations

import html
import math
from collections.abc import Mapping, Sequence
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from codequalitybench.pilot.benchmark_report_inputs import (
    _MISSING,
    BenchmarkBundle,
    _pretty,
)


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def _escape_text(value: object) -> str:
    return html.escape(str(value), quote=False)


def _escape_copy_text(value: str) -> str:
    return _escape(value).replace("\r", "&#13;")


def _display(value: object) -> str:
    if value is _MISSING or value is None:
        return "Not observed"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, float):
        if not math.isfinite(value):
            return "Not observed"
        return format(value, ".15g")
    if isinstance(value, Mapping | list):
        return _pretty(value)
    return str(value)


def _format_count(value: object) -> str:
    """Render an observed integer-like count with thousands separators."""

    if value is _MISSING or value is None:
        return "Not observed"
    if isinstance(value, bool):
        return _display(value)
    if isinstance(value, int):
        return f"{value:,}"
    try:
        parsed = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return _display(value)
    if not parsed.is_finite() or parsed != parsed.to_integral_value():
        return _display(value)
    return f"{int(parsed):,}"


def _format_duration(value: object) -> str:
    """Render seconds compactly while keeping missing measurements explicit."""

    if value is _MISSING or value is None:
        return "Not observed"
    if isinstance(value, bool):
        return _display(value)
    try:
        seconds = float(str(value).strip())
    except (TypeError, ValueError):
        return _display(value)
    if not math.isfinite(seconds) or seconds < 0:
        return _display(value)

    rounded_tenths = round(seconds, 1)
    if rounded_tenths < 60:
        return f"{rounded_tenths:.1f} s"

    whole_seconds = round(seconds)
    if whole_seconds < 3600:
        minutes, remainder = divmod(whole_seconds, 60)
        return f"{minutes}m {remainder:02d}s"

    hours, remainder = divmod(whole_seconds, 3600)
    minutes, seconds_remainder = divmod(remainder, 60)
    result = f"{hours}h {minutes:02d}m"
    if seconds_remainder:
        result += f" {seconds_remainder:02d}s"
    return result


def _format_usd(value: object) -> str:
    """Render USD without hiding small non-zero observations through rounding."""

    if value is _MISSING or value is None:
        return "Not observed"
    try:
        amount = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return _display(value)
    if not amount.is_finite():
        return "Not observed"
    if amount == 0:
        return "$0.00"

    absolute = abs(amount)
    if absolute >= Decimal("0.1"):
        places = 2
    else:
        places = max(2, 2 - absolute.adjusted())
    quantum = Decimal(1).scaleb(-places)
    rounded = amount.quantize(quantum, rounding=ROUND_HALF_UP)
    while rounded == 0:
        places += 1
        quantum = Decimal(1).scaleb(-places)
        rounded = amount.quantize(quantum, rounding=ROUND_HALF_UP)
    if absolute >= Decimal("0.1"):
        rendered = f"{rounded:,.2f}"
    else:
        rendered = f"{rounded:,.{places}f}".rstrip("0").rstrip(".")
    return f"${rendered}"


def _humanize(value: object) -> str:
    raw = _display(value)
    if raw == "Not observed":
        return raw
    normalized = raw.replace("_", " ").replace("-", " ").strip()
    return normalized[:1].upper() + normalized[1:] if normalized else "Not observed"


def _pick(mapping: Mapping[str, Any], *keys: str) -> object:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return _MISSING


def _nested_pick(mapping: Mapping[str, Any], *keys: str) -> object:
    direct = _pick(mapping, *keys)
    if direct is not _MISSING:
        return direct
    for container_name in ("accounting", "usage", "metrics", "measurement"):
        container = mapping.get(container_name)
        if isinstance(container, Mapping):
            nested = _pick(container, *keys)
            if nested is not _MISSING:
                return nested
    return _MISSING


def _as_list(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _source_stages(source: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    stages = _as_list(source.get("stages"))
    if stages:
        return stages
    if isinstance(source.get("stage_id"), str):
        return [source]
    if any(
        key in source
        for key in (
            "checks_passed",
            "checks_total",
            "tests_run",
            "grade_status",
            "verification",
        )
    ):
        # Legacy initial grades were run-level records.  Synthesize only the
        # display-side stage identity; the input record remains untouched.
        return [{"stage_id": "initial", "sequence": 1, **source}]
    return []


def _stages(bundle: BenchmarkBundle) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    sequence: dict[str, int] = {}
    sources = (
        ("outcome", bundle.outcome),
        ("grade", bundle.grade),
        ("cleanup", bundle.cleanup),
    )
    for source_name, source in sources:
        for ordinal, item in enumerate(_source_stages(source), start=1):
            stage_id = item.get("stage_id")
            if not isinstance(stage_id, str) or not stage_id.strip():
                continue
            name = stage_id.strip()
            target = merged.setdefault(name, {"stage_id": name})
            if source_name == "outcome":
                target["outcome"] = dict(item)
            elif source_name == "grade":
                target["grade"] = dict(item)
            else:
                target["cleanup"] = dict(item)
            raw_sequence = item.get("sequence")
            if type(raw_sequence) is int and raw_sequence > 0:
                sequence[name] = raw_sequence
            else:
                sequence.setdefault(name, ordinal)
    return [
        merged[name]
        for name in sorted(merged, key=lambda item: (sequence.get(item, 999999), item))
    ]


def _status_class(value: str) -> str:
    lowered = value.lower()
    if lowered.startswith(("pass", "complete", "submitted", "verified")):
        return "status-positive"
    if lowered.startswith(("fail", "error", "denied")):
        return "status-negative"
    if lowered.startswith(("missing", "unknown", "ungraded", "not observed")):
        return "status-muted"
    return "status-caution"


def _status_text(value: object) -> str:
    raw = _display(value)
    if raw == "Not observed":
        return raw
    normalized = raw.replace("_", " ").replace("-", " ").strip().lower()
    return normalized[:1].upper() + normalized[1:] if normalized else "Not observed"


def _status_markup(value: object) -> str:
    raw = _display(value)
    display = _status_text(value)
    return f'<span class="status {_status_class(display)}" data-recorded-value="{_escape(raw)}">{_escape(display)}</span>'


def _cleanup_text(value: object) -> str:
    raw = _status_text(value)
    normalized = raw.lower()
    if normalized in {
        "owned container absence verified",
        "owned network absence verified",
        "absence verified",
    }:
        return "Verified"
    if normalized in {"not started", "not observed"}:
        return raw
    return raw


def _cleanup_markup(value: object) -> str:
    raw = _display(value)
    display = _cleanup_text(value)
    return f'<span class="status {_status_class(display)}" data-recorded-value="{_escape(raw)}">{_escape(display)}</span>'


def _lifecycle_state(
    bundle: BenchmarkBundle, stages: Sequence[Mapping[str, Any]]
) -> str:
    names = {str(item.get("stage_id")) for item in stages}
    complete = _pick(bundle.outcome, "lifecycle_complete")
    if complete is _MISSING:
        complete = _pick(bundle.grade, "lifecycle_complete")
    if complete is True and len(names) >= 2:
        return "Full lifecycle"
    if names == {"initial"}:
        return "Initial-only"
    if names:
        return "Partial lifecycle"
    return "Lifecycle not observed"


def _top_status(bundle: BenchmarkBundle) -> object:
    outcome_status = _pick(bundle.outcome, "status", "outcome")
    deferred_grade_status = _pick(bundle.outcome, "grade_status")
    grade_status = _pick(bundle.grade, "status", "grade_status")
    if deferred_grade_status is not _MISSING and str(deferred_grade_status).lower() in {
        "ungraded",
        "missing",
        "unavailable",
    }:
        return deferred_grade_status
    if grade_status is not _MISSING and str(grade_status).lower() in {
        "ungraded",
        "missing",
        "unavailable",
    }:
        return grade_status
    return outcome_status if outcome_status is not _MISSING else grade_status


def _stage_grade_status(stage: Mapping[str, Any]) -> object:
    grade = stage.get("grade")
    if isinstance(grade, Mapping):
        verification = grade.get("verification")
        if isinstance(verification, Mapping):
            status = _pick(verification, "status", "grade_status", "disposition")
            if status is not _MISSING:
                return status
        status = _pick(grade, "status", "grade_status", "disposition")
        if status is not _MISSING:
            return status
    return _MISSING


def _stage_outcome_status(stage: Mapping[str, Any]) -> object:
    outcome = stage.get("outcome")
    if isinstance(outcome, Mapping):
        status = _pick(outcome, "outcome", "status")
        if status is not _MISSING:
            return status
    return _MISSING


def _stage_agent_exit(stage: Mapping[str, Any]) -> object:
    outcome = stage.get("outcome")
    if isinstance(outcome, Mapping):
        return _pick(outcome, "agent_exit_status", "exit_status")
    return _MISSING


def _stage_status(stage: Mapping[str, Any]) -> object:
    grade_status = _stage_grade_status(stage)
    return (
        grade_status if grade_status is not _MISSING else _stage_outcome_status(stage)
    )


def _verification(stage: Mapping[str, Any]) -> Mapping[str, Any] | None:
    grade = stage.get("grade")
    if not isinstance(grade, Mapping):
        return None
    verification = grade.get("verification")
    if isinstance(verification, Mapping):
        return verification
    if any(
        key in grade
        for key in (
            "tests_run",
            "checks_passed",
            "checks_total",
            "failures",
            "errors",
            "skipped",
        )
    ):
        return grade
    return None


def _checks_markup(stage: Mapping[str, Any]) -> str:
    verification = _verification(stage)
    if verification is None:
        return "Not observed"
    tests_run = _pick(verification, "tests_run")
    if tests_run is _MISSING:
        tests_run = _pick(verification, "checks_total", "total_tests")
    discovered = _pick(verification, "discovered")
    total = tests_run if tests_run is not _MISSING else discovered
    if total is _MISSING:
        return "Not observed"
    total_display = _format_count(total)
    passed = _pick(verification, "checks_passed", "passed", "passed_tests")
    details: list[str] = []
    if passed is not _MISSING:
        details.append(f"{_format_count(passed)} passed")
    for key, singular, plural in (
        ("failures", "failure", "failures"),
        ("errors", "error", "errors"),
        ("skipped", "skipped", "skipped"),
    ):
        value = _pick(verification, key)
        if value is _MISSING:
            continue
        try:
            is_zero = Decimal(str(value).strip()) == 0
        except (InvalidOperation, ValueError):
            is_zero = False
        if is_zero:
            continue
        try:
            is_one = Decimal(str(value).strip()) == 1
        except (InvalidOperation, ValueError):
            is_one = False
        details.append(f"{_format_count(value)} {singular if is_one else plural}")
    if total_display == "Not observed":
        return "Not observed"
    try:
        total_is_one = Decimal(str(total).strip()) == 1
    except (InvalidOperation, ValueError):
        total_is_one = False
    noun = "check" if total_is_one else "checks"
    if not details:
        return f"{total_display} {noun}"
    if len(details) == 1:
        if passed is not _MISSING and details[0] == f"{total_display} passed":
            return f"{total_display} {noun} passed"
        return f"{total_display} {noun}: {details[0]}"
    return f"{total_display} {noun}: {', '.join(details)}"


def _stage_measurement(stage: Mapping[str, Any], *keys: str) -> object:
    outcome = stage.get("outcome")
    return _nested_pick(outcome, *keys) if isinstance(outcome, Mapping) else _MISSING


def _cleanup_status(stage: Mapping[str, Any], bundle: BenchmarkBundle) -> object:
    cleanup = stage.get("cleanup")
    if isinstance(cleanup, Mapping):
        value = _pick(cleanup, "status", "cleanup_status", "owned_network_status")
        if value is not _MISSING:
            return value
    return _MISSING


def _identity_value(bundle: BenchmarkBundle, *keys: str) -> object:
    for source in (bundle.manifest, bundle.outcome, bundle.grade):
        value = _pick(source, *keys)
        if value is not _MISSING:
            return value
    return _MISSING


def _count_with_unit(value: object, singular: str, plural: str | None = None) -> str:
    rendered = _format_count(value)
    if rendered == "Not observed":
        return rendered
    plural = plural or f"{singular}s"
    try:
        is_one = Decimal(str(value).strip()) == 1
    except (InvalidOperation, ValueError):
        is_one = False
    return f"{rendered} {singular if is_one else plural}"


def _copy_panel(
    target_id: str,
    markup: str,
    *,
    copy_text: str | None = None,
    target_class: str = "copy-target",
) -> str:
    """Wrap one selectable, non-editable block with a local copy affordance."""

    safe_id = _escape(target_id)
    copy_text_attribute = (
        f' data-copy-text="{_escape_copy_text(copy_text)}"'
        if copy_text is not None
        else ""
    )
    return (
        '<div class="copy-panel">'
        '<div class="copy-toolbar">'
        f'<button type="button" class="copy-button" aria-controls="{safe_id}" '
        f'data-copy-target="{safe_id}" data-copy-status="{safe_id}-status">Copy</button>'
        f'<span id="{safe_id}-status" class="copy-status" role="status" '
        'aria-live="polite"></span></div>'
        f'<div id="{safe_id}" class="{_escape(target_class)}"{copy_text_attribute}>'
        f"{markup}</div></div>"
    )
