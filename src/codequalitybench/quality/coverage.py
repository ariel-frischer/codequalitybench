"""Score-free presentation of the quantities implemented by quality/analyzer.py."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from typing import Any

COVERAGE_SCHEMA_VERSION = "1.0.0"
_DEFERRED = {
    "readability",
    "simplicity",
    "boundaries",
    "abstraction_fit",
    "test_clarity",
}
_USABLE = {"observed", "pass", "fail"}
# These are the analyzer's dimension/source paths, not a capability or scoring registry.
_SOURCES = {
    "patch_geometry": ("model_patch", "pristine_baseline", "final_workspace"),
    "classification": ("model_patch",),
    "dependency_churn": ("model_patch",),
    "public_api_churn": ("model_patch",),
    "scope_observations": ("model_patch",),
    "raw_loc": ("final_workspace",),
    "complexity": ("final_workspace",),
    "duplication": ("final_workspace",),
    "native_checks": ("verifier_results",),
    "test_strength": ("model_patch", "verifier_results"),
    "lifecycle": ("lifecycle_results",),
    "process_rework": ("trajectories",),
    "resources": ("controller_summary", "broker_audit", "runtime_metadata"),
}
_DIRECT = {
    "patch_geometry",
    "raw_loc",
    "native_checks",
    "lifecycle",
    "resources",
    "evidence_quality",
}
_PROXY_REASONS = {
    "classification": "Path/language rules classify changed text, not architectural fitness.",
    "dependency_churn": "Manifest-line changes are structural proxies, not resolved dependency impact.",
    "public_api_churn": "Declaration-line changes are structural proxies, not semantic API compatibility.",
    "scope_observations": "Path-rule observations do not establish task appropriateness or alter gates.",
    "complexity": "A calibrated structural observation is not maintainability quality.",
    "duplication": "A calibrated structural observation is not evidence that repetition is inappropriate.",
    "test_strength": "Retained test changes and discrimination evidence do not establish comprehensive test adequacy.",
    "process_rework": "Event-kind counts are proxies for rework, not observed maintainer effort.",
}


def _coverage(name: str, inventory: Mapping[str, Any]) -> dict[str, Any]:
    sources = list(_SOURCES.get(name, ()))
    if name in {"evidence_quality", "limitations"}:
        sources = sorted(inventory)
    known = bool(sources) and all(
        source in inventory
        and isinstance(inventory[source].get("available_for_derivation"), bool)
        for source in sources
    )
    available = [
        source
        for source in sources
        if source in inventory
        and inventory[source].get("available_for_derivation") is True
    ]
    return {
        "required_sources": sources,
        "available_sources": available,
        "available_coverage": len(available) if known else None,
        "required_coverage": len(sources) if known else None,
        "coverage_reason": (
            "Usable retained source classes / required source classes from canonical source_inventory; not metric completeness or quality."
            if known
            else "No complete canonical source_inventory denominator for this dimension; measurement coverage is unknown."
        ),
    }


def _calibration(name: str, evidence: Mapping[str, Any], reason: str) -> dict[str, Any]:
    applicability = evidence.get("calibration_applicability", {})
    static = name in {"complexity", "duplication"}
    retained_state = (
        applicability.get(name) if isinstance(applicability, Mapping) else None
    )
    calibration_reason = "This observation does not use a qualitative calibration."
    if static:
        calibration_reason = (
            f"Canonical calibration applicability is {retained_state}; the report does not retain calibration identity or units."
            if retained_state
            else "No calibration applicability is retained in the canonical report; "
            + reason
        )
    return {
        "purpose": "retained structural analyzer calibration"
        if static
        else "qualitative quality calibration",
        "state": retained_state or ("unavailable" if static else "not_applicable"),
        "identity": None,
        "reason": calibration_reason,
        "quality_score_state": "unavailable",
        "quality_score_reason": "No reviewed normalized qualitative calibration is retained; no quality score is inferred.",
    }


def project_metric_coverage(document: Mapping[str, Any]) -> dict[str, Any]:
    """Select retained evidence only. Method class and current missingness are separate."""
    dimensions = document.get("dimensions", ())
    if not isinstance(dimensions, (list, tuple)):
        dimensions = ()
    items = {
        str(item.get("name", "unknown")): item
        for item in dimensions
        if isinstance(item, Mapping)
    }
    evidence = items.get("evidence_quality", {}).get("value", {})
    evidence = evidence if isinstance(evidence, Mapping) else {}
    inventory = {
        item["source_class"]: item
        for item in evidence.get("source_inventory", ())
        if isinstance(item, Mapping) and isinstance(item.get("source_class"), str)
    }
    rows = []
    for name in sorted(set(items) | _DEFERRED):
        item = items.get(name, {})
        disposition = item.get("disposition", {})
        disposition = disposition if isinstance(disposition, Mapping) else {}
        state = str(disposition.get("state", "not_observed"))
        reason = str(
            disposition.get(
                "reason",
                "No qualitative observation is produced by the deterministic analyzer.",
            )
        )
        value = deepcopy(item.get("value"))
        if name in _DIRECT:
            metric_class = "measured"
            class_reason = "Direct retained observation of the named quantity, not a qualitative code assessment."
        elif name in _PROXY_REASONS:
            metric_class = "proxy"
            class_reason = _PROXY_REASONS[name]
        else:
            metric_class = "deferred"
            class_reason = (
                "Future-only qualitative instrument; no current measurement method."
                if name in _DEFERRED
                else "No measurement capability for this dimension; retained content is descriptive only."
            )
        unit: str | dict[str, Any] | None = (
            "physical lines" if name == "raw_loc" else None
        )
        if name == "resources" and isinstance(value, Mapping):
            unit = {
                source["source"]: source["units"]
                for source in value.get("sources", ())
                if isinstance(source, Mapping)
                and "source" in source
                and "units" in source
            }
        rows.append(
            {
                "dimension": name,
                "metric_key": name,
                "raw_value": value,
                "raw_value_reason": "Retained canonical value, including nested missingness."
                if value is not None
                else f"No raw value retained. Canonical disposition: {state}: {reason}",
                "unit": unit,
                "unit_reason": "Canonical physical line-count semantics or retained per-source units."
                if unit is not None
                else "No single unit is retained for this compound or unavailable dimension.",
                "baseline": None,
                "baseline_reason": "Canonical dimensions do not retain a comparable per-dimension baseline; patch before/after evidence is not a quality anchor.",
                "class": metric_class,
                "class_reason": class_reason,
                "availability": metric_class != "deferred"
                and state in _USABLE
                and value is not None,
                "field_state": state,
                **_coverage(name, inventory),
                "calibration": _calibration(name, evidence, reason),
                "reason": reason,
                "references": list(item.get("evidence_references", ())),
                "limitations": list(item.get("limitations", ()))
                if item
                else ["Future-only qualitative instrument."],
                "provenance": item.get(
                    "derivation", "deferred by measurement boundary"
                ),
            }
        )
    return {
        "schema_version": COVERAGE_SCHEMA_VERSION,
        "presentation": "non-canonical-diagnostic",
        "rows": rows,
        "limitations": [
            "Coverage is not a quality score; null is not zero.",
            "LOC is not readability.",
        ],
    }


MetricCoverageProjection = project_metric_coverage
__all__ = [
    "COVERAGE_SCHEMA_VERSION",
    "MetricCoverageProjection",
    "project_metric_coverage",
]
