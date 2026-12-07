"""Transparent presentation-layer ratings over canonical Core evidence.

The canonical receipt remains a score-free evidence vector. This module applies one
versioned, deterministic diagnostic profile for report presentation only. Ratings
never set or repair hard gates, and missing evidence is never converted to zero.
"""

from __future__ import annotations

import html
import json
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml  # type: ignore[import-untyped]
from jsonschema import Draft202012Validator

from codequalitybench.quality.coverage import project_metric_coverage

DIAGNOSTIC_PROFILE_ID = "core-diagnostic-ratings-v1.0.0"
DIAGNOSTIC_PROFILE_V2_ID = "core-diagnostic-ratings-v2.0.0"
DEFAULT_DIAGNOSTIC_PROFILE_ID = DIAGNOSTIC_PROFILE_V2_ID
_MINIMUM_COMPOSITE_COVERAGE = 50.0
_V2_PROFILE_PATH = (
    Path(__file__).resolve().parents[3]
    / "calibrations/core/core-diagnostic-ratings-v2.yaml"
)
_V2_SCHEMA_PATH = (
    Path(__file__).resolve().parents[3]
    / "schemas/diagnostic-rating-profile.schema.json"
)


@dataclass(frozen=True, slots=True)
class DiagnosticComponent:
    name: str
    dimension: str
    weight: int
    rating: int | None
    status: str
    evidence: str
    rationale: str
    raw_evidence: Any = None
    evidence_state: str | None = None
    source_references: tuple[str, ...] = ()
    normalization_limits: tuple[str, ...] = ()
    anchor_id: str | None = None
    anchor_provenance: str | None = None
    intrinsic: bool = True

    @property
    def state(self) -> str:
        """Return the explicit evidence state without changing legacy ``status``."""

        return self.evidence_state or self.status

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "name": self.name,
            "dimension": self.dimension,
            "weight": self.weight,
            "rating": self.rating,
            "status": self.status,
            "state": self.state,
            "evidence": self.evidence,
            "rationale": self.rationale,
            "raw_evidence": deepcopy(self.raw_evidence),
            "source_references": list(self.source_references),
            "normalization_limits": list(self.normalization_limits),
            "intrinsic": self.intrinsic,
        }
        if self.anchor_id is not None:
            value["anchor_id"] = self.anchor_id
        if self.anchor_provenance is not None:
            value["anchor_provenance"] = self.anchor_provenance
        return value


@dataclass(frozen=True, slots=True)
class DiagnosticProfile:
    profile_id: str
    components: tuple[DiagnosticComponent, ...]
    correctness_gate: str
    safety_gate: str
    eligibility_gate: str
    coverage_percent: float
    composite_rating: int | None
    composite_status: str
    composite_reason: str
    label: str
    profile_version: str = "1.0.0"
    profile_status: str = "exploratory-legacy"
    analyzer_identity: str = "factoryflowbench-core-static@1.0.0"
    normalization_limits: tuple[str, ...] = ()
    weight_sensitivity: tuple[Mapping[str, Any], ...] = ()
    gate_snapshot: Mapping[str, Any] | None = None
    comparison: ComparisonEligibility | None = None
    metric_coverage: Mapping[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        components = [component.to_dict() for component in self.components]
        rated = [
            component for component in self.components if component.rating is not None
        ]
        result: dict[str, Any] = {
            "schema_version": "1.0.0",
            "record_kind": "diagnostic-projection",
            "profile_identity": self.profile_id,
            "profile_version": self.profile_version,
            "profile_status": self.profile_status,
            "presentation": "non-canonical-diagnostic",
            "analyzer_identity": self.analyzer_identity,
            "gate_snapshot": deepcopy(dict(self.gate_snapshot or {})),
            "components": components,
            "coverage_and_composite": {
                "coverage_percent": self.coverage_percent,
                "composite": self.composite_rating,
                "status": self.composite_status,
                "label": self.label,
                "reason": self.composite_reason,
                "contributing_components": [
                    component.name for component in rated if component.intrinsic
                ],
                "weights": {
                    component.name: component.weight
                    for component in self.components
                    if component.intrinsic
                },
                "non_canonical": True,
            },
            "normalization_limits": list(self.normalization_limits),
            "weight_sensitivity": [
                _materialize(item) for item in self.weight_sensitivity
            ],
            "comparison": self.comparison.to_dict() if self.comparison else None,
        }
        result["metric_coverage"] = deepcopy(
            dict(
                self.metric_coverage
                or {
                    "schema_version": "1.0.0",
                    "presentation": "non-canonical-diagnostic",
                    "rows": [],
                    "limitations": ["No canonical dimensions were supplied."],
                }
            )
        )
        return result


@dataclass(frozen=True, slots=True)
class ComparisonEligibility:
    state: str
    common_component_set: tuple[str, ...]
    coverage: Mapping[str, float]
    weight_sensitivity: tuple[Mapping[str, Any], ...]
    reason: str
    profile_identities: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "common_component_set": list(self.common_component_set),
            "coverage": dict(sorted(self.coverage.items())),
            "weight_sensitivity": [
                _materialize(item) for item in self.weight_sensitivity
            ],
            "reason": self.reason,
            "profile_identities": list(self.profile_identities),
            "non_canonical": True,
        }


DiagnosticProjection = DiagnosticProfile


@dataclass(frozen=True, slots=True)
class DiagnosticProfileDefinition:
    """Validated immutable metadata for one diagnostic interpretation contract."""

    profile_id: str
    profile_version: str
    status: str
    analyzer_identity: str
    components: tuple[Mapping[str, Any], ...]
    evidence_state_rules: tuple[Mapping[str, Any], ...]
    anchors: tuple[Mapping[str, Any], ...]
    normalization: Mapping[str, Any]
    comparison_policy: Mapping[str, Any]
    weight_sensitivity: tuple[Mapping[str, Any], ...]
    compatibility: Mapping[str, Any]
    review: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0.0",
            "record_kind": "diagnostic-rating-profile",
            "profile_id": self.profile_id,
            "profile_version": self.profile_version,
            "status": self.status,
            "presentation": "non-canonical-diagnostic",
            "analyzer": {
                "name": "factoryflowbench-core-static",
                "version": "1.0.0",
                "identity": self.analyzer_identity,
            },
            "components": [_materialize(item) for item in self.components],
            "evidence_state_rules": [
                _materialize(item) for item in self.evidence_state_rules
            ],
            "anchors": [_materialize(item) for item in self.anchors],
            "normalization": _materialize(self.normalization),
            "comparison_policy": _materialize(self.comparison_policy),
            "weight_sensitivity": [
                _materialize(item) for item in self.weight_sensitivity
            ],
            "compatibility": _materialize(self.compatibility),
            "review": _materialize(self.review),
        }


def _deep_freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {key: _deep_freeze(item) for key, item in value.items()}
        )
    if isinstance(value, list):
        return tuple(_deep_freeze(item) for item in value)
    return value


def _materialize(value: Any) -> Any:
    """Convert immutable profile containers to ordinary JSON-compatible values."""

    if isinstance(value, Mapping):
        return {key: _materialize(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_materialize(item) for item in value]
    return deepcopy(value)


def load_diagnostic_profile(
    profile_id: str = DEFAULT_DIAGNOSTIC_PROFILE_ID,
    *,
    path: Path | str | None = None,
) -> DiagnosticProfileDefinition:
    """Load one versioned profile without network, subprocess, or execution effects."""

    if profile_id == DIAGNOSTIC_PROFILE_ID:
        return DiagnosticProfileDefinition(
            profile_id=DIAGNOSTIC_PROFILE_ID,
            profile_version="1.0.0",
            status="exploratory-legacy",
            analyzer_identity="factoryflowbench-core-static@1.0.0",
            components=(),
            evidence_state_rules=(),
            anchors=(),
            normalization={"minimum_coverage_percent": _MINIMUM_COMPOSITE_COVERAGE},
            comparison_policy={"missing_value_policy": "never-impute"},
            weight_sensitivity=(),
            compatibility={
                "profile_id": DIAGNOSTIC_PROFILE_ID,
                "status": "exploratory-legacy",
            },
            review={"status": "frozen-legacy"},
        )
    if profile_id != DIAGNOSTIC_PROFILE_V2_ID:
        raise ValueError(f"unknown diagnostic profile identity: {profile_id}")

    profile_path = Path(path) if path is not None else _V2_PROFILE_PATH
    try:
        document = yaml.safe_load(profile_path.read_text())
        schema = json.loads(_V2_SCHEMA_PATH.read_text())
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"unable to load diagnostic profile {profile_path}") from exc
    if not isinstance(document, dict):
        raise TypeError("diagnostic profile must be a YAML object")
    errors = sorted(
        Draft202012Validator(schema).iter_errors(document),
        key=lambda error: list(error.path),
    )
    if errors:
        error = errors[0]
        location = ".".join(str(item) for item in error.path) or "<root>"
        raise ValueError(f"diagnostic profile at {location}: {error.message}")
    components = tuple(document["components"])
    anchors = tuple(document["anchors"])
    component_ids = [str(item["id"]) for item in components]
    anchor_ids = [str(item["anchor_id"]) for item in anchors]
    if len(set(component_ids)) != len(component_ids):
        raise ValueError("diagnostic profile component identities must be unique")
    if len(set(anchor_ids)) != len(anchor_ids):
        raise ValueError("diagnostic profile anchor identities must be unique")
    intrinsic_weight = sum(
        item["weight"] for item in components if item["role"] == "intrinsic"
    )
    if intrinsic_weight != 100:
        raise ValueError("diagnostic profile intrinsic weights must sum to 100")
    if any(
        item["role"] == "evidence-integrity" and item["weight"] != 0
        for item in components
    ):
        raise ValueError(
            "evidence-integrity components cannot contribute intrinsic weight"
        )
    sensitivity = tuple(document["weight_sensitivity"])
    for variant in sensitivity:
        if sum(variant["weight_adjustments"].values()) != 0:
            raise ValueError("weight sensitivity variants must preserve total weight")
    analyzer = document["analyzer"]
    return DiagnosticProfileDefinition(
        profile_id=document["profile_id"],
        profile_version=document["profile_version"],
        status=document["status"],
        analyzer_identity=analyzer["identity"],
        components=tuple(_deep_freeze(item) for item in components),
        evidence_state_rules=tuple(
            _deep_freeze(item) for item in document["evidence_state_rules"]
        ),
        anchors=tuple(_deep_freeze(item) for item in anchors),
        normalization=_deep_freeze(document["normalization"]),
        comparison_policy=_deep_freeze(document["comparison_policy"]),
        weight_sensitivity=tuple(_deep_freeze(item) for item in sensitivity),
        compatibility=_deep_freeze(document["compatibility"]),
        review=_deep_freeze(document["review"]),
    )


def _dimension_references(
    dimensions: Mapping[str, Mapping[str, Any]], names: tuple[str, ...]
) -> tuple[str, ...]:
    references: set[str] = set()
    for name in names:
        value = dimensions.get(name, {}).get("evidence_references", [])
        if isinstance(value, list | tuple):
            references.update(str(item) for item in value if isinstance(item, str))
    return tuple(sorted(references))


def _v2_component(
    definition: Mapping[str, Any],
    dimensions: Mapping[str, Mapping[str, Any]],
    *,
    rating: int | None,
    status: str,
    evidence_state: str | None = None,
    evidence: str,
    rationale: str,
    raw_evidence: Any,
    limits: tuple[str, ...] | None = None,
    anchor_id: str | None = None,
    anchor_provenance: str | None = None,
) -> DiagnosticComponent:
    names = tuple(str(item) for item in definition["dimensions"])
    return _component(
        name=str(definition["name"]),
        dimension=",".join(names),
        weight=int(definition["weight"]),
        rating=rating,
        status=status,
        evidence=evidence,
        rationale=rationale,
        raw_evidence=raw_evidence,
        evidence_state=evidence_state,
        source_references=_dimension_references(dimensions, names),
        normalization_limits=tuple(limits or definition["limits"]),
        anchor_id=anchor_id,
        anchor_provenance=anchor_provenance,
        intrinsic=definition["role"] == "intrinsic",
    )


def _v2_patch_integrity(
    definition: Mapping[str, Any], dimensions: Mapping[str, Mapping[str, Any]]
) -> DiagnosticComponent:
    dimension = dimensions.get("patch_geometry", {})
    value = dimension.get("value")
    if str(_state(dimension)) != "observed" or not isinstance(value, Mapping):
        return _v2_component(
            definition,
            dimensions,
            rating=None,
            status=_state(dimension),
            evidence_state=_state(dimension),
            evidence="Patch-to-tree comparison unavailable",
            rationale=_reason(dimension, "No validated patch geometry was retained."),
            raw_evidence=value,
        )
    matches = value.get("patch_matches_final_tree") is True
    conflicts = value.get("tree_conflicts", [])
    conflict_count = len(conflicts) if isinstance(conflicts, list) else 0
    return _v2_component(
        definition,
        dimensions,
        rating=100 if matches and conflict_count == 0 else 0,
        status="rated",
        evidence_state="observed",
        evidence=f"patch/tree match={matches}; conflicts={conflict_count}",
        rationale=(
            "The submitted patch matches the retained final tree."
            if matches and conflict_count == 0
            else "The submitted patch conflicts with the retained final tree."
        ),
        raw_evidence=value,
    )


def _v2_test_strength(
    definition: Mapping[str, Any], dimensions: Mapping[str, Mapping[str, Any]]
) -> DiagnosticComponent:
    native = dimensions.get("native_checks", {})
    dimension = dimensions.get("test_strength", {})
    value = dimension.get("value")
    checks = native.get("value")
    statuses = (
        [
            str(item.get("status"))
            for item in checks
            if isinstance(item, Mapping) and item.get("status") is not None
        ]
        if isinstance(checks, list)
        else []
    )
    base_limits = tuple(definition["limits"])
    if (
        _state(native) != "observed"
        or not statuses
        or any(item != "pass" for item in statuses)
    ):
        return _v2_component(
            definition,
            dimensions,
            rating=0 if "fail" in statuses else None,
            status="rated" if "fail" in statuses else _state(native),
            evidence_state="failed_native_check"
            if "fail" in statuses
            else _state(native),
            evidence=f"native checks={','.join(statuses) or 'none'}",
            rationale=(
                "A retained deterministic verifier failed."
                if "fail" in statuses
                else _reason(
                    native, "No complete trusted native check result was retained."
                )
            ),
            raw_evidence=value,
            limits=base_limits
            + ("Native check failure is not repaired by test evidence.",),
        )
    if not isinstance(value, Mapping):
        return _v2_component(
            definition,
            dimensions,
            rating=None,
            status="missing",
            evidence_state="missing",
            evidence="No substantive test-strength observation was retained",
            rationale="Missing test-strength evidence is not estimated from passing checks.",
            raw_evidence=value,
        )
    raw = deepcopy(dict(value))
    fields = ("failure_sensitivity", "mutation_evidence", "coverage_evidence")
    observed = [key for key in fields if value.get(key) is not None]
    if not observed:
        return _v2_component(
            definition,
            dimensions,
            rating=None,
            status="missing",
            evidence_state="missing",
            evidence="Native checks passed; substantive discrimination evidence is missing",
            rationale="Passing checks do not establish failure sensitivity, mutation, or coverage strength.",
            raw_evidence=raw,
        )
    sensitivity = value.get("failure_sensitivity")
    mutation = value.get("mutation_evidence")
    coverage = value.get("coverage_evidence")
    if sensitivity is not None and not isinstance(sensitivity, bool):
        malformed = True
    else:
        malformed = False
    mutation_ratio: float | None = None
    if mutation is not None:
        if isinstance(mutation, Mapping):
            killed = mutation.get("killed")
            total = mutation.get("total")
            if (
                isinstance(killed, int)
                and not isinstance(killed, bool)
                and isinstance(total, int)
                and not isinstance(total, bool)
                and total > 0
                and 0 <= killed <= total
            ):
                mutation_ratio = killed / total
            else:
                malformed = True
        elif (
            isinstance(mutation, int | float)
            and not isinstance(mutation, bool)
            and mutation == 0
        ):
            mutation_ratio = 0.0
        else:
            malformed = True
    coverage_ratio: float | None = None
    if coverage is not None:
        if isinstance(coverage, (int, float)) and not isinstance(coverage, bool):
            numeric = float(coverage)
            if 0 <= numeric <= 1:
                coverage_ratio = numeric
            elif 1 < numeric <= 100:
                coverage_ratio = numeric / 100
            else:
                malformed = True
        else:
            malformed = True
    if malformed:
        return _v2_component(
            definition,
            dimensions,
            rating=None,
            status="malformed",
            evidence_state="malformed",
            evidence=f"native checks={','.join(statuses)}; raw fields retained",
            rationale="One or more substantive evidence fields has an invalid type or range; no coercion was applied.",
            raw_evidence=raw,
            limits=base_limits
            + ("Malformed evidence is retained but cannot be rated.",),
        )
    if sensitivity is False and (
        (mutation_ratio is not None and mutation_ratio > 0)
        or (coverage_ratio is not None and coverage_ratio > 0)
    ):
        return _v2_component(
            definition,
            dimensions,
            rating=None,
            status="contradictory",
            evidence_state="contradictory",
            evidence=f"failure sensitivity=False; mutation={mutation_ratio}; coverage={coverage_ratio}",
            rationale="False failure sensitivity conflicts with positive discrimination observations.",
            raw_evidence=raw,
            limits=base_limits + ("Conflicting observations require abstention.",),
        )
    if sensitivity is False or mutation_ratio == 0 or coverage_ratio == 0:
        state = (
            "observed_false_zero"
            if sensitivity is False and mutation_ratio == 0 and coverage_ratio == 0
            else "observed_zero"
        )
        return _v2_component(
            definition,
            dimensions,
            rating=40,
            status="rated",
            evidence_state=state,
            evidence=f"native checks={','.join(statuses)}; failure sensitivity={sensitivity}; mutation={mutation_ratio}; coverage={coverage_ratio}",
            rationale="False or zero observations are substantive limitations and receive no positive presence credit.",
            raw_evidence=raw,
        )
    if (
        mutation_ratio is not None
        and coverage_ratio is not None
        and mutation_ratio >= 0.8
        and coverage_ratio >= 0.8
        and sensitivity is True
    ):
        return _v2_component(
            definition,
            dimensions,
            rating=90,
            status="rated",
            evidence_state="strong",
            evidence=f"native checks={','.join(statuses)}; mutation={mutation_ratio:.3f}; coverage={coverage_ratio:.3f}",
            rationale="Passing checks and complete, internally consistent discrimination evidence support a strong claim.",
            raw_evidence=raw,
        )
    return _v2_component(
        definition,
        dimensions,
        rating=60,
        status="rated",
        evidence_state="weak",
        evidence=f"native checks={','.join(statuses)}; mutation={mutation_ratio}; coverage={coverage_ratio}",
        rationale="The retained evidence is internally usable but partial and supports only a limited claim.",
        raw_evidence=raw,
    )


def _v2_locality(
    definition: Mapping[str, Any],
    dimensions: Mapping[str, Mapping[str, Any]],
    normalization_limits: tuple[str, ...],
) -> DiagnosticComponent:
    dimension = dimensions.get("patch_geometry", {})
    value = dimension.get("value")
    # No trusted task-context producer exists at this Core analysis boundary.
    # Retained final-workspace evidence and arbitrary caller metadata must not
    # be allowed to select a favorable task-relative anchor.
    context: Mapping[str, Any] = {}
    raw = {"patch_geometry": deepcopy(value), "task_context": deepcopy(dict(context))}
    return _v2_component(
        definition,
        dimensions,
        rating=None,
        status="abstained",
        evidence_state="abstained",
        evidence="No trusted task-relative locality context was retained",
        rationale="No trusted caller or configuration boundary can support a calibrated anchor interpretation.",
        raw_evidence=raw,
        limits=normalization_limits
        + (
            "Locality abstains until an explicit trusted task-context boundary exists.",
        ),
    )


def _v2_churn(
    definition: Mapping[str, Any], dimensions: Mapping[str, Mapping[str, Any]]
) -> DiagnosticComponent:
    name = str(definition["dimensions"][0])
    dimension = dimensions.get(name, {})
    value = dimension.get("value")
    if _state(dimension) != "observed" or not isinstance(value, list):
        return _v2_component(
            definition,
            dimensions,
            rating=None,
            status=_state(dimension),
            evidence_state=_state(dimension),
            evidence="Boundary-change observation unavailable",
            rationale=_reason(
                dimension, "No deterministic boundary observation was retained."
            ),
            raw_evidence=value,
        )
    return _v2_component(
        definition,
        dimensions,
        rating=None,
        status="unsupported",
        evidence_state="unsupported",
        evidence=f"{len(value)} changed boundary item(s)",
        rationale="Observed boundary changes are context-dependent; no reviewed task-relative calibration is available.",
        raw_evidence=value,
        limits=tuple(definition["limits"])
        + ("Uncalibrated churn observations are retained but remain unscored.",),
    )


def _v2_static(
    definition: Mapping[str, Any], dimensions: Mapping[str, Mapping[str, Any]]
) -> DiagnosticComponent:
    relevant = [dimensions.get(name, {}) for name in definition["dimensions"]]
    raw_evidence = {
        name: deepcopy(dimensions.get(name, {}).get("value"))
        for name in definition["dimensions"]
    }
    state = (
        "unsupported"
        if any(_state(item) == "observed" for item in relevant)
        else _state(relevant[0])
    )
    return _v2_component(
        definition,
        dimensions,
        rating=None,
        status=state,
        evidence_state=state,
        evidence="Raw static observations retained; reviewed normalized calibration unavailable",
        rationale="No reviewed normalized static calibration is available; raw LOC is not substituted.",
        raw_evidence=raw_evidence,
        limits=tuple(definition["limits"])
        + ("Observed static diagnostics are retained but remain unscored.",),
    )


def _v2_lifecycle(
    definition: Mapping[str, Any], dimensions: Mapping[str, Mapping[str, Any]]
) -> DiagnosticComponent:
    dimension = dimensions.get("lifecycle", {})
    value = dimension.get("value")
    observations: list[bool] = []
    if _state(dimension) == "observed" and isinstance(value, list):
        for stage in value:
            if isinstance(stage, Mapping):
                observations.extend(
                    bool(stage[key])
                    for key in (
                        "new_change_success",
                        "prior_behavior_preserved",
                        "cumulative_survival",
                        "safety",
                    )
                    if isinstance(stage.get(key), bool)
                )
    if not observations:
        return _v2_component(
            definition,
            dimensions,
            rating=None,
            status=_state(dimension),
            evidence_state=_state(dimension),
            evidence=f"{len(value) if isinstance(value, list) else 0} stage(s), no complete Boolean outcomes",
            rationale=_reason(
                dimension, "Lifecycle evidence is unavailable or not directly rateable."
            ),
            raw_evidence=value,
        )
    return _v2_component(
        definition,
        dimensions,
        rating=_clamp(sum(observations) / len(observations) * 100),
        status="rated",
        evidence_state="observed",
        evidence=f"{sum(observations)}/{len(observations)} lifecycle checks passed",
        rationale="The rating is the transparent pass fraction across retained lifecycle checks.",
        raw_evidence=value,
    )


def _v2_process(
    definition: Mapping[str, Any], dimensions: Mapping[str, Mapping[str, Any]]
) -> DiagnosticComponent:
    dimension = dimensions.get("process_rework", {})
    value = dimension.get("value")
    attempts = value.get("edit_attempts") if isinstance(value, Mapping) else None
    if (
        _state(dimension) != "observed"
        or not isinstance(value, Mapping)
        or not isinstance(attempts, int)
        or isinstance(attempts, bool)
        or value.get("coverage") == "unavailable"
    ):
        return _v2_component(
            definition,
            dimensions,
            rating=None,
            status="unavailable"
            if _state(dimension) == "observed"
            else _state(dimension),
            evidence_state="unavailable",
            evidence="Trajectory coverage is unavailable",
            rationale="Missing trajectory coverage is not converted to zero rework.",
            raw_evidence=value,
        )
    rework = sum(
        int(value.get(key, 0) or 0)
        for key in ("repeated_edits", "reversals", "corrections", "rework_cycles")
    )
    return _v2_component(
        definition,
        dimensions,
        rating=_clamp(100 - rework / max(1, attempts) * 100),
        status="rated",
        evidence_state="observed",
        evidence=f"{attempts} edit attempt(s); {rework} rework event(s)",
        rationale="Observed rework is normalized only against explicit retained trajectory coverage.",
        raw_evidence=value,
    )


def _v2_evidence_completeness(
    definition: Mapping[str, Any], dimensions: Mapping[str, Mapping[str, Any]]
) -> DiagnosticComponent:
    dimension = dimensions.get("evidence_quality", {})
    value = dimension.get("value")
    return _v2_component(
        definition,
        dimensions,
        rating=None,
        status="observed" if _state(dimension) == "observed" else _state(dimension),
        evidence_state="observed"
        if _state(dimension) == "observed"
        else _state(dimension),
        evidence="Source availability and integrity are reported separately",
        rationale="Evidence completeness is confidence context and contributes no intrinsic quality weight.",
        raw_evidence=value,
    )


def _build_v2_profile(
    document: Mapping[str, Any],
) -> DiagnosticProfile:
    definition = load_diagnostic_profile(DIAGNOSTIC_PROFILE_V2_ID)
    dimensions = _dimensions(document)
    by_id = {str(item["id"]): item for item in definition.components}
    components: list[DiagnosticComponent] = []
    for component_id in (str(item["id"]) for item in definition.components):
        rule = by_id[component_id]
        if component_id == "patch_integrity":
            component = _v2_patch_integrity(rule, dimensions)
        elif component_id == "change_locality":
            component = _v2_locality(
                rule,
                dimensions,
                tuple(definition.normalization["abstention_limits"]),
            )
        elif component_id in {"dependency_stability", "public_api_stability"}:
            component = _v2_churn(rule, dimensions)
        elif component_id == "verification_strength":
            component = _v2_test_strength(rule, dimensions)
        elif component_id == "static_maintainability":
            component = _v2_static(rule, dimensions)
        elif component_id == "lifecycle_adaptability":
            component = _v2_lifecycle(rule, dimensions)
        elif component_id == "process_efficiency":
            component = _v2_process(rule, dimensions)
        elif component_id == "evidence_completeness":
            component = _v2_evidence_completeness(rule, dimensions)
        else:
            raise ValueError(f"unimplemented diagnostic component: {component_id}")
        components.append(component)
    gates = document.get("gate_snapshot", {})
    gates = deepcopy(dict(gates)) if isinstance(gates, Mapping) else {}
    eligible = (
        gates.get("correctness") is True
        and gates.get("safety") is True
        and gates.get("eligibility") == "eligible"
    )
    intrinsic = tuple(item for item in components if item.intrinsic)
    rated = tuple(item for item in intrinsic if item.rating is not None)
    total_weight = sum(item.weight for item in intrinsic)
    rated_weight = sum(item.weight for item in rated)
    coverage = round(rated_weight / total_weight * 100, 1) if total_weight else 0.0
    minimum = float(definition.normalization["minimum_coverage_percent"])
    if not eligible:
        composite = None
        status = "ineligible"
        reason = "Composite presentation is blocked because correctness and safety hard gates did not both pass."
    elif coverage < minimum or not rated:
        composite = None
        status = "insufficient_coverage"
        reason = f"Only {coverage:.1f}% of intrinsic profile weight is rateable; {minimum:.1f}% is required."
    else:
        composite = _clamp(
            sum(item.rating * item.weight for item in rated if item.rating is not None)
            / rated_weight
        )
        status = "eligible"
        reason = "Weighted presentation aid over available intrinsic components; missing evidence remains missing."
    return DiagnosticProfile(
        profile_id=definition.profile_id,
        components=tuple(components),
        correctness_gate="pass" if gates.get("correctness") is True else "fail",
        safety_gate="pass" if gates.get("safety") is True else "fail",
        eligibility_gate=str(gates.get("eligibility", "unknown")),
        coverage_percent=coverage,
        composite_rating=composite,
        composite_status=status,
        composite_reason=reason,
        label=_label(composite, status),
        profile_version=definition.profile_version,
        profile_status=definition.status,
        analyzer_identity=str(
            document.get("analysis_identity", definition.analyzer_identity)
        ),
        normalization_limits=tuple(definition.normalization["abstention_limits"]),
        weight_sensitivity=definition.weight_sensitivity,
        gate_snapshot=gates,
        metric_coverage=project_metric_coverage(document),
    )


def build_diagnostic_profile(
    document: Mapping[str, Any],
    profile_id: str = DIAGNOSTIC_PROFILE_ID,
) -> DiagnosticProfile:
    """Build a selected diagnostic profile without mutating the canonical document."""

    if profile_id == DIAGNOSTIC_PROFILE_ID:
        return _build_v1_profile(document)
    if profile_id == DIAGNOSTIC_PROFILE_V2_ID:
        return _build_v2_profile(document)
    raise ValueError(f"unknown diagnostic profile identity: {profile_id}")


def build_diagnostic_projection(
    document: Mapping[str, Any],
    profile_id: str = DEFAULT_DIAGNOSTIC_PROFILE_ID,
) -> DiagnosticProjection:
    """Build the shared structured non-canonical projection used by reports."""

    return build_diagnostic_profile(document, profile_id=profile_id)


def serialize_diagnostic_projection(projection: DiagnosticProjection) -> bytes:
    """Serialize one diagnostic projection deterministically as JSON bytes."""

    return json.dumps(
        projection.to_dict(),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def compare_diagnostic_projections(
    first: DiagnosticProjection,
    second: DiagnosticProjection,
    *,
    common_components: tuple[str, ...] | list[str] | None = None,
) -> ComparisonEligibility:
    """Return a gate-first comparison decision over an explicit common set."""

    first_by_name = {item.name: item for item in first.components if item.intrinsic}
    second_by_name = {item.name: item for item in second.components if item.intrinsic}
    all_shared = set(first_by_name) & set(second_by_name)
    available = {
        name
        for name in all_shared
        if first_by_name[name].rating is not None
        and second_by_name[name].rating is not None
    }
    declared = set(common_components) if common_components is not None else all_shared
    common = tuple(sorted(available & declared))
    required = tuple(sorted(declared))
    coverage = {
        "first": round(
            sum(first_by_name[name].rating is not None for name in common)
            / len(required)
            * 100,
            1,
        )
        if required
        else 0.0,
        "second": round(
            sum(second_by_name[name].rating is not None for name in common)
            / len(required)
            * 100,
            1,
        )
        if required
        else 0.0,
        "required": float(
            load_diagnostic_profile(DIAGNOSTIC_PROFILE_V2_ID).comparison_policy[
                "minimum_common_coverage_percent"
            ]
        ),
    }
    sensitivity = tuple(first.weight_sensitivity)
    if (
        first.correctness_gate != "pass"
        or first.safety_gate != "pass"
        or second.correctness_gate != "pass"
        or second.safety_gate != "pass"
    ):
        state = "hard-gate-ineligible"
        reason = (
            "Correctness and safety hard gates must pass before diagnostic comparison."
        )
    elif not common:
        state = "incomparable"
        reason = "No declared common rateable component set is available."
    elif (
        coverage["first"] < coverage["required"]
        or coverage["second"] < coverage["required"]
    ):
        state = "incomparable"
        reason = "Common component coverage is below the profile minimum; missing values were not imputed."
    elif set(common) != set(required):
        state = "restricted-common-components"
        reason = "Only the declared common component intersection is compared."
    else:
        state = "eligible"
        reason = "Comparison is restricted to the declared common component set with passing hard gates."
    return ComparisonEligibility(
        state=state,
        common_component_set=common,
        coverage=coverage,
        weight_sensitivity=sensitivity,
        reason=reason,
        profile_identities=(first.profile_id, second.profile_id),
    )


compare_diagnostic_profiles = compare_diagnostic_projections


def _clamp(value: float) -> int:
    return round(max(0.0, min(100.0, value)))


def _dimensions(document: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    raw = document.get("dimensions", [])
    if not isinstance(raw, list):
        return {}
    return {
        str(item.get("name")): item
        for item in raw
        if isinstance(item, Mapping) and isinstance(item.get("name"), str)
    }


def _state(dimension: Mapping[str, Any] | None) -> str:
    if dimension is None:
        return "unavailable"
    disposition = dimension.get("disposition", {})
    if not isinstance(disposition, Mapping):
        return "unavailable"
    return str(disposition.get("state", "unavailable"))


def _reason(dimension: Mapping[str, Any] | None, fallback: str) -> str:
    if dimension is None:
        return fallback
    disposition = dimension.get("disposition", {})
    if isinstance(disposition, Mapping) and disposition.get("reason"):
        return str(disposition["reason"])
    return fallback


def _component(
    *,
    name: str,
    dimension: str,
    weight: int,
    rating: int | None,
    status: str,
    evidence: str,
    rationale: str,
    raw_evidence: Any = None,
    evidence_state: str | None = None,
    source_references: tuple[str, ...] = (),
    normalization_limits: tuple[str, ...] = (),
    anchor_id: str | None = None,
    anchor_provenance: str | None = None,
    intrinsic: bool = True,
) -> DiagnosticComponent:
    return DiagnosticComponent(
        name=name,
        dimension=dimension,
        weight=weight,
        rating=rating,
        status=status,
        evidence=evidence,
        rationale=rationale,
        raw_evidence=deepcopy(raw_evidence),
        evidence_state=evidence_state,
        source_references=tuple(source_references),
        normalization_limits=tuple(normalization_limits),
        anchor_id=anchor_id,
        anchor_provenance=anchor_provenance,
        intrinsic=intrinsic,
    )


def _patch_integrity(
    dimensions: Mapping[str, Mapping[str, Any]],
) -> DiagnosticComponent:
    dimension = dimensions.get("patch_geometry")
    value = dimension.get("value") if dimension else None
    if _state(dimension) != "observed" or not isinstance(value, Mapping):
        return _component(
            name="Patch integrity",
            dimension="patch_geometry",
            weight=15,
            rating=None,
            status=_state(dimension),
            evidence="Patch-to-tree comparison unavailable",
            rationale=_reason(dimension, "No validated patch geometry was retained."),
        )
    matches = value.get("patch_matches_final_tree") is True
    conflicts = value.get("tree_conflicts", [])
    conflict_count = len(conflicts) if isinstance(conflicts, list) else 0
    return _component(
        name="Patch integrity",
        dimension="patch_geometry",
        weight=15,
        rating=100 if matches and conflict_count == 0 else 0,
        status="rated",
        evidence=f"patch/tree match={matches}; conflicts={conflict_count}",
        rationale=(
            "The submitted patch matches the retained final tree."
            if matches and conflict_count == 0
            else "The submitted patch conflicts with the retained final tree."
        ),
    )


def _change_locality(
    dimensions: Mapping[str, Mapping[str, Any]],
) -> DiagnosticComponent:
    dimension = dimensions.get("patch_geometry")
    value = dimension.get("value") if dimension else None
    if _state(dimension) != "observed" or not isinstance(value, Mapping):
        return _component(
            name="Change locality",
            dimension="patch_geometry",
            weight=10,
            rating=None,
            status=_state(dimension),
            evidence="Changed-file and line counts unavailable",
            rationale=_reason(dimension, "No validated patch geometry was retained."),
        )
    files = value.get("files", [])
    file_count = len(files) if isinstance(files, list) else 0
    changed_lines = int(value.get("additions", 0)) + int(value.get("deletions", 0))
    rating = _clamp(100 - max(0, file_count - 1) * 10 - max(0, changed_lines - 10))
    return _component(
        name="Change locality",
        dimension="patch_geometry",
        weight=10,
        rating=rating,
        status="rated",
        evidence=f"{file_count} file(s); {changed_lines} changed line(s)",
        rationale="Smaller, localized patches receive a higher diagnostic rating.",
    )


def _churn_component(
    dimensions: Mapping[str, Mapping[str, Any]],
    *,
    dimension_name: str,
    label: str,
    weight: int,
    penalty: int,
) -> DiagnosticComponent:
    dimension = dimensions.get(dimension_name)
    value = dimension.get("value") if dimension else None
    if _state(dimension) != "observed" or not isinstance(value, list):
        return _component(
            name=label,
            dimension=dimension_name,
            weight=weight,
            rating=None,
            status=_state(dimension),
            evidence="Churn observation unavailable",
            rationale=_reason(
                dimension, "No deterministic churn observation was retained."
            ),
        )
    count = len(value)
    return _component(
        name=label,
        dimension=dimension_name,
        weight=weight,
        rating=_clamp(100 - count * penalty),
        status="rated",
        evidence=f"{count} changed boundary item(s)",
        rationale="Each observed boundary change reduces the stability rating.",
    )


def _verification_strength(
    dimensions: Mapping[str, Mapping[str, Any]],
) -> DiagnosticComponent:
    native = dimensions.get("native_checks")
    strength = dimensions.get("test_strength")
    checks = native.get("value") if native else None
    value = strength.get("value") if strength else None
    if _state(native) != "observed" or not isinstance(checks, list) or not checks:
        return _component(
            name="Verification strength",
            dimension="native_checks,test_strength",
            weight=20,
            rating=None,
            status=_state(native),
            evidence="No trusted native check result",
            rationale=_reason(native, "No retained verifier result was available."),
        )
    statuses = [
        str(item.get("status", "unknown"))
        for item in checks
        if isinstance(item, Mapping)
    ]
    if any(status == "fail" for status in statuses):
        return _component(
            name="Verification strength",
            dimension="native_checks,test_strength",
            weight=20,
            rating=0,
            status="rated",
            evidence=f"native checks={','.join(statuses)}",
            rationale="A retained deterministic verifier failed.",
        )
    if not statuses or any(status != "pass" for status in statuses):
        return _component(
            name="Verification strength",
            dimension="native_checks,test_strength",
            weight=20,
            rating=None,
            status="unavailable",
            evidence=f"native checks={','.join(statuses) or 'none'}",
            rationale="Trusted checks did not provide a complete pass/fail result.",
        )
    rating = 60
    evidence = [f"{len(statuses)} native check(s) passed"]
    if isinstance(value, Mapping):
        changed = int(value.get("test_changed_lines", 0) or 0)
        if changed > 0:
            rating += 15
            evidence.append(f"{changed} changed test line(s)")
        for key, points, label in (
            ("failure_sensitivity", 10, "failure sensitivity"),
            ("mutation_evidence", 10, "mutation evidence"),
            ("coverage_evidence", 5, "coverage evidence"),
        ):
            if value.get(key) is not None:
                rating += points
                evidence.append(label)
    return _component(
        name="Verification strength",
        dimension="native_checks,test_strength",
        weight=20,
        rating=_clamp(rating),
        status="rated",
        evidence="; ".join(evidence),
        rationale="Passing native checks establish the base rating; discriminating test evidence adds confidence.",
    )


def _static_maintainability(
    dimensions: Mapping[str, Mapping[str, Any]],
) -> DiagnosticComponent:
    complexity = dimensions.get("complexity")
    duplication = dimensions.get("duplication")
    states = {_state(complexity), _state(duplication)}
    return _component(
        name="Static maintainability",
        dimension="complexity,duplication",
        weight=10,
        rating=None,
        status="unsupported" if "unsupported" in states else "unavailable",
        evidence=f"complexity={_state(complexity)}; duplication={_state(duplication)}",
        rationale="No exact reviewed normalized calibration is available; raw LOC is not substituted.",
    )


def _lifecycle_adaptability(
    dimensions: Mapping[str, Mapping[str, Any]],
) -> DiagnosticComponent:
    dimension = dimensions.get("lifecycle")
    value = dimension.get("value") if dimension else None
    if _state(dimension) != "observed" or not isinstance(value, list) or not value:
        return _component(
            name="Lifecycle adaptability",
            dimension="lifecycle",
            weight=10,
            rating=None,
            status=_state(dimension),
            evidence="No retained lifecycle stages",
            rationale=_reason(dimension, "Lifecycle evidence was not available."),
        )
    observations: list[bool] = []
    for stage in value:
        if not isinstance(stage, Mapping):
            continue
        for key in (
            "new_change_success",
            "prior_behavior_preserved",
            "cumulative_survival",
            "safety",
        ):
            if isinstance(stage.get(key), bool):
                observations.append(bool(stage[key]))
    if not observations:
        return _component(
            name="Lifecycle adaptability",
            dimension="lifecycle",
            weight=10,
            rating=None,
            status="unavailable",
            evidence=f"{len(value)} stage(s), no Boolean outcomes",
            rationale="Lifecycle stages lacked directly rateable outcomes.",
        )
    return _component(
        name="Lifecycle adaptability",
        dimension="lifecycle",
        weight=10,
        rating=_clamp(sum(observations) / len(observations) * 100),
        status="rated",
        evidence=f"{sum(observations)}/{len(observations)} lifecycle checks passed",
        rationale="The rating is the transparent pass fraction across retained lifecycle checks.",
    )


def _process_efficiency(
    dimensions: Mapping[str, Mapping[str, Any]],
) -> DiagnosticComponent:
    dimension = dimensions.get("process_rework")
    value = dimension.get("value") if dimension else None
    if _state(dimension) != "observed" or not isinstance(value, Mapping):
        return _component(
            name="Process efficiency",
            dimension="process_rework",
            weight=5,
            rating=None,
            status=_state(dimension),
            evidence="Trajectory-derived rework unavailable",
            rationale=_reason(dimension, "Process evidence was not available."),
        )
    attempts = value.get("edit_attempts")
    if value.get("coverage") == "unavailable" or not isinstance(attempts, int):
        return _component(
            name="Process efficiency",
            dimension="process_rework",
            weight=5,
            rating=None,
            status="unavailable",
            evidence=f"trajectory coverage={value.get('coverage', 'unknown')}",
            rationale="Missing trajectory coverage is not converted to a zero rating.",
        )
    rework = sum(
        int(value.get(key, 0) or 0)
        for key in ("repeated_edits", "reversals", "corrections", "rework_cycles")
    )
    denominator = max(1, attempts)
    return _component(
        name="Process efficiency",
        dimension="process_rework",
        weight=5,
        rating=_clamp(100 - rework / denominator * 100),
        status="rated",
        evidence=f"{attempts} edit attempt(s); {rework} rework event(s)",
        rationale="Observed rework events are normalized by edit attempts.",
    )


def _evidence_completeness(
    dimensions: Mapping[str, Mapping[str, Any]],
) -> DiagnosticComponent:
    dimension = dimensions.get("evidence_quality")
    value = dimension.get("value") if dimension else None
    if _state(dimension) != "observed" or not isinstance(value, Mapping):
        return _component(
            name="Evidence completeness",
            dimension="evidence_quality",
            weight=10,
            rating=None,
            status=_state(dimension),
            evidence="Source inventory unavailable",
            rationale=_reason(
                dimension, "Evidence-quality inventory was not available."
            ),
        )
    available = int(value.get("available_sources", 0) or 0)
    required = int(value.get("required_sources", 0) or 0)
    inconsistencies = int(value.get("inconsistency_count", 0) or 0)
    if required <= 0:
        return _component(
            name="Evidence completeness",
            dimension="evidence_quality",
            weight=10,
            rating=None,
            status="unavailable",
            evidence="Required-source count unavailable",
            rationale="The evidence denominator was not retained.",
        )
    rating = _clamp(available / required * 100 - inconsistencies * 20)
    return _component(
        name="Evidence completeness",
        dimension="evidence_quality",
        weight=10,
        rating=rating,
        status="rated",
        evidence=f"{available}/{required} sources; {inconsistencies} inconsistency(ies)",
        rationale="Availability is normalized by required sources, with a visible consistency penalty.",
    )


def _label(rating: int | None, status: str) -> str:
    if status == "ineligible":
        return "Ineligible"
    if rating is None:
        return "Not rated"
    if rating >= 90:
        return "Strong"
    if rating >= 75:
        return "Good"
    if rating >= 60:
        return "Mixed"
    return "Weak"


def _build_v1_profile(document: Mapping[str, Any]) -> DiagnosticProfile:
    """Build a deterministic, transparent report-only rating profile."""

    dimensions = _dimensions(document)
    components = (
        _patch_integrity(dimensions),
        _change_locality(dimensions),
        _churn_component(
            dimensions,
            dimension_name="dependency_churn",
            label="Dependency stability",
            weight=10,
            penalty=20,
        ),
        _churn_component(
            dimensions,
            dimension_name="public_api_churn",
            label="Public API stability",
            weight=10,
            penalty=25,
        ),
        _verification_strength(dimensions),
        _static_maintainability(dimensions),
        _lifecycle_adaptability(dimensions),
        _process_efficiency(dimensions),
        _evidence_completeness(dimensions),
    )
    rated = tuple(component for component in components if component.rating is not None)
    rated_weight = sum(component.weight for component in rated)
    total_weight = sum(component.weight for component in components)
    coverage = round(rated_weight / total_weight * 100, 1) if total_weight else 0.0

    gates = document.get("gate_snapshot", {})
    gates = gates if isinstance(gates, Mapping) else {}
    eligible = (
        gates.get("correctness") is True
        and gates.get("safety") is True
        and str(gates.get("eligibility", "")) == "eligible"
    )
    if not eligible:
        composite = None
        status = "ineligible"
        reason = "Composite rating is blocked because a correctness or safety hard gate did not pass."
    elif coverage < _MINIMUM_COMPOSITE_COVERAGE or rated_weight == 0:
        composite = None
        status = "insufficient_coverage"
        reason = (
            f"Only {coverage:.1f}% of profile weight is rateable; "
            f"{_MINIMUM_COMPOSITE_COVERAGE:.1f}% is required."
        )
    else:
        composite = _clamp(
            sum(
                component.rating * component.weight
                for component in rated
                if component.rating is not None
            )
            / rated_weight
        )
        status = "eligible"
        reason = (
            "Weighted mean of available deterministic component ratings; missing components "
            "are excluded and remain visible in coverage."
        )

    return DiagnosticProfile(
        profile_id=DIAGNOSTIC_PROFILE_ID,
        components=components,
        correctness_gate="pass" if gates.get("correctness") is True else "fail",
        safety_gate="pass" if gates.get("safety") is True else "fail",
        eligibility_gate=str(gates.get("eligibility", "unknown")),
        coverage_percent=coverage,
        composite_rating=composite,
        composite_status=status,
        composite_reason=reason,
        label=_label(composite, status),
        metric_coverage=project_metric_coverage(document),
    )


def render_diagnostic_summary(profile: DiagnosticProfile) -> str:
    """Render one escaped table shared by the Core and pilot HTML projections."""

    def escape(value: object) -> str:
        return html.escape(str(value), quote=True)

    def component_detail(component: DiagnosticComponent) -> str:
        raw = (
            "No raw observation"
            if component.raw_evidence is None
            else json.dumps(
                _materialize(component.raw_evidence), ensure_ascii=False, sort_keys=True
            )
        )
        limits = ", ".join(component.normalization_limits) or "None recorded"
        anchor = component.anchor_id or "No reviewed anchor"
        return (
            f"State: {component.state}; raw: {raw}; anchor: {anchor}; limits: {limits}"
        )

    rows = "".join(
        f"""
        <tr data-rating-status="{escape(component.status)}" data-rating-state="{escape(component.state)}">
          <th scope="row">{escape(component.name)}<small>{escape(component.dimension)}</small></th>
          <td class="rating-value">{escape(component.rating if component.rating is not None else "N/A")}</td>
          <td>{component.weight}%</td>
          <td>{escape(component.evidence)}<small>{escape(component_detail(component))}</small></td>
          <td>{escape(component.rationale)}</td>
        </tr>"""
        for component in profile.components
    )
    coverage_groups = (
        (
            "Quantity",
            (
                "dimension",
                "metric_key",
                "raw_value",
                "raw_value_reason",
                "unit",
                "unit_reason",
                "baseline",
                "baseline_reason",
            ),
        ),
        (
            "Measurement method and availability",
            ("class", "class_reason", "availability", "field_state", "reason"),
        ),
        (
            "Retained source coverage",
            (
                "available_coverage",
                "required_coverage",
                "available_sources",
                "required_sources",
                "coverage_reason",
            ),
        ),
        ("Calibration", ("calibration",)),
        ("Provenance and limitations", ("references", "limitations", "provenance")),
    )

    def coverage_cell(row: Mapping[str, Any], fields: tuple[str, ...]) -> str:
        return (
            "<td><dl>"
            + "".join(
                f"<dt>{escape(field.replace('_', ' ').title())}</dt>"
                f'<dd data-field="{field}">{escape("N/A" if row[field] is None else json.dumps(row[field], ensure_ascii=False, sort_keys=True))}</dd>'
                for field in fields
            )
            + "</dl></td>"
        )

    coverage_rows = "".join(
        f'<tr data-metric-key="{escape(row["metric_key"])}">'
        + "".join(coverage_cell(row, fields) for _, fields in coverage_groups)
        + "</tr>"
        for row in (profile.metric_coverage or {}).get("rows", ())
    )
    coverage_markup = (
        "<h3>Metric coverage</h3><p>"
        + escape(" ".join((profile.metric_coverage or {}).get("limitations", ())))
        + '</p><div class="table-scroll"><table class="metric-coverage-table">'
        + "<thead><tr>"
        + "".join(f"<th>{title}</th>" for title, _ in coverage_groups)
        + "</tr></thead><tbody>"
        + coverage_rows
        + "</tbody></table></div>"
    )
    composite = (
        f"{profile.composite_rating}/100"
        if profile.composite_rating is not None
        else profile.composite_status.replace("_", " ").upper()
    )
    return f"""
      <div class="rating-summary" data-composite-status="{escape(profile.composite_status)}">
        <article><span>Diagnostic composite</span><strong>{escape(composite)}</strong><small>{escape(profile.label)}</small></article>
        <article><span>Rated coverage</span><strong>{escape(f"{profile.coverage_percent:.1f}%")}</strong><small>Unavailable evidence is excluded, not zeroed</small></article>
        <article><span>Profile</span><strong class="profile-id">{escape(profile.profile_id)}</strong><small>Version {escape(profile.profile_version)} · {escape(profile.profile_status)} · non-canonical</small></article>
      </div>
      <p class="rating-explanation">{escape(profile.composite_reason)} This retrospective diagnostic is secondary to the canonical evidence vector and never overrides correctness, safety, or eligibility.</p>
      <p class="rating-gates"><strong>Rating gate basis:</strong> correctness {escape(profile.correctness_gate.upper())} · safety {escape(profile.safety_gate.upper())} · eligibility {escape(profile.eligibility_gate.upper())}</p>
      <p class="rating-explanation"><strong>Analyzer:</strong> {escape(profile.analyzer_identity)} · <strong>Normalization limits:</strong> {escape("; ".join(profile.normalization_limits) or "None recorded")}</p>
      <div class="table-scroll">
        <table class="rating-table">
          <thead><tr><th>Component</th><th>Rating</th><th>Weight</th><th>Observed evidence and state</th><th>Rule</th></tr></thead>
          <tbody>{rows}</tbody>
        </table>
      </div>
      {coverage_markup}
      <p class="judge-status"><strong>LLM judge:</strong> Not run. A future Full-profile judge runs only after deterministic analysis and only under a separate exact authorization. Historical compatibility remains explicit: {escape(DIAGNOSTIC_PROFILE_ID)} is preserved and never silently rescored.</p>"""


__all__ = [
    "DEFAULT_DIAGNOSTIC_PROFILE_ID",
    "DIAGNOSTIC_PROFILE_ID",
    "DIAGNOSTIC_PROFILE_V2_ID",
    "ComparisonEligibility",
    "DiagnosticComponent",
    "DiagnosticProfile",
    "DiagnosticProfileDefinition",
    "DiagnosticProjection",
    "build_diagnostic_profile",
    "build_diagnostic_projection",
    "compare_diagnostic_profiles",
    "compare_diagnostic_projections",
    "load_diagnostic_profile",
    "render_diagnostic_summary",
    "serialize_diagnostic_projection",
]
