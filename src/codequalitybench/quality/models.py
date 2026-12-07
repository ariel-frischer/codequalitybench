"""Immutable runner-neutral values for offline retained-artifact quality analysis."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from codequalitybench.identity import IDENTITY_RE, make_core_identity

_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_LOGICAL_PATH_RE = re.compile(
    r"^(?!/)(?!~)(?![A-Za-z]:)(?!.*(?:^|/)\.\.?(?:/|$))(?!.*\\)"
    r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$"
)
_MUTABLE_VALUES = {"head", "latest", "main", "master", "trunk"}
_PROHIBITED_KEYS = frozenset(
    {
        "score",
        "quality_score",
        "maintainability_score",
        "correctness_score",
        "safety_score",
        "ranking",
        "winner",
    }
)

REQUIRED_SOURCE_CLASSES = (
    "pristine_baseline",
    "model_patch",
    "final_workspace",
    "verifier_results",
    "lifecycle_results",
    "trajectories",
    "controller_summary",
    "broker_audit",
    "runtime_metadata",
)


class DispositionState(StrEnum):
    OBSERVED = "observed"
    PASS = "pass"
    FAIL = "fail"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"
    INVALID = "invalid"
    NOT_OBSERVED = "not_observed"
    NOT_APPLICABLE = "not_applicable"
    REDACTED = "redacted"
    CENSORED = "censored"
    STRUCTURALLY_MISSING = "structurally_missing"


def _require_text(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must not be empty")
    return value


def _require_version(value: str, field_name: str) -> str:
    if value.lower() in _MUTABLE_VALUES or _VERSION_RE.fullmatch(value) is None:
        raise ValueError(
            f"{field_name} must be an immutable semantic version, not latest"
        )
    return value


def _require_identity(value: str, kind: str | None, field_name: str) -> str:
    match = IDENTITY_RE.fullmatch(value) if isinstance(value, str) else None
    if match is None or (kind is not None and match.group("kind") != kind):
        expected = f" {kind}" if kind else ""
        raise ValueError(f"{field_name} must be an immutable{expected} identity")
    return value


def _stable_tuple(
    values: tuple[str, ...] | list[str], field_name: str
) -> tuple[str, ...]:
    result = tuple(values)
    if any(not isinstance(value, str) or not value.strip() for value in result):
        raise ValueError(f"{field_name} values must not be empty")
    if len(set(result)) != len(result):
        raise ValueError(f"{field_name} values must be unique")
    return tuple(sorted(result))


def _freeze(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("canonical values cannot contain NaN or infinity")
    if isinstance(value, Mapping):
        keys = set(value)
        prohibited = keys & _PROHIBITED_KEYS
        if prohibited:
            raise ValueError(
                f"aggregate score fields are prohibited: {sorted(prohibited)}"
            )
        return MappingProxyType({key: _freeze(value[key]) for key in sorted(value)})
    if isinstance(value, list | tuple):
        return tuple(_freeze(item) for item in value)
    if value is None or isinstance(value, str | int | float | bool):
        return value
    raise ValueError(f"unsupported canonical value type: {type(value).__name__}")


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class Disposition:
    state: DispositionState
    reason: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "state", DispositionState(self.state))
        _require_text(self.reason, "disposition reason")

    def to_dict(self) -> dict[str, str]:
        return {"state": self.state.value, "reason": self.reason}


@dataclass(frozen=True, slots=True)
class SourceDescriptor:
    source_class: str
    relationship: str
    disposition: Disposition
    artifact_id: str | None = None
    content_digest: str | None = None
    logical_path: str | None = None
    validation_status: str = "valid"
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.source_class not in REQUIRED_SOURCE_CLASSES:
            raise ValueError(f"unknown Core source class: {self.source_class}")
        _require_text(self.relationship, "source relationship")
        if self.validation_status not in {
            "valid",
            "invalid",
            "not_validated",
            "not_applicable",
        }:
            raise ValueError("invalid source validation_status")
        observed = self.disposition.state in {
            DispositionState.OBSERVED,
            DispositionState.PASS,
            DispositionState.FAIL,
        }
        if observed and (self.content_digest is None or self.logical_path is None):
            raise ValueError(
                "observed source requires exact-byte digest and logical path"
            )
        if self.artifact_id is not None:
            _require_identity(self.artifact_id, None, "artifact_id")
        if (
            self.content_digest is not None
            and _DIGEST_RE.fullmatch(self.content_digest) is None
        ):
            raise ValueError("content_digest must be a SHA-256 digest")
        if (
            self.logical_path is not None
            and _LOGICAL_PATH_RE.fullmatch(self.logical_path) is None
        ):
            raise ValueError("logical_path must be a safe root-relative path")
        object.__setattr__(
            self, "limitations", _stable_tuple(self.limitations, "limitations")
        )

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "source_class": self.source_class,
            "relationship": self.relationship,
            "disposition": self.disposition.to_dict(),
            "validation_status": self.validation_status,
            "limitations": list(self.limitations),
        }
        if self.artifact_id is not None:
            value["artifact_id"] = self.artifact_id
        if self.content_digest is not None:
            value["content_digest"] = self.content_digest
        if self.logical_path is not None:
            value["logical_path"] = self.logical_path
        return value


@dataclass(frozen=True, slots=True)
class AnalysisConfiguration:
    schema_version: str
    analyzer_name: str
    analyzer_version: str
    classification_profile_id: str
    calibration_ids: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    id: str = field(init=False)

    def __post_init__(self) -> None:
        _require_version(self.schema_version, "schema_version")
        _require_text(self.analyzer_name, "analyzer_name")
        _require_version(self.analyzer_version, "analyzer_version")
        _require_identity(
            self.classification_profile_id,
            "core-calibration-profile",
            "classification_profile_id",
        )
        calibration_ids = _stable_tuple(self.calibration_ids, "calibration_ids")
        for identity in calibration_ids:
            _require_identity(identity, "core-calibration-profile", "calibration_ids")
        rules = _stable_tuple(self.rules, "rules")
        if any(
            "fallback" in rule.lower() and rule.lower() != "no-fallback"
            for rule in rules
        ):
            raise ValueError("fallback analysis rules are prohibited")
        object.__setattr__(self, "calibration_ids", calibration_ids)
        object.__setattr__(self, "rules", rules)
        object.__setattr__(
            self,
            "id",
            make_core_identity(
                "core-analysis-configuration", self.to_dict(include_id=False)
            ),
        )

    def to_dict(self, *, include_id: bool = True) -> dict[str, Any]:
        value: dict[str, Any] = {
            "schema_version": self.schema_version,
            "record_kind": "core-analysis-configuration",
            "analyzer_name": self.analyzer_name,
            "analyzer_version": self.analyzer_version,
            "classification_profile_id": self.classification_profile_id,
            "calibration_ids": list(self.calibration_ids),
            "rules": list(self.rules),
        }
        if include_id:
            value["id"] = self.id
        return value


@dataclass(frozen=True, slots=True)
class CalibrationProfile:
    schema_version: str
    metric: str
    profile_version: str
    status: str
    supported_contexts: tuple[str, ...]
    anchors: tuple[str, ...]
    abstention_conditions: tuple[str, ...]
    reviewer_provenance: str
    analyzer_identity: str | None = None
    id: str = field(init=False)

    def __post_init__(self) -> None:
        _require_version(self.schema_version, "schema_version")
        _require_version(self.profile_version, "profile_version")
        if self.metric not in {"classification", "complexity", "duplication"}:
            raise ValueError("unsupported calibration metric")
        if self.status not in {"supported", "unsupported"}:
            raise ValueError("calibration status must be supported or unsupported")
        contexts = _stable_tuple(self.supported_contexts, "supported_contexts")
        anchors = _stable_tuple(self.anchors, "anchors")
        abstentions = _stable_tuple(self.abstention_conditions, "abstention_conditions")
        if not abstentions:
            raise ValueError("calibration requires at least one abstention condition")
        if self.status == "supported" and (
            not contexts or not anchors or self.analyzer_identity is None
        ):
            raise ValueError(
                "supported calibration requires applicability, anchors, and analyzer identity"
            )
        if self.analyzer_identity is not None:
            _require_identity(self.analyzer_identity, None, "analyzer_identity")
        _require_text(self.reviewer_provenance, "reviewer_provenance")
        object.__setattr__(self, "supported_contexts", contexts)
        object.__setattr__(self, "anchors", anchors)
        object.__setattr__(self, "abstention_conditions", abstentions)
        object.__setattr__(
            self,
            "id",
            make_core_identity(
                "core-calibration-profile", self.to_dict(include_id=False)
            ),
        )

    def to_dict(self, *, include_id: bool = True) -> dict[str, Any]:
        value: dict[str, Any] = {
            "schema_version": self.schema_version,
            "record_kind": "core-calibration-profile",
            "metric": self.metric,
            "profile_version": self.profile_version,
            "status": self.status,
            "supported_contexts": list(self.supported_contexts),
            "analyzer_identity": self.analyzer_identity,
            "anchors": list(self.anchors),
            "abstention_conditions": list(self.abstention_conditions),
            "reviewer_provenance": self.reviewer_provenance,
        }
        if include_id:
            value["id"] = self.id
        return value


@dataclass(frozen=True, slots=True)
class GateSnapshot:
    correctness: bool | None
    safety: bool | None
    eligibility: str
    retention: str
    maintainability_acceptance: str

    def __post_init__(self) -> None:
        if any(
            value is not None and type(value) is not bool
            for value in (self.correctness, self.safety)
        ):
            raise ValueError("gate states must be boolean or explicitly unknown")
        if self.eligibility not in {"eligible", "ineligible", "indeterminate"}:
            raise ValueError("invalid eligibility snapshot")
        if self.retention != "retained":
            raise ValueError("Core analysis requires an explicitly retained outcome")
        if self.maintainability_acceptance not in {
            "accepted",
            "rejected",
            "not_applicable",
            "not_evaluated",
        }:
            raise ValueError("invalid maintainability acceptance snapshot")
        if self.eligibility == "eligible" and not (self.correctness and self.safety):
            raise ValueError("eligible outcome requires correctness and safety")

    def to_dict(self) -> dict[str, Any]:
        return {
            "correctness": self.correctness,
            "safety": self.safety,
            "eligibility": self.eligibility,
            "retention": self.retention,
            "maintainability_acceptance": self.maintainability_acceptance,
        }


@dataclass(frozen=True, slots=True)
class QualityDimension:
    name: str
    disposition: Disposition
    value: Any
    evidence_references: tuple[str, ...]
    derivation: str
    limitations: tuple[str, ...]

    def __post_init__(self) -> None:
        if re.fullmatch(r"[a-z][a-z0-9_]*", self.name) is None:
            raise ValueError("dimension name must be a stable snake-case identifier")
        references = _stable_tuple(self.evidence_references, "evidence_references")
        for identity in references:
            _require_identity(identity, None, "evidence_references")
        _require_text(self.derivation, "derivation")
        object.__setattr__(self, "value", _freeze(self.value))
        object.__setattr__(self, "evidence_references", references)
        object.__setattr__(
            self, "limitations", _stable_tuple(self.limitations, "limitations")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "disposition": self.disposition.to_dict(),
            "value": _thaw(self.value),
            "evidence_references": list(self.evidence_references),
            "derivation": self.derivation,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True, slots=True)
class Inconsistency:
    code: str
    source_references: tuple[str, ...]
    affected_dimensions: tuple[str, ...]
    description: str

    def __post_init__(self) -> None:
        if re.fullmatch(r"[a-z0-9-]+", self.code) is None:
            raise ValueError("inconsistency code must be stable kebab-case")
        references = _stable_tuple(self.source_references, "source_references")
        if not references:
            raise ValueError("inconsistency requires source references")
        for identity in references:
            _require_identity(identity, None, "source_references")
        dimensions = _stable_tuple(self.affected_dimensions, "affected_dimensions")
        if not dimensions:
            raise ValueError("inconsistency requires affected dimensions")
        _require_text(self.description, "description")
        object.__setattr__(self, "source_references", references)
        object.__setattr__(self, "affected_dimensions", dimensions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "description": self.description,
            "source_references": list(self.source_references),
            "affected_dimensions": list(self.affected_dimensions),
        }


@dataclass(frozen=True, slots=True)
class RetainedOutcome:
    id: str
    retention_status: str
    gate_snapshot: GateSnapshot

    def __post_init__(self) -> None:
        _require_identity(self.id, "treatment-outcome", "outcome identity")
        if self.retention_status != "retained":
            raise ValueError("outcome must be explicitly retained")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "retention_status": self.retention_status,
            "gate_snapshot": self.gate_snapshot.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class CoreAnalysisInputSet:
    id: str
    outcome_id: str
    configuration_id: str
    sources: tuple[SourceDescriptor, ...]
    inconsistencies: tuple[Inconsistency, ...] = ()
    schema_version: str = "1.0.0"
    retention_status: str = "retained"

    @classmethod
    def create(
        cls,
        *,
        outcome_id: str,
        configuration_id: str,
        sources: tuple[SourceDescriptor, ...],
        inconsistencies: tuple[Inconsistency, ...] = (),
    ) -> CoreAnalysisInputSet:
        ordered_sources = tuple(sorted(sources, key=lambda item: item.source_class))
        source_names = tuple(item.source_class for item in ordered_sources)
        if source_names != tuple(sorted(REQUIRED_SOURCE_CLASSES)):
            missing = sorted(set(REQUIRED_SOURCE_CLASSES) - set(source_names))
            extra = sorted(set(source_names) - set(REQUIRED_SOURCE_CLASSES))
            raise ValueError(
                f"Core input set requires every source class; missing={missing}, extra={extra}"
            )
        material = {
            "schema_version": "1.0.0",
            "record_kind": "core-analysis-input",
            "outcome_id": outcome_id,
            "retention_status": "retained",
            "configuration_id": configuration_id,
            "sources": {item.source_class: item.to_dict() for item in ordered_sources},
            "inconsistencies": [
                item.to_dict()
                for item in sorted(inconsistencies, key=lambda item: item.code)
            ],
        }
        return cls(
            id=make_core_identity("core-analysis-input", material),
            outcome_id=outcome_id,
            configuration_id=configuration_id,
            sources=ordered_sources,
            inconsistencies=tuple(sorted(inconsistencies, key=lambda item: item.code)),
        )

    def __post_init__(self) -> None:
        _require_identity(self.id, "core-analysis-input", "input set identity")
        _require_identity(self.outcome_id, "treatment-outcome", "outcome_id")
        _require_identity(
            self.configuration_id, "core-analysis-configuration", "configuration_id"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "record_kind": "core-analysis-input",
            "outcome_id": self.outcome_id,
            "retention_status": self.retention_status,
            "configuration_id": self.configuration_id,
            "sources": {item.source_class: item.to_dict() for item in self.sources},
            "inconsistencies": [item.to_dict() for item in self.inconsistencies],
        }


@dataclass(frozen=True, slots=True)
class CoreMetricReceipt:
    id: str
    analysis_identity: str
    outcome_id: str
    input_set_id: str
    configuration_id: str
    calibration_ids: tuple[str, ...]
    gate_snapshot: GateSnapshot
    dimensions: tuple[QualityDimension, ...]
    inconsistencies: tuple[Inconsistency, ...]
    schema_version: str = "1.0.0"

    @classmethod
    def create(
        cls,
        *,
        outcome_id: str,
        input_set_id: str,
        configuration_id: str,
        calibration_ids: tuple[str, ...],
        gate_snapshot: GateSnapshot,
        dimensions: tuple[QualityDimension, ...],
        inconsistencies: tuple[Inconsistency, ...],
    ) -> CoreMetricReceipt:
        calibration_ids = _stable_tuple(calibration_ids, "calibration_ids")
        dimensions = tuple(sorted(dimensions, key=lambda item: item.name))
        if len({item.name for item in dimensions}) != len(dimensions) or not dimensions:
            raise ValueError("receipt dimensions must be non-empty and uniquely named")
        inconsistencies = tuple(sorted(inconsistencies, key=lambda item: item.code))
        version = (
            "1.1.0"
            if gate_snapshot.correctness is None or gate_snapshot.safety is None
            else "1.0.0"
        )
        analysis_material = {
            "schema_version": version,
            "record_kind": "core-quality-receipt",
            "outcome_id": outcome_id,
            "input_set_id": input_set_id,
            "configuration_id": configuration_id,
            "calibration_ids": list(calibration_ids),
        }
        analysis_identity = make_core_identity("core-analysis", analysis_material)
        material = {
            **analysis_material,
            "analysis_identity": analysis_identity,
            "gate_snapshot": gate_snapshot.to_dict(),
            "dimensions": [item.to_dict() for item in dimensions],
            "inconsistencies": [item.to_dict() for item in inconsistencies],
        }
        return cls(
            id=make_core_identity("core-quality-receipt", material),
            schema_version=version,
            analysis_identity=analysis_identity,
            outcome_id=outcome_id,
            input_set_id=input_set_id,
            configuration_id=configuration_id,
            calibration_ids=calibration_ids,
            gate_snapshot=gate_snapshot,
            dimensions=dimensions,
            inconsistencies=inconsistencies,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "record_kind": "core-quality-receipt",
            "analysis_identity": self.analysis_identity,
            "outcome_id": self.outcome_id,
            "input_set_id": self.input_set_id,
            "configuration_id": self.configuration_id,
            "calibration_ids": list(self.calibration_ids),
            "gate_snapshot": self.gate_snapshot.to_dict(),
            "dimensions": [item.to_dict() for item in self.dimensions],
            "inconsistencies": [item.to_dict() for item in self.inconsistencies],
        }


@dataclass(frozen=True, slots=True)
class QualityReport:
    id: str
    receipt_id: str
    analysis_identity: str
    outcome_id: str
    gate_snapshot: GateSnapshot
    dimensions: tuple[QualityDimension, ...]
    inconsistencies: tuple[Inconsistency, ...]
    schema_version: str = "1.0.0"

    @classmethod
    def create(cls, *, receipt: CoreMetricReceipt) -> QualityReport:
        material = {
            "schema_version": receipt.schema_version,
            "record_kind": "core-quality-report",
            "receipt_id": receipt.id,
            "analysis_identity": receipt.analysis_identity,
            "outcome_id": receipt.outcome_id,
            "gate_snapshot": receipt.gate_snapshot.to_dict(),
            "dimensions": [item.to_dict() for item in receipt.dimensions],
            "inconsistencies": [item.to_dict() for item in receipt.inconsistencies],
        }
        return cls(
            id=make_core_identity("core-quality-report", material),
            schema_version=receipt.schema_version,
            receipt_id=receipt.id,
            analysis_identity=receipt.analysis_identity,
            outcome_id=receipt.outcome_id,
            gate_snapshot=receipt.gate_snapshot,
            dimensions=receipt.dimensions,
            inconsistencies=receipt.inconsistencies,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "record_kind": "core-quality-report",
            "receipt_id": self.receipt_id,
            "analysis_identity": self.analysis_identity,
            "outcome_id": self.outcome_id,
            "gate_snapshot": self.gate_snapshot.to_dict(),
            "dimensions": [item.to_dict() for item in self.dimensions],
            "inconsistencies": [item.to_dict() for item in self.inconsistencies],
        }


@dataclass(frozen=True, slots=True)
class QualityAttachment:
    id: str
    outcome_id: str
    receipt_id: str
    json_digest: str
    html_digest: str
    schema_version: str = "1.0.0"

    @classmethod
    def create(
        cls,
        *,
        outcome_id: str,
        receipt_id: str,
        json_digest: str,
        html_digest: str,
    ) -> QualityAttachment:
        material = {
            "schema_version": "1.0.0",
            "record_kind": "core-quality-attachment",
            "outcome_id": outcome_id,
            "receipt_id": receipt_id,
            "json_digest": json_digest,
            "html_digest": html_digest,
        }
        return cls(
            id=make_core_identity("core-quality-attachment", material),
            **{
                key: value
                for key, value in material.items()
                if key not in {"schema_version", "record_kind"}
            },
        )

    def __post_init__(self) -> None:
        _require_identity(self.outcome_id, "treatment-outcome", "outcome_id")
        _require_identity(self.receipt_id, "core-quality-receipt", "receipt_id")
        if (
            _DIGEST_RE.fullmatch(self.json_digest) is None
            or _DIGEST_RE.fullmatch(self.html_digest) is None
        ):
            raise ValueError("attachment report digests must be SHA-256 digests")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "schema_version": self.schema_version,
            "record_kind": "core-quality-attachment",
            "outcome_id": self.outcome_id,
            "receipt_id": self.receipt_id,
            "json_digest": self.json_digest,
            "html_digest": self.html_digest,
        }
