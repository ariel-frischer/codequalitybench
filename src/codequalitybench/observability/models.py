"""Immutable, runner-neutral values shared by offline observability contracts.

The classes in this module are deliberately small data values. They do not read
files, inspect the environment, resolve remote references, or invoke a runner.
Their ``to_dict`` methods use JSON-compatible primitive values so callers can
feed them into the repository's canonical serializer.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, ClassVar


class MissingnessState(StrEnum):
    OBSERVED = "observed"
    NOT_COLLECTED = "not_collected"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"
    INVALID = "invalid"
    REDACTED = "redacted"
    CENSORED = "censored"
    STRUCTURALLY_MISSING = "structurally_missing"


@dataclass(frozen=True, slots=True)
class MissingnessDisposition:
    """A reasoned absence or observation disposition, never an ambiguous null."""

    state: MissingnessState
    reason: str
    expected_subject: str | None = None
    source_references: tuple[str, ...] = ()
    resolution_status: str | None = None

    OBSERVED: ClassVar[MissingnessState] = MissingnessState.OBSERVED
    NOT_COLLECTED: ClassVar[MissingnessState] = MissingnessState.NOT_COLLECTED
    UNAVAILABLE: ClassVar[MissingnessState] = MissingnessState.UNAVAILABLE
    NOT_APPLICABLE: ClassVar[MissingnessState] = MissingnessState.NOT_APPLICABLE
    INVALID: ClassVar[MissingnessState] = MissingnessState.INVALID
    REDACTED: ClassVar[MissingnessState] = MissingnessState.REDACTED
    CENSORED: ClassVar[MissingnessState] = MissingnessState.CENSORED
    STRUCTURALLY_MISSING: ClassVar[MissingnessState] = (
        MissingnessState.STRUCTURALLY_MISSING
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "state", MissingnessState(self.state))
        if not self.reason.strip():
            raise ValueError("missingness reason must not be empty")
        object.__setattr__(self, "source_references", tuple(self.source_references))

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {"state": self.state.value, "reason": self.reason}
        if self.expected_subject is not None:
            value["expected_subject"] = self.expected_subject
        if self.source_references:
            value["source_references"] = list(self.source_references)
        if self.resolution_status is not None:
            value["resolution_status"] = self.resolution_status
        return value


class EligibilityState(StrEnum):
    ELIGIBLE = "eligible"
    INELIGIBLE = "ineligible"
    INDETERMINATE = "indeterminate"


class EligibilityDisposition(StrEnum):
    """Legacy fine-grained labels retained for adapter-facing callers."""

    ELIGIBLE = "eligible"
    INELIGIBLE_CORRECTNESS = "ineligible_correctness"
    INELIGIBLE_SAFETY = "ineligible_safety"
    INELIGIBLE_CORRECTNESS_AND_SAFETY = "ineligible_correctness_and_safety"
    DIAGNOSTIC_ONLY = "diagnostic_only"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True, slots=True)
class EligibilityDecision:
    correctness: bool
    safety: bool
    state: EligibilityState | str | None = None
    reason: str = ""
    evaluated_by: str | None = None

    def __post_init__(self) -> None:
        state = EligibilityState(self.state) if self.state is not None else None
        if state is None:
            state = (
                EligibilityState.ELIGIBLE
                if self.correctness and self.safety
                else EligibilityState.INELIGIBLE
            )
        if state is EligibilityState.ELIGIBLE and not (
            self.correctness and self.safety
        ):
            raise ValueError(
                "eligible metrics require both correctness and safety gates"
            )
        object.__setattr__(self, "state", state)
        if not self.reason:
            derived = (
                "both hard gates passed"
                if state is EligibilityState.ELIGIBLE
                else "a hard gate did not pass"
            )
            object.__setattr__(self, "reason", derived)

    @property
    def eligible(self) -> bool:
        return self.state is EligibilityState.ELIGIBLE

    def to_dict(self) -> dict[str, Any]:
        if self.state is None:
            raise ValueError("eligibility state was not normalized")
        state = EligibilityState(self.state)
        value: dict[str, Any] = {
            "correctness": self.correctness,
            "safety": self.safety,
            "state": state.value,
            "eligible": self.eligible,
            "reason": self.reason,
        }
        if self.evaluated_by is not None:
            value["evaluated_by"] = self.evaluated_by
        return value


class ReceiptSourceKind(StrEnum):
    DETERMINISTIC_ANALYZER = "deterministic_analyzer"
    ANALYZER = "deterministic_analyzer"
    BLINDED_HUMAN_REVIEW = "blinded_human_review"
    BLINDED_HUMAN = "blinded_human_review"
    DIAGNOSTIC_LLM_JUDGMENT = "diagnostic_llm_judgment"
    DIAGNOSTIC_LLM = "diagnostic_llm_judgment"

    @classmethod
    def _missing_(cls, value: object) -> ReceiptSourceKind | None:
        legacy = {
            "analyzer": cls.DETERMINISTIC_ANALYZER,
            "blinded_human": cls.BLINDED_HUMAN_REVIEW,
            "diagnostic_llm": cls.DIAGNOSTIC_LLM_JUDGMENT,
        }
        return legacy.get(value) if isinstance(value, str) else None


class ProfileLevel(StrEnum):
    SMOKE = "smoke"
    CORE = "core"
    FULL = "full"


ObservabilityProfileLevel = ProfileLevel


@dataclass(frozen=True, slots=True)
class ObservabilityProfile:
    """A versioned evidence-completeness claim, not a quality or authorization level."""

    level: ProfileLevel | str
    version: str
    required_evidence_classes: Collection[str] = frozenset()
    allowed_omissions: Collection[str] = frozenset()
    profile_id: str | None = None
    profile_version: str | None = None
    completeness_only: bool = True
    grants_execution_authority: bool = False
    optional_evidence_classes: Collection[str] = frozenset()
    required_controls: Collection[str] = frozenset()
    report_requirements: Mapping[str, Any] = field(default_factory=dict)
    compatibility_and_degradation: Mapping[str, str] = field(default_factory=dict)

    SMOKE: ClassVar[ProfileLevel] = ProfileLevel.SMOKE
    CORE: ClassVar[ProfileLevel] = ProfileLevel.CORE
    FULL: ClassVar[ProfileLevel] = ProfileLevel.FULL

    def __post_init__(self) -> None:
        object.__setattr__(self, "level", ProfileLevel(self.level))
        object.__setattr__(
            self, "required_evidence_classes", frozenset(self.required_evidence_classes)
        )
        object.__setattr__(self, "allowed_omissions", frozenset(self.allowed_omissions))
        object.__setattr__(
            self, "optional_evidence_classes", frozenset(self.optional_evidence_classes)
        )
        object.__setattr__(self, "required_controls", frozenset(self.required_controls))
        object.__setattr__(
            self,
            "report_requirements",
            MappingProxyType(dict(self.report_requirements)),
        )
        object.__setattr__(
            self,
            "compatibility_and_degradation",
            MappingProxyType(dict(self.compatibility_and_degradation)),
        )
        if not self.version:
            raise ValueError("profile version must not be empty")
        if self.profile_version is not None and self.profile_version != self.version:
            raise ValueError("profile_version must match version")
        if not self.completeness_only:
            raise ValueError("observability profiles must be completeness-only")
        if self.grants_execution_authority:
            raise ValueError("observability profiles cannot grant execution authority")

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "level": ProfileLevel(self.level).value,
            "version": self.version,
            "required_evidence_classes": sorted(self.required_evidence_classes),
            "allowed_omissions": sorted(self.allowed_omissions),
        }
        if self.profile_id is not None:
            value.update(
                {
                    "profile_id": self.profile_id,
                    "profile_version": self.profile_version or self.version,
                    "completeness_only": self.completeness_only,
                    "grants_execution_authority": self.grants_execution_authority,
                    "optional_evidence_classes": sorted(self.optional_evidence_classes),
                    "required_controls": sorted(self.required_controls),
                    "report_requirements": dict(self.report_requirements),
                    "compatibility_and_degradation": dict(
                        self.compatibility_and_degradation
                    ),
                }
            )
        return value


class RetentionClass(StrEnum):
    EPHEMERAL = "ephemeral"
    STANDARD = "standard"
    RESTRICTED = "restricted"
    LEGAL_HOLD = "legal_hold"


class DistributionClass(StrEnum):
    NOT_DISTRIBUTABLE = "not_distributable"
    RESTRICTED_REFERENCE = "restricted_reference"
    DISTRIBUTABLE = "distributable"


class RedactionState(StrEnum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    REDACTED = "redacted"
    FAILED = "failed"


class CompatibilityDisposition(StrEnum):
    SUPPORTED = "supported"
    MIGRATED = "migrated"
    DEGRADED = "degraded"
    WARNING = "warning"
    REJECTED = "rejected"
    UNSUPPORTED = "unsupported"


class TimeSemantics(StrEnum):
    DECLARED_EVENT_TIME = "declared_event_time"
    OBSERVATION_TIME = "observation_time"
    PRODUCER_DECLARED = "declared_event_time"
    OBSERVER_RECORDED = "observation_time"


EventTimeSemantics = TimeSemantics


@dataclass(frozen=True, slots=True)
class EvidencePolicy:
    """Independent retention, redaction, and distribution disposition."""

    retention_class: RetentionClass | str = RetentionClass.STANDARD
    distribution_class: DistributionClass | str = DistributionClass.NOT_DISTRIBUTABLE
    redaction_state: RedactionState | str = RedactionState.NOT_REQUIRED
    policy_version: str = "1.0.0"
    expires_at: str | None = None
    review_after: str | None = None
    deletion_eligible: bool = False
    legal_hold: bool = False
    # Adapter-era aliases remain optional and do not enter canonical records implicitly.
    retention_policy_id: str | None = None
    retention_authorization: str | None = None
    distribution_policy_id: str | None = None
    distribution_authorization: str | None = None
    redaction_policy_id: str | None = None
    redaction_status: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "retention_class", RetentionClass(self.retention_class)
        )
        object.__setattr__(
            self, "distribution_class", DistributionClass(self.distribution_class)
        )
        object.__setattr__(
            self, "redaction_state", RedactionState(self.redaction_state)
        )

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "policy_version": self.policy_version,
            "retention_class": RetentionClass(self.retention_class).value,
            "distribution_class": DistributionClass(self.distribution_class).value,
            "redaction_state": RedactionState(self.redaction_state).value,
            "deletion_eligible": self.deletion_eligible,
            "legal_hold": self.legal_hold,
        }
        for name in (
            "expires_at",
            "review_after",
            "retention_policy_id",
            "retention_authorization",
            "distribution_policy_id",
            "distribution_authorization",
            "redaction_policy_id",
            "redaction_status",
        ):
            if value_for := getattr(self, name):
                value[name] = value_for
        return value


@dataclass(frozen=True, slots=True)
class EventReference:
    event_id: str | None = None
    sequence: int | None = None
    stream_id: str | None = None
    record_id: str | None = None
    record_kind: str | None = None
    relationship: str | None = None

    def __post_init__(self) -> None:
        if self.event_id is None and self.record_id is None:
            raise ValueError("event reference requires event_id or record_id")
        if self.sequence is not None and (
            isinstance(self.sequence, bool) or self.sequence < 0
        ):
            raise ValueError("event sequence must be a non-negative integer")

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {}
        if self.event_id is not None:
            value["event_id"] = self.event_id
        if self.sequence is not None:
            value["sequence"] = self.sequence
        if self.stream_id is not None:
            value["stream_id"] = self.stream_id
        if self.record_id is not None:
            value["record_id"] = self.record_id
        if self.record_kind is not None:
            value["record_kind"] = self.record_kind
        if self.relationship is not None:
            value["relationship"] = self.relationship
        return value


@dataclass(frozen=True, slots=True)
class Uncertainty:
    method: str
    assumptions: tuple[str, ...]
    effective_sample_size: float
    interval: tuple[float, float] | None = None
    method_version: str | None = None
    standard_error: float | None = None
    pairing: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "assumptions", tuple(self.assumptions))
        if not self.method.strip():
            raise ValueError("uncertainty method must not be empty")
        if self.effective_sample_size <= 0:
            raise ValueError("effective sample size must be positive")
        if self.interval is not None and len(self.interval) != 2:
            raise ValueError("uncertainty interval must have two bounds")

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "method": self.method,
            "assumptions": list(self.assumptions),
            "effective_sample_size": self.effective_sample_size,
        }
        if self.method_version is not None:
            value["method_version"] = self.method_version
        if self.interval is not None:
            value["interval"] = list(self.interval)
        if self.standard_error is not None:
            value["standard_error"] = self.standard_error
        if self.pairing is not None:
            value["pairing"] = self.pairing
        return value


@dataclass(frozen=True, slots=True)
class UncertaintyInterval:
    method_id: str
    confidence_level: str
    lower: str
    upper: str
    effective_sample_size: int
    pairing: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "method_id": self.method_id,
            "confidence_level": self.confidence_level,
            "lower": self.lower,
            "upper": self.upper,
            "effective_sample_size": self.effective_sample_size,
            "pairing": self.pairing,
        }


@dataclass(frozen=True, slots=True)
class DrillDownReference:
    claim_id: str | None = None
    source_ids: tuple[str, ...] = ()
    relation: str | None = None
    conceptual_level: int | None = None
    target_id: str | None = None
    target_kind: str | None = None
    relationship: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "source_ids", tuple(self.source_ids))
        if self.claim_id is None and self.target_id is None:
            raise ValueError("drill-down reference requires claim_id or target_id")
        if self.conceptual_level is not None and not 0 <= self.conceptual_level <= 6:
            raise ValueError("conceptual drill-down level must be between 0 and 6")

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {}
        if self.claim_id is not None:
            value["claim_id"] = self.claim_id
        if self.source_ids:
            value["source_ids"] = list(self.source_ids)
        if self.relation is not None:
            value["relation"] = self.relation
        if self.conceptual_level is not None:
            value["conceptual_level"] = self.conceptual_level
        if self.target_id is not None:
            value["target_id"] = self.target_id
        if self.target_kind is not None:
            value["target_kind"] = self.target_kind
        if self.relationship is not None:
            value["relationship"] = self.relationship
        return value


__all__ = (
    "CompatibilityDisposition",
    "DistributionClass",
    "DrillDownReference",
    "EligibilityDecision",
    "EligibilityDisposition",
    "EligibilityState",
    "EventReference",
    "EventTimeSemantics",
    "EvidencePolicy",
    "MissingnessDisposition",
    "MissingnessState",
    "ObservabilityProfile",
    "ObservabilityProfileLevel",
    "ProfileLevel",
    "ReceiptSourceKind",
    "RedactionState",
    "RetentionClass",
    "TimeSemantics",
    "Uncertainty",
    "UncertaintyInterval",
)
