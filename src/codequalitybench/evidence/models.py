"""Immutable internal values for the runner-neutral evidence contracts.

These records normalize only closed vocabulary and immutable collection shapes.
They perform no filesystem, subprocess, credential, network, storage, runner,
model, agent, or container operation.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any

_IDENTITY_RE = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_GIT_OBJECT_RE = re.compile(r"^[0-9a-f]{40}$")


class EvidenceState(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    REJECTED = "rejected"
    MISSING = "missing"
    UNAVAILABLE = "unavailable"
    INVALID = "invalid"
    CLEANUP_PENDING = "cleanup_pending"


class OperationalStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class VerifierStatus(StrEnum):
    NOT_RUN = "not_run"
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"


class ScoringEligibility(StrEnum):
    ELIGIBLE = "eligible"
    INELIGIBLE = "ineligible"
    UNDETERMINED = "undetermined"


class ObligationKind(StrEnum):
    GIT = "git"
    TRAJECTORY = "trajectory"
    VERIFIER = "verifier"
    BUDGET = "budget"
    RETENTION = "retention"
    REDACTION = "redaction"
    CLEANUP = "cleanup"
    ARTIFACT = "artifact"
    POLICY = "policy"


class UploadState(StrEnum):
    DESCRIPTOR_ONLY = "descriptor_only"
    COMPLETE_VERIFIED = "complete_verified"
    PARTIAL_VERIFIED = "partial_verified"
    FAILED = "failed"


class AvailabilityState(StrEnum):
    AVAILABLE = "available"
    DESCRIPTOR_ONLY = "descriptor_only"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    EXPIRED = "expired"
    CORRUPTED = "corrupted"
    UNKNOWN_WITH_CAUSE = "unknown_with_cause"


class CleanupDisposition(StrEnum):
    DELETED = "deleted"
    DEFERRED = "deferred"
    POLICY_RETAINED = "policy_retained"
    UNAVAILABLE_TARGET = "unavailable_target"
    CLEANUP_FAILED = "cleanup_failed"
    PENDING_CONFIRMATION = "pending_confirmation"


class RedactionDisposition(StrEnum):
    NOT_REQUIRED = "not_required"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    PARTIAL = "partial"


class MissingEvidenceKind(StrEnum):
    NOT_PRODUCED = "not_produced"
    NOT_APPLICABLE = "not_applicable"
    REJECTED = "rejected"
    OVERSIZED = "oversized"
    POLICY_DISALLOWED = "policy_disallowed"
    REDACTED_AWAY = "redacted_away"
    PARTIAL = "partial"
    UPLOAD_FAILED = "upload_failed"
    UNAVAILABLE = "unavailable"
    EXPIRED = "expired"
    CORRUPTED = "corrupted"
    TAMPERED = "tampered"
    CLEANUP_FAILED = "cleanup_failed"
    UNKNOWN_WITH_CAUSE = "unknown_with_cause"


def _identity(value: str, field: str) -> str:
    if _IDENTITY_RE.fullmatch(value) is None:
        raise ValueError(f"{field} must be a kind-qualified SHA-256 identity")
    return value


def _digest(value: str, field: str) -> str:
    if _DIGEST_RE.fullmatch(value) is None:
        raise ValueError(f"{field} must be a lowercase SHA-256 digest")
    return value


def _git_object(value: str, field: str) -> str:
    if _GIT_OBJECT_RE.fullmatch(value) is None:
        raise ValueError(f"{field} must be an exact lowercase Git object id")
    return value


def _nonempty(value: str, field: str) -> str:
    if not value.strip():
        raise ValueError(f"{field} must not be empty")
    return value


def _ids(values: tuple[str, ...], field: str) -> tuple[str, ...]:
    normalized = tuple(values)
    for value in normalized:
        _identity(value, field)
    if len(normalized) != len(set(normalized)):
        raise ValueError(f"{field} must not contain duplicates")
    return normalized


def _mapping(value: Mapping[str, str]) -> Mapping[str, str]:
    return MappingProxyType(dict(value))


def _mappings(
    values: tuple[Mapping[str, str], ...],
) -> tuple[Mapping[str, str], ...]:
    return tuple(_mapping(value) for value in values)


@dataclass(frozen=True, slots=True)
class ResolutionReference:
    resolution_kind: str
    record_id: str

    def __post_init__(self) -> None:
        allowed = {
            "artifact-descriptor",
            "retention-receipt",
            "redaction-receipt",
            "cleanup-receipt",
            "git-evidence-bundle",
            "missing-evidence",
        }
        if self.resolution_kind not in allowed:
            raise ValueError("unknown evidence resolution kind")
        _identity(self.record_id, "record_id")

    def to_dict(self) -> dict[str, str]:
        return {"resolution_kind": self.resolution_kind, "record_id": self.record_id}


@dataclass(frozen=True, slots=True)
class EvidenceObligation:
    obligation_kind: ObligationKind | str
    required: bool
    state: EvidenceState | str
    resolution: ResolutionReference

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "obligation_kind", ObligationKind(self.obligation_kind)
        )
        object.__setattr__(self, "state", EvidenceState(self.state))
        if not isinstance(self.resolution, ResolutionReference):
            raise TypeError("resolution must be a typed ResolutionReference")
        if self.state is EvidenceState.COMPLETE and (
            self.resolution.resolution_kind == "missing-evidence"
        ):
            raise ValueError("missing evidence cannot resolve a complete obligation")

    def to_dict(self) -> dict[str, Any]:
        return {
            "obligation_kind": ObligationKind(self.obligation_kind).value,
            "required": self.required,
            "state": EvidenceState(self.state).value,
            "resolution": self.resolution.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class EvidenceManifest:
    id: str
    bound_identities: Mapping[str, str]
    obligations: tuple[EvidenceObligation, ...]
    operational_status: OperationalStatus | str
    verifier_status: VerifierStatus | str
    scoring_eligibility: ScoringEligibility | str
    evidence_state: EvidenceState | str
    integrity_root: str
    schema_version: str = "1.0.0"
    record_kind: str = "evidence-manifest"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        required = {
            "study_id",
            "cell_id",
            "task_id",
            "task_lifecycle_id",
            "treatment_outcome_id",
            "execution_trajectory_id",
            "runner_result_id",
            "capture_policy_id",
            "schema_id",
        }
        if set(self.bound_identities) != required:
            raise ValueError(
                "bound_identities must contain the closed required identity set"
            )
        for name, value in self.bound_identities.items():
            _identity(value, name)
        object.__setattr__(self, "bound_identities", _mapping(self.bound_identities))
        object.__setattr__(self, "obligations", tuple(self.obligations))
        if not self.obligations:
            raise ValueError("manifest requires at least one evidence obligation")
        object.__setattr__(
            self, "operational_status", OperationalStatus(self.operational_status)
        )
        object.__setattr__(
            self, "verifier_status", VerifierStatus(self.verifier_status)
        )
        object.__setattr__(
            self, "scoring_eligibility", ScoringEligibility(self.scoring_eligibility)
        )
        object.__setattr__(self, "evidence_state", EvidenceState(self.evidence_state))
        _digest(self.integrity_root, "integrity_root")
        if self.evidence_state is EvidenceState.COMPLETE and any(
            item.state is not EvidenceState.COMPLETE
            for item in self.obligations
            if item.required
        ):
            raise ValueError(
                "complete manifest requires every mandatory obligation complete"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "bound_identities": dict(self.bound_identities),
            "obligations": [item.to_dict() for item in self.obligations],
            "operational_status": OperationalStatus(self.operational_status).value,
            "verifier_status": VerifierStatus(self.verifier_status).value,
            "scoring_eligibility": ScoringEligibility(self.scoring_eligibility).value,
            "evidence_state": EvidenceState(self.evidence_state).value,
            "integrity_root": self.integrity_root,
        }


@dataclass(frozen=True, slots=True)
class ArtifactContent:
    sha256: str
    byte_size: int
    media_type: str
    compression: str

    def __post_init__(self) -> None:
        _digest(self.sha256, "sha256")
        if isinstance(self.byte_size, bool) or self.byte_size < 0:
            raise ValueError("byte_size must be a non-negative integer")
        _nonempty(self.media_type, "media_type")
        if self.compression not in {"none", "gzip", "zstd", "zip"}:
            raise ValueError("unknown compression")

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "byte_size": self.byte_size,
            "media_type": self.media_type,
            "compression": self.compression,
        }


@dataclass(frozen=True, slots=True)
class LimitAccounting:
    file_bytes: int
    category_bytes: int
    cell_bytes: int
    study_bytes: int
    file_count: int
    category_count: int
    cell_count: int
    study_count: int

    def __post_init__(self) -> None:
        for name in self.__slots__:
            value = getattr(self, name)
            if isinstance(value, bool) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")

    def to_dict(self) -> dict[str, int]:
        return {name: getattr(self, name) for name in self.__slots__}


@dataclass(frozen=True, slots=True)
class ArtifactDescriptor:
    id: str
    logical_identity: str
    content: ArtifactContent
    category: str
    provenance: Mapping[str, str]
    content_reference: str
    upload_state: UploadState | str
    availability_state: AvailabilityState | str
    retention_receipt_id: str
    limit_accounting: LimitAccounting
    redaction_receipt_id: str | None = None
    deduplicates_content_of: tuple[str, ...] = ()
    schema_version: str = "1.0.0"
    record_kind: str = "artifact-descriptor"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        _nonempty(self.logical_identity, "logical_identity")
        if not isinstance(self.content, ArtifactContent):
            raise TypeError("content must be typed ArtifactContent")
        _nonempty(self.category, "category")
        object.__setattr__(self, "provenance", _mapping(self.provenance))
        _nonempty(self.content_reference, "content_reference")
        object.__setattr__(self, "upload_state", UploadState(self.upload_state))
        object.__setattr__(
            self, "availability_state", AvailabilityState(self.availability_state)
        )
        _identity(self.retention_receipt_id, "retention_receipt_id")
        if self.redaction_receipt_id is not None:
            _identity(self.redaction_receipt_id, "redaction_receipt_id")
        object.__setattr__(
            self,
            "deduplicates_content_of",
            _ids(self.deduplicates_content_of, "deduplicates_content_of"),
        )
        if (
            self.upload_state is UploadState.COMPLETE_VERIFIED
            and self.availability_state is not AvailabilityState.AVAILABLE
        ):
            raise ValueError("complete verified upload must be available")
        if (
            self.upload_state is UploadState.PARTIAL_VERIFIED
            and self.availability_state is not AvailabilityState.PARTIAL
        ):
            raise ValueError("partial verified upload must be partial")
        if (
            self.upload_state is UploadState.DESCRIPTOR_ONLY
            and self.availability_state is not AvailabilityState.DESCRIPTOR_ONLY
        ):
            raise ValueError("descriptor-only artifact must be descriptor-only")

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "logical_identity": self.logical_identity,
            "content": self.content.to_dict(),
            "category": self.category,
            "provenance": dict(self.provenance),
            "content_reference": self.content_reference,
            "upload_state": UploadState(self.upload_state).value,
            "availability_state": AvailabilityState(self.availability_state).value,
            "retention_receipt_id": self.retention_receipt_id,
            "limit_accounting": self.limit_accounting.to_dict(),
        }
        if self.redaction_receipt_id is not None:
            value["redaction_receipt_id"] = self.redaction_receipt_id
        if self.deduplicates_content_of:
            value["deduplicates_content_of"] = list(self.deduplicates_content_of)
        return value


@dataclass(frozen=True, slots=True)
class GitEvidenceBundle:
    id: str
    source_snapshot_id: str
    base_commit: str
    source_final_commit: str
    retained_final_commit: str
    final_tree: str
    sanitized_refs: tuple[Mapping[str, str], ...]
    workspace_state: tuple[Mapping[str, str], ...]
    components: tuple[Mapping[str, str], ...]
    canonical_workspace_identity: str
    reconstruction_receipt_id: str
    workspace_identity_algorithm: str = "ffb-workspace-v1"
    schema_version: str = "1.0.0"
    record_kind: str = "git-evidence-bundle"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        _identity(self.source_snapshot_id, "source_snapshot_id")
        for field in (
            "base_commit",
            "source_final_commit",
            "retained_final_commit",
            "final_tree",
        ):
            _git_object(getattr(self, field), field)
        object.__setattr__(self, "sanitized_refs", _mappings(self.sanitized_refs))
        object.__setattr__(self, "workspace_state", _mappings(self.workspace_state))
        object.__setattr__(self, "components", _mappings(self.components))
        if not self.components:
            raise ValueError("Git evidence requires at least one component")
        _digest(self.canonical_workspace_identity, "canonical_workspace_identity")
        _identity(self.reconstruction_receipt_id, "reconstruction_receipt_id")
        if self.workspace_identity_algorithm != "ffb-workspace-v1":
            raise ValueError("unknown workspace identity algorithm")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "source_snapshot_id": self.source_snapshot_id,
            "base_commit": self.base_commit,
            "source_final_commit": self.source_final_commit,
            "retained_final_commit": self.retained_final_commit,
            "final_tree": self.final_tree,
            "sanitized_refs": [dict(item) for item in self.sanitized_refs],
            "workspace_state": [dict(item) for item in self.workspace_state],
            "components": [dict(item) for item in self.components],
            "canonical_workspace_identity": self.canonical_workspace_identity,
            "workspace_identity_algorithm": self.workspace_identity_algorithm,
            "reconstruction_receipt_id": self.reconstruction_receipt_id,
        }


@dataclass(frozen=True, slots=True)
class RetentionReceipt:
    id: str
    policy_id: str
    retention_class: str
    availability_state: AvailabilityState | str
    deletion_eligible: bool
    legal_hold: bool
    operator_hold: bool
    responsible_boundary: str
    accepted_at: str | Mapping[str, str]
    expires_at: str | Mapping[str, str]
    verification_method: str
    verification_result: str
    observed_at: str
    schema_version: str = "1.0.0"
    record_kind: str = "retention-receipt"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        _identity(self.policy_id, "policy_id")
        _nonempty(self.retention_class, "retention_class")
        object.__setattr__(
            self, "availability_state", AvailabilityState(self.availability_state)
        )
        _nonempty(self.responsible_boundary, "responsible_boundary")
        if isinstance(self.accepted_at, Mapping):
            object.__setattr__(self, "accepted_at", _mapping(self.accepted_at))
        if isinstance(self.expires_at, Mapping):
            object.__setattr__(self, "expires_at", _mapping(self.expires_at))
        if self.verification_method not in {
            "digest_and_size",
            "descriptor_only",
            "availability_probe",
        }:
            raise ValueError("unknown retention verification method")
        if self.verification_result not in {"verified", "failed", "unknown"}:
            raise ValueError("unknown retention verification result")
        _nonempty(self.observed_at, "observed_at")
        if self.availability_state is AvailabilityState.AVAILABLE and (
            self.verification_method != "digest_and_size"
            or self.verification_result != "verified"
        ):
            raise ValueError("available retention requires verified digest and size")

    def to_dict(self) -> dict[str, Any]:
        accepted_at = (
            dict(self.accepted_at)
            if isinstance(self.accepted_at, Mapping)
            else self.accepted_at
        )
        expires_at = (
            dict(self.expires_at)
            if isinstance(self.expires_at, Mapping)
            else self.expires_at
        )
        return {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "policy_id": self.policy_id,
            "retention_class": self.retention_class,
            "availability_state": AvailabilityState(self.availability_state).value,
            "accepted_at": accepted_at,
            "expires_at": expires_at,
            "deletion_eligible": self.deletion_eligible,
            "legal_hold": self.legal_hold,
            "operator_hold": self.operator_hold,
            "responsible_boundary": self.responsible_boundary,
            "last_verification": {
                "observed_at": self.observed_at,
                "method": self.verification_method,
                "result": self.verification_result,
            },
        }


@dataclass(frozen=True, slots=True)
class RedactionReceipt:
    id: str
    detector_id: str
    policy_id: str
    source_digest: str
    output_digest: str | Mapping[str, str]
    finding_categories: tuple[str, ...]
    affected_paths: tuple[str, ...]
    actions: tuple[str, ...]
    review_required: bool
    disposition: RedactionDisposition | str
    schema_version: str = "1.0.0"
    record_kind: str = "redaction-receipt"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        _identity(self.detector_id, "detector_id")
        _identity(self.policy_id, "policy_id")
        _digest(self.source_digest, "source_digest")
        if isinstance(self.output_digest, str):
            _digest(self.output_digest, "output_digest")
        else:
            object.__setattr__(self, "output_digest", _mapping(self.output_digest))
        object.__setattr__(self, "finding_categories", tuple(self.finding_categories))
        object.__setattr__(self, "affected_paths", tuple(self.affected_paths))
        object.__setattr__(self, "actions", tuple(self.actions))
        if not self.actions:
            raise ValueError("redaction receipt requires at least one action")
        object.__setattr__(self, "disposition", RedactionDisposition(self.disposition))

    def to_dict(self) -> dict[str, Any]:
        output_digest = (
            dict(self.output_digest)
            if isinstance(self.output_digest, Mapping)
            else self.output_digest
        )
        return {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "detector_id": self.detector_id,
            "policy_id": self.policy_id,
            "source_digest": self.source_digest,
            "output_digest": output_digest,
            "finding_categories": list(self.finding_categories),
            "affected_paths": list(self.affected_paths),
            "actions": list(self.actions),
            "review_required": self.review_required,
            "disposition": RedactionDisposition(self.disposition).value,
        }


@dataclass(frozen=True, slots=True)
class MissingEvidence:
    id: str
    kind: MissingEvidenceKind | str
    obligation_kind: ObligationKind | str
    reason_code: str
    capture_stage: str
    observed_at: str
    policy_id: str
    provenance: Mapping[str, Any]
    observed_partial_evidence_ids: tuple[str, ...]
    recoverability: str
    schema_version: str = "1.0.0"
    record_kind: str = "missing-evidence"
    completeness_impact: str = "blocks_complete"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        object.__setattr__(self, "kind", MissingEvidenceKind(self.kind))
        object.__setattr__(
            self, "obligation_kind", ObligationKind(self.obligation_kind)
        )
        _nonempty(self.reason_code, "reason_code")
        _nonempty(self.capture_stage, "capture_stage")
        _nonempty(self.observed_at, "observed_at")
        _identity(self.policy_id, "policy_id")
        object.__setattr__(self, "provenance", MappingProxyType(dict(self.provenance)))
        object.__setattr__(
            self,
            "observed_partial_evidence_ids",
            _ids(self.observed_partial_evidence_ids, "observed_partial_evidence_ids"),
        )
        if self.recoverability not in {
            "retry_permitted",
            "operator_review",
            "recapture",
            "retention_action",
            "none",
        }:
            raise ValueError("unknown recoverability")
        if self.completeness_impact != "blocks_complete":
            raise ValueError("missing evidence must block complete state")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "kind": MissingEvidenceKind(self.kind).value,
            "obligation_kind": ObligationKind(self.obligation_kind).value,
            "reason_code": self.reason_code,
            "capture_stage": self.capture_stage,
            "observed_at": self.observed_at,
            "policy_id": self.policy_id,
            "provenance": dict(self.provenance),
            "observed_partial_evidence_ids": list(self.observed_partial_evidence_ids),
            "recoverability": self.recoverability,
            "completeness_impact": self.completeness_impact,
        }


@dataclass(frozen=True, slots=True)
class CleanupReceipt:
    id: str
    target_id: str
    disposition: CleanupDisposition | str
    observed_at: str
    verification_method: str
    reason_code: str
    responsible_boundary: str
    schema_version: str = "1.0.0"
    record_kind: str = "cleanup-receipt"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        _identity(self.target_id, "target_id")
        object.__setattr__(self, "disposition", CleanupDisposition(self.disposition))
        _nonempty(self.observed_at, "observed_at")
        _nonempty(self.verification_method, "verification_method")
        _nonempty(self.reason_code, "reason_code")
        _nonempty(self.responsible_boundary, "responsible_boundary")
        if (
            self.disposition is CleanupDisposition.DELETED
            and self.verification_method != "affirmative_confirmation"
        ):
            raise ValueError("deleted cleanup requires affirmative confirmation")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "target_id": self.target_id,
            "disposition": CleanupDisposition(self.disposition).value,
            "observed_at": self.observed_at,
            "verification_method": self.verification_method,
            "reason_code": self.reason_code,
            "responsible_boundary": self.responsible_boundary,
        }

    @property
    def blocks_evidence_completeness(self) -> bool:
        return self.disposition not in {
            CleanupDisposition.DELETED,
            CleanupDisposition.POLICY_RETAINED,
        }


@dataclass(frozen=True, slots=True)
class ReconstructionReceipt:
    id: str
    git_evidence_bundle_id: str
    input_descriptor_ids: tuple[str, ...]
    base_commit: str
    final_commit: str
    final_tree: str
    workspace_identity: str
    graph_matches: bool
    workspace_matches: bool
    diagnostic_codes: tuple[str, ...]
    schema_version: str = "1.0.0"
    record_kind: str = "reconstruction-receipt"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        _identity(self.git_evidence_bundle_id, "git_evidence_bundle_id")
        object.__setattr__(
            self,
            "input_descriptor_ids",
            _ids(self.input_descriptor_ids, "input_descriptor_ids"),
        )
        for field in ("base_commit", "final_commit", "final_tree"):
            _git_object(getattr(self, field), field)
        _digest(self.workspace_identity, "workspace_identity")
        object.__setattr__(self, "diagnostic_codes", tuple(self.diagnostic_codes))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "git_evidence_bundle_id": self.git_evidence_bundle_id,
            "input_descriptor_ids": list(self.input_descriptor_ids),
            "base_commit": self.base_commit,
            "final_commit": self.final_commit,
            "final_tree": self.final_tree,
            "workspace_identity": self.workspace_identity,
            "graph_matches": self.graph_matches,
            "workspace_matches": self.workspace_matches,
            "diagnostic_codes": list(self.diagnostic_codes),
        }


@dataclass(frozen=True, slots=True)
class RegradeReceipt:
    id: str
    original_manifest_id: str
    verifier_id: str
    input_descriptor_ids: tuple[str, ...]
    output_descriptor_ids: tuple[str, ...]
    missing_evidence_ids: tuple[str, ...]
    derivation_digest: str
    schema_version: str = "1.0.0"
    record_kind: str = "regrade-receipt"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        _identity(self.original_manifest_id, "original_manifest_id")
        _identity(self.verifier_id, "verifier_id")
        object.__setattr__(
            self,
            "input_descriptor_ids",
            _ids(self.input_descriptor_ids, "input_descriptor_ids"),
        )
        object.__setattr__(
            self,
            "output_descriptor_ids",
            _ids(self.output_descriptor_ids, "output_descriptor_ids"),
        )
        object.__setattr__(
            self,
            "missing_evidence_ids",
            _ids(self.missing_evidence_ids, "missing_evidence_ids"),
        )
        _digest(self.derivation_digest, "derivation_digest")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_kind": self.record_kind,
            "id": self.id,
            "original_manifest_id": self.original_manifest_id,
            "verifier_id": self.verifier_id,
            "input_descriptor_ids": list(self.input_descriptor_ids),
            "output_descriptor_ids": list(self.output_descriptor_ids),
            "missing_evidence_ids": list(self.missing_evidence_ids),
            "derivation_digest": self.derivation_digest,
        }


@dataclass(frozen=True, slots=True)
class CapturePolicy:
    id: str
    mandatory_obligations: tuple[ObligationKind | str, ...]
    limits: LimitAccounting
    prohibited_categories: tuple[str, ...]
    schema_version: str = "1.0.0"
    record_kind: str = "capture-policy"

    def __post_init__(self) -> None:
        _identity(self.id, "id")
        normalized = tuple(ObligationKind(item) for item in self.mandatory_obligations)
        if not normalized or len(normalized) != len(set(normalized)):
            raise ValueError("mandatory obligations must be nonempty and unique")
        object.__setattr__(self, "mandatory_obligations", normalized)
        object.__setattr__(
            self, "prohibited_categories", tuple(self.prohibited_categories)
        )


__all__ = (
    "ArtifactContent",
    "ArtifactDescriptor",
    "AvailabilityState",
    "CapturePolicy",
    "CleanupDisposition",
    "CleanupReceipt",
    "EvidenceManifest",
    "EvidenceObligation",
    "EvidenceState",
    "GitEvidenceBundle",
    "LimitAccounting",
    "MissingEvidence",
    "MissingEvidenceKind",
    "ObligationKind",
    "OperationalStatus",
    "ReconstructionReceipt",
    "RedactionDisposition",
    "RedactionReceipt",
    "RegradeReceipt",
    "ResolutionReference",
    "RetentionReceipt",
    "ScoringEligibility",
    "UploadState",
    "VerifierStatus",
)
