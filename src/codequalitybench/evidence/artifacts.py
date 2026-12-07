"""Deterministic exact-byte artifact accounting without storage operations.

The ledger accepts only caller-supplied trusted local bytes. It computes content
identities, enforces the immutable capture limits before charging a candidate,
and constructs storage-neutral descriptors or typed missing-evidence receipts.
It deliberately exposes no upload, download, deletion, provider, or network API.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from codequalitybench.evidence.models import (
    ArtifactContent,
    ArtifactDescriptor,
    AvailabilityState,
    LimitAccounting,
    MissingEvidence,
    MissingEvidenceKind,
    ObligationKind,
    UploadState,
)
from codequalitybench.evidence.policy import EvidenceLimits
from codequalitybench.identity import make_evidence_identity

_POLICY_ID = re.compile(r"^ffb:capture-policy:sha256:[0-9a-f]{64}$")
_CONTENT_REFERENCE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,255}$")
_MEDIA_TYPE = re.compile(
    r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+"
    r"(?:[ ]*;[ ]*[A-Za-z0-9!#$&^_.+-]+=[^;\x00-\x1f\x7f]+)*$"
)
_CATEGORIES = frozenset(
    {
        "git",
        "trajectory",
        "verifier",
        "budget",
        "coverage",
        "binary",
        "media",
        "log",
        "archive",
        "other",
    }
)


@dataclass(frozen=True, slots=True)
class ArtifactAcceptance:
    """Exactly one accepted descriptor or rejected typed receipt."""

    descriptor: ArtifactDescriptor | None = None
    missing_evidence: MissingEvidence | None = None

    def __post_init__(self) -> None:
        if (self.descriptor is None) == (self.missing_evidence is None):
            raise ValueError("artifact decision requires exactly one resolution")

    @property
    def accepted(self) -> bool:
        return self.descriptor is not None


class ArtifactLedger:
    """Finite in-memory policy counters for one cell and study boundary."""

    def __init__(self, *, policy_id: str, limits: EvidenceLimits) -> None:
        if _POLICY_ID.fullmatch(policy_id) is None:
            raise ValueError("policy_id must be an immutable capture-policy identity")
        if not isinstance(limits, EvidenceLimits):
            raise TypeError("limits must be typed EvidenceLimits")
        self._policy_id = policy_id
        self._limits = limits
        self._category_bytes: dict[str, int] = {}
        self._category_counts: dict[str, int] = {}
        self._cell_bytes = 0
        self._cell_count = 0
        self._study_bytes = 0
        self._study_count = 0
        self._content_descriptors: dict[tuple[str, int], list[str]] = {}

    @property
    def policy_id(self) -> str:
        return self._policy_id

    @property
    def category_counts(self) -> dict[str, int]:
        return dict(self._category_counts)

    @property
    def category_bytes(self) -> dict[str, int]:
        return dict(self._category_bytes)

    @property
    def cell_bytes(self) -> int:
        return self._cell_bytes

    @property
    def cell_count(self) -> int:
        return self._cell_count

    @property
    def study_bytes(self) -> int:
        return self._study_bytes

    @property
    def study_count(self) -> int:
        return self._study_count

    def accept(
        self,
        *,
        payload: bytes,
        logical_identity: str,
        category: str,
        media_type: str,
        compression: str,
        content_reference: str,
        provenance: Mapping[str, Any],
        retention_receipt_id: str,
        redaction_receipt_id: str | None = None,
        upload_state: UploadState | str = UploadState.COMPLETE_VERIFIED,
        availability_state: AvailabilityState | str = AvailabilityState.AVAILABLE,
        observed_at: str = "1970-01-01T00:00:00Z",
    ) -> ArtifactAcceptance:
        """Account for exact bytes, rejecting before any over-limit charge."""

        if not isinstance(payload, bytes):
            raise TypeError("payload must be exact bytes")
        if category not in _CATEGORIES:
            raise ValueError("unknown artifact category")
        if _MEDIA_TYPE.fullmatch(media_type) is None:
            raise ValueError("invalid media type")
        if _CONTENT_REFERENCE.fullmatch(content_reference) is None:
            raise ValueError(
                "content_reference must be storage-neutral and credential-free"
            )

        size = len(payload)
        reason = self._limit_failure(category=category, size=size)
        if reason is not None:
            return ArtifactAcceptance(
                missing_evidence=self._oversized_receipt(
                    reason_code=reason,
                    provenance=provenance,
                    observed_at=observed_at,
                )
            )

        category_bytes = self._category_bytes.get(category, 0) + size
        category_count = self._category_counts.get(category, 0) + 1
        cell_bytes = self._cell_bytes + size
        cell_count = self._cell_count + 1
        study_bytes = self._study_bytes + size
        study_count = self._study_count + 1
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        content = ArtifactContent(
            sha256=digest,
            byte_size=size,
            media_type=media_type,
            compression=compression,
        )
        accounting = LimitAccounting(
            file_bytes=size,
            category_bytes=category_bytes,
            cell_bytes=cell_bytes,
            study_bytes=study_bytes,
            file_count=1,
            category_count=category_count,
            cell_count=cell_count,
            study_count=study_count,
        )
        duplicate_ids = tuple(self._content_descriptors.get((digest, size), ()))
        descriptor_body: dict[str, Any] = {
            "schema_version": "1.0.0",
            "record_kind": "artifact-descriptor",
            "logical_identity": logical_identity,
            "content": content.to_dict(),
            "category": category,
            "provenance": dict(provenance),
            "content_reference": content_reference,
            "upload_state": UploadState(upload_state).value,
            "availability_state": AvailabilityState(availability_state).value,
            "retention_receipt_id": retention_receipt_id,
            "limit_accounting": accounting.to_dict(),
        }
        if redaction_receipt_id is not None:
            descriptor_body["redaction_receipt_id"] = redaction_receipt_id
        if duplicate_ids:
            descriptor_body["deduplicates_content_of"] = list(duplicate_ids)
        descriptor = ArtifactDescriptor(
            id=make_evidence_identity("artifact-descriptor", descriptor_body),
            logical_identity=logical_identity,
            content=content,
            category=category,
            provenance=provenance,
            content_reference=content_reference,
            upload_state=upload_state,
            availability_state=availability_state,
            retention_receipt_id=retention_receipt_id,
            limit_accounting=accounting,
            redaction_receipt_id=redaction_receipt_id,
            deduplicates_content_of=duplicate_ids,
        )

        self._category_bytes[category] = category_bytes
        self._category_counts[category] = category_count
        self._cell_bytes = cell_bytes
        self._cell_count = cell_count
        self._study_bytes = study_bytes
        self._study_count = study_count
        self._content_descriptors.setdefault((digest, size), []).append(descriptor.id)
        return ArtifactAcceptance(descriptor=descriptor)

    def _limit_failure(self, *, category: str, size: int) -> str | None:
        checks = (
            (size > self._limits.per_file_bytes, "per-file-byte-limit-exceeded"),
            (
                self._category_bytes.get(category, 0) + size
                > self._limits.per_category_bytes,
                "per-category-byte-limit-exceeded",
            ),
            (
                self._cell_bytes + size > self._limits.per_cell_bytes,
                "per-cell-byte-limit-exceeded",
            ),
            (
                self._study_bytes + size > self._limits.per_study_bytes,
                "per-study-byte-limit-exceeded",
            ),
            (
                self._category_counts.get(category, 0) + 1
                > self._limits.per_category_count,
                "per-category-count-limit-exceeded",
            ),
            (
                self._cell_count + 1 > self._limits.per_cell_count,
                "per-cell-count-limit-exceeded",
            ),
            (
                self._study_count + 1 > self._limits.per_study_count,
                "per-study-count-limit-exceeded",
            ),
        )
        return next((reason for failed, reason in checks if failed), None)

    def _oversized_receipt(
        self,
        *,
        reason_code: str,
        provenance: Mapping[str, Any],
        observed_at: str,
    ) -> MissingEvidence:
        body: dict[str, Any] = {
            "schema_version": "1.0.0",
            "record_kind": "missing-evidence",
            "kind": MissingEvidenceKind.OVERSIZED.value,
            "obligation_kind": ObligationKind.ARTIFACT.value,
            "reason_code": reason_code,
            "capture_stage": "pre_acceptance",
            "observed_at": observed_at,
            "policy_id": self._policy_id,
            "provenance": dict(provenance),
            "observed_partial_evidence_ids": [],
            "recoverability": "operator_review",
            "completeness_impact": "blocks_complete",
        }
        return MissingEvidence(
            id=make_evidence_identity("missing-evidence", body),
            kind=MissingEvidenceKind.OVERSIZED,
            obligation_kind=ObligationKind.ARTIFACT,
            reason_code=reason_code,
            capture_stage="pre_acceptance",
            observed_at=observed_at,
            policy_id=self._policy_id,
            provenance=body["provenance"],
            observed_partial_evidence_ids=(),
            recoverability="operator_review",
        )
