"""Canonical manifest identity and relationship-closure validation.

All operations are deterministic over immutable mappings. Diagnostics disclose
only stable codes and logical locations, never artifact bytes or secret values.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from enum import StrEnum
from typing import Any

from codequalitybench.evidence.models import (
    EvidenceObligation,
    ObligationKind,
    ResolutionReference,
)
from codequalitybench.evidence.policy import require_consistent_evidence_state
from codequalitybench.identity import make_evidence_identity, verify_evidence_identity


class IntegrityDiagnosticCode(StrEnum):
    MISSING_REFERENCE = "FFB-EVIDENCE-MISSING-REFERENCE"
    KIND_MISMATCH = "FFB-EVIDENCE-KIND-MISMATCH"
    INVALID_RECORD_IDENTITY = "FFB-EVIDENCE-INVALID-RECORD-IDENTITY"
    INTEGRITY_ROOT_MISMATCH = "FFB-EVIDENCE-INTEGRITY-ROOT-MISMATCH"
    MANIFEST_IDENTITY_MISMATCH = "FFB-EVIDENCE-MANIFEST-IDENTITY-MISMATCH"
    INCONSISTENT_STATE = "FFB-EVIDENCE-INCONSISTENT-STATE"
    DUPLICATE_OBLIGATION = "FFB-EVIDENCE-DUPLICATE-OBLIGATION"
    MISSING_PAYLOAD = "FFB-EVIDENCE-MISSING-PAYLOAD"
    CONTENT_SIZE_MISMATCH = "FFB-EVIDENCE-CONTENT-SIZE-MISMATCH"
    CONTENT_DIGEST_MISMATCH = "FFB-EVIDENCE-CONTENT-DIGEST-MISMATCH"
    RELATIONSHIP_MISMATCH = "FFB-EVIDENCE-RELATIONSHIP-MISMATCH"


class IntegrityError(ValueError):
    """Non-echoing failure for an immutable evidence relationship."""

    def __init__(self, code: IntegrityDiagnosticCode, location: str) -> None:
        self.code = code
        self.location = location
        super().__init__(f"{code.value} at {location}")


def _canonical_bytes(value: Mapping[str, Any]) -> bytes:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as exc:
        raise IntegrityError(
            IntegrityDiagnosticCode.INVALID_RECORD_IDENTITY, "canonical-json"
        ) from exc
    return encoded.encode("utf-8")


def _typed_obligations(manifest: Mapping[str, Any]) -> tuple[EvidenceObligation, ...]:
    raw = manifest.get("obligations")
    if not isinstance(raw, list) or not raw:
        raise IntegrityError(IntegrityDiagnosticCode.INCONSISTENT_STATE, "obligations")
    typed: list[EvidenceObligation] = []
    kinds: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise IntegrityError(
                IntegrityDiagnosticCode.INCONSISTENT_STATE,
                f"obligations.{index}",
            )
        try:
            resolution_value = item["resolution"]
            if not isinstance(resolution_value, Mapping):
                raise TypeError
            resolution = ResolutionReference(
                resolution_kind=str(resolution_value["resolution_kind"]),
                record_id=str(resolution_value["record_id"]),
            )
            obligation = EvidenceObligation(
                obligation_kind=str(item["obligation_kind"]),
                required=item["required"],
                state=str(item["state"]),
                resolution=resolution,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise IntegrityError(
                IntegrityDiagnosticCode.INCONSISTENT_STATE,
                f"obligations.{index}",
            ) from exc
        kind = ObligationKind(obligation.obligation_kind).value
        if kind in kinds:
            raise IntegrityError(
                IntegrityDiagnosticCode.DUPLICATE_OBLIGATION,
                f"obligations.{index}.obligation_kind",
            )
        kinds.add(kind)
        typed.append(obligation)
    try:
        require_consistent_evidence_state(typed, str(manifest["evidence_state"]))
    except (KeyError, ValueError) as exc:
        raise IntegrityError(
            IntegrityDiagnosticCode.INCONSISTENT_STATE, "evidence_state"
        ) from exc
    return tuple(typed)


def _referenced_records(
    obligations: tuple[EvidenceObligation, ...],
    records: Mapping[str, Mapping[str, Any]],
) -> tuple[Mapping[str, Any], ...]:
    referenced: list[Mapping[str, Any]] = []
    for index, obligation in enumerate(obligations):
        record_id = obligation.resolution.record_id
        record = records.get(record_id)
        if record is None:
            raise IntegrityError(
                IntegrityDiagnosticCode.MISSING_REFERENCE,
                f"obligations.{index}.resolution",
            )
        if record.get("id") != record_id:
            raise IntegrityError(
                IntegrityDiagnosticCode.INVALID_RECORD_IDENTITY,
                f"records.{index}.id",
            )
        expected_kind = obligation.resolution.resolution_kind
        if record.get("record_kind") != expected_kind:
            raise IntegrityError(
                IntegrityDiagnosticCode.KIND_MISMATCH,
                f"records.{index}.record_kind",
            )
        if not verify_evidence_identity(record, expected_kind=expected_kind):
            raise IntegrityError(
                IntegrityDiagnosticCode.INVALID_RECORD_IDENTITY,
                f"records.{index}.id",
            )
        referenced.append(record)
    return tuple(referenced)


def compute_integrity_root(
    manifest: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]]
) -> str:
    """Hash the complete manifest body and every resolved immutable record."""

    obligations = _typed_obligations(manifest)
    referenced = _referenced_records(obligations, records)
    manifest_body = {
        key: value
        for key, value in manifest.items()
        if key not in {"id", "integrity_root"}
    }
    closure = {
        "manifest": manifest_body,
        "records": sorted(
            (dict(record) for record in referenced), key=lambda item: item["id"]
        ),
    }
    return f"sha256:{hashlib.sha256(_canonical_bytes(closure)).hexdigest()}"


def finalize_manifest(
    manifest_body: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """Create integrity root then canonical manifest identity from an immutable body."""

    value = deepcopy(dict(manifest_body))
    value.pop("id", None)
    value.pop("integrity_root", None)
    if value.get("record_kind") != "evidence-manifest":
        raise IntegrityError(IntegrityDiagnosticCode.KIND_MISMATCH, "record_kind")
    value["integrity_root"] = compute_integrity_root(value, records)
    value["id"] = make_evidence_identity("evidence-manifest", value)
    return value


def validate_manifest_integrity(
    manifest: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]]
) -> None:
    """Validate identity, relationship kinds, state closure, and exact root."""

    if not verify_evidence_identity(manifest, expected_kind="evidence-manifest"):
        raise IntegrityError(IntegrityDiagnosticCode.MANIFEST_IDENTITY_MISMATCH, "id")
    expected_root = compute_integrity_root(manifest, records)
    if manifest.get("integrity_root") != expected_root:
        raise IntegrityError(
            IntegrityDiagnosticCode.INTEGRITY_ROOT_MISMATCH, "integrity_root"
        )


def validate_artifact_payload(descriptor: Mapping[str, Any], payload: bytes) -> None:
    """Verify exact payload size and SHA-256 without exposing candidate bytes."""

    if descriptor.get("record_kind") != "artifact-descriptor":
        raise IntegrityError(IntegrityDiagnosticCode.KIND_MISMATCH, "descriptor")
    if not isinstance(payload, bytes):
        raise IntegrityError(
            IntegrityDiagnosticCode.CONTENT_SIZE_MISMATCH, "descriptor.content"
        )
    content = descriptor.get("content")
    if not isinstance(content, Mapping):
        raise IntegrityError(
            IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH, "descriptor.content"
        )
    expected_size = content.get("byte_size")
    if (
        isinstance(expected_size, bool)
        or not isinstance(expected_size, int)
        or expected_size < 0
        or len(payload) != expected_size
    ):
        raise IntegrityError(
            IntegrityDiagnosticCode.CONTENT_SIZE_MISMATCH,
            "descriptor.content.byte_size",
        )
    expected_digest = content.get("sha256")
    observed_digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    if expected_digest != observed_digest:
        raise IntegrityError(
            IntegrityDiagnosticCode.CONTENT_DIGEST_MISMATCH,
            "descriptor.content.sha256",
        )


def _require_record(
    records: Mapping[str, Mapping[str, Any]],
    record_id: object,
    *,
    expected_kind: str,
    location: str,
) -> Mapping[str, Any]:
    if not isinstance(record_id, str):
        raise IntegrityError(IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH, location)
    record = records.get(record_id)
    if record is None:
        raise IntegrityError(IntegrityDiagnosticCode.MISSING_REFERENCE, location)
    if record.get("id") != record_id:
        raise IntegrityError(
            IntegrityDiagnosticCode.INVALID_RECORD_IDENTITY, f"{location}.id"
        )
    if record.get("record_kind") != expected_kind:
        raise IntegrityError(
            IntegrityDiagnosticCode.KIND_MISMATCH, f"{location}.record_kind"
        )
    if not verify_evidence_identity(record, expected_kind=expected_kind):
        raise IntegrityError(
            IntegrityDiagnosticCode.INVALID_RECORD_IDENTITY, f"{location}.id"
        )
    return record


def _validate_redaction_receipt(record: Mapping[str, Any], location: str) -> None:
    actions = record.get("actions")
    disposition = record.get("disposition")
    source_digest = record.get("source_digest")
    output_digest = record.get("output_digest")
    if not isinstance(actions, list):
        raise IntegrityError(IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH, location)
    if "redact" in actions and (
        not isinstance(output_digest, str) or output_digest == source_digest
    ):
        raise IntegrityError(
            IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
            f"{location}.output_digest",
        )
    if disposition == "rejected" and (
        not isinstance(output_digest, Mapping)
        or output_digest.get("reason_code") != "rejected"
    ):
        raise IntegrityError(
            IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
            f"{location}.output_digest",
        )


def _validate_terminal_resolution(
    obligation: EvidenceObligation,
    record: Mapping[str, Any],
    location: str,
) -> None:
    if str(obligation.state) != "complete":
        return
    kind = record.get("record_kind")
    if kind == "artifact-descriptor" and (
        record.get("upload_state") != "complete_verified"
        or record.get("availability_state") != "available"
    ):
        raise IntegrityError(IntegrityDiagnosticCode.INCONSISTENT_STATE, location)
    if kind == "retention-receipt" and record.get("availability_state") != "available":
        raise IntegrityError(IntegrityDiagnosticCode.INCONSISTENT_STATE, location)
    if kind == "redaction-receipt" and record.get("disposition") in {
        "rejected",
        "partial",
    }:
        raise IntegrityError(IntegrityDiagnosticCode.INCONSISTENT_STATE, location)
    if kind == "cleanup-receipt" and record.get("disposition") in {
        "cleanup_failed",
        "pending_confirmation",
        "unavailable_target",
    }:
        raise IntegrityError(IntegrityDiagnosticCode.INCONSISTENT_STATE, location)
    if kind == "missing-evidence":
        raise IntegrityError(IntegrityDiagnosticCode.INCONSISTENT_STATE, location)


def validate_evidence_graph(
    manifest: Mapping[str, Any],
    records: Mapping[str, Mapping[str, Any]],
    *,
    payloads: Mapping[str, bytes] | None = None,
) -> None:
    """Validate manifest closure, exact bytes, and every transitive evidence link.

    The input mappings are treated as immutable. Traversal follows only closed canonical
    relationship fields and emits stable locations rather than record contents.
    """

    validate_manifest_integrity(manifest, records)
    payload_by_descriptor = payloads or {}
    obligations = _typed_obligations(manifest)
    pending: list[tuple[str, str, str]] = []
    for index, obligation in enumerate(obligations):
        pending.append(
            (
                obligation.resolution.record_id,
                obligation.resolution.resolution_kind,
                f"obligations.{index}.resolution",
            )
        )

    visited: set[str] = set()
    while pending:
        record_id, expected_kind, location = pending.pop()
        record = _require_record(
            records,
            record_id,
            expected_kind=expected_kind,
            location=location,
        )
        for obligation in obligations:
            if obligation.resolution.record_id == record_id:
                _validate_terminal_resolution(obligation, record, location)
        if record_id in visited:
            continue
        visited.add(record_id)

        if expected_kind == "artifact-descriptor":
            upload_state = record.get("upload_state")
            payload = payload_by_descriptor.get(record_id)
            if upload_state == "complete_verified" and payload is None:
                raise IntegrityError(
                    IntegrityDiagnosticCode.MISSING_PAYLOAD, f"{location}.payload"
                )
            if payload is not None:
                validate_artifact_payload(record, payload)
            pending.append(
                (
                    str(record.get("retention_receipt_id", "")),
                    "retention-receipt",
                    f"{location}.retention_receipt_id",
                )
            )
            redaction_id = record.get("redaction_receipt_id")
            if redaction_id is not None:
                redaction = _require_record(
                    records,
                    redaction_id,
                    expected_kind="redaction-receipt",
                    location=f"{location}.redaction_receipt_id",
                )
                output_digest = redaction.get("output_digest")
                content = record.get("content")
                if (
                    not isinstance(content, Mapping)
                    or not isinstance(output_digest, str)
                    or content.get("sha256") != output_digest
                ):
                    raise IntegrityError(
                        IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
                        f"{location}.redaction_receipt_id",
                    )
                pending.append(
                    (
                        str(redaction_id),
                        "redaction-receipt",
                        f"{location}.redaction_receipt_id",
                    )
                )
            deduplicates = record.get("deduplicates_content_of", [])
            if not isinstance(deduplicates, list):
                raise IntegrityError(
                    IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
                    f"{location}.deduplicates_content_of",
                )
            for index, duplicate_id in enumerate(deduplicates):
                duplicate = _require_record(
                    records,
                    duplicate_id,
                    expected_kind="artifact-descriptor",
                    location=f"{location}.deduplicates_content_of.{index}",
                )
                if duplicate.get("content") != record.get("content"):
                    raise IntegrityError(
                        IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
                        f"{location}.deduplicates_content_of.{index}",
                    )

        elif expected_kind == "redaction-receipt":
            _validate_redaction_receipt(record, location)

        elif expected_kind == "retention-receipt":
            if record.get("availability_state") == "available":
                verification = record.get("last_verification")
                if not isinstance(verification, Mapping) or (
                    verification.get("method") != "digest_and_size"
                    or verification.get("result") != "verified"
                ):
                    raise IntegrityError(
                        IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
                        f"{location}.last_verification",
                    )

        elif expected_kind == "git-evidence-bundle":
            components = record.get("components")
            if not isinstance(components, list):
                raise IntegrityError(
                    IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
                    f"{location}.components",
                )
            for index, component in enumerate(components):
                if not isinstance(component, Mapping):
                    raise IntegrityError(
                        IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
                        f"{location}.components.{index}",
                    )
                pending.append(
                    (
                        str(component.get("descriptor_id", "")),
                        "artifact-descriptor",
                        f"{location}.components.{index}.descriptor_id",
                    )
                )
            pending.append(
                (
                    str(record.get("reconstruction_receipt_id", "")),
                    "reconstruction-receipt",
                    f"{location}.reconstruction_receipt_id",
                )
            )

        elif expected_kind == "reconstruction-receipt":
            if (
                record.get("graph_matches") is not True
                or record.get("workspace_matches") is not True
            ):
                raise IntegrityError(
                    IntegrityDiagnosticCode.INCONSISTENT_STATE, location
                )
            descriptor_ids = record.get("input_descriptor_ids")
            if not isinstance(descriptor_ids, list):
                raise IntegrityError(
                    IntegrityDiagnosticCode.RELATIONSHIP_MISMATCH,
                    f"{location}.input_descriptor_ids",
                )
            for index, descriptor_id in enumerate(descriptor_ids):
                pending.append(
                    (
                        str(descriptor_id),
                        "artifact-descriptor",
                        f"{location}.input_descriptor_ids.{index}",
                    )
                )

        elif expected_kind == "cleanup-receipt":
            target_id = record.get("target_id")
            if isinstance(target_id, str) and target_id.startswith(
                "ffb:artifact-descriptor:"
            ):
                pending.append(
                    (
                        target_id,
                        "artifact-descriptor",
                        f"{location}.target_id",
                    )
                )
