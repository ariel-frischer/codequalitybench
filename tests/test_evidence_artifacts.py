from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from codequalitybench.evidence.artifacts import ArtifactLedger
from codequalitybench.evidence.models import (
    AvailabilityState,
    CleanupDisposition,
    CleanupReceipt,
    RetentionReceipt,
)
from codequalitybench.evidence.policy import EvidenceLimits
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"
POLICY_ID = "ffb:capture-policy:sha256:" + "1" * 64
RETENTION_ID = "ffb:retention-receipt:sha256:" + "2" * 64


def _limits(*, per_file_bytes: int = 4, per_category_count: int = 2) -> EvidenceLimits:
    return EvidenceLimits(
        per_file_bytes=per_file_bytes,
        per_category_bytes=8,
        per_cell_bytes=12,
        per_study_bytes=16,
        per_category_count=per_category_count,
        per_cell_count=3,
        per_study_count=4,
    )


def _accept(ledger: ArtifactLedger, payload: bytes, logical_identity: str):
    return ledger.accept(
        payload=payload,
        logical_identity=logical_identity,
        category="log",
        media_type="text/plain",
        compression="none",
        content_reference=f"sha256/{logical_identity.replace('/', '-')}",
        provenance={
            "producer_kind": "capture",
            "producer_id": "trusted-local-capture-v1",
        },
        retention_receipt_id=RETENTION_ID,
    )


def test_exact_bytes_at_limits_are_accepted_and_first_excess_is_receipted() -> None:
    ledger = ArtifactLedger(policy_id=POLICY_ID, limits=_limits())

    accepted = _accept(ledger, b"1234", "logs/first.txt")
    assert accepted.accepted is True
    assert accepted.descriptor is not None
    assert accepted.descriptor.content.byte_size == 4
    assert (
        accepted.descriptor.content.sha256
        == "sha256:" + hashlib.sha256(b"1234").hexdigest()
    )
    assert accepted.descriptor.limit_accounting.file_bytes == 4

    rejected = _accept(ledger, b"12345", "logs/oversized.txt")
    assert rejected.accepted is False
    assert rejected.descriptor is None
    assert rejected.missing_evidence is not None
    assert rejected.missing_evidence.kind.value == "oversized"
    assert rejected.missing_evidence.reason_code == "per-file-byte-limit-exceeded"
    assert ledger.study_bytes == 4
    assert ledger.study_count == 1


def test_count_limit_rejects_before_acceptance_without_charging_candidate() -> None:
    ledger = ArtifactLedger(policy_id=POLICY_ID, limits=_limits(per_category_count=1))
    assert _accept(ledger, b"a", "logs/first.txt").accepted

    rejected = _accept(ledger, b"b", "logs/second.txt")
    assert not rejected.accepted
    assert rejected.missing_evidence is not None
    assert rejected.missing_evidence.reason_code == "per-category-count-limit-exceeded"
    assert ledger.category_counts == {"log": 1}
    assert ledger.study_count == 1


def test_duplicate_bytes_keep_distinct_logical_provenance_and_limit_charges() -> None:
    ledger = ArtifactLedger(policy_id=POLICY_ID, limits=_limits())
    first = _accept(ledger, b"same", "logs/first.txt").descriptor
    second = _accept(ledger, b"same", "logs/second.txt").descriptor
    assert first is not None and second is not None

    assert first.content == second.content
    assert first.id != second.id
    assert second.deduplicates_content_of == (first.id,)
    assert first.logical_identity != second.logical_identity
    assert ledger.study_bytes == 8
    assert ledger.study_count == 2


def test_descriptor_lifecycle_states_are_consistent_and_vendor_neutral() -> None:
    ledger = ArtifactLedger(policy_id=POLICY_ID, limits=_limits())
    descriptor = _accept(ledger, b"safe", "logs/safe.txt").descriptor
    assert descriptor is not None
    value = descriptor.to_dict()
    validate_schema_instance(SCHEMAS, "artifact-descriptor.schema.json", value)
    assert "bucket" not in value
    assert "provider" not in value
    assert "credential" not in value

    invalid = {**value, "availability_state": "unavailable"}
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "artifact-descriptor.schema.json", invalid)

    with pytest.raises(ValueError, match="complete verified upload"):
        replace(descriptor, availability_state=AvailabilityState.UNAVAILABLE)


@pytest.mark.parametrize(
    ("upload_state", "availability_state"),
    [
        ("complete_verified", "available"),
        ("partial_verified", "partial"),
        ("descriptor_only", "descriptor_only"),
        ("failed", "unavailable"),
        ("failed", "expired"),
    ],
)
def test_upload_and_availability_states_remain_independent_and_closed(
    upload_state: str, availability_state: str
) -> None:
    ledger = ArtifactLedger(policy_id=POLICY_ID, limits=_limits())
    result = ledger.accept(
        payload=b"safe",
        logical_identity="logs/state.txt",
        category="log",
        media_type="text/plain",
        compression="none",
        content_reference="sha256/state",
        provenance={"producer_kind": "capture", "producer_id": "local-v1"},
        retention_receipt_id=RETENTION_ID,
        upload_state=upload_state,
        availability_state=availability_state,
    )
    assert result.descriptor is not None
    validate_schema_instance(
        SCHEMAS, "artifact-descriptor.schema.json", result.descriptor.to_dict()
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("upload_state", "uploaded"),
        ("availability_state", "maybe"),
        ("category", "provider-log"),
        ("content_reference", "https://storage.invalid/private"),
    ],
)
def test_artifact_descriptor_rejects_unknown_or_provider_specific_values(
    field: str, value: str
) -> None:
    ledger = ArtifactLedger(policy_id=POLICY_ID, limits=_limits())
    descriptor = _accept(ledger, b"safe", "logs/safe.txt").descriptor
    assert descriptor is not None
    invalid = descriptor.to_dict()
    invalid[field] = value
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "artifact-descriptor.schema.json", invalid)


def test_retention_requires_affirmative_availability_verification() -> None:
    receipt = RetentionReceipt(
        id=RETENTION_ID,
        policy_id=POLICY_ID,
        retention_class="policy_retained",
        availability_state="available",
        deletion_eligible=False,
        legal_hold=False,
        operator_hold=False,
        responsible_boundary="evidence-custodian",
        accepted_at="2026-08-29T22:00:00Z",
        expires_at={"kind": "not_applicable", "reason_code": "policy-retained"},
        verification_method="digest_and_size",
        verification_result="verified",
        observed_at="2026-08-29T22:00:00Z",
    )
    validate_schema_instance(
        SCHEMAS, "retention-receipt.schema.json", receipt.to_dict()
    )

    with pytest.raises(ValueError, match="available retention"):
        replace(receipt, verification_result="unknown")


def test_cleanup_success_requires_target_matching_affirmative_confirmation() -> None:
    target = "ffb:artifact-descriptor:sha256:" + "3" * 64
    deleted = CleanupReceipt(
        id="ffb:cleanup-receipt:sha256:" + "4" * 64,
        target_id=target,
        disposition=CleanupDisposition.DELETED,
        observed_at="2026-08-29T22:00:00Z",
        verification_method="affirmative_confirmation",
        reason_code="target-deletion-confirmed",
        responsible_boundary="evidence-custodian",
    )
    validate_schema_instance(SCHEMAS, "cleanup-receipt.schema.json", deleted.to_dict())

    with pytest.raises(ValueError, match="affirmative confirmation"):
        CleanupReceipt(
            id="ffb:cleanup-receipt:sha256:" + "5" * 64,
            target_id=target,
            disposition="deleted",
            observed_at="2026-08-29T22:00:00Z",
            verification_method="none",
            reason_code="missing-response",
            responsible_boundary="evidence-custodian",
        )


@pytest.mark.parametrize(
    ("disposition", "blocks_complete"),
    [
        ("deleted", False),
        ("policy_retained", False),
        ("deferred", True),
        ("unavailable_target", True),
        ("cleanup_failed", True),
        ("pending_confirmation", True),
    ],
)
def test_cleanup_dispositions_remain_distinct(
    disposition: str, blocks_complete: bool
) -> None:
    receipt = CleanupReceipt(
        id="ffb:cleanup-receipt:sha256:" + "6" * 64,
        target_id="ffb:artifact-descriptor:sha256:" + "7" * 64,
        disposition=disposition,
        observed_at="2026-08-29T22:00:00Z",
        verification_method=(
            "affirmative_confirmation"
            if disposition == "deleted"
            else "policy_decision"
        ),
        reason_code=f"cleanup-{disposition}",
        responsible_boundary="evidence-custodian",
    )
    assert receipt.blocks_evidence_completeness is blocks_complete
    validate_schema_instance(SCHEMAS, "cleanup-receipt.schema.json", receipt.to_dict())
