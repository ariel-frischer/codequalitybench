from __future__ import annotations

import hashlib
from copy import deepcopy
from typing import Any

import pytest

from codequalitybench.evidence.compatibility import (
    EvidenceCompatibilityError,
    map_historical_artifact,
    map_pilot_result,
)
from codequalitybench.evidence.integrity import finalize_manifest
from codequalitybench.evidence.regrade import (
    build_regrade_receipt,
    project_regrade_inputs,
)
from codequalitybench.identity import (
    make_evidence_identity,
    make_observability_identity,
)
from codequalitybench.validation.schema_contracts import validate_schema_instance

POLICY_ID = "ffb:capture-policy:sha256:" + "7" * 64
RETENTION_ID = "ffb:retention-receipt:sha256:" + "8" * 64
BOUND_IDENTITIES = {
    "study_id": "ffb:study:sha256:" + "1" * 64,
    "cell_id": "ffb:cell:sha256:" + "2" * 64,
    "task_id": "ffb:task:sha256:" + "3" * 64,
    "task_lifecycle_id": "ffb:task-lifecycle:sha256:" + "4" * 64,
    "treatment_outcome_id": "ffb:treatment-outcome:sha256:" + "5" * 64,
    "execution_trajectory_id": "ffb:execution-trajectory:sha256:" + "6" * 64,
    "runner_result_id": "ffb:runner-result:sha256:" + "9" * 64,
    "capture_policy_id": POLICY_ID,
    "schema_id": "ffb:schema:sha256:" + "a" * 64,
}
LIMIT_ACCOUNTING = {
    "file_bytes": 14,
    "category_bytes": 14,
    "cell_bytes": 14,
    "study_bytes": 14,
    "file_count": 1,
    "category_count": 1,
    "cell_count": 1,
    "study_count": 1,
}


def _identified(kind: str, body: dict[str, Any]) -> dict[str, Any]:
    value = deepcopy(body)
    value["id"] = make_evidence_identity(kind, value)
    return value


def _historical_artifact() -> dict[str, Any]:
    body = {
        "schema_version": "1.0.0",
        "record_kind": "evidence-artifact",
        "study_id": BOUND_IDENTITIES["study_id"],
        "artifact_checksum": "sha256:" + "b" * 64,
        "byte_size": 14,
        "media_type": "application/json",
        "producing_event_id": "ffb:raw-event:sha256:" + "c" * 64,
        "provenance": [
            {
                "record_id": "ffb:raw-event:sha256:" + "c" * 64,
                "record_kind": "raw-event",
                "relationship": "produced_by",
            }
        ],
        "logical_path": "evidence/output.json",
        "policy": {
            "distribution": "restricted",
            "legal_hold": False,
            "redaction": "not_required",
            "retention": "standard",
        },
    }
    body["id"] = make_observability_identity("evidence-artifact", body)
    return body


def _retention() -> dict[str, Any]:
    return _identified(
        "retention-receipt",
        {
            "schema_version": "1.0.0",
            "record_kind": "retention-receipt",
            "policy_id": POLICY_ID,
            "retention_class": "standard",
            "availability_state": "available",
            "accepted_at": "2026-08-29T22:00:00Z",
            "expires_at": {"kind": "not_applicable", "reason": "indefinite"},
            "deletion_eligible": False,
            "legal_hold": False,
            "operator_hold": False,
            "responsible_boundary": "offline-fixture",
            "last_verification": {
                "observed_at": "2026-08-29T22:00:00Z",
                "method": "digest_and_size",
                "result": "verified",
            },
        },
    )


def _manifest() -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[str, bytes]]:
    retention = _retention()
    payload = b"invented retained verifier input\n"
    descriptor = _identified(
        "artifact-descriptor",
        {
            "schema_version": "1.0.0",
            "record_kind": "artifact-descriptor",
            "logical_identity": "verifier/input.json",
            "content": {
                "sha256": f"sha256:{hashlib.sha256(payload).hexdigest()}",
                "byte_size": len(payload),
                "media_type": "application/json",
                "compression": "none",
            },
            "category": "verifier",
            "provenance": {
                "producer_kind": "capture",
                "producer_id": "offline-fixture",
            },
            "content_reference": "sha256/verifier-input",
            "upload_state": "complete_verified",
            "availability_state": "available",
            "retention_receipt_id": retention["id"],
            "limit_accounting": {
                **LIMIT_ACCOUNTING,
                "file_bytes": len(payload),
                "category_bytes": len(payload),
                "cell_bytes": len(payload),
                "study_bytes": len(payload),
            },
        },
    )
    body = {
        "schema_version": "1.0.0",
        "record_kind": "evidence-manifest",
        "bound_identities": BOUND_IDENTITIES,
        "obligations": [
            {
                "obligation_kind": "verifier",
                "required": True,
                "state": "complete",
                "resolution": {
                    "resolution_kind": "artifact-descriptor",
                    "record_id": descriptor["id"],
                },
            }
        ],
        "operational_status": "completed",
        "verifier_status": "passed",
        "scoring_eligibility": "eligible",
        "evidence_state": "complete",
    }
    records = {retention["id"]: retention, descriptor["id"]: descriptor}
    return finalize_manifest(body, records), records, {descriptor["id"]: payload}


def test_historical_artifact_mapping_is_versioned_lossless_and_read_only() -> None:
    source = _historical_artifact()
    before = deepcopy(source)

    first = map_historical_artifact(
        source,
        category="verifier",
        content_reference="legacy/evidence-output",
        retention_receipt_id=RETENTION_ID,
        limit_accounting=LIMIT_ACCOUNTING,
    )
    second = map_historical_artifact(
        source,
        category="verifier",
        content_reference="legacy/evidence-output",
        retention_receipt_id=RETENTION_ID,
        limit_accounting=LIMIT_ACCOUNTING,
    )

    assert source == before
    assert first == second
    assert first.descriptor is not None
    assert first.missing_evidence is None
    descriptor = first.descriptor
    assert descriptor["logical_identity"] == source["logical_path"]
    assert descriptor["content"] == {
        "sha256": source["artifact_checksum"],
        "byte_size": source["byte_size"],
        "media_type": source["media_type"],
        "compression": "none",
    }
    assert descriptor["provenance"]["producer_id"] == source["id"]
    validate_schema_instance(
        __import__("pathlib").Path(__file__).parents[1] / "schemas",
        "artifact-descriptor.schema.json",
        descriptor,
    )


def test_incomplete_or_unsupported_historical_records_never_receive_defaults() -> None:
    incomplete = _historical_artifact()
    del incomplete["logical_path"]

    result = map_historical_artifact(
        incomplete,
        category="verifier",
        content_reference="legacy/evidence-output",
        retention_receipt_id=RETENTION_ID,
        limit_accounting=LIMIT_ACCOUNTING,
        observed_at="2026-08-29T23:00:00Z",
        policy_id=POLICY_ID,
    )

    assert result.descriptor is None
    assert result.missing_evidence is not None
    assert result.missing_evidence["kind"] == "not_produced"
    assert result.missing_evidence["reason_code"] == "historical-logical-path-missing"
    assert "logical_identity" not in result.missing_evidence

    unsupported = _historical_artifact()
    unsupported["schema_version"] = "2.0.0"
    with pytest.raises(
        EvidenceCompatibilityError, match="unsupported historical schema"
    ):
        map_historical_artifact(
            unsupported,
            category="verifier",
            content_reference="legacy/evidence-output",
            retention_receipt_id=RETENTION_ID,
            limit_accounting=LIMIT_ACCOUNTING,
        )


def test_pilot_result_mapping_preserves_status_and_requires_all_bound_identities() -> (
    None
):
    pilot = {
        "schema_version": "1",
        "status": "failed",
        "correctness_gate": False,
        "scoring_eligible": False,
        "missingness": ["verifier-reward"],
    }

    body = map_pilot_result(
        pilot,
        bound_identities=BOUND_IDENTITIES,
        obligations=[
            {
                "obligation_kind": "verifier",
                "required": True,
                "state": "missing",
                "resolution": {
                    "resolution_kind": "missing-evidence",
                    "record_id": "ffb:missing-evidence:sha256:" + "d" * 64,
                },
            }
        ],
    )

    assert body["operational_status"] == "completed"
    assert body["verifier_status"] == "failed"
    assert body["scoring_eligibility"] == "ineligible"
    assert body["evidence_state"] == "missing"
    incomplete_identities = dict(BOUND_IDENTITIES)
    del incomplete_identities["runner_result_id"]
    with pytest.raises(EvidenceCompatibilityError, match="bound identity"):
        map_pilot_result(pilot, bound_identities=incomplete_identities, obligations=[])


def test_regrade_projection_verifies_original_and_preserves_all_original_bytes() -> (
    None
):
    manifest, records, payloads = _manifest()
    before_manifest = deepcopy(manifest)
    before_records = deepcopy(records)

    projection = project_regrade_inputs(manifest, records, payloads=payloads)
    receipt = build_regrade_receipt(
        projection,
        verifier_id="ffb:verifier:sha256:" + "e" * 64,
        output_descriptor_ids=["ffb:artifact-descriptor:sha256:" + "f" * 64],
        missing_evidence_ids=[],
    )

    assert manifest == before_manifest
    assert records == before_records
    assert projection.original_manifest_id == manifest["id"]
    assert receipt["original_manifest_id"] == manifest["id"]
    assert receipt["id"] != manifest["id"]
    assert receipt["input_descriptor_ids"] == list(payloads)
    validate_schema_instance(
        __import__("pathlib").Path(__file__).parents[1] / "schemas",
        "regrade-receipt.schema.json",
        receipt,
    )


def test_regrade_requires_typed_missingness_when_no_output_descriptor_exists() -> None:
    manifest, records, payloads = _manifest()
    projection = project_regrade_inputs(manifest, records, payloads=payloads)

    with pytest.raises(ValueError, match="output descriptor or typed missing evidence"):
        build_regrade_receipt(
            projection,
            verifier_id="ffb:verifier:sha256:" + "e" * 64,
            output_descriptor_ids=[],
            missing_evidence_ids=[],
        )
