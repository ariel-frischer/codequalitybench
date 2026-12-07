from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from codequalitybench.evidence.integrity import (
    IntegrityDiagnosticCode,
    IntegrityError,
    finalize_manifest,
    validate_manifest_integrity,
)
from codequalitybench.evidence.models import (
    EvidenceManifest,
    EvidenceObligation,
    EvidenceState,
    MissingEvidence,
    ObligationKind,
    ResolutionReference,
)
from codequalitybench.evidence.policy import (
    CapturePolicy,
    EvidenceLimits,
    compute_evidence_state,
    expand_obligations,
)
from codequalitybench.identity import (
    IdentityError,
    make_evidence_identity,
    verify_evidence_identity,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    SchemaDiagnosticCode,
    validate_schema_instance,
    validate_schema_set,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"
PROFILE = ROOT / "calibrations/core/core-diagnostic-ratings-v2.yaml"

DIGEST = "sha256:" + "a" * 64
IDENTITY = "ffb:evidence-manifest:sha256:" + "b" * 64
BOUND_IDENTITIES = {
    "study_id": "ffb:study:sha256:" + "1" * 64,
    "cell_id": "ffb:cell:sha256:" + "2" * 64,
    "task_id": "ffb:task:sha256:" + "3" * 64,
    "task_lifecycle_id": "ffb:task-lifecycle:sha256:" + "4" * 64,
    "treatment_outcome_id": "ffb:treatment-outcome:sha256:" + "5" * 64,
    "execution_trajectory_id": "ffb:execution-trajectory:sha256:" + "6" * 64,
    "runner_result_id": "ffb:runner-result:sha256:" + "0" * 64,
    "capture_policy_id": "ffb:capture-policy:sha256:" + "7" * 64,
    "schema_id": "ffb:schema:sha256:" + "8" * 64,
}


def _manifest() -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "record_kind": "evidence-manifest",
        "id": IDENTITY,
        "bound_identities": BOUND_IDENTITIES,
        "obligations": [
            {
                "obligation_kind": "git",
                "required": True,
                "state": "missing",
                "resolution": {
                    "resolution_kind": "missing-evidence",
                    "record_id": "ffb:missing-evidence:sha256:" + "9" * 64,
                },
            }
        ],
        "operational_status": "completed",
        "verifier_status": "not_run",
        "scoring_eligibility": "ineligible",
        "evidence_state": "missing",
        "integrity_root": DIGEST,
    }


def _missing_evidence(kind: str = "not_produced") -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "record_kind": "missing-evidence",
        "id": "ffb:missing-evidence:sha256:" + "9" * 64,
        "kind": kind,
        "obligation_kind": "git",
        "reason_code": "capture-not-produced",
        "capture_stage": "collection",
        "observed_at": "2026-08-29T22:00:00Z",
        "policy_id": BOUND_IDENTITIES["capture_policy_id"],
        "provenance": {
            "producer_kind": "capture",
            "producer_id": "trusted-local-capture-v1",
            "source_ids": [BOUND_IDENTITIES["treatment_outcome_id"]],
        },
        "observed_partial_evidence_ids": [],
        "recoverability": "recapture",
        "completeness_impact": "blocks_complete",
    }


def _required_property_names(value: object) -> set[str]:
    names: set[str] = set()
    if isinstance(value, dict):
        required = value.get("required")
        if isinstance(required, list):
            names.update(item for item in required if isinstance(item, str))
        for item in value.values():
            names.update(_required_property_names(item))
    elif isinstance(value, list):
        for item in value:
            names.update(_required_property_names(item))
    return names


def test_all_evidence_contracts_compile_from_local_registry_offline() -> None:
    validate_schema_set(SCHEMAS)
    registry = json.loads((SCHEMAS / "registry.json").read_text())
    expected = {
        "evidence-common.schema.json",
        "evidence-manifest.schema.json",
        "git-evidence-bundle.schema.json",
        "artifact-descriptor.schema.json",
        "retention-receipt.schema.json",
        "redaction-receipt.schema.json",
        "missing-evidence.schema.json",
        "cleanup-receipt.schema.json",
        "reconstruction-receipt.schema.json",
        "regrade-receipt.schema.json",
    }
    registered = {entry["path"] for entry in registry["schemas"]}
    assert expected <= registered


def test_evidence_manifest_is_closed_and_rejects_bare_or_omitted_resolution() -> None:
    manifest = _manifest()
    validate_schema_instance(SCHEMAS, "evidence-manifest.schema.json", manifest)

    unknown = {**manifest, "provider_bucket": "forbidden"}
    with pytest.raises(SchemaContractError, match="Additional properties"):
        validate_schema_instance(SCHEMAS, "evidence-manifest.schema.json", unknown)

    bare_null = _manifest()
    bare_null["obligations"][0]["resolution"] = None
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "evidence-manifest.schema.json", bare_null)

    omitted = _manifest()
    del omitted["obligations"][0]["resolution"]
    with pytest.raises(SchemaContractError, match="resolution"):
        validate_schema_instance(SCHEMAS, "evidence-manifest.schema.json", omitted)


def test_missing_evidence_variants_are_closed_complete_and_mutually_exclusive() -> None:
    for kind in (
        "not_produced",
        "not_applicable",
        "rejected",
        "oversized",
        "policy_disallowed",
        "redacted_away",
        "partial",
        "upload_failed",
        "unavailable",
        "expired",
        "corrupted",
        "tampered",
        "cleanup_failed",
        "unknown_with_cause",
    ):
        validate_schema_instance(
            SCHEMAS, "missing-evidence.schema.json", _missing_evidence(kind)
        )

    value = _missing_evidence()
    unknown = {**value, "kind": "silent_loss"}
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "missing-evidence.schema.json", unknown)

    for required in (
        "kind",
        "obligation_kind",
        "reason_code",
        "capture_stage",
        "observed_at",
        "policy_id",
        "provenance",
        "recoverability",
        "completeness_impact",
    ):
        incomplete = deepcopy(value)
        del incomplete[required]
        with pytest.raises(SchemaContractError):
            validate_schema_instance(
                SCHEMAS, "missing-evidence.schema.json", incomplete
            )

    multiple = {**value, "variant": {"kind": "rejected"}}
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "missing-evidence.schema.json", multiple)


def test_manifest_complete_state_requires_every_mandatory_obligation_complete() -> None:
    complete = _manifest()
    complete["evidence_state"] = "complete"
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "evidence-manifest.schema.json", complete)

    for operational_status in ("completed", "failed", "cancelled"):
        for verifier_status in ("not_run", "passed", "failed", "error"):
            incomplete = _manifest()
            incomplete["operational_status"] = operational_status
            incomplete["verifier_status"] = verifier_status
            validate_schema_instance(
                SCHEMAS, "evidence-manifest.schema.json", incomplete
            )


def test_capture_policy_expands_ordered_obligations_and_blocks_false_complete() -> None:
    policy = CapturePolicy(
        id=BOUND_IDENTITIES["capture_policy_id"],
        mandatory_obligations=(
            ObligationKind.GIT,
            ObligationKind.TRAJECTORY,
            ObligationKind.VERIFIER,
            ObligationKind.BUDGET,
        ),
        limits=EvidenceLimits(
            per_file_bytes=1024,
            per_category_bytes=4096,
            per_cell_bytes=8192,
            per_study_bytes=16384,
            per_category_count=4,
            per_cell_count=8,
            per_study_count=16,
        ),
    )
    resolutions = {
        kind: ResolutionReference(
            "artifact-descriptor",
            f"ffb:artifact-descriptor:sha256:{index:064x}",
        )
        for index, kind in enumerate(policy.mandatory_obligations, start=1)
    }
    obligations = expand_obligations(policy, resolutions)
    assert tuple(
        ObligationKind(item.obligation_kind).value for item in obligations
    ) == (
        "git",
        "trajectory",
        "verifier",
        "budget",
    )
    assert compute_evidence_state(obligations) is EvidenceState.COMPLETE

    unresolved = dict(resolutions)
    unresolved[ObligationKind.TRAJECTORY] = ResolutionReference(
        "missing-evidence", "ffb:missing-evidence:sha256:" + "a" * 64
    )
    incomplete = expand_obligations(policy, unresolved)
    assert compute_evidence_state(incomplete) is EvidenceState.MISSING


def test_manifest_identity_and_integrity_root_cover_every_relationship() -> None:
    missing = _missing_evidence()
    from codequalitybench.identity import make_evidence_identity

    missing["id"] = make_evidence_identity("missing-evidence", missing)
    body = _manifest()
    body.pop("id")
    body.pop("integrity_root")
    body["obligations"][0]["resolution"]["record_id"] = missing["id"]

    manifest = finalize_manifest(body, {missing["id"]: missing})
    validate_manifest_integrity(manifest, {missing["id"]: missing})

    changed = deepcopy(missing)
    changed["reason_code"] = "substituted"
    with pytest.raises(IntegrityError) as error:
        validate_manifest_integrity(manifest, {missing["id"]: changed})
    assert error.value.code is IntegrityDiagnosticCode.INVALID_RECORD_IDENTITY

    broken = deepcopy(manifest)
    broken["bound_identities"]["task_id"] = "ffb:task:sha256:" + "f" * 64
    with pytest.raises(IntegrityError) as error:
        validate_manifest_integrity(broken, {missing["id"]: missing})
    assert error.value.code is IntegrityDiagnosticCode.MANIFEST_IDENTITY_MISMATCH

    with pytest.raises(IntegrityError) as error:
        validate_manifest_integrity(manifest, {})
    assert error.value.code is IntegrityDiagnosticCode.MISSING_REFERENCE

    wrong_kind = deepcopy(missing)
    wrong_kind["record_kind"] = "artifact-descriptor"
    with pytest.raises(IntegrityError) as error:
        validate_manifest_integrity(manifest, {missing["id"]: wrong_kind})
    assert error.value.code is IntegrityDiagnosticCode.KIND_MISMATCH

    false_complete = deepcopy(manifest)
    false_complete["evidence_state"] = "complete"
    false_complete["id"] = make_evidence_identity("evidence-manifest", false_complete)
    with pytest.raises(IntegrityError) as error:
        validate_manifest_integrity(false_complete, {missing["id"]: missing})
    assert error.value.code is IntegrityDiagnosticCode.INCONSISTENT_STATE

    altered_root = deepcopy(manifest)
    altered_root["integrity_root"] = "sha256:" + "0" * 64
    altered_root["id"] = make_evidence_identity("evidence-manifest", altered_root)
    with pytest.raises(IntegrityError) as error:
        validate_manifest_integrity(altered_root, {missing["id"]: missing})
    assert error.value.code is IntegrityDiagnosticCode.INTEGRITY_ROOT_MISMATCH


def test_common_identity_git_object_and_logical_path_contracts_are_strict() -> None:
    manifest = _manifest()
    manifest["id"] = "ffb:evidence-manifest:sha256:" + "A" * 64
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "evidence-manifest.schema.json", manifest)

    for unsafe in (
        "/absolute",
        "../escape",
        "a/../../escape",
        "a\\host",
        ".git/config",
    ):
        descriptor = {
            "schema_version": "1.0.0",
            "record_kind": "artifact-descriptor",
            "id": "ffb:artifact-descriptor:sha256:" + "c" * 64,
            "logical_identity": unsafe,
            "content": {
                "sha256": DIGEST,
                "byte_size": 0,
                "media_type": "application/octet-stream",
                "compression": "none",
            },
            "category": "other",
            "provenance": {"producer_kind": "capture", "producer_id": "local"},
            "content_reference": "sha256/" + "a" * 64,
            "upload_state": "descriptor_only",
            "availability_state": "descriptor_only",
            "retention_receipt_id": "ffb:retention-receipt:sha256:" + "d" * 64,
            "limit_accounting": {
                "file_bytes": 0,
                "category_bytes": 0,
                "cell_bytes": 0,
                "study_bytes": 0,
                "file_count": 1,
                "category_count": 1,
                "cell_count": 1,
                "study_count": 1,
            },
        }
        with pytest.raises(SchemaContractError):
            validate_schema_instance(
                SCHEMAS, "artifact-descriptor.schema.json", descriptor
            )


def test_evidence_required_vocabulary_is_runner_provider_and_storage_neutral() -> None:
    forbidden = {
        "python",
        "harbor",
        "terminal_bench",
        "terminal-bench",
        "ec2",
        "s3",
        "bucket",
        "gitlab",
        "github",
        "provider",
        "runner",
        "object_store",
        "object-store",
    }
    evidence_names = {
        "evidence-common.schema.json",
        "evidence-manifest.schema.json",
        "git-evidence-bundle.schema.json",
        "artifact-descriptor.schema.json",
        "retention-receipt.schema.json",
        "redaction-receipt.schema.json",
        "missing-evidence.schema.json",
        "cleanup-receipt.schema.json",
        "reconstruction-receipt.schema.json",
        "regrade-receipt.schema.json",
    }
    required: set[str] = set()
    for name in evidence_names:
        required.update(
            _required_property_names(json.loads((SCHEMAS / name).read_text()))
        )
    assert not (required & forbidden)


def test_schema_contracts_reject_remote_and_dangling_references(tmp_path: Path) -> None:
    registry = {
        "schema_version": "1.0.0",
        "schemas": [
            {
                "adapter_only": False,
                "name": "unsafe",
                "path": "unsafe.schema.json",
                "version": "1.0.0",
            }
        ],
    }
    (tmp_path / "registry.json").write_text(json.dumps(registry))
    base = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://factoryflowbench.local/schemas/unsafe.schema.json",
        "type": "object",
        "properties": {"schema_version": {"const": "1.0.0"}},
    }

    remote = {**base, "properties": {"x": {"$ref": "https://example.test/x"}}}
    (tmp_path / "unsafe.schema.json").write_text(json.dumps(remote))
    with pytest.raises(SchemaContractError, match="nonlocal schema reference"):
        validate_schema_set(tmp_path)

    dangling = {**base, "properties": {"x": {"$ref": "missing.schema.json"}}}
    (tmp_path / "unsafe.schema.json").write_text(json.dumps(dangling))
    with pytest.raises(SchemaContractError, match="dangling schema reference"):
        validate_schema_set(tmp_path)


def test_evidence_identity_kinds_are_closed_and_observation_times_are_not_identity() -> (
    None
):
    receipt = {
        "schema_version": "1.0.0",
        "record_kind": "cleanup-receipt",
        "target_id": "ffb:artifact-descriptor:sha256:" + "a" * 64,
        "disposition": "cleanup_failed",
        "observed_at": "2026-08-29T20:00:00Z",
        "verification_method": "none",
        "reason_code": "target-unavailable",
        "responsible_boundary": "evidence-custodian",
    }
    identity = make_evidence_identity("cleanup-receipt", receipt)
    later = {**receipt, "observed_at": "2026-08-29T21:00:00Z", "id": identity}
    assert verify_evidence_identity(later, expected_kind="cleanup-receipt")

    changed = {**receipt, "reason_code": "ambiguous-response"}
    assert make_evidence_identity("cleanup-receipt", changed) != identity
    with pytest.raises(IdentityError, match="unknown evidence identity kind"):
        make_evidence_identity("evidence-artifact", receipt)


def test_frozen_evidence_records_serialize_without_inventing_success() -> None:
    missing = MissingEvidence(
        id="ffb:missing-evidence:sha256:" + "9" * 64,
        kind="not_produced",
        obligation_kind="git",
        reason_code="capture-not-started",
        capture_stage="pre_collection",
        observed_at="2026-08-29T22:00:00Z",
        policy_id=BOUND_IDENTITIES["capture_policy_id"],
        provenance={
            "producer_kind": "capture",
            "producer_id": "trusted-local-capture-v1",
        },
        observed_partial_evidence_ids=(),
        recoverability="recapture",
    )
    obligation = EvidenceObligation(
        obligation_kind="git",
        required=True,
        state="missing",
        resolution=ResolutionReference("missing-evidence", missing.id),
    )
    manifest = EvidenceManifest(
        id=IDENTITY,
        bound_identities=BOUND_IDENTITIES,
        obligations=(obligation,),
        operational_status="completed",
        verifier_status="not_run",
        scoring_eligibility="ineligible",
        evidence_state="missing",
        integrity_root=DIGEST,
    )
    validate_schema_instance(
        SCHEMAS, "evidence-manifest.schema.json", manifest.to_dict()
    )
    validate_schema_instance(SCHEMAS, "missing-evidence.schema.json", missing.to_dict())
    assert manifest.evidence_state is EvidenceState.MISSING
    with pytest.raises(FrozenInstanceError):
        manifest.evidence_state = EvidenceState.COMPLETE  # type: ignore[misc]
    with pytest.raises(ValueError):
        EvidenceObligation(
            obligation_kind="git",
            required=True,
            state="complete",
            resolution=ResolutionReference("missing-evidence", missing.id),
        )
    with pytest.raises(ValueError):
        EvidenceObligation(
            obligation_kind="unknown",
            required=True,
            state="missing",
            resolution=ResolutionReference("missing-evidence", missing.id),
        )


def test_evidence_validation_diagnostics_are_typed_and_do_not_echo_values() -> None:
    unsafe_value = "credential-value-must-not-echo"
    manifest = {**_manifest(), "provider_bucket": unsafe_value}
    with pytest.raises(SchemaContractError) as captured:
        validate_schema_instance(SCHEMAS, "evidence-manifest.schema.json", manifest)
    assert unsafe_value not in str(captured.value)
    assert captured.value.diagnostic is not None
    assert captured.value.diagnostic.code is SchemaDiagnosticCode.CLOSED_OBJECT
    assert captured.value.diagnostic.schema_name == "evidence-manifest.schema.json"
