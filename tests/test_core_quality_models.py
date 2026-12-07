from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from codequalitybench.identity import IdentityError, make_core_identity, verify_identity
from codequalitybench.quality.models import (
    AnalysisConfiguration,
    CalibrationProfile,
    CoreMetricReceipt,
    Disposition,
    DispositionState,
    GateSnapshot,
    Inconsistency,
    QualityAttachment,
    QualityDimension,
    QualityReport,
    RetainedOutcome,
    SourceDescriptor,
)


def ident(kind: str, character: str) -> str:
    return f"ffb:{kind}:sha256:" + character * 64


def source(*, state: DispositionState = DispositionState.OBSERVED) -> SourceDescriptor:
    digest = "sha256:" + "a" * 64 if state is DispositionState.OBSERVED else None
    return SourceDescriptor(
        source_class="model_patch",
        relationship="submitted_for",
        disposition=Disposition(state, "retained exact bytes"),
        artifact_id=ident("evidence-artifact", "1") if digest else None,
        content_digest=digest,
        logical_path="artifacts/model.patch" if digest else None,
        limitations=(),
    )


def configuration() -> AnalysisConfiguration:
    return AnalysisConfiguration(
        schema_version="1.0.0",
        analyzer_name="factoryflowbench-core-static",
        analyzer_version="1.0.0",
        classification_profile_id="ffb:core-calibration-profile:sha256:" + "2" * 64,
        calibration_ids=(),
        rules=("metadata-first", "no-fallback"),
    )


def gate() -> GateSnapshot:
    return GateSnapshot(
        correctness=False,
        safety=True,
        eligibility="ineligible",
        retention="retained",
        maintainability_acceptance="not_applicable",
    )


def dimension() -> QualityDimension:
    return QualityDimension(
        name="patch_geometry",
        disposition=Disposition(DispositionState.OBSERVED, "parsed retained patch"),
        value={"files_touched": 0},
        evidence_references=(ident("evidence-artifact", "1"),),
        derivation="count normalized file records in retained patch",
        limitations=("zero is observed and is not missingness",),
    )


def test_source_descriptor_requires_observed_exact_byte_identity() -> None:
    assert source().to_dict()["content_digest"] == "sha256:" + "a" * 64
    with pytest.raises(ValueError, match="observed source"):
        SourceDescriptor(
            source_class="model_patch",
            relationship="submitted_for",
            disposition=Disposition(DispositionState.OBSERVED, "claimed"),
        )


def test_configuration_rejects_mutable_aliases_and_fallback_rules() -> None:
    with pytest.raises(ValueError, match="mutable|latest"):
        AnalysisConfiguration(
            schema_version="1.0.0",
            analyzer_name="factoryflowbench-core-static",
            analyzer_version="latest",
            classification_profile_id=ident("core-calibration-profile", "2"),
        )
    with pytest.raises(ValueError, match="fallback"):
        AnalysisConfiguration(
            schema_version="1.0.0",
            analyzer_name="factoryflowbench-core-static",
            analyzer_version="1.0.0",
            classification_profile_id=ident("core-calibration-profile", "2"),
            rules=("fallback-to-loc",),
        )


def test_calibration_requires_explicit_applicability_and_abstention() -> None:
    profile = CalibrationProfile(
        schema_version="1.0.0",
        metric="complexity",
        profile_version="1.0.0",
        status="unsupported",
        supported_contexts=(),
        anchors=(),
        abstention_conditions=("no reviewed immutable analyzer calibration",),
        reviewer_provenance="missing: no accepted reviewer receipt",
    )
    assert profile.to_dict()["status"] == "unsupported"
    with pytest.raises(ValueError, match="abstention"):
        CalibrationProfile(
            schema_version="1.0.0",
            metric="complexity",
            profile_version="1.0.0",
            status="unsupported",
            supported_contexts=(),
            anchors=(),
            abstention_conditions=(),
            reviewer_provenance="missing",
        )


def test_gate_snapshot_is_frozen_and_failed_gate_is_not_repaired() -> None:
    snapshot = gate()
    with pytest.raises(FrozenInstanceError):
        snapshot.correctness = True  # type: ignore[misc]
    receipt = CoreMetricReceipt.create(
        outcome_id=ident("treatment-outcome", "3"),
        input_set_id=ident("core-analysis-input", "4"),
        configuration_id=ident("core-analysis-configuration", "5"),
        calibration_ids=(),
        gate_snapshot=snapshot,
        dimensions=(dimension(),),
        inconsistencies=(),
    )
    assert receipt.gate_snapshot.correctness is False
    assert receipt.gate_snapshot.eligibility == "ineligible"


def test_no_core_model_exposes_an_aggregate_score_field() -> None:
    prohibited = {
        "score",
        "quality_score",
        "maintainability_score",
        "ranking",
        "winner",
    }
    for value in (
        source(),
        configuration(),
        gate(),
        dimension(),
        Inconsistency(
            code="patch-tree-mismatch",
            source_references=(ident("evidence-artifact", "1"),),
            affected_dimensions=("patch_geometry",),
            description="submitted patch differs from retained tree difference",
        ),
    ):
        assert prohibited.isdisjoint(value.to_dict())


def test_analysis_identity_binds_all_inputs_configuration_schema_and_calibrations() -> (
    None
):
    base = {
        "schema_version": "1.0.0",
        "record_kind": "core-quality-receipt",
        "outcome_id": ident("treatment-outcome", "3"),
        "input_set_id": ident("core-analysis-input", "4"),
        "configuration_id": ident("core-analysis-configuration", "5"),
        "calibration_ids": [ident("core-calibration-profile", "6")],
    }
    identity = make_core_identity("core-analysis", base)
    assert identity.startswith("ffb:core-analysis:sha256:")
    for key, replacement in (
        ("schema_version", "1.0.1"),
        ("outcome_id", ident("treatment-outcome", "7")),
        ("input_set_id", ident("core-analysis-input", "8")),
        ("configuration_id", ident("core-analysis-configuration", "9")),
        ("calibration_ids", []),
    ):
        changed = dict(base)
        changed[key] = replacement
        assert make_core_identity("core-analysis", changed) != identity


def test_receipt_report_and_attachment_share_one_canonical_receipt() -> None:
    receipt = CoreMetricReceipt.create(
        outcome_id=ident("treatment-outcome", "3"),
        input_set_id=ident("core-analysis-input", "4"),
        configuration_id=ident("core-analysis-configuration", "5"),
        calibration_ids=(),
        gate_snapshot=gate(),
        dimensions=(dimension(),),
        inconsistencies=(),
    )
    assert verify_identity(receipt.to_dict(), expected_kind="core-quality-receipt")
    report = QualityReport.create(receipt=receipt)
    attachment = QualityAttachment.create(
        outcome_id=receipt.outcome_id,
        receipt_id=receipt.id,
        json_digest="sha256:" + "a" * 64,
        html_digest="sha256:" + "b" * 64,
    )
    assert report.receipt_id == receipt.id
    assert attachment.receipt_id == receipt.id
    assert attachment.outcome_id == receipt.outcome_id


def test_retained_outcome_requires_explicit_retention_and_immutable_identity() -> None:
    outcome = RetainedOutcome(
        id=ident("treatment-outcome", "3"),
        retention_status="retained",
        gate_snapshot=gate(),
    )
    assert outcome.retention_status == "retained"
    with pytest.raises((ValueError, IdentityError), match="retained|identity"):
        RetainedOutcome(id="latest", retention_status="retained", gate_snapshot=gate())
