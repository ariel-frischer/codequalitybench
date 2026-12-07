"""Deterministic retained-artifact Core quality contracts and pure entry points."""

from dataclasses import dataclass
from pathlib import Path

from codequalitybench.quality.analyzer import analyze_loaded_input
from codequalitybench.quality.diagnostic_ratings import (
    DEFAULT_DIAGNOSTIC_PROFILE_ID,
    DIAGNOSTIC_PROFILE_ID,
    DIAGNOSTIC_PROFILE_V2_ID,
    ComparisonEligibility,
    DiagnosticComponent,
    DiagnosticProfile,
    DiagnosticProfileDefinition,
    DiagnosticProjection,
    build_diagnostic_profile,
    build_diagnostic_projection,
    compare_diagnostic_profiles,
    compare_diagnostic_projections,
    load_diagnostic_profile,
    serialize_diagnostic_projection,
)
from codequalitybench.quality.inputs import LoadedCoreInput, load_retained_input
from codequalitybench.quality.models import (
    AnalysisConfiguration,
    CalibrationProfile,
    CoreAnalysisInputSet,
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
from codequalitybench.quality.reporting import render_html, render_json
from codequalitybench.validation.stage_delivery import TransitionContext


@dataclass(frozen=True, slots=True)
class CoreAnalysisArtifacts:
    receipt: CoreMetricReceipt
    report: QualityReport
    receipt_bytes: bytes
    json_bytes: bytes
    html_bytes: bytes


def analyze_retained_outcome(
    root: Path | str,
    *,
    manifest_path: str = "manifest.json",
    sequential_context: TransitionContext | None = None,
) -> CoreAnalysisArtifacts:
    """Analyze one explicit retained local manifest with no external side effects."""

    loaded = load_retained_input(Path(root), manifest_path=manifest_path)
    result = analyze_loaded_input(loaded, sequential_context=sequential_context)
    return CoreAnalysisArtifacts(
        result.receipt,
        result.report,
        result.receipt_bytes,
        render_json(result.report),
        render_html(result.report),
    )


__all__ = [
    "DEFAULT_DIAGNOSTIC_PROFILE_ID",
    "DIAGNOSTIC_PROFILE_ID",
    "DIAGNOSTIC_PROFILE_V2_ID",
    "AnalysisConfiguration",
    "CalibrationProfile",
    "ComparisonEligibility",
    "CoreAnalysisArtifacts",
    "CoreAnalysisInputSet",
    "CoreMetricReceipt",
    "DiagnosticComponent",
    "DiagnosticProfile",
    "DiagnosticProfileDefinition",
    "DiagnosticProjection",
    "Disposition",
    "DispositionState",
    "GateSnapshot",
    "Inconsistency",
    "LoadedCoreInput",
    "QualityAttachment",
    "QualityDimension",
    "QualityReport",
    "RetainedOutcome",
    "SourceDescriptor",
    "analyze_retained_outcome",
    "build_diagnostic_profile",
    "build_diagnostic_projection",
    "compare_diagnostic_profiles",
    "compare_diagnostic_projections",
    "load_diagnostic_profile",
    "load_retained_input",
    "serialize_diagnostic_projection",
]
