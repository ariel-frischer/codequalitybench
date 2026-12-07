"""Pure orchestration for a complete retained-artifact Core quality receipt."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from codequalitybench.quality.checks import (
    analyze_checks,
    normalize_sequential_evidence,
)
from codequalitybench.quality.classification import analyze_classification
from codequalitybench.quality.diagnostics import analyze_static_diagnostics
from codequalitybench.quality.inputs import LoadedCoreInput
from codequalitybench.quality.language_metrics import validate_receipt
from codequalitybench.quality.models import (
    CoreMetricReceipt,
    Disposition,
    DispositionState,
    QualityDimension,
    QualityReport,
)
from codequalitybench.quality.patches import compare_patch_to_trees, parse_patch
from codequalitybench.quality.process import analyze_process
from codequalitybench.quality.resources import analyze_resources
from codequalitybench.validation.stage_delivery import TransitionContext

_USABLE_SOURCE_STATES = {
    DispositionState.OBSERVED,
    DispositionState.PASS,
    DispositionState.FAIL,
}
_DEGRADED_STATE_PRIORITY = {
    DispositionState.INVALID: 0,
    DispositionState.STRUCTURALLY_MISSING: 1,
    DispositionState.UNAVAILABLE: 2,
    DispositionState.REDACTED: 3,
    DispositionState.CENSORED: 4,
    DispositionState.UNSUPPORTED: 5,
    DispositionState.NOT_OBSERVED: 6,
    DispositionState.NOT_APPLICABLE: 7,
}


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    receipt: CoreMetricReceipt
    report: QualityReport
    receipt_bytes: bytes


def _artifact_bytes(document: dict[str, Any]) -> bytes:
    return json.dumps(
        document,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _json(data: bytes | None) -> dict[str, Any] | None:
    if data is None:
        return None
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _reference(loaded: LoadedCoreInput, source_class: str) -> tuple[str, ...]:
    source = next(
        item for item in loaded.input_set.sources if item.source_class == source_class
    )
    return (source.artifact_id or loaded.input_set.id,)


def _dimension(
    loaded: LoadedCoreInput,
    name: str,
    value: Any,
    source_classes: tuple[str, ...],
    derivation: str,
    *,
    state: DispositionState = DispositionState.OBSERVED,
    reason: str = "derived from identified retained evidence",
    limitations: tuple[str, ...] = (),
    propagate_sources: bool = True,
) -> QualityDimension:
    descriptors = tuple(
        source
        for source in loaded.input_set.sources
        if source.source_class in source_classes
    )
    degraded = tuple(
        sorted(
            (
                source
                for source in descriptors
                if source.disposition.state not in _USABLE_SOURCE_STATES
            ),
            key=lambda source: (
                _DEGRADED_STATE_PRIORITY[source.disposition.state],
                source.source_class,
            ),
        )
    )
    if propagate_sources and degraded:
        state = degraded[0].disposition.state
        reason = "source evidence limits this dimension: " + "; ".join(
            f"{source.source_class}={source.disposition.state.value}"
            f" ({source.disposition.reason})"
            for source in degraded
        )
    source_limitations = tuple(
        limitation for source in degraded for limitation in source.limitations
    )
    inconsistency_limitations = tuple(
        inconsistency.description
        for inconsistency in loaded.input_set.inconsistencies
        if name in inconsistency.affected_dimensions
    )
    references = tuple(
        sorted(
            {
                reference
                for source in source_classes
                for reference in _reference(loaded, source)
            }
        )
    )
    return QualityDimension(
        name,
        Disposition(state, reason),
        value,
        references,
        derivation,
        tuple(
            sorted(set(limitations + source_limitations + inconsistency_limitations))
        ),
    )


def analyze_loaded_input(
    loaded: LoadedCoreInput, *, sequential_context: TransitionContext | None = None
) -> AnalysisResult:
    patch = parse_patch(loaded.source_bytes.get("model_patch", b""))
    baseline = _json(loaded.source_bytes.get("pristine_baseline")) or {}
    final = _json(loaded.source_bytes.get("final_workspace")) or {}
    comparison = compare_patch_to_trees(patch, baseline, final)
    language = str(final.get("language") or baseline.get("language") or "unknown")
    classification = analyze_classification(patch, language=language)
    raw_files = final.get("files")
    files: dict[str, str | bytes] = (
        {
            str(path): value
            for path, value in raw_files.items()
            if isinstance(path, str) and isinstance(value, str | bytes)
        }
        if isinstance(raw_files, dict)
        else {}
    )
    diagnostics = analyze_static_diagnostics(files, language=language)
    if (
        sequential_context is not None
        and sequential_context.artifact_scope == "whole_tree_v1"
    ):
        reached = [
            stage
            for stage in normalize_sequential_evidence(
                _json(loaded.source_bytes.get("lifecycle_results")),
                trusted=sequential_context,
            )
            if stage.get("tree_evidence") is not None
            and stage.get("artifact_id") is not None
        ]
        if (
            not reached
            or final.get("capture_scope") != "whole_tree_v1"
            or final.get("tree_evidence") != reached[-1]["tree_evidence"]
        ):
            # A valid sequence from another stage/outcome is not authority for this
            # retained final workspace. Both report forms use the same denial.
            sequential_context = None
    checks = analyze_checks(
        _json(loaded.source_bytes.get("verifier_results")),
        _json(loaded.source_bytes.get("lifecycle_results")),
        sequential_context=sequential_context,
        test_changed_lines=sum(
            item.changed_lines
            for item in classification.items
            if item.file_class == "test"
        ),
    )
    lifecycle_document = _json(loaded.source_bytes.get("lifecycle_results"))
    normalized_lifecycle = normalize_sequential_evidence(
        lifecycle_document, trusted=sequential_context
    )
    process = analyze_process(_json(loaded.source_bytes.get("trajectories")))
    controller = _json(loaded.source_bytes.get("controller_summary"))
    broker = _json(loaded.source_bytes.get("broker_audit"))
    runtime = _json(loaded.source_bytes.get("runtime_metadata"))
    resources = analyze_resources(
        model=None, controller=controller, broker=broker, runtime=runtime
    )

    patch_geometry_value: dict[str, Any] = {
        "files": [
            {
                "path": item.path,
                "old_path": item.old_path,
                "change_type": item.change_type,
                "additions": item.additions,
                "deletions": item.deletions,
                "binary": item.binary,
                "old_mode": item.old_mode,
                "new_mode": item.new_mode,
                "no_terminal_newline": item.no_terminal_newline,
            }
            for item in patch.files
        ],
        "additions": patch.additions,
        "deletions": patch.deletions,
        "net_change": patch.net_change,
        "modules": list(patch.modules),
        "patch_matches_final_tree": comparison.matches,
        "tree_conflicts": list(comparison.conflicts),
    }
    dimensions: tuple[QualityDimension, ...] = (
        _dimension(
            loaded,
            "patch_geometry",
            patch_geometry_value,
            ("model_patch", "pristine_baseline", "final_workspace"),
            "pure Git-style patch parsing plus independent retained tree comparison",
            limitations=comparison.conflicts,
        ),
        _dimension(
            loaded,
            "classification",
            {
                "counts": classification.counts,
                "items": [
                    {
                        "path": item.path,
                        "class": item.file_class,
                        "module": item.module,
                        "changed_lines": item.changed_lines,
                        "rule_id": item.rule_id,
                        "confidence": item.confidence,
                    }
                    for item in classification.items
                ],
                "test_to_source_ratio": classification.test_to_source_ratio,
                **(
                    {
                        "whole_tree_closure": final["tree_evidence"]["final_manifest"],
                        "whole_tree_counts": {
                            role: sum(
                                value == role
                                for value in final["file_classes"].values()
                            )
                            for role in ("source", "config", "test")
                        },
                    }
                    if final.get("capture_scope") == "whole_tree_v1"
                    else {}
                ),
            },
            ("model_patch",),
            "versioned path and language rules with deterministic precedence",
            limitations=classification.limitations,
        ),
        _dimension(
            loaded,
            "dependency_churn",
            list(classification.dependency_churn),
            ("model_patch",),
            "changed dependency manifests classified by exact path rules",
        ),
        _dimension(
            loaded,
            "public_api_churn",
            list(classification.public_api_churn),
            ("model_patch",),
            "public declaration lines observed in source patch hunks",
            limitations=("syntax is not executed or semantically imported",),
        ),
        _dimension(
            loaded,
            "scope_observations",
            [
                {"path": item.path, "rule": item.rule}
                for item in classification.scope_violations
            ],
            ("model_patch",),
            "changed paths compared with declared scope metadata",
            limitations=("scope observations never alter gates",),
        ),
        _dimension(
            loaded,
            "raw_loc",
            {
                "total": diagnostics.raw_loc.total,
                "by_file": diagnostics.raw_loc.by_file,
                "unavailable_files": list(diagnostics.raw_loc.unavailable_files),
            },
            ("final_workspace",),
            "physical retained text line count without workspace execution",
            limitations=("raw LOC is size evidence only",),
        ),
        _dimension(
            loaded,
            "complexity",
            diagnostics.complexity.value,
            ("final_workspace",),
            "exact supported retained calibration only",
            state=diagnostics.complexity.disposition.state,
            reason=diagnostics.complexity.disposition.reason,
            limitations=diagnostics.complexity.limitations,
        ),
        _dimension(
            loaded,
            "duplication",
            diagnostics.duplication.value,
            ("final_workspace",),
            "exact supported retained calibration only",
            state=diagnostics.duplication.disposition.state,
            reason=diagnostics.duplication.disposition.reason,
            limitations=diagnostics.duplication.limitations,
        ),
        _dimension(
            loaded,
            "native_checks",
            [
                {
                    "name": item.name,
                    "status": item.status,
                    "provenance": item.provenance,
                    "limitations": list(item.limitations),
                }
                for item in checks.native_checks
            ],
            ("verifier_results",),
            "trusted retained checks preserved as separate named observations",
            limitations=checks.limitations,
        ),
        _dimension(
            loaded,
            "test_strength",
            {
                "test_changed_lines": checks.test_strength.test_changed_lines,
                "exercised_checks": list(checks.test_strength.exercised_checks),
                "failure_sensitivity": checks.test_strength.failure_sensitivity,
                "mutation_evidence": checks.test_strength.mutation_evidence,
                "coverage_evidence": checks.test_strength.coverage_evidence,
                "blind_spots": list(checks.test_strength.blind_spots),
            },
            ("model_patch", "verifier_results"),
            "direct test-change and retained discrimination evidence profile",
            limitations=checks.test_strength.blind_spots,
        ),
        _dimension(
            loaded,
            "lifecycle",
            {
                "mode": (_json(loaded.source_bytes.get("lifecycle_results")) or {}).get(
                    "mode", "legacy"
                ),
                "stages": list(normalized_lifecycle),
                "sequential_evidence": list(normalized_lifecycle),
            }
            if normalized_lifecycle
            else [
                {
                    "id": item.id,
                    "new_change_success": item.new_change_success,
                    "prior_behavior_preserved": item.prior_behavior_preserved,
                    "cumulative_survival": item.cumulative_survival,
                    "safety": item.safety,
                    "limitations": list(item.limitations),
                }
                for item in checks.lifecycle
            ],
            ("lifecycle_results",),
            "sequential-authoring-v1: independently bound source, checkpoint and disclosure observations; receipt-only input cannot certify sequence"
            if normalized_lifecycle
            else "ordered retained lifecycle stages with gate-independent regression evidence",
            limitations=checks.limitations,
        ),
        _dimension(
            loaded,
            "process_rework",
            {
                "edit_attempts": process.edit_attempts,
                "repeated_edits": process.repeated_edits,
                "reversals": process.reversals,
                "corrections": process.corrections,
                "rework_cycles": process.rework_cycles,
                "coverage": process.coverage,
                "event_references": list(process.event_references),
            },
            ("trajectories",),
            "stable retained event identities and event-kind counts",
            limitations=process.limitations,
        ),
        _dimension(
            loaded,
            "resources",
            {
                "sources": [
                    {
                        "source": item.source,
                        "status": item.status,
                        "value": item.value,
                        "units": item.units,
                        "limitations": list(item.limitations),
                    }
                    for item in resources.observations
                ],
                "disagreements": list(resources.disagreements),
            },
            ("controller_summary", "broker_audit", "runtime_metadata"),
            "source-specific observations retained without summation or substitution",
            limitations=resources.limitations,
        ),
        _dimension(
            loaded,
            "evidence_quality",
            {
                "required_sources": len(loaded.input_set.sources),
                "available_sources": len(loaded.source_bytes),
                "analysis_status": (
                    "bounded"
                    if len(loaded.source_bytes) != len(loaded.input_set.sources)
                    or loaded.input_set.inconsistencies
                    or comparison.conflicts
                    else "complete"
                ),
                "source_inventory": [
                    {
                        "source_class": source.source_class,
                        "state": source.disposition.state.value,
                        "reason": source.disposition.reason,
                        "validation_status": source.validation_status,
                        "available_for_derivation": source.source_class
                        in loaded.source_bytes,
                        "limitations": list(source.limitations),
                    }
                    for source in loaded.input_set.sources
                ],
                "provenance_validity": {
                    status: sum(
                        source.validation_status == status
                        for source in loaded.input_set.sources
                    )
                    for status in (
                        "valid",
                        "invalid",
                        "not_validated",
                        "not_applicable",
                    )
                },
                "internal_consistency": {
                    "consistent": not loaded.input_set.inconsistencies
                    and not comparison.conflicts,
                    "inconsistencies": [
                        inconsistency.to_dict()
                        for inconsistency in loaded.input_set.inconsistencies
                    ],
                    "tree_conflicts": list(comparison.conflicts),
                },
                "inconsistency_count": len(loaded.input_set.inconsistencies)
                + len(comparison.conflicts),
                "calibration_applicability": {
                    "complexity": diagnostics.complexity.disposition.state.value,
                    "duplication": diagnostics.duplication.disposition.state.value,
                },
                "gate_status": loaded.outcome.gate_snapshot.to_dict(),
            },
            tuple(item.source_class for item in loaded.input_set.sources),
            "dimension-level inventory of completeness, provenance validation, consistency, and calibration applicability",
            limitations=tuple(
                item.description for item in loaded.input_set.inconsistencies
            )
            + comparison.conflicts
            + tuple(
                limitation
                for source in loaded.input_set.sources
                for limitation in source.limitations
            ),
            propagate_sources=False,
        ),
        _dimension(
            loaded,
            "limitations",
            sorted(
                {
                    *classification.limitations,
                    *checks.limitations,
                    *process.limitations,
                    *resources.limitations,
                    *comparison.conflicts,
                    *(
                        limitation
                        for source in loaded.input_set.sources
                        for limitation in source.limitations
                    ),
                    *(
                        inconsistency.description
                        for inconsistency in loaded.input_set.inconsistencies
                    ),
                }
            ),
            tuple(item.source_class for item in loaded.input_set.sources),
            "stable union of explicit dimension limitations",
            limitations=(
                "missingness and limitations are not converted to zero or an aggregate result",
            ),
            propagate_sources=False,
        ),
    )
    if "language_metrics" in final:
        language_receipt = validate_receipt(
            final["language_metrics"],
            files={
                path: content.decode("utf-8") if isinstance(content, bytes) else content
                for path, content in files.items()
            },
            context=final.get("language_metrics_context"),
        )
        if (
            final.get("language_metrics_context") is None
            or language_receipt["language"] != language
        ):
            raise ValueError("language analyzer context is missing or mismatched")
        if (
            "language-analyzer-receipt:" + language_receipt["id"]
            not in loaded.configuration.rules
        ):
            raise ValueError(
                "Core configuration does not bind the language analyzer receipt"
            )
        if language_receipt["baseline_files"] is not None:
            from codequalitybench.quality.language_metrics import _file_records

            if language_receipt["baseline_files"] != _file_records(
                baseline.get("files", {})
            ):
                raise ValueError("language analyzer baseline source mismatch")
        dimensions += (
            _dimension(
                loaded,
                "language_metrics",
                language_receipt,
                ("final_workspace",),
                "versioned source/config-bound raw language analyzer receipt; individual metric states retained",
                limitations=tuple(language_receipt["limitations"]),
            ),
        )
    receipt = CoreMetricReceipt.create(
        outcome_id=loaded.outcome.id,
        input_set_id=loaded.input_set.id,
        configuration_id=loaded.configuration.id,
        calibration_ids=loaded.configuration.calibration_ids,
        gate_snapshot=loaded.outcome.gate_snapshot,
        dimensions=dimensions,
        inconsistencies=loaded.input_set.inconsistencies,
    )
    report = QualityReport.create(receipt=receipt)
    return AnalysisResult(receipt, report, _artifact_bytes(receipt.to_dict()))
