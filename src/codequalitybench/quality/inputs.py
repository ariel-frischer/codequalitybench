"""Fail-closed intake for explicit retained-outcome Core manifests.

This module reads only caller-selected regular files below one trusted local root.
It never invokes Git, a subprocess, a retained workspace, a network, credentials,
a model, an agent, a provider, a judge, or benchmark execution.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from codequalitybench.evidence.maintenance_tree import (
    PrivateTreeCapability,
    SnapshotFile,
    TreeSnapshot,
    TrustedTreeScope,
    build_tree_evidence,
    capture_tree,
)
from codequalitybench.identity import artifact_content_digest, make_identity
from codequalitybench.quality.models import (
    REQUIRED_SOURCE_CLASSES,
    AnalysisConfiguration,
    CoreAnalysisInputSet,
    Disposition,
    DispositionState,
    GateSnapshot,
    Inconsistency,
    RetainedOutcome,
    SourceDescriptor,
)

_SOURCE_DIMENSIONS: dict[str, tuple[str, ...]] = {
    "pristine_baseline": ("patch_geometry",),
    "model_patch": (
        "patch_geometry",
        "classification",
        "dependency_churn",
        "public_api_churn",
        "scope_observations",
        "test_strength",
    ),
    "final_workspace": ("patch_geometry", "raw_loc", "complexity", "duplication"),
    "verifier_results": ("native_checks", "test_strength"),
    "lifecycle_results": ("lifecycle",),
    "trajectories": ("process_rework",),
    "controller_summary": ("resources",),
    "broker_audit": ("resources",),
    "runtime_metadata": ("resources",),
}
_ALLOWED_MANIFEST_KEYS = {
    "schema_version",
    "record_kind",
    "outcome",
    "configuration",
    "sources",
    "expected",
}
_ALLOWED_OUTCOME_KEYS = {"id", "retention_status", "gate_snapshot"}
_ALLOWED_SOURCE_KEYS = {
    "source_class",
    "relationship",
    "disposition",
    "artifact_id",
    "content_digest",
    "logical_path",
    "validation_status",
    "limitations",
}


class InputValidationError(ValueError):
    """Raised before analysis when retained input authority or paths are unsafe."""


@dataclass(frozen=True, slots=True)
class LoadedCoreInput:
    outcome: RetainedOutcome
    configuration: AnalysisConfiguration
    input_set: CoreAnalysisInputSet
    source_bytes: Mapping[str, bytes]


def _object(value: object, field_name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise InputValidationError(f"{field_name} must be a JSON object")
    return value


def _array_of_text(value: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise InputValidationError(
            f"{field_name} must be an array of non-empty strings"
        )
    return tuple(value)


def _reject_unknown(
    document: Mapping[str, Any], allowed: set[str], field_name: str
) -> None:
    unknown = sorted(set(document) - allowed)
    if unknown:
        raise InputValidationError(f"{field_name} has unknown fields: {unknown}")


def _safe_regular_file(root: Path, logical_path: str, field_name: str) -> Path:
    if not logical_path or logical_path.startswith(("/", "~")) or "\\" in logical_path:
        raise InputValidationError(f"{field_name} must be a safe root-relative path")
    parts = Path(logical_path).parts
    if any(part in {"", ".", ".."} for part in parts):
        raise InputValidationError(f"{field_name} must be a safe root-relative path")
    candidate = root.joinpath(*parts)
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise InputValidationError(
                f"{field_name} must resolve to a regular file, not a symlink"
            )
    try:
        resolved = candidate.resolve(strict=True)
    except (FileNotFoundError, OSError) as exc:
        raise InputValidationError(
            f"{field_name} does not identify a retained regular file"
        ) from exc
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise InputValidationError(
            f"{field_name} must resolve to a regular file below the trusted root"
        )
    return resolved


def _load_json_file(path: Path, field_name: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_bytes())
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputValidationError(f"{field_name} must be valid retained JSON") from exc
    return _object(value, field_name)


def _configuration(document: dict[str, Any]) -> AnalysisConfiguration:
    allowed = {
        "id",
        "schema_version",
        "record_kind",
        "analyzer_name",
        "analyzer_version",
        "classification_profile_id",
        "calibration_ids",
        "rules",
    }
    _reject_unknown(document, allowed, "configuration")
    required = allowed - {"id"}
    missing = sorted(required - set(document))
    if missing:
        raise InputValidationError(
            f"configuration is missing required fields: {missing}"
        )
    if document.get("record_kind") != "core-analysis-configuration":
        raise InputValidationError("configuration record_kind is invalid")
    try:
        result = AnalysisConfiguration(
            schema_version=str(document["schema_version"]),
            analyzer_name=str(document["analyzer_name"]),
            analyzer_version=str(document["analyzer_version"]),
            classification_profile_id=str(document["classification_profile_id"]),
            calibration_ids=_array_of_text(
                document["calibration_ids"], "configuration.calibration_ids"
            ),
            rules=_array_of_text(document["rules"], "configuration.rules"),
        )
    except (TypeError, ValueError) as exc:
        raise InputValidationError(f"configuration is invalid: {exc}") from exc
    declared_id = document.get("id")
    if not isinstance(declared_id, str) or declared_id != result.id:
        raise InputValidationError(
            "configuration identity does not match canonical content"
        )
    return result


def _gate_snapshot(
    document: dict[str, Any], *, allow_unknown: bool = False
) -> GateSnapshot:
    expected = {
        "correctness",
        "safety",
        "eligibility",
        "retention",
        "maintainability_acceptance",
    }
    _reject_unknown(document, expected, "outcome.gate_snapshot")
    if set(document) != expected:
        raise InputValidationError("outcome.gate_snapshot is incomplete")
    if any(
        type(document[key]) is not bool
        and not (allow_unknown and document[key] is None)
        for key in ("correctness", "safety")
    ):
        raise InputValidationError("gate correctness and safety must be booleans")
    try:
        return GateSnapshot(
            correctness=document["correctness"],
            safety=document["safety"],
            eligibility=str(document["eligibility"]),
            retention=str(document["retention"]),
            maintainability_acceptance=str(document["maintainability_acceptance"]),
        )
    except ValueError as exc:
        raise InputValidationError(f"outcome gate snapshot is invalid: {exc}") from exc


def _outcome(
    document: dict[str, Any], *, allow_unknown: bool = False
) -> RetainedOutcome:
    _reject_unknown(document, _ALLOWED_OUTCOME_KEYS, "outcome")
    if set(document) != _ALLOWED_OUTCOME_KEYS:
        raise InputValidationError(
            "outcome requires identity, retention, and gate snapshot"
        )
    if document.get("retention_status") != "retained":
        raise InputValidationError(
            "Core intake requires an explicitly retained outcome"
        )
    try:
        return RetainedOutcome(
            id=str(document["id"]),
            retention_status=str(document["retention_status"]),
            gate_snapshot=_gate_snapshot(
                _object(document["gate_snapshot"], "outcome.gate_snapshot"),
                allow_unknown=allow_unknown,
            ),
        )
    except ValueError as exc:
        raise InputValidationError(f"outcome is invalid: {exc}") from exc


def _declared_descriptor(
    source_class: str, document: dict[str, Any]
) -> SourceDescriptor:
    _reject_unknown(document, _ALLOWED_SOURCE_KEYS, f"sources.{source_class}")
    required = {
        "source_class",
        "relationship",
        "disposition",
        "validation_status",
        "limitations",
    }
    missing = sorted(required - set(document))
    if missing:
        raise InputValidationError(
            f"sources.{source_class} is missing fields: {missing}"
        )
    if document.get("source_class") != source_class:
        raise InputValidationError(
            f"sources.{source_class} has a mismatched source_class"
        )
    disposition_doc = _object(
        document["disposition"], f"sources.{source_class}.disposition"
    )
    if set(disposition_doc) != {"state", "reason"}:
        raise InputValidationError(
            f"sources.{source_class}.disposition has an invalid shape"
        )
    try:
        return SourceDescriptor(
            source_class=source_class,
            relationship=str(document["relationship"]),
            disposition=Disposition(
                DispositionState(str(disposition_doc["state"])),
                str(disposition_doc["reason"]),
            ),
            artifact_id=document.get("artifact_id"),
            content_digest=document.get("content_digest"),
            logical_path=document.get("logical_path"),
            validation_status=str(document["validation_status"]),
            limitations=_array_of_text(
                document["limitations"], f"sources.{source_class}.limitations"
            ),
        )
    except (TypeError, ValueError) as exc:
        raise InputValidationError(f"sources.{source_class} is invalid: {exc}") from exc


def _invalid_descriptor(
    declared: SourceDescriptor,
    *,
    actual_digest: str,
    reason: str,
    limitations: tuple[str, ...],
) -> SourceDescriptor:
    return SourceDescriptor(
        source_class=declared.source_class,
        relationship=declared.relationship,
        disposition=Disposition(DispositionState.INVALID, reason),
        artifact_id=make_identity(
            "evidence-artifact",
            {"source_class": declared.source_class, "content_digest": actual_digest},
        ),
        content_digest=actual_digest,
        logical_path=declared.logical_path,
        validation_status="invalid",
        limitations=limitations,
    )


def _inconsistency(
    *,
    code: str,
    descriptor: SourceDescriptor,
    dimensions: tuple[str, ...],
    description: str,
) -> Inconsistency:
    reference = descriptor.artifact_id
    if reference is None:
        reference = make_identity(
            "evidence-artifact",
            {
                "source_class": descriptor.source_class,
                "disposition": descriptor.disposition.to_dict(),
            },
        )
    return Inconsistency(
        code=code,
        source_references=(reference,),
        affected_dimensions=dimensions,
        description=description,
    )


def load_retained_input(
    evidence_root: str | Path,
    *,
    manifest_path: str = "manifest.json",
    whole_tree_scope: TrustedTreeScope | None = None,
    whole_tree_baseline: TreeSnapshot | None = None,
    owned_parent: PrivateTreeCapability | None = None,
) -> LoadedCoreInput:
    """Load one explicit retained manifest using deterministic local file reads only."""

    captured = None
    root = Path(evidence_root)
    if (
        owned_parent is not None
        or whole_tree_scope is not None
        or whole_tree_baseline is not None
    ):
        if (
            not isinstance(owned_parent, PrivateTreeCapability)
            or manifest_path != "manifest.json"
        ):
            raise InputValidationError(
                "whole-tree intake requires explicit private descriptor and fixed manifest"
            )
        paths = (
            "manifest.json",
            "artifacts/pristine-baseline.json",
            "artifacts/model.patch",
            "artifacts/final-workspace.json",
            "artifacts/lifecycle-results.json",
        )
        projection_scope = TrustedTreeScope.from_paths(
            baseline_paths=paths,
            final_paths=paths,
            source_paths=(),
            config_paths=paths,
            test_paths=(),
            allowed_changes=(),
        )
        captured = capture_tree(
            str(evidence_root), projection_scope, owned_parent=owned_parent
        ).mapping()
        manifest = _object(json.loads(captured[manifest_path].data), "manifest")
    else:
        root = root.resolve(strict=True)
        if not root.is_dir():
            raise InputValidationError(
                "evidence_root must be an existing trusted directory"
            )
        manifest_file = _safe_regular_file(root, manifest_path, "manifest_path")
        manifest = _load_json_file(manifest_file, "manifest")
    _reject_unknown(manifest, _ALLOWED_MANIFEST_KEYS, "manifest")
    required = _ALLOWED_MANIFEST_KEYS - {"expected"}
    missing = sorted(required - set(manifest))
    if missing:
        raise InputValidationError(f"manifest is missing required fields: {missing}")
    if (
        manifest.get("schema_version") not in {"1.0.0", "1.1.0"}
        or manifest.get("record_kind") != "core-retained-outcome-manifest"
    ):
        raise InputValidationError(
            "manifest schema_version or record_kind is unsupported"
        )

    outcome = _outcome(
        _object(manifest["outcome"], "outcome"),
        allow_unknown=manifest["schema_version"] == "1.1.0",
    )
    configuration = _configuration(_object(manifest["configuration"], "configuration"))
    source_documents = _object(manifest["sources"], "sources")
    if set(source_documents) != set(REQUIRED_SOURCE_CLASSES):
        missing_sources = sorted(set(REQUIRED_SOURCE_CLASSES) - set(source_documents))
        extra_sources = sorted(set(source_documents) - set(REQUIRED_SOURCE_CLASSES))
        raise InputValidationError(
            f"manifest must declare every required source class; missing={missing_sources}, extra={extra_sources}"
        )

    descriptors: dict[str, SourceDescriptor] = {}
    retained_bytes: dict[str, bytes] = {}
    inconsistencies: list[Inconsistency] = []
    parsed_documents: dict[str, dict[str, Any]] = {}

    for source_class in REQUIRED_SOURCE_CLASSES:
        declared = _declared_descriptor(
            source_class,
            _object(source_documents[source_class], f"sources.{source_class}"),
        )
        if declared.disposition.state not in {
            DispositionState.OBSERVED,
            DispositionState.PASS,
            DispositionState.FAIL,
        }:
            descriptors[source_class] = declared
            continue
        if declared.logical_path is None or declared.content_digest is None:
            raise InputValidationError(
                f"observed source {source_class} lacks a path or digest"
            )
        if captured is not None:
            if declared.logical_path not in captured:
                raise InputValidationError(
                    "source path outside captured whole-tree projection"
                )
            content = captured[declared.logical_path].data
        else:
            path = _safe_regular_file(
                root, declared.logical_path, f"sources.{source_class}.logical_path"
            )
            content = path.read_bytes()
        actual_digest = artifact_content_digest(content)
        actual_artifact_id = make_identity(
            "evidence-artifact",
            {"source_class": source_class, "content_digest": actual_digest},
        )
        descriptor = declared
        if actual_digest != declared.content_digest:
            descriptor = _invalid_descriptor(
                declared,
                actual_digest=actual_digest,
                reason="retained exact bytes do not match the declared digest",
                limitations=("metrics derived from this source are invalid",),
            )
            inconsistencies.append(
                _inconsistency(
                    code="source-digest-mismatch",
                    descriptor=descriptor,
                    dimensions=_SOURCE_DIMENSIONS[source_class],
                    description=f"{source_class} exact-byte digest differs from the manifest",
                )
            )
        elif declared.artifact_id != actual_artifact_id:
            descriptor = _invalid_descriptor(
                declared,
                actual_digest=actual_digest,
                reason="artifact identity does not bind the declared source bytes",
                limitations=("metrics derived from this source are invalid",),
            )
            inconsistencies.append(
                _inconsistency(
                    code="source-identity-mismatch",
                    descriptor=descriptor,
                    dimensions=_SOURCE_DIMENSIONS[source_class],
                    description=f"{source_class} artifact identity differs from canonical exact-byte identity",
                )
            )
        descriptors[source_class] = descriptor
        if source_class != "model_patch":
            try:
                parsed = json.loads(content)
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            if not isinstance(parsed, dict):
                descriptor = _invalid_descriptor(
                    descriptor,
                    actual_digest=actual_digest,
                    reason="retained source is not a valid JSON object",
                    limitations=("metrics derived from this source are invalid",),
                )
                descriptors[source_class] = descriptor
                inconsistencies.append(
                    _inconsistency(
                        code="source-malformed",
                        descriptor=descriptor,
                        dimensions=_SOURCE_DIMENSIONS[source_class],
                        description=f"{source_class} is not a valid retained JSON object",
                    )
                )
            else:
                parsed_documents[source_class] = parsed
                related_outcome = parsed.get("outcome_id")
                if related_outcome is not None and related_outcome != outcome.id:
                    descriptor = _invalid_descriptor(
                        descriptor,
                        actual_digest=actual_digest,
                        reason="source relationship names a different retained outcome",
                        limitations=(
                            "outcome-bound metrics from this source are invalid",
                        ),
                    )
                    descriptors[source_class] = descriptor
                    inconsistencies.append(
                        _inconsistency(
                            code="source-outcome-mismatch",
                            descriptor=descriptor,
                            dimensions=_SOURCE_DIMENSIONS[source_class],
                            description=f"{source_class} names an outcome other than the retained target",
                        )
                    )
        if descriptors[source_class].validation_status == "valid":
            retained_bytes[source_class] = content

    patch_descriptor = descriptors["model_patch"]
    final_document = parsed_documents.get("final_workspace")
    if (
        final_document is not None
        and patch_descriptor.content_digest is not None
        and final_document.get("submitted_patch_digest")
        != patch_descriptor.content_digest
    ):
        inconsistencies.append(
            _inconsistency(
                code="patch-tree-mismatch",
                descriptor=patch_descriptor,
                dimensions=("patch_geometry", "classification", "churn"),
                description="final workspace manifest does not bind the submitted model.patch digest",
            )
        )

    baseline_document = parsed_documents.get("pristine_baseline")
    explicit_tree = any(
        isinstance(document, dict)
        and (
            document.get("capture_scope") not in {None, "legacy_single_file"}
            or "tree_evidence" in document
        )
        for document in (baseline_document, final_document)
    )
    if explicit_tree or whole_tree_scope is not None or whole_tree_baseline is not None:
        if captured is None:
            raise InputValidationError(
                "whole-tree source requires descriptor-captured projection"
            )
        if not all(
            name in retained_bytes
            for name in ("pristine_baseline", "model_patch", "final_workspace")
        ):
            raise InputValidationError("incomplete whole-tree retained source set")
        if whole_tree_scope is None or whole_tree_baseline is None:
            raise InputValidationError(
                "whole-tree scope and independent baseline required"
            )
        validate_whole_tree_documents(
            baseline_document,
            final_document,
            retained_bytes["model_patch"],
            scope=whole_tree_scope,
            independent_baseline=whole_tree_baseline,
        )

    input_set = CoreAnalysisInputSet.create(
        outcome_id=outcome.id,
        configuration_id=configuration.id,
        sources=tuple(descriptors[name] for name in REQUIRED_SOURCE_CLASSES),
        inconsistencies=tuple(inconsistencies),
    )
    return LoadedCoreInput(
        outcome=outcome,
        configuration=configuration,
        input_set=input_set,
        source_bytes=MappingProxyType(dict(sorted(retained_bytes.items()))),
    )


def validate_whole_tree_documents(
    baseline,
    final,
    patch: bytes,
    *,
    scope: TrustedTreeScope,
    independent_baseline: TreeSnapshot,
) -> None:
    """Pure independent correspondence for retained complete source/config/test bytes."""
    if not isinstance(scope, TrustedTreeScope) or not isinstance(
        independent_baseline, TreeSnapshot
    ):
        raise InputValidationError(
            "independent whole-tree trust required, no legacy fallback"
        )
    try:

        def snapshot(document):
            if document["capture_scope"] != "whole_tree_v1" or set(
                document["files"]
            ) != set(document["modes"]):
                raise ValueError("whole-tree version or mode inventory mismatch")
            return TreeSnapshot(
                tuple(
                    SnapshotFile(p, data.encode(), document["modes"][p])
                    for p, data in document["files"].items()
                )
            )

        before, after = snapshot(baseline), snapshot(final)
        if before != independent_baseline:
            raise ValueError("retained baseline is not independent baseline")
        evidence = build_tree_evidence(
            independent_baseline, after, scope=scope, patch=patch
        )
        expected = json.loads(json.dumps(asdict(evidence)))
        if (
            final["tree_evidence"] != expected
            or final["submitted_patch_digest"] != artifact_content_digest(patch)
            or final["file_classes"]
            != {entry.path: entry.role for entry in evidence.final_manifest}
        ):
            raise ValueError("whole-tree evidence or classifications mismatch")
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise InputValidationError(
            "invalid explicit whole-tree evidence, no fallback"
        ) from error
