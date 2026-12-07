"""One-way, trusted-local adaptation of frozen pilot observability artifacts.

This module intentionally reads bytes and inert JSON only.  It never imports a
pilot runtime, executes a trajectory, invokes a subprocess, or reaches a
provider.  The original source remains untouched and every adapted view is
identified separately from native observability records.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codequalitybench.identity import (
    artifact_content_digest,
    make_identity,
    make_observability_identity,
)

ADAPTER_VERSION = "1.0.0"
ADAPTED_VIEW_SCHEMA_VERSION = "1.0.0"
PILOT_ARTIFACT_KIND = "factoryflowbench-pilot-observation"
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")

_STRUCTURED_SUMMARY_FILES = frozenset(
    {
        "manifest.json",
        "readiness.json",
        "attempts.jsonl",
        "events.jsonl",
        "broker.audit.jsonl",
        "verifier.json",
        "usage.json",
        "cost.json",
        "report.json",
    }
)
_TRAJECTORY_FILES = frozenset(
    {"mini-swe-agent.trajectory.json", "trajectory.atif.json"}
)
_RESTRICTED_FILES = frozenset(
    {
        "controller.stdout.log",
        "controller.stderr.log",
        "patch.diff",
        "report.txt",
        "report.html",
    }
)
_INTEGRITY_FILES = frozenset({"secret-scan.json", "checksums.json"})
_FIXTURE_NAME_RE = re.compile(
    r"^(?:supported|lossy|ambiguous|rejected)-v[0-9][A-Za-z0-9._-]*\.json$"
)
_V1_FIELDS = frozenset(
    {
        "artifact_kind",
        "schema_version",
        "study",
        "task_lifecycle",
        "replicate",
        "treatment",
        "attempt",
        "status",
        "metrics",
    }
)
_V09_FIELDS = frozenset(
    {
        "artifact_kind",
        "schema_version",
        "study_name",
        "task",
        "replicate",
        "run_number",
        "arm",
        "result_status",
        "score",
        "diagnostic_note",
    }
)


class PilotAdaptationError(ValueError):
    """Raised when a pilot artifact cannot be safely interpreted."""


@dataclass(frozen=True)
class PilotAdaptation:
    """The adapted canonical-shaped view and its immutable migration receipt."""

    adapted_view: dict[str, Any] | None
    receipt: dict[str, Any]


def _safe_source_path(
    source: str | Path,
    trusted_root: str | Path,
) -> tuple[Path, str]:
    root_input = Path(trusted_root)
    try:
        root = root_input.resolve(strict=True)
    except OSError as exc:
        raise PilotAdaptationError("trusted root is not available") from exc
    if not root.is_dir():
        raise PilotAdaptationError("trusted root must be a directory")

    raw_source = str(source)
    if "\x00" in raw_source or "\\" in raw_source:
        raise PilotAdaptationError("source path is not a safe logical path")
    raw_path = Path(source)
    if any(part in {".", ".."} for part in raw_path.parts):
        raise PilotAdaptationError("source path contains traversal components")
    candidate = raw_path if raw_path.is_absolute() else root / raw_path
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise PilotAdaptationError("pilot source does not exist") from exc

    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise PilotAdaptationError(
            "pilot source must be under the trusted root"
        ) from exc

    current = root
    for component in relative.parts:
        current /= component
        if current.is_symlink():
            raise PilotAdaptationError("pilot source symlinks are not trusted")
    if not resolved.is_file():
        raise PilotAdaptationError("pilot source must be a regular file")

    logical_path = relative.as_posix()
    if (
        not logical_path
        or logical_path.startswith("/")
        or ".." in relative.parts
        or not re.fullmatch(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*", logical_path)
    ):
        raise PilotAdaptationError("pilot source path is not safe")
    return resolved, logical_path


def _read_payload(source: Path) -> Mapping[str, Any]:
    try:
        raw = source.read_bytes()
    except OSError as exc:
        raise PilotAdaptationError("pilot source cannot be read") from exc
    if source.suffix == ".jsonl":
        records: list[Any] = []
        for line_number, line in enumerate(raw.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise PilotAdaptationError(
                    f"pilot JSONL is malformed at line {line_number}"
                ) from exc
        return {"records": records, "schema_version": "1.0.0"}
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PilotAdaptationError("pilot source is not valid JSON") from exc
    if not isinstance(payload, Mapping):
        raise PilotAdaptationError("pilot source must contain a JSON object")
    return payload


def _version(payload: Mapping[str, Any]) -> str:
    version = payload.get("schema_version")
    if not isinstance(version, str) or _SEMVER_RE.fullmatch(version) is None:
        raise PilotAdaptationError("unsupported pilot schema version: unknown")
    if version not in {"0.9.0", "1.0.0"}:
        raise PilotAdaptationError(f"unsupported pilot schema version: {version}")
    return version


def _inventory_class(name: str) -> str:
    if name in _STRUCTURED_SUMMARY_FILES:
        return "structured_summary"
    if name in _TRAJECTORY_FILES:
        return "trajectory"
    if name in _RESTRICTED_FILES:
        return "restricted_reference"
    if name in _INTEGRITY_FILES:
        return "integrity_metadata"
    if _FIXTURE_NAME_RE.fullmatch(name):
        return "fixture"
    return "unknown"


def _source_metadata(
    logical_path: str,
    payload: Mapping[str, Any],
    source_bytes: bytes,
    inventory_class: str,
    version: str,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "path": logical_path,
        "checksum": artifact_content_digest(source_bytes),
        "size_bytes": len(source_bytes),
        "schema_version": version,
        "inventory_class": inventory_class,
    }
    artifact_kind = payload.get("artifact_kind")
    if isinstance(artifact_kind, str) and artifact_kind:
        metadata["artifact_kind"] = artifact_kind
    return metadata


def _operation(action: str, **fields: str) -> dict[str, Any]:
    operation: dict[str, Any] = {"action": action}
    operation.update(fields)
    return operation


def _number_operations(operations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        dict(operation, sequence=sequence)
        for sequence, operation in enumerate(operations)
    ]


def _validate_fields(payload: Mapping[str, Any], allowed: frozenset[str]) -> None:
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise PilotAdaptationError(
            "unknown pilot semantics: " + ", ".join(str(item) for item in unknown)
        )


def _require_string(payload: Mapping[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value:
        raise PilotAdaptationError(f"pilot field {field} must be a nonempty string")
    return value


def _require_metrics(
    payload: Mapping[str, Any], field: str = "metrics"
) -> dict[str, Any]:
    metrics = payload.get(field)
    if not isinstance(metrics, Mapping):
        raise PilotAdaptationError(f"pilot field {field} must be an object")
    copied: dict[str, Any] = {}
    for key, value in metrics.items():
        if not isinstance(key, str) or not isinstance(value, (bool, int, float, str)):
            raise PilotAdaptationError("pilot metrics must contain JSON scalar values")
        copied[key] = value
    return copied


def _view(
    source_metadata: Mapping[str, Any],
    *,
    fields: Mapping[str, Any],
) -> dict[str, Any]:
    view: dict[str, Any] = {
        "schema_version": ADAPTED_VIEW_SCHEMA_VERSION,
        "record_kind": "pilot-adapted-observability-view",
        "view_kind": "pilot-adapted-observability",
        "native": False,
        "adapted": True,
        "source_path": source_metadata["path"],
        "source_checksum": source_metadata["checksum"],
    }
    view.update(fields)
    view["id"] = make_identity("pilot-adapted-view", view)
    return view


def _receipt(
    source_metadata: Mapping[str, Any],
    *,
    disposition: str,
    operations: list[dict[str, Any]],
    introduced_missingness: list[dict[str, str]],
    adapted_view_id: str | None,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    source = dict(source_metadata)
    receipt: dict[str, Any] = {
        "schema_version": ADAPTER_VERSION,
        "record_kind": "pilot-adapter-receipt",
        "adapter_version": ADAPTER_VERSION,
        "disposition": disposition,
        "source": source,
        "legacy_source": dict(source),
        "operations": _number_operations(operations),
        "mapping_log": _number_operations(operations),
        "introduced_missingness": introduced_missingness,
        "adapted_view_id": adapted_view_id,
        "warnings": list(warnings or []),
    }
    receipt["id"] = make_observability_identity("pilot-adapter-receipt", receipt)
    return receipt


def _adapt_v1(
    payload: Mapping[str, Any], source_metadata: Mapping[str, Any]
) -> PilotAdaptation:
    _validate_fields(payload, _V1_FIELDS)
    required = (
        "study",
        "task_lifecycle",
        "replicate",
        "treatment",
        "attempt",
        "status",
    )
    values = {field: _require_string(payload, field) for field in required}
    metrics = _require_metrics(payload)
    operations = [
        _operation("mapping", legacy_field=field, canonical_field=f"{field}_label")
        for field in ("study", "task_lifecycle", "replicate", "treatment", "attempt")
    ]
    operations.append(
        _operation("mapping", legacy_field="status", canonical_field="status")
    )
    operations.append(
        _operation("mapping", legacy_field="metrics", canonical_field="metrics")
    )
    view = _view(
        source_metadata,
        fields={
            "study_label": values["study"],
            "task_lifecycle_label": values["task_lifecycle"],
            "replicate_label": values["replicate"],
            "treatment_label": values["treatment"],
            "attempt_label": values["attempt"],
            "status": values["status"],
            "metrics": metrics,
            "missingness": {},
        },
    )
    receipt = _receipt(
        source_metadata,
        disposition="supported",
        operations=operations,
        introduced_missingness=[],
        adapted_view_id=view["id"],
    )
    return PilotAdaptation(adapted_view=view, receipt=receipt)


def _adapt_v09(
    payload: Mapping[str, Any], source_metadata: Mapping[str, Any]
) -> PilotAdaptation:
    _validate_fields(payload, _V09_FIELDS)
    if "run_number" in payload and "replicate" not in payload:
        reason = "legacy run_number could mean replicate or attempt"
        introduced = [
            {"field": "replicate_label", "state": "unavailable", "reason": reason},
            {"field": "attempt_label", "state": "unavailable", "reason": reason},
        ]
        operations = [
            _operation(
                "warning",
                code="FFB-PILOT-AMBIGUOUS-RUN-NUMBER",
                reason=reason,
            ),
            _operation(
                "missingness",
                field="replicate_label",
                state="unavailable",
                reason=reason,
            ),
            _operation(
                "missingness",
                field="attempt_label",
                state="unavailable",
                reason=reason,
            ),
        ]
        receipt = _receipt(
            source_metadata,
            disposition="ambiguous",
            operations=operations,
            introduced_missingness=introduced,
            adapted_view_id=None,
            warnings=[
                "legacy run_number has no unambiguous replicate or attempt meaning"
            ],
        )
        return PilotAdaptation(adapted_view=None, receipt=receipt)

    required = ("study_name", "task", "replicate", "arm", "result_status", "score")
    values = {field: _require_string(payload, field) for field in required}
    operations = [
        _operation("mapping", legacy_field="study_name", canonical_field="study_label"),
        _operation(
            "mapping", legacy_field="task", canonical_field="task_lifecycle_label"
        ),
        _operation(
            "mapping", legacy_field="replicate", canonical_field="replicate_label"
        ),
        _operation("mapping", legacy_field="arm", canonical_field="treatment_label"),
        _operation("mapping", legacy_field="result_status", canonical_field="status"),
        _operation(
            "default",
            field="attempt_label",
            reason="legacy pilot did not identify attempts",
        ),
        _operation(
            "transformation", legacy_field="score", canonical_field="legacy_score"
        ),
        _operation(
            "omission",
            field="diagnostic_note",
            reason="free-form diagnostics are not canonical evidence",
        ),
        _operation(
            "missingness",
            field="reviewer_receipt",
            state="not_collected",
            reason="legacy pilot did not collect blinded reviewer receipts",
        ),
        _operation(
            "warning",
            code="FFB-PILOT-LOSSY-DIAGNOSTICS",
            reason="legacy free-form diagnostics were omitted",
        ),
    ]
    missingness = {
        "reviewer_receipt": "not_collected",
    }
    introduced = [
        {
            "field": "reviewer_receipt",
            "state": "not_collected",
            "reason": "legacy pilot did not collect blinded reviewer receipts",
        }
    ]
    view = _view(
        source_metadata,
        fields={
            "study_label": values["study_name"],
            "task_lifecycle_label": values["task"],
            "replicate_label": values["replicate"],
            "treatment_label": values["arm"],
            "attempt_label": "attempt-0",
            "status": values["result_status"],
            "metrics": {"legacy_score": values["score"]},
            "missingness": missingness,
        },
    )
    receipt = _receipt(
        source_metadata,
        disposition="lossy",
        operations=operations,
        introduced_missingness=introduced,
        adapted_view_id=view["id"],
        warnings=["legacy free-form diagnostics were omitted from the adapted view"],
    )
    return PilotAdaptation(adapted_view=view, receipt=receipt)


def _metadata_only(
    payload: Mapping[str, Any], source_metadata: Mapping[str, Any], disposition: str
) -> PilotAdaptation:
    operation = _operation(
        "warning",
        code=(
            "FFB-PILOT-RESTRICTED-REFERENCE"
            if disposition == "restricted_reference"
            else "FFB-PILOT-INTEGRITY-METADATA"
        ),
        reason=(
            "legacy artifact is reference-only and cannot be distributed as adapted evidence"
            if disposition == "restricted_reference"
            else "legacy artifact records integrity metadata only"
        ),
    )
    receipt = _receipt(
        source_metadata,
        disposition=disposition,
        operations=[operation],
        introduced_missingness=[],
        adapted_view_id=None,
        warnings=[operation["reason"]],
    )
    return PilotAdaptation(adapted_view=None, receipt=receipt)


def _adapt_inventory(
    payload: Mapping[str, Any],
    source_metadata: Mapping[str, Any],
    inventory_class: str,
) -> PilotAdaptation:
    """Expose recognized inventory files without guessing their legacy meaning."""

    is_trajectory = inventory_class == "trajectory"
    records = payload.get("records")
    fields: dict[str, Any] = {
        "inventory_class": inventory_class,
        "provenance_only": is_trajectory,
        "missingness": {},
    }
    operations = [
        _operation(
            "mapping",
            legacy_field="artifact_bytes",
            canonical_field="source_artifact",
        )
    ]
    if isinstance(records, list):
        fields["record_count"] = len(records)
        operations.append(
            _operation(
                "mapping", legacy_field="records", canonical_field="record_count"
            )
        )
    if is_trajectory:
        disposition = "lossy"
        operations.append(
            _operation(
                "warning",
                code="FFB-PILOT-LOSSY-TRAJECTORY",
                reason="legacy trajectory is retained as provenance only",
            )
        )
    else:
        disposition = "supported"
    view = _view(source_metadata, fields=fields)
    receipt = _receipt(
        source_metadata,
        disposition=disposition,
        operations=operations,
        introduced_missingness=[],
        adapted_view_id=view["id"],
        warnings=(
            ["legacy trajectory is retained as provenance only"]
            if is_trajectory
            else []
        ),
    )
    return PilotAdaptation(adapted_view=view, receipt=receipt)


def adapt_pilot_observability(
    source: str | Path,
    *,
    trusted_root: str | Path | None = None,
) -> PilotAdaptation:
    """Read one recognized pilot artifact and emit a deterministic adapted view.

    ``trusted_root`` defines the only filesystem boundary and is mandatory. Absolute
    input paths are accepted solely when they resolve beneath that root, and source bytes
    are never rewritten. Unknown schema versions, fields, paths, and ambiguous legacy
    meanings fail closed before a view is produced.
    """

    if trusted_root is None:
        raise PilotAdaptationError("trusted root is required")
    root = Path(trusted_root)
    resolved, logical_path = _safe_source_path(source, root)
    try:
        source_bytes = resolved.read_bytes()
    except OSError as exc:
        raise PilotAdaptationError("pilot source cannot be read") from exc
    inventory_class = _inventory_class(resolved.name)
    if inventory_class == "unknown":
        raise PilotAdaptationError(f"unknown pilot artifact path: {resolved.name}")
    try:
        payload = _read_payload(resolved)
    except PilotAdaptationError:
        if inventory_class not in {"restricted_reference", "integrity_metadata"}:
            raise
        payload = {"schema_version": "1.0.0"}
    artifact_kind = payload.get("artifact_kind")
    if (
        inventory_class == "fixture"
        and artifact_kind is not None
        and artifact_kind != PILOT_ARTIFACT_KIND
    ):
        raise PilotAdaptationError("unsupported pilot artifact kind")
    version = _version(payload)
    source_metadata = _source_metadata(
        logical_path,
        payload,
        source_bytes,
        inventory_class,
        version,
    )

    if inventory_class == "restricted_reference":
        return _metadata_only(payload, source_metadata, "restricted_reference")
    if inventory_class == "integrity_metadata":
        return _metadata_only(payload, source_metadata, "metadata_only")
    if inventory_class in {"structured_summary", "trajectory"}:
        return _adapt_inventory(payload, source_metadata, inventory_class)
    if version == "1.0.0":
        return _adapt_v1(payload, source_metadata)
    return _adapt_v09(payload, source_metadata)


__all__ = [
    "ADAPTED_VIEW_SCHEMA_VERSION",
    "ADAPTER_VERSION",
    "PilotAdaptation",
    "PilotAdaptationError",
    "adapt_pilot_observability",
]
