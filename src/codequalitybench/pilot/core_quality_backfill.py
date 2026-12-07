"""Explicit offline backfill for the two retained Luna replicate-0003 cells.

This module is intentionally not registered with the public CLI. It only validates
caller-supplied local paths and delegates to the deterministic Core postprocessor.
"""

from __future__ import annotations

from pathlib import Path

from codequalitybench.quality.inputs import InputValidationError, load_retained_input
from codequalitybench.quality.postprocess import (
    CoreAttachmentResult,
    CorePostprocessError,
    attach_core_quality,
)

_POLICY_ID = "private-pilot-v1"
_ALLOWED_TASKS = frozenset(
    {"simple-001-diagnostic-bag", "simple-002-canonical-header-map"}
)
_MODEL = "gpt-5.6-luna"
_EFFORT = "max"
_REPLICATE = "replicate-0003"
_ATTEMPT = 1


class LunaBackfillError(RuntimeError):
    """Raised before or during a fail-closed local Luna backfill."""


def _require_explicit_local_paths(
    *, retained_root: Path, input_root: Path, output_root: Path
) -> None:
    for label, path in (
        ("retained root", retained_root),
        ("input root", input_root),
        ("output root", output_root),
    ):
        if not path.is_absolute():
            raise LunaBackfillError(f"{label} must be an explicit absolute path")
        if path.is_symlink():
            raise LunaBackfillError(f"{label} must not be a symlink")

    try:
        retained = retained_root.resolve(strict=True)
        source = input_root.resolve(strict=True)
    except OSError as exc:
        raise LunaBackfillError("retained and input roots must already exist") from exc
    if not retained.is_dir() or not source.is_dir():
        raise LunaBackfillError("retained and input roots must be directories")
    if not source.is_relative_to(retained):
        raise LunaBackfillError("input root must be inside the retained root")

    expected_output = retained / "core-quality"
    if output_root.absolute() != expected_output:
        raise LunaBackfillError(
            "output root must be the explicit retained core-quality directory"
        )
    if output_root.exists() and not output_root.is_dir():
        raise LunaBackfillError("output root must be a directory when it exists")


def backfill_luna_replicate_0003(
    *,
    repository: Path,
    retained_root: Path,
    input_root: Path,
    output_root: Path,
    outcome_id: str,
    policy_id: str,
    task_id: str,
    model: str,
    reasoning_effort: str,
    replicate_id: str,
    attempt: int,
    retention_status: str,
) -> CoreAttachmentResult:
    """Backfill one exact retained Luna cell using local immutable evidence only."""

    if (
        policy_id != _POLICY_ID
        or task_id not in _ALLOWED_TASKS
        or model != _MODEL
        or reasoning_effort != _EFFORT
        or replicate_id != _REPLICATE
        or attempt != _ATTEMPT
        or retention_status != "retained"
    ):
        raise LunaBackfillError(
            "backfill binding is not one exact retained Luna replicate-0003 cell"
        )
    _require_explicit_local_paths(
        retained_root=retained_root,
        input_root=input_root,
        output_root=output_root,
    )
    try:
        loaded = load_retained_input(input_root)
    except InputValidationError as exc:
        raise LunaBackfillError("retained Core input validation failed") from exc
    invalid_sources = tuple(
        source.source_class
        for source in loaded.input_set.sources
        if source.validation_status == "invalid"
    )
    if invalid_sources:
        raise LunaBackfillError(
            "retained Core source identity or digest drifted: "
            + ", ".join(invalid_sources)
        )
    try:
        result = attach_core_quality(
            repository=repository,
            retained_root=retained_root,
            input_root=input_root,
            outcome_id=outcome_id,
            policy_id=policy_id,
            task_id=task_id,
            model=model,
            reasoning_effort=reasoning_effort,
            replicate_id=replicate_id,
            attempt=attempt,
            retention_status=retention_status,
        )
    except CorePostprocessError as exc:
        raise LunaBackfillError("offline Luna backfill failed closed") from exc
    if result.attachment_path.parent != output_root:
        raise LunaBackfillError(
            "Core postprocessor wrote outside the explicit output root"
        )
    return result


__all__ = [
    "LunaBackfillError",
    "backfill_luna_replicate_0003",
]
