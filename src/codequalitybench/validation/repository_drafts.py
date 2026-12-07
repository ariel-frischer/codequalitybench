"""Strict offline validation for experimental repository-task lifecycle drafts."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from codequalitybench.identity import artifact_content_digest, verify_identity
from codequalitybench.repository_task_drafts import (
    lifecycle_stage_files,
    lifecycle_stage_names,
)
from codequalitybench.validation.babel_draft import validate_babel_draft
from codequalitybench.validation.diagnostics import Diagnostic
from codequalitybench.validation.task_latitude import validate_lifecycle_latitude
from codequalitybench.validation.task_rules import validate_task_rules

_BASE_RECORDS: tuple[tuple[str, str], ...] = (
    ("metadata/lifecycle.json", "task-lifecycle"),
    ("metadata/provenance.json", "corpus-provenance"),
    ("metadata/snapshot.json", "repository-snapshot"),
    ("metadata/task.json", "task"),
)


def _stage_names(package: Path) -> tuple[str, ...]:
    """Stage names implied by the lifecycle record; a malformed record means two."""
    try:
        stage_ids = json.loads((package / "metadata/lifecycle.json").read_text())[
            "stage_ids"
        ]
    except (OSError, ValueError, KeyError, TypeError):
        return lifecycle_stage_names(2)
    if not isinstance(stage_ids, list) or len(stage_ids) < 2:
        return lifecycle_stage_names(2)
    return lifecycle_stage_names(len(stage_ids))


def _records(names: tuple[str, ...]) -> tuple[tuple[str, str], ...]:
    files = [lifecycle_stage_files(name) for name in names]
    return (
        *_BASE_RECORDS,
        *((item.stage_record, "lifecycle-stage") for item in files),
        *((item.verifier_record, "verifier") for item in files),
    )


_RECEIPT_PATH = "results/identity-validation-v1.json"
_STRICT_DRAFT_IDS = frozenset({"tinydb-transaction-lifecycle-v2"})


def _diagnostic(path: Path, message: str) -> Diagnostic:
    return Diagnostic("FFB-REPOSITORY-DRAFT-IDENTITY", str(path), message)


def _load_json(path: Path, diagnostics: list[Diagnostic]) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        diagnostics.append(_diagnostic(path, f"cannot load JSON: {exc}"))
        return None
    if not isinstance(value, dict):
        diagnostics.append(_diagnostic(path, "top-level JSON value must be an object"))
        return None
    return value


def _record(
    package: Path,
    relative: str,
    expected_kind: str,
    diagnostics: list[Diagnostic],
) -> dict[str, Any] | None:
    path = package / relative
    if path.is_symlink() or not path.is_file():
        diagnostics.append(_diagnostic(path, "required record is missing or symlinked"))
        return None
    value = _load_json(path, diagnostics)
    if value is not None and not verify_identity(value, expected_kind=expected_kind):
        diagnostics.append(
            _diagnostic(path, f"{expected_kind} identity is not canonical")
        )
    return value


def _equal(
    diagnostics: list[Diagnostic],
    path: Path,
    field: str,
    actual: object,
    expected: object,
) -> None:
    if actual != expected:
        diagnostics.append(
            _diagnostic(path, f"{field} does not match referenced identity")
        )


def _current_bindings(records: Mapping[str, Any]) -> dict[str, str]:
    lifecycle = records["lifecycle"]
    stages = records["stages"]
    verifiers = records["verifiers"]
    bindings = {
        "future_stage_id": str(stages[1]["id"]),
        "initial_stage_id": str(stages[0]["id"]),
        "lifecycle_id": str(lifecycle["id"]),
        "provenance_id": str(records["provenance"]["id"]),
        "sealed_verifier_id": str(verifiers[1]["id"]),
        "snapshot_id": str(records["snapshot"]["id"]),
        "task_id": str(records["task"]["id"]),
        "visible_verifier_id": str(verifiers[0]["id"]),
    }
    # Two-stage bindings keep their historical keys; later stages add their own.
    for number in range(3, len(stages) + 1):
        bindings[f"stage{number}_stage_id"] = str(stages[number - 1]["id"])
        bindings[f"stage{number}_verifier_id"] = str(verifiers[number - 1]["id"])
    return bindings


def _validate_manifest(
    package: Path, draft: Mapping[str, Any], diagnostics: list[Diagnostic]
) -> None:
    declared = draft.get("file_digests")
    draft_path = package / "draft.json"
    if not isinstance(declared, Mapping):
        diagnostics.append(_diagnostic(draft_path, "file_digests must be an object"))
        return
    actual: dict[str, Path] = {}
    for path in package.rglob("*"):
        if path.is_symlink():
            diagnostics.append(
                _diagnostic(path, "draft package must not contain symlinks")
            )
        elif path.is_file() and path.relative_to(package).as_posix() != "draft.json":
            actual[path.relative_to(package).as_posix()] = path
    if set(declared) != set(actual):
        diagnostics.append(
            _diagnostic(
                draft_path,
                "file_digests must enumerate every package file except draft.json",
            )
        )
    for relative, path in actual.items():
        expected = declared.get(relative)
        if expected != artifact_content_digest(path.read_bytes()):
            diagnostics.append(_diagnostic(path, "file digest does not match manifest"))


def validate_repository_task_draft(package: Path) -> list[Diagnostic]:
    """Validate one inert repository-task draft and its complete identity graph."""

    package = package.resolve()
    diagnostics: list[Diagnostic] = []
    draft_path = package / "draft.json"
    draft = _load_json(draft_path, diagnostics)
    if draft is None:
        return diagnostics

    names = _stage_names(package)
    stage_files = [lifecycle_stage_files(name) for name in names]
    diagnostics.extend(validate_task_rules(package, draft, names, stage_files))
    required = _records(names)
    loaded: dict[str, dict[str, Any]] = {}
    for relative, kind in required:
        value = _record(package, relative, kind, diagnostics)
        if value is not None:
            loaded[relative] = value
    if len(loaded) != len(required):
        _validate_manifest(package, draft, diagnostics)
        return diagnostics

    records: dict[str, Any] = {
        "lifecycle": loaded["metadata/lifecycle.json"],
        "provenance": loaded["metadata/provenance.json"],
        "snapshot": loaded["metadata/snapshot.json"],
        "task": loaded["metadata/task.json"],
        "stages": tuple(loaded[item.stage_record] for item in stage_files),
        "verifiers": tuple(loaded[item.verifier_record] for item in stage_files),
    }
    lifecycle = records["lifecycle"]
    provenance = records["provenance"]
    snapshot = records["snapshot"]
    task = records["task"]
    stages = records["stages"]
    verifiers = records["verifiers"]
    lifecycle_path = package / "metadata/lifecycle.json"
    snapshot_id = snapshot["id"]
    provenance_id = provenance["id"]

    _equal(
        diagnostics,
        lifecycle_path,
        "lifecycle.provenance_id",
        lifecycle.get("provenance_id"),
        provenance_id,
    )
    _equal(
        diagnostics,
        lifecycle_path,
        "lifecycle.snapshot_id",
        lifecycle.get("snapshot_id"),
        snapshot_id,
    )
    _equal(
        diagnostics,
        lifecycle_path,
        "lifecycle.repository_snapshot_id",
        lifecycle.get("repository_snapshot_id"),
        snapshot_id,
    )
    _equal(
        diagnostics,
        package / "metadata/snapshot.json",
        "snapshot.provenance_id",
        snapshot.get("provenance_id"),
        provenance_id,
    )
    _equal(
        diagnostics,
        package / "metadata/task.json",
        "task.provenance_id",
        task.get("provenance_id"),
        provenance_id,
    )
    _equal(
        diagnostics,
        package / "metadata/task.json",
        "task.snapshot_id",
        task.get("snapshot_id"),
        snapshot_id,
    )
    _equal(
        diagnostics,
        package / "metadata/task.json",
        "task.task_lifecycle_id",
        task.get("task_lifecycle_id"),
        lifecycle.get("id"),
    )
    _equal(
        diagnostics,
        lifecycle_path,
        "lifecycle.stage_ids",
        lifecycle.get("stage_ids"),
        [stage["id"] for stage in stages],
    )
    for relative, stage in zip(
        (item.stage_record for item in stage_files), stages, strict=True
    ):
        stage_path = package / relative
        _equal(
            diagnostics,
            stage_path,
            "stage.provenance_id",
            stage.get("provenance_id"),
            provenance_id,
        )
        _equal(
            diagnostics,
            stage_path,
            "stage.snapshot_id",
            stage.get("snapshot_id"),
            snapshot_id,
        )
    for relative, verifier in zip(
        (item.verifier_record for item in stage_files), verifiers, strict=True
    ):
        _equal(
            diagnostics,
            package / relative,
            "verifier.snapshot_id",
            verifier.get("snapshot_id"),
            snapshot_id,
        )
    for name, item, stage, verifier in zip(
        names, stage_files, stages, verifiers, strict=True
    ):
        _equal(
            diagnostics,
            package / item.stage_record,
            f"{name} stage verifier_id",
            stage.get("verifier_id"),
            verifier.get("id"),
        )

    current = _current_bindings(records)
    identity = draft.get("identity")
    if not isinstance(identity, Mapping):
        diagnostics.append(_diagnostic(draft_path, "identity must be an object"))
    else:
        for key, expected in (
            ("lifecycle_id", current["lifecycle_id"]),
            ("provenance_id", current["provenance_id"]),
            ("snapshot_id", current["snapshot_id"]),
            ("task_id", current["task_id"]),
            ("stage_ids", [stage["id"] for stage in stages]),
            ("verifier_ids", [verifier["id"] for verifier in verifiers]),
        ):
            _equal(
                diagnostics,
                draft_path,
                f"draft.identity.{key}",
                identity.get(key),
                expected,
            )

    authoring = _load_json(package / "results/authoring-results.json", diagnostics)
    if authoring is not None:
        repair = authoring.get("repair_validation")
        bindings = (
            repair.get("identity_bindings") if isinstance(repair, Mapping) else None
        )
        if not isinstance(bindings, Mapping):
            diagnostics.append(
                _diagnostic(
                    package / "results/authoring-results.json",
                    "repair_validation.identity_bindings must be an object",
                )
            )
        else:
            for key, expected in current.items():
                _equal(
                    diagnostics,
                    package / "results/authoring-results.json",
                    f"authoring-results.identity_bindings.{key}",
                    bindings.get(key),
                    expected,
                )

    receipt_path = package / _RECEIPT_PATH
    receipt = _record(
        package,
        _RECEIPT_PATH,
        "offline-identity-validation-receipt",
        diagnostics,
    )
    if receipt is not None:
        _equal(
            diagnostics,
            receipt_path,
            "identity-validation.current_identity_bindings",
            receipt.get("current_identity_bindings"),
            current,
        )
        historical = receipt.get("historical_receipts")
        if not isinstance(historical, list) or not historical:
            diagnostics.append(
                _diagnostic(
                    receipt_path,
                    "identity-validation must retain versioned historical receipts",
                )
            )
        elif any(
            not isinstance(item, Mapping) or item.get("immutable") is not True
            for item in historical
        ):
            diagnostics.append(
                _diagnostic(
                    receipt_path,
                    "historical receipts must be explicitly immutable",
                )
            )

    _validate_manifest(package, draft, diagnostics)
    return diagnostics


def validate_repository_task_drafts(root: Path) -> list[Diagnostic]:
    """Validate checked-in drafts that use the strict identity-receipt contract.

    Every two-stage lifecycle draft must also declare its spec latitude. Other
    drafts that opt in to the authoring rules get only those rule checks.
    """

    draft_root = root / "benchmarks/repository-task-drafts"
    if not draft_root.is_dir():
        return []
    diagnostics: list[Diagnostic] = []
    for draft_path in sorted(draft_root.glob("*/draft.json")):
        try:
            draft = json.loads(draft_path.read_text())
        except (OSError, json.JSONDecodeError):
            diagnostics.extend(validate_repository_task_draft(draft_path.parent))
            continue
        if not isinstance(draft, Mapping):
            diagnostics.extend(validate_repository_task_draft(draft_path.parent))
            continue
        file_digests = draft.get("file_digests")
        if (
            draft.get("draft_id") in _STRICT_DRAFT_IDS
            or isinstance(file_digests, Mapping)
            and _RECEIPT_PATH in file_digests
            or (draft_path.parent / _RECEIPT_PATH).exists()
        ):
            diagnostics.extend(validate_repository_task_draft(draft_path.parent))
        elif "authoring_rules" in draft:
            names = _stage_names(draft_path.parent)
            diagnostics.extend(
                validate_task_rules(
                    draft_path.parent,
                    draft,
                    names,
                    [lifecycle_stage_files(name) for name in names],
                )
            )
    babel_package = draft_root / "babel-reconciliation-lifecycle-v1"
    if babel_package.exists() or babel_package.is_symlink():
        diagnostics.extend(validate_babel_draft(babel_package))
    diagnostics.extend(validate_lifecycle_latitude(root))
    return diagnostics


__all__ = [
    "validate_babel_draft",
    "validate_repository_task_draft",
    "validate_repository_task_drafts",
]
