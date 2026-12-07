"""Materialize deterministic Core inputs from one retained Harbor cell.

The adapter reads only regular files below the caller-selected retained cell. It does
not execute the workspace, invoke Git, access credentials, or perform network I/O.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Any

from codequalitybench.evidence.maintenance_tree import (
    PrivateTreeCapability,
    SnapshotFile,
    TreeSnapshot,
    TrustedTreeScope,
    build_tree_evidence,
    capture_tree,
    materialize_tree,
)
from codequalitybench.identity import artifact_content_digest, make_identity
from codequalitybench.quality.classification import infer_source_language
from codequalitybench.quality.models import (
    REQUIRED_SOURCE_CLASSES,
    AnalysisConfiguration,
)
from codequalitybench.quality.patches import parse_patch


class HarborCoreInputError(RuntimeError):
    """Raised when retained Harbor evidence cannot be mapped without guessing."""


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def materialize_offline_tree(
    *,
    source: str,
    destination: str,
    scope: TrustedTreeScope | None,
    owned_parent: PrivateTreeCapability | None,
    baseline: TreeSnapshot | None,
    patch: bytes | None,
) -> Path:
    """Publish inert complete inputs, not a runnable Harbor task or collector.

    All names are capability-relative direct children. The independent baseline
    and admitted source are validated before any destination directory is created.
    The resulting manifest describes the exact collection and verifier closure.
    No generated script, callback or arbitrary executable is provided.
    """
    if not isinstance(scope, TrustedTreeScope) or not isinstance(
        baseline, TreeSnapshot
    ):
        raise ValueError("independent whole-tree scope and baseline required")  # noqa: TRY004 - uniform admission denial
    if not isinstance(owned_parent, PrivateTreeCapability) or type(patch) is not bytes:
        raise ValueError("private descriptor capability and exact patch required")
    final = capture_tree(source, scope, owned_parent=owned_parent)
    evidence = build_tree_evidence(baseline, final, scope=scope, patch=patch)
    manifest = {
        "schema_version": "1.0.0",
        "mode": "OFFLINE",
        "artifact_scope": "whole_tree_v1",
        "execution_authorized": False,
        "collection": ["baseline", "model.patch", "final-workspace"],
        "verifier_input": "final-workspace",
        "tree_evidence": asdict(evidence),
    }
    files = tuple(
        SnapshotFile(f"{prefix}/{f.path}", f.data, f.mode)
        for prefix, snapshot in (("baseline", baseline), ("final-workspace", final))
        for f in snapshot.files
    ) + (
        SnapshotFile("model.patch", patch),
        SnapshotFile("whole-tree-input.json", _json_bytes(manifest)),
    )
    bundle = TreeSnapshot(files)
    # This immutable transport is authored here from already admitted bytes. Its
    # metadata is config, never editable producer authority or an execution hook.
    bundle_scope = _transport_scope(scope)
    materialize_tree(
        bundle,
        destination,
        scope=bundle_scope,
        owned_parent=owned_parent,
        baseline=bundle,
        patch=b"",
    )
    return Path(destination)


def _transport_scope(scope: TrustedTreeScope) -> TrustedTreeScope:
    roles = {
        p: role
        for role in ("source", "config", "test")
        for p in getattr(scope, role + "_paths")
    }
    paths = {
        f"{prefix}/{p}": roles[p]
        for prefix, names in (
            ("baseline", scope.baseline_paths),
            ("final-workspace", scope.final_paths),
        )
        for p in names
    }
    paths.update({"model.patch": "config", "whole-tree-input.json": "config"})
    return TrustedTreeScope.from_paths(
        baseline_paths=paths,
        final_paths=paths,
        allowed_changes=(),
        **{
            role + "_paths": [p for p, r in paths.items() if r == role]
            for role in ("source", "config", "test")
        },
    )


def _exists(cap: PrivateTreeCapability, name: str) -> bool:
    cap.validate()
    if name not in cap.children:
        raise ValueError("name outside owned namespace")
    try:
        os.stat(name, dir_fd=cap.fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _offline_core_input(
    *,
    source: str,
    scope: TrustedTreeScope | None,
    owned_parent: PrivateTreeCapability | None,
    baseline: TreeSnapshot | None,
    sequential_receipt: dict[str, Any] | None,
) -> tuple[Path, str]:
    if not isinstance(scope, TrustedTreeScope) or not isinstance(
        baseline, TreeSnapshot
    ):
        raise ValueError("independent complete-tree scope and baseline required")  # noqa: TRY004 - uniform admission denial
    if not isinstance(owned_parent, PrivateTreeCapability):
        raise ValueError("caller-owned descriptor required")  # noqa: TRY004 - uniform admission denial
    retained = capture_tree(
        source, _transport_scope(scope), owned_parent=owned_parent
    ).mapping()

    def subtree(prefix):
        return TreeSnapshot(
            tuple(
                SnapshotFile(p[len(prefix) :], f.data, f.mode)
                for p, f in retained.items()
                if p.startswith(prefix)
            )
        )

    if subtree("baseline/") != baseline:
        raise ValueError("retained baseline differs from independent baseline")
    final = subtree("final-workspace/")
    patch = retained["model.patch"].data
    evidence = build_tree_evidence(baseline, final, scope=scope, patch=patch)
    metadata = json.loads(retained["whole-tree-input.json"].data)
    expected_metadata = {
        "schema_version": "1.0.0",
        "mode": "OFFLINE",
        "artifact_scope": "whole_tree_v1",
        "execution_authorized": False,
        "collection": ["baseline", "model.patch", "final-workspace"],
        "verifier_input": "final-workspace",
        "tree_evidence": asdict(evidence),
    }
    if _json_bytes(metadata) != _json_bytes(expected_metadata):
        raise ValueError("invalid explicit whole-tree metadata, no legacy fallback")
    outcome_id = make_identity(
        "treatment-outcome",
        {"capture_scope": "whole_tree_v1", "tree_evidence": asdict(evidence)},
    )
    classes = {entry.path: entry.role for entry in evidence.final_manifest}
    language = infer_source_language(scope.source_paths)

    def document(tree):
        return {
            "outcome_id": outcome_id,
            "language": language,
            "capture_scope": "whole_tree_v1",
            "files": {f.path: f.data.decode() for f in tree.files},
            "modes": {f.path: f.mode for f in tree.files},
        }

    artifacts = {
        "pristine_baseline": _json_bytes(document(baseline)),
        "model_patch": patch,
        "final_workspace": _json_bytes(
            {
                **document(final),
                "submitted_patch_digest": artifact_content_digest(patch),
                "tree_evidence": asdict(evidence),
                "file_classes": classes,
            }
        ),
    }
    if sequential_receipt is not None:
        artifacts["lifecycle_results"] = _json_bytes(sequential_receipt)
    configuration = AnalysisConfiguration(
        schema_version="1.0.0",
        analyzer_name="factoryflowbench-core-static",
        analyzer_version="1.0.0",
        classification_profile_id="ffb:core-calibration-profile:sha256:" + "2" * 64,
        calibration_ids=(),
        rules=("metadata-first", "no-fallback"),
    )
    names = {
        "pristine_baseline": "pristine-baseline.json",
        "model_patch": "model.patch",
        "final_workspace": "final-workspace.json",
        "lifecycle_results": "lifecycle-results.json",
    }
    sources = {
        name: _unavailable(name, "no independent retained observation")
        for name in REQUIRED_SOURCE_CLASSES
    }
    files = []
    for name, data in artifacts.items():
        logical = "artifacts/" + names[name]
        files.append(SnapshotFile(logical, data))
        sources[name] = _source_descriptor(name, logical, data)
    manifest = {
        "schema_version": "1.0.0",
        "record_kind": "core-retained-outcome-manifest",
        "outcome": {
            "id": outcome_id,
            "retention_status": "retained",
            "gate_snapshot": {
                "correctness": False,
                "safety": False,
                "eligibility": "ineligible",
                "retention": "retained",
                "maintainability_acceptance": "not_evaluated",
            },
        },
        "configuration": configuration.to_dict(),
        "sources": sources,
    }
    if sequential_receipt is None:
        files.append(SnapshotFile("artifacts/lifecycle-results.json", b"{}\n"))
    files.append(SnapshotFile("manifest.json", _json_bytes(manifest)))
    output = TreeSnapshot(tuple(files))
    output_scope = TrustedTreeScope.from_paths(
        baseline_paths=output.mapping(),
        final_paths=output.mapping(),
        source_paths=(),
        config_paths=output.mapping(),
        test_paths=(),
        allowed_changes=(),
    )
    # Never remove a named staging directory, even when an expected output exists.
    if _exists(owned_parent, ".core-quality-input-stage"):
        raise ValueError("preexisting foreign staging collision")
    name = "core-quality-input"
    if _exists(owned_parent, name):
        if capture_tree(name, output_scope, owned_parent=owned_parent) != output:
            raise ValueError("stale cached whole-tree projection")
    else:
        materialize_tree(
            output,
            name,
            scope=output_scope,
            owned_parent=owned_parent,
            baseline=output,
            patch=b"",
        )
    # A descriptor-relative read handle, valid only while the caller retains cap.fd.
    return Path(f"/proc/self/fd/{owned_parent.fd}/{name}"), outcome_id


def _one(paths: list[Path], label: str) -> Path:
    regular = [path for path in paths if path.is_file() and not path.is_symlink()]
    if len(regular) != 1:
        raise HarborCoreInputError(
            f"expected exactly one retained {label}, found {len(regular)}"
        )
    return regular[0]


def _text_tree(root: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            files[path.relative_to(root).as_posix()] = path.read_text()
        except UnicodeDecodeError:
            continue
    return files


def _source_descriptor(
    source_class: str,
    logical_path: str,
    content: bytes,
    *,
    limitations: tuple[str, ...] = (),
) -> dict[str, Any]:
    digest = artifact_content_digest(content)
    return {
        "artifact_id": make_identity(
            "evidence-artifact",
            {"source_class": source_class, "content_digest": digest},
        ),
        "content_digest": digest,
        "disposition": {
            "reason": "deterministically materialized from retained Harbor evidence",
            "state": "observed",
        },
        "limitations": list(limitations),
        "logical_path": logical_path,
        "relationship": "retained_for",
        "source_class": source_class,
        "validation_status": "valid",
    }


def _unavailable(source_class: str, reason: str) -> dict[str, Any]:
    return {
        "disposition": {"reason": reason, "state": "unavailable"},
        "limitations": [reason],
        "relationship": "retained_for",
        "source_class": source_class,
        "validation_status": "not_validated",
    }


def materialize_harbor_core_input(
    *,
    retained_root: Path,
    report: dict[str, Any],
    mode: str = "legacy_single_file",
    whole_tree_scope: TrustedTreeScope | None = None,
    owned_parent: PrivateTreeCapability | None = None,
    whole_tree_baseline: TreeSnapshot | None = None,
    sequential_receipt: dict[str, Any] | None = None,
) -> tuple[Path, str]:
    """Create an idempotent Core manifest for one already-retained Harbor cell."""

    if mode == "OFFLINE":
        return _offline_core_input(
            source=str(retained_root),
            scope=whole_tree_scope,
            owned_parent=owned_parent,
            baseline=whole_tree_baseline,
            sequential_receipt=sequential_receipt,
        )
    if mode != "legacy_single_file" or any(
        v is not None
        for v in (
            whole_tree_scope,
            owned_parent,
            whole_tree_baseline,
            sequential_receipt,
        )
    ):
        raise ValueError("invalid explicit whole-tree mode, no fallback")
    retained_root = retained_root.resolve(strict=True)
    if not retained_root.is_dir() or retained_root.is_symlink():
        raise HarborCoreInputError(
            "retained root must be an explicit regular directory"
        )
    input_root = retained_root / "core-quality-input"

    task_root = retained_root / "task" / "environment" / "repository"
    baseline_files = _text_tree(task_root)
    if not baseline_files:
        raise HarborCoreInputError("retained pristine repository text is unavailable")
    language = infer_source_language(baseline_files)
    job = _one(
        list((retained_root / "harbor-jobs").rglob("task__*/result.json")),
        "Harbor task result",
    ).parent
    patch_path = _one(
        list(job.glob("artifacts/logs/artifacts/model.patch")), "model.patch"
    )
    final_source_path = _one(
        list(job.glob("artifacts/logs/artifacts/final-source")), "final-source"
    )
    trajectory_path = _one(list(job.glob("agent/trajectory.json")), "trajectory")
    controller_path = _one(
        list(job.glob("agent/controller-summary.json")), "controller summary"
    )
    patch = patch_path.read_bytes()
    geometry = parse_patch(patch)
    changed_text = [
        item.path
        for item in geometry.files
        if not item.binary and item.path != "/dev/null"
    ]
    if (
        len(geometry.files) != 1
        or len(changed_text) != 1
        or changed_text[0] not in baseline_files
    ):
        raise HarborCoreInputError(
            "legacy final-source cannot reconstruct an ambiguous or multi-path tree"
        )
    path = changed_text[0]
    # This is a bounded single-file diagnostic only. No whole-tree identity or
    # source/config/test closure is inferred from a final-source capture.
    before = TreeSnapshot((SnapshotFile(path, baseline_files[path].encode()),))
    after = TreeSnapshot((SnapshotFile(path, final_source_path.read_bytes()),))
    legacy_scope = TrustedTreeScope.from_paths(
        baseline_paths=(path,),
        final_paths=(path,),
        source_paths=(path,),
        config_paths=(),
        test_paths=(),
        allowed_changes=((path, "modify"),),
    )
    try:
        build_tree_evidence(before, after, scope=legacy_scope, patch=patch)
    except ValueError as error:
        raise HarborCoreInputError(
            "legacy patch/final-source correspondence unestablished"
        ) from error
    final_files = {path: after.files[0].data.decode()}
    final_limitations = ("legacy_single_file: whole-tree evidence unavailable",)

    outcome_record = {
        "schema_version": "1.0.0",
        "task_id": report.get("task_id"),
        "cell_digest": report.get("cell_digest"),
        "attempt": report.get("attempt"),
        "model": report.get("model"),
        "reasoning_effort": report.get("reasoning_effort"),
    }
    outcome_id = make_identity("treatment-outcome", outcome_record)
    configuration = AnalysisConfiguration(
        schema_version="1.0.0",
        analyzer_name="factoryflowbench-core-static",
        analyzer_version="1.0.0",
        classification_profile_id="ffb:core-calibration-profile:sha256:" + "2" * 64,
        calibration_ids=(),
        rules=("metadata-first", "no-fallback"),
    )
    artifacts: dict[str, bytes] = {
        "pristine_baseline": _json_bytes(
            {"outcome_id": outcome_id, "language": language, "files": baseline_files}
        ),
        "model_patch": patch,
        "final_workspace": _json_bytes(
            {
                "outcome_id": outcome_id,
                "language": language,
                "files": final_files,
                "submitted_patch_digest": artifact_content_digest(patch),
                "capture_scope": "legacy_single_file",
                "whole_tree_evidence": "unavailable",
            }
        ),
        "verifier_results": _json_bytes(
            {
                "outcome_id": outcome_id,
                "checks": [
                    {
                        "name": "retained-verifier",
                        "status": "pass"
                        if report.get("correctness_gate") is True
                        else "fail",
                        "command": "retained verifier result",
                    }
                ],
            }
        ),
        "trajectories": trajectory_path.read_bytes(),
        "controller_summary": controller_path.read_bytes(),
        "runtime_metadata": _json_bytes(
            {
                "outcome_id": outcome_id,
                **{
                    key: value
                    for key, value in (report.get("usage") or {}).items()
                    if isinstance(value, (int, float))
                },
            }
        ),
    }
    sources: dict[str, dict[str, Any]] = {}
    stage = retained_root / ".core-quality-input-stage"
    if stage.exists() or stage.is_symlink():
        raise HarborCoreInputError("preexisting staging collision, nothing removed")
    names = {
        "pristine_baseline": "pristine-baseline.json",
        "model_patch": "model.patch",
        "final_workspace": "final-workspace.json",
        "verifier_results": "verifier-results.json",
        "trajectories": "trajectory.json",
        "controller_summary": "controller-summary.json",
        "runtime_metadata": "runtime-metadata.json",
    }
    for source_class, content in artifacts.items():
        logical = f"artifacts/{names[source_class]}"
        limitations = final_limitations if source_class == "final_workspace" else ()
        sources[source_class] = _source_descriptor(
            source_class, logical, content, limitations=limitations
        )
    sources["lifecycle_results"] = _unavailable(
        "lifecycle_results", "no separate retained lifecycle stage evidence"
    )
    sources["broker_audit"] = _unavailable(
        "broker_audit",
        "raw broker audit is JSONL and remains outside the canonical JSON source slot",
    )
    assert set(sources) == set(REQUIRED_SOURCE_CLASSES)
    manifest = {
        "schema_version": "1.0.0",
        "record_kind": "core-retained-outcome-manifest",
        "outcome": {
            "id": outcome_id,
            "retention_status": "retained",
            "gate_snapshot": {
                "correctness": report.get("correctness_gate") is True,
                "safety": report.get("safety_gate") is True,
                "eligibility": "eligible"
                if report.get("scoring_eligible") is True
                else "ineligible",
                "retention": "retained",
                "maintainability_acceptance": "not_evaluated",
            },
        },
        "configuration": configuration.to_dict(),
        "sources": sources,
    }
    expected_files = {
        "artifacts/" + names[name]: content for name, content in artifacts.items()
    }
    expected_files["manifest.json"] = _json_bytes(manifest)
    if input_root.exists() or input_root.is_symlink():
        if input_root.is_symlink() or not input_root.is_dir():
            raise HarborCoreInputError("foreign projection destination")
        children = list(input_root.rglob("*"))
        if (
            any(p.is_symlink() for p in children)
            or {
                p.relative_to(input_root).as_posix(): p.read_bytes()
                for p in children
                if p.is_file()
            }
            != expected_files
        ):
            raise HarborCoreInputError("stale cached legacy projection")
        return input_root, outcome_id
    (stage / "artifacts").mkdir(parents=True)
    for logical, content in expected_files.items():
        (stage / logical).write_bytes(content)
    stage.replace(input_root)
    return input_root, outcome_id


__all__ = ["HarborCoreInputError", "materialize_harbor_core_input"]
