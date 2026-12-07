from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from codequalitybench.identity import verify_identity
from codequalitybench.validation.diagnostics import Diagnostic

BABEL_DRAFT_ID = "babel-reconciliation-lifecycle-v1"
BABEL_TASK_ID = "repo-hard-002-babel-reconciliation-lifecycle-v1"
BABEL_PACKAGE = Path(
    "benchmarks/repository-task-drafts/babel-reconciliation-lifecycle-v1"
)
SOLVER_INPUTS = (
    "initial/TASK.md",
    "initial/LICENSE.upstream",
    "initial/upstream.tar.gz",
)
NEGATIVE_CONTROLS = (
    "no-base",
    "union-metadata",
    "no-collision",
    "partial-conflicts",
    "truthiness-empty",
    "locale-alias",
    "invalid-options",
)
SHA256 = re.compile(r"sha256:[0-9a-f]{64}\Z")


class _DuplicateKeyError(ValueError):
    pass


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise _DuplicateKeyError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _diagnostic(path: Path, message: str, code: str = "FFB-BABEL-DRAFT") -> Diagnostic:
    return Diagnostic(code, str(path), message)


def _load_json(path: Path, diagnostics: list[Diagnostic]) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(), object_pairs_hook=_reject_duplicate_keys)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        diagnostics.append(_diagnostic(path, f"invalid JSON: {exc}", "FFB-BABEL-PARSE"))
        return None
    if not isinstance(value, dict):
        diagnostics.append(_diagnostic(path, "top-level JSON value must be an object"))
        return None
    return value


def _safe_relative(path: object) -> bool:
    if not isinstance(path, str) or not path:
        return False
    parsed = PurePosixPath(path)
    return (
        not parsed.is_absolute()
        and ".." not in parsed.parts
        and parsed.as_posix() == path
    )


def _digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _same(
    diagnostics: list[Diagnostic],
    path: Path,
    left: object,
    right: object,
    relation: str,
) -> None:
    if left != right:
        diagnostics.append(_diagnostic(path, f"{relation}: {left!r} != {right!r}"))


def _identity(
    diagnostics: list[Diagnostic], path: Path, record: dict[str, Any], kind: str
) -> None:
    try:
        valid = verify_identity(record, expected_kind=kind)
    except (TypeError, ValueError):
        valid = False
    if not valid:
        diagnostics.append(
            _diagnostic(path, f"record does not verify as {kind}", "FFB-BABEL-IDENTITY")
        )


def _manifest_files(
    package: Path,
    manifest: dict[str, Any],
    diagnostics: list[Diagnostic],
) -> None:
    claimed = manifest.get("file_digests")
    manifest_path = package / "manifest.json"
    if not isinstance(claimed, dict) or not claimed:
        diagnostics.append(
            _diagnostic(
                manifest_path, "manifest file_digests must be a non-empty object"
            )
        )
        return

    actual: set[str] = set()
    for path in package.rglob("*"):
        relative = path.relative_to(package).as_posix()
        if path.is_symlink():
            diagnostics.append(
                _diagnostic(path, "symlinks are not allowed in the Babel draft package")
            )
        elif path.is_file() and relative != "manifest.json":
            actual.add(relative)
    if set(claimed) != actual:
        diagnostics.append(
            _diagnostic(
                manifest_path,
                "manifest file_digests must cover every regular package file except manifest.json exactly once",
            )
        )
    for relative, expected in claimed.items():
        if not _safe_relative(relative):
            diagnostics.append(
                _diagnostic(manifest_path, f"manifest path is not safe: {relative!r}")
            )
            continue
        if not isinstance(expected, str) or SHA256.fullmatch(expected) is None:
            diagnostics.append(
                _diagnostic(manifest_path, f"manifest digest is invalid: {relative}")
            )
            continue
        target = package / relative
        if not target.is_file() or target.is_symlink():
            continue
        if _digest(target) != expected:
            diagnostics.append(
                _diagnostic(manifest_path, f"manifest digest mismatch: {relative}")
            )


def _curated_files(
    package: Path, task: dict[str, Any], diagnostics: list[Diagnostic]
) -> None:
    task_path = package / "task.json"
    value = task.get("file_digests")
    if not isinstance(value, dict) or set(value) != {"scope", "files"}:
        diagnostics.append(
            _diagnostic(
                task_path,
                "curated file_digests must contain only scope and files",
            )
        )
        return
    if not isinstance(value.get("scope"), str):
        diagnostics.append(_diagnostic(task_path, "curated digest scope must be text"))
    files = value.get("files")
    if not isinstance(files, dict) or not files:
        diagnostics.append(
            _diagnostic(
                task_path, "curated file_digests.files must be a non-empty object"
            )
        )
        return
    for relative, expected in files.items():
        safe = _safe_relative(relative)
        if not safe:
            diagnostics.append(
                _diagnostic(task_path, f"curated digest path is not safe: {relative!r}")
            )
        if not isinstance(expected, str) or SHA256.fullmatch(expected) is None:
            diagnostics.append(
                _diagnostic(
                    task_path, f"curated digest must be a scalar SHA256: {relative}"
                )
            )
        elif (
            safe
            and (package / relative).is_file()
            and not (package / relative).is_symlink()
            and _digest(package / relative) != expected
        ):
            diagnostics.append(
                _diagnostic(task_path, f"curated digest mismatch: {relative}")
            )


def _reference_and_stage_edges(
    package: Path,
    canonical_stage: dict[str, Any],
    adapter_stage: dict[str, Any],
    diagnostics: list[Diagnostic],
) -> None:
    stage_path = package / "metadata/stage-initial.json"
    if canonical_stage.get("schema_version") != "repository-task-stage-v3":
        diagnostics.append(
            _diagnostic(
                stage_path, "canonical initial stage must be repository-task-stage-v3"
            )
        )
    if adapter_stage.get("schema_version") != "repository-task-stage-v2":
        diagnostics.append(
            _diagnostic(
                package / "initial/task.json",
                "adapter initial stage must be repository-task-stage-v2",
            )
        )
    if canonical_stage.get("id") == adapter_stage.get("id"):
        diagnostics.append(
            _diagnostic(
                stage_path,
                "canonical and adapter stage identities must remain distinct",
            )
        )
    for key in ("task_id", "stage", "sequence", "snapshot_id"):
        _same(
            diagnostics,
            stage_path,
            canonical_stage.get(key),
            adapter_stage.get(key),
            f"initial stage {key}",
        )

    canonical_evaluators = canonical_stage.get("evaluator_digests")
    adapter_evaluator = adapter_stage.get("evaluator_digest")
    adapter_provisioning = adapter_stage.get("provisioning_contract_digest")
    if not isinstance(canonical_evaluators, dict):
        diagnostics.append(
            _diagnostic(stage_path, "canonical evaluator_digests must be an object")
        )
    else:
        _same(
            diagnostics,
            stage_path,
            canonical_evaluators.get("evaluator/initial/test_task.py"),
            adapter_evaluator,
            "initial evaluator digest",
        )
        _same(
            diagnostics,
            stage_path,
            canonical_evaluators.get("evaluator/initial/cldr-provisioning.json"),
            adapter_provisioning,
            "initial provisioning digest",
        )

    for name, canonical_path, adapter_path in (
        (
            "solution",
            "gold/initial/solution.patch",
            "initial/reference/solution.patch",
        ),
        (
            "alternative",
            "alternative/initial/solution.patch",
            "initial/reference/alternative.patch",
        ),
    ):
        canonical_file = package / canonical_path
        adapter_file = package / adapter_path
        if not canonical_file.is_file() or not adapter_file.is_file():
            diagnostics.append(
                _diagnostic(stage_path, f"{name} reference path is missing")
            )
            continue
        if canonical_file.read_bytes() != adapter_file.read_bytes():
            diagnostics.append(
                _diagnostic(
                    stage_path, f"{name} canonical and adapter references differ"
                )
            )
        references = adapter_stage.get("reference_digests")
        expected = references.get(name) if isinstance(references, dict) else None
        if not isinstance(expected, str) or _digest(adapter_file) != expected:
            diagnostics.append(
                _diagnostic(stage_path, f"{name} reference digest is not bound")
            )

    canonical_negative = canonical_stage.get("negative_digests")
    adapter_negative = adapter_stage.get("negative_digests")
    _same(
        diagnostics,
        stage_path,
        canonical_negative,
        adapter_negative,
        "initial negative digest map",
    )
    if isinstance(adapter_negative, dict):
        for name, expected in adapter_negative.items():
            target = package / "negative/initial" / f"{name}.patch"
            if not target.is_file() or target.is_symlink():
                continue
            if not isinstance(expected, str) or _digest(target) != expected:
                diagnostics.append(
                    _diagnostic(stage_path, f"negative digest is not bound: {name}")
                )


def _inert_metadata(
    package: Path,
    task: dict[str, Any],
    draft: dict[str, Any],
    results: dict[str, Any],
    manifest: dict[str, Any],
    lifecycle: dict[str, Any],
    snapshot: dict[str, Any],
    provenance: dict[str, Any],
    diagnostics: list[Diagnostic],
) -> None:
    for relative, record in (
        ("task.json", task),
        ("draft.json", draft),
        ("results/authoring-results.json", results),
        ("manifest.json", manifest),
    ):
        claims = record.get("claims")
        if not isinstance(claims, dict) or any(
            value is not False for value in claims.values()
        ):
            diagnostics.append(
                _diagnostic(
                    package / relative,
                    "promotion and execution claims must remain false",
                )
            )
        if record.get("status") != "experimental-draft":
            diagnostics.append(
                _diagnostic(
                    package / relative,
                    "Babel package status must remain experimental-draft",
                )
            )

    expected_stages = [
        {
            "contract": "initial/TASK.md",
            "evaluator": "evaluator/initial/test_task.py",
            "kind": "initial",
            "reference": [
                "initial/reference/solution.patch",
                "initial/reference/alternative.patch",
            ],
            "sequence": 1,
            "visibility": "visible-to-solver",
            "authored": True,
            "excluded_from_initial_certification": False,
            "status": "experimental-draft",
        },
        {
            "contract": "sealed/FUTURE_TASK.md",
            "evaluator": "evaluator/future/test_task.py",
            "kind": "future",
            "reference": [
                "sealed/reference/solution.patch",
                "sealed/reference/alternative.patch",
            ],
            "sequence": 2,
            "visibility": "sealed-to-solver",
            "authored": True,
            "excluded_from_initial_certification": True,
            "status": "authored-but-sealed",
        },
    ]
    if lifecycle.get("stages") != expected_stages:
        diagnostics.append(
            _diagnostic(
                package / "metadata/lifecycle.json",
                "authored lifecycle stage definitions are not preserved",
            )
        )

    sealing = lifecycle.get("sealing")
    expected_sealing = {
        "initial_agent_visible_only": list(SOLVER_INPUTS),
        "no_future_hint_in_initial_contract": True,
        "sealed_paths": [
            "sealed/FUTURE_TASK.md",
            "sealed/reference/solution.patch",
            "sealed/reference/alternative.patch",
            "evaluator/future/test_task.py",
            "negative/future",
        ],
        "future_stage_authored": True,
        "future_stage_status": "authored-but-sealed",
        "future_stage_excluded_from_initial_certification": True,
    }
    if sealing != expected_sealing:
        diagnostics.append(
            _diagnostic(
                package / "metadata/lifecycle.json",
                "lifecycle sealing and solver-visible allowlist changed",
            )
        )

    selection = task.get("selection")
    upstream = task.get("upstream")
    source = manifest.get("source")
    if (
        not isinstance(selection, dict)
        or not isinstance(upstream, dict)
        or not isinstance(source, dict)
    ):
        diagnostics.append(
            _diagnostic(package / "task.json", "source binding objects are malformed")
        )
        return
    source_edges = {
        "repository": "python-babel/babel",
        "commit": snapshot.get("commit"),
        "archive_digest": snapshot.get("archive_digest"),
        "archive_prefix": snapshot.get("archive_prefix"),
        "license_digest": snapshot.get("root_license", {}).get("digest")
        if isinstance(snapshot.get("root_license"), dict)
        else None,
    }
    for key, expected in source_edges.items():
        actual = upstream.get(key)
        if key == "license_digest":
            root_license = upstream.get("root_license")
            actual = (
                root_license.get("digest") if isinstance(root_license, dict) else None
            )
        _same(
            diagnostics,
            package / "metadata/snapshot.json",
            actual,
            expected,
            f"upstream {key}",
        )
        if key in {"repository", "commit", "archive_digest"}:
            _same(
                diagnostics,
                package / "manifest.json",
                source.get(key),
                expected,
                f"manifest source {key}",
            )
    _same(
        diagnostics,
        package / "task.json",
        selection.get("snapshot_id"),
        snapshot.get("id"),
        "selection snapshot binding",
    )
    _same(
        diagnostics,
        package / "task.json",
        selection.get("provenance_id"),
        provenance.get("id"),
        "selection provenance binding",
    )


def _negative_bindings(
    package: Path,
    task: dict[str, Any],
    results: dict[str, Any],
    canonical_stage: dict[str, Any],
    adapter_stage: dict[str, Any],
    diagnostics: list[Diagnostic],
) -> None:
    task_summary = task.get("validation")
    task_summary = (
        task_summary.get("negative_mutants") if isinstance(task_summary, dict) else None
    )
    result_summary = results.get("negative_mutants")
    if not isinstance(task_summary, dict) or not isinstance(result_summary, dict):
        diagnostics.append(
            _diagnostic(package / "task.json", "negative summaries are malformed")
        )
        return
    for name in NEGATIVE_CONTROLS:
        path = package / "negative/initial" / f"{name}.patch"
        expected = _digest(path) if path.is_file() and not path.is_symlink() else None
        for relative, summary in (
            ("task.json", task_summary),
            ("results/authoring-results.json", result_summary),
        ):
            entry = summary.get(name)
            if not isinstance(entry, dict) or entry.get("patch_digest") != expected:
                diagnostics.append(
                    _diagnostic(
                        package / relative,
                        f"negative patch digest is not bound: {name}",
                    )
                )
    expected_paths = [f"negative/initial/{name}.patch" for name in NEGATIVE_CONTROLS]
    if task.get("negative_patches") != expected_paths:
        diagnostics.append(
            _diagnostic(package / "task.json", "root negative patch order changed")
        )
    if adapter_stage.get("negative_paths") != expected_paths:
        diagnostics.append(
            _diagnostic(
                package / "initial/task.json", "adapter negative patch order changed"
            )
        )
    if canonical_stage.get("negative_paths") != expected_paths:
        diagnostics.append(
            _diagnostic(
                package / "metadata/stage-initial.json",
                "canonical negative patch order changed",
            )
        )


def _binding(
    package: Path,
    binding: dict[str, Any],
    records: dict[str, dict[str, Any]],
    manifest: dict[str, Any],
    diagnostics: list[Diagnostic],
) -> None:
    binding_path = package / "runtime/initial-binding.json"
    required = {
        "adapter",
        "canonical",
        "control_plane_only",
        "evaluator",
        "future",
        "lifecycle_complete",
        "negative_digests",
        "prompt",
        "references",
        "schema_version",
        "sequence",
        "slug",
        "solver_input_digests",
        "solver_inputs",
        "source",
        "stage",
        "solver_visible",
        "task_id",
    }
    if set(binding) != required:
        diagnostics.append(
            _diagnostic(
                binding_path, "initial runtime binding has an unexpected field set"
            )
        )

    metadata_task = records["metadata/task.json"]
    lifecycle = records["metadata/lifecycle.json"]
    snapshot = records["metadata/snapshot.json"]
    provenance = records["metadata/provenance.json"]
    canonical_stage = records["metadata/stage-initial.json"]
    adapter_stage = records["initial/task.json"]
    future_stage = records["metadata/stage-future.json"]
    verifier = records["metadata/verifier-visible.json"]
    manifest_digests = manifest.get("file_digests")
    if not isinstance(manifest_digests, dict):
        manifest_digests = {}
    references = adapter_stage.get("reference_digests")
    if not isinstance(references, dict):
        references = {}
    negative_digests = adapter_stage.get("negative_digests")
    if not isinstance(negative_digests, dict):
        negative_digests = {}
    expected = {
        "schema_version": "babel-initial-runtime-binding-v1",
        "task_id": BABEL_TASK_ID,
        "slug": BABEL_DRAFT_ID,
        "stage": "initial",
        "sequence": 1,
        "canonical": {
            "task_id": metadata_task.get("id"),
            "lifecycle_id": lifecycle.get("id"),
            "snapshot_id": snapshot.get("id"),
            "provenance_id": provenance.get("id"),
            "stage_id": canonical_stage.get("id"),
        },
        "adapter": {
            "schema_version": adapter_stage.get("schema_version"),
            "stage_id": adapter_stage.get("id"),
            "verifier_id": verifier.get("id"),
        },
        "prompt": {
            "path": "initial/TASK.md",
            "digest": _digest(package / "initial/TASK.md"),
        },
        "source": {
            "archive_path": "initial/upstream.tar.gz",
            "archive_digest": _digest(package / "initial/upstream.tar.gz"),
            "license_path": "initial/LICENSE.upstream",
            "license_digest": _digest(package / "initial/LICENSE.upstream"),
        },
        "solver_inputs": list(SOLVER_INPUTS),
        "solver_input_digests": {
            path: manifest_digests.get(path) for path in SOLVER_INPUTS
        },
        "evaluator": {
            "path": "evaluator/initial/test_task.py",
            "digest": manifest_digests.get("evaluator/initial/test_task.py"),
            "provisioning_path": "evaluator/initial/cldr-provisioning.json",
            "provisioning_digest": manifest_digests.get(
                "evaluator/initial/cldr-provisioning.json"
            ),
        },
        "references": {
            "solution": references.get("solution"),
            "alternative": references.get("alternative"),
        },
        "negative_digests": negative_digests,
        "future": {
            "stage_id": future_stage.get("id"),
            "sequence": 2,
            "authored": True,
            "status": "authored-but-sealed",
            "visibility": "sealed-to-solver",
            "excluded_from_initial_certification": True,
        },
        "lifecycle_complete": False,
        "control_plane_only": True,
        "solver_visible": False,
    }
    if binding != expected:
        diagnostics.append(
            _diagnostic(
                binding_path,
                "initial runtime binding does not match final package identities",
            )
        )


def validate_babel_draft(package: Path) -> list[Diagnostic]:
    """Validate the inert Babel draft identity graph without importing evaluator code."""

    diagnostics: list[Diagnostic] = []
    if package.name != BABEL_DRAFT_ID:
        diagnostics.append(
            _diagnostic(package, f"unexpected Babel draft directory: {package.name!r}")
        )
    if not package.is_dir() or package.is_symlink():
        return diagnostics + [
            _diagnostic(
                package, "Babel draft package directory is missing or symlinked"
            )
        ]

    relative_json = (
        "metadata/provenance.json",
        "metadata/snapshot.json",
        "metadata/lifecycle.json",
        "metadata/stage-initial.json",
        "metadata/stage-future.json",
        "metadata/verifier-visible.json",
        "metadata/verifier-sealed.json",
        "metadata/task.json",
        "initial/task.json",
        "future/task.json",
        "draft.json",
        "results/authoring-results.json",
        "manifest.json",
        "task.json",
        "runtime/initial-binding.json",
    )
    records: dict[str, dict[str, Any]] = {}
    for relative in relative_json:
        value = _load_json(package / relative, diagnostics)
        if value is not None:
            records[relative] = value

    task = records.get("task.json")
    manifest = records.get("manifest.json")
    if task is not None:
        _curated_files(package, task, diagnostics)
    if manifest is not None:
        _manifest_files(package, manifest, diagnostics)

    for relative, kind in {
        "metadata/provenance.json": "corpus-provenance",
        "metadata/snapshot.json": "repository-snapshot",
        "metadata/lifecycle.json": "task-lifecycle",
        "metadata/stage-initial.json": "lifecycle-stage",
        "metadata/stage-future.json": "lifecycle-stage",
        "metadata/verifier-visible.json": "verifier",
        "metadata/verifier-sealed.json": "verifier",
        "metadata/task.json": "task",
        "initial/task.json": "lifecycle-stage",
        "future/task.json": "lifecycle-stage",
        "manifest.json": "task-draft",
    }.items():
        record = records.get(relative)
        if record is not None:
            _identity(diagnostics, package / relative, record, kind)

    provenance = records.get("metadata/provenance.json")
    snapshot = records.get("metadata/snapshot.json")
    lifecycle = records.get("metadata/lifecycle.json")
    canonical_stage = records.get("metadata/stage-initial.json")
    future_stage = records.get("metadata/stage-future.json")
    verifier_visible = records.get("metadata/verifier-visible.json")
    verifier_sealed = records.get("metadata/verifier-sealed.json")
    metadata_task = records.get("metadata/task.json")
    adapter_stage = records.get("initial/task.json")
    future_adapter = records.get("future/task.json")
    draft = records.get("draft.json")
    results = records.get("results/authoring-results.json")
    if all(
        item is not None
        for item in (
            provenance,
            snapshot,
            lifecycle,
            canonical_stage,
            future_stage,
            verifier_visible,
            verifier_sealed,
            metadata_task,
            adapter_stage,
            future_adapter,
            draft,
            results,
            manifest,
            task,
        )
    ):
        assert provenance is not None
        assert snapshot is not None
        assert lifecycle is not None
        assert canonical_stage is not None
        assert future_stage is not None
        assert verifier_visible is not None
        assert verifier_sealed is not None
        assert metadata_task is not None
        assert adapter_stage is not None
        assert future_adapter is not None
        assert draft is not None
        assert results is not None
        assert manifest is not None
        assert task is not None

        _same(
            diagnostics,
            package / "metadata/provenance.json",
            provenance.get("snapshot_id"),
            snapshot.get("id"),
            "provenance snapshot binding",
        )
        _same(
            diagnostics,
            package / "task.json",
            task.get("lifecycle_id"),
            lifecycle.get("id"),
            "task.json lifecycle binding",
        )
        for relative, record in (
            ("metadata/lifecycle.json", lifecycle),
            ("metadata/stage-initial.json", canonical_stage),
            ("metadata/stage-future.json", future_stage),
            ("metadata/task.json", metadata_task),
            ("initial/task.json", adapter_stage),
            ("future/task.json", future_adapter),
            ("manifest.json", manifest),
            ("draft.json", draft),
            ("results/authoring-results.json", results),
        ):
            _same(
                diagnostics,
                package / relative,
                record.get("task_id") or record.get("historical_selection_id"),
                BABEL_TASK_ID,
                f"{relative} task binding",
            )
        for relative, record in (
            ("metadata/lifecycle.json", lifecycle),
            ("metadata/stage-future.json", future_stage),
            ("metadata/task.json", metadata_task),
            ("initial/task.json", adapter_stage),
            ("future/task.json", future_adapter),
            ("manifest.json", manifest),
            ("draft.json", draft),
        ):
            _same(
                diagnostics,
                package / relative,
                record.get("provenance_id"),
                provenance.get("id"),
                f"{relative} provenance binding",
            )
        for relative, record in (
            ("metadata/lifecycle.json", lifecycle),
            ("metadata/stage-initial.json", canonical_stage),
            ("metadata/stage-future.json", future_stage),
            ("metadata/verifier-visible.json", verifier_visible),
            ("metadata/verifier-sealed.json", verifier_sealed),
            ("metadata/task.json", metadata_task),
            ("initial/task.json", adapter_stage),
            ("future/task.json", future_adapter),
            ("manifest.json", manifest),
        ):
            _same(
                diagnostics,
                package / relative,
                record.get("snapshot_id"),
                snapshot.get("id"),
                f"{relative} snapshot binding",
            )
        for relative, record in (
            ("metadata/stage-future.json", future_stage),
            ("metadata/verifier-visible.json", verifier_visible),
            ("metadata/verifier-sealed.json", verifier_sealed),
            ("metadata/task.json", metadata_task),
            ("initial/task.json", adapter_stage),
            ("future/task.json", future_adapter),
            ("draft.json", draft),
            ("results/authoring-results.json", results),
            ("manifest.json", manifest),
        ):
            _same(
                diagnostics,
                package / relative,
                record.get("lifecycle_id"),
                lifecycle.get("id"),
                f"{relative} lifecycle binding",
            )
        _same(
            diagnostics,
            package / "metadata/task.json",
            metadata_task.get("stage_id"),
            adapter_stage.get("id"),
            "metadata task adapter stage binding",
        )
        _same(
            diagnostics,
            package / "metadata/verifier-visible.json",
            verifier_visible.get("stage_id"),
            adapter_stage.get("id"),
            "visible verifier adapter stage binding",
        )
        _same(
            diagnostics,
            package / "metadata/verifier-sealed.json",
            verifier_sealed.get("stage_id"),
            future_adapter.get("id"),
            "sealed verifier future adapter stage binding",
        )
        if metadata_task.get("verifier_ids") != [
            verifier_visible.get("id"),
            verifier_sealed.get("id"),
        ]:
            diagnostics.append(
                _diagnostic(
                    package / "metadata/task.json",
                    "metadata task verifier IDs are not ordered and bound",
                )
            )
        _reference_and_stage_edges(package, canonical_stage, adapter_stage, diagnostics)
        _inert_metadata(
            package,
            task,
            draft,
            results,
            manifest,
            lifecycle,
            snapshot,
            provenance,
            diagnostics,
        )
        _negative_bindings(
            package,
            task,
            results,
            canonical_stage,
            adapter_stage,
            diagnostics,
        )

        binding = records.get("runtime/initial-binding.json")
        if binding is not None:
            _binding(package, binding, records, manifest, diagnostics)

    return diagnostics


__all__ = ["BABEL_PACKAGE", "validate_babel_draft"]
