"""Evaluator-only path inventory and manifest coverage check.

Reference solutions, negative controls, verifier tests, sealed later-stage
inputs and author-only notes are Git-tracked in this private repository. Task
containers exclude them, but publishing this repository or its history would
publish them (PRIN-005). History is never rewritten and tracked bytes never
move, so the inventory in ``readiness/evaluator-only-paths.yaml`` names every
evaluator-only path, and any public release must be a fresh-history export
that contains none of them (``codequalitybench.validation.export_guard``).

``validate_evaluator_only_inventory`` is a pure offline filesystem check used by
``codequalitybench validate``: every evaluator-only path declared by a package
manifest must be covered by an inventory pattern. It reads files only.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema
import yaml  # type: ignore[import-untyped]

from codequalitybench.validation.diagnostics import Diagnostic

INVENTORY_PATH = "readiness/evaluator-only-paths.yaml"
INVENTORY_SCHEMA_PATH = "readiness/evaluator-only-paths.schema.json"

_REPOSITORY_TASK_ROOT = "benchmarks/repository-tasks"
_DRAFT_ROOT = "benchmarks/repository-task-drafts"
_POC_ROOT = "benchmarks/tasks"
_EVALUATOR_REFERENCE_ROOT = "evaluator-references"
_AUTHOR_ONLY_ROOTS = ("candidates", "examples")
_HARBOR_ROOT = "archive"

# repository-task-v1 evaluator asset classes (see repository_tasks.load_task).
_REPOSITORY_TASK_EVALUATOR_PREFIXES = ("reference/", "negative/", "verifier/")
# PoC packages store sealed later-stage inputs under sealed/ and references
# under reference/ (see their promotion-package seal policy).
_POC_EVALUATOR_PREFIXES = ("sealed/", "reference/")
# Draft manifest fields whose values name evaluator-only package paths.
_DRAFT_ROLE_KEYS = frozenset(
    {
        "alternative",
        "alternative_file",
        "alternative_patch",
        "evaluator",
        "evaluator_files",
        "evaluator_only",
        "evaluator_paths",
        "gold",
        "gold_file",
        "gold_patch",
        "initial_reference_paths",
        "initial_verifier",
        "negative",
        "negative_controls",
        "negative_files",
        "negative_patches",
        "negative_paths",
        "reference_paths",
        "references",
        "sealed_from_agent",
        "sealed_future_reference_paths",
        "sealed_future_verifier",
        "sealed_paths",
        "verifier",
    }
)
# Subtrees that describe retained run evidence rather than package assets.
_DRAFT_SKIP_KEYS = frozenset({"evidence", "evidence_paths"})
_SKIPPED_DIRECTORIES = frozenset({".git", ".scratch", "__pycache__", "node_modules"})
_GLOB_CHARACTERS = re.compile(r"[*?\[]")
_EXTENSION = re.compile(r"\.[A-Za-z0-9]+$")
_MAX_MANIFEST_BYTES = 4 * 1024 * 1024


class InventoryError(ValueError):
    """The evaluator-only inventory is missing or malformed."""


@dataclass(frozen=True)
class InventoryEntry:
    pattern: str
    role: str
    declared_by: str


@dataclass(frozen=True)
class Inventory:
    entries: tuple[InventoryEntry, ...]

    def covers(self, path: str, *, case_sensitive: bool = True) -> bool:
        candidate = PurePosixPath(path)
        return any(
            candidate.full_match(entry.pattern, case_sensitive=case_sensitive)
            for entry in self.entries
        )


@dataclass(frozen=True, order=True)
class DeclaredPath:
    """One repository-relative path a manifest marks evaluator-only."""

    path: str
    package: str
    declared_by: str


def load_inventory(root: Path) -> Inventory:
    path = root / INVENTORY_PATH
    schema_path = root / INVENTORY_SCHEMA_PATH
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, json.JSONDecodeError) as exc:
        raise InventoryError(f"cannot read evaluator-only inventory: {exc}") from exc
    try:
        jsonschema.Draft202012Validator(schema).validate(document)
    except jsonschema.ValidationError as exc:
        location = "/".join(str(part) for part in exc.absolute_path) or "<root>"
        raise InventoryError(
            f"evaluator-only inventory invalid at {location}: {exc.message}"
        ) from exc
    entries = tuple(
        InventoryEntry(item["pattern"], item["role"], item["declared_by"])
        for item in document["entries"]
    )
    patterns = [entry.pattern for entry in entries]
    if len(patterns) != len(set(patterns)):
        raise InventoryError("evaluator-only inventory patterns must be unique")
    return Inventory(entries)


# --------------------------------------------------------------------------
# Manifest declarations
# --------------------------------------------------------------------------


def _diagnostic(path: Path | str, message: str) -> Diagnostic:
    return Diagnostic("FFB-EVALUATOR-ONLY-MANIFEST", str(path), message)


def _load_json(path: Path, diagnostics: list[Diagnostic]) -> Any:
    try:
        if path.stat().st_size > _MAX_MANIFEST_BYTES:
            diagnostics.append(_diagnostic(path, "manifest is too large to inspect"))
            return None
        return json.loads(path.read_bytes())
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        diagnostics.append(_diagnostic(path, f"manifest is unreadable: {exc}"))
        return None


def _package_files(package: Path) -> list[str]:
    files: list[str] = []
    for current, directories, names in os.walk(package):
        directories[:] = sorted(
            name for name in directories if name not in _SKIPPED_DIRECTORIES
        )
        base = Path(current)
        files.extend(
            (base / name).relative_to(package).as_posix() for name in sorted(names)
        )
    return files


def _is_path_like(value: str) -> bool:
    return (
        bool(value)
        and not any(character.isspace() for character in value)
        and ":" not in value
        and ("/" in value or _EXTENSION.search(value) is not None)
    )


def _role_strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        if _is_path_like(value):
            yield value
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, Mapping):
                for key in ("file", "path"):
                    if isinstance(item.get(key), str) and _is_path_like(item[key]):
                        yield item[key]
            else:
                yield from _role_strings(item)
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _role_strings(item)


def _draft_role_paths(value: object, trail: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str) or key in _DRAFT_SKIP_KEYS:
                continue
            field = f"{trail}.{key}" if trail else key
            if key in _DRAFT_ROLE_KEYS:
                for path in _role_strings(item):
                    yield field, path
            else:
                yield from _draft_role_paths(item, field)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _draft_role_paths(item, f"{trail}[{index}]")


def _expand(package_prefix: str, declared: str, files: Sequence[str]) -> list[str]:
    """Expand a package-relative file, directory or glob to repository paths."""
    relative = declared.strip("/")
    if _GLOB_CHARACTERS.search(relative):
        matched = [name for name in files if PurePosixPath(name).full_match(relative)]
        probe = _GLOB_CHARACTERS.sub("x", relative).replace("xx", "x")
    else:
        matched = [
            name
            for name in files
            if name == relative or name.startswith(relative + "/")
        ]
        probe = relative if not declared.endswith("/") else f"{relative}/x"
    # An empty expansion still has to be coverable: check a representative path.
    return [f"{package_prefix}/{name}" for name in (matched or [probe])]


def _escapes(declared: str) -> bool:
    parts = PurePosixPath(declared).parts
    return declared.startswith("/") or ".." in parts


def _declare(
    output: list[DeclaredPath],
    diagnostics: list[Diagnostic],
    *,
    package: Path,
    package_prefix: str,
    files: Sequence[str],
    declared: str,
    source: str,
) -> None:
    if _escapes(declared):
        diagnostics.append(
            _diagnostic(
                package, f"{source} declares a path outside the package: {declared}"
            )
        )
        return
    output.extend(
        DeclaredPath(path, package_prefix, source)
        for path in _expand(package_prefix, declared, files)
    )


def _packages(root: Path, relative: str) -> list[Path]:
    base = root / relative
    if not base.is_dir():
        return []
    return sorted(
        item
        for item in base.iterdir()
        if item.is_dir() and not item.is_symlink() and not item.name.startswith(".")
    )


def _repository_task_declarations(
    root: Path, output: list[DeclaredPath], diagnostics: list[Diagnostic]
) -> None:
    for package in _packages(root, _REPOSITORY_TASK_ROOT):
        manifest_path = package / "task.json"
        if not manifest_path.is_file():
            continue
        manifest = _load_json(manifest_path, diagnostics)
        digests = manifest.get("file_digests") if isinstance(manifest, dict) else None
        if not isinstance(digests, dict):
            diagnostics.append(_diagnostic(manifest_path, "file_digests is missing"))
            continue
        prefix = package.relative_to(root).as_posix()
        files = _package_files(package)
        for name in sorted(digests):
            if isinstance(name, str) and name.startswith(
                _REPOSITORY_TASK_EVALUATOR_PREFIXES
            ):
                _declare(
                    output,
                    diagnostics,
                    package=package,
                    package_prefix=prefix,
                    files=files,
                    declared=name,
                    source=f"{prefix}/task.json#file_digests",
                )


def _draft_declarations(
    root: Path, output: list[DeclaredPath], diagnostics: list[Diagnostic]
) -> None:
    for package in _packages(root, _DRAFT_ROOT):
        prefix = package.relative_to(root).as_posix()
        files = _package_files(package)
        for name in files:
            if not name.endswith(".json") or name.startswith("evidence/"):
                continue
            manifest = _load_json(package / name, diagnostics)
            for field, declared in _draft_role_paths(manifest):
                _declare(
                    output,
                    diagnostics,
                    package=package,
                    package_prefix=prefix,
                    files=files,
                    declared=declared,
                    source=f"{prefix}/{name}#{field}",
                )


def _poc_declarations(
    root: Path, output: list[DeclaredPath], diagnostics: list[Diagnostic]
) -> None:
    for package in _packages(root, _POC_ROOT):
        manifest_path = package / "manifest.json"
        if not manifest_path.is_file():
            continue
        prefix = package.relative_to(root).as_posix()
        files = _package_files(package)
        manifest = _load_json(manifest_path, diagnostics)
        digests = manifest.get("file_digests") if isinstance(manifest, dict) else None
        if not isinstance(digests, dict):
            diagnostics.append(_diagnostic(manifest_path, "file_digests is missing"))
            continue
        declared: list[tuple[str, str]] = [
            (name, "manifest.json#file_digests")
            for name in sorted(digests)
            if isinstance(name, str) and name.startswith(_POC_EVALUATOR_PREFIXES)
        ]
        hidden_path = package / "metadata" / "verifier-hidden.json"
        if hidden_path.is_file():
            hidden = _load_json(hidden_path, diagnostics)
            evidence = hidden.get("evidence") if isinstance(hidden, dict) else None
            declared.extend(
                (item, "metadata/verifier-hidden.json#evidence")
                for item in _role_strings(evidence)
            )
        reference_path = package / "metadata" / "reference-solution.json"
        if reference_path.is_file():
            reference = _load_json(reference_path, diagnostics)
            patch = reference.get("patch_path") if isinstance(reference, dict) else None
            declared.extend(
                (item, "metadata/reference-solution.json#patch_path")
                for item in _role_strings(patch)
            )
        for name, source in declared:
            _declare(
                output,
                diagnostics,
                package=package,
                package_prefix=prefix,
                files=files,
                declared=name,
                source=f"{prefix}/{source}",
            )


def _evaluator_reference_declarations(
    root: Path, output: list[DeclaredPath], diagnostics: list[Diagnostic]
) -> None:
    for package in _packages(root, _EVALUATOR_REFERENCE_ROOT):
        manifest_path = package / "manifest.json"
        if not manifest_path.is_file():
            continue
        prefix = package.relative_to(root).as_posix()
        output.append(DeclaredPath(f"{prefix}/manifest.json", prefix, "manifest"))
        manifest = _load_json(manifest_path, diagnostics)
        references = manifest.get("references") if isinstance(manifest, dict) else []
        files = _package_files(package)
        for index, reference in enumerate(
            references if isinstance(references, list) else []
        ):
            if not isinstance(reference, dict):
                continue
            for field in ("source", "notes"):
                record = reference.get(field)
                path = record.get("path") if isinstance(record, dict) else None
                if isinstance(path, str):
                    _declare(
                        output,
                        diagnostics,
                        package=package,
                        package_prefix=prefix,
                        files=files,
                        declared=path,
                        source=f"{prefix}/manifest.json#references[{index}].{field}",
                    )


def _author_only_declarations(root: Path, output: list[DeclaredPath]) -> None:
    for base in _AUTHOR_ONLY_ROOTS:
        for package in _packages(root, base):
            prefix = package.relative_to(root).as_posix()
            output.extend(
                DeclaredPath(f"{prefix}/{name}", prefix, "AUTHOR-ONLY file contract")
                for name in _package_files(package)
                if "author-only" in PurePosixPath(name).name
            )


def _harbor_declarations(
    root: Path, output: list[DeclaredPath], diagnostics: list[Diagnostic]
) -> None:
    base = root / _HARBOR_ROOT
    if not base.is_dir():
        return
    for relative in _package_files(base):
        if PurePosixPath(relative).name != "task.toml":
            continue
        manifest_path = base / relative
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            diagnostics.append(_diagnostic(manifest_path, f"unreadable: {exc}"))
            continue
        verifier = manifest.get("verifier")
        if not (
            isinstance(verifier, dict)
            and verifier.get("environment_mode") == "separate"
        ):
            continue
        package = manifest_path.parent
        prefix = package.relative_to(root).as_posix()
        files = _package_files(package)
        for directory in ("solution", "tests"):
            if (package / directory).is_dir():
                _declare(
                    output,
                    diagnostics,
                    package=package,
                    package_prefix=prefix,
                    files=files,
                    declared=f"{directory}/",
                    source=f"{prefix}/task.toml#verifier.environment_mode",
                )


def declared_evaluator_only_paths(
    root: Path,
) -> tuple[tuple[DeclaredPath, ...], tuple[Diagnostic, ...]]:
    """Return every evaluator-only path the repository's manifests declare."""
    output: list[DeclaredPath] = []
    diagnostics: list[Diagnostic] = []
    _repository_task_declarations(root, output, diagnostics)
    _draft_declarations(root, output, diagnostics)
    _poc_declarations(root, output, diagnostics)
    _evaluator_reference_declarations(root, output, diagnostics)
    _author_only_declarations(root, output)
    _harbor_declarations(root, output, diagnostics)
    return tuple(sorted(set(output))), tuple(sorted(set(diagnostics)))


def validate_evaluator_only_inventory(root: Path) -> list[Diagnostic]:
    """Fail when a manifest declares an evaluator-only path the inventory misses."""
    declared, diagnostics = declared_evaluator_only_paths(root)
    result = list(diagnostics)
    if not declared:
        return result
    try:
        inventory = load_inventory(root)
    except InventoryError as exc:
        return [
            *result,
            Diagnostic(
                "FFB-EVALUATOR-ONLY-INVENTORY", str(root / INVENTORY_PATH), str(exc)
            ),
        ]
    reported: set[str] = set()
    for item in declared:
        if item.path in reported or inventory.covers(item.path):
            continue
        reported.add(item.path)
        result.append(
            Diagnostic(
                "FFB-EVALUATOR-ONLY-UNCOVERED",
                item.path,
                f"declared evaluator-only by {item.declared_by} but not covered by "
                f"{INVENTORY_PATH}",
            )
        )
    return result
