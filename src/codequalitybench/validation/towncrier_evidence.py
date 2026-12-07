from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from codequalitybench.validation.diagnostics import Diagnostic

PACKAGE_RELATIVE = Path(
    "benchmarks/repository-task-drafts/towncrier-collision-lifecycle-v1"
)
_DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_WINDOWS_ABSOLUTE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]")
_POSIX_ABSOLUTE = re.compile(r"(?<![A-Za-z0-9])/(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+")
_TEXT_SUFFIXES = frozenset({".json", ".md"})
_LOCAL_MARKERS = (
    "docs/local",
    "file://",
    ".worktrees",
    "/home/",
    "/tmp/",
    "/workspace/",
    "~/",
)


def _diagnostic(code: str, path: Path, message: str) -> Diagnostic:
    return Diagnostic(code, path.as_posix(), message)


class _DuplicateJsonKeyError(ValueError):
    pass


def _duplicate_free_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKeyError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_json(path: Path, diagnostics: list[Diagnostic]) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(), object_pairs_hook=_duplicate_free_pairs)
    except _DuplicateJsonKeyError as exc:
        diagnostics.append(_diagnostic("FFB-TOWNCRIER-EVIDENCE-READ", path, str(exc)))
        return None
    except (OSError, json.JSONDecodeError) as exc:
        diagnostics.append(_diagnostic("FFB-TOWNCRIER-EVIDENCE-READ", path, str(exc)))
        return None
    if not isinstance(value, dict):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                path,
                "top-level value must be an object",
            )
        )
        return None
    return value


def _is_relative(value: object) -> bool:
    if not isinstance(value, str) or not value or "\\" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and all(
        part not in {"", ".", ".."} for part in path.parts
    )


def _digest(path: Path) -> str:
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def _check_digest(
    value: object, path: Path, label: str, diagnostics: list[Diagnostic]
) -> bool:
    if isinstance(value, str) and _DIGEST.fullmatch(value):
        return True
    diagnostics.append(
        _diagnostic(
            "FFB-TOWNCRIER-EVIDENCE-DIGEST",
            path,
            f"{label} must be a sha256 digest",
        )
    )
    return False


def _contains_local_reference(text: str) -> bool:
    lowered = text.lower().replace("\\", "/")
    if any(marker in lowered for marker in _LOCAL_MARKERS):
        return True
    without_urls = re.sub(r"https?://[^\s\"'<>]+", "", text)
    return bool(
        _WINDOWS_ABSOLUTE.search(without_urls) or _POSIX_ABSOLUTE.search(without_urls)
    )


def _scan_tracked_text(package: Path, diagnostics: list[Diagnostic]) -> None:
    for path in sorted(package.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in _TEXT_SUFFIXES:
            continue
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue
        if _contains_local_reference(text):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-PATH",
                    path.relative_to(package),
                    "tracked metadata contains an absolute or local-only evidence reference",
                )
            )


def _validate_bundle_manifest(
    package: Path, manifest: dict[str, Any], diagnostics: list[Diagnostic]
) -> None:
    manifest_path = package / "evidence/manifest.json"
    files = manifest.get("files")
    if not isinstance(files, dict):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                manifest_path,
                "files must be an object",
            )
        )
        return
    if manifest.get("self_digest") is not None:
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                manifest_path,
                "self_digest must remain null because the manifest excludes itself",
            )
        )
    for relative, expected in sorted(files.items()):
        if not _is_relative(relative):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-PATH",
                    manifest_path,
                    f"manifest path is not repository-relative: {relative!r}",
                )
            )
            continue
        target = package / relative
        if not target.is_file():
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-READ",
                    manifest_path,
                    f"manifest target is missing: {relative}",
                )
            )
            continue
        if not _check_digest(expected, manifest_path, relative, diagnostics):
            continue
        if expected != _digest(target):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-DIGEST",
                    manifest_path,
                    f"digest mismatch for {relative}",
                )
            )


def _validate_task_digests(package: Path, diagnostics: list[Diagnostic]) -> None:
    task_path = package / "task.json"
    task = _load_json(task_path, diagnostics)
    if task is None:
        return
    entries = task.get("file_digests")
    if not isinstance(entries, dict):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                task_path,
                "file_digests must be an object",
            )
        )
        return
    actual_files = {
        path.relative_to(package).as_posix()
        for path in package.rglob("*")
        if path.is_file() and path != task_path
    }
    declared_files = set(entries)
    if actual_files != declared_files:
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-DIGEST",
                task_path,
                "file_digests must cover every package file except task.json exactly once",
            )
        )
    for relative, expected in sorted(entries.items()):
        if not _is_relative(relative):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-PATH",
                    task_path,
                    f"task digest path is not repository-relative: {relative!r}",
                )
            )
            continue
        target = package / relative
        if not target.is_file():
            continue
        if not _check_digest(expected, task_path, relative, diagnostics):
            continue
        if expected != _digest(target):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-DIGEST",
                    task_path,
                    f"task digest mismatch for {relative}",
                )
            )


def _validate_arithmetic(
    index_path: Path, index: dict[str, Any], diagnostics: list[Diagnostic]
) -> None:
    scope = index.get("scope")
    variants = index.get("variants")
    arithmetic = index.get("arithmetic")
    if (
        not isinstance(scope, dict)
        or not isinstance(variants, list)
        or not isinstance(arithmetic, dict)
    ):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                index_path,
                "scope, variants, and arithmetic are required objects/lists",
            )
        )
        return
    nodes = scope.get("selected_upstream_nodes")
    if (
        scope.get("variant_count") != 11
        or scope.get("selected_upstream_nodes_per_variant") != 10
        or not isinstance(nodes, list)
        or len(nodes) != 10
        or len(set(nodes)) != 10
        or scope.get("full_upstream_suite") != "not-run"
    ):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCOPE",
                index_path,
                "evidence must retain exactly ten selected nodes and no full-suite claim",
            )
        )
    if len(variants) != 11:
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCOPE",
                index_path,
                "evidence must contain eleven variants",
            )
        )
        return
    totals = {"collected": 0, "passed": 0, "expected_failures": 0, "skipped": 0}
    groups: dict[str, list[dict[str, Any]]] = {"initial": [], "sealed": []}
    for variant in variants:
        if not isinstance(variant, dict):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                    index_path,
                    "variant must be an object",
                )
            )
            continue
        behavior = variant.get("behavioral")
        regression = variant.get("selected_upstream_regression")
        if not isinstance(behavior, dict) or not isinstance(regression, dict):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                    index_path,
                    "variant result sections are required",
                )
            )
            continue
        if variant.get("stage") not in groups:
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-SCOPE",
                    index_path,
                    "variant stage must be initial or sealed",
                )
            )
        else:
            groups[variant["stage"]].append(variant)
        for key in totals:
            value = behavior.get(key)
            if not isinstance(value, int) or value < 0:
                diagnostics.append(
                    _diagnostic(
                        "FFB-TOWNCRIER-EVIDENCE-ARITHMETIC",
                        index_path,
                        f"invalid behavioral {key}",
                    )
                )
                continue
            totals[key] += value
        if behavior.get("collected") != behavior.get("passed", -1) + behavior.get(
            "expected_failures", -1
        ) + behavior.get("skipped", -1):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-ARITHMETIC",
                    index_path,
                    "variant behavioral arithmetic does not reconcile",
                )
            )
        if (
            regression.get("collected") != 10
            or regression.get("passed") != 10
            or regression.get("failed") != 0
            or regression.get("skipped") != 0
        ):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-SCOPE",
                    index_path,
                    "every variant must pass all ten selected regression nodes",
                )
            )
        for patch_digest in variant.get("patch_digests", []):
            _check_digest(patch_digest, index_path, "patch digest", diagnostics)
    if totals != {
        "collected": 120,
        "passed": 109,
        "expected_failures": 11,
        "skipped": 0,
    }:
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-ARITHMETIC",
                index_path,
                "variant totals do not equal 120 = 109 + 11 + 0",
            )
        )
    if len(groups["initial"]) != 6 or len(groups["sealed"]) != 5:
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCOPE",
                index_path,
                "initial/sealed variant partition must be 6/5",
            )
        )
    aggregate = arithmetic.get("selected_upstream_regression")
    if aggregate != {
        "collected": 110,
        "passed": 110,
        "failed": 0,
        "skipped": 0,
        "equation": "110 = 110 + 0 + 0",
    }:
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-ARITHMETIC",
                index_path,
                "selected regression arithmetic does not reconcile",
            )
        )


def _validate_claims(
    index_path: Path, index: dict[str, Any], diagnostics: list[Diagnostic]
) -> None:
    claims = index.get("claims")
    if not isinstance(claims, dict):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCHEMA", index_path, "claims must be an object"
            )
        )
        return
    expected_false = (
        "promotion_authorized",
        "core_ready",
        "corpus_accepted",
        "difficulty_calibrated",
        "full_suite_run",
        "model_execution",
        "provider_execution",
    )
    if any(claims.get(key) is not False for key in expected_false):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-CLAIMS",
                index_path,
                "promotion, core, corpus, full-suite, and execution claims must remain false",
            )
        )
    if (
        claims.get("full_upstream_suite") != "not-run"
        or claims.get("network") != "denied"
    ):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-CLAIMS",
                index_path,
                "full-suite and network status must remain bounded and denied",
            )
        )


def _validate_digest_table(
    index_path: Path, index: dict[str, Any], diagnostics: list[Diagnostic]
) -> None:
    variants = index.get("variants")
    table = index.get("digest_table")
    if not isinstance(variants, list) or not isinstance(table, list):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                index_path,
                "digest_table and variants are required",
            )
        )
        return
    expected = {
        (item.get("name"), artifact)
        for item in variants
        if isinstance(item, dict)
        for artifact in ("behavior.log", "regression.log", "result.json")
    }
    actual: set[tuple[object, object]] = set()
    seen: set[tuple[object, object]] = set()
    for item in table:
        if not isinstance(item, dict):
            continue
        key = (item.get("variant"), item.get("artifact"))
        if key in seen:
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-DIGEST",
                    index_path,
                    "digest table contains duplicate (variant, artifact) identity: "
                    f"{key!r}",
                )
            )
        seen.add(key)
        actual.add(key)
        _check_digest(item.get("digest"), index_path, "log/result digest", diagnostics)
        if (
            item.get("retention") != "private-historical-only"
            or item.get("promoted") is not False
        ):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-CLAIMS",
                    index_path,
                    "raw log/result artifacts must remain private and unpromoted",
                )
            )
    if actual != expected:
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-DIGEST",
                index_path,
                "digest table must contain behavior, regression, and result identities for every variant",
            )
        )


def _validate_dependencies(
    index_path: Path, index: dict[str, Any], diagnostics: list[Diagnostic]
) -> None:
    closure = index.get("dependency_closure")
    if not isinstance(closure, dict):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-SCHEMA",
                index_path,
                "dependency_closure must be an object",
            )
        )
        return
    packages = closure.get("packages")
    if (
        not isinstance(packages, list)
        or closure.get("package_count") != 13
        or len(packages) != 13
    ):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-DEPENDENCY",
                index_path,
                "dependency closure must contain thirteen packages",
            )
        )
        return
    names: set[str] = set()
    for package in packages:
        if not isinstance(package, dict) or not isinstance(package.get("name"), str):
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-DEPENDENCY",
                    index_path,
                    "dependency entry is malformed",
                )
            )
            continue
        names.add(package["name"])
        _check_digest(
            package.get("wheel_digest"),
            index_path,
            "dependency wheel digest",
            diagnostics,
        )
        if package.get("license_text_promoted") is not False:
            diagnostics.append(
                _diagnostic(
                    "FFB-TOWNCRIER-EVIDENCE-CLAIMS",
                    index_path,
                    "dependency license text must not be promoted",
                )
            )
    if len(names) != 13:
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-DEPENDENCY",
                index_path,
                "dependency names must be unique",
            )
        )
    for key in (
        "overlay_digest",
        "source_manifest_digest",
        "lock_digest",
        "wheelhouse_inventory_digest",
    ):
        _check_digest(closure.get(key), index_path, key, diagnostics)
    if any(
        closure.get(key) is not False
        for key in (
            "wheel_bytes_promoted",
            "extracted_overlay_promoted",
            "lock_material_promoted",
        )
    ):
        diagnostics.append(
            _diagnostic(
                "FFB-TOWNCRIER-EVIDENCE-CLAIMS",
                index_path,
                "private dependency artifacts must not be promoted",
            )
        )


def validate_towncrier_evidence(root: Path) -> list[Diagnostic]:
    """Validate the tracked, sanitized Towncrier evidence surface offline."""
    package = root / PACKAGE_RELATIVE
    if not package.is_dir():
        return []
    diagnostics: list[Diagnostic] = []
    _scan_tracked_text(package, diagnostics)
    index_path = package / "evidence/index.json"
    manifest_path = package / "evidence/manifest.json"
    index = _load_json(index_path, diagnostics)
    manifest = _load_json(manifest_path, diagnostics)
    if manifest is not None:
        _validate_bundle_manifest(package, manifest, diagnostics)
    _validate_task_digests(package, diagnostics)
    if index is not None:
        _validate_arithmetic(index_path, index, diagnostics)
        _validate_claims(index_path, index, diagnostics)
        _validate_digest_table(index_path, index, diagnostics)
        _validate_dependencies(index_path, index, diagnostics)
        tracked_artifacts = index.get("tracked_artifacts")
        if isinstance(tracked_artifacts, list):
            for relative in tracked_artifacts:
                if not _is_relative(relative) or not (package / relative).is_file():
                    diagnostics.append(
                        _diagnostic(
                            "FFB-TOWNCRIER-EVIDENCE-PATH",
                            index_path,
                            f"tracked artifact is missing or unsafe: {relative!r}",
                        )
                    )
    return diagnostics
