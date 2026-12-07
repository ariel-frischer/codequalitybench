"""Deterministic metadata-first classification of retained patch observations."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatch

from codequalitybench.quality.patches import PatchGeometry


@dataclass(frozen=True, slots=True)
class ClassifiedChange:
    path: str
    file_class: str
    module: str
    changed_lines: int
    rule_id: str
    confidence: str = "declared-rule"


@dataclass(frozen=True, slots=True)
class ScopeViolation:
    path: str
    rule: str


@dataclass(frozen=True, slots=True)
class ClassificationResult:
    items: tuple[ClassifiedChange, ...]
    counts: dict[str, int]
    test_to_source_ratio: float | None
    dependency_churn: tuple[str, ...]
    public_api_churn: tuple[str, ...]
    scope_violations: tuple[ScopeViolation, ...]
    limitations: tuple[str, ...]


def _classify(path: str, language: str) -> tuple[str, str]:
    lower = path.lower()
    name = path.rsplit("/", 1)[-1]
    if name in {
        "pyproject.toml",
        "uv.lock",
        "go.mod",
        "go.sum",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
    } or name.startswith("requirements"):
        return "dependency", "class-dependency-v1"
    if lower.startswith(("vendor/", "third_party/", "node_modules/")):
        return "vendored", "class-vendored-v1"
    if lower.startswith(("dist/", "build/")) or ".generated." in lower:
        return "generated", "class-generated-v1"
    if (
        lower.startswith(("tests/", "test/"))
        or name.startswith("test_")
        or name.endswith(("_test.go", ".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx"))
    ):
        return "test", "class-test-v1"
    if lower.startswith("docs/") or lower.endswith((".md", ".rst")):
        return "documentation", "class-doc-v1"
    if lower.endswith((".toml", ".yaml", ".yml", ".json", ".ini", ".cfg")):
        return "configuration", "class-config-v1"
    if language == "python" and lower.endswith(".py"):
        return "source", "class-source-python-v1"
    if language == "go" and lower.endswith(".go"):
        return "source", "class-source-go-v1"
    if language == "typescript" and lower.endswith((".ts", ".tsx")):
        return "source", "class-source-typescript-v1"
    return "unclassified", "class-unclassified-v1"


def infer_source_language(paths: Iterable[str]) -> str:
    suffixes = {"py": "python", "go": "go", "ts": "typescript", "tsx": "typescript"}
    languages = {
        suffixes[path.rsplit(".", 1)[-1].lower()]
        for path in paths
        if path.rsplit(".", 1)[-1].lower() in suffixes
    }
    return next(iter(languages)) if len(languages) == 1 else "unknown"


def _matches(path: str, patterns: tuple[str, ...]) -> bool:
    return any(
        fnmatch(path, pattern)
        or (pattern.endswith("/**") and path.startswith(pattern[:-3] + "/"))
        for pattern in patterns
    )


def analyze_classification(
    geometry: PatchGeometry,
    *,
    language: str,
    allowed_paths: tuple[str, ...] = (),
    expected_modules: tuple[str, ...] = (),
) -> ClassificationResult:
    items: list[ClassifiedChange] = []
    for changed in geometry.files:
        file_class, rule = _classify(changed.path, language)
        module = changed.path.split("/", 1)[0]
        items.append(
            ClassifiedChange(
                changed.path,
                file_class,
                module,
                changed.additions + changed.deletions,
                rule,
            )
        )
    items.sort(key=lambda item: item.path)
    counts: dict[str, int] = {}
    for item in items:
        counts[item.file_class] = counts.get(item.file_class, 0) + 1
    source_lines = sum(
        item.changed_lines for item in items if item.file_class == "source"
    )
    test_lines = sum(item.changed_lines for item in items if item.file_class == "test")
    limitations: list[str] = []
    ratio = None
    if source_lines:
        ratio = test_lines / source_lines
    else:
        limitations.append("source changed-line denominator is zero")
    if any(item.file_class == "unclassified" for item in items):
        limitations.append("unclassified changes limit ratio interpretation")
    violations: list[ScopeViolation] = []
    for item in items:
        if allowed_paths and not _matches(item.path, allowed_paths):
            violations.append(
                ScopeViolation(item.path, "outside declared allowed paths")
            )
        elif expected_modules and item.module not in expected_modules:
            violations.append(
                ScopeViolation(item.path, "outside declared expected modules")
            )
    dependency = tuple(item.path for item in items if item.file_class == "dependency")
    public_api = tuple(
        changed.path
        for changed in geometry.files
        if _classify(changed.path, language)[0] == "source"
        and any(
            line.startswith(("def ", "class ", "func "))
            and not line.startswith("def _")
            for line in changed.added_lines + changed.deleted_lines
        )
    )
    return ClassificationResult(
        tuple(items),
        dict(sorted(counts.items())),
        ratio,
        tuple(sorted(dependency)),
        tuple(sorted(public_api)),
        tuple(sorted(violations, key=lambda item: item.path)),
        tuple(sorted(limitations)),
    )
