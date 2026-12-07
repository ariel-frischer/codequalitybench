from __future__ import annotations

"""Validation-only support for YAML-authored pilot study packages.

A study package is planning metadata. This module only parses trusted local files,
validates existing contracts, and emits deterministic diagnostics. It deliberately
contains no runner, scheduler, subprocess, network, credential, or admission path.
"""

import json
import math
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

import yaml  # type: ignore[import-untyped]

from codequalitybench.identity import (
    artifact_content_digest,
    is_exact_git_commit,
    make_identity,
    verify_identity,
)
from codequalitybench.validation.diagnostics import Diagnostic, report
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)
from codequalitybench.validation.study_contracts import (
    StudyContractError,
    validate_experiment_instance,
)

PACKAGE_SCHEMA = "study-package.schema.json"
PACKAGE_KIND = "study-package"
PACKAGE_ID_RE = re.compile(r"^ffb:study-package:sha256:[0-9a-f]{64}$")
SEMANTIC_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
CLAIM_RE = re.compile(
    r"(?:validation|package(?:\s+validity)?)\s+(?:grants?|permits?|authorizes?)"
    r"|(?:authorized|permission)\s+to\s+(?:execute|run|evaluate)",
    re.IGNORECASE,
)
FORBIDDEN_PACKAGE_KEYS = frozenset(
    {
        "agent",
        "aggregate",
        "attempt",
        "command",
        "container",
        "credential",
        "endpoint",
        "execute",
        "execution",
        "model",
        "outcome",
        "provider",
        "result",
        "run",
        "submit",
        "trajectory",
    }
)
REQUIRED_OBSERVABILITY_CONTRACTS = (
    ("matched-run", "matched-run.schema.json", "1.0.0"),
    ("treatment-outcome", "treatment-outcome.schema.json", "1.0.0"),
    ("attempt", "attempt.schema.json", "1.0.0"),
    ("execution-trajectory", "execution-trajectory.schema.json", "1.0.0"),
    ("evidence-artifact-manifest", "evidence-artifact-manifest.schema.json", "1.0.0"),
    ("metric-receipt", "metric-receipt.schema.json", "1.0.0"),
    ("aggregate-report", "aggregate-report.schema.json", "1.0.0"),
)


class StudyPackageError(ValueError):
    """Raised when YAML cannot be safely converted to a package document."""


class StrictSafeLoader(yaml.SafeLoader):  # type: ignore[misc]
    """SafeLoader variant that rejects duplicate mapping keys."""


def _construct_mapping(
    loader: StrictSafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[object, object]:
    if not isinstance(node, yaml.MappingNode):
        raise yaml.constructor.ConstructorError(
            None, None, "expected a YAML mapping", node.start_mark
        )
    mapping: dict[object, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key: {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


def _ensure_json_values(value: object, path: str = "<root>") -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise StudyPackageError(f"{path} contains a non-finite number")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _ensure_json_values(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise StudyPackageError(f"{path} contains a non-string mapping key")
            _ensure_json_values(item, f"{path}.{key}")
        return
    raise StudyPackageError(f"{path} contains an unsupported YAML value")


def load_study_package(path: Path) -> dict[str, Any]:
    """Load one strict, safe YAML mapping without executing YAML tags."""

    try:
        with path.open(encoding="utf-8") as stream:
            value = yaml.load(stream, Loader=StrictSafeLoader)
    except (OSError, yaml.YAMLError) as exc:
        raise StudyPackageError(str(exc)) from exc
    if not isinstance(value, dict):
        raise StudyPackageError("top-level study package must be a mapping")
    _ensure_json_values(value)
    return value


def load_yaml_package(path: Path) -> dict[str, Any]:
    """Compatibility alias for the YAML-first package loader."""

    return load_study_package(path)


def package_identity(document: Mapping[str, Any]) -> str:
    """Compute the content-addressed identity of a package document."""

    return make_identity(PACKAGE_KIND, document)


def compute_package_identity(document: Mapping[str, Any]) -> str:
    """Compatibility alias for :func:`package_identity`."""

    return package_identity(document)


def _repository_root(path: Path) -> Path:
    current = path.resolve()
    if current.is_file():
        current = current.parent
    for candidate in (current, *current.parents):
        if (candidate / "pyproject.toml").is_file() and (
            candidate / "schemas"
        ).is_dir():
            return candidate
    raise StudyPackageError(f"could not locate repository root from {path}")


def _diagnostic(code: str, path: Path, message: str) -> Diagnostic:
    return Diagnostic(code, str(path), message)


def _safe_relative_path(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise StudyPackageError(f"{label} must be a non-empty relative path")
    if (
        value.startswith(("/", "\\"))
        or re.match(r"^[A-Za-z]:", value)
        or "://" in value
    ):
        raise StudyPackageError(f"{label} must be repository-relative")
    pure = PurePosixPath(value)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        raise StudyPackageError(f"{label} must be normalized without traversal")
    normalized = pure.as_posix()
    if normalized != value or "\\" in value:
        raise StudyPackageError(f"{label} must use a normalized POSIX path")

    root_resolved = root.resolve()
    candidate = root / value
    if candidate.is_symlink():
        raise StudyPackageError(f"{label} must not resolve through a symlink")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise StudyPackageError(f"{label} escapes the repository root") from exc
    if not resolved.is_file():
        raise StudyPackageError(f"{label} does not identify an existing file")
    return resolved


def _load_json_file(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise StudyPackageError(str(exc)) from exc
    if not isinstance(value, dict):
        raise StudyPackageError("referenced JSON artifact must be an object")
    return value


def _registry_entries(root: Path) -> dict[str, dict[str, Any]]:
    try:
        registry = json.loads((root / "schemas" / "registry.json").read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise StudyPackageError(f"schema registry is unreadable: {exc}") from exc
    entries = registry.get("schemas") if isinstance(registry, dict) else None
    if not isinstance(entries, list):
        raise StudyPackageError("schema registry schemas must be a list")
    result: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("path"), str):
            result[entry["path"]] = entry
    return result


def _verify_registered_schema(
    root: Path, schema_name: object, schema_version: object
) -> None:
    if not isinstance(schema_name, str) or not isinstance(schema_version, str):
        raise StudyPackageError("reference schema and version must be strings")
    entries = _registry_entries(root)
    entry = entries.get(schema_name)
    if entry is None:
        raise StudyPackageError(f"schema is not registered: {schema_name}")
    if entry.get("version") != schema_version:
        raise StudyPackageError(
            f"schema version does not match registry for {schema_name}"
        )
    schema_path = root / "schemas" / schema_name
    if not schema_path.is_file():
        raise StudyPackageError(f"registered schema is missing: {schema_name}")


def _validate_artifact_reference(
    root: Path,
    reference: object,
    *,
    expected_schema: str,
    expected_kind: str,
    label: str,
) -> dict[str, Any]:
    if not isinstance(reference, dict):
        raise StudyPackageError(f"{label} must be an object")
    path = _safe_relative_path(root, reference.get("path"), f"{label}.path")
    _verify_registered_schema(
        root, reference.get("schema"), reference.get("schema_version")
    )
    if reference.get("schema") != expected_schema:
        raise StudyPackageError(f"{label}.schema must be {expected_schema}")
    document = _load_json_file(path)
    if document.get("schema_version") != reference.get("schema_version"):
        raise StudyPackageError(f"{label} schema version differs from target")
    if document.get("id") != reference.get("id"):
        raise StudyPackageError(f"{label} identity differs from target")
    if not verify_identity(document, expected_kind=expected_kind):
        raise StudyPackageError(f"{label} identity does not match canonical content")
    try:
        validate_schema_instance(root / "schemas", expected_schema, document)
    except SchemaContractError as exc:
        raise StudyPackageError(f"{label} violates {expected_schema}: {exc}") from exc
    return document


def _validate_profile_reference(root: Path, reference: object) -> dict[str, Any]:
    profile = _validate_artifact_reference(
        root,
        reference,
        expected_schema="observability-profile.schema.json",
        expected_kind="observability-profile",
        label="observability.profile_ref",
    )
    if profile.get("grants_execution_authority") is not False:
        raise StudyPackageError(
            "observability profile must not grant execution authority"
        )
    return profile


def _validate_slug(document: Mapping[str, Any]) -> None:
    title = document.get("title")
    name = document.get("name")
    description = document.get("description")
    if not isinstance(title, str) or not title.strip():
        raise StudyPackageError("title must contain non-whitespace prose")
    if not isinstance(name, str) or not name.strip():
        raise StudyPackageError("name must contain non-whitespace prose")
    if not isinstance(description, str) or not description.strip():
        raise StudyPackageError("description must contain non-whitespace prose")
    slug = document.get("slug")
    if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
        raise StudyPackageError("slug must use lowercase hyphen-separated words")


def _validate_package_safety(document: Mapping[str, Any]) -> None:
    violations: list[str] = []

    def visit(value: object, path: str) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                key_text = str(key)
                if key_text in FORBIDDEN_PACKAGE_KEYS:
                    violations.append(f"{path}.{key_text}")
                visit(item, f"{path}.{key_text}")
        elif isinstance(value, list):
            for index, item in enumerate(value):
                visit(item, f"{path}[{index}]")
        elif isinstance(value, str) and CLAIM_RE.search(value):
            violations.append(path)

    visit(document, "package")
    if violations:
        raise StudyPackageError(
            "package contains execution or authorization-shaped content at "
            + ", ".join(sorted(violations))
        )


def _validate_repository_binding(root: Path, binding: object) -> None:
    if not isinstance(binding, dict):
        raise StudyPackageError("repository_binding must be an object")
    version = binding.get("factoryflowbench_version")
    if not isinstance(version, str) or not SEMANTIC_VERSION_RE.fullmatch(version):
        raise StudyPackageError("CodeQualityBench version must be semantic")
    try:
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise StudyPackageError(f"project metadata is unreadable: {exc}") from exc
    project_version = project.get("project", {}).get("version")
    if version != project_version:
        raise StudyPackageError("CodeQualityBench version differs from pyproject.toml")
    if not is_exact_git_commit(binding.get("git_commit")):
        raise StudyPackageError("git_commit must be a full lowercase 40-character id")


def _validate_experiment_set(
    root: Path,
    document: Mapping[str, Any],
    analysis_plan: dict[str, Any],
) -> list[dict[str, Any]]:
    references = document.get("experiment_manifests")
    if not isinstance(references, list) or not references:
        raise StudyPackageError("at least one experiment manifest is required")
    experiments: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for index, reference in enumerate(references):
        if isinstance(reference, dict) and isinstance(reference.get("path"), str):
            path_value = reference["path"]
            if path_value in seen_paths:
                raise StudyPackageError("experiment manifest paths must be unique")
            seen_paths.add(path_value)
        experiment = _validate_artifact_reference(
            root,
            reference,
            expected_schema="experiment.schema.json",
            expected_kind="experiment",
            label=f"experiment_manifests[{index}]",
        )
        try:
            validate_experiment_instance(
                experiment, analysis_plan, schema_root=root / "schemas"
            )
        except StudyContractError as exc:
            raise StudyPackageError(
                f"experiment_manifests[{index}] violates study contracts: {exc}"
            ) from exc
        experiments.append(experiment)
    paths = [
        str(reference["path"])
        for reference in references
        if isinstance(reference, dict)
    ]
    if paths != sorted(paths):
        raise StudyPackageError("experiment manifests must use stable path ordering")
    return experiments


def _validate_baseline(
    document: Mapping[str, Any],
    analysis_plan: dict[str, Any],
    experiments: list[dict[str, Any]],
) -> None:
    baseline = document.get("baseline")
    if not isinstance(baseline, dict):
        raise StudyPackageError("baseline must be an explicit object")
    expected_treatments = {
        str(experiment["treatment_id"]) for experiment in experiments
    }
    declared_treatments = set(baseline.get("canonical_treatment_ids", ()))
    plan_treatments = {
        str(item["treatment_id"]) for item in analysis_plan.get("treatments", [])
    }
    if (
        declared_treatments != expected_treatments
        or plan_treatments != expected_treatments
    ):
        raise StudyPackageError(
            "baseline treatment identities must exactly match manifests and analysis plan"
        )
    if analysis_plan.get("study_kind") != "model_comparison":
        raise StudyPackageError(
            "pilot baseline requires a model-comparison analysis plan"
        )

    controls_by_lifecycle: dict[str, dict[str, Any]] = {}
    treatments_by_lifecycle: dict[str, set[str]] = {}
    for experiment in experiments:
        controls = experiment.get("controls")
        if not isinstance(controls, dict):
            raise StudyPackageError("experiment controls must be an object")
        workflow = controls.get("outer_workflow")
        if (
            experiment.get("study_kind") != "model_comparison"
            or experiment.get("treatment_kind") != "model"
            or experiment.get("technical_seed") != 0
            or not isinstance(workflow, dict)
            or workflow.get("id") != "direct_single_agent"
            or workflow.get("context_strategy") != "single_session"
            or controls.get("inner_harness") != "mini-swe-agent-v2"
        ):
            raise StudyPackageError(
                "manifest controls contradict the expanded baseline"
            )
        lifecycle_id = str(experiment["task_lifecycle_id"])
        comparable = {key: value for key, value in controls.items() if key != "model"}
        previous = controls_by_lifecycle.setdefault(lifecycle_id, comparable)
        if comparable != previous:
            raise StudyPackageError(
                "model manifests must share all non-model controls within a task lifecycle"
            )
        treatments_by_lifecycle.setdefault(lifecycle_id, set()).add(
            str(experiment["treatment_id"])
        )
    if any(
        treatments != expected_treatments
        for treatments in treatments_by_lifecycle.values()
    ):
        raise StudyPackageError(
            "every task lifecycle must contain the complete declared treatment set"
        )


def _validate_scheduling(document: Mapping[str, Any]) -> None:
    scheduling = document.get("scheduling")
    if not isinstance(scheduling, dict):
        raise StudyPackageError("scheduling must be declarative metadata")
    concurrency = scheduling.get("max_concurrency")
    if (
        not isinstance(concurrency, int)
        or isinstance(concurrency, bool)
        or concurrency <= 0
        or not math.isfinite(float(concurrency))
    ):
        raise StudyPackageError("max_concurrency must be a positive finite integer")
    if (
        scheduling.get("ordering_policy")
        != "stable_manifest_path_then_treatment_identity"
    ):
        raise StudyPackageError("unsupported or ambiguous ordering policy")
    if scheduling.get("ordering_keys") != ["experiment_manifest_path", "treatment_id"]:
        raise StudyPackageError("ordering keys must be complete and policy-consistent")


def _validate_observability(root: Path, document: Mapping[str, Any]) -> None:
    observability = document.get("observability")
    if not isinstance(observability, dict):
        raise StudyPackageError("observability must reference existing contracts")
    _validate_profile_reference(root, observability.get("profile_ref"))
    contracts = observability.get("required_contracts")
    if not isinstance(contracts, list):
        raise StudyPackageError("required observability contracts must be a list")
    actual: list[tuple[str, str, str]] = []
    for index, item in enumerate(contracts):
        if not isinstance(item, dict):
            raise StudyPackageError(f"required_contracts[{index}] must be an object")
        name, schema, version = (
            item.get("name"),
            item.get("schema"),
            item.get("schema_version"),
        )
        _verify_registered_schema(root, schema, version)
        actual.append((str(name), str(schema), str(version)))
    if tuple(actual) != REQUIRED_OBSERVABILITY_CONTRACTS:
        raise StudyPackageError(
            "observability must enumerate MatchedRun, TreatmentOutcome, Attempt, "
            "ExecutionTrajectory, EvidenceArtifactManifest, MetricReceipt, and "
            "AggregateReport exactly once"
        )


def _validate_governance(root: Path, document: Mapping[str, Any]) -> None:
    governance = document.get("governance")
    if not isinstance(governance, dict):
        raise StudyPackageError("governance references are required")
    safety = governance.get("safety_policy")
    allowed_policy_paths = {
        "docs/safety.md",
        "archive/private-pilot-history/private-pilot-v1-luna-replicate-0003/docs/safety.md",
    }
    if not isinstance(safety, dict) or safety.get("path") not in allowed_policy_paths:
        raise StudyPackageError(
            "safety_policy must reference current or exact archived policy bytes"
        )
    safety_path = _safe_relative_path(
        root, safety.get("path"), "governance.safety_policy.path"
    )
    if safety.get("sha256") != artifact_content_digest(safety_path.read_bytes()):
        raise StudyPackageError("safety policy exact-byte digest does not match target")
    if (
        governance.get("readiness_required") is not True
        or governance.get("explicit_approval_required") is not True
        or governance.get("authority") != "none"
        or governance.get("execution_authorized") is not False
        or governance.get("validation_grants_authority") is not False
    ):
        raise StudyPackageError("package governance must explicitly grant no authority")


def validate_study_package_document(
    document: Mapping[str, Any], *, root: Path
) -> list[Diagnostic]:
    """Validate one already-loaded package against trusted local artifacts."""

    source = Path("<study-package>")
    diagnostics: list[Diagnostic] = []
    if not isinstance(document, dict):
        return [_diagnostic("FFB-PACKAGE-TYPE", source, "package must be a mapping")]
    try:
        validate_schema_instance(root / "schemas", PACKAGE_SCHEMA, document)
        if not PACKAGE_ID_RE.fullmatch(str(document.get("id"))):
            raise StudyPackageError("package id has the wrong kind")
        if package_identity(document) != document.get("id"):
            raise StudyPackageError("package identity does not match canonical content")
        _validate_slug(document)
        _validate_package_safety(document)
        _validate_repository_binding(root, document.get("repository_binding"))
        analysis_plan = _validate_artifact_reference(
            root,
            document.get("analysis_plan"),
            expected_schema="analysis-plan.schema.json",
            expected_kind="analysis-plan",
            label="analysis_plan",
        )
        experiments = _validate_experiment_set(root, document, analysis_plan)
        _validate_baseline(document, analysis_plan, experiments)
        _validate_scheduling(document)
        _validate_observability(root, document)
        _validate_governance(root, document)
    except (SchemaContractError, StudyPackageError) as exc:
        diagnostics.append(_diagnostic("FFB-PACKAGE-CONTRACT", source, str(exc)))
    return list(report(diagnostics).diagnostics)


def validate_study_package(path: Path, *, root: Path | None = None) -> list[Diagnostic]:
    """Load and validate one package file using only local repository inputs."""

    package_path = path.resolve()
    repository = _repository_root(root or package_path)
    try:
        document = load_study_package(package_path)
    except StudyPackageError as exc:
        return [_diagnostic("FFB-PACKAGE-PARSE", package_path, str(exc))]
    diagnostics = validate_study_package_document(document, root=repository)
    if diagnostics and diagnostics[0].path == "<study-package>":
        return [
            _diagnostic(item.code, package_path, item.message) for item in diagnostics
        ]
    return diagnostics


def validate_study_package_file(
    path: Path, *, root: Path | None = None
) -> list[Diagnostic]:
    """Compatibility alias for :func:`validate_study_package`."""

    return validate_study_package(path, root=root)


def validate_pilot_study_packages(root: Path) -> list[Diagnostic]:
    """Validate the repository's single approved static package example."""

    package_root = root / "examples" / "pilot-study-packages"
    package_paths = (
        sorted(package_root.rglob("package.yaml")) if package_root.is_dir() else []
    )
    expected = package_root / "proposed-multi-model-pilot" / "package.yaml"
    diagnostics: list[Diagnostic] = []
    if package_paths != [expected]:
        diagnostics.append(
            _diagnostic(
                "FFB-PACKAGE-DISCOVERY",
                package_root,
                "exactly one package.yaml must exist at the approved static example path",
            )
        )
        return diagnostics
    diagnostics.extend(validate_study_package(expected, root=root))
    return sorted(diagnostics)


__all__ = [
    "PACKAGE_KIND",
    "PACKAGE_SCHEMA",
    "StudyPackageError",
    "compute_package_identity",
    "load_study_package",
    "load_yaml_package",
    "package_identity",
    "validate_pilot_study_packages",
    "validate_study_package",
    "validate_study_package_document",
    "validate_study_package_file",
]
