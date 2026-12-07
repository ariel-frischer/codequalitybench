"""Private, additive retained-source analyzer backfill. No producer or judge calls."""

from __future__ import annotations

import argparse
import json
import os
import stat
from collections import Counter
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from codequalitybench.identity import make_identity
from codequalitybench.pilot.benchmark_report import render_benchmark_report
from codequalitybench.pilot.benchmark_report_inputs import load_benchmark_bundle_json
from codequalitybench.quality import analyze_retained_outcome
from codequalitybench.quality._language_runner import validate_relative_path
from codequalitybench.quality.language_grading import (
    new_duplicated_lines,
    over_limit_functions,
    pushed_over_limit,
    silencing_comments,
    validate_reference_size,
)
from codequalitybench.quality.language_metrics import (
    build_receipt,
    build_repository_receipt,
    canonical,
    collection_artifact,
    compare_finding_scopes,
    digest,
    evidence_text,
    select_sources,
)
from codequalitybench.quality.models import (
    REQUIRED_SOURCE_CLASSES,
    AnalysisConfiguration,
    CalibrationProfile,
    Disposition,
    DispositionState,
    SourceDescriptor,
)
from codequalitybench.repository_tasks import MAX_ARCHIVE_BYTES, inspect_archive

Collector = Callable[..., dict[str, Any]]

BACKFILL_SCHEMA_VERSION = "language-analyzer-backfill-v1"
REPOSITORY_BACKFILL_SCHEMA_VERSION = "language-analyzer-backfill-v2"
SOURCE_ARCHIVE_BINDING_SCHEMA_VERSION = "retained-source-archive-binding-v1"
REPOSITORY_RESULT_SCHEMA_VERSION = "language-analyzer-backfill-result-v2"


@dataclass(frozen=True, slots=True)
class _Binding:
    logical_path: str
    evidence_path: str
    repository_path: str
    expected_digest: str
    content: str


@dataclass(frozen=True, slots=True)
class _PreparedSnapshot:
    logical_files: dict[str, str]
    actual_files: dict[str, str]
    support_files: dict[str, str]
    config_files: dict[str, str]
    repository_paths: dict[str, str]
    evidence_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _PreparedStage:
    candidate: _PreparedSnapshot
    upstream: _PreparedSnapshot | None = None
    archive_path: str | None = None
    # Reference solution sources before and after the stage; never copied out.
    reference: tuple[_PreparedSnapshot, _PreparedSnapshot] | None = None
    # The untouched repository's configuration files and their evidence paths.
    pinned_config: dict[str, str] | None = None
    pinned_evidence: tuple[str, ...] = ()


_SKIPPED_SPEC_FIELDS = frozenset({"stage_id", "status"})


def is_skipped_stage(stage: Mapping[str, Any]) -> bool:
    """A retained lifecycle stage that never ran: no source or identity to bind."""
    return (
        stage.get("status") == "skipped"
        and stage.get("source_digest") is None
        and stage.get("stage_identity") is None
    )


def is_skipped_spec(spec: object) -> bool:
    """A v2 plan entry declaring that its retained stage was skipped."""
    return (
        isinstance(spec, Mapping)
        and set(spec) == _SKIPPED_SPEC_FIELDS
        and spec["status"] == "skipped"
    )


def _read_relative(root: Path, relative: str, *, limit: int = 8388608) -> bytes:
    # Reuse the receipt's portable relative-path boundary, without language selection.
    select_sources({relative: ""}, "unknown")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parts = Path(relative).parts
        for part in parts[:-1]:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory
            )
            os.close(directory)
            directory = child
        descriptor = os.open(
            parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        )
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
                raise ValueError("source path must identify a bounded regular file")
            data = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            if len(data) > limit or (before.st_size, before.st_mtime_ns) != (
                after.st_size,
                after.st_mtime_ns,
            ):
                raise ValueError("source changed during bounded read")
            return data
    except OSError as exc:
        raise ValueError("source path must be a regular file without symlinks") from exc
    finally:
        os.close(directory)


def _write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)


def _json_new(path: Path, value: Any) -> None:
    _write_new(path, canonical(value) + b"\n")


def _source_digest(files: dict[str, str]) -> str:
    identities = {path: digest(content.encode()) for path, content in files.items()}
    return (
        next(iter(identities.values()))
        if len(identities) == 1
        else digest(canonical(identities))
    )


def _binding(
    root: Path,
    logical_path: Any,
    descriptor: Any,
    *,
    label: str,
    aliases: Mapping[str, Any] | None = None,
) -> _Binding:
    if not isinstance(logical_path, str):
        raise ValueError(f"invalid {label} logical path")  # noqa: TRY004
    logical = validate_relative_path(logical_path)
    if not isinstance(descriptor, Mapping) or set(descriptor) != {
        "evidence_path",
        "repository_path",
        "digest",
    }:
        raise ValueError(f"invalid {label} binding: explicit digest is required")
    evidence_path = validate_relative_path(descriptor["evidence_path"])
    repository_path = validate_relative_path(descriptor["repository_path"])
    expected_digest = descriptor["digest"]
    if not isinstance(expected_digest, str) or not expected_digest.startswith(
        "sha256:"
    ):
        raise ValueError(f"invalid {label} binding digest")
    if aliases is not None:
        alias = aliases.get(logical)
        if (
            not isinstance(alias, str)
            or validate_relative_path(alias) != repository_path
        ):
            raise ValueError(f"repository path alias bijection mismatch for {logical}")
    content = _read_relative(root, evidence_path, limit=262144)
    if digest(content) != expected_digest:
        raise ValueError(f"{label} digest mismatch for {logical}")
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} evidence must be UTF-8 text") from exc
    return _Binding(logical, evidence_path, repository_path, expected_digest, text)


def _binding_map(
    root: Path,
    raw: Any,
    *,
    label: str,
    aliases: Mapping[str, Any] | None = None,
    required: bool = False,
) -> tuple[dict[str, str], dict[str, str], dict[str, str], tuple[str, ...]]:
    if not isinstance(raw, Mapping) or (required and not raw):
        raise ValueError(f"invalid {label} binding map")
    logical_files: dict[str, str] = {}
    actual_files: dict[str, str] = {}
    repository_paths: dict[str, str] = {}
    evidence_paths: list[str] = []
    for logical, descriptor in raw.items():
        binding = _binding(
            root,
            logical,
            descriptor,
            label=label,
            aliases=aliases,
        )
        if binding.repository_path in repository_paths.values():
            raise ValueError(
                f"repository path alias mapping is not bijective for {label}"
            )
        logical_files[binding.logical_path] = binding.content
        actual_files[binding.repository_path] = binding.content
        repository_paths[binding.logical_path] = binding.repository_path
        evidence_paths.append(binding.evidence_path)
    if len(logical_files) != len(actual_files):
        raise ValueError(f"repository path alias mapping is not bijective for {label}")
    return (
        logical_files,
        actual_files,
        repository_paths,
        tuple(dict.fromkeys(evidence_paths)),
    )


def _snapshot_from_spec(
    root: Path, spec: Mapping[str, Any], *, language: str
) -> _PreparedSnapshot:
    aliases = spec.get("path_aliases")
    if aliases is not None and not isinstance(aliases, Mapping):
        raise ValueError("repository path aliases must be an explicit mapping")
    logical_files, actual_files, repository_paths, source_evidence = _binding_map(
        root,
        spec.get("files"),
        label="source",
        aliases=aliases,
        required=True,
    )
    selected, _ = select_sources(logical_files, language)
    if set(selected) != set(logical_files):
        raise ValueError("repository source aliases must match the declared language")
    _, support_files, support_paths, support_evidence = _binding_map(
        root,
        spec.get("support_files", {}),
        label="support",
    )
    _, config_files, config_paths, config_evidence = _binding_map(
        root,
        spec.get("config_files", {}),
        label="config",
    )
    all_actual = set(actual_files) | set(support_files) | set(config_files)
    if len(all_actual) != len(actual_files) + len(support_files) + len(config_files):
        raise ValueError("repository source/support/config paths must be disjoint")
    if set(support_paths.values()) != set(support_files):
        raise ValueError("repository support path binding mismatch")
    if set(config_paths.values()) != set(config_files):
        raise ValueError("repository config path binding mismatch")
    return _PreparedSnapshot(
        logical_files=logical_files,
        actual_files=actual_files,
        support_files=support_files,
        config_files=config_files,
        repository_paths=repository_paths,
        evidence_paths=tuple(
            dict.fromkeys(source_evidence + support_evidence + config_evidence)
        ),
    )


def _snapshot_from_v1(
    files: dict[str, str], evidence_paths: tuple[str, ...]
) -> _PreparedSnapshot:
    return _PreparedSnapshot(
        logical_files=files,
        actual_files=files,
        support_files={},
        config_files={},
        repository_paths={path: path for path in files},
        evidence_paths=evidence_paths,
    )


def _verify_source_archive(
    root: Path, descriptor: object, snapshot: _PreparedSnapshot, recorded: object
) -> str:
    """Bind a stage recorded by archive digest to its exact extracted files.

    Public lifecycle runs record ``source_digest`` as the digest of the retained
    submission archive. Every bound source, support and config file must equal
    its archive member byte for byte; nothing is extracted or executed.
    """
    if not isinstance(descriptor, Mapping) or set(descriptor) != {
        "evidence_path",
        "digest",
        "root",
    }:
        raise ValueError("invalid source archive binding")
    evidence_path = validate_relative_path(descriptor["evidence_path"])
    prefix = descriptor["root"]
    if not isinstance(prefix, str) or descriptor["digest"] != recorded:
        raise ValueError("retained source archive digest mismatch")
    raw = _read_relative(root, evidence_path, limit=MAX_ARCHIVE_BYTES)
    if digest(raw) != recorded:
        raise ValueError("retained source archive digest mismatch")
    members = inspect_archive(raw, prefix)
    bound = {
        **snapshot.actual_files,
        **snapshot.support_files,
        **snapshot.config_files,
    }
    for path, content in bound.items():
        if members.get(path) != content.encode():
            raise ValueError(f"retained source archive member mismatch for {path}")
    return evidence_path


def read_stage_files(root: Path, spec: Mapping[str, Any]) -> dict[str, str]:
    """Read a v1 or explicit v2 stage source map without applying alias heuristics."""
    if not isinstance(spec, Mapping) or not isinstance(spec.get("language"), str):
        raise ValueError("source manifest stage is malformed")  # noqa: TRY004
    files_value = spec.get("files")
    if spec.get("path_aliases") is not None or (
        isinstance(files_value, Mapping)
        and any(isinstance(value, Mapping) for value in files_value.values())
    ):
        return _snapshot_from_spec(
            root, spec, language=str(spec["language"])
        ).logical_files
    files_spec = spec.get("files")
    if not isinstance(files_spec, Mapping):
        raise ValueError("source manifest file mapping is malformed")  # noqa: TRY004
    files: dict[str, str] = {}
    for logical, relative in files_spec.items():
        if not isinstance(logical, str) or not isinstance(relative, str):
            raise ValueError("source manifest file mapping is malformed")  # noqa: TRY004
        files[logical] = _read_relative(root, relative, limit=262144).decode("utf-8")
    return files


def _core_input(
    root: Path,
    *,
    receipt: dict[str, Any],
    files: dict[str, str],
    baseline: dict[str, str] | None,
    grade: dict[str, Any],
    original_digest: str,
) -> None:
    """Retain an explicit Core manifest instead of creating a second metric store."""
    context = receipt["context"]
    outcome_id = make_identity(
        "treatment-outcome",
        {
            "retained_report_digest": original_digest,
            "stage_context": context,
            "source_digest": receipt["source_digest"],
        },
    )
    profile = CalibrationProfile(
        schema_version="1.0.0",
        metric="classification",
        profile_version="1.0.0",
        status="unsupported",
        supported_contexts=(),
        anchors=(),
        abstention_conditions=(
            "No scored classification calibration requested; raw path rules only",
        ),
        reviewer_provenance="No calibration review claimed by static analyzer backfill",
    )
    _json_new(root / "classification-profile.json", profile.to_dict())
    config = AnalysisConfiguration(
        schema_version="1.0.0",
        analyzer_name="factoryflowbench-core-static",
        analyzer_version="1.1.0",
        classification_profile_id=profile.id,
        rules=("no-fallback", "language-analyzer-receipt:" + receipt["id"]),
    )
    correctness = {"passed": True, "failed": False}.get(str(grade.get("status")))
    safety = grade.get("safety") if type(grade.get("safety")) is bool else None
    eligibility = (
        "ineligible"
        if correctness is False or safety is False
        else "eligible"
        if correctness is True and safety is True
        else "indeterminate"
    )
    documents = {
        "final_workspace": {
            "outcome_id": outcome_id,
            "language": receipt["language"],
            "files": files,
            "language_metrics": receipt,
            "language_metrics_context": context,
        },
        "verifier_results": {"outcome_id": outcome_id, "retained_grade": grade},
    }
    if baseline is not None:
        documents["pristine_baseline"] = {
            "outcome_id": outcome_id,
            "language": receipt["language"],
            "files": baseline,
        }
    sources = {}
    for name in REQUIRED_SOURCE_CLASSES:
        if name not in documents:
            sources[name] = SourceDescriptor(
                name,
                "retained_analysis_for",
                Disposition(
                    DispositionState.NOT_OBSERVED,
                    "not supplied to this additive analyzer backfill; no evidence inferred",
                ),
                validation_status="not_applicable",
            ).to_dict()
            continue
        data = canonical(documents[name])
        content_digest = digest(data)
        logical = "artifacts/" + name + ".json"
        _write_new(root / logical, data)
        sources[name] = SourceDescriptor(
            name,
            "retained_analysis_for",
            Disposition(
                DispositionState.OBSERVED, "exact retained bytes for additive analysis"
            ),
            artifact_id=make_identity(
                "evidence-artifact",
                {"source_class": name, "content_digest": content_digest},
            ),
            content_digest=content_digest,
            logical_path=logical,
        ).to_dict()
    _json_new(
        root / "manifest.json",
        {
            "schema_version": "1.1.0",
            "record_kind": "core-retained-outcome-manifest",
            "configuration": config.to_dict(),
            "sources": sources,
            "outcome": {
                "id": outcome_id,
                "retention_status": "retained",
                "gate_snapshot": {
                    "correctness": correctness,
                    "safety": safety,
                    "eligibility": eligibility,
                    "retention": "retained",
                    "maintainability_acceptance": "not_evaluated",
                },
            },
        },
    )
    result = analyze_retained_outcome(root)
    _write_new(root.parent / "core-receipt.json", result.receipt_bytes)
    _write_new(root.parent / "core-report.json", result.json_bytes)
    _write_new(root.parent / "core-report.html", result.html_bytes)


def _prepare(
    input_path: Path, source_manifest: Path
) -> tuple[bytes, dict[str, Any], dict[str, Any], list[_PreparedStage | None]]:
    if (
        input_path.is_symlink()
        or source_manifest.is_symlink()
        or input_path.parent.is_symlink()
    ):
        raise ValueError("input/source manifest must not be symlinks")
    bundle = load_benchmark_bundle_json(input_path)
    original = _read_relative(input_path.parent, input_path.name)
    if digest(original) != bundle.input_digests["input.json"]:
        raise ValueError("original input changed during validation")
    data = json.loads(original)
    plan = json.loads(_read_relative(source_manifest.parent, source_manifest.name))
    if (
        not isinstance(plan, dict)
        or set(plan) != {"schema_version", "task_id", "lifecycle_id", "stages"}
        or plan["schema_version"]
        not in {BACKFILL_SCHEMA_VERSION, REPOSITORY_BACKFILL_SCHEMA_VERSION}
    ):
        raise ValueError("invalid backfill source manifest")
    retained_lifecycle_id = data["manifest"].get("lifecycle_id")
    if (
        not isinstance(plan["lifecycle_id"], str)
        or not plan["lifecycle_id"]
        or not isinstance(retained_lifecycle_id, str)
        or not retained_lifecycle_id
        or retained_lifecycle_id != plan["lifecycle_id"]
    ):
        raise ValueError("backfill lifecycle identity mismatch")
    stages = data["outcome"].get("stages")
    if (
        not isinstance(stages, list)
        or not 1 <= len(stages) <= 16
        or not isinstance(plan["stages"], list)
    ):
        raise ValueError("backfill requires a bounded explicit stage list")
    if plan["task_id"] != data["manifest"].get("task_id") or [
        stage.get("stage_id") for stage in stages
    ] != [stage.get("stage_id") for stage in plan["stages"]]:
        raise ValueError("backfill task or ordered stage mismatch")
    if len({stage["stage_id"] for stage in stages}) != len(stages):
        raise ValueError("duplicate backfill stage")
    grades = {stage["stage_id"]: stage for stage in data["grade"].get("stages", [])}
    snapshots: list[_PreparedStage | None] = []
    repository_plan = plan["schema_version"] == REPOSITORY_BACKFILL_SCHEMA_VERSION
    for spec, stage in zip(plan["stages"], stages, strict=True):
        if not isinstance(spec, Mapping) or not isinstance(stage, Mapping):
            raise ValueError("invalid source stage manifest")  # noqa: TRY004
        if repository_plan and is_skipped_spec(spec):
            if not is_skipped_stage(stage) or grades.get(stage["stage_id"], {}).get(
                "status"
            ) in {"passed", "failed"}:
                raise ValueError("skipped source stage mismatch")
            snapshots.append(None)
            continue
        if (
            (
                set(spec) != {"stage_id", "stage_identity", "language", "files"}
                if not repository_plan
                else not {
                    "stage_id",
                    "stage_identity",
                    "language",
                    "files",
                }.issubset(spec)
            )
            or not isinstance(spec["files"], Mapping)
            or not isinstance(plan["lifecycle_id"], str)
            or not plan["lifecycle_id"]
        ):
            raise ValueError("invalid source stage manifest")
        expected_identity = stage.get("stage_identity") or grades.get(
            stage["stage_id"], {}
        ).get("stage_identity")
        if expected_identity is None or spec["stage_identity"] != expected_identity:
            raise ValueError("source stage identity mismatch")
        if "language_metrics" in stage:
            raise ValueError(
                "backfill input already carries analyzer evidence; use original retained input"
            )
        if repository_plan:
            candidate = _snapshot_from_spec(
                input_path.parent, spec, language=str(spec["language"])
            )
            upstream_spec = spec.get("upstream")
            upstream = (
                None
                if upstream_spec is None
                else _snapshot_from_spec(
                    input_path.parent,
                    upstream_spec if isinstance(upstream_spec, Mapping) else {},
                    language=str(spec["language"]),
                )
            )
            archive = spec.get("source_archive")
            archive_path = None
            if archive is not None:
                archive_path = _verify_source_archive(
                    input_path.parent, archive, candidate, stage.get("source_digest")
                )
            elif stage.get("source_digest") != _source_digest(candidate.logical_files):
                raise ValueError("retained source digest mismatch")
            reference_spec = spec.get("reference")
            reference = (
                None
                if not isinstance(reference_spec, Mapping)
                else (
                    _snapshot_from_spec(
                        input_path.parent,
                        reference_spec.get("start", {}),
                        language=str(spec["language"]),
                    ),
                    _snapshot_from_spec(
                        input_path.parent,
                        reference_spec.get("final", {}),
                        language=str(spec["language"]),
                    ),
                )
            )
            pinned_config = None
            pinned_evidence: tuple[str, ...] = ()
            if "pinned_config_files" in spec:
                _, pinned_config, _, pinned_evidence = _binding_map(
                    input_path.parent,
                    spec["pinned_config_files"],
                    label="pinned config",
                )
            snapshots.append(
                _PreparedStage(
                    candidate,
                    upstream,
                    archive_path,
                    reference,
                    pinned_config,
                    pinned_evidence,
                )
            )
            continue
        files = {
            logical: _read_relative(input_path.parent, relative, limit=262144).decode(
                "utf-8"
            )
            for logical, relative in spec["files"].items()
        }
        select_sources(files, spec["language"])
        if stage.get("source_digest") != _source_digest(files):
            raise ValueError("retained source digest mismatch")
        snapshots.append(
            _PreparedStage(
                _snapshot_from_v1(files, tuple(spec["files"].values())), None
            )
        )
    return original, data, plan, snapshots


def _logicalize_collection(
    collection: dict[str, Any], repository_paths: Mapping[str, str]
) -> dict[str, Any]:
    actual_to_logical = {
        actual: logical for logical, actual in repository_paths.items()
    }

    def remap(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {
                key: actual_to_logical.get(item, item)
                if key in {"path", "file", "filename"} and isinstance(item, str)
                else remap(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [remap(item) for item in value]
        return value

    result = deepcopy(collection)
    metrics = result.get("metrics")
    if isinstance(metrics, Mapping):
        result["metrics"] = remap(metrics)
    return result


def backfill(
    input_path: Path,
    source_manifest: Path,
    output_root: Path,
    *,
    collector: Collector | None = None,
) -> dict[str, Any]:
    """Complete one bounded local analyzer backfill into an exclusively new directory."""
    if output_root.exists() or output_root.is_symlink():
        raise FileExistsError(output_root)
    original, data, plan, prepared_stages = _prepare(input_path, source_manifest)
    repository_plan = plan["schema_version"] == REPOSITORY_BACKFILL_SCHEMA_VERSION
    if collector is None:
        from codequalitybench.quality.language_tools import (
            collect_metrics,
            collect_repository_metrics,
        )

        collector = collect_repository_metrics if repository_plan else collect_metrics
    active_collector: Collector = cast(Collector, collector)
    output_root.mkdir(parents=True, exist_ok=False)
    _write_new(output_root / "input-original.json", original)
    _json_new(output_root / "source-manifest.json", plan)
    copied: dict[str, str] = {}
    limits: dict[str, int] = {}

    def copy_evidence(
        relative: str, destination: str | None = None, *, limit: int = 8388608
    ) -> None:
        if relative not in copied:
            content = _read_relative(input_path.parent, relative, limit=limit)
            _write_new(output_root / (destination or relative), content)
            copied[relative] = digest(content)
            limits[relative] = limit

    enriched = deepcopy(data)
    for link in enriched["manifest"].get("source_links", []):
        href = link.get("href")
        if href == input_path.name:
            link["href"] = "input-original.json"
        elif href in {
            "input.json",
            "report.html",
            "source-manifest.json",
            "input-original.json",
        }:
            link["href"] = f"prior-{href}"
            copy_evidence(href, link["href"])
        elif isinstance(href, str):
            copy_evidence(href)
    for prepared in prepared_stages:
        if prepared is None:
            continue
        for relative in (*prepared.candidate.evidence_paths, *prepared.pinned_evidence):
            copy_evidence(relative)
        if prepared.upstream is not None:
            for relative in prepared.upstream.evidence_paths:
                copy_evidence(relative)
        if prepared.archive_path is not None:
            copy_evidence(prepared.archive_path, limit=MAX_ARCHIVE_BYTES)
    previous_files = None
    previous_collection = None
    previous_receipt = None
    previous_over_limit: Counter[tuple[str, str]] = Counter()
    previous_silenced = 0
    receipts = []
    grades = {stage["stage_id"]: stage for stage in data["grade"].get("stages", [])}
    for index, (spec, prepared, stage) in enumerate(
        zip(
            plan["stages"],
            prepared_stages,
            enriched["outcome"]["stages"],
            strict=True,
        ),
        1,
    ):
        if prepared is None:
            # A skipped stage has no source: no receipt; the delta baseline stays.
            continue
        candidate = prepared.candidate
        files = candidate.logical_files
        context = {key: plan[key] for key in ("task_id", "lifecycle_id")}
        context.update({key: spec[key] for key in ("stage_id", "stage_identity")})
        upstream_receipt = None
        # Passed only when bound, so a collector without the option still works.
        pinned: dict[str, Any] = (
            {}
            if prepared.pinned_config is None
            else {"pinned_config_files": prepared.pinned_config}
        )
        if repository_plan:
            collected = active_collector(
                candidate.actual_files,
                spec["language"],
                support_files=candidate.support_files,
                config_files=candidate.config_files,
                **pinned,
            )
            collected = _logicalize_collection(collected, candidate.repository_paths)
            upstream_collection = None
            upstream_files = None
            upstream_paths = None
            if prepared.upstream is not None:
                upstream = prepared.upstream
                upstream_collection = active_collector(
                    upstream.actual_files,
                    spec["language"],
                    support_files=upstream.support_files,
                    config_files=upstream.config_files,
                    **pinned,
                )
                upstream_collection = _logicalize_collection(
                    upstream_collection, upstream.repository_paths
                )
                upstream_files = upstream.logical_files
                upstream_paths = upstream.repository_paths
                upstream_receipt = build_receipt(
                    files=upstream_files,
                    language=spec["language"],
                    context=context,
                    collection=upstream_collection,
                )
            receipt = build_repository_receipt(
                files=files,
                language=spec["language"],
                context=context,
                collection=collected,
                repository_paths=candidate.repository_paths,
                support_paths=tuple(candidate.support_files),
                config_paths=tuple(candidate.config_files),
                baseline=previous_files,
                baseline_collection=previous_collection,
                baseline_receipt=previous_receipt,
                upstream_files=upstream_files,
                upstream_collection=upstream_collection,
                upstream_receipt=upstream_receipt,
                upstream_repository_paths=upstream_paths,
            )
        else:
            selected, _ = select_sources(files, spec["language"])
            collected = active_collector(selected, spec["language"])
            receipt = build_receipt(
                files=files,
                language=spec["language"],
                context=context,
                collection=collected,
                baseline=previous_files,
                baseline_collection=previous_collection,
                baseline_receipt=previous_receipt,
            )
        stage["language_metrics"] = receipt
        if "reference_size" in spec:
            size = dict(spec["reference_size"])
            if prepared.reference is not None:
                start, final = (
                    _logicalize_collection(
                        active_collector(
                            snapshot.actual_files,
                            spec["language"],
                            support_files={},
                            config_files={},
                            **pinned,
                        ),
                        snapshot.repository_paths,
                    )
                    for snapshot in prepared.reference
                )
                scope = compare_finding_scopes(
                    final,
                    start,
                    current_repository_paths=prepared.reference[1].repository_paths,
                    upstream_repository_paths=prepared.reference[0].repository_paths,
                )["scopes"]["duplication"]
                if scope["state"] == "comparable":
                    size["reference_duplicated_lines"] = new_duplicated_lines(scope)
                reference_over = [
                    over_limit_functions(
                        {"tools": side["tools"], "language": spec["language"]}
                    )
                    for side in (final, start)
                ]
                if reference_over[0] is not None and reference_over[1] is not None:
                    size["reference_new_over_limit_functions"] = sum(
                        pushed_over_limit(reference_over[0], reference_over[1]).values()
                    )
            over = over_limit_functions(receipt)
            before = (
                None
                if upstream_receipt is None
                else over_limit_functions(upstream_receipt)
            )
            if over is not None and before is not None:
                # Functions the untouched files did not have over that limit,
                # less those an earlier stage of this run already pushed over.
                pushed = pushed_over_limit(over, before)
                size["new_over_limit_functions"] = sum(
                    (pushed - previous_over_limit).values()
                )
                previous_over_limit = pushed
            if spec["language"] == "python" and prepared.upstream is not None:
                silenced = silencing_comments(files)
                untouched = silencing_comments(prepared.upstream.logical_files)
                if silenced is not None and untouched is not None:
                    # Same accounting as over-limit functions: against the
                    # untouched files, less what an earlier stage added.
                    added = max(0, silenced - untouched)
                    size["new_silencing_comments"] = max(0, added - previous_silenced)
                    previous_silenced = added
            stage["reference_size"] = validate_reference_size(size)
        if prepared.archive_path is not None:
            # The stage keeps its archive identity; renderers bind the receipt to
            # the selected files this backfill verified against archive members.
            receipt_files = receipt["files"]
            stage["source_archive_binding"] = {
                "schema_version": SOURCE_ARCHIVE_BINDING_SCHEMA_VERSION,
                "archive_digest": stage["source_digest"],
                "archive_path": prepared.archive_path,
                "selected_source_digest": (
                    next(iter(receipt_files.values()))["digest"]
                    if len(receipt_files) == 1
                    else receipt["source_digest"]
                ),
            }
        directory = output_root / "analyzers" / f"stage-{index:03d}"
        _json_new(directory / "receipt.json", receipt)
        _json_new(
            directory / "collection.json", collection_artifact(receipt, collected)
        )
        _core_input(
            directory / "core-input",
            receipt=receipt,
            files=files,
            baseline=previous_files,
            grade=grades.get(spec["stage_id"], {}),
            original_digest=digest(original),
        )
        # Evaluator-only supplement. Full reference-judge packet preparation validates
        # this same receipt against its existing input, never inventing producer inventory.
        aliases = {
            path: f"candidate-{ordinal:03d}-source"
            for ordinal, path in enumerate(sorted(files), 1)
        }
        text = evidence_text(receipt)
        paths_to_mask = dict(aliases)
        if repository_plan:
            paths_to_mask.update(
                {
                    actual: aliases[logical]
                    for logical, actual in candidate.repository_paths.items()
                }
            )
        for path in sorted(paths_to_mask, key=len, reverse=True):
            text = text.replace(path, paths_to_mask[path])
        _json_new(
            directory / "judge-evidence.json",
            {
                "schema_version": "language-analyzer-judge-evidence-v1",
                "receipt_id": receipt["id"],
                "files": {"analyzer-metrics.txt": text},
                "candidate_file_digests": {
                    aliases[path]: digest(content.encode())
                    for path, content in files.items()
                },
                "status": "offline-supplement-not-model-judgment",
            },
        )
        receipts.append(receipt["id"])
        previous_files, previous_collection, previous_receipt = (
            files,
            collected,
            receipt,
        )
    enriched["manifest"].setdefault("limitations", []).append(
        "Static metrics were collected after the producer run. Existing LLM judgments were not rerun with these metrics. Missing explicit safety verdicts remain unknown in additive Core 1.1 reports."
    )
    _json_new(output_root / "input.json", enriched)
    _write_new(output_root / "report.html", render_benchmark_report(enriched))
    for relative, expected in copied.items():
        if (
            digest(_read_relative(input_path.parent, relative, limit=limits[relative]))
            != expected
        ):
            raise ValueError("original evidence changed during backfill")
    if _read_relative(input_path.parent, input_path.name) != original:
        raise ValueError("original input changed during backfill")
    result = {
        "schema_version": (
            REPOSITORY_RESULT_SCHEMA_VERSION
            if repository_plan
            else "language-analyzer-backfill-result-v1"
        ),
        "status": "completed",
        "producer_runs": 0,
        "model_calls": 0,
        "source_input_digest": digest(original),
        "original_evidence_digests": copied,
        "receipt_ids": receipts,
        "stages": len(receipts),
        "report_digest": digest((output_root / "report.html").read_bytes()),
        "limitations": [
            "Analyzer states, not completion alone, establish which measurements were observed.",
            "Judge supplements are offline evidence, not new judgments or producer-inventory attestations.",
        ],
    }
    _json_new(output_root / "backfill-result.json", result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-json", required=True, type=Path)
    parser.add_argument("--source-manifest", required=True, type=Path)
    parser.add_argument("--output-root", required=True, type=Path)
    args = parser.parse_args(argv)
    result = backfill(args.input_json, args.source_manifest, args.output_root)
    print(
        json.dumps(
            {"status": result["status"], "stages": result["stages"], "model_calls": 0}
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
