"""Default-deny projection of retained report data into a reviewed local bundle.

The projector is a bounded, local-only bridge between one explicitly supplied retained
bundle and the strict static exporter. It reads only review-declared files, copies only
review-declared scalar leaves or structured arrays, and writes a new isolated bundle.
It never discovers a registry, follows evidence links, or renders the unprojected input.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final

from codequalitybench.pilot.report_export import (
    EXPORT_SCHEMA,
    _canonical,
    _raw_route_segment,
    _read_json,
    _source_path,
)
from codequalitybench.pilot.report_export import (
    _route_segment as _export_route_segment,
)

PROJECTION_SCHEMA: Final = "reviewed-bundle-projection-v1"
_MAX_JSON_DEPTH: Final = 16
_MAX_JSON_ITEMS: Final = 65_536
_MAX_JSON_BYTES: Final = 1_048_576
_MAX_TOTAL_JSON_BYTES: Final = 5 * _MAX_JSON_BYTES
_MAX_FIELD_PATHS: Final = 512
_MAX_FIELD_PATH_BYTES: Final = 512
_REQUIRED_REPORT_FILES: Final = (
    "manifest.json",
    "outcome.json",
    "cleanup.json",
    "grade.json",
)
_REVIEW_FIELDS: Final = frozenset(
    {
        "schema_version",
        "reviewed",
        "review_id",
        "renderer_revision",
        "project",
        "release",
        "report",
        "task",
    }
)
_REPORT_REVIEW_FIELDS: Final = frozenset(
    {"report_id", "task_id", "source_dir", "files"}
)
_FILE_REVIEW_FIELDS: Final = frozenset({"sha256", "fields"})
_TASK_REVIEW_FIELDS: Final = frozenset({"task_id", "source_file", "sha256", "fields"})
_FIELD_NAME_RE: Final = re.compile(r"^[A-Za-z0-9_-]+$")
_DENIED_FIELD_MARKERS: Final = (
    "admission",
    "auth",
    "credential",
    "citation",
    "evidence",
    "future",
    "judge",
    "link",
    "operator",
    "password",
    "path",
    "plan",
    "private",
    "provider",
    "provider_log",
    "provenance",
    "reference",
    "secret",
    "solution",
    "source",
    "scope",
    "starter_code",
    "token",
    "trajectory",
    "url",
)
_TASK_DENIED_FIELD_NAMES: Final = frozenset(
    {"checks", "future_prompt", "private_prompt", "prompt", "stages"}
)


class ProjectionError(ValueError):
    """Raised when a retained-bundle projection fails closed."""


@dataclass(frozen=True, slots=True)
class ReviewedBundleReceipt:
    """Deterministic receipt for one materialized reviewed bundle."""

    bundle_root: Path
    manifest: dict[str, Any]
    files: tuple[str, ...]
    digests: dict[str, str]


@dataclass(frozen=True, slots=True)
class _FileReview:
    source_digest: str
    fields: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _ReportReview:
    report_id: str
    task_id: str
    source_dir: str
    files: dict[str, _FileReview]


@dataclass(frozen=True, slots=True)
class _TaskReview:
    task_id: str
    source_file: str
    source_digest: str
    fields: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Review:
    project: str
    release: str
    reviewed: bool
    review_id: str
    renderer_revision: str
    report: _ReportReview
    task: _TaskReview


def _fail(message: str) -> ProjectionError:
    return ProjectionError(message)


def _text(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _fail(f"{label} must be a nonblank string")
    if any(ord(char) < 0x20 for char in value) or "\\" in value:
        raise _fail(f"{label} contains unsafe characters")
    return value.strip()


def _relative_path(value: object, *, label: str) -> str:
    raw = _text(value, label=label)
    if len(raw.encode("utf-8")) > _MAX_FIELD_PATH_BYTES:
        raise _fail(f"{label} exceeds the size bound")
    if raw.startswith("/") or "//" in raw or "://" in raw:
        raise _fail(f"{label} must be a relative path")
    parts = tuple(PurePosixPath(raw).parts)
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise _fail(f"{label} contains path traversal")
    if any("\\" in part for part in parts):
        raise _fail(f"{label} contains a backslash")
    return raw


def _digest(value: object) -> str:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None
    ):
        raise _fail("review source digest must be a sha256 digest")
    return value


def _field_parts(value: object, *, context: str) -> tuple[str, ...]:
    raw = _text(value, label="field allowlist path")
    if len(raw.encode("utf-8")) > _MAX_FIELD_PATH_BYTES:
        raise _fail("field allowlist path exceeds the size bound")
    parts: list[str] = []
    for component in raw.split("."):
        if component.endswith("[]"):
            name = component[:-2]
            if not name:
                raise _fail("field allowlist path is unsafe")
            parts.extend((name, "[]"))
        else:
            parts.append(component)
    if any(part != "[]" and _FIELD_NAME_RE.fullmatch(part) is None for part in parts):
        raise _fail("field allowlist path is unsafe")
    if any(
        part != "[]"
        and any(marker in part.casefold() for marker in _DENIED_FIELD_MARKERS)
        for part in parts
    ) or (
        context == "task"
        and any(
            part != "[]" and part.casefold() in _TASK_DENIED_FIELD_NAMES
            for part in parts
        )
    ):
        raise _fail("field allowlist denies a private field category")
    return tuple(parts)


def _field_trie(
    fields: object, *, context: str
) -> tuple[dict[str, Any], tuple[str, ...]]:
    if not isinstance(fields, list) or not fields:
        raise _fail("field allowlist must contain at least one path")
    if len(fields) > _MAX_FIELD_PATHS:
        raise _fail("field allowlist exceeds the path bound")
    root: dict[str, Any] = {}
    normalized: list[str] = []
    for field in fields:
        parts = _field_parts(field, context=context)
        node = root
        for part in parts:
            if node.get("__leaf__") is True:
                raise _fail("field allowlist has a container and leaf conflict")
            node = node.setdefault(part, {})
        if node.get("__leaf__") is True or any(key != "__leaf__" for key in node):
            raise _fail("field allowlist has a duplicate or conflicting path")
        node["__leaf__"] = True
        normalized.append(".".join(parts).replace(".[]", "[]"))
    return root, tuple(sorted(normalized))


def _project(value: object, node: Mapping[str, Any]) -> object:
    if isinstance(value, Mapping):
        if node.get("__leaf__") is True:
            raise _fail("field allowlist selects an opaque object")
        result: dict[str, object] = {}
        for key in sorted(value):
            child = node.get(key)
            if isinstance(child, Mapping):
                result[key] = _project(value[key], child)
        return result
    if isinstance(value, list):
        child = node.get("[]")
        if not isinstance(child, Mapping):
            raise _fail("field allowlist selects an opaque list")
        return [_project(item, child) for item in value]
    if node.get("__leaf__") is not True:
        raise _fail("field allowlist selects an invalid scalar path")
    return value


def _validate_json_shape(value: object, *, depth: int = 0, count: list[int]) -> None:
    if depth > _MAX_JSON_DEPTH:
        raise _fail("source JSON exceeds the nesting bound")
    count[0] += 1
    if count[0] > _MAX_JSON_ITEMS:
        raise _fail("source JSON exceeds the item bound")
    if isinstance(value, str) and len(value.encode("utf-8")) > _MAX_JSON_BYTES:
        raise _fail("source JSON string exceeds the size bound")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise _fail("source JSON keys must be strings")
            _validate_json_shape(item, depth=depth + 1, count=count)
    elif isinstance(value, list):
        for item in value:
            _validate_json_shape(item, depth=depth + 1, count=count)


def _read_record(path: Path, *, label: str) -> tuple[dict[str, Any], str]:
    try:
        value, digest = _read_json(path)
    except (OSError, ValueError, TypeError) as error:
        raise _fail(f"unable to read retained {label}") from error
    _validate_json_shape(value, count=[0])
    if not isinstance(value, dict):
        raise _fail(f"retained {label} must be an object")
    return value, digest


def _safe_route_segment(value: object, *, label: str) -> str:
    try:
        return _raw_route_segment(value)
    except ValueError as error:
        raise _fail(f"{label} is not a safe route segment") from error


def _source_directory(path: Path) -> Path:
    expanded = path.expanduser()
    if (
        not expanded.is_absolute()
        or expanded.is_symlink()
        or not expanded.is_dir()
        or expanded.resolve() != expanded
    ):
        raise _fail("source root must be an absolute real directory")
    try:
        info = expanded.stat()
    except OSError as error:
        raise _fail("source root cannot be inspected") from error
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise _fail("source root permissions are unsafe")
    return expanded


def _source_file(path: Path, *, label: str) -> Path:
    if path.is_symlink() or not path.is_file() or path.resolve() != path:
        raise _fail(f"retained {label} must be a real file")
    try:
        info = path.stat()
    except OSError as error:
        raise _fail(f"retained {label} cannot be inspected") from error
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise _fail(f"retained {label} permissions are unsafe")
    return path


def _output_path(path: Path, *, source: Path) -> Path:
    expanded = path.expanduser()
    if not expanded.is_absolute():
        raise _fail("output root must be an absolute path")
    resolved = expanded.resolve(strict=False)
    if resolved != expanded:
        raise _fail("output root contains a symlink or traversal")
    current = Path(expanded.anchor)
    for component in expanded.parts[1:]:
        current /= component
        if current.is_symlink():
            raise _fail("output root contains a symlink ancestor")
    source_resolved = source.resolve()
    if resolved == source_resolved or resolved.is_relative_to(source_resolved):
        raise _fail("source and output roots overlap")
    if source_resolved.is_relative_to(resolved) and resolved.exists():
        raise _fail("source and output roots overlap")
    if expanded.exists():
        if not expanded.is_dir():
            raise _fail("output root must be a directory")
        try:
            nonempty = any(expanded.iterdir())
        except OSError as error:
            raise _fail("output root cannot be inspected") from error
        if nonempty:
            raise _fail("output root must be empty and unwritten")
    return expanded


def _json_bytes(value: Mapping[str, Any]) -> bytes:
    try:
        return (
            json.dumps(
                _canonical(value),
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
                allow_nan=False,
            ).encode("utf-8")
            + b"\n"
        )
    except (TypeError, ValueError) as error:
        raise _fail("projected JSON cannot be serialized") from error


def _write_new(path: Path, data: bytes) -> None:
    current = Path(path.anchor)
    for component in path.parts[1:]:
        current /= component
        if current.is_symlink():
            raise _fail("output path contains a symlink ancestor")
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as error:
        raise _fail("unable to prepare reviewed bundle output") from error
    if path.exists() or path.is_symlink():
        raise _fail("output path already exists")
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as error:
        raise _fail("unable to write reviewed bundle") from error


def _validate_review(review: Mapping[str, Any]) -> _Review:
    if set(review) != _REVIEW_FIELDS:
        raise _fail("review declaration has unknown or missing fields")
    if review.get("schema_version") != PROJECTION_SCHEMA:
        raise _fail("unsupported projection review schema")
    if review.get("reviewed") is not True:
        raise _fail("projection review must be marked reviewed")
    project = _safe_route_segment(review.get("project"), label="project")
    release = _safe_route_segment(review.get("release"), label="release")
    review_id = _text(review.get("review_id"), label="review ID")
    renderer_revision = _text(
        review.get("renderer_revision"), label="renderer revision"
    )

    raw_report = review.get("report")
    if not isinstance(raw_report, Mapping) or set(raw_report) != _REPORT_REVIEW_FIELDS:
        raise _fail("report review declaration has unknown or missing fields")
    report_id = _text(raw_report.get("report_id"), label="report ID")
    task_id = _text(raw_report.get("task_id"), label="report task ID")
    source_dir = _relative_path(raw_report.get("source_dir"), label="report source")
    raw_files = raw_report.get("files")
    if not isinstance(raw_files, Mapping) or set(raw_files) != set(
        _REQUIRED_REPORT_FILES
    ):
        raise _fail("report review must declare exactly the required files")
    files: dict[str, _FileReview] = {}
    for name in _REQUIRED_REPORT_FILES:
        raw_spec = raw_files.get(name)
        if not isinstance(raw_spec, Mapping) or set(raw_spec) != _FILE_REVIEW_FIELDS:
            raise _fail("report file review declaration has unknown or missing fields")
        _, fields = _field_trie(raw_spec.get("fields"), context="report")
        files[name] = _FileReview(
            source_digest=_digest(raw_spec.get("sha256")),
            fields=fields,
        )

    raw_task = review.get("task")
    if not isinstance(raw_task, Mapping) or set(raw_task) != _TASK_REVIEW_FIELDS:
        raise _fail("task review declaration has unknown or missing fields")
    task_id_from_task = _text(raw_task.get("task_id"), label="task ID")
    if task_id_from_task != task_id:
        raise _fail("report and task review identities do not match")
    _, task_fields = _field_trie(raw_task.get("fields"), context="task")
    return _Review(
        project=project,
        release=release,
        reviewed=True,
        review_id=review_id,
        renderer_revision=renderer_revision,
        report=_ReportReview(
            report_id=report_id,
            task_id=task_id,
            source_dir=source_dir,
            files=files,
        ),
        task=_TaskReview(
            task_id=task_id_from_task,
            source_file=_relative_path(
                raw_task.get("source_file"), label="task source"
            ),
            source_digest=_digest(raw_task.get("sha256")),
            fields=task_fields,
        ),
    )


def _project_file(
    source_path: Path, *, review: _FileReview, label: str
) -> tuple[dict[str, Any], bytes]:
    _source_file(source_path, label=label)
    value, actual_digest = _read_record(source_path, label=label)
    if actual_digest != review.source_digest:
        raise _fail(f"retained {label} digest does not match review")
    trie, _ = _field_trie(list(review.fields), context="report")
    projected = _project(value, trie)
    if not isinstance(projected, dict):
        raise _fail(f"projected {label} must remain an object")
    return projected, _json_bytes(projected)


def _project_task(
    source_path: Path, *, review: _TaskReview
) -> tuple[dict[str, Any], bytes]:
    _source_file(source_path, label="task")
    value, actual_digest = _read_record(source_path, label="task")
    if actual_digest != review.source_digest:
        raise _fail("retained task digest does not match review")
    trie, _ = _field_trie(list(review.fields), context="task")
    projected = _project(value, trie)
    if not isinstance(projected, dict):
        raise _fail("projected task must remain an object")
    task = projected.get("task")
    if not isinstance(task, Mapping) or task.get("task_id") != review.task_id:
        raise _fail("projected task identity does not match review")
    return projected, _json_bytes(projected)


def _export_manifest(
    review: _Review,
    *,
    report_dir: str,
    task_file: str,
    output_digests: Mapping[str, str],
) -> dict[str, Any]:
    report_files = {
        name: {
            "fields": list(review.report.files[name].fields),
            "sha256": output_digests[f"{report_dir}/{name}"],
        }
        for name in _REQUIRED_REPORT_FILES
    }
    return {
        "schema_version": EXPORT_SCHEMA,
        "project": review.project,
        "release": review.release,
        "reviewed": review.reviewed,
        "review_id": review.review_id,
        "renderer_revision": review.renderer_revision,
        "reports": [
            {
                "report_id": review.report.report_id,
                "task_id": review.report.task_id,
                "source_dir": report_dir,
                "files": report_files,
            }
        ],
        "tasks": [
            {
                "task_id": review.task.task_id,
                "source_file": task_file,
                "sha256": output_digests[task_file],
                "fields": list(review.task.fields),
            }
        ],
    }


def project_reviewed_bundle(
    review: Mapping[str, Any],
    *,
    source_root: Path | str,
    output_root: Path | str,
) -> ReviewedBundleReceipt:
    """Project one retained bundle into a fresh strict-export source tree.

    The review declaration binds source file digests and field paths. Unknown source
    fields are omitted, while opaque selected containers and denied field categories fail
    closed. The returned manifest is suitable for ``build_public_export``.
    """

    if not isinstance(review, Mapping):
        raise _fail("projection review must be an object")
    _validate_json_shape(review, count=[0])
    validated = _validate_review(review)
    source = _source_directory(Path(source_root))
    destination = _output_path(Path(output_root), source=source)

    try:
        report_source_dir = _source_path(
            source, validated.report.source_dir, directory=True
        )
        task_source_path = _source_path(source, validated.task.source_file)
    except ValueError as error:
        raise _fail("reviewed source path is unsafe") from error

    source_paths = [
        *[
            (report_source_dir / name, f"report/{name}")
            for name in _REQUIRED_REPORT_FILES
        ],
        (task_source_path, "task"),
    ]
    total_size = 0
    for path, label in source_paths:
        _source_file(path, label=label)
        try:
            total_size += path.stat().st_size
        except OSError as error:
            raise _fail("retained source cannot be inspected") from error
    if total_size > _MAX_TOTAL_JSON_BYTES:
        raise _fail("retained source exceeds the total size bound")

    projected_files: dict[str, bytes] = {}
    for name in _REQUIRED_REPORT_FILES:
        projected, data = _project_file(
            report_source_dir / name,
            review=validated.report.files[name],
            label=f"report/{name}",
        )
        if name == "manifest.json":
            if projected.get("report_id") != validated.report.report_id:
                raise _fail("projected report identity does not match review")
            if projected.get("task_id") != validated.report.task_id:
                raise _fail("projected report task identity does not match review")
        projected_files[name] = data

    _, task_bytes = _project_task(task_source_path, review=validated.task)

    try:
        report_dir = f"reports/{_export_route_segment(validated.report.report_id)}"
        task_file = f"tasks/{_export_route_segment(validated.task.task_id)}.json"
    except ValueError as error:
        raise _fail("reviewed identity is not a safe route segment") from error
    relative_data = {
        **{f"{report_dir}/{name}": data for name, data in projected_files.items()},
        task_file: task_bytes,
    }
    output_digests = {
        path: "sha256:" + hashlib.sha256(data).hexdigest()
        for path, data in sorted(relative_data.items())
    }
    export_manifest = _export_manifest(
        validated,
        report_dir=report_dir,
        task_file=task_file,
        output_digests=output_digests,
    )

    try:
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as error:
        raise _fail("unable to prepare reviewed bundle output") from error
    for relative, data in sorted(relative_data.items()):
        _write_new(destination / relative, data)
    files = tuple(sorted(relative_data))
    return ReviewedBundleReceipt(
        bundle_root=destination,
        manifest=export_manifest,
        files=files,
        digests={path: output_digests[path] for path in files},
    )


__all__ = [
    "PROJECTION_SCHEMA",
    "ProjectionError",
    "ReviewedBundleReceipt",
    "project_reviewed_bundle",
]
