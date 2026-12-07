"""Deterministic, reviewed projections of saved report data for local export.

This module is deliberately separate from the private report registry. It accepts one
explicit export manifest, reads only its listed files, projects only its listed fields,
and renders the existing benchmark and task views. It never discovers reports,
registers files, executes workloads, contacts providers, or publishes an artifact.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import posixpath
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
from typing import Any, Final
from urllib.parse import quote as urlquote
from urllib.parse import unquote, urlsplit, urlunsplit

from codequalitybench.pilot.benchmark_report import (
    render_benchmark_report,
    render_leaderboard,
)
from codequalitybench.pilot.task_report import render_task, render_task_list

EXPORT_SCHEMA: Final = "public-report-export-v1"
_MAX_RECORDS: Final = 256
_MAX_JSON_BYTES: Final = 1_048_576
_REQUIRED_REPORT_FILES: Final = frozenset(
    {"manifest.json", "outcome.json", "cleanup.json", "grade.json"}
)
_ALLOWED_MANIFEST_FIELDS: Final = frozenset(
    {
        "schema_version",
        "project",
        "release",
        "reviewed",
        "review_id",
        "renderer_revision",
        "reports",
        "tasks",
    }
)
_FORBIDDEN_FIELD_MARKERS: Final = (
    "admission",
    "credential",
    "future_prompt",
    "operator",
    "password",
    "private_prompt",
    "provider_log",
    "reference_solution",
    "secret",
    "trajectory",
)
_FIELD_NAME_RE: Final = re.compile(r"^[A-Za-z0-9_-]+$")
_ROUTE_FRAGMENT_RE: Final = re.compile(r"^[A-Za-z0-9_.:-]+$")
_GITHUB_UPSTREAM_PATH_RE: Final = re.compile(
    r"^/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}"
    r"(?:/commit/[0-9a-f]{40})?$"
)


class ExportError(ValueError):
    """Raised when a reviewed export manifest or its inputs fail closed."""


@dataclass(frozen=True, slots=True)
class ExportLayout:
    """Stable logical routes for one project release."""

    project: str
    release: str

    @property
    def prefix(self) -> str:
        return f"{_route_segment(self.project)}/{_route_segment(self.release)}"

    @property
    def index(self) -> str:
        return f"{self.prefix}/index.html"

    @property
    def benchmarks(self) -> str:
        return f"{self.prefix}/benchmarks/index.html"

    @property
    def tasks(self) -> str:
        return f"{self.prefix}/tasks/index.html"

    def task(self, task_id: str) -> str:
        return f"{self.prefix}/tasks/{_route_segment(task_id)}/index.html"

    def report(self, report_id: str) -> str:
        return f"{self.prefix}/reports/{_route_segment(report_id)}/report.html"


@dataclass(frozen=True, slots=True)
class PublicExportReceipt:
    """Deterministic inventory returned after a local export is written."""

    project: str
    release: str
    release_root: Path
    files: tuple[str, ...]
    digests: dict[str, str]
    routes: dict[str, str]
    urls: dict[str, str]
    task_urls: dict[str, str]


class _HtmlLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.base_href: str | None = None
        self.ids: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        identifier = values.get("id")
        if identifier is not None:
            self.ids.add(identifier)
        if tag == "base" and values.get("href") is not None:
            self.base_href = values["href"]
        if tag == "base":
            return
        for name in ("href", "src", "action", "poster"):
            value = values.get(name)
            if value is not None:
                self.links.append(value)


def _error(message: str) -> ExportError:
    return ExportError(message)


def _text(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise _error(f"{label} must be a nonblank string")
    if any(ord(char) < 0x20 for char in value) or "\\" in value:
        raise _error(f"{label} contains unsafe characters")
    return value.strip()


def _route_segment(value: object) -> str:
    raw = _raw_route_segment(value)
    return urlquote(raw, safe="._-~")


def _raw_route_segment(value: object) -> str:
    raw = _text(value, label="route segment")
    if raw in {".", ".."} or "/" in raw:
        raise _error("route segment contains a path separator")
    return raw


def _relative_path(value: object, *, label: str) -> tuple[str, ...]:
    raw = _text(value, label=label)
    if raw.startswith("/") or "//" in raw:
        raise _error(f"{label} must be a relative path")
    if urlsplit(raw).scheme or urlsplit(raw).netloc:
        raise _error(f"{label} must be a relative path")
    parts = tuple(PurePosixPath(raw).parts)
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise _error(f"{label} contains path traversal")
    if any("\\" in part for part in parts):
        raise _error(f"{label} contains a backslash")
    return parts


def _real_directory(path: Path, *, label: str) -> Path:
    expanded = path.expanduser()
    if not expanded.is_absolute() or expanded.is_symlink() or not expanded.is_dir():
        raise _error(f"{label} must be an absolute, real directory")
    resolved = expanded.resolve()
    if resolved != expanded:
        raise _error(f"{label} must not traverse symlinks")
    return resolved


def _absolute_path_without_symlink_ancestors(
    path: Path, *, label: str, allow_missing: bool
) -> Path:
    """Reject lexical traversal and symlinks in every existing path component."""

    expanded = path.expanduser()
    if not expanded.is_absolute():
        raise _error(f"{label} must be an absolute path")
    resolved = expanded.resolve(strict=False)
    if resolved != expanded:
        raise _error(f"{label} contains a symlink or lexical traversal")
    current = Path(expanded.anchor)
    for component in expanded.parts[1:]:
        current /= component
        if current.is_symlink():
            raise _error(f"{label} contains a symlink ancestor")
        if not current.exists():
            if allow_missing:
                break
            raise _error(f"{label} is missing")
    if not allow_missing and not expanded.exists():
        raise _error(f"{label} is missing")
    return expanded


def _source_path(root: Path, relative: object, *, directory: bool = False) -> Path:
    parts = _relative_path(relative, label="source path")
    current = root
    for part in parts:
        current /= part
        if current.is_symlink():
            raise _error("source path contains a symlink")
    resolved = current.resolve()
    if not resolved.is_relative_to(root):
        raise _error("source path escapes source root")
    if directory and not resolved.is_dir():
        raise _error("source directory is missing")
    if not directory and not resolved.is_file():
        raise _error("source file is missing")
    if resolved != current:
        raise _error("source path must not traverse symlinks")
    return resolved


def _json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _error(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise _error(f"non-finite JSON number is not allowed: {value}")


def _validate_json(value: object, *, depth: int = 0) -> None:
    if depth > 16:
        raise _error("JSON nesting exceeds export bound")
    if (
        isinstance(value, float)
        and not value.is_integer()
        and not (-1e308 < value < 1e308)
    ):
        raise _error("non-finite JSON number is not allowed")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise _error("JSON object keys must be strings")
            _validate_json(item, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            _validate_json(item, depth=depth + 1)


def _read_json(path: Path) -> tuple[dict[str, Any], str]:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise _error(f"unable to read source file: {path.name}") from error
    if len(raw) > _MAX_JSON_BYTES:
        raise _error(f"source file exceeds export bound: {path.name}")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_json_pairs,
            parse_constant=_reject_constant,
        )
    except ExportError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _error(f"malformed JSON source file: {path.name}") from error
    if not isinstance(value, dict):
        raise _error(f"JSON object required: {path.name}")
    _validate_json(value)
    return value, "sha256:" + hashlib.sha256(raw).hexdigest()


def _canonical(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _canonical(value[key]) for key in sorted(value, key=str)}
    if isinstance(value, list):
        return [_canonical(item) for item in value]
    return value


def _field_parts(path: object) -> tuple[str, ...]:
    raw = _text(path, label="field allowlist path")
    parts: list[str] = []
    for part in raw.split("."):
        if part.endswith("[]"):
            name = part[:-2]
            if not name:
                raise _error("field allowlist path contains an empty name")
            parts.extend((name, "[]"))
        else:
            parts.append(part)
    if any(part != "[]" and not _FIELD_NAME_RE.fullmatch(part) for part in parts):
        raise _error("field allowlist path contains an unsafe field name")
    for part in parts:
        if part != "[]" and any(
            marker in part.casefold() for marker in _FORBIDDEN_FIELD_MARKERS
        ):
            raise _error(f"field allowlist denies private field: {part}")
    return tuple(parts)


def _field_trie(fields: object) -> dict[str, Any]:
    if not isinstance(fields, list):
        raise _error("field allowlist must be an array")
    root: dict[str, Any] = {}
    for field in fields:
        parts = _field_parts(field)
        node = root
        for part in parts:
            node = node.setdefault(part, {})
        if "__leaf__" in node:
            raise _error("field allowlist contains a duplicate path")
        node["__leaf__"] = True
    return root


def _project(value: object, node: Mapping[str, Any], *, path: str) -> object:
    if isinstance(value, Mapping):
        result: dict[str, object] = {}
        for key, item in value.items():
            child = node.get(key)
            if not isinstance(child, Mapping):
                raise _error(f"field allowlist rejects {path}.{key}")
            result[key] = _project(item, child, path=f"{path}.{key}" if path else key)
        return result
    if isinstance(value, list):
        child = node.get("[]")
        if not value and node.get("__leaf__") is True:
            return []
        if not isinstance(child, Mapping):
            raise _error(f"field allowlist rejects {path} list contents")
        return [_project(item, child, path=f"{path}[]") for item in value]
    if node.get("__leaf__") is not True:
        raise _error(f"field allowlist rejects {path}")
    return value


def _project_fields(value: Mapping[str, Any], fields: object) -> dict[str, Any]:
    projected = _project(value, _field_trie(fields), path="")
    if not isinstance(projected, dict):
        raise _error("projected JSON root must remain an object")
    canonical = _canonical(projected)
    if not isinstance(canonical, Mapping):
        raise _error("canonical projected JSON root must remain an object")
    return {str(key): item for key, item in canonical.items()}


def _digest_spec(spec: object, *, label: str) -> str:
    if not isinstance(spec, Mapping):
        raise _error(f"{label} must be an object")
    digest = spec.get("sha256", spec.get("digest"))
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise _error(f"{label} must contain a sha256 digest")
    return digest


def _validate_manifest(
    manifest: Mapping[str, Any],
) -> tuple[str, str, list[dict[str, Any]], list[dict[str, Any]]]:
    unknown = set(manifest) - _ALLOWED_MANIFEST_FIELDS
    if unknown:
        raise _error(f"manifest field allowlist rejects: {sorted(unknown)!r}")
    if manifest.get("schema_version") != EXPORT_SCHEMA:
        raise _error("unsupported export schema")
    if manifest.get("reviewed") is not True:
        raise _error("export manifest must be reviewed")
    project = _raw_route_segment(manifest.get("project"))
    release = _raw_route_segment(manifest.get("release"))
    _text(manifest.get("review_id"), label="review_id")
    _text(manifest.get("renderer_revision"), label="renderer_revision")
    reports = manifest.get("reports")
    tasks = manifest.get("tasks")
    if not isinstance(reports, list) or not isinstance(tasks, list):
        raise _error("export manifest requires reports and tasks arrays")
    if len(reports) > _MAX_RECORDS or len(tasks) > _MAX_RECORDS:
        raise _error("export record count exceeds bound")
    report_records: list[dict[str, Any]] = []
    seen_reports: set[str] = set()
    for raw in reports:
        if not isinstance(raw, Mapping):
            raise _error("report entries must be objects")
        report = dict(raw)
        report_id = _text(report.get("report_id"), label="report_id")
        task_id = _text(report.get("task_id"), label="task_id")
        if report_id in seen_reports:
            raise _error("report IDs must be unique")
        seen_reports.add(report_id)
        _relative_path(report.get("source_dir"), label="source_dir")
        if set(report) - {"report_id", "task_id", "source_dir", "files"}:
            raise _error(
                f"report field allowlist rejects: {sorted(set(report) - {'report_id', 'task_id', 'source_dir', 'files'})!r}"
            )
        files = report.get("files")
        if not isinstance(files, Mapping) or set(files) != _REQUIRED_REPORT_FILES:
            raise _error(
                "report file allowlist must contain exactly the required files"
            )
        for name, spec in files.items():
            if not isinstance(name, str) or "/" in name or "\\" in name:
                raise _error("report file allowlist contains an unsafe filename")
            _digest_spec(spec, label=f"{report_id}/{name}")
            assert isinstance(spec, Mapping)
            _field_trie(spec.get("fields"))
        report_records.append({"report_id": report_id, "task_id": task_id, **report})
    task_records: list[dict[str, Any]] = []
    seen_tasks: set[str] = set()
    for raw in tasks:
        if not isinstance(raw, Mapping):
            raise _error("task entries must be objects")
        task = dict(raw)
        if set(task) - {"task_id", "source_file", "sha256", "digest", "fields"}:
            raise _error(
                f"task field allowlist rejects: {sorted(set(task) - {'task_id', 'source_file', 'sha256', 'digest', 'fields'})!r}"
            )
        task_id = _text(task.get("task_id"), label="task_id")
        if task_id in seen_tasks:
            raise _error("task IDs must be unique")
        seen_tasks.add(task_id)
        _relative_path(task.get("source_file"), label="source_file")
        _digest_spec(task, label=task_id)
        _field_trie(task.get("fields"))
        task_records.append({"task_id": task_id, **task})
    report_tasks = {item["task_id"] for item in report_records}
    if report_tasks != seen_tasks:
        raise _error("task allowlist must match report task identities")
    return (
        project,
        release,
        sorted(report_records, key=lambda item: item["report_id"]),
        sorted(task_records, key=lambda item: item["task_id"]),
    )


def _relative_route(layout: ExportLayout, route: str) -> str:
    if not route.startswith(layout.prefix + "/"):
        raise _error("route is outside the release prefix")
    return route[len(layout.prefix) + 1 :]


def _route_map(
    layout: ExportLayout,
    reports: Sequence[Mapping[str, Any]],
    tasks: Sequence[Mapping[str, Any]],
) -> dict[str, str]:
    routes = {
        "index": layout.index,
        "benchmarks": layout.benchmarks,
        "tasks": layout.tasks,
    }
    for task in tasks:
        task_value = task.get("task", task)
        if not isinstance(task_value, Mapping):
            raise _error("task route record must be an object")
        routes[f"task:{task_value['task_id']}"] = layout.task(
            str(task_value["task_id"])
        )
    for report in reports:
        report_value = report.get("manifest", report)
        if not isinstance(report_value, Mapping):
            raise _error("report route record must be an object")
        routes[f"report:{report_value['report_id']}"] = layout.report(
            str(report_value["report_id"])
        )
    if len(set(routes.values())) != len(routes):
        raise _error("logical routes collide")
    return dict(sorted(routes.items()))


def _check_links(
    page_route: str,
    markup: bytes,
    known_routes: set[str],
    *,
    known_ids: Mapping[str, set[str]] | None = None,
) -> None:
    parser = _HtmlLinks()
    try:
        parser.feed(markup.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise _error(f"rendered page is not valid UTF-8: {page_route}") from error
    if parser.base_href is None:
        raise _error(f"rendered page has no local base path: {page_route}")
    base = parser.base_href
    if (
        urlsplit(base).scheme
        or urlsplit(base).netloc
        or "\\" in base
        or not base.endswith("/")
    ):
        raise _error(f"rendered page has an unsafe base path: {page_route}")
    for link in parser.links:
        parsed = urlsplit(link)
        if parsed.scheme or parsed.netloc:
            if (
                parsed.scheme != "https"
                or parsed.netloc != "github.com"
                or parsed.query
                or parsed.fragment
                or not _GITHUB_UPSTREAM_PATH_RE.fullmatch(parsed.path)
            ):
                raise _error(
                    f"rendered page has an external or unsafe link: {page_route}"
                )
            continue
        if parsed.query or "\\" in link:
            raise _error(f"rendered page has an external or unsafe link: {page_route}")
        if parsed.path.startswith("/"):
            raise _error(f"rendered page has an absolute link: {page_route}")
        if parsed.fragment and not _ROUTE_FRAGMENT_RE.fullmatch(parsed.fragment):
            raise _error(f"rendered page has an unsafe fragment: {page_route}")
        if not parsed.path:
            if page_route not in known_routes:
                raise _error(
                    f"current page is outside the export inventory: {page_route}"
                )
            if parsed.fragment and parsed.fragment not in parser.ids:
                raise _error(
                    f"rendered link fragment does not target an ID: {page_route} -> {link}"
                )
            continue
        target = parsed.path
        decoded = unquote(target)
        if any(part in {"", ".", ".."} for part in PurePosixPath(decoded).parts):
            raise _error(f"rendered page has traversal in link: {page_route}")
        resolved = posixpath.normpath(
            posixpath.join(posixpath.dirname(page_route), base, target)
        )
        if resolved not in known_routes:
            raise _error(
                f"rendered link is outside the export inventory: {page_route} -> {link}"
            )
        if parsed.fragment:
            target_ids = (
                known_ids.get(resolved, set()) if known_ids is not None else parser.ids
            )
            if parsed.fragment not in target_ids:
                raise _error(
                    f"rendered link fragment does not target an ID: {page_route} -> {link}"
                )


def _write_new(path: Path, data: bytes) -> None:
    _absolute_path_without_symlink_ancestors(
        path, label="export output", allow_missing=True
    )
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or path.exists():
        raise _error(f"refusing to overwrite export output: {path}")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as error:
        raise _error(f"unable to write export output: {path}") from error


def build_public_export(
    manifest: Mapping[str, Any],
    *,
    source_root: Path | str,
    output_root: Path | str,
) -> PublicExportReceipt:
    """Build one reviewed export from explicit synthetic or retained input paths."""

    if not isinstance(manifest, Mapping):
        raise _error("export manifest must be an object")
    project, release, report_specs, task_specs = _validate_manifest(manifest)
    source = _real_directory(Path(source_root), label="source root")
    destination = _absolute_path_without_symlink_ancestors(
        Path(output_root), label="output root", allow_missing=True
    )
    if destination.exists() and not destination.is_dir():
        raise _error("output root must be a real directory")
    if destination.exists() and any(destination.iterdir()):
        raise _error("output root must be empty")
    layout = ExportLayout(project, release)

    projected_reports: list[dict[str, Any]] = []
    for spec in report_specs:
        report_id = str(spec["report_id"])
        task_id = str(spec["task_id"])
        directory = _source_path(source, spec["source_dir"], directory=True)
        files = spec["files"]
        assert isinstance(files, Mapping)
        actual_names = {item.name for item in directory.iterdir()}
        if actual_names != set(files):
            raise _error(
                f"report file allowlist does not match source directory: {report_id}"
            )
        records: dict[str, dict[str, Any]] = {}
        for name in sorted(_REQUIRED_REPORT_FILES):
            path = _source_path(directory, name)
            expected = _digest_spec(files[name], label=f"{report_id}/{name}")
            value, actual = _read_json(path)
            if actual != expected:
                raise _error(f"source digest mismatch: {report_id}/{name}")
            assert isinstance(files[name], Mapping)
            records[name] = _project_fields(value, files[name].get("fields"))
        if records["manifest.json"].get("report_id") != report_id:
            raise _error(f"report identity mismatch: {report_id}")
        if records["manifest.json"].get("task_id") != task_id:
            raise _error(f"report task identity mismatch: {report_id}")
        public_manifest = dict(records["manifest.json"])
        public_manifest.update(
            {
                "leaderboard_href": _relative_route(layout, layout.index),
                "tasks_href": _relative_route(layout, layout.tasks),
                "task_href": _relative_route(layout, layout.task(task_id)),
            }
        )
        projected_reports.append(
            {
                "manifest": public_manifest,
                "outcome": records["outcome.json"],
                "cleanup": records["cleanup.json"],
                "grade": records["grade.json"],
            }
        )

    projected_tasks: list[dict[str, Any]] = []
    reports_by_task: dict[str, list[dict[str, Any]]] = {}
    for report in projected_reports:
        report_manifest = report["manifest"]
        assert isinstance(report_manifest, Mapping)
        report_id = str(report_manifest["report_id"])
        task_id = str(report_manifest["task_id"])
        reports_by_task.setdefault(task_id, []).append(
            {
                "label": str(report_manifest.get("title", f"Report {report_id}")),
                "href": _relative_route(layout, layout.report(report_id)),
            }
        )
    for spec in task_specs:
        task_id = str(spec["task_id"])
        path = _source_path(source, spec["source_file"])
        expected = _digest_spec(spec, label=task_id)
        value, actual = _read_json(path)
        if actual != expected:
            raise _error(f"source digest mismatch: {task_id}")
        projected = _project_fields(value, spec.get("fields"))
        task = projected.get("task")
        if not isinstance(task, Mapping) or task.get("task_id") != task_id:
            raise _error(f"task identity mismatch: {task_id}")
        task_value = dict(task)
        task_value["reports"] = sorted(
            reports_by_task[task_id], key=lambda item: str(item["href"])
        )
        task_value["task_href"] = _relative_route(layout, layout.task(task_id))
        task_value["tasks_href"] = _relative_route(layout, layout.tasks)
        task_value["leaderboard_href"] = _relative_route(layout, layout.index)
        task_value["ledger_href"] = _relative_route(layout, layout.benchmarks)
        canonical_task = _canonical(task_value)
        if not isinstance(canonical_task, Mapping):
            raise _error("canonical projected task must remain an object")
        projected_tasks.append({"task": dict(canonical_task)})

    records_for_ledger: list[dict[str, Any]] = []
    for report in projected_reports:
        report_manifest = report["manifest"]
        outcome = report["outcome"]
        assert isinstance(report_manifest, Mapping)
        assert isinstance(outcome, Mapping)
        report_id = str(report_manifest["report_id"])
        task_id = str(report_manifest["task_id"])
        records_for_ledger.append(
            {
                "task_id": task_id,
                "model": report_manifest.get("model"),
                "effort": report_manifest.get("effort"),
                "status": outcome.get("status"),
                "lifecycle": outcome.get("lifecycle_complete"),
                "judge_status": "Not supplied",
                "report_href": _relative_route(layout, layout.report(report_id)),
                "task_href": _relative_route(layout, layout.task(task_id)),
            }
        )
    navigation = {
        "leaderboard_href": _relative_route(layout, layout.index),
        "tasks_href": _relative_route(layout, layout.tasks),
        "ledger_href": _relative_route(layout, layout.benchmarks),
    }
    ledger_input = {"records": records_for_ledger, **navigation}
    pages: dict[str, bytes] = {
        "index.html": render_leaderboard(ledger_input, base_href="./"),
        "benchmarks/index.html": render_leaderboard(
            ledger_input, base_href="../", collection="all"
        ),
        "tasks/index.html": render_task_list(
            {"tasks": [task["task"] for task in projected_tasks], **navigation},
            base_href="../",
        ),
    }
    for task in projected_tasks:
        task_value = task["task"]
        assert isinstance(task_value, Mapping)
        task_id = str(task_value["task_id"])
        pages[f"tasks/{_route_segment(task_id)}/index.html"] = render_task(
            {
                **task,
                **navigation,
            },
            base_href="../../",
        )
    for report in projected_reports:
        report_manifest = report["manifest"]
        assert isinstance(report_manifest, Mapping)
        report_id = str(report_manifest["report_id"])
        pages[f"reports/{_route_segment(report_id)}/report.html"] = (
            render_benchmark_report(
                report,
                base_href="../../",
            )
        )
    known_routes = {layout.prefix + "/" + path for path in pages}
    page_ids: dict[str, set[str]] = {}
    for page_path, markup in pages.items():
        parser = _HtmlLinks()
        parser.feed(markup.decode("utf-8"))
        page_ids[layout.prefix + "/" + page_path] = parser.ids
    for page_path, markup in pages.items():
        _check_links(
            layout.prefix + "/" + page_path,
            markup,
            known_routes,
            known_ids=page_ids,
        )

    release_manifest = {
        "schema_version": EXPORT_SCHEMA,
        "project": project,
        "release": release,
        "review_id": str(manifest["review_id"]),
        "renderer_revision": str(manifest["renderer_revision"]),
        "routes": _route_map(layout, projected_reports, projected_tasks),
        "files": [
            {
                "path": f"{layout.prefix}/{path}",
                "sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
            }
            for path, data in sorted(pages.items())
        ],
    }
    manifest_bytes = (
        json.dumps(release_manifest, ensure_ascii=False, sort_keys=True, indent=2)
        + "\n"
    ).encode("utf-8")
    pages["manifest.json"] = manifest_bytes

    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    release_root = destination / _route_segment(project) / _route_segment(release)
    if release_root.exists():
        raise _error("release output already exists")
    for page_path, data in sorted(pages.items()):
        _write_new(release_root / page_path, data)

    relative_files = tuple(f"{layout.prefix}/{path}" for path in sorted(pages))
    digests = {
        relative: "sha256:"
        + hashlib.sha256((destination / relative).read_bytes()).hexdigest()
        for relative in relative_files
    }
    routes = _route_map(layout, projected_reports, projected_tasks)
    urls = {
        str(report["manifest"]["report_id"]): layout.report(
            str(report["manifest"]["report_id"])
        )
        for report in projected_reports
    }
    task_urls = {
        str(task["task"]["task_id"]): layout.task(str(task["task"]["task_id"]))
        for task in projected_tasks
    }
    return PublicExportReceipt(
        project=project,
        release=release,
        release_root=release_root,
        files=relative_files,
        digests=digests,
        routes=routes,
        urls=urls,
        task_urls=task_urls,
    )


def load_export_manifest(path: Path | str) -> dict[str, Any]:
    """Load one explicit manifest file without discovering adjacent files."""

    manifest_path = _absolute_path_without_symlink_ancestors(
        Path(path), label="manifest", allow_missing=False
    )
    if not manifest_path.is_file():
        raise _error("manifest must be an absolute, real JSON file")
    value, _ = _read_json(manifest_path.resolve())
    return value


def project_deployment_urls(
    deployment_output: Mapping[str, Any],
    *,
    project: str,
    release: str,
    routes: Mapping[str, str],
) -> dict[str, str]:
    """Project a successful deployment's returned URL onto verified local routes."""

    if (
        not isinstance(deployment_output, Mapping)
        or deployment_output.get("status") != "succeeded"
    ):
        raise _error("deployment output is not successful")
    base = deployment_output.get(
        "url",
        deployment_output.get("deployment_url", deployment_output.get("base_url")),
    )
    if not isinstance(base, str) or not base.strip():
        raise _error("deployment output must contain an actual URL")
    parsed = urlsplit(base.strip())
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise _error(
            "deployment URL must be an https URL without credentials or query data"
        )
    try:
        hostname = parsed.hostname
    except ValueError as error:
        raise _error("deployment URL has an invalid host") from error
    normalized_hostname = (hostname or "").rstrip(".").casefold()
    if (
        not normalized_hostname
        or normalized_hostname == "localhost"
        or normalized_hostname.endswith((".localhost", ".local"))
    ):
        raise _error("deployment URL uses a local or private host")
    try:
        address = ipaddress.ip_address(normalized_hostname)
    except ValueError:
        address = None
    if address is not None and (
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_unspecified
        or address.is_reserved
    ):
        raise _error("deployment URL uses a local or private host")
    if any(
        part in {"", ".", ".."}
        for part in PurePosixPath(unquote(parsed.path)).parts
        if parsed.path
    ):
        raise _error("deployment URL path contains traversal")
    project_segment = _route_segment(project)
    release_segment = _route_segment(release)
    release_prefix = f"{project_segment}/{release_segment}/"
    root = urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))
    projected: dict[str, str] = {}
    for name in sorted(routes):
        route = routes[name]
        if isinstance(route, str) and route.startswith(release_prefix):
            route = route[len(release_prefix) :]
        parts = _relative_path(route, label=f"route {name}")
        projected[name] = (
            f"{root}/{project_segment}/{release_segment}/{'/'.join(parts)}"
        )
    return projected


__all__ = [
    "EXPORT_SCHEMA",
    "ExportError",
    "ExportLayout",
    "PublicExportReceipt",
    "build_public_export",
    "load_export_manifest",
    "project_deployment_urls",
]
