"""Local-only browser for explicitly registered retained benchmark reports."""

from __future__ import annotations

import fcntl
import hashlib
import html
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from html import escape as _escape
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from codequalitybench.pilot import study_tasks, task_stage_views
from codequalitybench.pilot.benchmark_report_inputs import (
    MAX_EVIDENCE_LINKS,
    BenchmarkBundle,
    ReportInputError,
    load_benchmark_bundle,
    load_benchmark_bundle_json,
)
from codequalitybench.pilot.benchmark_report_scoring import (
    DISPLAY_SCORE_SUMMARY_SCHEMA,
    FINAL_WITHHELD_REASONS,
    LEGACY_DISPLAY_SCORE_SUMMARY_SCHEMA,
    correctness_text,
    current_scale_scores,
    display_score_summary,
    judge_dimensions_label,
    validate_display_score_summary,
)
from codequalitybench.pilot.benchmark_report_sections import _link_items
from codequalitybench.pilot.code_highlight import _highlight_code
from codequalitybench.pilot.featured_study import (
    STUDY_FILENAME,
    STUDY_PAGES_DIRNAME,
    StudyError,
    load_study,
    study_pages,
)
from codequalitybench.pilot.judge_samples import compatible_judge_samples
from codequalitybench.pilot.report_catalog import (
    KINDS,
    MICROBENCHMARK,
    REPOSITORY,
    UNCLASSIFIED,
    _current_lifecycle_task,
    benchmark_kind,
    catalog_tasks,
)
from codequalitybench.pilot.report_theme import READABLE_REPORT_CSS
from codequalitybench.pilot.repository_agent_cost import retained_agent_cost
from codequalitybench.pilot.repository_results_chart import CURRENT_TASKS, results_chart
from codequalitybench.pilot.repository_score_projection import (
    LEGACY_SCHEMA as LEGACY_REPOSITORY_SUMMARY_SCHEMA,
)
from codequalitybench.pilot.repository_score_projection import (
    repository_summary,
    validate_repository_summary,
)
from codequalitybench.pilot.session_bundle import ARCHIVE_NAME as SESSION_ARCHIVE_NAME
from codequalitybench.pilot.session_bundle import INDEX_NAME as SESSION_INDEX_NAME
from codequalitybench.pilot.session_bundle import read_index as read_session_index
from codequalitybench.pilot.site_header import STANDALONE_HEADER_CSS, render_site_header
from codequalitybench.pilot.study_runs import (
    RunsError,
    adjusted_scores,
    diff_files,
    load_index,
    load_run,
)
from codequalitybench.pilot.study_view import found_view, glance_items, section_view
from codequalitybench.pilot.task_report import (
    TaskInputError,
    _count_display,
    _normalized_stages,
    _render_markdown,
    _repository_context,
    load_task_envelope_json,
)

REGISTRY_SCHEMA = "private-report-browser-v1"
_PUBLIC_DOCS_ROOT = Path(__file__).resolve().parents[3] / "docs" / "public"
_PUBLIC_DOCS = {
    "index": ("index.md", "Public documentation"),
    "quickstart": ("quickstart.md", "Run a benchmark"),
    "scoring": ("scoring.md", "Scoring and limitations"),
    "your-repo": ("your-repo.md", "Use it in your repo"),
}
_PUBLIC_DOC_LINK_RE = re.compile(
    r"\[([^\]\n]+)\]\((index|quickstart|scoring|your-repo|history)\.md(#[a-z0-9-]{1,80})?\)"
)
# What each upstream repository is, for the task library. Keyed by GitHub
# owner/name; a repository without an entry shows only its link.
_REPOSITORY_SUMMARIES = {
    "mahmoud/boltons": (
        "A collection of small, dependency-free Python utilities meant to sit "
        "beside the standard library: caches, queues, iterators, and string, "
        "file and time helpers. Each module stands alone, so a change usually "
        "stays inside one file."
    ),
    "python-websockets/websockets": (
        "A widely used library for writing WebSocket clients and servers in "
        "Python. It has asyncio, threaded and I/O-free implementations of the "
        "same protocol, which makes it the largest code base here and the one "
        "where a change most often has to be made in several places."
    ),
    "msiemens/tinydb": (
        "A small document database in pure Python that keeps JSON documents in "
        "a file or in memory. A few thousand lines built around tables, "
        "queries, storages and middleware."
    ),
}
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
_MAX_REPORTS = 256
_MAX_TASKS = 256
_MAX_REGISTRY_BYTES = 2_000_000
_REPORT_IDENTITY_FIELDS = ("report_id", "task_id", "model", "effort")
_BROWSER_FONT_ROOT = Path(__file__).with_name("browser_static") / "console" / "fonts"
_BROWSER_FONT_NAMES = (
    "host-grotesk-latin.woff2",
    "atkinson-mono-latin.woff2",
)
_BROWSER_STYLESHEETS = (
    "console/tokens.css",
    "console/base.css",
    "console/page.css",
    "console/browse.css",
    "homepage/repository.css",
)
_STATIC_CACHE = "public, max-age=31536000, immutable"


def _render_public_doc(body: str) -> str:
    """Escape Markdown first, then activate only known in-browser document links."""

    # The page head already shows the title, so drop the document's own.
    body = re.sub(r"\A# .+\n", "", body, count=1)
    lines = body.splitlines(keepends=True)
    segments: list[str] = []
    prose: list[str] = []
    position = 0
    while position < len(lines):
        if (
            position + 1 < len(lines)
            and lines[position].startswith("|")
            and re.fullmatch(r"\|(?:\s*:?-{3,}:?\s*\|)+\s*", lines[position + 1])
        ):
            if prose:
                segments.append(_render_markdown("".join(prose)))
                prose.clear()
            headers = lines[position].strip().strip("|").split("|")
            position += 2
            rows = []
            while position < len(lines) and lines[position].startswith("|"):
                rows.append(lines[position].strip().strip("|").split("|"))
                position += 1

            def cell(value: str, tag: str) -> str:
                content = (
                    _render_markdown(value.strip())
                    .removeprefix("<p>")
                    .removesuffix("</p>")
                )
                return f"<{tag}>{content}</{tag}>"

            segments.append(
                '<div class="browser-table-scroll"><table><thead><tr>'
                + "".join(cell(value, "th") for value in headers)
                + "</tr></thead><tbody>"
                + "".join(
                    "<tr>" + "".join(cell(value, "td") for value in row) + "</tr>"
                    for row in rows
                )
                + "</tbody></table></div>"
            )
            continue
        prose.append(lines[position])
        position += 1
    if prose:
        segments.append(_render_markdown("".join(prose)))
    rendered = "\n".join(segments)

    def heading_anchor(match: re.Match[str]) -> str:
        level, title = match.groups()
        slug = re.sub(r"[^a-z0-9]+", "-", html.unescape(title).lower()).strip("-")
        return f'<h{level} id="{slug}">{title}</h{level}>'

    rendered = re.sub(r"<h([2-6])>(.*?)</h[2-6]>", heading_anchor, rendered)

    def safe_links(match: re.Match[str]) -> str:
        def link(link_match: re.Match[str]) -> str:
            label, name, anchor = link_match.groups()
            if name == "history":
                return f'<a href="/changelog">{label}</a>'
            route = "" if name == "index" else f"/{name}"
            return f'<a href="/docs{route}{anchor or ""}">{label}</a>'

        return _PUBLIC_DOC_LINK_RE.sub(link, match.group(0))

    return re.sub(r"<(?:p|li|th|td)>.*?</(?:p|li|th|td)>", safe_links, rendered)


_REPORT_BROWSER_CSS = """
.report-browser-nav {
  display: flex;
  flex-wrap: wrap;
  gap: 10px 18px;
  align-items: center;
  width: min(1600px, calc(100% - 64px));
  margin: 0 0 28px;
  margin-right: auto;
  margin-left: auto;
  padding: 12px 0;
  border-top: 1px solid var(--line, #334236);
  border-bottom: 1px solid var(--line, #334236);
  color: var(--muted, #a5b0a3);
}
.report-browser-nav-label {
  color: var(--accent, #bdd49a);
  font: 600 14px/1.4 Code, Consolas, monospace;
  letter-spacing: .06em;
  text-transform: uppercase;
}
.report-browser-nav a {
  min-height: 44px;
  display: inline-flex;
  align-items: center;
  color: var(--accent, #bdd49a);
}
@media (max-width: 800px) {
  .report-browser-nav { width: calc(100% - 32px); }
}
"""
_LEGACY_TASK_LINK_RE = re.compile(
    r'(?P<prefix>^\s+href\s*=\s*)(?P<quote>["\'])(?:\./)?task\.html'
    r'(?P<fragment>#[^"\']*)?(?P=quote)',
    re.IGNORECASE,
)
_HTML_ATTRIBUTE_RE = re.compile(
    r"""\s+[^\s=/>]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?"""
)
_VOID_HTML_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class RegistryError(ValueError):
    """Raised when an explicit browser registry is malformed or unsafe."""


def _kind(task_id: str, declared: object = None) -> str:
    try:
        return benchmark_kind(task_id, declared)
    except ValueError as error:
        raise RegistryError(str(error)) from error


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RegistryError(f"{label} must be a nonblank string")
    return value.strip()


def _safe_id(value: object, label: str) -> str:
    text = _required_text(value, label)
    if _ID_RE.fullmatch(text) is None:
        raise RegistryError(f"{label} is not a safe registry identifier")
    return text


def _safe_dependency_href(value: object) -> str:
    text = _required_text(value, "dependency href")
    parsed = urlsplit(text)
    parts = text.split("/")
    if (
        text.startswith("/")
        or "\\" in text
        or parsed.scheme
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or parsed.path != text
        or any(part in {"", ".", ".."} for part in parts)
        or any(ord(character) < 32 for character in text)
        or any(part.startswith(".") for part in parts)
        or any(
            re.search(
                r"(?:credential|secret|token|password|api[_-]?key|private[_-]?key)",
                part,
                re.IGNORECASE,
            )
            for part in parts
        )
    ):
        raise RegistryError("dependency href is not a safe relative path")
    return text


def _registry_path(value: Path | str) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute() or path.is_symlink() or path != path.resolve():
        raise RegistryError("registry path must be absolute and not a symlink")
    return path


def _json_read(path: Path) -> object:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise RegistryError(f"cannot read registry: {path}") from error
    if len(raw) > _MAX_REGISTRY_BYTES:
        raise RegistryError("registry exceeds the bounded size limit")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RegistryError("registry must be UTF-8 JSON") from error

    def reject_constant(value: str) -> None:
        raise RegistryError(f"non-finite registry number: {value}")

    def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, item in pairs:
            if key in result:
                raise RegistryError(f"duplicate registry key: {key}")
            result[key] = item
        return result

    try:
        return json.loads(
            text,
            parse_constant=reject_constant,
            object_pairs_hook=reject_duplicate_keys,
        )
    except json.JSONDecodeError as error:
        raise RegistryError("registry JSON is malformed") from error


def _validate_registry(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise RegistryError("registry must be an object")
    if value.get("schema_version") != REGISTRY_SCHEMA:
        raise RegistryError("unsupported browser registry schema")
    reports = value.get("reports")
    tasks = value.get("tasks")
    if not isinstance(reports, list) or len(reports) > _MAX_REPORTS:
        raise RegistryError("registry reports must be a bounded array")
    if not isinstance(tasks, list) or len(tasks) > _MAX_TASKS:
        raise RegistryError("registry tasks must be a bounded array")

    report_ids: set[str] = set()
    checked_reports: list[dict[str, Any]] = []
    for item in reports:
        if not isinstance(item, Mapping):
            raise RegistryError("registry report entries must be objects")
        report_id = _safe_id(item.get("report_id"), "report_id")
        if report_id in report_ids:
            raise RegistryError("registry report IDs must be unique")
        report_ids.add(report_id)
        record: dict[str, Any] = {
            "report_id": report_id,
            "title": _required_text(item.get("title"), "report title"),
            "task_id": _safe_id(item.get("task_id"), "task_id"),
            "task_title": _required_text(item.get("task_title"), "task title"),
            "model": _required_text(item.get("model"), "report model"),
            "effort": _required_text(item.get("effort"), "report effort"),
            "report_path": _required_text(item.get("report_path"), "report_path"),
            "report_digest": _required_text(item.get("report_digest"), "report_digest"),
        }
        if not _DIGEST_RE.fullmatch(record["report_digest"]):
            raise RegistryError("report_digest must be a sha256 digest")
        dependencies_value = item.get("dependencies", [])
        if (
            not isinstance(dependencies_value, list)
            or len(dependencies_value) > MAX_EVIDENCE_LINKS
        ):
            raise RegistryError("report dependencies must be a bounded array")
        dependency_hrefs: set[str] = set()
        dependencies: list[dict[str, str]] = []
        for dependency in dependencies_value:
            if not isinstance(dependency, Mapping):
                raise RegistryError("report dependencies must be objects")
            href = _safe_dependency_href(dependency.get("href"))
            if href in dependency_hrefs:
                raise RegistryError("report dependency hrefs must be unique")
            dependency_hrefs.add(href)
            path = _required_text(dependency.get("path"), "dependency path")
            digest = _required_text(dependency.get("digest"), "dependency digest")
            if not _DIGEST_RE.fullmatch(digest):
                raise RegistryError("dependency digest must be a sha256 digest")
            dependencies.append({"href": href, "path": path, "digest": digest})
        record["dependencies"] = dependencies
        record["benchmark_kind"] = _kind(record["task_id"], item.get("benchmark_kind"))
        if "browse_run" in item:
            variant = item["browse_run"]
            if (
                not isinstance(variant, Mapping)
                or set(variant) != {"run_id", "stage_ids", "judged"}
                or not isinstance(variant["judged"], bool)
                or not isinstance(variant["stage_ids"], list)
                or not variant["stage_ids"]
            ):
                raise RegistryError("invalid report browse_run")
            record["browse_run"] = {
                "run_id": _required_text(variant["run_id"], "execution run_id"),
                "stage_ids": sorted(
                    {
                        _required_text(stage, "stage_id")
                        for stage in variant["stage_ids"]
                    }
                ),
                "judged": variant["judged"],
            }
        if "repository_summary" in item:
            if record["benchmark_kind"] != REPOSITORY:
                raise RegistryError(
                    "repository summary requires repository classification"
                )
            try:
                record["repository_summary"] = validate_repository_summary(
                    item["repository_summary"]
                )
            except (TypeError, ValueError) as error:
                raise RegistryError("invalid repository summary") from error
        if "score_summary" in item:
            try:
                record["score_summary"] = validate_display_score_summary(
                    item["score_summary"]
                )
            except (TypeError, ValueError) as error:
                raise RegistryError("invalid report score_summary") from error
        checked_reports.append(record)

    task_ids: set[str] = set()
    checked_tasks: list[dict[str, Any]] = []
    for item in tasks:
        if not isinstance(item, Mapping):
            raise RegistryError("registry task entries must be objects")
        task_id = _safe_id(item.get("task_id"), "task_id")
        if task_id in task_ids:
            raise RegistryError("registry task IDs must be unique")
        task_ids.add(task_id)
        report_ids_value = item.get("report_ids", [])
        if (
            not isinstance(report_ids_value, list)
            or len(report_ids_value) > _MAX_REPORTS
        ):
            raise RegistryError("task report_ids must be a bounded array")
        task_digest = item.get("task_digest")
        if task_digest is not None and (
            not isinstance(task_digest, str) or not _DIGEST_RE.fullmatch(task_digest)
        ):
            raise RegistryError("task_digest must be a sha256 digest")
        checked_tasks.append(
            {
                "task_id": task_id,
                "title": _required_text(item.get("title"), "task title"),
                "task_path": _required_text(item.get("task_path"), "task_path"),
                "benchmark_kind": _kind(task_id, item.get("benchmark_kind")),
                "task_digest": task_digest,
                "report_ids": [
                    _safe_id(report_id, "report_id") for report_id in report_ids_value
                ],
            }
        )
    task_kinds = {item["task_id"]: item["benchmark_kind"] for item in checked_tasks}
    for report in checked_reports:
        task_kind = task_kinds.get(report["task_id"], UNCLASSIFIED)
        if task_kind != UNCLASSIFIED:
            if report["benchmark_kind"] not in (UNCLASSIFIED, task_kind):
                raise RegistryError(
                    "report classification conflicts with registered task"
                )
            report["benchmark_kind"] = task_kind
    return {
        "schema_version": REGISTRY_SCHEMA,
        "reports": sorted(checked_reports, key=lambda item: item["report_id"]),
        "tasks": sorted(checked_tasks, key=lambda item: item["task_id"]),
    }


def load_registry(registry_path: Path | str) -> dict[str, Any]:
    """Load and validate one explicit registry file."""

    path = _registry_path(registry_path)
    if path.is_symlink() or not path.is_file() or path != path.resolve():
        raise RegistryError("registry must be an absolute regular file")
    return _validate_registry(_json_read(path))


def _empty_registry() -> dict[str, Any]:
    return {"schema_version": REGISTRY_SCHEMA, "reports": [], "tasks": []}


def _read_for_update(path: Path) -> dict[str, Any]:
    if not path.exists():
        return _empty_registry()
    return load_registry(path)


def _write_registry(path: Path, registry: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(registry, sort_keys=True, indent=2) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, path)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


@contextmanager
def _registry_update_lock(path: Path) -> Iterator[None]:
    """Serialize read-modify-write updates without locking the replaced inode."""

    lock_path = path.with_name(f".{path.name}.lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError as error:
        raise RegistryError(
            "registry lock must be a regular non-symlink file"
        ) from error
    with os.fdopen(descriptor, "a+", encoding="utf-8") as lock_handle:
        if not stat.S_ISREG(os.fstat(lock_handle.fileno()).st_mode):
            raise RegistryError("registry lock must be a regular file")
        os.fchmod(lock_handle.fileno(), 0o600)
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def _real_html_file(value: Path | str) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise RegistryError("report path must be an absolute regular file")
    resolved = path.resolve()
    if resolved != path or resolved.suffix.lower() != ".html":
        raise RegistryError("report path must be a real .html file")
    return resolved


def _stored_path(path: Path, registry_path: Path) -> str:
    return Path(os.path.relpath(path, registry_path.parent.resolve())).as_posix()


def _dependency_records(
    bundle: BenchmarkBundle, report_file: Path, registry_path: Path
) -> list[dict[str, str]]:
    """Register only relative files explicitly linked by the canonical renderer."""

    records: list[dict[str, str]] = []
    for _, href, _ in _link_items(bundle):
        parsed = urlsplit(href)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            continue
        href = _safe_dependency_href(href)
        path = report_file.parent / href
        current = report_file.parent
        for component in Path(href).parts:
            current /= component
            if current.is_symlink():
                raise RegistryError("dependency path contains a symlink ancestor")
        if not path.is_file():
            continue
        resolved = path.resolve()
        records.append(
            {
                "href": href,
                "path": _stored_path(resolved, registry_path),
                "digest": "sha256:" + hashlib.sha256(resolved.read_bytes()).hexdigest(),
            }
        )
    return records


def _bundle(source: Path | str) -> BenchmarkBundle:
    path = Path(source).expanduser()
    try:
        if path.is_dir():
            return load_benchmark_bundle(path)
        return load_benchmark_bundle_json(path)
    except (OSError, ReportInputError, TypeError, ValueError) as error:
        raise RegistryError(f"invalid benchmark input: {path}") from error


def _report_metadata(bundle: BenchmarkBundle) -> dict[str, Any]:
    manifest = bundle.manifest
    report_id = _safe_id(manifest.get("report_id", manifest.get("id")), "report_id")
    task_id = _safe_id(
        manifest.get("task_id", manifest.get("task", manifest.get("benchmark_id"))),
        "task_id",
    )
    task_title = _required_text(
        manifest.get("task_title", manifest.get("title", task_id)), "task title"
    )
    model = _required_text(manifest.get("model", manifest.get("model_id")), "model")
    effort = _required_text(
        manifest.get("effort", manifest.get("reasoning_effort")), "effort"
    )
    title = manifest.get("title")
    if not isinstance(title, str) or not title.strip():
        title = f"{model} {effort} / {task_title}"
    return {
        "report_id": report_id,
        "title": title.strip(),
        "task_id": task_id,
        "task_title": task_title,
        "model": model,
        "effort": effort,
        "benchmark_kind": _kind(task_id, manifest.get("benchmark_kind")),
    }


def _task_record(task_input: Path | str, registry_path: Path) -> dict[str, Any]:
    path = Path(task_input).expanduser()
    if not path.is_absolute() or path.is_symlink() or path != path.resolve():
        raise RegistryError("task input must be an absolute non-symlink file")
    try:
        envelope = load_task_envelope_json(path)
    except (OSError, ReportInputError, TypeError, ValueError) as error:
        raise RegistryError(f"invalid task input: {path}") from error
    task = envelope.get("task")
    if not isinstance(task, Mapping):
        raise RegistryError("task registration requires one task envelope")
    return {
        "task_id": _safe_id(task.get("task_id"), "task_id"),
        "title": _required_text(task.get("title"), "task title"),
        "task_path": _stored_path(path.resolve(), registry_path),
        "report_ids": [],
        "benchmark_kind": _kind(task["task_id"], task.get("benchmark_kind")),
        "task_digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
    }


def _merge_task(registry: dict[str, Any], task: dict[str, Any]) -> None:
    tasks = registry["tasks"]
    existing = next(
        (item for item in tasks if item["task_id"] == task["task_id"]), None
    )
    if existing is None:
        tasks.append(task)
        return
    if existing.get("task_digest") not in (None, task["task_digest"]):
        raise RegistryError("task ID is already registered with different content")
    if any(
        existing[field] != task[field]
        for field in ("title", "task_path", "benchmark_kind")
    ):
        raise RegistryError("task ID is already registered with different metadata")
    task["report_ids"] = existing["report_ids"]
    existing["task_digest"] = task["task_digest"]


def register_task(task_input: Path | str, registry_path: Path | str) -> dict[str, Any]:
    """Register one explicit task input without scanning the private library."""

    registry_file = _registry_path(registry_path)
    with _registry_update_lock(registry_file):
        registry = _read_for_update(registry_file)
        task = _task_record(task_input, registry_file)
        _merge_task(registry, task)
        _write_registry(registry_file, _validate_registry(registry))
    return task


def register_report(
    input_source: Path | str,
    report_html: Path | str | None,
    registry_path: Path | str,
    *,
    task_input: Path | str | None = None,
    judge_samples_root: Path | None = None,
) -> dict[str, Any]:
    """Register one generated or existing report by explicit input paths.

    ``judge_samples_root`` is a fetched run's ``scoring`` directory: its
    compatible repeat judge samples are averaged into the repository summary.
    """

    registry_file = _registry_path(registry_path)
    source = Path(input_source).expanduser()
    bundle = _bundle(source)
    report_file = _real_html_file(
        report_html
        if report_html is not None
        else source / "report.html"
        if source.is_dir()
        else source.parent / "report.html"
    )
    metadata = _report_metadata(bundle)
    metadata["report_path"] = _stored_path(report_file, registry_file)
    metadata["report_digest"] = (
        "sha256:" + hashlib.sha256(report_file.read_bytes()).hexdigest()
    )
    metadata["dependencies"] = _dependency_records(bundle, report_file, registry_file)
    variant = _browse_run(bundle, metadata["dependencies"], registry_file)
    if variant is not None:
        metadata["browse_run"] = variant

    with _registry_update_lock(registry_file):
        registry = _read_for_update(registry_file)
        reports = registry["reports"]
        existing = next(
            (item for item in reports if item["report_id"] == metadata["report_id"]),
            None,
        )
        if existing is not None:
            if metadata["benchmark_kind"] == UNCLASSIFIED:
                metadata["benchmark_kind"] = existing["benchmark_kind"]
            if (
                existing["benchmark_kind"] != UNCLASSIFIED
                and existing["benchmark_kind"] != metadata["benchmark_kind"]
            ):
                raise RegistryError(
                    "report ID is already registered with different classification"
                )
            if any(
                existing[field] != metadata[field] for field in _REPORT_IDENTITY_FIELDS
            ):
                raise RegistryError(
                    "report ID is already registered with different identity"
                )
        if metadata["benchmark_kind"] == REPOSITORY:
            try:
                metadata["repository_summary"] = repository_summary(
                    bundle,
                    compatible_judge_samples(judge_samples_root, bundle.judge or {})
                    if judge_samples_root is not None
                    else None,
                )
            except (TypeError, ValueError) as error:
                raise RegistryError("cannot derive repository summary") from error
        if metadata["benchmark_kind"] == MICROBENCHMARK:
            try:
                metadata["score_summary"] = display_score_summary(bundle)
            except (TypeError, ValueError) as error:
                raise RegistryError("cannot derive report score_summary") from error
        if existing is not None:
            reports[reports.index(existing)] = metadata
        else:
            reports.append(metadata)

        if task_input is not None:
            task = _task_record(task_input, registry_file)
            if task["task_id"] != metadata["task_id"]:
                raise RegistryError("task input does not match report task_id")
            _merge_task(registry, task)
        task_record = next(
            (
                item
                for item in registry["tasks"]
                if item["task_id"] == metadata["task_id"]
            ),
            None,
        )
        if (
            task_record is not None
            and metadata["report_id"] not in task_record["report_ids"]
        ):
            task_record["report_ids"].append(metadata["report_id"])
        _write_registry(registry_file, _validate_registry(registry))
    return metadata


def unregister_reports(
    registry_path: Path | str, expected: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Atomically remove reports, each only if its digest is still ``expected``.

    ``expected`` maps report_id to the report_digest the caller reviewed. Any
    missing or changed report aborts the whole update; nothing is written.
    Returns the removed registry records.
    """

    registry_file = _registry_path(registry_path)
    with _registry_update_lock(registry_file):
        registry = load_registry(registry_file)
        by_id = {item["report_id"]: item for item in registry["reports"]}
        for report_id, digest in expected.items():
            current = by_id.get(report_id)
            if current is None or current["report_digest"] != digest:
                raise RegistryError(f"report changed since review: {report_id}")
        removed = [by_id[report_id] for report_id in sorted(expected)]
        registry["reports"] = [
            item for item in registry["reports"] if item["report_id"] not in expected
        ]
        for task in registry["tasks"]:
            task["report_ids"] = [
                report_id
                for report_id in task["report_ids"]
                if report_id not in expected
            ]
        _write_registry(registry_file, _validate_registry(registry))
    return removed


def _resolve_registered_path(
    registry_path: Path,
    reference: str,
    allowed_roots: Sequence[Path],
    *,
    suffix: str | None,
) -> Path | None:
    raw = Path(reference)
    candidate = raw if raw.is_absolute() else registry_path.parent / raw
    current = Path(candidate.anchor)
    for component in candidate.parts[1:]:
        current /= component
        if current.is_symlink():
            return None
    if not candidate.is_file():
        return None
    resolved = candidate.resolve()
    if suffix is not None and resolved.suffix.lower() != suffix:
        return None
    roots = tuple(root.resolve() for root in allowed_roots)
    if roots and not any(resolved.is_relative_to(root) for root in roots):
        return None
    return resolved


def report_recency(
    registry_file: Path, record: Mapping[str, Any], roots: Sequence[Path]
) -> float:
    """The retained report file's modification time, the chart's recency signal.

    The registry keeps no run timestamp; an unreadable or out-of-root report
    counts as oldest.
    """
    path = _resolve_registered_path(
        registry_file, record["report_path"], roots, suffix=".html"
    )
    try:
        return path.stat().st_mtime if path is not None else 0.0
    except OSError:
        return 0.0


def _route_id(value: str) -> str:
    return quote(value, safe="._-")


def _browse_run(
    bundle: BenchmarkBundle,
    dependencies: Sequence[Mapping[str, str]],
    registry_path: Path,
) -> dict[str, Any] | None:
    """Project explicit execution identity at registration, never infer it from titles."""
    run_ids = {
        value
        for source in (bundle.manifest, bundle.outcome)
        if isinstance(value := source.get("run_id"), str) and value.strip()
    }
    for dependency in dependencies:
        if not dependency["href"].endswith(".json"):
            continue
        path = _resolve_registered_path(
            registry_path, dependency["path"], (), suffix=".json"
        )
        if path is None or path.stat().st_size > 131_072:
            continue
        raw = path.read_bytes()
        if "sha256:" + hashlib.sha256(raw).hexdigest() != dependency["digest"]:
            continue
        try:
            evidence = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            continue
        if (
            isinstance(evidence, Mapping)
            and evidence.get("schema_version") == "retained-run-accounting-v1"
            and evidence.get("task_id") == bundle.manifest.get("task_id")
            and isinstance(evidence.get("source_digest"), str)
            and _DIGEST_RE.fullmatch(evidence["source_digest"])
            and bundle.grade.get("source_digest") in (None, evidence["source_digest"])
            and isinstance(run_id := evidence.get("run_id"), str)
            and run_id.strip()
        ):
            run_ids.add(run_id)
    stages = bundle.grade.get("stages", [])
    if not isinstance(stages, list) or not stages or len(run_ids) != 1:
        return None
    stage_ids = [
        stage.get("stage_id") for stage in stages if isinstance(stage, Mapping)
    ]
    if len(stage_ids) != len(stages) or any(
        not isinstance(stage, str) or not stage.strip() for stage in stage_ids
    ):
        return None
    judge = bundle.judge or {}
    judged_stages = judge.get("stages", [])
    reviewed = (
        {
            stage.get("stage_id")
            for stage in judged_stages
            if isinstance(stage, Mapping)
            and isinstance(stage.get("stage_id"), str)
            and isinstance(stage.get("dimensions"), Mapping)
            and stage["dimensions"]
        }
        if isinstance(judged_stages, list)
        else set()
    )
    return {
        "run_id": next(iter(run_ids)),
        "stage_ids": sorted(set(stage_ids)),
        "judged": set(stage_ids).issubset(reviewed),
    }


def _browse_run_key(report: Mapping[str, Any]) -> tuple[object, ...] | None:
    variant = report.get("browse_run")
    if variant is None:
        return None
    return (
        report["task_id"],
        report["model"],
        report["effort"],
        variant["run_id"],
        tuple(variant["stage_ids"]),
    )


def _links(
    registry: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    reports = [dict(item) for item in registry["reports"]]
    judged_runs = {
        _browse_run_key(report)
        for report in reports
        if report.get("browse_run", {}).get("judged") is True
    }
    reports = [
        report
        for report in reports
        if report.get("browse_run", {}).get("judged") is not False
        or _browse_run_key(report) not in judged_runs
    ]
    tasks = [dict(item) for item in registry["tasks"]]
    task_by_id = {task["task_id"]: task for task in tasks}
    registered_titles: dict[str, str] = {
        task["task_id"]: task["title"] for task in tasks
    }
    catalog = catalog_tasks()
    for task_id, task in catalog.items():
        if task_id not in task_by_id:
            record = {**task, "task_path": None, "catalog_task": task, "report_ids": []}
            tasks.append(record)
            task_by_id[task_id] = record
    for report in reports:
        # Legacy report task_title fields can contain run/analyzer decorations.
        # Prefer the exact registered task, without changing retained metadata.
        title: str = report["task_title"]
        title = registered_titles.get(report["task_id"], title)
        report["title"] = re.sub(
            r" \[Canonical repository-aware analyzer v\d+ · (?:judged|no judge)\]$",
            "",
            title,
        )
        report["report_href"] = f"/reports/{_route_id(report['report_id'])}/report.html"
        linked_task = task_by_id.get(report["task_id"])
        report["task_href"] = (
            f"/tasks/{_route_id(report['task_id'])}"
            if linked_task is not None
            else None
        )
    for task in tasks:
        catalog_task = catalog.get(task["task_id"])
        if catalog_task is not None:
            for key, value in catalog_task.items():
                task.setdefault(key, value)
        if "repository" not in task:
            for report in reports:
                if report["task_id"] != task["task_id"]:
                    continue
                summary = report.get("repository_summary")
                if isinstance(summary, Mapping) and summary.get("repository"):
                    task["repository"] = summary["repository"]
                    break
        try:
            task.update(_repository_context(task))
        except TaskInputError:
            # Registry summaries are trusted only after their own validation. An
            # unexpected repository identity must not break unrelated task pages.
            pass
        task["task_href"] = f"/tasks/{_route_id(task['task_id'])}"
        task["report_ids"] = [
            report["report_id"]
            for report in reports
            if report["task_id"] == task["task_id"]
        ]
    tasks.sort(key=lambda item: (KINDS.index(item["benchmark_kind"]), item["task_id"]))
    reports.sort(
        key=lambda item: (KINDS.index(item["benchmark_kind"]), item["report_id"])
    )
    return reports, tasks


def _display_number(value: object) -> str:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return "Unavailable"
    rendered = f"{value:.6f}".rstrip("0").rstrip(".")
    return rendered or "0"


def _score_value(value: object, denominator: str) -> str:
    if value is None:
        return "Withheld"
    return f"{_display_number(value)} / {denominator}"


def _repository_stage_row(
    summary: Mapping[str, Any], stage: Mapping[str, Any]
) -> dict[str, Any]:
    """Correctness first; legacy zero penalties are never shown as measurements."""
    legacy = summary["schema_version"] == LEGACY_REPOSITORY_SUMMARY_SCHEMA
    failed = stage["correctness"] == "failed"
    checks = stage.get("checks")
    correctness = (
        correctness_text(checks)
        if isinstance(checks, Mapping)
        else {"passed": "Passed", "failed": "Failed"}.get(
            stage["correctness"], "Not observed"
        )
    )
    final = _score_value(stage["final_100"], "100")
    reason = stage.get("final_reason") or ("correctness-failed" if failed else None)
    if stage["final_100"] is None and reason in FINAL_WITHHELD_REASONS:
        final = FINAL_WITHHELD_REASONS[reason]
    return {
        "id": stage["stage_id"],
        "correctness": correctness,
        "deterministic": (
            "Legacy zero penalty · not measured"
            if legacy and failed
            else _score_value(stage["deterministic_100"], "100")
        ),
        "judge": (
            "Invalid rating"
            if stage.get("judge_invalid")
            else _score_value(stage["judge_5"], "5")
        ),
        "final": final,
        "coverage": f"{stage['judge_rated']}/{stage['judge_total']} judged",
        "judge_dimensions": judge_dimensions_label(stage.get("judge_dimensions", {})),
        "judge_integrity": stage.get("judge_integrity"),
        "judge_samples": stage.get("judge_samples", 1),
        "visible": stage.get("visible"),
        "false_pass": stage.get("visible") == "passed" and failed,
    }


def _microbenchmark_row(report: Mapping[str, Any]) -> dict[str, Any]:
    summary = report.get("score_summary")
    if not isinstance(summary, Mapping):
        return {
            "report_id": report["report_id"],
            "title": report["title"],
            "task_id": report["task_id"],
            "model": report["model"],
            "effort": report["effort"],
            "report_href": report["report_href"],
            "task_href": report.get("task_href"),
            "correctness": "Unavailable",
            "deterministic": "Unavailable",
            "judge": "Unavailable",
            "final": "Unavailable",
            "state": "Unavailable · summary not retained",
            "state_class": "score-state-unavailable",
            "chart_deterministic": None,
            "chart_judge": None,
            "chart_judge_native": None,
            "chart_final": None,
        }
    state = summary["state"]
    legacy = summary["schema_version"] == LEGACY_DISPLAY_SCORE_SUMMARY_SCHEMA
    deterministic = summary["deterministic_100"]
    if legacy and state == "failed-gate":
        # v1 stored a zero penalty for failed stages, not a measurement.
        deterministic = None
    reason = summary.get("final_reason")
    if reason is None and summary["final_100"] is None:
        # Legacy v1 summaries carried no reason; derive the closest one.
        reason = (
            "correctness-failed"
            if state == "failed-gate"
            else "judge-missing"
            if deterministic is not None and summary["judge_5"] is None
            else None
        )
    if state == "failed-gate":
        state_text = "Failed gate · diagnostics only; quality composite ineligible"
        state_class = "score-state-failed"
    elif state == "complete":
        state_text = "Measured display · not a rank"
        state_class = "score-state-complete"
    elif reason in FINAL_WITHHELD_REASONS:
        state_text = FINAL_WITHHELD_REASONS[reason]
        state_class = "score-state-withheld"
    else:
        state_text = "Withheld · incomplete or missing evidence"
        state_class = "score-state-withheld"
    correctness = summary.get("correctness")
    if isinstance(correctness, Mapping):
        correctness_label = (
            f"{correctness['status'].capitalize()} · "
            f"{correctness['stages_passed']}/{correctness['stages_total']} stages"
        )
        if correctness["checks_total"] is not None:
            correctness_label += (
                f" · checks passed {correctness['checks_passed']}/"
                f"{correctness['checks_total']}"
            )
    else:
        correctness_label = "Failed" if state == "failed-gate" else "Not recorded"
    # Older registrations stored J × 20; re-express them on the current scale so
    # the table and chart never mix judge scales.
    judge_100, final_100 = (
        (summary["judge_100"], summary["final_100"])
        if summary["schema_version"] == DISPLAY_SCORE_SUMMARY_SCHEMA
        else current_scale_scores(
            deterministic, summary["judge_5"], summary["final_100"]
        )
    )
    final_text = _score_value(final_100, "100")
    if final_100 is None and reason in FINAL_WITHHELD_REASONS:
        final_text = FINAL_WITHHELD_REASONS[reason]
    return {
        "report_id": report["report_id"],
        "title": report["title"],
        "task_id": report["task_id"],
        "model": report["model"],
        "effort": report["effort"],
        "report_href": report["report_href"],
        "task_href": report.get("task_href"),
        "correctness": correctness_label,
        "deterministic": (
            "Legacy zero penalty · not measured"
            if legacy and state == "failed-gate"
            else _score_value(deterministic, "100")
        ),
        "judge": (
            "Invalid rating"
            if reason == "judge-invalid" and summary["judge_5"] is None
            else _score_value(summary["judge_5"], "5")
        ),
        "final": final_text,
        "state": state_text,
        "state_class": state_class,
        "chart_deterministic": deterministic,
        "chart_judge": judge_100,
        "chart_judge_native": summary["judge_5"],
        "chart_final": final_100,
    }


def _chart_coordinate(value: float, *, top: float, height: float) -> float:
    return top + ((100.0 - value) / 100.0) * height


def _render_microbenchmark_chart(rows: Sequence[Mapping[str, Any]]) -> str:
    series = (
        ("deterministic", "Deterministic", "score-chart-series-deterministic", -6.0),
        ("judge", "LLM judge (J − 1) × 25", "score-chart-series-judge", 0.0),
        ("final", "Final", "score-chart-series-final", 6.0),
    )
    if not any(
        row[key] is not None
        for row in rows
        for key in ("chart_deterministic", "chart_judge", "chart_final")
    ):
        return (
            '<figure id="microbenchmark-score-chart" class="score-chart-figure" '
            'aria-labelledby="microbenchmark-score-chart-title">'
            '<figcaption id="microbenchmark-score-chart-title">'
            "Microbenchmark score components on a 0–100 display scale</figcaption>"
            '<p class="score-chart-description">'
            "No measured score summaries are available to plot.</p></figure>"
        )

    width = max(680, 150 * len(rows) + 100)
    height = 330
    left, right, top, bottom = 64.0, 28.0, 28.0, 72.0
    plot_width = width - left - right
    plot_height = height - top - bottom

    def x_coordinate(index: int) -> float:
        if len(rows) == 1:
            return left + plot_width / 2
        return left + (plot_width * index / (len(rows) - 1))

    axes: list[str] = []
    for tick in (100, 75, 50, 25, 0):
        y = _chart_coordinate(float(tick), top=top, height=plot_height)
        axes.append(
            f'<line class="grid-line" x1="{left:.2f}" y1="{y:.2f}" '
            f'x2="{width - right:.2f}" y2="{y:.2f}" aria-hidden="true"/>'
            f'<text class="axis-label" x="{left - 12:.2f}" y="{y + 4:.2f}" '
            f'text-anchor="end">{tick}</text>'
        )

    labels: list[str] = []
    for index, row in enumerate(rows):
        report_label = f"{row['title']} ({row['report_id']})"
        point_label = f"Point {index + 1}: {report_label}"
        x = x_coordinate(index)
        labels.append(
            f'<text class="x-label" x="{x:.2f}" y="{height - 26:.2f}" '
            f'aria-label="{_escape(point_label)}">{index + 1}'
            f"<title>{_escape(point_label)}</title></text>"
        )

    chart_series: list[str] = []
    for key, label, class_name, x_offset in series:
        points: list[tuple[int, float, float, Mapping[str, Any], object]] = []
        for index, row in enumerate(rows):
            value = row[f"chart_{key}"]
            if value is None:
                continue
            x = x_coordinate(index) + x_offset
            y = _chart_coordinate(float(value), top=top, height=plot_height)
            points.append((index, x, y, row, value))
        if not points:
            continue
        point_markup: list[str] = []
        for index, x, y, row, value in points:
            native = row["chart_judge_native"] if key == "judge" else value
            native_text = (
                f"{_display_number(native)} / 5"
                if key == "judge"
                else f"{_display_number(native)} / 100"
            )
            normalized_text = f"{_display_number(value)} / 100"
            accessible = (
                f"Point {index + 1}, {row['title']} ({row['report_id']}) {label}: "
                f"{native_text}; normalized {normalized_text}"
            )
            point_markup.append(
                f'<circle class="score-point" data-series="{key}" '
                f'data-native-score="{_escape(_display_number(native))}" '
                f'data-normalized-score="{_escape(_display_number(value))}" '
                f'cx="{x:.2f}" cy="{y:.2f}" r="4" aria-label="{_escape(accessible)}">'
                f"<title>{_escape(accessible)}</title></circle>"
            )
        chart_series.append(
            f'<g class="{class_name}" aria-label="{_escape(label)} score series">'
            + "".join(point_markup)
            + "</g>"
        )

    description = (
        "Each plotted value uses a 0–100 display scale. The native LLM judge value "
        "remains 1–5 in the table and is shown here as (judge − 1) × 25, so 1 maps "
        "to 0 and 5 to 100. Missing values are omitted. Numbered point labels map to "
        "report rows in table order; display order is deterministic and is not a ranking."
    )
    legend = (
        '<ul class="score-chart-legend" aria-label="Chart legend">'
        '<li class="deterministic">Deterministic 0–100</li>'
        '<li class="judge">LLM judge (J − 1) × 25 (native judge remains 1–5)</li>'
        '<li class="final">Final 0–100</li></ul>'
    )
    return (
        '<figure id="microbenchmark-score-chart" class="score-chart-figure" '
        'aria-labelledby="microbenchmark-score-chart-title" '
        'aria-describedby="microbenchmark-score-chart-description">'
        '<figcaption id="microbenchmark-score-chart-title">'
        "Microbenchmark score components on a 0–100 display scale</figcaption>"
        f'<p id="microbenchmark-score-chart-description" class="score-chart-description">'
        f"{_escape(description)}</p>"
        '<div class="score-chart-wrap">'
        f'<svg class="score-chart" role="img" viewBox="0 0 {width} {height}" '
        'xmlns="http://www.w3.org/2000/svg" focusable="false">'
        "<title>Measured microbenchmark score series</title>"
        f"<desc>{_escape(description)}</desc>"
        + "".join(axes)
        + "".join(labels)
        + "".join(chart_series)
        + "</svg></div>"
        + legend
        + "</figure>"
    )


def _report_browser_navigation(
    *, task_href: object, raw_href: str, session_href: str | None = None
) -> str:
    links: list[str] = []
    if isinstance(task_href, str) and task_href:
        links.append(f'<a href="{_escape(task_href)}">Task explainer</a>')
    links.append(f'<a href="{_escape(raw_href)}">Original report HTML</a>')
    if session_href:
        links.append(f'<a href="{_escape(session_href)}" download>Session data</a>')
    return (
        '<nav class="report-browser-nav" aria-label="Report navigation">'
        '<span class="report-browser-nav-label">Local browser</span>'
        + "".join(links)
        + "</nav>"
    )


class _ReportHTMLSpans(HTMLParser):
    """Locate browser chrome without reserializing retained report content."""

    def __init__(self, document: str) -> None:
        super().__init__(convert_charrefs=False)
        self.document = document
        self.line_offsets = [0]
        self.line_offsets.extend(match.end() for match in re.finditer("\n", document))
        self.html_open: int | None = None
        self.body_open: int | None = None
        self.head_close: int | None = None
        self.header_span: tuple[int, int] | None = None
        self.links: list[tuple[int, int]] = []
        self._header_start: int | None = None
        self._header_depth = 0
        self._content_tag: str | None = None
        self.feed(document)
        self.close()

    def _offset(self) -> int:
        line, column = self.getpos()
        return self.line_offsets[line - 1] + column

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._content_tag is not None:
            return
        raw = self.get_starttag_text()
        assert raw is not None
        start = self._offset()
        end = start + len(raw)
        if tag == "html" and self.html_open is None:
            self.html_open = end
        elif tag == "body" and self.body_open is None:
            self.body_open = end

        classes = (dict(attrs).get("class") or "").split()
        if self._header_start is not None:
            if tag not in _VOID_HTML_TAGS:
                self._header_depth += 1
        elif self.header_span is None and (
            (tag == "div" and "site-header" in classes)
            or (tag == "header" and "site-nav" in classes)
        ):
            self._header_start = start
            self._header_depth = 1
        elif tag == "a":
            self.links.append((start, end))
        if tag in {"pre", "code", "textarea", "script", "style", "title"}:
            self._content_tag = tag

    def handle_endtag(self, tag: str) -> None:
        if self._content_tag is not None:
            if tag != self._content_tag:
                return
            self._content_tag = None
        start = self._offset()
        if tag == "head" and self.head_close is None:
            self.head_close = start
        if self._header_start is not None and tag not in _VOID_HTML_TAGS:
            self._header_depth -= 1
            if self._header_depth == 0:
                end = self.document.index(">", start) + 1
                self.header_span = (self._header_start, end)
                self._header_start = None


def _compose_report_html(
    content: bytes,
    *,
    header: str,
    task_href: object,
    raw_href: str,
    session_href: str | None = None,
) -> bytes:
    """Add local browser chrome without changing the retained report bytes."""

    navigation = _report_browser_navigation(
        task_href=task_href, raw_href=raw_href, session_href=session_href
    )
    try:
        document = content.decode("utf-8")
    except UnicodeDecodeError:
        fallback = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f"<style>{STANDALONE_HEADER_CSS}{_REPORT_BROWSER_CSS}</style></head><body>"
            f"{header}{navigation}<main><p>The retained report is not UTF-8 HTML. "
            f'<a href="{_escape(raw_href)}">Open the original report bytes.</a>'
            "</p></main></body></html>"
        )
        return fallback.encode("utf-8")

    spans = _ReportHTMLSpans(document)
    changes: list[tuple[int, int, str]] = []
    style = (
        "<style data-factoryflowbench-browser>"
        f"{STANDALONE_HEADER_CSS}{READABLE_REPORT_CSS}{_REPORT_BROWSER_CSS}</style>"
    )
    if spans.head_close is not None:
        changes.append((spans.head_close, spans.head_close, style))
    elif spans.html_open is not None:
        changes.append((spans.html_open, spans.html_open, f"<head>{style}</head>"))
    else:
        changes.append((0, 0, style))
    start, end = spans.header_span or (spans.body_open or 0, spans.body_open or 0)
    changes.append((start, end, header + navigation))
    if isinstance(task_href, str) and task_href:
        for start, end in spans.links:
            replacement = _HTML_ATTRIBUTE_RE.sub(
                lambda attribute: _LEGACY_TASK_LINK_RE.sub(
                    lambda match: (
                        f"{match.group('prefix')}{match.group('quote')}"
                        f"{_escape(task_href)}{match.group('fragment') or ''}"
                        f"{match.group('quote')}"
                    ),
                    attribute.group(0),
                    count=1,
                ),
                document[start:end],
            )
            if replacement != document[start:end]:
                changes.append((start, end, replacement))
    for start, end, replacement in sorted(
        changes, key=lambda change: change[0], reverse=True
    ):
        document = document[:start] + replacement + document[end:]
    return document.encode("utf-8")


def _sessions_base_url(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    text = value.strip().rstrip("/")
    parts = urlsplit(text)
    loopback = parts.hostname in {"127.0.0.1", "localhost", "::1"}
    if (
        not parts.hostname
        or parts.query
        or parts.fragment
        or parts.username
        or parts.password
        or (parts.scheme != "https" and not (parts.scheme == "http" and loopback))
    ):
        raise ValueError("sessions base URL must be an https URL or loopback http")
    return text


def _local_session_bundle(
    sessions_root: Path | None, report_id: str, roots: Sequence[Path]
) -> tuple[Path, dict[str, Any]] | None:
    """Return the archive path and index of a locally exported bundle."""

    if sessions_root is None or _ID_RE.fullmatch(report_id) is None:
        return None
    bundle_dir = sessions_root / report_id
    index_path = _resolve_registered_path(
        sessions_root, str(bundle_dir / SESSION_INDEX_NAME), roots, suffix=".json"
    )
    archive_path = _resolve_registered_path(
        sessions_root, str(bundle_dir / SESSION_ARCHIVE_NAME), roots, suffix=".gz"
    )
    if index_path is None or archive_path is None:
        return None
    index = read_session_index(bundle_dir, report_id)
    if index is None:
        return None
    return archive_path, index


def create_app(
    registry_path: Path | str,
    *,
    allowed_roots: Sequence[Path | str] = (),
    sessions_root: Path | str | None = None,
    sessions_base_url: str | None = None,
) -> Any:
    """Create a read-only FastAPI app over one explicit registry.

    ``sessions_root`` holds locally exported session bundles (it must lie under
    an allowed root to be served). ``sessions_base_url`` switches report
    "Session data" links to a remote session Worker with the same routes.
    """

    if not allowed_roots:
        raise ValueError("allowed_roots must be explicit for report serving")
    session_base = _sessions_base_url(sessions_base_url)
    session_root = (
        Path(sessions_root).expanduser().absolute()
        if sessions_root is not None
        else None
    )

    try:
        from fastapi import FastAPI, HTTPException, Request
        from fastapi.responses import HTMLResponse, RedirectResponse, Response
        from fastapi.staticfiles import StaticFiles
        from fastapi.templating import Jinja2Templates
    except ImportError as error:  # pragma: no cover - exercised by bare installs
        raise RuntimeError("install the optional reports dependencies") from error

    # Route annotations are postponed at module scope so the optional FastAPI
    # import can remain delayed. Make the types resolvable to FastAPI's
    # dependency analyzer without importing web dependencies for public code.
    globals()["Request"] = Request
    globals()["Response"] = Response

    registry_file = _registry_path(registry_path)
    roots: tuple[Path, ...] = tuple(
        Path(root).expanduser().resolve() for root in allowed_roots
    )
    template_root = Path(__file__).with_name("browser_templates")
    templates = Jinja2Templates(directory=str(template_root))
    templates.env.filters["task_links"] = study_tasks.link_tasks
    templates.env.globals["study_tasks"] = study_tasks.TASKS
    app = FastAPI(
        title="CodeQualityBench private report browser", docs_url=None, redoc_url=None
    )

    package_root = Path(__file__).parent
    font_assets: dict[str, tuple[bytes, str]] = {}
    for name in _BROWSER_FONT_NAMES:
        path = _BROWSER_FONT_ROOT / name
        if _BROWSER_FONT_ROOT.is_symlink() or path.is_symlink():
            raise ValueError("browser font asset is a symlink")
        font_assets[name] = (path.read_bytes(), "font/woff2")

    console_css = "\n".join(
        (package_root / "browser_static" / name).read_text()
        for name in _BROWSER_STYLESHEETS
    )
    for name, (content, _) in font_assets.items():
        console_css = console_css.replace(
            f"fonts/{name}", f"/static/{hashlib.sha256(content).hexdigest()}/{name}"
        )
    css_assets = {"console.css": console_css.encode("utf-8")}
    style_href = (
        f"/static/{hashlib.sha256(css_assets['console.css']).hexdigest()}/console.css"
    )

    @app.get("/static/{digest}/{name}", name="browser_static_asset")
    def browser_static_asset(digest: str, name: str) -> Response:
        if name in css_assets:
            content, media_type = css_assets[name], "text/css"
        elif name in font_assets:
            path = _BROWSER_FONT_ROOT / name
            if _BROWSER_FONT_ROOT.is_symlink() or path.is_symlink():
                raise HTTPException(status_code=404)
            content, media_type = font_assets[name]
            # Refuse mutable or replaced font content under an immutable URL.
            try:
                unchanged = path.read_bytes() == content
            except OSError:
                unchanged = False
            if not unchanged:
                raise HTTPException(status_code=404)
        else:
            raise HTTPException(status_code=404)
        if digest != hashlib.sha256(content).hexdigest():
            raise HTTPException(status_code=404)
        return Response(
            content=content,
            media_type=media_type,
            headers={
                "Cache-Control": _STATIC_CACHE,
                "X-Content-Type-Options": "nosniff",
            },
        )

    app.mount(
        "/assets/homepage",
        StaticFiles(directory=package_root / "browser_static/homepage"),
    )

    def current_registry() -> dict[str, Any]:
        if not registry_file.exists() and not registry_file.is_symlink():
            return _empty_registry()
        try:
            return load_registry(registry_file)
        except RegistryError as error:
            raise HTTPException(
                status_code=503, detail="report registry unavailable"
            ) from error

    def retained_header(current_page: str, *, report_library: bool = True) -> str:
        return render_site_header(
            home_href="/",
            tasks_href="/tasks",
            ledger_href="/benchmarks" if report_library else None,
            docs_href="/docs",
            current_page=current_page,
            notice_primary="RETAINED REPORT DATA · no live execution",
            notice_secondary="LOCAL READ-ONLY BROWSER / NO NEW OBSERVATIONS",
            trusted_local_routes=True,
        )

    def site_chrome(
        current_page: str, *, report_library: bool = True
    ) -> dict[str, Any]:
        # The report library is hidden exactly while a study is featured.
        nav = (
            []
            if report_library
            else [("studies", "Studies", "/studies", "Every study, newest first")]
        )
        nav.append(("tasks", "Tasks", "/tasks", "The coding tasks agents are run on"))
        if report_library:
            nav.append(
                ("benchmarks", "Benchmarks", "/benchmarks", "Reports from single runs")
            )
        nav.append(("docs", "Docs", "/docs", "How the benchmark works"))
        if not report_library:
            nav.append(
                ("changelog", "Changelog", "/changelog", "What changed in each version")
            )
        nav.append(("about", "About", "/about", "Who runs this, and how to reach him"))
        return {
            "home_href": "/",
            "nav": [
                {
                    "key": key,
                    "label": label,
                    "href": href,
                    "tip": tip,
                    "current": key == current_page,
                }
                for key, label, href, tip in nav
            ],
            "footer_nav": [
                {"label": "Tasks", "href": "/tasks"},
                {"label": "Docs", "href": "/docs"},
                {"label": "About", "href": "/about"},
            ],
        }

    def base_context(
        request: Request, registry: Mapping[str, Any], *, current_page: str
    ) -> dict[str, Any]:
        reports, tasks = _links(registry)
        reports_by_id = {report["report_id"]: report for report in reports}
        task_by_id = {task["task_id"]: task for task in tasks}
        repository_groups: dict[str, list[dict[str, Any]]] = {}
        # The validated registry is ordered by report ID, not insertion time.
        # Use descending stable IDs for versions, never observed scores.
        for item in reversed(registry["reports"]):
            report = reports_by_id.get(item["report_id"])
            if report is not None and report["benchmark_kind"] == REPOSITORY:
                repository_groups.setdefault(report["task_id"], []).append(report)
        for versions in repository_groups.values():
            for report in versions:
                summary = report.get("repository_summary")
                report["stage_rows"] = (
                    [
                        _repository_stage_row(summary, stage)
                        for stage in summary["stages"]
                    ]
                    if summary is not None
                    else []
                )
                report["lifecycle_label"] = (
                    "Lifecycle complete"
                    if summary is not None and summary["lifecycle_complete"]
                    else "Lifecycle incomplete"
                    if summary is not None
                    else "Lifecycle unavailable"
                )
        microbenchmark_rows = [
            _microbenchmark_row(report)
            for report in reports
            if report["benchmark_kind"] == MICROBENCHMARK
        ]
        # While a study is featured, the pages its homepage links to (Tasks,
        # Docs) stop pointing at retained runs; /archive and /benchmarks keep them.
        hide_runs = (
            current_page in {"tasks", "docs", "about"}
            and (registry_file.parent / STUDY_FILENAME).exists()
        )
        return {
            "request": request,
            "chrome": site_chrome(current_page, report_library=not hide_runs),
            "hide_runs": hide_runs,
            "style_href": style_href,
            "reports": reports,
            "tasks": tasks,
            "repository_groups": [
                {"task_id": task_id, "versions": versions}
                for task_id, versions in sorted(repository_groups.items())
            ],
            "microbenchmark_rows": microbenchmark_rows,
            "microbenchmark_chart": _render_microbenchmark_chart(microbenchmark_rows),
            "current_tasks": [
                task_by_id[task_id]
                for task_id, _, _ in CURRENT_TASKS
                if task_id in task_by_id
            ],
            "report_sections": [
                {
                    "id": section_id,
                    "title": title,
                    "items": [
                        item for item in reports if item["benchmark_kind"] == kind
                    ],
                }
                for kind, section_id, title in (
                    (REPOSITORY, "repository-benchmarks", "Repository benchmarks"),
                    (MICROBENCHMARK, "microbenchmarks", "Microbenchmarks"),
                    (UNCLASSIFIED, "unclassified-benchmarks", "Unclassified reports"),
                )
            ],
        }

    @app.get("/healthz", name="healthz")
    def healthz() -> dict[str, object]:
        registry = current_registry()
        return {
            "status": "ok",
            "reports": len(registry["reports"]),
            "tasks": len(registry["tasks"]),
        }

    def read_public_doc(filename: str) -> str:
        root = _PUBLIC_DOCS_ROOT
        path = root / filename
        # Resolve only after rejecting symlinks. Never discover arbitrary docs paths.
        if (
            root.parent.is_symlink()
            or root.is_symlink()
            or path.is_symlink()
            or path.resolve().parent != root.resolve()
        ):
            raise HTTPException(status_code=404, detail="documentation unavailable")
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            raise HTTPException(
                status_code=404, detail="documentation unavailable"
            ) from None

    @app.get("/docs", response_class=HTMLResponse, name="public_docs_index")
    @app.get("/docs/{page}", response_class=HTMLResponse, name="public_docs")
    def public_docs(request: Request, page: str = "index") -> Any:
        from markupsafe import Markup

        if page not in _PUBLIC_DOCS:
            raise HTTPException(status_code=404, detail="documentation not found")
        filename, title = _PUBLIC_DOCS[page]
        body = read_public_doc(filename)
        context = base_context(request, current_registry(), current_page="docs")
        context.update(
            title=title,
            lede="How to read design ratings, automatic checks and overall scores."
            if page == "scoring"
            else "How CodeQualityBench works.",
            body_html=Markup(_render_public_doc(body)),
            current_doc=page,
        )
        return templates.TemplateResponse(
            request=request, name="browser_docs.html", context=context
        )

    # Digest-bound input projections: the accounting pointers of a saved input
    # never change, so each input is read and hashed once per process.
    accounting_inputs: dict[str, dict[str, Any]] = {}

    def accounting_input(record: Mapping[str, Any]) -> dict[str, Any] | None:
        digests = set((record.get("input_digests") or {}).values())
        for dependency in record.get("dependencies", []):
            digest = dependency["digest"]
            if not dependency["href"].endswith(".json") or digest not in digests:
                continue
            if digest in accounting_inputs:
                return accounting_inputs[digest]
            path = _resolve_registered_path(
                registry_file, dependency["path"], roots, suffix=".json"
            )
            try:
                raw = path.read_bytes() if path is not None else b""
                document = json.loads(raw) if raw else None
            except (OSError, ValueError, UnicodeDecodeError):
                document = None
            if (
                not isinstance(document, Mapping)
                or "sha256:" + hashlib.sha256(raw).hexdigest() != digest
            ):
                return None  # Unreadable or changed: retry on the next request.
            manifest, outcome = document.get("manifest"), document.get("outcome")
            accounting_inputs[digest] = {
                "manifest": {
                    "evidence_links": manifest.get("evidence_links")
                    if isinstance(manifest, Mapping)
                    else None
                },
                "outcome": {
                    "stages": [
                        {key: stage.get(key) for key in ("stage_id", "stage_attempts")}
                        for stage in outcome.get("stages") or []
                        if isinstance(stage, Mapping)
                    ]
                    if isinstance(outcome, Mapping)
                    and isinstance(outcome.get("stages"), list)
                    else None
                },
            }
            return accounting_inputs[digest]
        return None

    def agent_cost(record: Mapping[str, Any]) -> Mapping[str, Any]:
        document = accounting_input(record)
        if document is None:
            return {"usd": None, "reason": "Saved report input unavailable"}
        return retained_agent_cost(
            document, run_id=record.get("run_id"), allowed_roots=roots
        )

    def recency(record: Mapping[str, Any]) -> float:
        return report_recency(registry_file, record, roots)

    def leaderboard(request: Request) -> Any:
        registry = current_registry()
        context = base_context(request, registry, current_page="home")
        chart = results_chart(
            [
                {
                    **report,
                    "report_href": f"/reports/{_route_id(report['report_id'])}/report.html",
                    "report_recency": recency(report),
                }
                for report in registry["reports"]
            ],
            agent_cost,
        )
        context["chart"] = chart
        context["chrome"] = site_chrome("home")
        return templates.TemplateResponse(
            request=request,
            name="homepage.html",
            context=context,
        )

    @app.get("/leaderboard.html", response_class=HTMLResponse)
    @app.get("/leaderboard", response_class=HTMLResponse)
    @app.get("/archive", response_class=HTMLResponse, name="archive")
    def archive(request: Request) -> Any:
        return leaderboard(request)

    @app.get("/", response_class=HTMLResponse, name="browser_home")
    def home(request: Request) -> Any:
        # A featured study replaces the leaderboard on the homepage and links
        # to neither it nor the report library; both stay served for internal use.
        try:
            study = load_study(registry_file.parent / STUDY_FILENAME)
        except StudyError as error:
            raise HTTPException(
                status_code=500, detail=f"featured study cannot be shown: {error}"
            ) from error
        if study is None:
            return leaderboard(request)
        context = base_context(request, current_registry(), current_page="home")
        context["study"] = study
        context["adjusted"] = adjusted_scores(registry_file.parent, study)
        context["slides"] = [
            {"study": part, "number": len(study["earlier"]) + 1 - i, "board": board}
            for i, part in enumerate([study, *study["earlier"]])
            if (
                board := context["adjusted"]
                if i == 0
                else adjusted_scores(registry_file.parent, part)
            )
        ]
        context["chrome"] = site_chrome("home", report_library=False)
        context["navigation_reports"] = False
        context["navigation_label"] = "Task and documentation links"
        context["glance"] = glance_items(
            study["highlights"], lead=study["scoreboard"] is None
        )
        context["found"] = found_view(study)
        context["sections"] = [section_view(section) for section in study["sections"]]
        return templates.TemplateResponse(
            request=request,
            name="homepage_study.html",
            context=context,
        )

    @app.get("/about", response_class=HTMLResponse, name="about")
    def about(request: Request) -> Any:
        context = base_context(request, current_registry(), current_page="about")
        context.update(
            title="About",
            lede="Who makes CodeQualityBench, and how to reach him.",
        )
        return templates.TemplateResponse(
            request=request, name="browser_about.html", context=context
        )

    @app.get("/changelog", response_class=HTMLResponse, name="changelog")
    @app.get("/changelog/{slug}", response_class=HTMLResponse, name="version_history")
    def changelog(request: Request, slug: str = "") -> Any:
        from markupsafe import Markup

        entries = {}
        # Each version opens with the motivation and scoring rule shown on the index.
        for section in read_public_doc("history.md").split("\n## ")[1:]:
            heading, why, scoring, detail = section.strip().split("\n\n", 3)
            version, name = heading.split(": ", 1)
            key = version.replace(".", "-")
            entries[key] = {
                "version": version,
                "name": name,
                "why": why,
                "scoring": scoring.removeprefix("**Scoring:** "),
                "detail": detail,
            }
        if slug and slug not in entries:
            raise HTTPException(status_code=404, detail="unknown benchmark version")
        context = base_context(request, current_registry(), current_page="changelog")
        context.update(
            chrome=site_chrome("changelog", report_library=False),
            title="Changelog",
            lede="Why each study changed, how we scored it and what we learned.",
            numbers=study_numbers(),
            entries=entries,
            selected=slug,
        )
        if slug:
            entry = entries[slug]
            context.update(
                title=f"{entry['version']} · {entry['name']}",
                lede=entry["why"],
                tasks=study_tasks.TASKS.get(entry["version"], {}),
                body_html=Markup(_render_public_doc(entry["detail"])),
            )
        return templates.TemplateResponse(
            request=request, name="browser_changelog.html", context=context
        )

    @app.get("/studies", response_class=HTMLResponse, name="studies")
    def studies(request: Request) -> Any:
        try:
            study = load_study(registry_file.parent / STUDY_FILENAME)
        except StudyError as error:
            raise HTTPException(
                status_code=500, detail=f"featured study cannot be shown: {error}"
            ) from error
        if study is None:
            raise HTTPException(status_code=404, detail="no study is featured")
        context = base_context(request, current_registry(), current_page="studies")
        context["chrome"] = site_chrome("studies", report_library=False)
        context.update(
            title="Studies",
            lede="Every study so far, newest first. Each study shows the tasks, the setups compared and how often they ran.",
            studies=[
                {
                    "study": listed,
                    "number": number,
                    "adjusted": adjusted_scores(registry_file.parent, listed),
                }
                for number, listed in reversed(list(enumerate(numbered(study), 1)))
            ],
        )
        return templates.TemplateResponse(
            request=request, name="browser_studies.html", context=context
        )

    def numbered(study: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        # Oldest first, so a study keeps its address when a newer one is added.
        return [*reversed(study["earlier"]), study]

    def numbered_study(number: str) -> Mapping[str, Any]:
        try:
            study = load_study(registry_file.parent / STUDY_FILENAME)
        except StudyError as error:
            raise HTTPException(
                status_code=500, detail=f"featured study cannot be shown: {error}"
            ) from error
        studies = numbered(study) if study is not None else []
        if not number.isascii() or not number.isdigit():
            raise HTTPException(status_code=404, detail="study not found")
        if not 1 <= int(number) <= len(studies):
            raise HTTPException(status_code=404, detail="study not found")
        return studies[int(number) - 1]

    @app.get("/studies/{number}", response_class=HTMLResponse, name="study")
    def study_results(request: Request, number: str) -> Any:
        shown = numbered_study(number)
        context = base_context(request, current_registry(), current_page="studies")
        context["chrome"] = site_chrome("studies", report_library=False)
        context["shown"] = {
            "study": shown,
            "adjusted": adjusted_scores(registry_file.parent, shown),
            "number": int(number),
            "found": found_view(shown),
            "sections": [section_view(section) for section in shown["sections"]],
        }
        return templates.TemplateResponse(
            request=request, name="study.html", context=context
        )

    def study_runs_context(request: Request, number: str) -> dict[str, Any]:
        shown = numbered_study(number)
        if shown["runs"] is None:
            raise HTTPException(status_code=404, detail="study has no run pages")
        context = base_context(request, current_registry(), current_page="studies")
        context["chrome"] = site_chrome("studies", report_library=False)
        context.update(
            study_number=int(number),
            study_name=shown["name"] or shown["title"],
            study_version=shown["version"],
            runs_slug=shown["runs"]["slug"],
        )
        return context

    def exported(load: Any, *args: str) -> Any:
        try:
            return load(registry_file.parent, *args)
        except LookupError:
            raise HTTPException(status_code=404, detail="run not found") from None
        except RunsError as error:
            raise HTTPException(status_code=500, detail=str(error)) from error

    # Registered before /studies/{number}/{page}, which would otherwise take "runs".
    @app.get("/studies/{number}/runs", response_class=HTMLResponse, name="study_runs")
    def study_runs(request: Request, number: str) -> Any:
        context = study_runs_context(request, number)
        index = exported(load_index, context["runs_slug"])
        runs = index["runs"]
        tasks: dict[str, list[Any]] = {}
        for run in runs:
            tasks.setdefault(run["task"], []).append(run)
        context.update(
            title=f"Every run of {context['study_name']}",
            lede="The code each run wrote and how it scored, so the study's numbers can be checked.",
            tasks=tasks,
            run_count=len(runs),
            study_note=index.get("note"),
            scored=any(run["overall"] is not None for run in runs),
        )
        return templates.TemplateResponse(
            request=request, name="browser_study_runs.html", context=context
        )

    @app.get(
        "/studies/{number}/runs/{run_id}",
        response_class=HTMLResponse,
        name="study_run",
    )
    def study_run(request: Request, number: str, run_id: str) -> Any:
        context = study_runs_context(request, number)
        slug = context["runs_slug"]
        run = exported(load_run, slug, run_id)
        for stage in run["stages"]:
            stage["files"] = diff_files(stage["diff"])
        context.update(
            title=f"{run['task']} · {run['setup']} · run {run['repeat']}",
            lede="What this run changed at each stage and how it scored.",
            run=run,
            study_note=exported(load_index, slug).get("note"),
        )
        return templates.TemplateResponse(
            request=request, name="browser_study_run.html", context=context
        )

    # Downloads of what the run page shows, for readers who want to check it
    # with their own tools. Raw run folders are never served: they hold the
    # hidden tests, the reference solution and the reviewer's notes.
    @app.get("/studies/{number}/runs/{run_id}/run.json", name="study_run_data")
    def study_run_data(request: Request, number: str, run_id: str) -> Any:
        slug = study_runs_context(request, number)["runs_slug"]
        run = exported(load_run, slug, run_id)
        return Response(
            json.dumps(run, indent=1, ensure_ascii=False),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{run_id}.json"'},
        )

    @app.get(
        "/studies/{number}/runs/{run_id}/stage-{stage}.patch", name="study_run_patch"
    )
    def study_run_patch(request: Request, number: str, run_id: str, stage: str) -> Any:
        slug = study_runs_context(request, number)["runs_slug"]
        run = exported(load_run, slug, run_id)
        for item in run["stages"]:
            if str(item["number"]) == stage:
                return Response(
                    item["diff"],
                    media_type="text/x-diff; charset=utf-8",
                    headers={
                        "Content-Disposition": (
                            f'attachment; filename="{run_id}-stage-{stage}.patch"'
                        )
                    },
                )
        raise HTTPException(status_code=404, detail="stage not found")

    @app.get("/studies/{number}/{page}", response_class=HTMLResponse, name="study_page")
    def study_page(request: Request, number: str, page: str) -> Any:
        from markupsafe import Markup

        # A study's longer write-ups: private Markdown the operator keeps in
        # studies/ beside the registry, served only under the study naming it.
        root = registry_file.parent / STUDY_PAGES_DIRNAME
        path = root / f"{page}.md"
        if (
            page not in study_pages(numbered_study(number))
            or root.is_symlink()
            or path.is_symlink()
        ):
            raise HTTPException(status_code=404, detail="study page not found")
        try:
            body = path.read_text(encoding="utf-8")
        except OSError:
            raise HTTPException(
                status_code=404, detail="study page not found"
            ) from None
        # The shared renderer demotes "# title" to h3, so drop it from the body.
        heading = re.match(r"# (.+)\n", body)
        context = base_context(request, current_registry(), current_page="studies")
        context["chrome"] = site_chrome("studies", report_library=False)
        context.update(
            title=heading[1].strip() if heading else "Study details",
            lede="A longer write-up of one study. One run per arm; read it as examples, not measurements.",
            study_number=int(number),
            body_html=Markup(
                _render_public_doc(body[heading.end() :] if heading else body)
            ),
        )
        return templates.TemplateResponse(
            request=request, name="browser_study_page.html", context=context
        )

    @app.get("/benchmark", response_class=HTMLResponse, name="benchmark_alias")
    @app.get("/benchmarks", response_class=HTMLResponse, name="benchmarks")
    def benchmarks(request: Request) -> Any:
        registry = current_registry()
        return templates.TemplateResponse(
            request=request,
            name="browser_ledger.html",
            context=base_context(request, registry, current_page="benchmarks"),
        )

    @app.get("/ledger.html", name="ledger_legacy")
    def legacy_ledger() -> RedirectResponse:
        return RedirectResponse(url="/benchmarks", status_code=307)

    def study_numbers() -> dict[str, int]:
        study = load_study(registry_file.parent / STUDY_FILENAME)
        return (
            {s["version"]: i for i, s in enumerate(numbered(study), 1)} if study else {}
        )

    @app.get("/tasks", response_class=HTMLResponse, name="tasks")
    def tasks(request: Request) -> Any:
        registry = current_registry()
        context = base_context(request, registry, current_page="tasks")
        numbers = study_numbers()
        context["study_groups"] = [
            (
                version,
                numbers[version],
                [
                    study_tasks.brief(name, key)
                    for name, key in study_tasks.TASKS[version].items()
                ],
            )
            for version in ("v0.7", "v0.6", "v0.5")
            if version in numbers
        ]
        stage_info = {}
        for item in context["current_tasks"]:
            latest = task_stage_views.latest_version(item["task_id"])
            stage_info[item["task_id"]] = {
                "stages": task_stage_views.stage_count(item["task_id"]),
                "latest": None
                if latest == item["task_id"]
                else {
                    "task_id": latest,
                    "href": f"/tasks/{_route_id(latest)}",
                    "stages": task_stage_views.stage_count(latest),
                },
            }
        context["stage_info"] = stage_info
        context["repository_summaries"] = _REPOSITORY_SUMMARIES
        return templates.TemplateResponse(
            request=request, name="browser_tasks.html", context=context
        )

    @app.get("/tasks/{task_id}", response_class=HTMLResponse, name="task")
    def task(request: Request, task_id: str) -> Any:
        registry = current_registry()
        _, tasks = _links(registry)
        task_record = next((item for item in tasks if item["task_id"] == task_id), None)
        if task_record is None and (
            brief := study_tasks.detail(task_id, registry_file.parent)
        ):
            if brief["study_version"] == "v0.7" and "v0.7" not in study_numbers():
                raise HTTPException(status_code=404, detail="task not found")
            task_record = {"catalog_task": brief}
        if task_record is None and task_stage_views.stage_count(task_id) is not None:
            # Every lifecycle version has a page, not only the leaderboard's.
            task_record = {"catalog_task": _current_lifecycle_task(task_id)}
        if task_record is None:
            raise HTTPException(status_code=404, detail="task not found")
        if task_record.get("catalog_task") is not None:
            task_value = task_record["catalog_task"]
        else:
            task_path = _resolve_registered_path(
                registry_file, task_record["task_path"], roots, suffix=".json"
            )
            if task_path is None:
                raise HTTPException(status_code=404, detail="task unavailable")
            if (
                task_record.get("task_digest") is not None
                and "sha256:" + hashlib.sha256(task_path.read_bytes()).hexdigest()
                != task_record["task_digest"]
            ):
                raise HTTPException(status_code=409, detail="registered task changed")
            try:
                envelope = load_task_envelope_json(task_path)
            except (OSError, ReportInputError, TypeError, ValueError):
                raise HTTPException(
                    status_code=404, detail="task unavailable"
                ) from None
            task_value = envelope.get("task")
        if not isinstance(task_value, Mapping):
            raise HTTPException(status_code=404, detail="task unavailable")
        if task_value.get("task_id") != task_id:
            raise HTTPException(
                status_code=409, detail="registered task identity changed"
            )
        catalog_task = catalog_tasks().get(task_id)
        if catalog_task is not None:
            task_value = {**catalog_task, **dict(task_value)}
        reports = [
            report for report in _links(registry)[0] if report["task_id"] == task_id
        ]
        from markupsafe import Markup

        view = dict(task_value)
        if "repository" not in view:
            for report in reports:
                summary = report.get("repository_summary")
                if isinstance(summary, Mapping) and summary.get("repository"):
                    view["repository"] = summary["repository"]
                    break
        try:
            view.update(_repository_context(view))
        except TaskInputError:
            pass
        # Operator view: the draft's own stages, sealed ones included.
        operator_stages = task_stage_views.stage_views(task_id)
        if operator_stages is not None:
            view["stages"] = operator_stages
            view["summary"] = task_stage_views.overview(task_id) or view.get("summary")
            view["limitations"] = [
                (
                    "Later stages are sealed: the agent sees each one only after "
                    "the stage before it is saved. Every stage is published "
                    "here in full so readers can see exactly what was asked."
                ),
                "Hidden tests and reference solutions are not published.",
            ]
        for field in (
            "summary",
            "goal",
            "prompt",
            "contract",
            "examples",
        ):
            value = view.get(
                field, view.get("visible_prompt") if field == "prompt" else None
            )
            if isinstance(value, str):
                view[f"{field}_html"] = Markup(_render_markdown(value))
        sources = view.get("source_files", view.get("starter_code"))
        normalized_stages = _normalized_stages(view)
        view["source_count_label"] = _count_display(sources, "file")
        view["source_supplied"] = sources is not None
        view["stage_count_label"] = _count_display(normalized_stages, "stage")
        view["stages_supplied"] = isinstance(view.get("stages"), list) or bool(
            normalized_stages
        )
        view["source_files"] = [
            {
                **source,
                "content_html": Markup(
                    _highlight_code(source["content"], source["language"])
                ),
            }
            for source in sources or []
            if isinstance(source, Mapping)
        ]
        view["stages"] = [
            {
                **stage,
                **{
                    f"{field}_html": Markup(_render_markdown(stage[field]))
                    for field in ("summary", "prompt")
                    if isinstance(stage.get(field), str)
                },
            }
            for stage in normalized_stages
        ]
        context = base_context(request, registry, current_page="tasks")
        if view.get("study_version"):
            context["study_number"] = study_numbers().get(view["study_version"])
        context.update(
            {
                "task": view,
                "task_reports": reports,
                "operator_stages": operator_stages is not None,
            }
        )
        return templates.TemplateResponse(
            request=request, name="browser_task.html", context=context
        )

    @app.get("/reports/{report_id}/report.html", name="report")
    def report(request: Request, report_id: str) -> Response:
        registry = current_registry()
        record = next(
            (item for item in registry["reports"] if item["report_id"] == report_id),
            None,
        )
        if record is None:
            raise HTTPException(status_code=404, detail="report not found")
        path = _resolve_registered_path(
            registry_file, record["report_path"], roots, suffix=".html"
        )
        if path is None:
            raise HTTPException(status_code=404, detail="report unavailable")
        try:
            content = path.read_bytes()
        except OSError:
            raise HTTPException(status_code=404, detail="report unavailable") from None
        digest = "sha256:" + hashlib.sha256(content).hexdigest()
        if digest != record["report_digest"]:
            raise HTTPException(status_code=409, detail="registered report changed")
        raw_href = f"/reports/{_route_id(report_id)}/report.html?raw=1"
        if request.query_params.get("raw") == "1":
            return Response(content=content, media_type="text/html")

        # List deduplication must not make a retained report URL unreadable.
        reports, _ = _links({**registry, "reports": [record]})
        view = reports[0]
        header = retained_header("benchmarks")
        session_href = None
        if _local_session_bundle(session_root, report_id, roots) is not None:
            session_href = (
                f"{session_base or ''}/sessions/{_route_id(report_id)}/"
                f"{SESSION_ARCHIVE_NAME}"
            )
        return Response(
            content=_compose_report_html(
                content,
                header=header,
                task_href=view.get("task_href"),
                raw_href=raw_href,
                session_href=session_href,
            ),
            media_type="text/html",
        )

    @app.get("/sessions/{report_id}/{name}", name="session_bundle")
    def session_bundle(report_id: str, name: str) -> Response:
        if name not in {SESSION_ARCHIVE_NAME, SESSION_INDEX_NAME}:
            raise HTTPException(status_code=404, detail="session file not found")
        registry = current_registry()
        if not any(item["report_id"] == report_id for item in registry["reports"]):
            raise HTTPException(status_code=404, detail="report not found")
        bundle = _local_session_bundle(session_root, report_id, roots)
        if bundle is None:
            raise HTTPException(status_code=404, detail="session data unavailable")
        archive_path, index = bundle
        headers = {"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"}
        if name == SESSION_INDEX_NAME:
            return Response(
                content=json.dumps(index, sort_keys=True, indent=2) + "\n",
                media_type="application/json",
                headers=headers,
            )
        try:
            content = archive_path.read_bytes()
        except OSError:
            raise HTTPException(
                status_code=404, detail="session data unavailable"
            ) from None
        if hashlib.sha256(content).hexdigest() != index["archive"]["sha256"]:
            raise HTTPException(status_code=409, detail="session bundle changed")
        headers["Content-Disposition"] = (
            f'attachment; filename="{report_id}-{SESSION_ARCHIVE_NAME}"'
        )
        return Response(content=content, media_type="application/gzip", headers=headers)

    @app.get("/reports/{report_id}", name="report_short")
    def report_short(report_id: str) -> RedirectResponse:
        registry = current_registry()
        if not any(item["report_id"] == report_id for item in registry["reports"]):
            raise HTTPException(status_code=404, detail="report not found")
        return RedirectResponse(
            url=f"/reports/{_route_id(report_id)}/report.html", status_code=307
        )

    @app.get("/reports/{report_id}/{dependency_path:path}", name="report_dependency")
    def report_dependency(report_id: str, dependency_path: str) -> Response:
        registry = current_registry()
        record = next(
            (item for item in registry["reports"] if item["report_id"] == report_id),
            None,
        )
        if record is None:
            raise HTTPException(status_code=404, detail="report not found")
        dependency = next(
            (
                item
                for item in record.get("dependencies", [])
                if item["href"] == dependency_path
            ),
            None,
        )
        if dependency is None:
            raise HTTPException(status_code=404, detail="report dependency not found")
        path = _resolve_registered_path(
            registry_file, dependency["path"], roots, suffix=None
        )
        if path is None:
            raise HTTPException(status_code=404, detail="report dependency unavailable")
        try:
            content = path.read_bytes()
        except OSError:
            raise HTTPException(
                status_code=404, detail="report dependency unavailable"
            ) from None
        digest = "sha256:" + hashlib.sha256(content).hexdigest()
        if digest != dependency["digest"]:
            raise HTTPException(
                status_code=409, detail="registered report dependency changed"
            )
        media_type = {
            ".json": "application/json",
            ".go": "text/plain",
            ".py": "text/plain",
            ".ts": "text/plain",
        }.get(path.suffix.lower(), "application/octet-stream")
        return Response(content=content, media_type=media_type)

    return app


__all__ = [
    "REGISTRY_SCHEMA",
    "RegistryError",
    "create_app",
    "load_registry",
    "register_report",
    "register_task",
]
