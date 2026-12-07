"""Sanitized per-run session bundles: export, private R2 upload, local lookup.

A session bundle is the downloadable record of one registered lifecycle run:
agent trajectories, the submitted diff, grading logs and result/score JSON.
Only an explicit allowlist of retained files is read. Broker-private state,
controller homes, task tests, reservations and environment dumps are never
opened. Bundle text is redacted for local paths and refused on any
secret-shaped value.
"""

from __future__ import annotations

import difflib
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from codequalitybench.observability.security import scan_candidate_bytes

BUNDLE_SCHEMA = "ffb-session-bundle-v1"
CATALOG_SCHEMA = "ffb-session-catalog-v1"
ARCHIVE_NAME = "session.tar.gz"
INDEX_NAME = "index.json"
CATALOG_KEY = "catalog.json"
DEFAULT_BUCKET = "ffb-sessions"
ARCHIVE_CONTENT_TYPE = "application/gzip"
INDEX_CONTENT_TYPE = "application/json"

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_MAX_FILE_BYTES = 64 * 1024 * 1024
_MAX_SUBMISSION_BYTES = 256 * 1024 * 1024
_MAX_INDEX_BYTES = 1_000_000

# Allowlisted retained files, relative to their owning directory, with their
# bundle-relative destination. Nothing else under a run is read.
_RUN_FILES = (("lifecycle.json", "lifecycle.json"),)
_STAGE_FILES = (
    ("result.json", "result.json"),
    ("correctness.json", "correctness.json"),
    ("grading/grading.json", "grading/grading.json"),
    ("grading/behavioral.log", "grading/behavioral.log"),
    ("grading/regression.log", "grading/regression.log"),
    ("evidence/task/instruction.md", "task/instruction.md"),
)
_JOB_FILES = ("result.json", "job.log")
_TRIAL_FILES = (
    "result.json",
    "trial.log",
    "agent/trajectory.json",
    "agent/controller-summary.json",
    "agent/trajectory-losslessness.json",
)
# The harness's own transcript: a trial has exactly one. When none is retained
# the first is reported absent.
_NATIVE_TRANSCRIPTS = (
    "agent/mini-swe-agent.trajectory.json",
    "agent/claude-code.stream.jsonl",
)
_REPORT_FIELDS = (
    "report_id",
    "task_id",
    "task_title",
    "title",
    "model",
    "effort",
    "benchmark_kind",
    "repository_summary",
    "score_summary",
)
# Defense in depth: an allowlist entry must never resolve into private state.
_FORBIDDEN_PARTS = frozenset({"broker-private", "controller-home", "tests"})
_FORBIDDEN_NAME_RE = re.compile(
    r"(credential|auth|reservation|secret|token|capability|\.env\b|environ|"
    r"cookie|password|\.pem\b|\.key\b)",
    re.IGNORECASE,
)
_DIFF_EXCLUDED_PARTS = frozenset({".git", "__pycache__", ".pytest_cache"})
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai-style-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,})"),
    ),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("modal-token", re.compile(r"\b(?:ak|as)-[A-Za-z0-9]{20,}")),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        ),
    ),
    ("bearer-token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*")),
    (
        "credential-assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
            r"client[_-]?secret|password)\b[\"']?\s*[:=]\s*[\"']?"
            r"(?=[A-Za-z0-9/+_-]*[0-9])(?=[A-Za-z0-9/+_-]*[A-Za-z])[A-Za-z0-9/+_-]{24,}"
        ),
    ),
)
_HOME_PATH_RE = re.compile(r"/(?:home|Users)/[^/\s\"'\\]+")


class SessionBundleError(ValueError):
    """A session bundle cannot be built, read, or uploaded safely."""


@dataclass(frozen=True)
class BundleFile:
    path: str
    data: bytes
    source: str | None
    redactions: int


@dataclass(frozen=True)
class ExportReceipt:
    status: str
    bundle_dir: Path
    index: dict[str, Any]


def _safe_report_id(value: object) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise SessionBundleError("report_id is not a safe identifier")
    return value


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _check_source(relative: PurePosixPath) -> None:
    for part in relative.parts:
        if part in _FORBIDDEN_PARTS or _FORBIDDEN_NAME_RE.search(part):
            raise SessionBundleError(
                f"allowlisted path reaches private state: {relative}"
            )


def _read_regular(root: Path, relative: str) -> bytes | None:
    """Read one allowlisted file without following symlinks; None if absent."""

    rel = PurePosixPath(relative)
    _check_source(rel)
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise SessionBundleError(f"retained path is a symlink: {relative}")
    if not current.exists():
        return None
    if not current.is_file():
        raise SessionBundleError(f"retained path is not a regular file: {relative}")
    if current.stat().st_size > _MAX_FILE_BYTES:
        raise SessionBundleError(f"retained file exceeds the bundle limit: {relative}")
    return current.read_bytes()


def _redact(text: str, run_dir: Path) -> tuple[str, int]:
    count = 0
    for prefix, label in (
        (str(run_dir.resolve()), "<run>"),
        (str(run_dir), "<run>"),
        (str(Path.home()), "~"),
    ):
        if prefix and prefix in text:
            count += text.count(prefix)
            text = text.replace(prefix, label)
    text, home = _HOME_PATH_RE.subn("~", text)
    return text, count + home


def scan_for_secrets(path: str, text: str) -> None:
    """Refuse text containing secret-shaped values; never echo the value.

    The shared distribution rules apply first. Their generic ``assigned-secret``
    rule is replaced here by the stricter ``credential-assignment`` rule, because
    agent-written code routinely contains identifiers such as
    ``password = parsed.password`` that are not credentials.
    """

    shared = sorted(
        finding.rule_id
        for finding in scan_candidate_bytes(path, text.encode("utf-8"))
        if finding.rule_id != "assigned-secret"
    )
    if shared:
        raise SessionBundleError(
            f"secret-shaped value ({shared[0]}) in {path}; bundle refused"
        )
    for rule, pattern in _SECRET_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            line = text.count("\n", 0, match.start()) + 1
            raise SessionBundleError(
                f"secret-shaped value ({rule}) in {path} line {line}; bundle refused"
            )


def _text_file(
    bundle_path: str, data: bytes, *, source: str | None, run_dir: Path
) -> BundleFile:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SessionBundleError(
            f"bundle file is not UTF-8 text: {bundle_path}"
        ) from error
    text, redactions = _redact(text, run_dir)
    scan_for_secrets(bundle_path, text)
    return BundleFile(bundle_path, text.encode("utf-8"), source, redactions)


def _tree_texts(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in _DIFF_EXCLUDED_PARTS
            and not (Path(dirpath) / name).is_symlink()
        )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if name.endswith(".pyc") or path.is_symlink() or not path.is_file():
                continue
            files[path.relative_to(root).as_posix()] = path.read_bytes()
    return files


def _submission_texts(archive: bytes) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts or not name.parts:
                raise SessionBundleError("submission archive has an unsafe member path")
            parts = name.parts[1:] if name.parts[0] == "repository" else name.parts
            if not parts or any(part in _DIFF_EXCLUDED_PARTS for part in parts):
                continue
            if parts[-1].endswith(".pyc"):
                continue
            total += member.size
            if total > _MAX_SUBMISSION_BYTES:
                raise SessionBundleError("submission archive exceeds the diff limit")
            handle = tar.extractfile(member)
            if handle is not None:
                files["/".join(parts)] = handle.read()
    return files


def submission_diff(before: Mapping[str, bytes], after: Mapping[str, bytes]) -> str:
    """Deterministic unified diff of the starter tree against the submission."""

    chunks: list[str] = []
    for name in sorted(set(before) | set(after)):
        old, new = before.get(name), after.get(name)
        if old == new:
            continue
        a_name = f"a/{name}" if old is not None else "/dev/null"
        b_name = f"b/{name}" if new is not None else "/dev/null"
        try:
            old_text = old.decode("utf-8") if old is not None else ""
            new_text = new.decode("utf-8") if new is not None else ""
        except UnicodeDecodeError:
            chunks.append(f"diff --git a/{name} b/{name}\n")
            chunks.append(f"Binary files {a_name} and {b_name} differ\n")
            continue
        chunks.append(f"diff --git a/{name} b/{name}\n")
        lines = difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=a_name,
            tofile=b_name,
        )
        for line in lines:
            chunks.append(
                line
                if line.endswith("\n")
                else line + "\n\\ No newline at end of file\n"
            )
    return "".join(chunks)


def _stage_dirs(lifecycle: Mapping[str, Any]) -> list[str]:
    stages = lifecycle.get("stages")
    if not isinstance(stages, list):
        raise SessionBundleError("lifecycle.json has no stage list")
    directories: list[str] = []
    for stage in stages:
        for attempt in stage.get("attempts", []) if isinstance(stage, dict) else []:
            directory = attempt.get("directory") if isinstance(attempt, dict) else None
            if directory is None:
                continue
            if not isinstance(directory, str) or _ID_RE.fullmatch(directory) is None:
                raise SessionBundleError("lifecycle stage directory is unsafe")
            if directory not in directories:
                directories.append(directory)
    if not directories:
        raise SessionBundleError("lifecycle.json lists no retained stage directories")
    return directories


def _child_dirs(root: Path) -> list[Path]:
    if not root.is_dir() or root.is_symlink():
        return []
    return sorted(
        child
        for child in root.iterdir()
        if child.is_dir() and not child.is_symlink() and _ID_RE.fullmatch(child.name)
    )


def collect_bundle_files(
    run_dir: Path, report: Mapping[str, Any]
) -> tuple[list[BundleFile], list[str], list[str]]:
    """Return sanitized bundle files, absent allowlist entries and stage run IDs."""

    run_dir = Path(run_dir)
    if run_dir.is_symlink() or not run_dir.is_dir():
        raise SessionBundleError(f"run directory is not a real directory: {run_dir}")
    files: list[BundleFile] = []
    absent: list[str] = []

    def add(root: Path, relative: str, destination: str, source: str) -> bytes | None:
        data = _read_regular(root, relative)
        if data is None:
            absent.append(source)
            return None
        files.append(_text_file(destination, data, source=source, run_dir=run_dir))
        return data

    lifecycle_raw = _read_regular(run_dir, "lifecycle.json")
    if lifecycle_raw is None:
        raise SessionBundleError("run directory has no lifecycle.json")
    try:
        lifecycle = json.loads(lifecycle_raw)
    except json.JSONDecodeError as error:
        raise SessionBundleError("lifecycle.json is malformed") from error
    for relative, destination in _RUN_FILES:
        add(run_dir, relative, destination, relative)

    run_ids: list[str] = []
    for stage in _stage_dirs(lifecycle):
        stage_root = run_dir / stage
        prefix = f"stages/{stage}"
        result_raw = None
        for relative, destination in _STAGE_FILES:
            data = add(
                stage_root, relative, f"{prefix}/{destination}", f"{stage}/{relative}"
            )
            if relative == "result.json":
                result_raw = data
        if result_raw is not None:
            result = json.loads(result_raw)
            if result.get("task_id") not in (None, report.get("task_id")):
                raise SessionBundleError(
                    f"{stage}/result.json task does not match the registered report"
                )
            if isinstance(result.get("run_id"), str):
                run_ids.append(result["run_id"])
        jobs_root = stage_root / "evidence" / "harbor-jobs"
        for job in _child_dirs(jobs_root):
            job_rel = f"evidence/harbor-jobs/{job.name}"
            for name in _JOB_FILES:
                add(
                    stage_root,
                    f"{job_rel}/{name}",
                    f"{prefix}/harbor/{job.name}/{name}",
                    f"{stage}/{job_rel}/{name}",
                )
            for trial in _child_dirs(job):
                trial_rel = f"{job_rel}/{trial.name}"
                retained = [
                    name
                    for name in _NATIVE_TRANSCRIPTS
                    if _read_regular(stage_root, f"{trial_rel}/{name}") is not None
                ]
                for name in (*_TRIAL_FILES, *(retained or _NATIVE_TRANSCRIPTS[:1])):
                    add(
                        stage_root,
                        f"{trial_rel}/{name}",
                        f"{prefix}/harbor/{job.name}/{trial.name}/{name}",
                        f"{stage}/{trial_rel}/{name}",
                    )
        submission = _read_regular(stage_root, "grading/submission.tar.gz")
        starter = stage_root / "evidence" / "task" / "environment" / "repository"
        if submission is None or not starter.is_dir() or starter.is_symlink():
            absent.append(f"{stage}/submission.diff")
        else:
            try:
                after = _submission_texts(submission)
            except (tarfile.TarError, OSError, EOFError) as error:
                raise SessionBundleError(
                    f"{stage} submission archive is unreadable"
                ) from error
            diff = submission_diff(_tree_texts(starter), after)
            files.append(
                _text_file(
                    f"{prefix}/submission.diff",
                    diff.encode("utf-8"),
                    source=None,
                    run_dir=run_dir,
                )
            )

    record = {field: report[field] for field in _REPORT_FIELDS if field in report}
    files.append(
        _text_file("report.json", _canonical_json(record), source=None, run_dir=run_dir)
    )
    files.sort(key=lambda item: item.path)
    paths = [item.path for item in files]
    if len(paths) != len(set(paths)):
        raise SessionBundleError("bundle paths are not unique")
    return files, sorted(absent), run_ids


def _deterministic_archive(report_id: str, files: Sequence[BundleFile]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for item in files:
            info = tarfile.TarInfo(f"{report_id}/{item.path}")
            info.size = len(item.data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(item.data))
    compressed = io.BytesIO()
    with gzip.GzipFile(
        filename="", fileobj=compressed, mode="wb", compresslevel=9, mtime=0
    ) as handle:
        handle.write(raw.getvalue())
    return compressed.getvalue()


def build_bundle(
    run_dir: Path, report: Mapping[str, Any]
) -> tuple[bytes, dict[str, Any]]:
    """Build the deterministic archive bytes and its index for one report."""

    report_id = _safe_report_id(report.get("report_id"))
    files, absent, run_ids = collect_bundle_files(run_dir, report)
    archive = _deterministic_archive(report_id, files)
    index = {
        "schema_version": BUNDLE_SCHEMA,
        "report_id": report_id,
        "task_id": report.get("task_id"),
        "model": report.get("model"),
        "effort": report.get("effort"),
        "stage_run_ids": run_ids,
        "archive": {
            "name": ARCHIVE_NAME,
            "size": len(archive),
            "sha256": _sha256(archive),
            "content_type": ARCHIVE_CONTENT_TYPE,
        },
        "files": [
            {
                "path": item.path,
                "size": len(item.data),
                "sha256": _sha256(item.data),
                "redactions": item.redactions,
                **({"source": item.source} if item.source is not None else {}),
            }
            for item in files
        ],
        "absent": absent,
        "excluded": [
            "evidence/broker-private",
            "evidence/controller-home",
            "evidence/task/tests",
            "credential, auth, reservation and environment records",
        ],
    }
    return archive, index


def _write_atomic(path: Path, data: bytes) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def export_bundle(
    run_dir: Path,
    report: Mapping[str, Any],
    output_root: Path,
    *,
    replace: bool = False,
) -> ExportReceipt:
    """Write ``<output_root>/<report_id>/{session.tar.gz,index.json}``."""

    archive, index = build_bundle(run_dir, report)
    output_root = Path(output_root)
    if output_root.is_symlink():
        raise SessionBundleError("sessions root is a symlink")
    bundle_dir = output_root / index["report_id"]
    if bundle_dir.is_symlink():
        raise SessionBundleError("bundle directory is a symlink")
    index_bytes = _canonical_json(index)
    archive_path, index_path = bundle_dir / ARCHIVE_NAME, bundle_dir / INDEX_NAME
    if index_path.is_file() and archive_path.is_file():
        if (
            index_path.read_bytes() == index_bytes
            and archive_path.read_bytes() == archive
        ):
            return ExportReceipt("unchanged", bundle_dir, index)
        if not replace:
            raise SessionBundleError(
                f"a different bundle already exists for {index['report_id']}; "
                "pass --replace to supersede it"
            )
    bundle_dir.mkdir(parents=True, exist_ok=True)
    _write_atomic(archive_path, archive)
    _write_atomic(index_path, index_bytes)
    return ExportReceipt("exported", bundle_dir, index)


def run_dir_for_report(report_html: Path, *, max_depth: int = 6) -> Path:
    """Find the run directory owning a lifecycle report (nearest lifecycle.json)."""

    current = report_html.parent
    for _ in range(max_depth):
        if (current / "lifecycle.json").is_file():
            return current
        if current.parent == current:
            break
        current = current.parent
    raise SessionBundleError(
        "no lifecycle.json above the registered report; pass --run-dir explicitly"
    )


def read_index(bundle_dir: Path, report_id: str) -> dict[str, Any] | None:
    """Return a validated local bundle index, or None when absent/invalid."""

    index_path = bundle_dir / INDEX_NAME
    if bundle_dir.is_symlink() or index_path.is_symlink() or not index_path.is_file():
        return None
    try:
        raw = index_path.read_bytes()
        if len(raw) > _MAX_INDEX_BYTES:
            return None
        index = json.loads(raw)
    except (OSError, ValueError):
        return None
    if not isinstance(index, dict) or index.get("schema_version") != BUNDLE_SCHEMA:
        return None
    archive = index.get("archive")
    if (
        index.get("report_id") != report_id
        or not isinstance(archive, dict)
        or archive.get("name") != ARCHIVE_NAME
        or not isinstance(archive.get("sha256"), str)
        or _SHA256_RE.fullmatch(archive["sha256"]) is None
    ):
        return None
    return index


# --- Private R2 upload --------------------------------------------------------

Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def _run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(args), capture_output=True, text=True, check=False)


@dataclass(frozen=True)
class UploadPlan:
    bucket: str
    report_id: str
    objects: tuple[tuple[str, Path, str, int, str], ...]  # key, file, type, size, sha

    def as_dict(self) -> dict[str, Any]:
        return {
            "bucket": self.bucket,
            "report_id": self.report_id,
            "objects": [
                {
                    "key": key,
                    "file": str(path),
                    "content_type": kind,
                    "size": size,
                    "sha256": sha,
                }
                for key, path, kind, size, sha in self.objects
            ],
            "catalog_key": CATALOG_KEY,
        }


def plan_upload(sessions_root: Path, report_id: str, *, bucket: str) -> UploadPlan:
    report_id = _safe_report_id(report_id)
    bundle_dir = Path(sessions_root) / report_id
    index = read_index(bundle_dir, report_id)
    if index is None:
        raise SessionBundleError(f"no valid exported bundle for {report_id}")
    archive_path = bundle_dir / ARCHIVE_NAME
    if archive_path.is_symlink() or not archive_path.is_file():
        raise SessionBundleError("bundle archive is missing")
    archive = archive_path.read_bytes()
    if _sha256(archive) != index["archive"]["sha256"]:
        raise SessionBundleError("bundle archive does not match its index")
    index_bytes = (bundle_dir / INDEX_NAME).read_bytes()
    return UploadPlan(
        bucket,
        report_id,
        (
            (
                f"{report_id}/{ARCHIVE_NAME}",
                archive_path,
                ARCHIVE_CONTENT_TYPE,
                len(archive),
                _sha256(archive),
            ),
            (
                f"{report_id}/{INDEX_NAME}",
                bundle_dir / INDEX_NAME,
                INDEX_CONTENT_TYPE,
                len(index_bytes),
                _sha256(index_bytes),
            ),
        ),
    )


def _wrangler(runner: Runner, *args: str) -> subprocess.CompletedProcess[str]:
    return runner(["wrangler", "r2", *args])


def _get_object(runner: Runner, bucket: str, key: str, destination: Path) -> bool:
    result = _wrangler(
        runner,
        "object",
        "get",
        f"{bucket}/{key}",
        "--file",
        str(destination),
        "--remote",
    )
    if result.returncode == 0:
        return True
    message = (result.stdout + result.stderr).lower()
    if "not found" in message or "does not exist" in message or "nosuchkey" in message:
        return False
    raise SessionBundleError(
        f"wrangler get {key} failed: {result.stderr.strip()[:300]}"
    )


def _put_object(runner: Runner, bucket: str, key: str, path: Path, kind: str) -> None:
    result = _wrangler(
        runner,
        "object",
        "put",
        f"{bucket}/{key}",
        "--file",
        str(path),
        "--content-type",
        kind,
        "--remote",
    )
    if result.returncode != 0:
        raise SessionBundleError(
            f"wrangler put {key} failed: {result.stderr.strip()[:300]}"
        )


def merge_catalog(
    catalog: Mapping[str, Any] | None, plan: UploadPlan
) -> dict[str, Any]:
    """Add or replace one report's objects in the bucket catalog."""

    if catalog is None:
        catalog = {"schema_version": CATALOG_SCHEMA, "bundles": {}}
    if catalog.get("schema_version") != CATALOG_SCHEMA or not isinstance(
        catalog.get("bundles"), dict
    ):
        raise SessionBundleError("remote session catalog has an unknown schema")
    bundles = dict(catalog["bundles"])
    bundles[plan.report_id] = {
        name: {"key": key, "content_type": kind, "size": size, "sha256": sha}
        for (key, _, kind, size, sha), name in zip(
            plan.objects, ("archive", "index"), strict=True
        )
    }
    return {"schema_version": CATALOG_SCHEMA, "bundles": dict(sorted(bundles.items()))}


def apply_upload(plan: UploadPlan, *, runner: Runner = _run) -> dict[str, Any]:
    """Upload one bundle, update the catalog, and verify the archive round trip."""

    listing = _wrangler(runner, "bucket", "list")
    if listing.returncode != 0:
        raise SessionBundleError("wrangler bucket list failed")
    if not re.search(
        rf"^name:\s+{re.escape(plan.bucket)}\s*$", listing.stdout, re.MULTILINE
    ):
        raise SessionBundleError(
            f"bucket {plan.bucket} does not exist; create it privately with "
            f"`wrangler r2 bucket create {plan.bucket}`"
        )
    with tempfile.TemporaryDirectory(prefix="ffb-sessions-") as scratch:
        scratch_dir = Path(scratch)
        catalog_path = scratch_dir / CATALOG_KEY
        catalog = None
        if _get_object(runner, plan.bucket, CATALOG_KEY, catalog_path):
            try:
                catalog = json.loads(catalog_path.read_bytes())
            except ValueError as error:
                raise SessionBundleError(
                    "remote session catalog is malformed"
                ) from error
        merged = merge_catalog(catalog, plan)
        for key, path, kind, _, _ in plan.objects:
            _put_object(runner, plan.bucket, key, path, kind)
        catalog_path.write_bytes(_canonical_json(merged))
        _put_object(runner, plan.bucket, CATALOG_KEY, catalog_path, INDEX_CONTENT_TYPE)
        key, _, _, size, sha = plan.objects[0]
        check = scratch_dir / "roundtrip"
        if not _get_object(runner, plan.bucket, key, check):
            raise SessionBundleError("uploaded archive is not readable back")
        observed = check.read_bytes()
        if _sha256(observed) != sha or len(observed) != size:
            raise SessionBundleError("uploaded archive round trip digest mismatch")
    return {"status": "uploaded", "verified": {"key": key, "size": size, "sha256": sha}}


__all__ = [
    "ARCHIVE_NAME",
    "BUNDLE_SCHEMA",
    "CATALOG_SCHEMA",
    "DEFAULT_BUCKET",
    "INDEX_NAME",
    "SessionBundleError",
    "apply_upload",
    "build_bundle",
    "export_bundle",
    "merge_catalog",
    "plan_upload",
    "read_index",
    "run_dir_for_report",
    "scan_for_secrets",
    "submission_diff",
]
