"""Archive earlier failed or unscored repository runs out of the local browser.

The homepage hides earlier runs that did not pass (``earlier_unpassed``); this
module retires the same runs from the registry and, where safe, from local disk.
Their evidence already sits in the private R2 bucket as one ``tar.zst`` object
per backup unit (``scripts/evidence-backup``). Before anything changes, every
unit an archived report references is downloaded, its sha256 checked against the
backup manifest, and its file list compared with the local files (path and
size). A unit is deleted locally only when no remaining registry report uses it,
it holds neither the registry nor the archive record, and the download covers
every local file. Each archived report gets one append-only JSON line beside the
registry naming the R2 objects needed to restore it.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tarfile
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from codequalitybench.pilot.report_browser import (
    load_registry,
    report_recency,
    unregister_reports,
)
from codequalitybench.pilot.repository_results_chart import earlier_unpassed

RECORD_SCHEMA = "ffb-archived-report-v1"
RECORD_FILE = "archived-reports.jsonl"
BUCKET = "ffb-evidence"
# Regenerable directories the backup never archives; mirrors evidence-backup.
EXCLUDED_DIRS = frozenset(
    {
        ".venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_SYMLINK = -1

Fetch = Callable[[str, str, Path], None]


class ArchiveError(RuntimeError):
    """A unit failed verification; nothing that depends on it changes."""


@dataclass(frozen=True)
class Root:
    label: str
    path: Path


@dataclass(frozen=True)
class Unit:
    key: str
    path: Path
    sha256: str
    bytes: int
    raw_bytes: int


@dataclass
class ArchiveRun:
    run: Mapping[str, Any]
    reports: list[dict[str, Any]]
    files: list[tuple[Path, Unit]]
    blocker: str = ""


@dataclass
class ArchivePlan:
    runs: list[ArchiveRun]
    blocked: list[ArchiveRun]
    units: dict[str, Unit]
    users: dict[str, frozenset[str]]
    deletable: set[str]
    protected: set[str] = field(default_factory=set)

    def summary(self) -> dict[str, Any]:
        reports = [report for run in self.runs for report in run.reports]
        deletable = [self.units[key] for key in sorted(self.deletable)]
        return {
            "runs": len(self.runs),
            "reports": len(reports),
            "blocked_runs": len(self.blocked),
            "units": len(self.units),
            "units_bytes": sum(unit.bytes for unit in self.units.values()),
            "delete_units": len(deletable),
            "delete_raw_bytes": sum(unit.raw_bytes for unit in deletable),
            "delete_stored_bytes": sum(unit.bytes for unit in deletable),
            "kept_shared_units": len(self.units) - len(deletable),
        }


def default_roots(repository: Path, home: Path) -> tuple[Root, ...]:
    """The evidence backup's default roots for one main checkout."""
    return (
        Root("snapshots", repository / ".local/snapshots"),
        Root("reports", repository / ".worktrees/reports"),
        Root("benchmark-reports", home / "benchmark-reports/factoryflowbench"),
        Root("ffb-runs", home / "ffb-runs"),
    )


def load_manifest(path: Path) -> dict[str, dict[str, Any]]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ArchiveError(f"backup manifest must be an object: {path}")
    return manifest


def _registered_file(registry_file: Path, reference: str) -> Path:
    raw = Path(reference)
    return Path(
        os.path.normpath(raw if raw.is_absolute() else registry_file.parent / raw)
    )


def locate(
    path: Path, roots: Sequence[Root], manifest: Mapping[str, Mapping[str, Any]]
) -> Unit | str:
    """The backed-up unit holding ``path``, or ``outside-roots``/``not-backed-up``."""
    for root in roots:
        if not path.is_relative_to(root.path):
            continue
        parts = path.relative_to(root.path).parts
        for depth in range(1, len(parts) + 1):
            key = "/".join((root.label, *parts[:depth])) + ".tar.zst"
            entry = manifest.get(key)
            if entry is not None:
                return Unit(
                    key,
                    root.path.joinpath(*parts[:depth]),
                    str(entry["sha256"]),
                    int(entry["bytes"]),
                    int(entry["raw_bytes"]),
                )
        return "not-backed-up"
    return "outside-roots"


def plan_archive(
    registry_file: Path,
    roots: Sequence[Root],
    manifest: Mapping[str, Mapping[str, Any]],
    allowed_roots: Sequence[Path],
    record_file: Path,
) -> ArchivePlan:
    """Read-only: which reports to archive and which units are safe to delete.

    ``allowed_roots`` should match the leaderboard's: a report outside them has
    no recency there. A run is archived only when it is earlier in that view and
    in the unrestricted file-mtime view, so no browser configuration can be
    showing it as a current chart cell.
    """
    registry = load_registry(registry_file)
    records = {report["report_id"]: report for report in registry["reports"]}
    users: dict[str, set[str]] = defaultdict(set)
    located: dict[str, list[tuple[Path, Unit | str]]] = {}
    for report in registry["reports"]:
        references = [
            report["report_path"],
            *(d["path"] for d in report["dependencies"]),
        ]
        entries = []
        for reference in references:
            path = _registered_file(registry_file, reference)
            unit = locate(path, roots, manifest)
            entries.append((path, unit))
            if isinstance(unit, Unit):
                users[unit.key].add(report["report_id"])
        located[report["report_id"]] = entries

    def earlier(view_roots: Sequence[Path]) -> list[dict[str, Any]]:
        return earlier_unpassed(
            [
                {
                    **report,
                    "report_recency": report_recency(registry_file, report, view_roots),
                }
                for report in registry["reports"]
            ]
        )

    unrestricted = {tuple(run["report_ids"]) for run in earlier(())}
    runs: list[ArchiveRun] = []
    blocked: list[ArchiveRun] = []
    for run in earlier(allowed_roots):
        if tuple(run["report_ids"]) not in unrestricted:
            continue
        entries = [entry for rid in run["report_ids"] for entry in located[rid]]
        missing = [path for path, unit in entries if unit == "not-backed-up"]
        item = ArchiveRun(
            run,
            [records[rid] for rid in run["report_ids"]],
            [(path, unit) for path, unit in entries if isinstance(unit, Unit)],
            f"not backed up to R2: {missing[0]}" if missing else "",
        )
        (blocked if missing else runs).append(item)
    archived = {rid for item in runs for rid in item.run["report_ids"]}
    units = {unit.key: unit for item in runs for _, unit in item.files}
    keep = (registry_file, record_file)
    protected = {
        key
        for key, unit in units.items()
        if any(path == unit.path or path.is_relative_to(unit.path) for path in keep)
    }
    return ArchivePlan(
        runs=runs,
        blocked=blocked,
        units=units,
        users={key: frozenset(users[key]) for key in units},
        deletable={
            key for key in units if users[key] <= archived and key not in protected
        },
        protected=protected,
    )


def wrangler_fetch(bucket: str, key: str, destination: Path) -> None:
    subprocess.run(
        [
            "wrangler",
            "r2",
            "object",
            "get",
            f"{bucket}/{key}",
            "--remote",
            "--file",
            str(destination),
        ],
        check=True,
        capture_output=True,
        timeout=3600,
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def archive_listing(archive: Path) -> dict[str, int]:
    """Regular-file sizes (symlinks as -1) by member path inside a tar.zst."""
    listing: dict[str, int] = {}
    with subprocess.Popen(
        ["zstd", "-dcq", str(archive)], stdout=subprocess.PIPE
    ) as process:
        assert process.stdout is not None
        with tarfile.open(fileobj=process.stdout, mode="r|") as stream:
            for member in stream:
                name = os.path.normpath(member.name)
                if member.isfile():
                    listing[name] = member.size
                elif member.issym():
                    listing[name] = _SYMLINK
        process.stdout.read()
    if process.returncode:
        raise ArchiveError(f"zstd failed on {archive.name}")
    return listing


def local_listing(path: Path) -> dict[str, int]:
    """The same view of a local unit, relative to its parent, minus caches."""
    base = path.parent
    listing: dict[str, int] = {}

    def add(item: Path) -> None:
        info = item.lstat()
        name = item.relative_to(base).as_posix()
        if item.is_symlink():
            listing[name] = _SYMLINK
        elif item.is_file():
            listing[name] = info.st_size

    if path.is_symlink() or not path.is_dir():
        add(path)
        return listing
    for directory, dirnames, filenames in os.walk(path):
        current = Path(directory)
        for name in list(dirnames):
            if name in EXCLUDED_DIRS or (current / name).is_symlink():
                dirnames.remove(name)
                if name not in EXCLUDED_DIRS:
                    add(current / name)
        for name in filenames:
            add(current / name)
    return listing


def verify_unit(unit: Unit, bucket: str, scratch: Path, fetch: Fetch) -> dict[str, int]:
    """Download one unit to disk-backed scratch, check sha256, return its listing."""
    scratch.mkdir(parents=True, exist_ok=True)
    destination = scratch / f"{unit.sha256}.tar.zst"
    try:
        fetch(bucket, unit.key, destination)
        digest = _sha256(destination)
        if digest != unit.sha256:
            raise ArchiveError(
                f"{unit.key}: downloaded sha256 {digest} != manifest {unit.sha256}"
            )
        return archive_listing(destination)
    finally:
        destination.unlink(missing_ok=True)


def _uncovered(listing: Mapping[str, int], local: Mapping[str, int]) -> str:
    for name, size in sorted(local.items()):
        if listing.get(name) != size:
            return f"local file not in the R2 archive (path+size): {name}"
    return ""


def _file_problem(listing: Mapping[str, int], path: Path, unit: Unit) -> str:
    name = path.relative_to(unit.path.parent).as_posix()
    if not os.path.lexists(path):
        return "" if name in listing else f"referenced file missing from R2: {name}"
    size = _SYMLINK if path.is_symlink() else path.stat().st_size
    return _uncovered(listing, {name: size})


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        # Retained reports are often made read-only; deletion needs owner write.
        for parent, dirs, _ in os.walk(path):
            for name in dirs:
                child = Path(parent, name)
                if not child.is_symlink():
                    child.chmod(child.stat().st_mode | stat.S_IWUSR)
        path.chmod(path.stat().st_mode | stat.S_IWUSR)
        shutil.rmtree(path)
    else:
        path.unlink()


def apply_archive(
    plan: ArchivePlan,
    *,
    registry_file: Path,
    record_file: Path,
    scratch: Path,
    bucket: str = BUCKET,
    fetch: Fetch = wrangler_fetch,
) -> dict[str, Any]:
    """Verify, record, unregister, then delete exclusively archived units."""
    listings: dict[str, dict[str, int] | str] = {}
    for key, unit in sorted(plan.units.items()):
        try:
            listings[key] = verify_unit(unit, bucket, scratch, fetch)
        except (
            ArchiveError,
            OSError,
            subprocess.SubprocessError,
            tarfile.TarError,
        ) as error:
            listings[key] = f"{key}: verification failed: {error}"

    archived: list[ArchiveRun] = []
    skipped: list[tuple[ArchiveRun, str]] = []
    for item in plan.runs:
        problem = ""
        for path, unit in item.files:
            listing = listings[unit.key]
            problem = (
                listing
                if isinstance(listing, str)
                else _file_problem(listing, path, unit)
            )
            if problem:
                break
        if problem:
            skipped.append((item, problem))
        else:
            archived.append(item)
    archived_ids = {rid for item in archived for rid in item.run["report_ids"]}

    local_copy: dict[str, str] = {}
    for key, unit in plan.units.items():
        listing = listings[key]
        present = os.path.lexists(unit.path)
        if key in plan.protected:
            local_copy[key] = "kept: holds the registry or archive record"
        elif not plan.users[key] <= archived_ids:
            local_copy[key] = "kept: shared with " + ", ".join(
                sorted(plan.users[key] - archived_ids)
            )
        elif isinstance(listing, str):
            local_copy[key] = f"kept: {listing}"
        elif present and (problem := _uncovered(listing, local_listing(unit.path))):
            local_copy[key] = f"kept: {problem}"
        else:
            local_copy[key] = "deleted" if present else "already absent"

    if archived:
        archived_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines = []
        for item in archived:
            keys = sorted({unit.key for _, unit in item.files})
            for report in item.reports:
                lines.append(
                    json.dumps(
                        {
                            "schema_version": RECORD_SCHEMA,
                            "archived_at": archived_at,
                            "report_id": report["report_id"],
                            "task_id": item.run["task_id"],
                            "model": item.run["model"],
                            "effort": item.run["effort"],
                            "reason": item.run["reason"],
                            "run_identity": item.run["run_identity"],
                            "bucket": bucket,
                            "units": [
                                {
                                    "key": key,
                                    "sha256": plan.units[key].sha256,
                                    "bytes": plan.units[key].bytes,
                                    "raw_bytes": plan.units[key].raw_bytes,
                                    "local_path": str(plan.units[key].path),
                                    "local_copy": local_copy[key],
                                }
                                for key in keys
                            ],
                            "registry_record": report,
                        },
                        sort_keys=True,
                    )
                )
        record_file.parent.mkdir(parents=True, exist_ok=True)
        with record_file.open("a", encoding="utf-8") as stream:
            stream.write("".join(f"{line}\n" for line in lines))
            stream.flush()
            os.fsync(stream.fileno())
        unregister_reports(
            registry_file,
            {
                report["report_id"]: report["report_digest"]
                for item in archived
                for report in item.reports
            },
        )
        for key, state in sorted(local_copy.items()):
            if state == "deleted":
                _remove(plan.units[key].path)
    deleted = [
        plan.units[key] for key, state in local_copy.items() if state == "deleted"
    ]
    return {
        "archived_reports": sorted(archived_ids),
        "skipped": [
            {"report_ids": list(item.run["report_ids"]), "reason": reason}
            for item, reason in skipped
        ],
        "deleted_units": sorted(unit.key for unit in deleted),
        "deleted_raw_bytes": sum(unit.raw_bytes for unit in deleted),
        "local_copy": local_copy,
    }


__all__ = [
    "BUCKET",
    "RECORD_FILE",
    "RECORD_SCHEMA",
    "ArchiveError",
    "ArchivePlan",
    "Root",
    "Unit",
    "apply_archive",
    "default_roots",
    "load_manifest",
    "locate",
    "plan_archive",
]
