"""Public-export contamination guard for evaluator-only material.

A public release of CodeQualityBench must be a fresh-history export that
excludes every path in ``readiness/evaluator-only-paths.yaml``. This module
checks a candidate export directory, and its Git object store when present,
with local read-only ``git`` plumbing. It never creates repositories, adds
remotes, pushes, publishes or deploys, and a passing result is not
publication authority (see ``readiness/publication-authorization.yaml``).
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from codequalitybench.validation.diagnostics import Diagnostic
from codequalitybench.validation.evaluator_only import Inventory, load_inventory

_GIT_TIMEOUT_SECONDS = 120


@dataclass(frozen=True)
class ExportVerification:
    """Outcome of checking one candidate public export. Never publishes."""

    export_root: str
    files_checked: int
    history_checked: bool
    export_commits: int
    findings: tuple[Diagnostic, ...]

    @property
    def ok(self) -> bool:
        return not self.findings

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "export_root": self.export_root,
            "files_checked": self.files_checked,
            "history_checked": self.history_checked,
            "export_commits": self.export_commits,
            "findings": [asdict(item) for item in self.findings],
            "publication_performed": False,
        }


class ExportCheckError(RuntimeError):
    """A required local Git read failed; the export is not verified."""


def _git(arguments: Sequence[str], *, stdin: str | None = None) -> str:
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    environment["GIT_CONFIG_NOSYSTEM"] = "1"
    environment["GIT_TERMINAL_PROMPT"] = "0"
    try:
        completed = subprocess.run(
            ["git", *arguments],
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
            timeout=_GIT_TIMEOUT_SECONDS,
            env=environment,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ExportCheckError(f"git {arguments[0]} failed: {exc}") from exc
    if completed.returncode != 0:
        raise ExportCheckError(
            f"git {' '.join(arguments[:3])} failed: {completed.stderr.strip()}"
        )
    return completed.stdout


def _git_dir_arguments(git_dir: Path) -> list[str]:
    return ["-c", f"safe.directory={git_dir}", "--git-dir", str(git_dir)]


def _resolve_export_git_dir(
    export_root: Path, export_git_dir: Path | None
) -> Path | None:
    if export_git_dir is not None:
        return export_git_dir.resolve()
    dot_git = export_root / ".git"
    if not dot_git.exists():
        return None
    if dot_git.is_dir():
        return dot_git.resolve()
    # A worktree or submodule .git file: follow its gitdir to the common object store.
    common = _git(
        [
            "-c",
            f"safe.directory={export_root}",
            "-C",
            str(export_root),
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        ]
    ).strip()
    return Path(common)


def _export_objects(git_dir: Path) -> dict[str, set[str]]:
    listing = _git(
        [
            *_git_dir_arguments(git_dir),
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objecttype) %(objectname)",
        ]
    )
    objects: dict[str, set[str]] = {}
    for line in listing.splitlines():
        kind, _, name = line.partition(" ")
        objects.setdefault(kind, set()).add(name)
    return objects


def _present_in(git_dir: Path, names: Iterable[str]) -> set[str]:
    ordered = sorted(names)
    if not ordered:
        return set()
    output = _git(
        [*_git_dir_arguments(git_dir), "cat-file", "--batch-check=%(objectname)"],
        stdin="\n".join(ordered) + "\n",
    )
    return {
        line.strip() for line in output.splitlines() if not line.endswith("missing")
    }


def _source_git_dir(source_root: Path) -> Path:
    common = _git(
        [
            "-c",
            f"safe.directory={source_root}",
            "-C",
            str(source_root),
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        ]
    ).strip()
    return Path(common)


def _inventoried_source_blobs(
    source_root: Path, source_git: Path, inventory: Inventory
) -> set[str]:
    """Blob ids recorded at an inventoried path anywhere in source history.

    Blobs currently tracked at a non-inventoried (public) path are excluded.
    """
    listing = _git([*_git_dir_arguments(source_git), "rev-list", "--all", "--objects"])
    blobs: set[str] = set()
    for line in listing.splitlines():
        name, _, path = line.partition(" ")
        if path and inventory.covers(path):
            blobs.add(name)
    staged = _git(
        [
            "-c",
            f"safe.directory={source_root}",
            "-C",
            str(source_root),
            "ls-files",
            "-s",
            "-z",
        ]
    )
    for record in staged.split("\0"):
        metadata, _, path = record.partition("\t")
        fields = metadata.split()
        if len(fields) == 3 and path and not inventory.covers(path):
            blobs.discard(fields[1])
    return blobs


def _inventoried_source_digests(
    source_root: Path, inventory: Inventory
) -> dict[str, str]:
    """SHA-256 of tracked evaluator-only contents that no public path also holds.

    Bytes that are also tracked at a non-inventoried path (for example a pristine
    upstream file copied into a verifier bundle) are already agent-visible, so
    they are not treated as evaluator-only content.
    """
    tracked = _git(
        [
            "-c",
            f"safe.directory={source_root}",
            "-C",
            str(source_root),
            "ls-files",
            "-z",
        ]
    )
    hidden: dict[str, str] = {}
    public: set[str] = set()
    for name in tracked.split("\0"):
        path = source_root / name
        if not name or path.is_symlink() or not path.is_file():
            continue
        content = path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        if not inventory.covers(name):
            public.add(digest)
        elif content.strip():
            hidden.setdefault(digest, name)
    return {digest: name for digest, name in hidden.items() if digest not in public}


def _export_files(export_root: Path, git_dir: Path | None) -> Iterator[Path]:
    for current, directories, names in os.walk(export_root):
        base = Path(current)
        kept = []
        for name in sorted(directories):
            candidate = base / name
            if candidate == export_root / ".git" or (
                git_dir is not None and candidate.resolve() == git_dir
            ):
                continue
            kept.append(name)
        directories[:] = kept
        for name in sorted(names):
            if base == export_root and name == ".git":
                continue
            yield base / name


def verify_public_export(
    export_root: Path,
    *,
    source_root: Path,
    export_git_dir: Path | None = None,
) -> ExportVerification:
    """Check a candidate public export against the evaluator-only inventory.

    Fails when the export contains an inventoried path (case-insensitively), a
    file byte-identical to evaluator-only bytes no public tracked path holds, a
    Git commit that also exists in the source repository, or a Git blob recorded
    at an inventoried path anywhere in source history and not tracked publicly. Only local read-only Git plumbing runs.
    """
    export_root = export_root.resolve()
    source_root = source_root.resolve()
    if not export_root.is_dir():
        raise ExportCheckError(f"export root is not a directory: {export_root}")
    if export_root == source_root:
        raise ExportCheckError("export root must not be the source repository")
    inventory = load_inventory(source_root)
    source_digests = _inventoried_source_digests(source_root, inventory)
    git_dir = _resolve_export_git_dir(export_root, export_git_dir)

    findings: list[Diagnostic] = []
    files_checked = 0
    for path in _export_files(export_root, git_dir):
        relative = path.relative_to(export_root).as_posix()
        files_checked += 1
        if inventory.covers(relative, case_sensitive=False):
            findings.append(
                Diagnostic(
                    "FFB-EXPORT-EVALUATOR-PATH",
                    relative,
                    "export contains an inventoried evaluator-only path",
                )
            )
            continue
        if path.is_symlink() or not path.is_file():
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest in source_digests:
            findings.append(
                Diagnostic(
                    "FFB-EXPORT-EVALUATOR-CONTENT",
                    relative,
                    f"export file is byte-identical to evaluator-only "
                    f"{source_digests[digest]}",
                )
            )

    export_commits = 0
    if git_dir is not None:
        if not git_dir.is_dir():
            raise ExportCheckError(f"export git dir is not a directory: {git_dir}")
        source_git = _source_git_dir(source_root)
        objects = _export_objects(git_dir)
        commits = objects.get("commit", set())
        export_commits = len(commits)
        for commit in sorted(_present_in(source_git, commits)):
            findings.append(
                Diagnostic(
                    "FFB-EXPORT-SHARED-HISTORY",
                    commit,
                    "export history contains a commit from the source repository; "
                    "public releases must use fresh history",
                )
            )
        leaked = objects.get("blob", set()) & _inventoried_source_blobs(
            source_root, source_git, inventory
        )
        findings.extend(
            Diagnostic(
                "FFB-EXPORT-EVALUATOR-HISTORY",
                blob,
                "export Git objects contain an evaluator-only blob from source history",
            )
            for blob in sorted(leaked)
        )
    return ExportVerification(
        export_root=str(export_root),
        files_checked=files_checked,
        history_checked=git_dir is not None,
        export_commits=export_commits,
        findings=tuple(sorted(findings)),
    )
