"""Deterministic final-workspace identity and archive primitives.

Only trusted local synthetic workspaces are accepted. Raw Git metadata is always
excluded, symlinks are recorded but never followed, and unsupported filesystem
nodes fail closed before any archive is produced.
"""

from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class WorkspaceError(ValueError):
    """Safe deterministic workspace validation failure."""


@dataclass(frozen=True, slots=True)
class WorkspaceEntry:
    path: str
    entry_type: str
    mode: int
    payload: bytes

    @property
    def size(self) -> int:
        return len(self.payload)


def _logical_path(root: Path, path: Path) -> str:
    relative = path.relative_to(root)
    logical = relative.as_posix()
    parts = PurePosixPath(logical).parts
    if not logical or logical.startswith("/") or ".." in parts or "\\" in logical:
        raise WorkspaceError("FFB-WORKSPACE-UNSAFE_PATH")
    if ".git" in parts:
        raise WorkspaceError("FFB-WORKSPACE-GIT_METADATA")
    if "\x00" in logical:
        raise WorkspaceError("FFB-WORKSPACE-UNSAFE_PATH")
    return logical


def _validate_symlink_target(logical_path: str, target: str) -> None:
    if os.path.isabs(target) or "\x00" in target or "\\" in target:
        raise WorkspaceError("FFB-WORKSPACE-UNSAFE_SYMLINK_TARGET")
    depth = len(PurePosixPath(logical_path).parent.parts)
    for part in PurePosixPath(target).parts:
        if part == "..":
            depth -= 1
            if depth < 0:
                raise WorkspaceError("FFB-WORKSPACE-UNSAFE_SYMLINK_TARGET")
        elif part not in {"", "."}:
            depth += 1


def collect_workspace_entries(root: Path) -> tuple[WorkspaceEntry, ...]:
    """Collect an ordered, non-following semantic view of a workspace."""

    root = Path(root)
    if not root.is_dir():
        raise WorkspaceError("FFB-WORKSPACE-NOT_DIRECTORY")
    entries: list[WorkspaceEntry] = []
    for directory, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=False
    ):
        current = Path(directory)
        dirnames[:] = sorted(name for name in dirnames if name != ".git")
        names = sorted([*dirnames, *filenames])
        for name in names:
            path = current / name
            if path.name == ".git":
                continue
            logical = _logical_path(root, path)
            metadata = path.lstat()
            mode_bits = stat.S_IMODE(metadata.st_mode)
            if stat.S_ISDIR(metadata.st_mode):
                continue
            if stat.S_ISLNK(metadata.st_mode):
                target = os.readlink(path)
                _validate_symlink_target(logical, target)
                payload = target.encode("utf-8", "surrogateescape")
                entries.append(WorkspaceEntry(logical, "symlink", 0o777, payload))
            elif stat.S_ISREG(metadata.st_mode):
                normalized_mode = 0o755 if mode_bits & 0o111 else 0o644
                entries.append(
                    WorkspaceEntry(logical, "file", normalized_mode, path.read_bytes())
                )
            else:
                raise WorkspaceError("FFB-WORKSPACE-UNSUPPORTED_NODE")
    entries.sort(key=lambda item: item.path.encode("utf-8", "surrogateescape"))
    if len({entry.path for entry in entries}) != len(entries):
        raise WorkspaceError("FFB-WORKSPACE-DUPLICATE_PATH")
    return tuple(entries)


def _frame(value: bytes) -> bytes:
    return len(value).to_bytes(8, "big") + value


def canonical_workspace_stream(root: Path) -> bytes:
    """Return the versioned canonical path/type/mode/link/bytes stream."""

    output = bytearray(b"factoryflowbench-workspace-v1\x00")
    for entry in collect_workspace_entries(root):
        output.extend(_frame(entry.path.encode("utf-8", "surrogateescape")))
        output.extend(_frame(entry.entry_type.encode("ascii")))
        output.extend(entry.mode.to_bytes(4, "big"))
        output.extend(_frame(entry.payload))
    return bytes(output)


def workspace_identity(root: Path) -> str:
    return "sha256:" + hashlib.sha256(canonical_workspace_stream(root)).hexdigest()


def build_workspace_archive(root: Path) -> bytes:
    """Build a byte-identical USTAR archive with normalized metadata."""

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for entry in collect_workspace_entries(root):
            info = tarfile.TarInfo(entry.path)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.mode = entry.mode
            if entry.entry_type == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = entry.payload.decode("utf-8", "surrogateescape")
                info.size = 0
                archive.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.size = entry.size
                archive.addfile(info, io.BytesIO(entry.payload))
    return buffer.getvalue()


def extract_workspace_archive(payload: bytes, destination: Path) -> None:
    """Extract a trusted, digest-verified workspace archive without traversal."""

    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for member in archive.getmembers():
            logical = PurePosixPath(member.name)
            if (
                logical.is_absolute()
                or ".." in logical.parts
                or ".git" in logical.parts
                or member.islnk()
                or not (member.isfile() or member.issym())
            ):
                raise WorkspaceError("FFB-WORKSPACE-UNSAFE_ARCHIVE_ENTRY")
            target = destination.joinpath(*logical.parts)
            for parent in target.parents:
                if parent == destination:
                    break
                if parent.is_symlink():
                    raise WorkspaceError("FFB-WORKSPACE-UNSAFE_ARCHIVE_ENTRY")
            if target.exists() or target.is_symlink():
                raise WorkspaceError("FFB-WORKSPACE-DUPLICATE_PATH")
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.issym():
                _validate_symlink_target(member.name, member.linkname)
                target.symlink_to(member.linkname)
            else:
                source = archive.extractfile(member)
                if source is None:
                    raise WorkspaceError("FFB-WORKSPACE-MISSING_ARCHIVE_BYTES")
                target.write_bytes(source.read())
                target.chmod(0o755 if member.mode & 0o111 else 0o644)


__all__ = (
    "WorkspaceEntry",
    "WorkspaceError",
    "build_workspace_archive",
    "canonical_workspace_stream",
    "collect_workspace_entries",
    "extract_workspace_archive",
    "workspace_identity",
)
