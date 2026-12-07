"""Authoring-only regular-file projections for retained source archives.

This module deliberately does not change the repository task archive contract.
It reads a gzip-compressed tar archive in memory, accepts only direct relative
links to regular members, and emits a new deterministic archive plus a
provenance receipt.  It never creates filesystem links or provides an
inspection-only success result.
"""

from __future__ import annotations

import gzip
import io
import json
import re
import tarfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Literal

from . import repository_tasks

TRANSFORM_VERSION = "source-projection-v1"
RECEIPT_SCHEMA_VERSION = "source-transform-v1"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_CONTROL_BYTES = frozenset(range(0x20)) | {0x7F}
_METADATA_TYPES = frozenset(
    {
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
    }
)


class SourceProjectionError(ValueError):
    """Raised when a complete regular-file projection cannot be proven safe."""

    def __init__(
        self,
        message: str,
        *,
        member_path: str | None = None,
        target_bytes: bytes | None = None,
    ) -> None:
        self.member_path = member_path
        self.target_bytes = target_bytes
        detail = message
        if member_path is not None:
            detail = f"{detail}: {member_path}"
        if target_bytes is not None:
            detail = f"{detail} (target_bytes_hex={target_bytes.hex()})"
        super().__init__(detail)


@dataclass(frozen=True, slots=True)
class SourceProjectionBinding:
    """Immutable source identity that a derived authoring view must bind to."""

    repository: str
    commit: str
    archive_prefix: str
    license: str
    license_path: str
    raw_archive_digest: str

    def __post_init__(self) -> None:
        _validate_text(self.repository, "repository")
        _validate_text(self.commit, "commit")
        _validate_text(self.license, "license")
        _validate_prefix(self.archive_prefix)
        _validate_relative_path(self.license_path, "license_path")
        if not isinstance(self.raw_archive_digest, str) or not _DIGEST.fullmatch(
            self.raw_archive_digest
        ):
            raise SourceProjectionError("invalid raw archive digest")


@dataclass(frozen=True, slots=True)
class SourceProjectionResult:
    """Deterministic derived archive and its canonical transform receipt."""

    archive: bytes
    receipt: bytes


@dataclass(frozen=True, slots=True)
class _ArchiveMember:
    path: str
    relative_path: str
    kind: Literal["directory", "regular", "symlink"]
    content: bytes | None = None
    target_bytes: bytes | None = None


def _validate_text(value: str, field: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
    ):
        raise SourceProjectionError(f"invalid {field}")


def _validate_relative_path(value: str, field: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise SourceProjectionError(f"invalid {field}")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise SourceProjectionError(f"invalid {field}")
    parts = value.split("/")
    if any(part in {"", ".", "..", ".git"} for part in parts):
        raise SourceProjectionError(f"unsafe {field}")
    return value


def _validate_prefix(value: str) -> str:
    _validate_relative_path(value, "archive prefix")
    if "/" in value:
        raise SourceProjectionError("archive prefix must be one path component")
    return value


def _limits() -> tuple[int, int, int]:
    """Read the strict repository limits dynamically for focused validation."""
    return (
        repository_tasks.MAX_ARCHIVE_BYTES,
        repository_tasks.MAX_TREE_BYTES,
        repository_tasks.MAX_FILES,
    )


def _expanded_bound(max_tree_bytes: int, max_files: int) -> int:
    if max_tree_bytes < 1 or max_files < 1:
        raise SourceProjectionError("repository archive bounds must be positive")
    return max_tree_bytes + max_files * 1024 + 10240


def _bounded_decompress(raw: bytes) -> bytes:
    max_archive_bytes, max_tree_bytes, max_files = _limits()
    if not isinstance(raw, bytes):
        raise SourceProjectionError("raw archive must be bytes")
    if len(raw) > max_archive_bytes:
        raise SourceProjectionError("raw archive bounds exceeded")
    bound = _expanded_bound(max_tree_bytes, max_files)
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as compressed:
            expanded = compressed.read(bound + 1)
    except (EOFError, OSError, gzip.BadGzipFile) as error:
        raise SourceProjectionError("invalid gzip source archive") from error
    if len(expanded) > bound:
        raise SourceProjectionError("expanded source archive bound exceeded")
    return expanded


def _check_source_headers(expanded: bytes) -> None:
    """Bound physical tar headers while allowing only regular source links."""
    _, _, max_files = _limits()
    offset = 0
    metadata_run = 0
    for index in range(max_files + 1):
        block = expanded[offset : offset + tarfile.BLOCKSIZE]
        if block == bytes(tarfile.BLOCKSIZE):
            if not repository_tasks._has_canonical_tar_end(expanded, offset):
                raise SourceProjectionError("invalid source archive tar termination")
            return
        if not block:
            raise SourceProjectionError("source archive is missing tar termination")
        if index >= max_files:
            raise SourceProjectionError("source archive member bound exceeded")
        if len(block) != tarfile.BLOCKSIZE:
            raise SourceProjectionError("truncated source archive header")
        try:
            member = tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
        except (tarfile.TarError, ValueError, IndexError) as error:
            raise SourceProjectionError("invalid source archive header") from error
        if member.size < 0:
            raise SourceProjectionError("source archive member bound exceeded")
        if member.type in _METADATA_TYPES:
            metadata_run += 1
            if member.size > 8192 or metadata_run > 4:
                raise SourceProjectionError("source archive metadata bound exceeded")
        else:
            metadata_run = 0
            if not (member.isfile() or member.isdir() or member.issym()):
                raise SourceProjectionError(
                    "source archives allow only regular files, directories, and symlinks"
                )
        next_offset = offset + tarfile.BLOCKSIZE + ((member.size + 511) // 512) * 512
        if next_offset > len(expanded):
            raise SourceProjectionError("truncated source archive member")
        offset = next_offset
    raise SourceProjectionError("source archive member bound exceeded")


def _member_path(member: tarfile.TarInfo, prefix: str) -> tuple[str, str]:
    if not isinstance(member.name, str):
        raise SourceProjectionError("invalid source archive member path")
    name = member.name.rstrip("/") if member.isdir() else member.name
    if not isinstance(name, str) or not name:
        raise SourceProjectionError("invalid source archive member path")
    _validate_relative_path(name, "source archive member path")
    if name == prefix:
        if not member.isdir():
            raise SourceProjectionError("source archive root must be a directory")
        return name, ""
    if not name.startswith(prefix + "/"):
        raise SourceProjectionError("source archive root mismatch", member_path=name)
    relative = name[len(prefix) + 1 :]
    _validate_relative_path(relative, "source archive relative path")
    return name, relative


def _read_members(expanded: bytes, prefix: str) -> dict[str, _ArchiveMember]:
    _, _, max_files = _limits()
    _check_source_headers(expanded)
    members: dict[str, _ArchiveMember] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
            for index, member in enumerate(archive):
                if index >= max_files or member.size < 0:
                    raise SourceProjectionError("source archive member bound exceeded")
                path, relative_path = _member_path(member, prefix)
                if path in members:
                    raise SourceProjectionError(
                        "duplicate source archive path", member_path=path
                    )
                if member.isdir():
                    members[path] = _ArchiveMember(path, relative_path, "directory")
                    continue
                if member.issym():
                    if member.size != 0:
                        raise SourceProjectionError(
                            "symlink member must have zero payload", member_path=path
                        )
                    if not isinstance(member.linkname, str):
                        raise SourceProjectionError(
                            "invalid symlink target", member_path=path
                        )
                    target_bytes = member.linkname.encode("utf-8", "surrogateescape")
                    members[path] = _ArchiveMember(
                        path, relative_path, "symlink", target_bytes=target_bytes
                    )
                    continue
                if not member.isfile() or member.issparse():
                    raise SourceProjectionError(
                        "source archives allow only regular files, directories, and symlinks",
                        member_path=path,
                    )
                stream = archive.extractfile(member)
                if stream is None:
                    raise SourceProjectionError(
                        "missing source archive file", member_path=path
                    )
                content = stream.read(member.size + 1)
                if len(content) != member.size:
                    raise SourceProjectionError(
                        "truncated source archive file", member_path=path
                    )
                members[path] = _ArchiveMember(
                    path, relative_path, "regular", content=content
                )
    except SourceProjectionError:
        raise
    except (EOFError, OSError, tarfile.TarError) as error:
        raise SourceProjectionError("invalid source archive") from error
    if not members:
        raise SourceProjectionError("empty source archive")
    for path in members:
        for parent in PurePosixPath(path).parents:
            parent_path = str(parent)
            if parent_path == ".":
                continue
            parent_member = members.get(parent_path)
            if parent_member is not None and parent_member.kind != "directory":
                raise SourceProjectionError(
                    "source archive file/directory collision", member_path=path
                )
    return members


def _resolve_target(
    member: _ArchiveMember, target_bytes: bytes, prefix: str
) -> tuple[str, str]:
    if not target_bytes:
        raise SourceProjectionError(
            "empty symlink target", member_path=member.path, target_bytes=target_bytes
        )
    if any(byte in _CONTROL_BYTES for byte in target_bytes):
        raise SourceProjectionError(
            "symlink target contains control bytes",
            member_path=member.path,
            target_bytes=target_bytes,
        )
    if b"\\" in target_bytes:
        raise SourceProjectionError(
            "symlink target contains backslash",
            member_path=member.path,
            target_bytes=target_bytes,
        )
    target = target_bytes.decode("utf-8", "surrogateescape")
    if target.startswith("/"):
        raise SourceProjectionError(
            "absolute symlink target",
            member_path=member.path,
            target_bytes=target_bytes,
        )
    components = target.split("/")
    if any(component in {"", "."} for component in components):
        raise SourceProjectionError(
            "ambiguous symlink target path",
            member_path=member.path,
            target_bytes=target_bytes,
        )
    resolved_parts = member.path.split("/")[:-1]
    for component in components:
        if component == "..":
            if len(resolved_parts) <= 1:
                raise SourceProjectionError(
                    "symlink target escapes archive prefix",
                    member_path=member.path,
                    target_bytes=target_bytes,
                )
            resolved_parts.pop()
        else:
            resolved_parts.append(component)
    if not resolved_parts or resolved_parts[0] != prefix:
        raise SourceProjectionError(
            "symlink target escapes archive prefix",
            member_path=member.path,
            target_bytes=target_bytes,
        )
    resolved_path = "/".join(resolved_parts)
    relative_path = resolved_path[len(prefix) + 1 :]
    if not relative_path:
        raise SourceProjectionError(
            "symlink target resolves to archive root",
            member_path=member.path,
            target_bytes=target_bytes,
        )
    return target, resolved_path


def _build_archive(
    members: dict[str, _ArchiveMember], projected_files: dict[str, bytes]
) -> bytes:
    output = io.BytesIO()
    with (
        gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as compressed,
        tarfile.open(
            fileobj=compressed, mode="w:", format=tarfile.PAX_FORMAT
        ) as archive,
    ):
        for path in sorted(members):
            member = members[path]
            info = tarfile.TarInfo(path)
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            info.pax_headers = {}
            if member.kind == "directory":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.size = 0
                archive.addfile(info)
            else:
                info.type = tarfile.REGTYPE
                info.mode = 0o644
                payload = projected_files[member.relative_path]
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
    return output.getvalue()


def _receipt(
    binding: SourceProjectionBinding,
    raw: bytes,
    derived: bytes,
    members: dict[str, _ArchiveMember],
    projected_files: dict[str, bytes],
    license_content: bytes,
    links: list[dict[str, Any]],
) -> bytes:
    payload = {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "transform_version": TRANSFORM_VERSION,
        "projection": "complete-regular-file",
        "complete": True,
        "source": {
            "repository": binding.repository,
            "commit": binding.commit,
            "archive_prefix": binding.archive_prefix,
            "raw_archive_digest": repository_tasks.digest(raw),
            "raw_archive_bytes": len(raw),
            "license": binding.license,
            "license_path": binding.license_path,
            "license_digest": repository_tasks.digest(license_content),
            "license_bytes": len(license_content),
        },
        "derived": {
            "archive_digest": repository_tasks.digest(derived),
            "archive_bytes": len(derived),
            "member_count": len(members),
            "regular_file_count": len(projected_files),
            "regular_bytes": sum(len(content) for content in projected_files.values()),
        },
        "links": links,
    }
    return (
        json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")


def project_source(
    raw: bytes, binding: SourceProjectionBinding
) -> SourceProjectionResult:
    """Produce a complete, regular-file-only source projection in memory.

    Any source link that cannot be proven to target one direct regular member
    causes the whole operation to fail.  There is intentionally no incomplete
    or inspection-only return value.
    """
    if not isinstance(binding, SourceProjectionBinding):
        raise SourceProjectionError("invalid source projection binding")
    raw_digest = repository_tasks.digest(raw) if isinstance(raw, bytes) else None
    if raw_digest != binding.raw_archive_digest:
        raise SourceProjectionError("raw archive digest mismatch")
    expanded = _bounded_decompress(raw)
    members = _read_members(expanded, binding.archive_prefix)
    _, max_tree_bytes, max_files = _limits()
    if len(members) > max_files:
        raise SourceProjectionError("source archive member bound exceeded")

    license_full_path = f"{binding.archive_prefix}/{binding.license_path}"
    license_member = members.get(license_full_path)
    if license_member is None or license_member.kind != "regular":
        raise SourceProjectionError(
            "license path must identify a regular source member",
            member_path=license_full_path,
        )
    assert license_member.content is not None
    license_content = license_member.content

    projected_files: dict[str, bytes] = {}
    for member in members.values():
        if member.kind == "regular":
            assert member.content is not None
            projected_files[member.relative_path] = member.content

    links: list[dict[str, Any]] = []
    for member in sorted(members.values(), key=lambda item: item.path):
        if member.kind != "symlink":
            continue
        assert member.target_bytes is not None
        target_text, resolved_path = _resolve_target(
            member, member.target_bytes, binding.archive_prefix
        )
        target_member = members.get(resolved_path)
        if target_member is None:
            raise SourceProjectionError(
                "symlink target is missing",
                member_path=member.path,
                target_bytes=member.target_bytes,
            )
        if target_member.kind != "regular":
            reason = (
                "symlink target is a directory"
                if target_member.kind == "directory"
                else "symlink target is not a direct regular member"
            )
            raise SourceProjectionError(
                reason, member_path=member.path, target_bytes=member.target_bytes
            )
        assert target_member.content is not None
        projected_files[member.relative_path] = target_member.content
        links.append(
            {
                "path": member.path,
                "target_path": target_text,
                "target_bytes_hex": member.target_bytes.hex(),
                "resolved_path": resolved_path,
                "target_digest": repository_tasks.digest(target_member.content),
                "copied_bytes": len(target_member.content),
            }
        )

    projected_bytes = sum(len(content) for content in projected_files.values())
    if projected_bytes > max_tree_bytes:
        raise SourceProjectionError("expanded projected source bound exceeded")
    if len(projected_files) > max_files:
        raise SourceProjectionError("projected source member bound exceeded")

    derived = _build_archive(members, projected_files)
    max_archive_bytes, _, _ = _limits()
    if len(derived) > max_archive_bytes:
        raise SourceProjectionError("derived source archive bounds exceeded")
    try:
        inspected = repository_tasks.inspect_archive(derived, binding.archive_prefix)
    except ValueError as error:
        raise SourceProjectionError(
            "derived archive failed strict inspection"
        ) from error
    if inspected != projected_files:
        raise SourceProjectionError("derived archive projection mismatch")
    if inspected.get(binding.license_path) != license_content:
        raise SourceProjectionError("derived license bytes changed")
    receipt = _receipt(
        binding, raw, derived, members, projected_files, license_content, links
    )
    return SourceProjectionResult(archive=derived, receipt=receipt)


def verify_source_projection(
    raw: bytes,
    derived_archive: bytes,
    receipt: bytes,
    binding: SourceProjectionBinding,
) -> SourceProjectionResult:
    """Recompute and compare a projection, failing closed on any tampering."""
    if not isinstance(derived_archive, bytes) or not isinstance(receipt, bytes):
        raise SourceProjectionError("derived archive and receipt must be bytes")
    expected = project_source(raw, binding)
    if derived_archive != expected.archive:
        raise SourceProjectionError("derived archive digest or bytes mismatch")
    if receipt != expected.receipt:
        raise SourceProjectionError("source transform receipt mismatch")
    return expected


__all__ = [
    "RECEIPT_SCHEMA_VERSION",
    "TRANSFORM_VERSION",
    "SourceProjectionBinding",
    "SourceProjectionError",
    "SourceProjectionResult",
    "project_source",
    "verify_source_projection",
]
