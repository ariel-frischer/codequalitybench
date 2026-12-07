"""Pure whole-tree correspondence and Linux trusted-local descriptor staging.

Capabilities are supplied by a trusted caller, never deserialized from evidence.
They assert authority over an already-open private directory and exact children.
This is not a sandbox against a malicious process with the caller's UID.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Iterable
from contextlib import ExitStack
from dataclasses import asdict, dataclass

MAX_FILES = 128
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_PATH_BYTES = 240
MAX_PATCH_BYTES = 20 * 1024 * 1024
MAX_PATCH_HUNKS = 1024
VERSION = "1.0.0"


def _path(value: str) -> str:
    if not isinstance(value, str) or len(value) > MAX_PATH_BYTES:
        raise ValueError("unsafe logical path")
    parts = value.split("/")
    if any(
        not re.fullmatch(r"[A-Za-z0-9._-]+", p)
        or p in {".", ".."}
        or p.casefold() == ".git"
        for p in parts
    ):
        raise ValueError("unsafe logical path")
    return value


def _paths(values: Iterable[str]) -> tuple[str, ...]:
    paths = tuple(_path(p) for p in values)
    folded = {p.casefold() for p in paths}
    if len(folded) != len(paths):
        raise ValueError("duplicate or case alias path")
    for p in folded:
        if any(
            "/".join(p.split("/")[:i]) in folded for i in range(1, len(p.split("/")))
        ):
            raise ValueError("file/directory prefix conflict")
    # Directory spellings must also have a single canonical case.
    prefixes: dict[str, str] = {}
    for p in paths:
        for i in range(1, len(p.split("/")) + 1):
            prefix = "/".join(p.split("/")[:i])
            previous = prefixes.setdefault(prefix.casefold(), prefix)
            if previous != prefix:
                raise ValueError("directory case alias")
    if len(paths) > MAX_FILES:
        raise ValueError("file limit")
    return tuple(sorted(paths))


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


@dataclass(frozen=True)
class TrustedTreeScope:
    baseline_paths: tuple[str, ...]
    final_paths: tuple[str, ...]
    source_paths: tuple[str, ...]
    config_paths: tuple[str, ...]
    test_paths: tuple[str, ...]
    allowed_changes: tuple[tuple[str, str], ...]
    version: str = VERSION

    def __post_init__(self) -> None:
        if self.version != VERSION:
            raise ValueError("scope version")
        for field in (
            "baseline_paths",
            "final_paths",
            "source_paths",
            "config_paths",
            "test_paths",
        ):
            object.__setattr__(self, field, _paths(getattr(self, field)))
        union = set(self.baseline_paths) | set(self.final_paths)
        _paths(sorted(union))
        for path in union:
            if any(
                p.casefold() in {"vendor", "generated", "node_modules", "__pycache__"}
                for p in path.split("/")
            ):
                raise ValueError("generated/vendor assets unsupported")
        roles = self.source_paths + self.config_paths + self.test_paths
        if len(set(roles)) != len(roles) or set(roles) != union:
            raise ValueError("exact source/config/test classification required")
        changes = tuple(sorted(self.allowed_changes))
        if len({p for p, _ in changes}) != len(changes):
            raise ValueError("duplicate permission")
        for p, action in changes:
            _path(p)
            expected = (
                "modify"
                if p in self.baseline_paths and p in self.final_paths
                else "delete"
                if p in self.baseline_paths
                else "add"
            )
            if p not in union or action != expected:
                raise ValueError("invalid change permission")
        required = {
            (p, "delete") for p in set(self.baseline_paths) - set(self.final_paths)
        }
        required |= {
            (p, "add") for p in set(self.final_paths) - set(self.baseline_paths)
        }
        if not required.issubset(changes):
            raise ValueError("missing add/delete permission")
        object.__setattr__(self, "allowed_changes", changes)

    @classmethod
    def from_paths(
        cls,
        *,
        baseline_paths: Iterable[str],
        final_paths: Iterable[str],
        source_paths: Iterable[str],
        config_paths: Iterable[str],
        test_paths: Iterable[str],
        allowed_changes: Iterable[tuple[str, str]],
    ) -> TrustedTreeScope:
        return cls(
            tuple(baseline_paths),
            tuple(final_paths),
            tuple(source_paths),
            tuple(config_paths),
            tuple(test_paths),
            tuple(allowed_changes),
        )

    @property
    def identity(self) -> str:
        return "ffb:tree-scope:sha256:" + _digest(_canonical(asdict(self)))


def _role(path: str, scope: TrustedTreeScope) -> str:
    for role in ("source", "config", "test"):
        if path in getattr(scope, role + "_paths"):
            return role
    raise ValueError("unclassified path")


@dataclass(frozen=True)
class SnapshotFile:
    path: str
    data: bytes
    mode: int = 0o644


@dataclass(frozen=True)
class TreeSnapshot:
    files: tuple[SnapshotFile, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "files", tuple(self.files))
        _paths(f.path for f in self.files)
        total = 0
        for f in self.files:
            if not isinstance(f.data, bytes) or f.mode not in (0o644, 0o755):
                raise ValueError("snapshot bytes or normalized mode")
            if len(f.data) > MAX_FILE_BYTES:
                raise ValueError("file limit")
            total += len(f.data)
            if total > MAX_TOTAL_BYTES:
                raise ValueError("total limit")
        for f in self.files:
            try:
                f.data.decode("utf-8")
            except UnicodeError as exc:
                raise ValueError("binary/non-UTF8 unsupported") from exc
            if b"\x00" in f.data:
                raise ValueError("binary content unsupported")
        object.__setattr__(
            self, "files", tuple(sorted(self.files, key=lambda f: f.path))
        )

    def mapping(self) -> dict[str, SnapshotFile]:
        return {f.path: f for f in self.files}


def _closure(snapshot: TreeSnapshot, scope: TrustedTreeScope, stage: str) -> None:
    if not isinstance(snapshot, TreeSnapshot) or stage not in {"baseline", "final"}:
        raise ValueError("snapshot/stage required, archives unsupported")
    if tuple(f.path for f in snapshot.files) != getattr(scope, stage + "_paths"):
        raise ValueError("scope closure mismatch")


@dataclass(frozen=True)
class TreeEntry:
    path: str
    role: str
    mode: int
    size: int
    digest: str
    type: str = "regular"


@dataclass(frozen=True)
class TreeEvidence:
    version: str
    scope_id: str
    baseline_manifest: tuple[TreeEntry, ...]
    final_manifest: tuple[TreeEntry, ...]
    baseline_manifest_id: str
    final_manifest_id: str
    patch_digest: str
    verifier_input_id: str


def _manifest(snapshot: TreeSnapshot, scope: TrustedTreeScope) -> tuple[TreeEntry, ...]:
    return tuple(
        TreeEntry(f.path, _role(f.path, scope), f.mode, len(f.data), _digest(f.data))
        for f in snapshot.files
    )


def _manifest_id(entries: tuple[TreeEntry, ...], scope: TrustedTreeScope) -> str:
    body = {
        "version": VERSION,
        "scope_id": scope.identity,
        "entries": [asdict(e) for e in entries],
    }
    return _digest(b"factoryflowbench:maintenance-tree:v1\0" + _canonical(body))


def _header(line: bytes, marker: bytes) -> str | None:
    if not line.startswith(marker) or not line.endswith(b"\n"):
        raise ValueError("matching patch headers required")
    raw = line[len(marker) : -1].split(b"\t", 1)[0]
    if raw == b"/dev/null":
        return None
    for prefix in (b"a/", b"b/", b"/opt/pristine/", b"/app/"):
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
            break
    try:
        return _path(raw.decode("ascii"))
    except UnicodeError as exc:
        raise ValueError("unsafe patch path") from exc


def _lines(data: bytes) -> list[bytes]:
    # splitlines() incorrectly treats bare CR and other UTF-8 controls as delimiters.
    chunks = data.split(b"\n")
    return [x + b"\n" for x in chunks[:-1]] + ([chunks[-1]] if chunks[-1] else [])


def _patch_result(
    baseline: TreeSnapshot, patch: bytes
) -> tuple[dict[str, bytes], set[str]]:
    if not isinstance(patch, bytes) or len(patch) > MAX_PATCH_BYTES:
        raise ValueError("patch limit")
    lines = _lines(patch)
    result = {f.path: f.data for f in baseline.files}
    seen: set[str] = set()
    i = hunks = 0
    while i < len(lines):
        framing = None
        if lines[i].startswith(b"diff -ruN "):
            # Framing only, but do not accept arbitrary command-shaped records.
            if not re.fullmatch(
                rb"diff -ruN /opt/pristine/[^\s]+ /app/[^\s]+\n", lines[i]
            ):
                raise ValueError("unsupported diff framing")
            frame = lines[i][10:-1].split(b" ")
            framing = (
                _header(b"--- " + frame[0] + b"\n", b"--- "),
                _header(b"+++ " + frame[1] + b"\n", b"+++ "),
            )
            i += 1
        if i + 1 >= len(lines):
            raise ValueError("incomplete patch headers")
        old, new = _header(lines[i], b"--- "), _header(lines[i + 1], b"+++ ")
        i += 2
        path = old or new
        if (
            path is None
            or (old is not None and new is not None and old != new)
            or path in seen
        ):
            raise ValueError("duplicate/rename patch path")
        if framing is not None and framing != (old, new):
            raise ValueError("diff framing/header mismatch")
        if old is not None and path not in result and framing is None:
            raise ValueError("missing patch preimage requires /dev/null or ruN framing")
        seen.add(path)
        if old is None and path in result:
            raise ValueError("addition preimage exists")
        # diff -ruN denotes missing paths using zero-length pre/postimages.
        before = _lines(result.get(path, b""))
        output: list[bytes] = []
        cursor = 0
        file_hunks = 0
        previous_start = -1
        while i < len(lines) and lines[i].startswith(b"@@"):
            match = re.fullmatch(
                rb"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: [^\n]*)?\n", lines[i]
            )
            if not match:
                raise ValueError("malformed hunk")
            a, ac, b, bc = (int(x) if x is not None else 1 for x in match.groups())
            start = a - 1 if ac else a
            target = b - 1 if bc else b
            if start <= previous_start or (ac == 0 and bc == 0):
                raise ValueError("duplicate or empty hunk")
            previous_start = start
            if (
                start < cursor
                or start > len(before)
                or (ac and a == 0)
                or (bc and b == 0)
            ):
                raise ValueError("overlapping/out-of-range hunk")
            output.extend(before[cursor:start])
            if target != len(output):
                raise ValueError("hunk postimage position")
            cursor = start
            i += 1
            removed = added = 0
            hunks += 1
            file_hunks += 1
            if hunks > MAX_PATCH_HUNKS:
                raise ValueError("hunk limit")
            while removed < ac or added < bc:
                if i >= len(lines) or lines[i][:1] not in (b" ", b"+", b"-"):
                    raise ValueError("hunk line count")
                kind, payload = lines[i][:1], lines[i][1:]
                if not payload.endswith(b"\n"):
                    raise ValueError(
                        "unterminated patch record requires no-newline marker"
                    )
                i += 1
                if i < len(lines) and lines[i] == b"\\ No newline at end of file\n":
                    payload = payload[:-1]
                    i += 1
                if kind in (b" ", b"-"):
                    if cursor >= len(before) or before[cursor] != payload:
                        raise ValueError("hunk preimage mismatch")
                    cursor += 1
                    removed += 1
                if kind in (b" ", b"+"):
                    output.append(payload)
                    added += 1
                if removed > ac or added > bc:
                    raise ValueError("hunk line count overflow")
            # A nonterminal unterminated line cannot represent file bytes.
            if any(not line.endswith(b"\n") for line in output[:-1]):
                raise ValueError("nonterminal no-newline marker")
        # Header-only records express only declared empty add/delete.
        if not file_hunks and old is not None and new is not None:
            raise ValueError("patch has no hunks")
        output.extend(before[cursor:])
        if any(not line.endswith(b"\n") for line in output[:-1]):
            raise ValueError("nonterminal no-newline marker")
        data = b"".join(output)
        if new is None:
            if path not in result or data:
                raise ValueError("deletion postimage mismatch")
            del result[path]
        else:
            result[path] = data
    return result, seen


def build_tree_evidence(
    baseline: TreeSnapshot,
    final: TreeSnapshot,
    *,
    scope: TrustedTreeScope,
    patch: bytes,
) -> TreeEvidence:
    """Build from independent complete snapshots, never inferred from one root."""
    _closure(baseline, scope, "baseline")
    _closure(final, scope, "final")
    before, after = baseline.mapping(), final.mapping()
    permissions = set(scope.allowed_changes)
    for path in before.keys() | after.keys():
        if path in before and path in after:
            if before[path].mode != after[path].mode:
                raise ValueError("mode changes unsupported")
            action = "modify" if before[path].data != after[path].data else None
        else:
            action = "delete" if path in before else "add"
        if action and (path, action) not in permissions:
            raise ValueError("out-of-scope change")
        if action and path in after and after[path].mode == 0o755:
            raise ValueError("changed executable asset unsupported")
    reconstructed, patched = _patch_result(baseline, patch)
    changed = {
        p
        for p in before.keys() | after.keys()
        if p not in before or p not in after or before[p].data != after[p].data
    }
    if patched != changed:
        raise ValueError("patch must account for exactly changed paths")
    # ruN deletion has an empty postimage, disambiguated only by trusted scope.
    for path in set(before) - set(after):
        if reconstructed.get(path) == b"":
            del reconstructed[path]
    if reconstructed != {p: f.data for p, f in after.items()}:
        raise ValueError("patch final postimage/closure mismatch")
    bm, fm = _manifest(baseline, scope), _manifest(final, scope)
    bid, fid = _manifest_id(bm, scope), _manifest_id(fm, scope)
    return TreeEvidence(VERSION, scope.identity, bm, fm, bid, fid, _digest(patch), fid)


def verify_tree_correspondence(
    evidence: TreeEvidence,
    baseline: TreeSnapshot,
    final: TreeSnapshot,
    *,
    scope: TrustedTreeScope,
    patch: bytes,
) -> bool:
    """The baseline argument must be independently retained trusted bytes.

    A receipt, including its self-hashes, is not baseline authority.
    """
    expected = build_tree_evidence(baseline, final, scope=scope, patch=patch)
    if evidence != expected:
        raise ValueError(
            "evidence differs from independently recomputed correspondence"
        )
    return True


@dataclass(frozen=True)
class PrivateTreeCapability:
    """Caller-owned open descriptor, expected (device,inode), exact child names.

    No path-based minting helper exists: the trusted owner must open its private
    directory without following ancestors and independently retain its identity.
    The descriptor remains caller-owned and must stay open throughout operations.
    """

    fd: int
    device: int
    inode: int
    children: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "children", tuple(self.children))

    def validate(self) -> None:
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
            raise ValueError("no-follow capability unavailable")
        if os.open not in os.supports_dir_fd:
            raise ValueError("descriptor-relative operations unavailable")
        _paths(self.children)
        if any("/" in p for p in self.children):
            raise ValueError("capability requires exact direct children")
        st = os.fstat(self.fd)
        _directory(st)
        if (st.st_dev, st.st_ino) != (self.device, self.inode):
            raise ValueError("capability identity mismatch")


def _directory(st: os.stat_result) -> None:
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise ValueError("unsafe or foreign private directory")


def _regular(st: os.stat_result) -> None:
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
        raise ValueError("special/hardlink/foreign file")
    if st.st_mode & 0o7022:
        raise ValueError("unsafe file mode")
    if st.st_size > MAX_FILE_BYTES:
        raise ValueError("file limit")


def _stamp(st: os.stat_result) -> tuple[int, ...]:
    return (
        st.st_dev,
        st.st_ino,
        st.st_mode,
        st.st_uid,
        st.st_nlink,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
    )


def _open_child(parent: int, name: str, *, directory: bool) -> int:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    if directory:
        flags |= os.O_DIRECTORY
    return os.open(name, flags, dir_fd=parent)


def capture_tree(
    root: str,
    scope: TrustedTreeScope,
    *,
    owned_parent: PrivateTreeCapability,
    stage: str = "final",
) -> TreeSnapshot:
    """Capture a named child of an explicit trusted parent, once, via descriptors."""
    if not isinstance(owned_parent, PrivateTreeCapability):
        raise ValueError("private parent capability required")  # noqa: TRY004 - admission denial
    owned_parent.validate()
    _path(root)
    if (
        "/" in root
        or root not in owned_parent.children
        or stage not in {"baseline", "final"}
    ):
        raise ValueError("root outside capability namespace")
    expected = getattr(scope, stage + "_paths")
    expected_dirs = {
        "/".join(p.split("/")[:i])
        for p in expected
        for i in range(1, len(p.split("/")))
    }
    try:
        with ExitStack() as stack:

            def opened(parent: int, name: str, directory: bool) -> int:
                fd = _open_child(parent, name, directory=directory)
                stack.callback(os.close, fd)
                return fd

            root_fd = opened(owned_parent.fd, root, True)
            _directory(os.fstat(root_fd))
            records: list[tuple[str, int, os.stat_result]] = []
            directories: list[tuple[int, os.stat_result]] = []
            total = 0

            def walk(fd: int, prefix: str) -> None:
                nonlocal total
                initial = os.fstat(fd)
                _directory(initial)
                directories.append((fd, initial))
                names: list[str] = []
                # Stop enumeration at the trusted bound, not after allocating a foreign listing.
                with os.scandir(fd) as iterator:
                    for entry in iterator:
                        if len(names) >= MAX_FILES + len(expected_dirs):
                            raise ValueError("entry limit")
                        names.append(entry.name)
                _paths(names)
                for name in sorted(names):
                    path = prefix + name
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    is_dir = stat.S_ISDIR(st.st_mode)
                    if is_dir:
                        _directory(st)
                        if path not in expected_dirs:
                            raise ValueError("unsupported directory/scope closure")
                    else:
                        _regular(st)
                        if path not in expected:
                            raise ValueError(
                                "unsupported generated/vendor/unclassified scope path"
                            )
                    child = opened(fd, name, is_dir)
                    if _stamp(os.fstat(child)) != _stamp(st):
                        raise ValueError("entry changed during open")
                    if is_dir:
                        walk(child, path + "/")
                    else:
                        total += st.st_size
                        if total > MAX_TOTAL_BYTES or len(records) >= MAX_FILES:
                            raise ValueError("total/file limit")
                        records.append((path, child, st))

            walk(root_fd, "")
            if tuple(sorted(p for p, _, _ in records)) != expected:
                raise ValueError("scope closure missing")
            files = []
            for path, fd, initial in records:
                if _stamp(os.fstat(fd)) != _stamp(initial):
                    raise ValueError("file changed before read")
                chunks = []
                remaining = initial.st_size
                while remaining:
                    chunk = os.read(fd, min(65536, remaining))
                    if not chunk:
                        raise ValueError("short/unstable read")
                    chunks.append(chunk)
                    remaining -= len(chunk)
                if os.read(fd, 1) or _stamp(os.fstat(fd)) != _stamp(initial):
                    raise ValueError("file changed during read")
                files.append(
                    SnapshotFile(
                        path,
                        b"".join(chunks),
                        0o755 if initial.st_mode & 0o111 else 0o644,
                    )
                )
            for _, fd, initial in records:
                if _stamp(os.fstat(fd)) != _stamp(initial):
                    raise ValueError("file changed before capture completion")
            for fd, initial in directories:
                if _stamp(os.fstat(fd)) != _stamp(initial):
                    raise ValueError("directory changed during capture")
            if _stamp(
                os.stat(root, dir_fd=owned_parent.fd, follow_symlinks=False)
            ) != _stamp(os.fstat(root_fd)):
                raise ValueError("root changed during capture")
            owned_parent.validate()
            return TreeSnapshot(tuple(files))
    except OSError as exc:
        raise ValueError("unsafe or unstable descriptor capture") from exc


class StagingFailure(ValueError):
    """Exclusive owned partial destination retained, never successful evidence."""


def materialize_tree(
    source: TreeSnapshot,
    destination: str,
    *,
    scope: TrustedTreeScope,
    owned_parent: PrivateTreeCapability,
    baseline: TreeSnapshot,
    patch: bytes,
) -> None:
    """Write validated immutable final bytes into one exclusive private child.

    Return is the publication boundary. On failure the exclusive partial child is
    retained for caller diagnostics, never removed, replaced, or reported as success.
    """
    build_tree_evidence(baseline, source, scope=scope, patch=patch)
    if not isinstance(owned_parent, PrivateTreeCapability):
        raise ValueError("private parent capability required")  # noqa: TRY004 - admission denial
    owned_parent.validate()
    _path(destination)
    if "/" in destination or destination not in owned_parent.children:
        raise ValueError("destination outside private capability namespace")
    created = False
    try:
        os.mkdir(destination, mode=0o700, dir_fd=owned_parent.fd)
        created = True
        with ExitStack() as stack:
            fd = _open_child(owned_parent.fd, destination, directory=True)
            stack.callback(os.close, fd)
            root_st = os.fstat(fd)
            _directory(root_st)
            directories = {"": fd}
            for file in source.files:
                parts = file.path.split("/")
                for i in range(1, len(parts)):
                    name = "/".join(parts[:i])
                    if name not in directories:
                        parent = directories["/".join(parts[: i - 1])]
                        os.mkdir(parts[i - 1], mode=0o700, dir_fd=parent)
                        child = _open_child(parent, parts[i - 1], directory=True)
                        stack.callback(os.close, child)
                        directories[name] = child
                parent = directories["/".join(parts[:-1])]
                out = os.open(
                    parts[-1],
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    file.mode,
                    dir_fd=parent,
                )
                try:
                    view = memoryview(file.data)
                    while view:
                        count = os.write(out, view)
                        if count <= 0:
                            raise OSError("short write")
                        view = view[count:]
                    os.fchmod(out, file.mode)
                finally:
                    os.close(out)
            owned_parent.validate()
            current = os.stat(
                destination, dir_fd=owned_parent.fd, follow_symlinks=False
            )
            if (current.st_dev, current.st_ino) != (root_st.st_dev, root_st.st_ino):
                raise ValueError("destination replaced")
            # Verify actual output via the same no-follow capture, never a path reread.
            if capture_tree(destination, scope, owned_parent=owned_parent) != source:
                raise ValueError("staged output mismatch")
    except (OSError, ValueError) as exc:
        if created:
            raise StagingFailure(
                "owned partial destination retained; publication failed"
            ) from exc
        raise ValueError("destination exists or private staging denied") from exc
