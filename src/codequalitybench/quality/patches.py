"""Pure deterministic parsing of retained Git-style patch bytes and tree manifests."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class PatchFile:
    path: str
    old_path: str | None
    additions: int
    deletions: int
    change_type: str
    binary: bool = False
    old_mode: str | None = None
    new_mode: str | None = None
    no_terminal_newline: bool = False
    added_lines: tuple[str, ...] = ()
    deleted_lines: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PatchGeometry:
    files: tuple[PatchFile, ...]
    additions: int
    deletions: int
    net_change: int
    modules: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TreeComparison:
    matches: bool
    changed_paths: tuple[str, ...]
    conflicts: tuple[str, ...]


def _path(value: str) -> str:
    value = value.strip()
    if value == "/dev/null":
        return value
    if value.startswith('"'):
        try:
            value = shlex.split(value)[0]
        except ValueError:
            value = value.strip('"')
    if value.startswith(("a/", "b/")):
        return value[2:]
    for prefix in ("/opt/pristine/", "/app/"):
        if value.startswith(prefix):
            return value[len(prefix) :]
    return value


def parse_patch(content: bytes) -> PatchGeometry:
    """Parse exact retained bytes without invoking Git or normalizing the workspace."""

    text = content.decode("utf-8", errors="surrogateescape").replace("\r\n", "\n")
    lines = text.splitlines()
    files: list[PatchFile] = []
    current: dict[str, Any] | None = None
    in_hunk = False

    def finish() -> None:
        nonlocal current
        if current is None:
            return
        old_path = current["old_path"]
        path = current["path"]
        change_type = current["change_type"]
        if change_type == "modify":
            if old_path in {None, "/dev/null"}:
                change_type = "create"
            elif path == "/dev/null":
                change_type = "delete"
                path = old_path
            elif current["old_mode"] != current["new_mode"] and not (
                current["added"] or current["deleted"]
            ):
                change_type = "mode"
        files.append(
            PatchFile(
                path=path,
                old_path=None if old_path == "/dev/null" else old_path,
                additions=len(current["added"]),
                deletions=len(current["deleted"]),
                change_type=change_type,
                binary=current["binary"],
                old_mode=current["old_mode"],
                new_mode=current["new_mode"],
                no_terminal_newline=current["no_newline"],
                added_lines=tuple(current["added"]),
                deleted_lines=tuple(current["deleted"]),
            )
        )
        current = None

    for line in lines:
        if line.startswith("diff --git "):
            finish()
            try:
                parts = shlex.split(line[len("diff --git ") :])
            except ValueError:
                parts = line[len("diff --git ") :].split()
            old = _path(parts[0]) if parts else None
            new = _path(parts[1]) if len(parts) > 1 else old
            current = {
                "old_path": old,
                "path": new,
                "change_type": "modify",
                "binary": False,
                "old_mode": None,
                "new_mode": None,
                "no_newline": False,
                "added": [],
                "deleted": [],
            }
            in_hunk = False
            continue
        if line.startswith("diff -ruN "):
            finish()
            try:
                parts = shlex.split(line[len("diff -ruN ") :])
            except ValueError:
                parts = line[len("diff -ruN ") :].split()
            old = _path(parts[0]) if parts else None
            new = _path(parts[1]) if len(parts) > 1 else old
            current = {
                "old_path": old,
                "path": new,
                "change_type": "modify",
                "binary": False,
                "old_mode": None,
                "new_mode": None,
                "no_newline": False,
                "added": [],
                "deleted": [],
            }
            in_hunk = False
            continue
        if current is None:
            continue
        if line.startswith("rename from "):
            current["old_path"] = _path(line[12:])
            current["change_type"] = "rename"
        elif line.startswith("rename to "):
            current["path"] = _path(line[10:])
            current["change_type"] = "rename"
        elif line.startswith("copy from "):
            current["old_path"] = _path(line[10:])
            current["change_type"] = "copy"
        elif line.startswith("copy to "):
            current["path"] = _path(line[8:])
            current["change_type"] = "copy"
        elif line.startswith("old mode "):
            current["old_mode"] = line[9:].strip()
        elif line.startswith("new mode "):
            current["new_mode"] = line[9:].strip()
        elif line.startswith("new file mode "):
            current["new_mode"] = line[14:].strip()
            current["change_type"] = "create"
        elif line.startswith("deleted file mode "):
            current["old_mode"] = line[18:].strip()
            current["change_type"] = "delete"
        elif line.startswith(("Binary files ", "GIT binary patch")):
            current["binary"] = True
        elif line.startswith("--- "):
            current["old_path"] = _path(line[4:].split("\t", 1)[0])
        elif line.startswith("+++ "):
            current["path"] = _path(line[4:].split("\t", 1)[0])
        elif line.startswith("@@"):
            in_hunk = True
        elif line == r"\ No newline at end of file":
            current["no_newline"] = True
        elif in_hunk and line.startswith("+") and not line.startswith("+++"):
            current["added"].append(line[1:])
        elif in_hunk and line.startswith("-") and not line.startswith("---"):
            current["deleted"].append(line[1:])
    finish()
    ordered = tuple(sorted(files, key=lambda item: (item.path, item.old_path or "")))
    additions = sum(item.additions for item in ordered)
    deletions = sum(item.deletions for item in ordered)
    modules = tuple(
        sorted({item.path.split("/", 1)[0] for item in ordered if "/" in item.path})
    )
    return PatchGeometry(ordered, additions, deletions, additions - deletions, modules)


def compare_patch_to_trees(
    geometry: PatchGeometry, baseline: dict[str, Any], final: dict[str, Any]
) -> TreeComparison:
    """Compare path-level patch observations with explicit retained tree manifests."""

    before = baseline.get("files") if isinstance(baseline, dict) else None
    after = final.get("files") if isinstance(final, dict) else None
    if not isinstance(before, dict) or not isinstance(after, dict):
        return TreeComparison(
            False, (), ("tree manifest files are unavailable or invalid",)
        )
    tree_paths = tuple(
        sorted(
            path
            for path in set(before) | set(after)
            if before.get(path) != after.get(path)
        )
    )
    patch_paths = tuple(sorted(item.path for item in geometry.files))
    conflicts: list[str] = []
    if patch_paths != tree_paths:
        conflicts.append(
            f"patch paths {patch_paths!r} differ from tree paths {tree_paths!r}"
        )
    for item in geometry.files:
        if item.binary or item.change_type in {"rename", "copy", "mode"}:
            continue
        old = before.get(item.old_path or item.path, "")
        new = after.get(item.path, "")
        if isinstance(old, str) and isinstance(new, str):
            old_lines = old.splitlines()
            new_lines = new.splitlines()
            removed = tuple(line for line in old_lines if line not in new_lines)
            added = tuple(line for line in new_lines if line not in old_lines)
            if removed != item.deleted_lines or added != item.added_lines:
                conflicts.append(f"line observations differ for {item.path}")
    return TreeComparison(not conflicts, tree_paths, tuple(sorted(conflicts)))
