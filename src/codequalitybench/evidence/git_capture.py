"""Sanitized allowlisted Git capture for trusted synthetic repositories.

This module has no network-capable command and retains no raw ``.git`` tree.
Every subprocess uses an explicit argument array and a fixed, credential-free
environment. Artifact bytes are returned to the caller for descriptor creation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from codequalitybench.evidence.workspace import (
    build_workspace_archive,
    workspace_identity,
)
from codequalitybench.identity import make_evidence_identity

_OBJECT_ID = re.compile(r"^[0-9a-f]{40}$")
_IDENTITY = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
_SAFE_EMAIL = re.compile(r"^[A-Za-z0-9._+-]+@example\.invalid$")
_LFS_POINTER = re.compile(
    rb"\Aversion https://git-lfs\.github\.com/spec/v1\n"
    rb"oid sha256:([0-9a-f]{64})\nsize ([0-9]+)\n?\Z"
)
_ALLOWED_COMMANDS = frozenset(
    {
        "--version",
        "rev-parse",
        "merge-base",
        "show",
        "log",
        "for-each-ref",
        "status",
        "diff",
        "format-patch",
        "ls-files",
        "bundle",
        "update-ref",
    }
)


class GitCaptureError(ValueError):
    """Non-echoing fail-closed capture diagnostic."""


@dataclass(frozen=True, slots=True)
class CapturedComponent:
    name: str
    payload: bytes
    media_type: str
    sha256: str
    size: int

    @classmethod
    def create(cls, name: str, payload: bytes, media_type: str) -> CapturedComponent:
        return cls(
            name=name,
            payload=payload,
            media_type=media_type,
            sha256="sha256:" + hashlib.sha256(payload).hexdigest(),
            size=len(payload),
        )

    def identity_metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "sha256": self.sha256,
            "size": self.size,
            "media_type": self.media_type,
        }


@dataclass(frozen=True, slots=True)
class GitCaptureResult:
    id: str
    source_snapshot_id: str
    base_commit: str
    source_final_commit: str
    retained_final_commit: str
    final_tree: str
    sanitized_refs: tuple[Mapping[str, str], ...]
    commit_graph: tuple[Mapping[str, str], ...]
    workspace_state: tuple[Mapping[str, str], ...]
    submodules: tuple[Mapping[str, str], ...]
    lfs_pointers: tuple[Mapping[str, str], ...]
    components: Mapping[str, CapturedComponent]
    canonical_workspace_identity: str
    bundle_heads: tuple[str, ...]
    git_version: str
    network_commands: tuple[str, ...] = ()
    workspace_identity_algorithm: str = "ffb-workspace-v1"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "sanitized_refs",
            tuple(MappingProxyType(dict(v)) for v in self.sanitized_refs),
        )
        object.__setattr__(
            self,
            "commit_graph",
            tuple(MappingProxyType(dict(v)) for v in self.commit_graph),
        )
        object.__setattr__(
            self,
            "workspace_state",
            tuple(MappingProxyType(dict(v)) for v in self.workspace_state),
        )
        object.__setattr__(
            self,
            "submodules",
            tuple(MappingProxyType(dict(v)) for v in self.submodules),
        )
        object.__setattr__(
            self,
            "lfs_pointers",
            tuple(MappingProxyType(dict(v)) for v in self.lfs_pointers),
        )
        object.__setattr__(self, "components", MappingProxyType(dict(self.components)))

    def identity_record(self) -> dict[str, Any]:
        return {
            "record_kind": "git-evidence-bundle",
            "schema_version": "1.0.0",
            "source_snapshot_id": self.source_snapshot_id,
            "base_commit": self.base_commit,
            "source_final_commit": self.source_final_commit,
            "retained_final_commit": self.retained_final_commit,
            "final_tree": self.final_tree,
            "sanitized_refs": [dict(item) for item in self.sanitized_refs],
            "commit_graph": [dict(item) for item in self.commit_graph],
            "workspace_state": [dict(item) for item in self.workspace_state],
            "submodules": [dict(item) for item in self.submodules],
            "lfs_pointers": [dict(item) for item in self.lfs_pointers],
            "components": [
                self.components[name].identity_metadata()
                for name in sorted(self.components)
            ],
            "canonical_workspace_identity": self.canonical_workspace_identity,
            "workspace_identity_algorithm": self.workspace_identity_algorithm,
            "bundle_heads": list(self.bundle_heads),
            "git_version": self.git_version,
        }

    def identity_payload(self) -> bytes:
        return json.dumps(
            self.identity_record(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()

    def with_component_payload(self, name: str, payload: bytes) -> GitCaptureResult:
        if name not in self.components:
            raise KeyError(name)
        components = dict(self.components)
        # Preserve the accepted digest and size so validation detects altered bytes.
        components[name] = replace(components[name], payload=payload)
        return replace(self, components=components)

    def with_workspace_identity(self, identity: str) -> GitCaptureResult:
        return replace(self, canonical_workspace_identity=identity)


def _environment() -> dict[str, str]:
    executable_path = os.environ.get("PATH", "/usr/bin:/bin")
    return {
        "PATH": executable_path,
        "HOME": os.devnull,
        "XDG_CONFIG_HOME": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PAGER": "cat",
        "PAGER": "cat",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "TZ": "UTC",
    }


def _git(repo: Path, *arguments: str, input_bytes: bytes | None = None) -> bytes:
    if not arguments or arguments[0] not in _ALLOWED_COMMANDS:
        raise GitCaptureError("FFB-GIT-COMMAND-NOT-ALLOWLISTED")
    command = [
        "git",
        "-c",
        "color.ui=false",
        "-c",
        "core.pager=cat",
        "-c",
        "diff.noprefix=false",
        "-c",
        "core.attributesfile=/dev/null",
        *arguments,
    ]
    completed = subprocess.run(
        command,
        cwd=repo,
        env=_environment(),
        input=input_bytes,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise GitCaptureError(f"FFB-GIT-COMMAND-FAILED:{arguments[0]}")
    return completed.stdout


def _require_capability(repo: Path) -> str:
    value = _git(repo, "--version").decode("ascii", "replace").strip()
    match = re.search(r"([0-9]+)\.([0-9]+)\.([0-9]+)", value)
    if match is None or tuple(map(int, match.groups())) < (2, 43, 0):
        raise GitCaptureError("FFB-GIT-UNSUPPORTED-CAPABILITY")
    return match.group(0)


def _require_commit(repo: Path, value: str, field: str) -> str:
    if _OBJECT_ID.fullmatch(value) is None:
        raise GitCaptureError(f"FFB-GIT-FULL_OBJECT_ID:{field}")
    try:
        resolved = _git(repo, "rev-parse", "--verify", f"{value}^{{commit}}")
    except GitCaptureError as exc:
        raise GitCaptureError(f"FFB-GIT-MISSING_OBJECT:{field}") from exc
    exact = resolved.decode("ascii").strip()
    if exact != value:
        raise GitCaptureError(f"FFB-GIT-IDENTITY_MISMATCH:{field}")
    return exact


def _require_available_evidence_refs(repo: Path) -> None:
    existing = {
        line.decode("utf-8", "strict")
        for line in _git(
            repo,
            "for-each-ref",
            "--format=%(refname)",
            "refs/evidence/base",
            "refs/evidence/final",
        ).splitlines()
    }
    if existing:
        raise GitCaptureError("FFB-GIT-EVIDENCE_REF_COLLISION")


def _validate_commit_metadata(
    repo: Path, base: str, final: str
) -> tuple[Mapping[str, str], ...]:
    later = _git(
        repo,
        "log",
        "--reverse",
        "--format=%H",
        f"{base}..{final}",
    )
    commit_ids = [base, *(line.decode("ascii") for line in later.splitlines() if line)]
    records: list[Mapping[str, str]] = []
    for commit_id in commit_ids:
        line = _git(
            repo,
            "show",
            "-s",
            "--format=%H%x09%P%x09%T%x09%an%x09%ae%x09%cn%x09%ce%x09%s",
            commit_id,
        ).strip()
        chunk = line.split(b"\t")
        if len(chunk) != 8:
            raise GitCaptureError("FFB-GIT-UNSAFE_COMMIT_METADATA")
        decoded = [item.decode("utf-8", "strict").strip() for item in chunk]
        (
            commit,
            parents,
            tree,
            author,
            author_email,
            committer,
            committer_email,
            subject,
        ) = decoded
        if (
            not _SAFE_EMAIL.fullmatch(author_email)
            or not _SAFE_EMAIL.fullmatch(committer_email)
            or any(
                token in author + committer + subject
                for token in ("/home/", "\\", "@http", "Authorization:")
            )
            or "\n" in subject
        ):
            raise GitCaptureError("FFB-GIT-UNSAFE_COMMIT_METADATA")
        records.append(
            MappingProxyType(
                {
                    "commit": commit,
                    "parents": parents,
                    "tree": tree,
                    "author": author,
                    "author_email": author_email,
                    "committer": committer,
                    "committer_email": committer_email,
                    "subject": subject,
                }
            )
        )
    if not records or records[0]["commit"] != base or records[-1]["commit"] != final:
        raise GitCaptureError("FFB-GIT-INCOMPLETE_COMMIT_GRAPH")
    return tuple(records)


def _parse_status(payload: bytes) -> tuple[Mapping[str, str], ...]:
    parts = payload.split(b"\x00")
    result: list[Mapping[str, str]] = []
    index = 0
    while index < len(parts):
        item = parts[index]
        index += 1
        if not item:
            continue
        prefix = item[:2].decode("ascii")
        path = item[3:].decode("utf-8", "surrogateescape")
        if prefix == "??":
            result.append(MappingProxyType({"path": path, "state": "untracked"}))
            continue
        if prefix[0] in "RC":
            if index < len(parts) and parts[index]:
                original = parts[index].decode("utf-8", "surrogateescape")
                index += 1
                result.append(
                    MappingProxyType(
                        {"path": path, "state": "renamed", "source_path": original}
                    )
                )
            continue
        if prefix[0] != " ":
            state = "deleted" if prefix[0] == "D" else "staged"
            result.append(MappingProxyType({"path": path, "state": state}))
        if prefix[1] != " ":
            state = "deleted" if prefix[1] == "D" else "unstaged"
            result.append(MappingProxyType({"path": path, "state": state}))
    return tuple(sorted(result, key=lambda item: (item["path"], item["state"])))


def _submodules(repo: Path) -> tuple[Mapping[str, str], ...]:
    output = _git(repo, "ls-files", "-s", "-z")
    result: list[Mapping[str, str]] = []
    for item in output.split(b"\x00"):
        if not item:
            continue
        metadata, path_bytes = item.split(b"\t", 1)
        mode, object_id, _stage = metadata.decode("ascii").split()
        if mode == "160000":
            result.append(
                MappingProxyType(
                    {
                        "path": path_bytes.decode("utf-8", "surrogateescape"),
                        "gitlink": object_id,
                        "worktree": "not_embedded",
                    }
                )
            )
    return tuple(sorted(result, key=lambda item: item["path"]))


def _lfs_pointers(repo: Path) -> tuple[Mapping[str, str], ...]:
    result: list[Mapping[str, str]] = []
    for path in sorted(repo.rglob("*")):
        if (
            ".git" in path.relative_to(repo).parts
            or not path.is_file()
            or path.is_symlink()
        ):
            continue
        if path.stat().st_size > 1024:
            continue
        match = _LFS_POINTER.fullmatch(path.read_bytes())
        if match:
            result.append(
                MappingProxyType(
                    {
                        "path": path.relative_to(repo).as_posix(),
                        "oid": "sha256:" + match.group(1).decode(),
                        "size": match.group(2).decode(),
                        "object_state": "pointer_only",
                    }
                )
            )
    return tuple(result)


def _metadata_bytes(
    *,
    base: str,
    final: str,
    final_tree: str,
    refs: tuple[Mapping[str, str], ...],
    graph: tuple[Mapping[str, str], ...],
    status: tuple[Mapping[str, str], ...],
    submodules: tuple[Mapping[str, str], ...],
    lfs: tuple[Mapping[str, str], ...],
) -> bytes:
    return json.dumps(
        {
            "base_commit": base,
            "retained_final_commit": final,
            "final_tree": final_tree,
            "sanitized_refs": [dict(value) for value in refs],
            "commit_graph": [dict(value) for value in graph],
            "workspace_state": [dict(value) for value in status],
            "submodules": [dict(value) for value in submodules],
            "lfs_pointers": [dict(value) for value in lfs],
            "excluded_git_metadata": [
                "config",
                "remotes",
                "hooks",
                "reflogs",
                "alternates",
                "locks",
                "sockets",
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def capture_git_evidence(
    repository: Path,
    base_commit: str,
    final_commit: str,
    *,
    source_snapshot_id: str,
) -> GitCaptureResult:
    """Capture portable evidence from one trusted local synthetic repository."""

    repository = Path(repository).resolve()
    if not repository.is_dir() or not (repository / ".git").is_dir():
        raise GitCaptureError("FFB-GIT-NOT_TRUSTED_REPOSITORY")
    if _IDENTITY.fullmatch(source_snapshot_id) is None:
        raise GitCaptureError("FFB-GIT-INVALID_SOURCE_SNAPSHOT_ID")
    git_version = _require_capability(repository)
    base = _require_commit(repository, base_commit, "base")
    final = _require_commit(repository, final_commit, "final")
    try:
        _git(repository, "merge-base", "--is-ancestor", base, final)
    except GitCaptureError as exc:
        raise GitCaptureError("FFB-GIT-UNREACHABLE_FINAL") from exc

    graph = _validate_commit_metadata(repository, base, final)
    final_tree = _git(repository, "rev-parse", f"{final}^{{tree}}").decode().strip()
    refs = (
        MappingProxyType({"name": "refs/evidence/base", "target": base}),
        MappingProxyType({"name": "refs/evidence/final", "target": final}),
    )
    _require_available_evidence_refs(repository)
    status = _parse_status(
        _git(repository, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    )
    submodules = _submodules(repository)
    lfs = _lfs_pointers(repository)

    with tempfile.TemporaryDirectory(prefix="ffb-git-capture-") as temporary:
        bundle_path = Path(temporary) / "evidence.bundle"
        created_refs: list[str] = []
        try:
            _git(repository, "update-ref", "refs/evidence/base", base)
            created_refs.append("refs/evidence/base")
            _git(repository, "update-ref", "refs/evidence/final", final)
            created_refs.append("refs/evidence/final")
            _git(
                repository,
                "bundle",
                "create",
                str(bundle_path),
                "refs/evidence/base",
                "refs/evidence/final",
            )
            _git(repository, "bundle", "verify", str(bundle_path))
            bundle = bundle_path.read_bytes()
            heads_output = _git(repository, "bundle", "list-heads", str(bundle_path))
        finally:
            for ref in reversed(created_refs):
                _git(repository, "update-ref", "-d", ref)
    listed_heads = tuple(
        sorted(
            line.split()[0].decode("ascii")
            for line in heads_output.splitlines()
            if line
        )
    )
    if set(listed_heads) != {base, final}:
        raise GitCaptureError("FFB-GIT-BUNDLE_HEAD_MISMATCH")

    format_patch = _git(
        repository,
        "format-patch",
        "--stdout",
        "--binary",
        "--full-index",
        "--no-stat",
        f"{base}..{final}",
    )
    index_patch = _git(
        repository, "diff", "--cached", "--binary", "--full-index", "--no-color", final
    )
    worktree_patch = _git(repository, "diff", "--binary", "--full-index", "--no-color")
    canonical_diff = _git(
        repository, "diff", "--binary", "--full-index", "--no-color", base
    )
    archive = build_workspace_archive(repository)
    metadata = _metadata_bytes(
        base=base,
        final=final,
        final_tree=final_tree,
        refs=refs,
        graph=graph,
        status=status,
        submodules=submodules,
        lfs=lfs,
    )
    components = {
        "git_bundle": CapturedComponent.create(
            "git_bundle", bundle, "application/x-git-bundle"
        ),
        "format_patch": CapturedComponent.create(
            "format_patch", format_patch, "text/x-diff"
        ),
        "index_patch": CapturedComponent.create(
            "index_patch", index_patch, "text/x-diff"
        ),
        "worktree_patch": CapturedComponent.create(
            "worktree_patch", worktree_patch, "text/x-diff"
        ),
        "canonical_diff": CapturedComponent.create(
            "canonical_diff", canonical_diff, "text/x-diff"
        ),
        "workspace_archive": CapturedComponent.create(
            "workspace_archive", archive, "application/x-tar"
        ),
        "metadata": CapturedComponent.create("metadata", metadata, "application/json"),
    }
    provisional = GitCaptureResult(
        id="ffb:git-evidence-bundle:sha256:" + "0" * 64,
        source_snapshot_id=source_snapshot_id,
        base_commit=base,
        source_final_commit=final,
        retained_final_commit=final,
        final_tree=final_tree,
        sanitized_refs=refs,
        commit_graph=graph,
        workspace_state=status
        + tuple(
            MappingProxyType({"path": item["path"], "state": "submodule"})
            for item in submodules
        )
        + tuple(
            MappingProxyType({"path": item["path"], "state": "lfs_pointer"})
            for item in lfs
        ),
        submodules=submodules,
        lfs_pointers=lfs,
        components=components,
        canonical_workspace_identity=workspace_identity(repository),
        bundle_heads=tuple(sorted({base, final})),
        git_version=git_version,
    )
    record = provisional.identity_record()
    return replace(
        provisional, id=make_evidence_identity("git-evidence-bundle", record)
    )


__all__ = (
    "CapturedComponent",
    "GitCaptureError",
    "GitCaptureResult",
    "capture_git_evidence",
)
