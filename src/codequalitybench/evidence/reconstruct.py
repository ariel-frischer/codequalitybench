"""Fresh offline reconstruction of accepted portable Git evidence."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codequalitybench.evidence.git_capture import GitCaptureResult
from codequalitybench.evidence.models import ReconstructionReceipt
from codequalitybench.evidence.workspace import (
    extract_workspace_archive,
    workspace_identity,
)
from codequalitybench.identity import make_evidence_identity


class ReconstructionError(ValueError):
    """Safe deterministic reconstruction failure."""


@dataclass(frozen=True, slots=True)
class ReconstructionResult:
    receipt: ReconstructionReceipt
    base_commit: str
    final_commit: str
    final_tree: str
    workspace_identity: str
    status: tuple[tuple[str, str], ...]
    verified: bool = True

    def identity_payload(self) -> bytes:
        return json.dumps(
            {
                "base_commit": self.base_commit,
                "final_commit": self.final_commit,
                "final_tree": self.final_tree,
                "workspace_identity": self.workspace_identity,
                "status": list(self.status),
                "verified": self.verified,
                "receipt": self.receipt.to_dict(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


def _environment() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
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
    allowed = {
        "init",
        "bundle",
        "update-ref",
        "checkout",
        "apply",
        "rev-parse",
        "merge-base",
        "status",
        "format-patch",
        "log",
    }
    if not arguments or arguments[0] not in allowed:
        raise ReconstructionError("FFB-RECONSTRUCTION-COMMAND-NOT-ALLOWLISTED")
    completed = subprocess.run(
        [
            "git",
            "-c",
            "color.ui=false",
            "-c",
            "core.pager=cat",
            "-c",
            "core.attributesfile=/dev/null",
            *arguments,
        ],
        cwd=repo,
        env=_environment(),
        input=input_bytes,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise ReconstructionError(f"FFB-RECONSTRUCTION-COMMAND-FAILED:{arguments[0]}")
    return completed.stdout


def _validate_components(captured: GitCaptureResult) -> tuple[str, ...]:
    descriptor_ids: list[str] = []
    for name in sorted(captured.components):
        component = captured.components[name]
        digest = "sha256:" + hashlib.sha256(component.payload).hexdigest()
        if digest != component.sha256 or len(component.payload) != component.size:
            raise ReconstructionError(
                f"FFB-RECONSTRUCTION-COMPONENT_DIGEST_MISMATCH:{name}"
            )
        descriptor_ids.append(
            make_evidence_identity(
                "artifact-descriptor",
                {
                    "schema_version": "1.0.0",
                    "record_kind": "artifact-descriptor",
                    **component.identity_metadata(),
                },
            )
        )
    return tuple(descriptor_ids)


def _normalized_status(payload: bytes) -> tuple[tuple[str, str], ...]:
    parts = payload.split(b"\x00")
    output: list[tuple[str, str]] = []
    index = 0
    while index < len(parts):
        item = parts[index]
        index += 1
        if not item:
            continue
        state = item[:2].decode("ascii")
        path = item[3:].decode("utf-8", "surrogateescape")
        if state[0] in "RC" and index < len(parts) and parts[index]:
            index += 1
        output.append((path, state))
    return tuple(sorted(output))


def _copy_untracked(archive_payload: bytes, destination: Path, paths: set[str]) -> None:
    if not paths:
        return
    with tempfile.TemporaryDirectory(prefix="ffb-workspace-extract-") as temporary:
        extracted = Path(temporary)
        extract_workspace_archive(archive_payload, extracted)
        for logical in sorted(paths):
            source = extracted / logical
            if not source.exists() and not source.is_symlink():
                raise ReconstructionError("FFB-RECONSTRUCTION-MISSING_UNTRACKED_ENTRY")
            target = destination / logical
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_symlink():
                target.symlink_to(os.readlink(source))
            else:
                shutil.copyfile(source, target)
                target.chmod(source.stat().st_mode & 0o777)


def reconstruct_git_evidence(captured: GitCaptureResult) -> ReconstructionResult:
    """Verify, import, restore, and compare evidence in one fresh repository."""

    if not isinstance(captured, GitCaptureResult):
        raise TypeError("captured must be a GitCaptureResult")
    descriptor_ids = _validate_components(captured)
    expected_id = make_evidence_identity(
        "git-evidence-bundle", captured.identity_record()
    )
    if expected_id != captured.id:
        raise ReconstructionError("FFB-RECONSTRUCTION-IDENTITY_MISMATCH")

    with tempfile.TemporaryDirectory(prefix="ffb-git-reconstruct-") as temporary:
        root = Path(temporary)
        repo = root / "repository"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "evidence")
        bundle_path = root / "evidence.bundle"
        bundle_path.write_bytes(captured.components["git_bundle"].payload)
        _git(repo, "bundle", "verify", str(bundle_path))
        _git(repo, "bundle", "unbundle", str(bundle_path))
        _git(repo, "update-ref", "refs/evidence/base", captured.base_commit)
        _git(repo, "update-ref", "refs/evidence/final", captured.retained_final_commit)
        _git(repo, "checkout", "-q", "--detach", captured.retained_final_commit)

        observed_base = (
            _git(repo, "rev-parse", "refs/evidence/base^{commit}").decode().strip()
        )
        observed_final = _git(repo, "rev-parse", "HEAD^{commit}").decode().strip()
        observed_tree = _git(repo, "rev-parse", "HEAD^{tree}").decode().strip()
        if (
            observed_base != captured.base_commit
            or observed_final != captured.retained_final_commit
        ):
            raise ReconstructionError("FFB-RECONSTRUCTION-COMMIT_IDENTITY_MISMATCH")
        if observed_tree != captured.final_tree:
            raise ReconstructionError("FFB-RECONSTRUCTION-TREE_MISMATCH")
        _git(repo, "merge-base", "--is-ancestor", observed_base, observed_final)

        regenerated_patch = _git(
            repo,
            "format-patch",
            "--stdout",
            "--binary",
            "--full-index",
            "--no-stat",
            f"{observed_base}..{observed_final}",
        )
        if regenerated_patch != captured.components["format_patch"].payload:
            raise ReconstructionError("FFB-RECONSTRUCTION-FORMAT_PATCH_MISMATCH")

        index_patch = captured.components["index_patch"].payload
        if index_patch:
            _git(repo, "apply", "--index", "--binary", "-", input_bytes=index_patch)
        worktree_patch = captured.components["worktree_patch"].payload
        if worktree_patch:
            _git(repo, "apply", "--binary", "-", input_bytes=worktree_patch)
        untracked = {
            item["path"]
            for item in captured.workspace_state
            if item.get("state") == "untracked"
        }
        _copy_untracked(
            captured.components["workspace_archive"].payload, repo, untracked
        )

        observed_workspace = workspace_identity(repo)
        if observed_workspace != captured.canonical_workspace_identity:
            raise ReconstructionError("FFB-RECONSTRUCTION-WORKSPACE_IDENTITY_MISMATCH")
        observed_status = _normalized_status(
            _git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=all")
        )
        expected_status = _normalized_status_from_capture(captured)
        if observed_status != expected_status:
            raise ReconstructionError("FFB-RECONSTRUCTION-STATUS_MISMATCH")

    receipt_body: dict[str, Any] = {
        "record_kind": "reconstruction-receipt",
        "schema_version": "1.0.0",
        "git_evidence_bundle_id": captured.id,
        "input_descriptor_ids": list(descriptor_ids),
        "base_commit": observed_base,
        "final_commit": observed_final,
        "final_tree": observed_tree,
        "workspace_identity": observed_workspace,
        "graph_matches": True,
        "workspace_matches": True,
        "diagnostic_codes": [],
    }
    receipt_id = make_evidence_identity("reconstruction-receipt", receipt_body)
    receipt = ReconstructionReceipt(
        id=receipt_id,
        git_evidence_bundle_id=captured.id,
        input_descriptor_ids=descriptor_ids,
        base_commit=observed_base,
        final_commit=observed_final,
        final_tree=observed_tree,
        workspace_identity=observed_workspace,
        graph_matches=True,
        workspace_matches=True,
        diagnostic_codes=(),
    )
    return ReconstructionResult(
        receipt=receipt,
        base_commit=observed_base,
        final_commit=observed_final,
        final_tree=observed_tree,
        workspace_identity=observed_workspace,
        status=observed_status,
    )


def _normalized_status_from_capture(
    captured: GitCaptureResult,
) -> tuple[tuple[str, str], ...]:
    combined: dict[str, list[str]] = {}
    for item in captured.workspace_state:
        state = item.get("state")
        path = item.get("path")
        if not isinstance(path, str) or state in {"lfs_pointer", "submodule"}:
            continue
        flags = combined.setdefault(path, [" ", " "])
        if state == "untracked":
            flags[:] = ["?", "?"]
        elif state == "staged":
            flags[0] = "A"
        elif state == "deleted":
            flags[0] = "D"
        elif state == "unstaged":
            flags[1] = "M"
        elif state == "renamed":
            flags[0] = "R"
    return tuple(sorted((path, "".join(flags)) for path, flags in combined.items()))


__all__ = (
    "ReconstructionError",
    "ReconstructionResult",
    "reconstruct_git_evidence",
)
