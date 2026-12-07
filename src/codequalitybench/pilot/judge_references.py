"""Evaluator gold solutions for the code-quality judge.

Gold lives outside task packages, under ``benchmarks/judge-references/<draft_id>``,
so replacing a gold patch never changes a task's identity. Each directory holds a
``manifest.json`` and one stepwise patch per lifecycle stage: ``initial`` applies
to the pinned upstream tree and every later stage (``future``, ``stage3`` ...)
applies over upstream plus every earlier stage.
Gold is a judge comparison anchor only; it never feeds grading.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

from codequalitybench.quality.language_metrics import digest
from codequalitybench.repository_task_drafts import (
    is_lifecycle_stage_name,
    lifecycle_stage_names,
    lifecycle_stage_sequence,
)
from codequalitybench.repository_tasks import materialize_repository

MANIFEST_SCHEMA: Final = "judge-reference-manifest-v1"
ROOT: Final = Path("benchmarks/judge-references")


def stage_base(stage_id: str) -> str:
    """The stage whose gold tree ``stage_id`` starts from (``upstream`` first)."""
    sequence = lifecycle_stage_sequence(stage_id)
    return "upstream" if sequence == 1 else lifecycle_stage_names(sequence)[-2]


class GoldReferenceError(ValueError):
    """Gold for a judged stage is missing, malformed or digest-mismatched."""


def _manifest(path: Path) -> dict[str, Any]:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise GoldReferenceError(
            f"unreadable judge reference manifest {path.parent.name}"
        ) from error
    if (
        not isinstance(manifest, dict)
        or manifest.get("schema_version") != MANIFEST_SCHEMA
        or manifest.get("draft_id") != path.parent.name
        or not isinstance(manifest.get("task_id"), str)
        or not isinstance(manifest.get("upstream"), dict)
        or not isinstance(manifest.get("stages"), dict)
        or not all(map(is_lifecycle_stage_name, manifest["stages"]))
    ):
        raise GoldReferenceError(
            f"malformed judge reference manifest {path.parent.name}"
        )
    for stage_id, stage in manifest["stages"].items():
        if (
            not isinstance(stage, dict)
            or set(stage) != {"patch", "digest", "base"}
            or stage["base"] != stage_base(stage_id)
            or stage["patch"] != f"{stage_id}.patch"
        ):
            raise GoldReferenceError(
                f"malformed judge reference stage {path.parent.name}/{stage_id}"
            )
    return manifest


def manifests(repository: Path) -> dict[str, dict[str, Any]]:
    """Every tracked gold manifest, keyed by draft identity."""
    root = repository / ROOT
    if not root.is_dir():
        return {}
    return {
        path.parent.name: _manifest(path)
        for path in sorted(root.glob("*/manifest.json"))
    }


def verified_patch(repository: Path, draft_id: str, stage_id: str) -> tuple[str, bytes]:
    """Return a stage patch's tracked path and bytes after its digest check."""
    stage = _manifest(repository / ROOT / draft_id / "manifest.json")["stages"].get(
        stage_id
    )
    if stage is None:
        raise GoldReferenceError(f"judge reference {draft_id} has no {stage_id} gold")
    relative = (ROOT / draft_id / stage["patch"]).as_posix()
    try:
        data = (repository / relative).read_bytes()
    except OSError as error:
        raise GoldReferenceError(
            f"judge reference patch {relative} is missing"
        ) from error
    if digest(data) != stage["digest"]:
        raise GoldReferenceError(f"judge reference patch {relative} digest mismatch")
    return relative, data


def _apply(files: Mapping[str, bytes], patch: bytes) -> dict[str, bytes]:
    with tempfile.TemporaryDirectory(prefix="ffb-judge-gold-") as temporary:
        base = Path(temporary)
        workspace = base / "repository"
        materialize_repository(files, workspace)
        # Git applies text only; no hooks, imports or repository commands run.
        completed = subprocess.run(
            ["git", "apply", "-"],
            input=patch,
            cwd=workspace,
            capture_output=True,
            timeout=15,
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_NOSYSTEM": "1",
                "HOME": str(base),
                "GIT_CEILING_DIRECTORIES": str(base),
            },
            check=False,
        )
        if completed.returncode != 0:
            raise GoldReferenceError(
                "judge reference patch does not apply to its stage start"
            )
        return {
            path.relative_to(workspace).as_posix(): path.read_bytes()
            for path in sorted(workspace.rglob("*"))
            if path.is_file()
        }


def stage_gold(
    repository: Path,
    *,
    task_id: str,
    upstream_repository: str,
    upstream_commit: str,
    stage_id: str,
    upstream_files: Mapping[str, bytes],
    file_role: Callable[[str], str],
) -> tuple[dict[str, Any], dict[str, bytes], dict[str, bytes]]:
    """Build the digest-bound v3 judge ``gold`` record for one stage.

    Returns the record with the gold tree before and after the stage's patch.
    Fails closed when no manifest names the task, the pinned upstream differs,
    the stage has no gold, a digest mismatches, or a patch does not apply.
    """
    matches = [
        manifest
        for manifest in manifests(repository).values()
        if manifest["task_id"] == task_id
    ]
    if len(matches) != 1:
        raise GoldReferenceError(f"no unique judge reference for task {task_id}")
    manifest = matches[0]
    if manifest["upstream"] != {
        "repository": upstream_repository,
        "commit": upstream_commit,
    }:
        raise GoldReferenceError("judge reference upstream differs from the run")
    chain = [stage_id]
    while stage_base(chain[0]) != "upstream":
        chain.insert(0, stage_base(chain[0]))
    draft_id = manifest["draft_id"]
    patches = [verified_patch(repository, draft_id, stage) for stage in chain]
    start = dict(upstream_files)
    for _, data in patches[:-1]:
        start = _apply(start, data)
    final = _apply(start, patches[-1][1])
    touched = sorted(path for path in final if start.get(path) != final[path])
    files = []
    for path in touched:
        try:
            content = final[path].decode("utf-8")
        except UnicodeDecodeError:
            continue
        files.append(
            {
                "path": path,
                "role": file_role(path),
                "content": content,
                "digest": digest(content.encode()),
            }
        )
    if not files:
        raise GoldReferenceError(
            f"judge reference {draft_id}/{stage_id} changes no text file"
        )
    text = patches[-1][1].decode("utf-8")
    record = {
        "reference_id": f"judge-reference:{draft_id}:{stage_id}",
        "task_id": task_id,
        "stage_id": stage_id,
        "draft_id": draft_id,
        "patches": [
            {"path": relative, "digest": digest(data)} for relative, data in patches
        ],
        "diff": {
            "base": "gold-stage-start",
            "text": text,
            "digest": digest(text.encode()),
        },
        "files": files,
    }
    return record, start, final
