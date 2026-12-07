"""Safe metadata-only catalog projection for local report navigation.

Only explicitly declared visible prompt files are read. Source archives, references,
sealed inputs and private directories are never discovered by the browser catalog.
The four immutable legacy identities retain their original microbenchmark meaning.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from codequalitybench import repository_task_drafts, repository_tasks
from codequalitybench.pilot.repository_results_chart import CURRENT_TASKS

REPOSITORY = "repository"
MICROBENCHMARK = "proof-of-concept-microbenchmark"
UNCLASSIFIED = "unclassified"
KINDS = (REPOSITORY, MICROBENCHMARK, UNCLASSIFIED)
_LEGACY_MICROTASKS = {
    "simple-001-diagnostic-bag": "Diagnostic bag",
    "simple-002-canonical-header-map": "Canonical header map",
    "medium-001-deterministic-dag-scheduler": "Deterministic DAG scheduler",
    "medium-002-idempotent-event-projection": "Idempotent event projection",
}
_MAX_VISIBLE_PROMPT_BYTES = 1_048_576


def _read_visible_prompt(prompt_path: Path) -> str | None:
    """Read one bounded visible prompt without traversing adjacent package assets."""

    if (
        prompt_path.is_symlink()
        or not prompt_path.is_file()
        or prompt_path.resolve() != prompt_path
    ):
        return None
    try:
        raw = prompt_path.read_bytes()
    except OSError:
        return None
    if len(raw) > _MAX_VISIBLE_PROMPT_BYTES:
        return None
    try:
        prompt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return prompt if prompt.strip() else None


def _visible_prompt(task_id: str) -> str | None:
    """Read only the agent-visible prompt from a known canonical package path."""

    package_root = Path(__file__).resolve().parents[3]
    prompt_path = package_root / "benchmarks" / "repository-tasks" / task_id / "TASK.md"
    return _read_visible_prompt(prompt_path)


def _draft_visible_prompt(entry: Mapping[str, Any]) -> str | None:
    """Read a draft's declared visible prompt, never sealed or evaluator assets."""

    package_dir = entry.get("package_dir")
    prompt_rel = entry.get("prompt_path")
    if not isinstance(package_dir, str) or not isinstance(prompt_rel, str):
        return None
    package_path = Path(package_dir)
    prompt_path = Path(prompt_rel)
    if (
        not package_dir
        or package_path.is_absolute()
        or ".." in package_path.parts
        or not prompt_rel
        or prompt_path.is_absolute()
        or ".." in prompt_path.parts
    ):
        return None
    package_root = Path(__file__).resolve().parents[3]
    return _read_visible_prompt(
        package_root
        / "benchmarks"
        / "repository-task-drafts"
        / package_path
        / prompt_path
    )


_PROVENANCE_FIELDS = (
    "upstream_repository",
    "upstream_commit",
    "upstream_archive_digest",
    "source_mode",
    "derived_archive_digest",
    "transform_receipt_digest",
    "derived_snapshot_id",
    "raw_snapshot_id",
    "raw_link_count",
    "unique_target_count",
    "source_executed",
    "execution_eligible",
    "evaluation_eligible",
    "core_ready",
    "corpus_accepted",
    "difficulty",
    "difficulty_basis",
)


def _repository_task(entry: Mapping[str, Any], prompt: str | None) -> dict[str, Any]:
    task_id = entry["id"]
    task = {
        "task_id": task_id,
        "title": entry["name"],
        "benchmark_kind": REPOSITORY,
        "summary": (
            f"Repository task for {entry['upstream_repository']}. "
            "The change starts from the immutable source snapshot pinned below."
        ),
        "language": "python",
        "difficulty": entry["difficulty"],
        "repository": entry["upstream_repository"],
        "upstream_commit": entry["upstream_commit"],
        "provenance": {key: entry[key] for key in _PROVENANCE_FIELDS if key in entry},
        "limitations": [
            "Catalog metadata only. Sealed stages and evaluator reference material are not served."
        ],
    }
    if prompt is not None:
        task["visible_prompt"] = prompt
        task["stages"] = [
            {
                "sequence": 1,
                "title": "Initial",
                "kind": "initial",
                "visibility": "visible",
                "prompt": prompt,
            }
        ]
    return task


def _current_lifecycle_task(task_id: str) -> dict[str, Any]:
    """Project a leaderboard lifecycle draft from its public metadata files only."""
    draft_id = repository_task_drafts.LIFECYCLE_DRAFTS[task_id]["draft_id"]
    root = (
        Path(__file__).resolve().parents[3]
        / "benchmarks"
        / "repository-task-drafts"
        / draft_id
    )
    draft = json.loads((root / "draft.json").read_text(encoding="utf-8"))
    metadata = json.loads((root / "metadata" / "task.json").read_text(encoding="utf-8"))
    entry = {
        **{key: draft[key] for key in _PROVENANCE_FIELDS if key in draft},
        "id": task_id,
        "name": metadata["title"],
        "upstream_repository": draft["upstream"]["repository"],
        "upstream_commit": draft["upstream"]["commit"],
    }
    prompt = _draft_visible_prompt(
        {"package_dir": draft_id, "prompt_path": "visible/TASK.md"}
    )
    return _repository_task(entry, prompt)


def catalog_tasks() -> dict[str, dict[str, Any]]:
    """Project the authored inventory, never an independent per-run catalog."""
    tasks: dict[str, dict[str, Any]] = {}
    for entry in repository_tasks.REPOSITORY_TASKS:
        task_id = entry["id"]
        if task_id in tasks or task_id in _LEGACY_MICROTASKS:
            raise ValueError("duplicate canonical task identity")
        prompt = _visible_prompt(task_id)
        tasks[task_id] = _repository_task(entry, prompt)
    for entry in repository_task_drafts.DRAFT_TASKS:
        task_id = entry["id"]
        if task_id in tasks or task_id in _LEGACY_MICROTASKS:
            raise ValueError("duplicate repository task identity")
        tasks[task_id] = _repository_task(entry, _draft_visible_prompt(entry))
    for task_id, _, _ in CURRENT_TASKS:
        if task_id in tasks:
            raise ValueError("duplicate repository task identity")
        tasks[task_id] = _current_lifecycle_task(task_id)
    for task_id, title in _LEGACY_MICROTASKS.items():
        tasks[task_id] = {
            "task_id": task_id,
            "title": title,
            "benchmark_kind": MICROBENCHMARK,
            "summary": "Optional quick diagnostic microtask, not representative repository-scale evidence.",
            "limitations": [
                "Microbenchmark results are excluded from the main leaderboard."
            ],
        }
    return tasks


def benchmark_kind(task_id: str, declared: object = None) -> str:
    """Resolve an explicit kind, preserving unclassified legacy registrations."""
    if declared is not None and declared not in KINDS:
        raise ValueError("unsupported benchmark_kind")
    known = catalog_tasks().get(task_id, {}).get("benchmark_kind")
    if known is not None and declared not in (None, UNCLASSIFIED, known):
        raise ValueError("benchmark_kind conflicts with canonical task identity")
    return known or declared or UNCLASSIFIED
