"""Operator-only stage views of lifecycle task drafts for the private browser.

The metadata-only catalog never reads sealed inputs. This module does: it reads
every stage prompt of a lifecycle draft, sealed ones included, so the operator
can see the whole task. Only the private browser's task route may call it. The
public export keeps its own reviewed projection and never passes through here.

The plain summaries are hand-written reading aids. The stage prompt is the
contract; a summary never replaces it.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any

from codequalitybench import repository_task_drafts as drafts
from codequalitybench.pilot.report_catalog import _read_visible_prompt

_DRAFT_ROOT = Path(__file__).resolve().parents[3] / "benchmarks/repository-task-drafts"

_BOLTONS = MappingProxyType(
    {
        "overview": (
            "A priority queue in the boltons library marks removed entries as "
            "dead and leaves them in place. The task adds a way to clear them "
            "out, first by hand and then automatically."
        ),
        "stages": {
            "initial": (
                "Clear dead entries on request",
                (
                    "Add a `compact()` method that removes every dead entry and "
                    "returns how many it removed. Both queue types must keep "
                    "returning the same tasks in the same order, including ties."
                ),
            ),
            "future": (
                "Clear dead entries automatically",
                (
                    "Add an optional `compact_after` setting. Once that many dead "
                    "entries pile up, the queue clears them by itself after a "
                    "successful add or remove. Bad values are rejected when the "
                    "queue is created, and a failed operation never triggers a "
                    "clean-up."
                ),
            ),
        },
    }
)
_WEBSOCKETS = MappingProxyType(
    {
        "overview": (
            "The websockets library can pause reading from the network when "
            "too many messages wait to be read, counted in frames. The task "
            "adds the same brake counted in bytes, then lets it be changed on "
            "a live connection."
        ),
        "stages": {
            "initial": (
                "Pause reading when queued bytes pass a limit",
                (
                    "Add an opt-in `max_queue_bytes` limit with a high and a low "
                    "mark: reading pauses above the high mark and resumes at the "
                    "low one. It must work in the asyncio and the threaded "
                    "versions, be accepted by every way of opening a connection, "
                    "reject bad values at once, and count each frame's size "
                    "exactly once."
                ),
            ),
            "future": (
                "Change the byte limit on a live connection",
                (
                    "Add `set_max_queue_bytes()` to change or switch off the limit "
                    "while frames are queued. The pause state follows the new "
                    "limit straight away, and nothing in the queue is moved, "
                    "copied or dropped."
                ),
            ),
        },
    }
)
_TINYDB = MappingProxyType(
    {
        "overview": (
            "TinyDB is a small document database that writes on every change. "
            "The task adds transactions, so a group of changes is saved "
            "together or not at all, then grows that feature stage by stage."
        ),
        "stages": {
            "initial": (
                "Group changes into a transaction",
                (
                    "Add `with db.transaction():`. Changes inside the block are "
                    "held privately and written once at the end. If the block "
                    "raises, nothing is written and tables, document IDs and "
                    "caches go back to how they were."
                ),
            ),
            "future": (
                "Mark a transaction to be discarded",
                (
                    "Add `set_rollback_only()`. After it is called the block keeps "
                    "running, but the whole transaction is thrown away at the end "
                    "even when no error happens."
                ),
            ),
            "stage3": (
                "Savepoints inside a transaction",
                (
                    "Add `savepoint()` and `rollback_to(savepoint)`. A transaction "
                    "can return to an earlier point without ending: documents, "
                    "new tables and document IDs go back to that point, and later "
                    "savepoints stop being valid."
                ),
            ),
            "stage4": (
                "Run callbacks after a commit",
                (
                    "Add `on_commit(callback)`. Registered callbacks run once, in "
                    "order, only after the transaction was saved. They do not run "
                    "when it is discarded, and rolling back to a savepoint drops "
                    "the callbacks registered after it."
                ),
            ),
        },
    }
)
# Only the versions whose stage prompts were read for these summaries.
_SUMMARIES: Mapping[str, Mapping[str, Any]] = MappingProxyType(
    {
        drafts.BOLTONS_LIFECYCLE_V4_TASK_ID: _BOLTONS,
        drafts.BOLTONS_LIFECYCLE_V5_TASK_ID: _BOLTONS,
        drafts.WEBSOCKETS_LIFECYCLE_V4_TASK_ID: _WEBSOCKETS,
        drafts.WEBSOCKETS_LIFECYCLE_V5_TASK_ID: _WEBSOCKETS,
        drafts.TINYDB_LIFECYCLE_V5_TASK_ID: _TINYDB,
        drafts.TINYDB_LIFECYCLE_V7_TASK_ID: _TINYDB,
        drafts.TINYDB_LIFECYCLE_V8_TASK_ID: _TINYDB,
    }
)


def _stage_ids(task_id: str) -> tuple[str, ...]:
    return tuple(drafts.LIFECYCLE_DRAFTS[task_id].get("stages", ("initial", "future")))


def stage_count(task_id: str) -> int | None:
    """How many stages a lifecycle draft has, or ``None`` for another task."""
    return len(_stage_ids(task_id)) if task_id in drafts.LIFECYCLE_DRAFTS else None


def latest_version(task_id: str) -> str:
    """The newest draft that descends from ``task_id`` (itself when none does)."""
    successor = {
        entry["predecessor_task_id"]: candidate
        for candidate, entry in drafts.LIFECYCLE_DRAFTS.items()
    }
    seen = {task_id}
    while (following := successor.get(task_id)) is not None and following not in seen:
        seen.add(following)
        task_id = following
    return task_id


def overview(task_id: str) -> str | None:
    """Plain summary of the whole task, when one was written for this version."""
    summary = _SUMMARIES.get(task_id)
    return None if summary is None else summary["overview"]


def stage_views(task_id: str) -> list[dict[str, Any]] | None:
    """Every stage of a lifecycle draft in order, or ``None`` for another task.

    Each stage carries its sequence, kind, visibility and full prompt, plus a
    plain title and summary when one was written for this version.
    """
    if task_id not in drafts.LIFECYCLE_DRAFTS:
        return None
    root = _DRAFT_ROOT / drafts.LIFECYCLE_DRAFTS[task_id]["draft_id"]
    written = _SUMMARIES.get(task_id, {}).get("stages", {})
    views: list[dict[str, Any]] = []
    for stage_id in _stage_ids(task_id):
        files = drafts.lifecycle_stage_files(stage_id)
        record = json.loads((root / files.stage_record).read_text(encoding="utf-8"))
        view: dict[str, Any] = {
            "sequence": record["sequence"],
            "stage_id": stage_id,
            "kind": "initial" if stage_id == "initial" else "later change",
            "visibility": record["visibility"],
        }
        prompt = _read_visible_prompt(root / files.prompt_path)
        if prompt is not None:
            view["prompt"] = prompt
        if stage_id in written:
            view["title"], view["summary"] = written[stage_id]
        else:
            view["title"] = f"Stage {record['sequence']}"
        views.append(view)
    return views
