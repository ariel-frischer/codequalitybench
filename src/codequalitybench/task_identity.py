"""Canonical public task IDs and their runner-facing slugs.

The public CLI, local runtime, and broker all consume this same immutable map.
Draft stage IDs remain distinct from their package slugs, while repository and
legacy microbenchmark IDs retain their identity mapping.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from codequalitybench.repository_task_drafts import DRAFT_TASKS, LIFECYCLE_DRAFTS
from codequalitybench.repository_tasks import REPOSITORY_TASKS

# Explicit public CLI execution registry for invented microbenchmarks. These two
# private-pilot packages keep ``non_executable: true`` in their digest-bound
# ``benchmarks/tasks/*/metadata/task.json``: that immutable flag records that the
# package itself grants no execution authority. Public ``cqb run`` admission is
# owned only by this registry plus bounded operator admission; the other two
# invented packages stay outside it.
PUBLIC_MICROTASK_IDS = (
    "simple-001-diagnostic-bag",
    "simple-002-canonical-header-map",
)


def _build_task_slug_map() -> dict[str, str]:
    pairs: dict[str, str] = {}

    def add(task_id: object, slug: object) -> None:
        if (
            not isinstance(task_id, str)
            or not task_id
            or not isinstance(slug, str)
            or not slug
            or task_id in pairs
            or task_id in pairs.values()
            or slug in pairs
            or slug in pairs.values()
        ):
            raise RuntimeError("duplicate or malformed public task identity")
        pairs[task_id] = slug

    for entry in REPOSITORY_TASKS:
        task_id = entry.get("id")
        add(task_id, task_id)
    for entry in DRAFT_TASKS:
        task_id = entry.get("task_id")
        if entry.get("id") != task_id:
            raise RuntimeError("repository draft task identity is malformed")
        add(task_id, entry.get("draft_id"))
    # Two-stage lifecycle drafts run through ``cqb run --stages``; the TinyDB
    # v2 lifecycle is already registered above as an initial-stage draft.
    for task_id, lifecycle in LIFECYCLE_DRAFTS.items():
        if task_id not in pairs:
            add(task_id, lifecycle.get("draft_id"))
    for task_id in PUBLIC_MICROTASK_IDS:
        add(task_id, task_id)
    return pairs


PUBLIC_TASK_SLUGS: Mapping[str, str] = MappingProxyType(_build_task_slug_map())
PUBLIC_TASK_IDS = frozenset(PUBLIC_TASK_SLUGS)


def canonical_task_slug(task_id: object, *, boundary: str) -> str:
    """Return the only accepted slug for one exact public task ID."""
    if not isinstance(task_id, str):
        raise ValueError(  # noqa: TRY004
            f"public {boundary} task selection mismatch"
        )
    try:
        return PUBLIC_TASK_SLUGS[task_id]
    except KeyError:
        raise ValueError(f"public {boundary} task selection mismatch") from None


def validate_task_pair(task_id: object, slug: object, *, boundary: str) -> str:
    """Require an exact task ID/slug pair and return its canonical slug."""
    expected = canonical_task_slug(task_id, boundary=boundary)
    if slug != expected:
        raise ValueError(f"public {boundary} task selection mismatch")
    return expected
