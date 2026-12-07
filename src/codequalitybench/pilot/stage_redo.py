"""One infrastructure-only redo for a bounded public stage attempt.

A stage attempt that ended because of classified infrastructure (the Modal task
sandbox timed out, was terminated or could not be created or built, the broker
process died, or the host was suspended mid-run) is redone once, from the same
starting source, in a fresh sandbox and a fresh stage directory, under its own
fresh per-stage limits. Both attempts are retained and reported.

Classification fails closed: only the explicit reasons in ``INFRA_REASONS`` are
infrastructure. Completed attempts, request/token/cost limit stops, user
interrupts and every unclassified failure (including model ``AgentError`` and
agent timeouts without infrastructure evidence) are never redone.

The evidence comes only from trusted host-side sources: the controller-written
``broker-private/infra-failure.json`` (owner-bound), the broker process exit
status observed by the host runtime, and the host's monotonic-versus-wall-clock
gap. Task output never classifies an attempt.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

INFRA_REASONS = (
    "sandbox-timeout",
    "sandbox-terminated",
    "sandbox-create-failed",
    "image-build-failed",
    "broker-died",
    "host-suspended",
)
INFRA_FAILURE_FILE = "broker-private/infra-failure.json"
HOST_SUSPEND_GAP_SECONDS = 60.0
INFRA_OUTCOME = "infra_error"
# A lifecycle stage redo runs in a fresh sibling directory; a single-stage run
# redoes inside its own output root. Attempt 1 always stays where it ran.
REDO_DIRECTORY_SUFFIX = "-attempt-2"
SINGLE_STAGE_REDO_DIRECTORY = "attempt-2"


def host_suspend_gap(
    *, wall_start: float, wall_end: float, mono_start: float, mono_end: float
) -> float:
    """Seconds the wall clock advanced beyond the monotonic clock.

    On Linux ``CLOCK_MONOTONIC`` stops while the host is suspended and the wall
    clock does not, so a large positive gap means the host slept mid-attempt.
    """
    return (wall_end - wall_start) - (mono_end - mono_start)


def _controller_reason(run_dir: Path, owner: str | None) -> str | None:
    path = run_dir / INFRA_FAILURE_FILE
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (
        not isinstance(value, Mapping)
        or owner is None
        or value.get("container_owner") != owner
    ):
        return None
    reason = value.get("reason")
    return reason if isinstance(reason, str) and reason in INFRA_REASONS else None


def detect_infra_failure(
    result: Mapping[str, Any],
    run_dir: Path,
    *,
    owner: str | None,
    suspend_gap_seconds: float,
) -> str | None:
    """Return the explicit infrastructure reason for a failed attempt, else None."""
    # Only an execution error can be infrastructure: completed runs, budget and
    # wall-time stops (limits_exceeded) and user interrupts are never redone.
    if (
        result.get("execution_outcome") != "error"
        or result.get("budget_terminal") is not None
    ):
        return None
    reason = _controller_reason(run_dir, owner)
    if reason is not None:
        return reason
    broker_code = result.get("broker_returncode")
    if type(broker_code) is int and broker_code != 0:
        return "broker-died"
    if suspend_gap_seconds > HOST_SUSPEND_GAP_SECONDS:
        return "host-suspended"
    return None


def redo_reason(result: Mapping[str, Any]) -> str | None:
    """The retained infrastructure reason that admits one redo, else None."""
    if result.get("execution_outcome") != "error":
        return None
    reason = result.get("infra_failure")
    return reason if isinstance(reason, str) and reason in INFRA_REASONS else None


def attempt_record(
    attempt: int, directory: str, result: Mapping[str, Any], usage: Mapping[str, Any]
) -> dict[str, Any]:
    """Summarize one stage attempt for lifecycle.json / result.json."""
    reason = redo_reason(result)
    retries = result.get("request_retries")
    return {
        "attempt": attempt,
        "directory": directory,
        "run_id": result.get("run_id"),
        "outcome": (
            INFRA_OUTCOME if reason is not None else result.get("execution_outcome")
        ),
        "infra_reason": reason,
        "execution_outcome": result.get("execution_outcome"),
        "terminal_reason": result.get("terminal_reason"),
        "request_retries": dict(retries) if isinstance(retries, Mapping) else None,
        "usage": dict(usage),
        "cleanup_status": result.get("cleanup_status"),
    }


def run_stage_attempts(
    execute: Callable[..., Mapping[str, Any]],
    outputs: tuple[Path, Path],
    *args: Any,
    **kwargs: Any,
) -> list[tuple[Path, Mapping[str, Any]]]:
    """Run one stage attempt, plus at most one redo after classified infra failure.

    ``execute(*args, output, **kwargs)`` must be a fresh bounded run each call;
    the caller passes the same starting source for both attempts. A redo that
    itself fails from infrastructure is final: there is never a third attempt.
    Queue-bound slots are never redone: their output path is the attempt identity.
    """
    first_output, redo_output = outputs
    first = execute(*args, first_output, **kwargs)
    attempts: list[tuple[Path, Mapping[str, Any]]] = [(first_output, first)]
    reason = redo_reason(first)
    if reason is None or "queue" in first:
        return attempts
    redo = execute(
        *args,
        redo_output,
        **kwargs,
        stage_redo={"attempt": 2, "redo_of": first.get("run_id"), "reason": reason},
    )
    attempts.append((redo_output, redo))
    return attempts
