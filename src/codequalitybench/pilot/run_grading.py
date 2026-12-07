"""Automatic retained-source correctness for one executed public run.

Grading is a separate record: it never rewrites ``result.json``, the terminal
receipt or the run's execution outcome, and a grading error only yields a
``not_graded`` correctness outcome with a reason. This module imports only the
standard library at import time so the offline report path stays lightweight.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from collections.abc import Callable, Collection, Mapping
from pathlib import Path
from typing import Any

EXECUTION_OUTCOMES = ("completed", "limits_exceeded", "error", "interrupted")
CORRECTNESS_OUTCOMES = ("pass", "fail", "not_graded")
CORRECTNESS_SCHEMA = "public-run-correctness-v1"
CORRECTNESS_FILE = "correctness.json"
GRADING_DIRECTORY = "grading"
GRADING_FILE = "grading.json"
# Report-only record of the producer-visible suite run over the submission as
# left; it sits beside grading.json and never feeds correctness.
VISIBLE_FILE = "visible.json"
VISIBLE_LOG = "visible.log"
VISIBLE_SCHEMA = "repository-visible-check-v1"
SOURCE_PATH = "evidence/artifacts/final-source"
_MAX_SOURCE_BYTES = 32 * 1024 * 1024
_MAX_REASON = 240

_LIMIT_REASONS = frozenset({"LimitsExceeded", "TimeExceeded", "public-deadline"})
_INTERRUPT_REASONS = frozenset({"KeyboardInterrupt", "user-revoked"})

Grader = Callable[..., Mapping[str, Any]]


class GraderUnavailable(RuntimeError):
    """The grader could not start its checks; no test outcome exists.

    Raised for evaluator infrastructure failures, such as a sandbox that cannot
    be created or a pristine suite that cannot be collected. It yields
    ``not_graded`` with a ``grader-unavailable`` reason, never ``fail``.
    """


def visible_outcome(grading: Path, source_digest: str) -> dict[str, Any] | None:
    """The retained visible-suite status for one graded archive, or ``None``.

    Raises ``ValueError`` when a record exists but does not bind this archive
    or its log: a forged diagnostic must not silently feed a report.
    """
    path = grading / VISIBLE_FILE
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file():
        raise ValueError("visible record must be a regular file")
    record = json.loads(path.read_bytes())
    check = record.get("check") if isinstance(record, Mapping) else None
    if (
        not isinstance(check, Mapping)
        or record.get("schema_version") != VISIBLE_SCHEMA
        or record.get("report_only") is not True
        or record.get("source_digest") != source_digest
        or check.get("status") not in ("passed", "failed")
    ):
        raise ValueError("visible record does not bind the graded archive")
    log = grading / VISIBLE_LOG
    if "log_digest" in check and (
        log.is_symlink()
        or not log.is_file()
        or "sha256:" + hashlib.sha256(log.read_bytes()).hexdigest()
        != check["log_digest"]
    ):
        raise ValueError("visible log digest mismatch")
    counts = {
        key: check[key]
        for key in ("passed", "collected")
        if type(check.get(key)) is int and check[key] >= 0
    }
    return {"status": check["status"], **counts}


def execution_outcome(*, completed: bool, terminal_reason: object) -> str:
    """Map a finalized terminal state onto the four public execution outcomes."""
    if completed:
        return "completed"
    if terminal_reason in _LIMIT_REASONS:
        return "limits_exceeded"
    if terminal_reason in _INTERRUPT_REASONS:
        return "interrupted"
    return "error"


_EXECUTION_LABELS = {
    "limits_exceeded": "over budget",
    "error": "execution error",
    "interrupted": "interrupted",
}


def verdict(execution: str, correctness: str) -> str:
    """Render correctness first, then any execution qualification."""
    if execution not in EXECUTION_OUTCOMES or correctness not in CORRECTNESS_OUTCOMES:
        raise ValueError("unknown execution or correctness outcome")
    if correctness == "not_graded":
        label = (
            "completed" if execution == "completed" else _EXECUTION_LABELS[execution]
        )
        return f"{label}, not graded"
    head = "passed" if correctness == "pass" else "failed"
    if execution == "completed":
        return head
    if correctness == "pass":
        head = "correct"
    return f"{head}, {_EXECUTION_LABELS[execution]}"


def _reason(text: str) -> str:
    line = text.splitlines()[0] if text else ""
    cleaned = "".join(char for char in line if ord(char) >= 32)
    return cleaned[:_MAX_REASON] or "unknown"


def _read_source(path: Path) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > _MAX_SOURCE_BYTES
        ):
            raise ValueError("retained source must be a bounded regular archive")
        raw = stream.read(_MAX_SOURCE_BYTES + 1)
    if len(raw) > _MAX_SOURCE_BYTES:
        raise ValueError("retained source exceeds archive bound")
    return raw


def _write_record(output: Path, record: Mapping[str, Any]) -> str:
    if output.is_symlink() or not output.is_dir():
        return "not-written-output-missing"
    try:
        descriptor = os.open(
            output / CORRECTNESS_FILE,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(record, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except OSError as error:
        return f"not-written-{type(error).__name__}"
    return "written"


def discard_grading(output: Path) -> None:
    """Remove one run's correctness record and grading directory before a regrade.

    Only the two grading artifacts are touched; ``result.json`` and evidence
    stay byte-identical. Symlinked artifacts are refused, never followed.
    """
    record = output / CORRECTNESS_FILE
    grading = output / GRADING_DIRECTORY
    if record.is_symlink() or grading.is_symlink():
        raise ValueError("retained grading artifacts must not be symlinks")
    record.unlink(missing_ok=True)
    if grading.exists():
        shutil.rmtree(grading)


def grade_retained_run(
    result: Mapping[str, Any],
    output: Path,
    repository: Path,
    *,
    enabled: bool,
    evaluator_assets: Path | None,
    evaluator_assets_required: bool,
    gradable_task_ids: Collection[str],
    grader: Grader | None,
    stage: str | None = None,
    scratch_root: Path | None = None,
) -> dict[str, Any]:
    """Grade retained final source once, recording but never raising grader errors."""
    task_id = result.get("task_id")
    source_digest = result.get("source_digest")
    raw_execution = result.get("execution_outcome")
    execution = (
        raw_execution
        if isinstance(raw_execution, str) and raw_execution in EXECUTION_OUTCOMES
        else execution_outcome(
            completed=result.get("outcome") == "completed-experimental-ungraded",
            terminal_reason=result.get("terminal_reason"),
        )
    )
    correctness = "not_graded"
    reason: str | None
    grading: Mapping[str, Any] | None = None
    if not enabled:
        reason = "grading-disabled"
    elif not isinstance(task_id, str) or task_id not in gradable_task_ids:
        reason = "task-has-no-retained-source-grader"
    elif (
        result.get("source_status") != "retained-not-executed"
        or not isinstance(source_digest, str)
        or result.get("evidence_root") != str(output / "evidence")
    ):
        reason = "source-not-retained"
    elif evaluator_assets_required and evaluator_assets is None:
        reason = "evaluator-assets-required"
    elif grader is None:
        reason = "grader-unavailable"
    else:
        kwargs: dict[str, Any] = (
            {} if evaluator_assets is None else {"evaluator_assets": evaluator_assets}
        )
        if scratch_root is not None:
            kwargs["scratch_root"] = scratch_root
        if stage is not None:
            kwargs["stage"] = stage
        try:
            raw = _read_source(output / SOURCE_PATH)
            grading = grader(
                repository,
                task_id,
                raw,
                source_digest,
                output / GRADING_DIRECTORY,
                **kwargs,
            )
            passed = grading.get("correctness")
            if (
                type(passed) is not bool
                or grading.get("source_digest") != source_digest
            ):
                raise ValueError("grader returned an unbound or malformed grade")
        except GraderUnavailable as error:
            grading = None
            reason = f"grader-unavailable: {_reason(str(error))}"
        except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001
            grading = None
            reason = f"grader-error: {type(error).__name__}: {_reason(str(error))}"
        else:
            correctness = "pass" if passed else "fail"
            reason = None
    record: dict[str, Any] = {
        "schema_version": CORRECTNESS_SCHEMA,
        "run_id": result.get("run_id"),
        "task_id": task_id,
        **({"stage": stage} if stage is not None else {}),
        "source_digest": source_digest if isinstance(source_digest, str) else None,
        "execution_outcome": execution,
        "correctness_outcome": correctness,
        "correctness_reason": reason,
        "verdict": verdict(execution, correctness),
        "grading_path": (
            f"{GRADING_DIRECTORY}/{GRADING_FILE}" if grading is not None else None
        ),
    }
    status = _write_record(output, record)
    return {**record, "correctness_record_status": status}
