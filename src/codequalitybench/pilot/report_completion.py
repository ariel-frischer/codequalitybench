"""Additive completion of one retained benchmark report.

The completion boundary composes retained evidence, the existing analyzer
backfill, and the reference-assisted judge transport. It never starts a
container or submitted-code runner. A judge transport is an explicit injectable
callable used only after a durable at-most-once reservation; the only live one
is ``report_judge_transport.LiveJudgeTransport`` (one masked packet per stage
through the credential broker), enabled by ``--judge-auth-file``.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from copy import deepcopy
from decimal import Decimal
from pathlib import Path
from typing import Any, Final

from codequalitybench import repository_tasks
from codequalitybench.pilot import (
    benchmark_report,
    benchmark_report_inputs,
    language_backfill,
    reference_judging,
    report_judge_transport,
    repository_checks,
    repository_grading,
    requirement_fit,
)
from codequalitybench.pilot.grading_containment import GRADING_CONTAINMENTS
from codequalitybench.pilot.report_browser import register_report
from codequalitybench.pilot.run_grading import (
    VISIBLE_FILE,
    VISIBLE_LOG,
    visible_outcome,
)
from codequalitybench.pilot.task_report import load_task_envelope_json
from codequalitybench.quality.language_metrics import (
    canonical,
    digest,
    validate_receipt,
)
from codequalitybench.repository_task_drafts import (
    is_lifecycle_stage_name,
    lifecycle_check_name,
    lifecycle_stage_names,
    lifecycle_stage_sequence,
    load_lifecycle_draft,
)

RECIPE_SCHEMA_VERSION: Final = "report-completion-judge-recipe-v1"
COMPLETION_SCHEMA_VERSION: Final = "benchmark-report-completion-v1"
STATE_SCHEMA_VERSION: Final = "benchmark-report-completion-state-v1"
BINDING_SCHEMA_VERSION: Final = "reference-judge-receipt-binding-v1"
# Archive-bound stages (public lifecycle runs) record ``source_digest`` as the
# retained submission archive digest; their binding also carries the digest of
# the selected source files backfill verified against the archive members.
ARCHIVE_BINDING_SCHEMA_VERSION: Final = "reference-judge-archive-receipt-binding-v1"
_MAX_STAGES: Final = 16
_MAX_TEXT: Final = 4096
_REPOSITORY_GRADING_SCHEMA: Final = "repository-submission-grading-v1"
_REPOSITORY_FILES: Final = frozenset(
    {"grading.json", "submission.tar.gz", "behavioral.log", "regression.log"}
)
_REPOSITORY_CHECKS: Final = ("behavioral", "regression")
# Local bubblewrap or the Modal network-blocked grading Function.
_REPOSITORY_CONTAINMENTS: Final = GRADING_CONTAINMENTS
_REPOSITORY_GRADE_FIELDS: Final = frozenset(
    {
        "schema_version",
        "task_id",
        "task_digest",
        "source_digest",
        "verifier_driver_digest",
        "upstream_commit",
        "status",
        "correctness",
        "checks",
        "containment",
        "experimental",
        "model_execution",
        "lifecycle_complete",
        "difficulty_calibrated",
        "corpus_accepted",
        "limitations",
    }
)
_STAGE_GRADING_SCHEMA: Final = "repository-stage-grading-v1"
_STAGE_GRADE_FIELDS: Final = (_REPOSITORY_GRADE_FIELDS - {"schema_version"}) | {
    "schema_version",
    "draft_manifest_digest",
    "stage",
    "stage_id",
    "verifier_ids",
    "cumulative",
    "evaluator_boundary",
}


# Retained check names per lifecycle stage, and how each projects onto the
# report's new-behavior (behavioral) and preserved-behavior (regression) sides.
# A stage runs its own verifier, then every earlier verifier in descending
# order, then the regression command.
def _stage_checks(stage: str) -> tuple[str, ...]:
    sequence = lifecycle_stage_sequence(stage)
    earlier = lifecycle_stage_names(max(sequence, 2))[:sequence]
    return (*(lifecycle_check_name(name) for name in reversed(earlier)), "regression")


def _stage_check_sides(stage: str) -> dict[str, tuple[str, ...]]:
    checks = _stage_checks(stage)
    return {"behavioral": checks[:1], "regression": checks[1:]}


_REPOSITORY_CHECK_FIELDS: Final = frozenset(
    {
        "arguments",
        "returncode",
        "elapsed_seconds",
        "log",
        "log_digest",
        "check",
        "collected",
        "passed",
        "failed",
        "skipped",
        "status",
    }
)

# Failed-check reasons from repository_checks/repository_grading: counted records
# keep their counts; uncounted records carry no trustworthy test counts.
_COUNTED_FAILURE_REASONS: Final = frozenset(
    {"collected-count-mismatch", "collected-set-mismatch"}
)
_UNCOUNTED_FAILURE_REASONS: Final = frozenset(
    {"incomplete-check-evidence", "canary-mismatch"}
)
_UNCOUNTED_CHECK_FIELDS: Final = frozenset(
    {
        "arguments",
        "returncode",
        "elapsed_seconds",
        "log",
        "log_digest",
        "status",
        "reason",
    }
)


def _is_digest(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == len("sha256:") + 64
        and value.startswith("sha256:")
        and all(character in "0123456789abcdef" for character in value[7:])
    )


@contextmanager
def _output_lock(root: Path) -> Iterator[None]:
    """Serialize every read, reservation, transport, and render for one root."""
    lock_path = root / ".completion.lock"
    _check_ancestor_safety(lock_path.parent)
    descriptor = os.open(
        lock_path,
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
        0o600,
    )
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


type Collector = Callable[[dict[str, str], str], dict[str, Any]]
type JudgeTransport = Callable[
    [str, dict[str, Any]],
    Mapping[str, Any] | report_judge_transport.JudgeExchange | None,
]
type TrustedGrader = Callable[[Path, Path], Mapping[str, Any]]
# (stage id, directory for the stage's votes, masked judge payload, judge input
# record). Writes ``requirement_fit.RESULT_FILE`` there when the task has a
# frozen requirement list.
type RequirementFit = Callable[
    [str, Path, Mapping[str, Any], Mapping[str, Any]], object
]
# (judge input record, retained verifier output or None) -> the stage's
# ``test-fairness-result-v1`` record, or ``None`` when the task has no list.
type TestFairness = Callable[[Mapping[str, Any], str | None], Mapping[str, Any] | None]


class CompletionError(ValueError):
    """Raised when a retained completion cannot be safely resumed or completed."""


def local_grader(initial_run: Path, *, future_run: Path | None = None) -> TrustedGrader:
    """Return an explicit hook around the existing trusted local grader.

    The returned hook is inert until supplied to ``complete_benchmark_report``.
    Calling it may execute the existing contained verifier, so callers must
    provide the same scope-matched authorization required by local_grading.
    """

    initial_run = _private_directory(initial_run, label="initial grading run")
    if future_run is not None:
        future_run = _private_directory(future_run, label="future grading run")

    def run(_input_path: Path, output_root: Path) -> Mapping[str, Any]:
        from codequalitybench.pilot.local_grading import grade

        target = output_root / "trusted-grade"
        return grade(initial_run, future_run=future_run, output_dir=target)

    return run


def repository_grader(
    grading_run: Path | str | Sequence[Path | str],
    repository: Path | str | None = None,
) -> TrustedGrader:
    """Return an inert adapter for retained repository grading artifacts.

    One ``repository-submission-grading-v1`` artifact grades an initial-only
    run. A lifecycle run passes one ``repository-stage-grading-v1`` artifact per
    retained stage, each bound to that stage's identity and archive digest.
    The repository grader already executed the checks in its own contained
    namespace. Completion only validates and projects its immutable evidence.
    It never imports submitted code or starts the repository grader again.
    """
    runs = [grading_run] if isinstance(grading_run, (str, Path)) else list(grading_run)
    if not runs or len(runs) > _MAX_STAGES:
        raise CompletionError("repository grading run count is out of bounds")
    grading_roots = [
        _private_directory(run, label="repository grading run") for run in runs
    ]
    if len(set(grading_roots)) != len(grading_roots):
        raise CompletionError("repository grading runs must be distinct")
    for grading_root in grading_roots:
        _check_ancestor_safety(grading_root)
    repository_root = _private_directory(
        repository or Path(__file__).resolve().parents[3],
        label="repository checkout",
    )
    _check_ancestor_safety(repository_root)

    def run(input_path: Path, _output_root: Path) -> Mapping[str, Any]:
        if len(grading_roots) == 1:
            grade, _ = _read_json(
                grading_roots[0] / "grading.json", label="repository grading artifact"
            )
            if grade.get("schema_version") != _STAGE_GRADING_SCHEMA:
                return _load_repository_grade(
                    grading_roots[0], repository_root, input_path
                )
        return _load_stage_grades(grading_roots, repository_root, input_path)

    return run


def _private_file(value: Path | str, *, label: str) -> Path:
    path = Path(value).expanduser()
    if (
        not path.is_absolute()
        or path != path.resolve()
        or path.is_symlink()
        or not path.is_file()
    ):
        raise CompletionError(f"{label} must be an absolute real file")
    try:
        info = path.stat()
    except OSError as error:
        raise CompletionError(f"{label} cannot be inspected") from error
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise CompletionError(f"{label} must be private to the current user")
    return path


def _private_directory(value: Path | str, *, label: str) -> Path:
    path = Path(value).expanduser()
    if (
        not path.is_absolute()
        or path != path.resolve()
        or path.is_symlink()
        or not path.is_dir()
    ):
        raise CompletionError(f"{label} must be an absolute real directory")
    try:
        info = path.stat()
    except OSError as error:
        raise CompletionError(f"{label} cannot be inspected") from error
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise CompletionError(f"{label} must be private to the current user")
    return path


def _check_ancestor_safety(path: Path) -> None:
    for parent in (path, *path.parents):
        if parent.exists() and parent.is_symlink():
            raise CompletionError("completion path contains a symlink ancestor")


def _output_root(value: Path | str) -> tuple[Path, bool]:
    path = Path(value).expanduser()
    if not path.is_absolute() or path != path.resolve():
        raise CompletionError("output directory must be absolute and resolved")
    _check_ancestor_safety(path.parent)
    if path.is_symlink():
        raise CompletionError("output directory must not be a symlink")
    if not path.exists():
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
        return path, False
    if not path.is_dir():
        raise CompletionError("output directory must be a directory")
    info = path.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise CompletionError("output directory must be private to the current user")
    return path, True


def _read_json(
    path: Path, *, label: str, precise_numbers: bool = False
) -> tuple[dict[str, Any], bytes]:
    _private_file(path, label=label)
    try:
        value, raw = reference_judging._load_json(path)
    except (OSError, TypeError, UnicodeError, ValueError) as error:
        raise CompletionError(f"{label} is malformed") from error
    # The judge loader validates bounds and duplicate keys, but its Decimal
    # representation cannot be used by the native-number analyzer receipt codec.
    # Preserve that codec's 0.0 versus 0 identity. Responses retain exact decimals
    # so excessive judge-score precision cannot disappear through float rounding.
    return (value if precise_numbers else json.loads(raw)), raw


def _write_new(path: Path, data: bytes) -> None:
    _check_ancestor_safety(path.parent)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise


def _write_json_new(path: Path, value: Mapping[str, Any]) -> None:
    _write_new(path, canonical(value) + b"\n")


def _write_json_same(path: Path, value: Mapping[str, Any]) -> None:
    """Write once; a resumed run must reproduce an already prepared file exactly."""
    data = canonical(value) + b"\n"
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
            raise CompletionError("prepared judge artifact changed")
        return
    _write_new(path, data)


def _write_state(path: Path, value: Mapping[str, Any]) -> None:
    if path.is_symlink():
        raise CompletionError("completion state must not be a symlink")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(canonical(value) + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _safe_relative(value: object, *, label: str) -> str:
    if not isinstance(value, str) or not value or value.startswith("/"):
        raise CompletionError(f"{label} must be a safe relative path")
    path = Path(value)
    if "\\" in value or any(part in {"", ".", ".."} for part in path.parts):
        raise CompletionError(f"{label} must be a safe relative path")
    return path.as_posix()


def _copy_tree(source: Path, target: Path) -> None:
    if target.exists() or target.is_symlink():
        raise FileExistsError(target)
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    for item in sorted(source.rglob("*"), key=lambda path: path.as_posix()):
        relative = item.relative_to(source)
        for part in relative.parts:
            _safe_relative(part, label="derived artifact path")
        destination = target / relative
        if item.is_symlink():
            raise CompletionError("derived source contains a symlink")
        if item.is_dir():
            destination.mkdir(mode=0o700, exist_ok=False)
            continue
        if not item.is_file():
            raise CompletionError("derived source contains a non-regular artifact")
        _write_new(destination, item.read_bytes())


def _recipe(value: Path | str | Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    if isinstance(value, Mapping):
        record = deepcopy(dict(value))
        raw = canonical(record)
    else:
        path = _private_file(value, label="judge recipe")
        record, raw = _read_json(path, label="judge recipe")
    if (
        not {"schema_version", "stages"}
        <= set(record)
        <= {
            "schema_version",
            "stages",
            "judge",
        }
    ):
        raise CompletionError("judge recipe has an unsupported shape")
    if "judge" in record:
        try:
            report_judge_transport.JudgeSettings.from_mapping(record["judge"])
        except (TypeError, ValueError) as error:
            raise CompletionError("judge recipe settings are invalid") from error
    if record["schema_version"] != RECIPE_SCHEMA_VERSION:
        raise CompletionError("unsupported judge recipe schema")
    stages = record["stages"]
    if not isinstance(stages, list) or len(stages) > _MAX_STAGES:
        raise CompletionError("judge recipe stages are not bounded")
    seen: set[str] = set()
    for index, item in enumerate(stages, 1):
        if not isinstance(item, Mapping) or set(item) != {"stage_id", "input"}:
            raise CompletionError(f"invalid judge recipe stage {index}")
        stage_id = item["stage_id"]
        if not isinstance(stage_id, str) or not stage_id.strip() or stage_id in seen:
            raise CompletionError("judge recipe stage IDs must be unique")
        if not isinstance(item["input"], Mapping):
            raise CompletionError(
                f"judge recipe stage {stage_id} input must be an object"
            )
        seen.add(stage_id)
    return record, digest(raw)


def _manifest_identity(data: Mapping[str, Any]) -> tuple[str, str, str]:
    manifest = data.get("manifest")
    if not isinstance(manifest, Mapping):
        raise CompletionError("retained input manifest is missing")
    task_id = manifest.get(
        "task_id", manifest.get("task", manifest.get("benchmark_id"))
    )
    lifecycle_id = manifest.get("lifecycle_id")
    report_id = manifest.get("report_id", manifest.get("id"))
    if not all(
        isinstance(item, str) and item.strip()
        for item in (task_id, lifecycle_id, report_id)
    ):
        raise CompletionError(
            "retained input lacks task, lifecycle, or report identity"
        )
    return str(task_id), str(lifecycle_id), str(report_id)


def _validate_task_link(task_input: Path | str | None, task_id: str) -> Path | None:
    if task_input is None:
        return None
    path = _private_file(task_input, label="task input")
    try:
        envelope = load_task_envelope_json(path)
    except (OSError, TypeError, ValueError) as error:
        raise CompletionError("task input is malformed") from error
    task = envelope.get("task")
    if not isinstance(task, Mapping) or task.get("task_id") != task_id:
        raise CompletionError("task input does not match retained task")
    return path


def _repository_artifact_files(root: Path) -> dict[str, Path]:
    try:
        entries = {item.name: item for item in root.iterdir()}
    except OSError as error:
        raise CompletionError(
            "repository grading artifact cannot be inspected"
        ) from error
    if set(entries) != _REPOSITORY_FILES:
        raise CompletionError("repository grading artifact contains unsafe files")
    files: dict[str, Path] = {}
    for name in sorted(_REPOSITORY_FILES):
        path = _private_file(root / name, label=f"repository grading {name}")
        try:
            if path.stat().st_nlink != 1:
                raise CompletionError(
                    f"repository grading {name} must be a unique regular file"
                )
        except OSError as error:
            raise CompletionError(
                f"repository grading {name} cannot be inspected"
            ) from error
        files[name] = path
    return files


def _stage_artifact_files(root: Path, logs: set[str]) -> dict[str, Path]:
    expected = {"grading.json", "submission.tar.gz"} | {f"{name}.log" for name in logs}
    try:
        entries = {item.name for item in root.iterdir()}
    except OSError as error:
        raise CompletionError("stage grading artifact cannot be inspected") from error
    # The report-only visible-suite record sits beside the grade.
    if entries - {VISIBLE_FILE, VISIBLE_LOG} != expected:
        raise CompletionError("stage grading artifact contains unsafe files")
    files: dict[str, Path] = {}
    for name in sorted(expected):
        path = _private_file(root / name, label=f"stage grading {name}")
        if path.stat().st_nlink != 1:
            raise CompletionError(f"stage grading {name} must be a unique regular file")
        files[name] = path
    return files


def _validated_uncounted_check(
    name: str,
    check: Mapping[str, Any],
    *,
    expected_arguments: list[str],
    expected_collected: int | None,
    log: Path | None,
) -> str:
    """Validate a failed check that produced no trustworthy test counts."""
    reason = check.get("reason")
    if reason == "pristine-collection-failed":
        # The grader could not collect the pristine regression suite: no run, no log.
        if name != "regression" or set(check) != {"arguments", "status", "reason"}:
            raise CompletionError("stage grading check fields mismatch")
    elif reason in _UNCOUNTED_FAILURE_REASONS:
        # Behavioral checks carry their expected count even when no counts exist.
        fields = set(_UNCOUNTED_CHECK_FIELDS)
        if expected_collected is not None:
            fields.add("expected_collected")
        if set(check) != fields or type(check["returncode"]) is not int:
            raise CompletionError("stage grading check fields mismatch")
        if (
            expected_collected is not None
            and check["expected_collected"] != expected_collected
        ):
            raise CompletionError("stage grading behavioral count binding mismatch")
        if log is None or check["log"] != str(log):
            raise CompletionError("stage grading check definition mismatch")
        if (
            not _is_digest(check["log_digest"])
            or digest(log.read_bytes()) != check["log_digest"]
        ):
            raise CompletionError("stage grading log digest mismatch")
    else:
        raise CompletionError("stage grading check fields mismatch")
    if check["arguments"] != expected_arguments or check["status"] != "failed":
        raise CompletionError("stage grading check status mismatch")
    return "failed"


def _validated_check(
    name: str,
    check: object,
    *,
    expected_arguments: list[str],
    expected_collected: int | None,
    log: Path | None,
) -> str:
    """Validate one retained check against its definition; return its status."""
    if isinstance(check, Mapping) and "collected" not in check:
        return _validated_uncounted_check(
            name,
            check,
            expected_arguments=expected_arguments,
            expected_collected=expected_collected,
            log=log,
        )
    fields = set(_REPOSITORY_CHECK_FIELDS)
    if expected_collected is not None:
        fields.add("expected_collected")
    if (
        not isinstance(check, Mapping)
        or set(check) - {"reason"} != fields
        or log is None
    ):
        raise CompletionError("stage grading check fields mismatch")
    if (
        check["arguments"] != expected_arguments
        or check["check"] != expected_arguments[3]
        or check["log"] != str(log)
    ):
        raise CompletionError("stage grading check definition mismatch")
    if (
        not _is_digest(check["log_digest"])
        or digest(log.read_bytes()) != (check["log_digest"])
    ):
        raise CompletionError("stage grading log digest mismatch")
    counts = {key: check[key] for key in ("collected", "passed", "failed", "skipped")}
    if (
        type(check["returncode"]) is not int
        or any(type(value) is not int or value < 0 for value in counts.values())
        or counts["collected"] <= 0
        or counts["passed"] + counts["failed"] + counts["skipped"]
        != counts["collected"]
        or counts["skipped"] != 0
    ):
        raise CompletionError(f"stage grading {name} counts are malformed")
    count_matches = expected_collected is None or (
        check.get("expected_collected") == expected_collected
        and counts["collected"] == expected_collected
    )
    if expected_collected is not None and (
        check.get("expected_collected") != expected_collected
    ):
        raise CompletionError("stage grading behavioral count binding mismatch")
    status = (
        "passed"
        if check["returncode"] == 0
        and counts["passed"] == counts["collected"]
        and counts["failed"] == 0
        and count_matches
        else "failed"
    )
    if check["status"] != status or (
        "reason" in check
        and (status != "failed" or check["reason"] not in _COUNTED_FAILURE_REASONS)
    ):
        raise CompletionError("stage grading check status mismatch")
    return status


def _load_stage_grade(
    root: Path, repository_root: Path, task_id: str, stages: list[Mapping[str, Any]]
) -> tuple[Mapping[str, Any], dict[str, Any]]:
    """Validate one per-stage grade and bind it to one retained stage."""
    grade, _ = _read_json(root / "grading.json", label="stage grading artifact")
    stage = grade.get("stage")
    if (
        grade.get("schema_version") != _STAGE_GRADING_SCHEMA
        or set(grade) != _STAGE_GRADE_FIELDS
        or not is_lifecycle_stage_name(stage)
        or grade.get("task_id") != task_id
    ):
        raise CompletionError("stage grading artifact fields mismatch")
    stage_checks = _stage_checks(stage)
    checks = grade["checks"]
    if not isinstance(checks, Mapping) or set(checks) != set(stage_checks):
        raise CompletionError("stage grading check evidence mismatch")
    logs = {
        name
        for name in stage_checks
        if not isinstance(checks[name], Mapping) or "log" in checks[name]
    }
    files = _stage_artifact_files(root, logs)
    try:
        draft = load_lifecycle_draft(repository_root, task_id)
    except (OSError, TypeError, ValueError) as error:
        raise CompletionError("stage grading task identity mismatch") from error
    names = tuple(
        reversed(
            lifecycle_stage_names(max(lifecycle_stage_sequence(stage), 2))[
                : lifecycle_stage_sequence(stage)
            ]
        )
    )
    if stage not in draft.stages:
        raise CompletionError("stage grading task identity mismatch")
    if (
        grade["task_digest"] != draft.task_digest
        or grade["draft_manifest_digest"] != draft.manifest_digest
        or grade["upstream_commit"] != draft.source_commit
        or grade["stage_id"] != draft.stages[stage].stage_id
        or grade["cumulative"] is not (stage != "initial")
        or grade["verifier_ids"]
        != {name: draft.stages[name].verifier_id for name in names}
        or grade["verifier_driver_digest"] != digest(repository_checks._DRIVER.encode())
    ):
        raise CompletionError("stage grading task or verifier identity mismatch")
    if (
        grade["containment"] not in _REPOSITORY_CONTAINMENTS
        or grade["experimental"] is not True
        or grade["model_execution"] is not False
        or grade["lifecycle_complete"] is not False
        or grade["difficulty_calibrated"] is not False
        or grade["corpus_accepted"] is not False
        or not isinstance(grade["evaluator_boundary"], Mapping)
        or not isinstance(grade["limitations"], list)
        or any(
            type(item) is not str or not item.strip() for item in grade["limitations"]
        )
    ):
        raise CompletionError("stage grading containment evidence mismatch")
    matches = [
        item
        for item in stages
        if item.get("stage_identity") == grade["stage_id"]
        and item.get("source_digest") == grade["source_digest"]
    ]
    if len(matches) != 1 or not _is_digest(grade["source_digest"]):
        raise CompletionError("stage grading does not bind a retained stage archive")
    submission = files["submission.tar.gz"].read_bytes()
    if digest(submission) != grade["source_digest"]:
        raise CompletionError("stage grading source digest mismatch")
    try:
        repository_tasks.inspect_archive(submission, "repository")
    except (TypeError, ValueError) as error:
        raise CompletionError("stage grading submission archive is unsafe") from error
    verifier_for = {lifecycle_check_name(name): name for name in names}
    statuses: dict[str, str] = {}
    for name in stage_checks:
        kind = "regression" if name == "regression" else "behavioral"
        expected_arguments = ["-I", "-S", "/verifier/driver.py", kind]
        if kind == "regression":
            expected_arguments.extend(draft.regression_tests)
        statuses[name] = _validated_check(
            name,
            checks[name],
            expected_arguments=expected_arguments,
            expected_collected=(
                len(
                    repository_grading.expected_behavioral_ids(
                        {"test_task.py": draft.stages[verifier_for[name]].verifier}
                    )
                )
                if name in verifier_for
                else None
            ),
            log=files.get(f"{name}.log"),
        )
    all_passed = all(status == "passed" for status in statuses.values())
    if grade["status"] != ("completed" if all_passed else "failed") or (
        grade["correctness"] is not all_passed
    ):
        raise CompletionError("stage grading result status mismatch")
    output = "".join(
        f"{name}.log:\n"
        f"{files[f'{name}.log'].read_bytes().decode('utf-8', errors='replace')}"
        if f"{name}.log" in files
        else f"{name}: {checks[name]['reason']} (no log)\n"
        for name in stage_checks
    )[:_MAX_TEXT]
    status = "passed" if all_passed else "failed"
    sides = _stage_check_sides(stage)
    record = {
        "stage_id": matches[0]["stage_id"],
        "stage_identity": grade["stage_id"],
        "source_digest": grade["source_digest"],
        "status": status,
        "verification": {
            "status": status,
            "owned_cleanup_confirmed": True,
            "verifier_identity": grade["verifier_driver_digest"],
            "output_digest": digest(output.encode()),
            "output": output,
            "returncode": 0
            if all_passed
            else next(
                (
                    checks[name]["returncode"]
                    for name in stage_checks
                    if checks[name].get("returncode", 0) != 0
                ),
                1,
            ),
            "expected_tests": list(stage_checks),
            "test_names": list(stage_checks),
            "discovered": len(stage_checks),
            "tests_run": len(stage_checks),
            "failures": sum(value != "passed" for value in statuses.values()),
            "errors": 0,
            "skipped": 0,
        },
        "evidence_digests": {
            "submission.tar.gz": grade["source_digest"],
            **{
                f"{name}.log": checks[name]["log_digest"]
                for name in stage_checks
                if "log_digest" in checks[name]
            },
        },
    }
    # Counted sides only: a check without trustworthy counts leaves the per-side
    # split absent rather than inventing zeros.
    if all("collected" in checks[name] for name in stage_checks):
        record["check_results"] = {
            side: {
                "status": (
                    "passed"
                    if all(statuses[name] == "passed" for name in members)
                    else "failed"
                ),
                "passed": sum(checks[name]["passed"] for name in members),
                "collected": sum(checks[name]["collected"] for name in members),
                "failed": sum(checks[name]["failed"] for name in members),
            }
            for side, members in sides.items()
        }
    try:
        visible = visible_outcome(root, grade["source_digest"])
    except (OSError, ValueError) as error:
        raise CompletionError("stage grading visible record mismatch") from error
    if visible is not None:
        # Report-only false-pass input; never part of status or correctness.
        record["visible_check"] = visible
    return grade, record


def _load_stage_grades(
    grading_roots: Sequence[Path], repository_root: Path, input_path: Path
) -> dict[str, Any]:
    """Project one stage grade per retained lifecycle stage archive."""
    retained, _ = _read_json(input_path, label="retained input")
    task_id, _, _ = _manifest_identity(retained)
    outcome = retained.get("outcome")
    stages = outcome.get("stages") if isinstance(outcome, Mapping) else None
    if not isinstance(stages, list) or any(
        not isinstance(item, Mapping) for item in stages
    ):
        raise CompletionError("stage grading input stage binding mismatch")
    retained_archives = [
        item for item in stages if _is_digest(item.get("source_digest"))
    ]
    by_stage: dict[str, dict[str, Any]] = {}
    limitations: list[str] = []
    for root in grading_roots:
        grade, record = _load_stage_grade(root, repository_root, task_id, stages)
        if record["stage_id"] in by_stage:
            raise CompletionError("stage grading binds one stage twice")
        by_stage[record["stage_id"]] = record
        limitations.extend(
            item for item in grade["limitations"] if item not in limitations
        )
    if set(by_stage) != {item["stage_id"] for item in retained_archives}:
        raise CompletionError("every retained stage archive needs its stage grade")
    ordered = [
        by_stage[item["stage_id"]] for item in stages if item["stage_id"] in by_stage
    ]
    all_passed = all(record["status"] == "passed" for record in ordered)
    return {
        "schema_version": "private-local-grading-v1",
        "task_id": task_id,
        "status": "completed" if all_passed else "failed",
        "experimental": True,
        "lifecycle_complete": False,
        "stages": ordered,
        "judge": {"status": "not_requested", "gate_authority": "none"},
        "limitations": limitations,
    }


def _load_repository_grade(
    grading_root: Path, repository_root: Path, input_path: Path
) -> dict[str, Any]:
    files = _repository_artifact_files(grading_root)
    grade, _ = _read_json(files["grading.json"], label="repository grading artifact")
    if grade.get("schema_version") != _REPOSITORY_GRADING_SCHEMA:
        raise CompletionError("repository grading schema mismatch")
    babel = grade.get("task_id") == repository_grading.BABEL_TASK_ID
    expected_fields = _REPOSITORY_GRADE_FIELDS
    provisioning_evidence: dict[str, str] = {}
    if babel:
        from codequalitybench.pilot.babel_evaluator import (
            expected_provisioning_identity,
        )

        expected_fields = expected_fields | {"evaluator_provisioning"}
        provisioning = grade.get("evaluator_provisioning")
        if not isinstance(provisioning, dict) or canonical(provisioning) != canonical(
            expected_provisioning_identity()
        ):
            raise CompletionError("Babel evaluator provisioning identity mismatch")
        provisioning_evidence["evaluator_provisioning"] = digest(
            canonical(provisioning)
        )
    if set(grade) != expected_fields:
        raise CompletionError("repository grading artifact fields mismatch")

    retained, _ = _read_json(input_path, label="retained input")
    retained_task_id, _, _ = _manifest_identity(retained)
    task_id = grade["task_id"]
    if not isinstance(task_id, str) or task_id != retained_task_id:
        raise CompletionError("repository grading task identity mismatch")
    for field in ("task_digest", "source_digest", "verifier_driver_digest"):
        if not _is_digest(grade[field]):
            raise CompletionError(f"repository grading {field} is malformed")

    try:
        if task_id in {
            repository_grading.TINYDB_TASK_ID,
            repository_grading.NETWORKX_SOURCE_ADMITTED_TASK_ID,
            repository_grading.BABEL_TASK_ID,
        }:
            _, regression_tests, _, task_digest, upstream_commit = (
                repository_grading._grading_inputs(repository_root, task_id)
            )
        else:
            task, _ = repository_tasks.load_task(repository_root, task_id)
            task_path = _private_file(
                repository_root
                / "benchmarks"
                / "repository-tasks"
                / task_id
                / "task.json",
                label="repository task manifest",
            )
            task_digest = digest(task_path.read_bytes())
            regression_tests = task["regression_tests"]
            upstream_commit = task["upstream"]["commit"]
    except (OSError, TypeError, ValueError) as error:
        raise CompletionError("repository grading task identity mismatch") from error
    if grade["task_digest"] != task_digest:
        raise CompletionError("repository grading task digest mismatch")
    if grade["upstream_commit"] != upstream_commit:
        raise CompletionError("repository grading task source identity mismatch")

    manifest = retained.get("manifest")
    source_archive = (
        manifest.get("source_archive") if isinstance(manifest, Mapping) else None
    )
    archive_source_digest = (
        source_archive.get("source_digest")
        if isinstance(source_archive, Mapping)
        else None
    )
    selected_source_digest = (
        source_archive.get("selected_source_digest")
        if isinstance(source_archive, Mapping)
        else None
    )
    if (
        not _is_digest(archive_source_digest)
        or not _is_digest(selected_source_digest)
        or grade["source_digest"] != archive_source_digest
    ):
        raise CompletionError("repository grading source archive identity mismatch")

    outcome = retained.get("outcome")
    stages = outcome.get("stages") if isinstance(outcome, Mapping) else None
    if not isinstance(stages, list) or len(stages) != 1:
        raise CompletionError("repository grading input stage binding mismatch")
    stage = stages[0]
    if not isinstance(stage, Mapping):
        raise CompletionError("repository grading input stage binding mismatch")
    stage_id = stage.get("stage_id")
    stage_identity = stage.get("stage_identity")
    retained_source_digest = stage.get("source_digest")
    if (
        not isinstance(stage_id, str)
        or not stage_id.strip()
        or not isinstance(stage_identity, str)
        or not stage_identity.strip()
        or not _is_digest(retained_source_digest)
        or retained_source_digest != selected_source_digest
    ):
        raise CompletionError("repository grading selected source identity mismatch")

    submission = files["submission.tar.gz"].read_bytes()
    if digest(submission) != grade["source_digest"]:
        raise CompletionError("repository grading source digest mismatch")
    try:
        repository_tasks.inspect_archive(submission, "repository")
    except (TypeError, ValueError) as error:
        raise CompletionError(
            "repository grading submission archive is unsafe"
        ) from error

    expected_verifier_digest = digest(repository_checks._DRIVER.encode())
    if grade["verifier_driver_digest"] != expected_verifier_digest:
        raise CompletionError("repository grading verifier digest mismatch")
    if (
        grade["containment"] not in _REPOSITORY_CONTAINMENTS
        or grade["experimental"] is not True
        or grade["model_execution"] is not False
        or grade["lifecycle_complete"] is not False
        or grade["difficulty_calibrated"] is not False
        or grade["corpus_accepted"] is not False
    ):
        raise CompletionError("repository grading containment evidence mismatch")
    if not isinstance(grade["limitations"], list) or any(
        type(item) is not str or not item.strip() for item in grade["limitations"]
    ):
        raise CompletionError("repository grading limitations are malformed")

    checks = grade["checks"]
    if not isinstance(checks, Mapping) or set(checks) != set(_REPOSITORY_CHECKS):
        raise CompletionError("repository grading check evidence mismatch")
    log_output: dict[str, bytes] = {}
    check_statuses: dict[str, str] = {}
    for kind in _REPOSITORY_CHECKS:
        check = checks[kind]
        if not isinstance(check, Mapping) or set(check) != _REPOSITORY_CHECK_FIELDS:
            raise CompletionError("repository grading check fields mismatch")
        arguments = check["arguments"]
        expected_arguments = ["-I", "-S", "/verifier/driver.py", kind]
        if kind == "regression":
            if not isinstance(regression_tests, list) or any(
                type(item) is not str for item in regression_tests
            ):
                raise CompletionError("repository grading check definition mismatch")
            expected_arguments.extend(regression_tests)
        if arguments != expected_arguments or check["check"] != kind:
            raise CompletionError("repository grading check definition mismatch")
        if type(check["returncode"]) is not int:
            raise CompletionError("repository grading check return code is malformed")
        elapsed = check["elapsed_seconds"]
        if (
            type(elapsed) not in {int, float}
            or not math.isfinite(float(elapsed))
            or elapsed < 0
        ):
            raise CompletionError("repository grading check timing is malformed")
        log_path = check["log"]
        expected_log_path = files[f"{kind}.log"]
        if not isinstance(log_path, str) or Path(log_path) != expected_log_path:
            raise CompletionError("repository grading log path mismatch")
        log = expected_log_path.read_bytes()
        if not _is_digest(check["log_digest"]) or digest(log) != check["log_digest"]:
            raise CompletionError("repository grading log digest mismatch")
        counts = {
            key: check[key] for key in ("collected", "passed", "failed", "skipped")
        }
        if any(type(value) is not int or value < 0 for value in counts.values()):
            raise CompletionError("repository grading check counts are malformed")
        if (
            counts["collected"] <= 0
            or counts["passed"] + counts["failed"] + counts["skipped"]
            != counts["collected"]
            or counts["skipped"] != 0
        ):
            raise CompletionError("repository grading check arithmetic mismatch")
        expected_status = (
            "passed"
            if check["returncode"] == 0
            and counts["passed"] == counts["collected"]
            and counts["failed"] == 0
            else "failed"
        )
        if check["status"] != expected_status:
            raise CompletionError("repository grading check status mismatch")
        log_output[kind] = log
        check_statuses[kind] = expected_status

    all_passed = all(status == "passed" for status in check_statuses.values())
    expected_status = "completed" if all_passed else "failed"
    if grade["status"] != expected_status or grade["correctness"] is not all_passed:
        raise CompletionError("repository grading result status mismatch")

    output = "".join(
        f"{kind}.log:\n{log_output[kind].decode('utf-8', errors='replace')}"
        for kind in _REPOSITORY_CHECKS
    )[:_MAX_TEXT]
    verification_status = "passed" if all_passed else "failed"
    return {
        "schema_version": "private-local-grading-v1",
        "task_id": task_id,
        "status": grade["status"],
        "experimental": True,
        "lifecycle_complete": False,
        "stages": [
            {
                "stage_id": stage_id,
                "stage_identity": stage_identity,
                "source_digest": retained_source_digest,
                "status": verification_status,
                "verification": {
                    "status": verification_status,
                    "owned_cleanup_confirmed": True,
                    "verifier_identity": grade["verifier_driver_digest"],
                    "output_digest": digest(output.encode()),
                    "output": output,
                    "returncode": 0
                    if all_passed
                    else next(
                        (
                            check["returncode"]
                            for check in checks.values()
                            if isinstance(check, Mapping) and check["returncode"] != 0
                        ),
                        1,
                    ),
                    "expected_tests": list(_REPOSITORY_CHECKS),
                    "test_names": list(_REPOSITORY_CHECKS),
                    "discovered": len(_REPOSITORY_CHECKS),
                    "tests_run": len(_REPOSITORY_CHECKS),
                    "failures": 0 if all_passed else 1,
                    "errors": 0,
                    "skipped": 0,
                },
                # Per-check counts so reports can split new-behaviour checks from
                # preserved regression checks instead of one pass/fail bit.
                "check_results": {
                    kind: {
                        "status": check_statuses[kind],
                        "passed": checks[kind]["passed"],
                        "collected": checks[kind]["collected"],
                        "failed": checks[kind]["failed"],
                    }
                    for kind in _REPOSITORY_CHECKS
                },
                "evidence_digests": {
                    "submission.tar.gz": grade["source_digest"],
                    "selected_source_digest": selected_source_digest,
                    **provisioning_evidence,
                    **{
                        f"{kind}.log": checks[kind]["log_digest"]
                        for kind in _REPOSITORY_CHECKS
                    },
                },
            }
        ],
        "judge": {"status": "not_requested", "gate_authority": "none"},
        "limitations": deepcopy(grade["limitations"]),
    }


def _trusted_stage_status(
    grade: object, *, task_id: str, stage: Mapping[str, Any]
) -> str:
    """Accept only the existing local-grading verifier evidence shape.

    A plain ``grade.status`` is never promoted. The retained record must carry
    the verifier output digest, exact verifier identity, expected test source,
    confirmed owned cleanup, and a source-bound evidence digest. This is still
    an offline structural validation, not cryptographic provenance attestation.
    """
    if not isinstance(grade, Mapping):
        return "ungraded"
    if (
        grade.get("schema_version") != "private-local-grading-v1"
        or grade.get("task_id") != task_id
    ):
        return "ungraded"
    candidates = [
        item
        for item in grade.get("stages", [])
        if isinstance(item, Mapping) and item.get("stage_id") == stage.get("stage_id")
    ]
    if len(candidates) != 1:
        return "ungraded"
    candidate = candidates[0]
    verification = candidate.get("verification")
    evidence = candidate.get("evidence_digests")
    status = candidate.get("status")
    expected_tests = (
        verification.get("expected_tests")
        if isinstance(verification, Mapping)
        else None
    )
    test_names = (
        verification.get("test_names") if isinstance(verification, Mapping) else None
    )
    output = verification.get("output") if isinstance(verification, Mapping) else None
    verifier_identity = (
        verification.get("verifier_identity")
        if isinstance(verification, Mapping)
        else None
    )
    output_digest = (
        verification.get("output_digest") if isinstance(verification, Mapping) else None
    )
    expected_verifier_identity = (
        candidate.get("expected_verifier_identity")
        or verification.get("expected_verifier_identity")
        if isinstance(verification, Mapping)
        else candidate.get("expected_verifier_identity")
    )
    if (
        candidate.get("stage_identity") != stage.get("stage_identity")
        or candidate.get("source_digest") != stage.get("source_digest")
        or not isinstance(verification, Mapping)
        or verification.get("status") not in {"passed", "failed"}
        or verification.get("owned_cleanup_confirmed") is not True
        or not _is_digest(verifier_identity)
        or not _is_digest(output_digest)
        or not isinstance(output, str)
        or digest(output.encode()) != output_digest
        or (
            expected_verifier_identity is not None
            and (
                not _is_digest(expected_verifier_identity)
                or verifier_identity != expected_verifier_identity
            )
        )
        or not isinstance(expected_tests, list)
        or not expected_tests
        or any(type(item) is not str or not item.strip() for item in expected_tests)
        or (
            status == "passed"
            and (
                not isinstance(test_names, list)
                or test_names != expected_tests
                or verification.get("returncode") != 0
                or verification.get("discovered") != len(expected_tests)
                or verification.get("tests_run") != len(expected_tests)
                or verification.get("failures") != 0
                or verification.get("errors") != 0
                or verification.get("skipped") != 0
            )
        )
        or status not in {"passed", "failed"}
        or not isinstance(evidence, Mapping)
        or not evidence
        or any(
            not isinstance(key, str)
            or not isinstance(value, str)
            or not value.startswith("sha256:")
            for key, value in evidence.items()
        )
        or stage.get("source_digest") not in set(evidence.values())
    ):
        return "ungraded"
    return (
        "passed"
        if status == "passed" and verification["status"] == "passed"
        else "failed"
    )


def _trusted_statuses(data: Mapping[str, Any]) -> dict[str, str]:
    task_id, _, _ = _manifest_identity(data)
    outcome = data.get("outcome")
    grade = data.get("grade")
    stages = outcome.get("stages") if isinstance(outcome, Mapping) else None
    if not isinstance(stages, list):
        raise CompletionError("retained outcome stages are missing")
    # A skipped stage never ran, so it has no grade to validate or withhold.
    return {
        str(stage.get("stage_id")): _trusted_stage_status(
            grade, task_id=task_id, stage=stage
        )
        for stage in stages
        if isinstance(stage, Mapping)
        and isinstance(stage.get("stage_id"), str)
        and not language_backfill.is_skipped_stage(stage)
    }


def _ungraded_projection(
    data: Mapping[str, Any], statuses: Mapping[str, str]
) -> dict[str, Any]:
    projected = deepcopy(dict(data))
    grade = projected.get("grade")
    if not isinstance(grade, Mapping) or all(
        status in {"passed", "failed"} for status in statuses.values()
    ):
        return projected
    projected_grade = deepcopy(dict(grade))
    projected_grade["schema_version"] = "private-local-grading-projection-v1"
    projected_grade["status"] = "ungraded"
    projected_grade["lifecycle_complete"] = False
    reason = "Retained grade evidence was not validated by the completion boundary; no grade is inferred."
    limitations = grade.get("limitations", [])
    projected_grade["limitations"] = (
        [item for item in limitations if item != reason]
        if isinstance(limitations, list)
        else []
    )
    projected_grade["limitations"].append(reason)
    projected_stages = []
    for stage in grade.get("stages", []):
        if not isinstance(stage, Mapping):
            continue
        copy = deepcopy(dict(stage))
        if statuses.get(str(copy.get("stage_id"))) not in {"passed", "failed"}:
            copy["status"] = "ungraded"
            copy["verification"] = {"status": "ungraded"}
        projected_stages.append(copy)
    projected_grade["stages"] = projected_stages
    projected["grade"] = projected_grade
    return projected


def _project_core_verifier_artifacts(
    preliminary: Path,
    stages: Sequence[Mapping[str, Any]],
    trusted_grade: Mapping[str, Any] | None,
) -> None:
    for state_stage in stages:
        stage_id = str(state_stage.get("stage_id"))
        stage_dir = state_stage.get("stage_dir")
        if not isinstance(stage_dir, str):
            raise CompletionError("derived stage directory is malformed")
        match = Path(stage_dir).name
        verifier_path = (
            preliminary
            / "analyzers"
            / match
            / "core-input"
            / "artifacts"
            / "verifier_results.json"
        )
        if not verifier_path.exists():
            continue
        verifier, _ = _read_json(verifier_path, label="Core verifier artifact")
        retained_grade = verifier.get("retained_grade")
        if not isinstance(retained_grade, Mapping):
            continue
        if retained_grade and retained_grade.get("stage_id") != stage_id:
            raise CompletionError("Core verifier stage identity mismatch")
        if state_stage.get("grade_status") in {"passed", "failed"}:
            if not isinstance(trusted_grade, Mapping):
                raise CompletionError("trusted Core verifier grade is missing")
            candidates = [
                item
                for item in trusted_grade.get("stages", [])
                if isinstance(item, Mapping) and item.get("stage_id") == stage_id
            ]
            if len(candidates) != 1:
                raise CompletionError("trusted Core verifier stage is ambiguous")
            if candidates[0] != retained_grade:
                verifier["retained_grade"] = deepcopy(dict(candidates[0]))
                _write_state(verifier_path, verifier)
            continue
        if not retained_grade:
            continue
        projected_grade = deepcopy(dict(retained_grade))
        projected_grade["status"] = "ungraded"
        projected_grade["lifecycle_complete"] = False
        projected_grade["verification"] = {
            "status": "ungraded",
            "reason": "retained verifier evidence was not independently promoted",
        }
        reason = (
            "Retained verifier evidence was not independently promoted by completion."
        )
        limitations = retained_grade.get("limitations", [])
        projected_grade["limitations"] = (
            [item for item in limitations if item != reason]
            if isinstance(limitations, list)
            else []
        )
        projected_grade["limitations"].append(reason)
        if projected_grade != retained_grade:
            verifier["retained_grade"] = projected_grade
            _write_state(verifier_path, verifier)


def _stage_receipts(
    preliminary: Path, data: Mapping[str, Any], source_manifest: Mapping[str, Any]
) -> dict[str, dict[str, Any] | None]:
    outcome = data.get("outcome")
    stages = outcome.get("stages") if isinstance(outcome, Mapping) else None
    specs = source_manifest.get("stages")
    if (
        not isinstance(stages, list)
        or not isinstance(specs, list)
        or len(stages) != len(specs)
    ):
        raise CompletionError("derived stage/source manifest mismatch")
    receipts: dict[str, dict[str, Any] | None] = {}
    for stage, spec in zip(stages, specs, strict=True):
        if not isinstance(stage, Mapping) or not isinstance(spec, Mapping):
            raise CompletionError("derived stage record is malformed")
        stage_id = stage.get("stage_id")
        if not isinstance(stage_id, str) or spec.get("stage_id") != stage_id:
            raise CompletionError("derived stage identity mismatch")
        receipt = stage.get("language_metrics")
        if receipt is None:
            receipts[stage_id] = None
            continue
        if not isinstance(receipt, Mapping):
            raise CompletionError("language metrics receipt is malformed")
        language = spec.get("language")
        if not isinstance(language, str):
            raise CompletionError("source manifest stage is malformed")
        try:
            files = language_backfill.read_stage_files(preliminary, spec)
        except (TypeError, ValueError) as error:
            raise CompletionError(
                "source manifest file binding is malformed"
            ) from error
        task_id, lifecycle_id, _ = _manifest_identity(data)
        stage_identity = stage.get("stage_identity")
        if not isinstance(stage_identity, str) or not stage_identity:
            raise CompletionError("derived stage identity is missing")
        context: dict[str, str] = {
            "task_id": task_id,
            "lifecycle_id": lifecycle_id,
            "stage_id": stage_id,
            "stage_identity": stage_identity,
        }
        try:
            validate_receipt(dict(receipt), files=files, context=context)
        except (TypeError, ValueError) as error:
            raise CompletionError("language metrics receipt binding failed") from error
        receipts[stage_id] = dict(receipt)
    return receipts


def _source_bindings(
    preliminary: Path, source_manifest: Mapping[str, Any]
) -> dict[str, dict[str, str]]:
    specs = source_manifest.get("stages")
    if not isinstance(specs, list):
        raise CompletionError("source manifest stages are missing")
    result: dict[str, dict[str, str]] = {}
    for spec in specs:
        if not isinstance(spec, Mapping):
            raise CompletionError("source manifest stage is malformed")
        if language_backfill.is_skipped_spec(spec):
            continue
        stage_id = spec.get("stage_id")
        files = spec.get("files")
        if not isinstance(stage_id, str) or not isinstance(files, Mapping):
            raise CompletionError("source manifest binding is malformed")
        try:
            retained_files = language_backfill.read_stage_files(preliminary, spec)
        except (TypeError, ValueError) as error:
            raise CompletionError(
                "source manifest file binding is malformed"
            ) from error
        result[stage_id] = {
            logical: digest(content.encode())
            for logical, content in retained_files.items()
        }
    return result


def _recipe_map(
    recipe: Mapping[str, Any], *, stage_ids: set[str]
) -> dict[str, Mapping[str, Any]]:
    result: dict[str, Mapping[str, Any]] = {}
    for item in recipe["stages"]:
        assert isinstance(item, Mapping)
        stage_id = str(item["stage_id"])
        if stage_id not in stage_ids:
            raise CompletionError("judge recipe stage is not in retained lifecycle")
        result[stage_id] = item["input"]  # type: ignore[assignment]
    return result


def _stage_states(
    data: Mapping[str, Any],
    recipe_inputs: Mapping[str, Mapping[str, Any]],
    trusted: Mapping[str, str],
    receipts: Mapping[str, dict[str, Any] | None],
) -> list[dict[str, Any]]:
    outcome = data["outcome"]
    assert isinstance(outcome, Mapping)
    stages = outcome["stages"]
    assert isinstance(stages, list)
    result = []
    for index, stage in enumerate(stages, 1):
        assert isinstance(stage, Mapping)
        stage_id = str(stage["stage_id"])
        result.append(
            {
                "stage_id": stage_id,
                "stage_identity": stage.get("stage_identity"),
                "source_digest": stage.get("source_digest"),
                "task_id": data.get("manifest", {}).get("task_id"),
                "lifecycle_id": data.get("manifest", {}).get("lifecycle_id"),
                "grade_status": trusted.get(
                    stage_id,
                    "skipped"
                    if language_backfill.is_skipped_stage(stage)
                    else "ungraded",
                ),
                "metrics_status": "observed"
                if receipts.get(stage_id) is not None
                else "missing",
                "judge_status": (
                    "disabled"
                    if not recipe_inputs
                    else "pending"
                    if stage_id in recipe_inputs
                    else "missing"
                ),
                "transport_reserved": False,
                "stage_dir": f"judge/stage-{index:03d}",
            }
        )
    return result


def _selected_source_digest(files: Mapping[str, str]) -> str:
    """Same identity as ``_candidate_source_digest`` over verified file digests."""
    if len(files) == 1:
        return next(iter(files.values()))
    return digest(canonical(dict(files)))


def _bind_archive_sources(
    data: Mapping[str, Any],
    stage_states: list[dict[str, Any]],
    source_bindings: Mapping[str, Mapping[str, str]],
) -> bool:
    """Record the verified candidate-source identity of archive-bound stages.

    ``source_bindings`` holds the digests of the selected files backfill checked
    byte for byte against the submission archive members. The archive digest
    stays the stage ``source_digest``; ``candidate_source_digest`` is what a
    judge packet's source files must match. Non-archive stages carry neither.
    """
    outcome = data.get("outcome")
    stages = outcome.get("stages") if isinstance(outcome, Mapping) else None
    if not isinstance(stages, list):
        raise CompletionError("retained lifecycle stages are missing")
    retained = {
        stage.get("stage_id"): stage for stage in stages if isinstance(stage, Mapping)
    }
    changed = False
    for state_stage in stage_states:
        stage_id = state_stage["stage_id"]
        stage = retained.get(stage_id)
        archive = stage.get("source_archive_binding") if stage is not None else None
        files = source_bindings.get(stage_id)
        if archive is None or files is None:
            if "candidate_source_digest" in state_stage:
                raise CompletionError("judge stage source identity changed")
            continue
        candidate_digest = _selected_source_digest(files)
        if (
            not isinstance(archive, Mapping)
            or not _is_digest(archive.get("archive_digest"))
            or archive.get("archive_digest") != state_stage.get("source_digest")
            or archive.get("selected_source_digest") != candidate_digest
        ):
            raise CompletionError("retained source archive binding mismatch")
        recorded = state_stage.get("candidate_source_digest")
        if recorded is None:
            state_stage["candidate_source_digest"] = candidate_digest
            changed = True
        elif recorded != candidate_digest:
            raise CompletionError("judge stage source identity changed")
    return changed


def _update_state(state: dict[str, Any], path: Path) -> None:
    _write_state(path, state)


def _stage_path(
    output_root: Path, state_stage: Mapping[str, Any], filename: str
) -> Path:
    relative = _safe_relative(
        f"{state_stage['stage_dir']}/{filename}", label="judge artifact path"
    )
    return output_root / relative


def _prepare_stage_packet(
    output_root: Path,
    state_stage: dict[str, Any],
    recipe_input: Mapping[str, Any],
    receipt: Mapping[str, Any] | None,
    *,
    task_id: str,
    lifecycle_id: str,
    retained_source_files: Mapping[str, str],
) -> dict[str, Any]:
    record = deepcopy(dict(recipe_input))
    task = record.get("task")
    stage = record.get("stage")
    if (
        not isinstance(task, Mapping)
        or task.get("task_id") != task_id
        or task.get("lifecycle_id") != lifecycle_id
        or not isinstance(stage, Mapping)
        or stage.get("stage_id") != state_stage["stage_id"]
        or stage.get("stage_identity") != state_stage["stage_identity"]
    ):
        raise CompletionError("judge recipe task or stage binding mismatch")
    candidate = record.get("candidate")
    candidate_files = candidate.get("files") if isinstance(candidate, Mapping) else None
    source_files = {
        item.get("path"): item.get("content")
        for item in candidate_files or []
        if isinstance(item, Mapping) and item.get("role") == "source"
    }
    if set(source_files) != set(retained_source_files) or any(
        not isinstance(path, str)
        or not isinstance(content, str)
        or digest(content.encode()) != retained_source_files[path]
        for path, content in source_files.items()
    ):
        raise CompletionError(
            "judge recipe candidate source differs from retained source"
        )
    if receipt is None:
        record.pop("language_metrics", None)
    else:
        record["language_metrics"] = deepcopy(dict(receipt))
    try:
        packet = reference_judging.prepare_packet(record)
    except (TypeError, ValueError) as error:
        raise CompletionError(
            "judge recipe failed reference packet validation"
        ) from error
    stage_dir = output_root / str(state_stage["stage_dir"])
    _write_json_same(stage_dir / "input.json", record)
    _write_json_same(stage_dir / "reference-judge-packet.json", packet)
    state_stage["packet_digest"] = packet["packet_digest"]
    state_stage["packet_path"] = (
        f"{state_stage['stage_dir']}/reference-judge-packet.json"
    )
    state_stage["input_path"] = f"{state_stage['stage_dir']}/input.json"
    return packet


def _masked_transport_packet(packet: Mapping[str, Any]) -> dict[str, Any]:
    allowed = {"masked_payload", "payload_digest", "packet_digest"}
    if set(packet) != {
        "schema_version",
        "masked_payload",
        "private_provenance",
        "payload_digest",
        "packet_digest",
    }:
        raise CompletionError("judge packet fields changed")
    masked = {key: deepcopy(packet[key]) for key in allowed}
    if any(
        key in masked
        for key in ("private_provenance", "input_record", "producer", "identity")
    ):
        raise CompletionError("private judge provenance crossed transport boundary")
    return masked


def _candidate_source_digest(packet: Mapping[str, Any]) -> str:
    private = packet.get("private_provenance")
    input_record = private.get("input_record") if isinstance(private, Mapping) else None
    candidate = (
        input_record.get("candidate") if isinstance(input_record, Mapping) else None
    )
    files = candidate.get("files") if isinstance(candidate, Mapping) else None
    if not isinstance(files, list):
        raise CompletionError("judge packet candidate files are missing")
    source_files = {
        item.get("path"): item.get("digest")
        for item in files
        if isinstance(item, Mapping) and item.get("role") == "source"
    }
    if not source_files or any(
        not isinstance(path, str) or not isinstance(value, str) or not _is_digest(value)
        for path, value in source_files.items()
    ):
        raise CompletionError("judge packet source files are malformed")
    if len(source_files) == 1:
        value = next(iter(source_files.values()), None)
        if not isinstance(value, str):
            raise CompletionError("judge packet source digest is malformed")
        return value
    return digest(canonical(source_files))


def _receipt_binding(
    packet: Mapping[str, Any],
    receipt: Mapping[str, Any],
    state_stage: Mapping[str, Any],
) -> dict[str, Any]:
    private = packet.get("private_provenance")
    input_record = private.get("input_record") if isinstance(private, Mapping) else None
    task = input_record.get("task") if isinstance(input_record, Mapping) else None
    stage = input_record.get("stage") if isinstance(input_record, Mapping) else None
    if not isinstance(task, Mapping) or not isinstance(stage, Mapping):
        raise CompletionError("judge packet provenance is malformed")
    if (
        task.get("task_id") != state_stage.get("task_id")
        or task.get("lifecycle_id") != state_stage.get("lifecycle_id")
        or stage.get("stage_id") != state_stage.get("stage_id")
        or stage.get("stage_identity") != state_stage.get("stage_identity")
    ):
        raise CompletionError("accepted judge source identity mismatch")
    archive_bound = "candidate_source_digest" in state_stage
    expected_source = (
        state_stage["candidate_source_digest"]
        if archive_bound
        else state_stage.get("source_digest")
    )
    if not _is_digest(expected_source) or (
        _candidate_source_digest(packet) != expected_source
    ):
        raise CompletionError("accepted judge source identity mismatch")
    binding: dict[str, Any] = {
        "schema_version": ARCHIVE_BINDING_SCHEMA_VERSION
        if archive_bound
        else BINDING_SCHEMA_VERSION,
        "task_id": task["task_id"],
        "lifecycle_id": task["lifecycle_id"],
        "stage_id": stage["stage_id"],
        "stage_identity": stage["stage_identity"],
        "source_digest": state_stage["source_digest"],
    }
    if archive_bound:
        binding["candidate_source_digest"] = expected_source
    binding.update(
        {
            "receipt_schema": receipt["schema_version"],
            "receipt_digest": digest(canonical(receipt)),
            "packet_digest": packet["packet_digest"],
            "payload_digest": packet["payload_digest"],
            "response_digest": receipt["response_digest"],
        }
    )
    return binding


def _replay_accepted(
    output_root: Path, state_stage: Mapping[str, Any]
) -> dict[str, Any]:
    packet_path = _stage_path(output_root, state_stage, "reference-judge-packet.json")
    response_path = _stage_path(output_root, state_stage, "response.json")
    receipt_path = _stage_path(output_root, state_stage, "reference-judge-receipt.json")
    binding_path = _stage_path(output_root, state_stage, "receipt-binding.json")
    packet, _ = _read_json(packet_path, label="judge packet")
    response, _ = _read_json(
        response_path, label="judge response", precise_numbers=True
    )
    receipt, _ = _read_json(receipt_path, label="judge receipt")
    binding, _ = _read_json(binding_path, label="judge receipt binding")
    if (
        packet.get("packet_digest") != state_stage.get("packet_digest")
        or binding.get("packet_digest") != packet.get("packet_digest")
        or binding.get("payload_digest") != packet.get("payload_digest")
        or state_stage.get("receipt_digest") != binding.get("receipt_digest")
    ):
        raise CompletionError("accepted judge binding changed")
    try:
        replayed = reference_judging.accept_response(packet, response)
    except (TypeError, ValueError) as error:
        raise CompletionError("accepted judge response no longer validates") from error
    expected_binding = _receipt_binding(packet, replayed, state_stage)
    normalized_receipt = reference_judging._json_safe(receipt)
    if replayed != normalized_receipt or binding != expected_binding:
        raise CompletionError("accepted judge receipt or binding changed")
    return normalized_receipt


def _accept_reserved(output_root: Path, state_stage: dict[str, Any]) -> None:
    packet_path = _stage_path(output_root, state_stage, "reference-judge-packet.json")
    response_path = _stage_path(output_root, state_stage, "response.json")
    packet, _ = _read_json(packet_path, label="judge packet")
    response, _ = _read_json(
        response_path, label="judge response", precise_numbers=True
    )
    try:
        receipt = reference_judging.accept_response(packet, response)
    except (TypeError, ValueError) as error:
        state_stage["judge_status"] = "malformed"
        state_stage["error_type"] = type(error).__name__
        return
    binding = _receipt_binding(packet, receipt, state_stage)
    receipt_path = _stage_path(output_root, state_stage, "reference-judge-receipt.json")
    if receipt_path.exists():
        existing, _ = _read_json(receipt_path, label="judge receipt")
        if existing != receipt:
            raise CompletionError("accepted judge receipt collision")
    else:
        _write_json_new(receipt_path, receipt)
    binding_path = _stage_path(output_root, state_stage, "receipt-binding.json")
    if binding_path.exists():
        existing, _ = _read_json(binding_path, label="judge receipt binding")
        if existing != binding:
            raise CompletionError("judge receipt binding collision")
    else:
        _write_json_new(binding_path, binding)
    state_stage.update(
        {
            "judge_status": "accepted",
            "receipt_path": f"{state_stage['stage_dir']}/reference-judge-receipt.json",
            "receipt_digest": binding["receipt_digest"],
            "binding_path": f"{state_stage['stage_dir']}/receipt-binding.json",
            "response_digest": binding["response_digest"],
        }
    )


def _recover_reserved(
    output_root: Path, state: dict[str, Any], state_path: Path
) -> None:
    changed = False
    for state_stage in state["stages"]:
        if state_stage["judge_status"] not in {"reserved", "response_received"}:
            continue
        response_path = _stage_path(output_root, state_stage, "response.json")
        if response_path.exists():
            _accept_reserved(output_root, state_stage)
        else:
            state_stage["judge_status"] = "stale"
            state_stage["error_type"] = "ReservedRequestWithoutResponse"
        changed = True
    if changed:
        _update_state(state, state_path)


def _transport_stages(
    output_root: Path,
    state: dict[str, Any],
    state_path: Path,
    *,
    transport: JudgeTransport | None,
) -> None:
    for state_stage in state["stages"]:
        status = state_stage["judge_status"]
        if status not in {"pending", "disabled"}:
            continue
        if "packet_digest" not in state_stage:
            continue
        if transport is None:
            state_stage["judge_status"] = "disabled"
            _update_state(state, state_path)
            continue
        packet_path = _stage_path(
            output_root, state_stage, "reference-judge-packet.json"
        )
        packet, _ = _read_json(packet_path, label="judge packet")
        state_stage["judge_status"] = "reserved"
        state_stage["transport_reserved"] = True
        _update_state(state, state_path)
        try:
            response = transport(
                str(state_stage["stage_id"]), _masked_transport_packet(packet)
            )
        except Exception as error:  # noqa: BLE001 - injected transport is an opaque boundary
            state_stage["judge_status"] = "error"
            state_stage["error_type"] = type(error).__name__
            _update_state(state, state_path)
            continue
        if isinstance(response, report_judge_transport.JudgeExchange):
            _write_json_new(
                _stage_path(output_root, state_stage, "transport-accounting.json"),
                response.accounting,
            )
            state_stage["accounting_path"] = (
                f"{state_stage['stage_dir']}/transport-accounting.json"
            )
            if response.failure is not None:
                state_stage["judge_status"] = (
                    "malformed" if response.failure == "schema-invalid" else "error"
                )
                state_stage["error_type"] = response.failure
                _update_state(state, state_path)
                continue
            response = response.response
        if response is None:
            state_stage["judge_status"] = "missing"
            _update_state(state, state_path)
            continue
        if not isinstance(response, Mapping):
            state_stage["judge_status"] = "malformed"
            state_stage["error_type"] = "TypeError"
            _update_state(state, state_path)
            continue
        response_path = _stage_path(output_root, state_stage, "response.json")
        _write_json_new(response_path, dict(response))
        state_stage["judge_status"] = "response_received"
        state_stage["response_path"] = f"{state_stage['stage_dir']}/response.json"
        _update_state(state, state_path)
        _accept_reserved(output_root, state_stage)
        _update_state(state, state_path)


def _fit_stages(
    output_root: Path,
    state: dict[str, Any],
    state_path: Path,
    *,
    fit: RequirementFit | None,
) -> None:
    """Check each judged stage against its frozen requirement list.

    A separate gate beside the judge dimensions: it never changes them, the
    judge status or a grade. A failure is recorded on the stage and leaves the
    votes already retained for a later run.
    """
    if fit is None:
        return
    for state_stage in state["stages"]:
        if state_stage["judge_status"] != "accepted":
            continue
        try:
            packet, _ = _read_json(
                _stage_path(output_root, state_stage, "reference-judge-packet.json"),
                label="judge packet",
            )
            record, _ = _read_json(
                _stage_path(output_root, state_stage, "input.json"),
                label="judge input",
            )
            fit(
                str(state_stage["stage_id"]),
                _stage_path(output_root, state_stage, requirement_fit.FIT_DIR),
                packet["masked_payload"],
                record,
            )
            state_stage.pop("requirement_fit_error", None)
        except Exception as error:  # noqa: BLE001 - injected reviewer is an opaque boundary
            state_stage["requirement_fit_error"] = type(error).__name__
        _update_state(state, state_path)


def _stage_requirement_fit(
    output_root: Path, state_stage: Mapping[str, Any]
) -> dict[str, Any] | None:
    path = _stage_path(
        output_root,
        state_stage,
        f"{requirement_fit.FIT_DIR}/{requirement_fit.RESULT_FILE}",
    )
    if not path.is_file():
        return None
    result, _ = _read_json(path, label="requirement fit")
    if (
        result.get("schema_version") != requirement_fit.RESULT_SCHEMA
        or result.get("stage_id") != state_stage["stage_id"]
    ):
        raise CompletionError("requirement fit result changed")
    return result


def _verifier_output(state: Mapping[str, Any], stage_id: object) -> str | None:
    grade = state.get("trusted_grade")
    for item in grade.get("stages", []) if isinstance(grade, Mapping) else []:
        if isinstance(item, Mapping) and item.get("stage_id") == stage_id:
            verification = item.get("verification")
            output = (
                verification.get("output")
                if isinstance(verification, Mapping)
                else None
            )
            return output if isinstance(output, str) else None
    return None


def _judge_envelope(
    output_root: Path,
    state: Mapping[str, Any],
    fairness: TestFairness | None = None,
) -> dict[str, Any]:
    stages: list[dict[str, Any]] = []
    statuses = [str(item["judge_status"]) for item in state["stages"]]
    for state_stage in state["stages"]:
        if state_stage["judge_status"] != "accepted":
            continue
        receipt = _replay_accepted(output_root, state_stage)
        record = {
            "stage_id": state_stage["stage_id"],
            "evaluation": "candidate",
            "dimensions": reference_judging._json_safe(receipt["dimensions"]),
            "limitations": receipt["limitations"],
            "receipt_schema": receipt["schema_version"],
            "receipt_digest": state_stage["receipt_digest"],
            "packet_digest": state_stage["packet_digest"],
            "payload_digest": receipt["payload_digest"],
            "response_digest": receipt["response_digest"],
        }
        if "integrity" in receipt:
            record["integrity"] = receipt["integrity"]
        fit = _stage_requirement_fit(output_root, state_stage)
        if fit is not None:
            record["requirement_fit"] = fit
        if fairness is not None:
            judge_input, _ = _read_json(
                _stage_path(output_root, state_stage, "input.json"),
                label="judge input",
            )
            labels = fairness(
                judge_input, _verifier_output(state, state_stage["stage_id"])
            )
            if labels is not None:
                record["test_fairness"] = dict(labels)
        stages.append(record)
    transport = _judge_transport_summary(output_root, state)
    accepted = len(stages)
    if accepted:
        status = (
            "experimental-uncalibrated"
            if all(item == "accepted" for item in statuses)
            else "partial"
        )
    elif "stale" in statuses:
        status = "stale"
    elif "error" in statuses:
        status = "error"
    elif "malformed" in statuses:
        status = "malformed"
    elif "missing" in statuses:
        status = "missing"
    else:
        status = "not_requested"
    envelope: dict[str, Any] = {
        "schema_version": "reference-assisted-judge-report-v1",
        "status": status,
        "gate_authority": "none",
        "calibration_complete": False,
        "review_count": accepted,
        "stages": stages,
        "limitations": [
            "Stage records are projections of separately retained reference-assisted-judge receipts.",
            "Experimental, uncalibrated, diagnostic-only evidence cannot set correctness or safety gates.",
            "No model, provider, runner, aggregate score, ranking, or similarity penalty was produced by this offline completion."
            if transport is None
            else "Only masked packets crossed the live judge transport; no runner, aggregate score, ranking, or similarity penalty was produced.",
        ],
    }
    if transport is not None:
        envelope.update(transport)
    return envelope


_JUDGE_TOKEN_FIELDS: Final = (
    "input_tokens",
    "cached_input_tokens",
    "cache_write_tokens",
    "output_tokens",
    "reasoning_tokens",
)


def _judge_transport_summary(
    output_root: Path, state: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Sum retained live-judge accounting; separate from any agent run cost."""
    records = []
    for state_stage in state["stages"]:
        if "accounting_path" not in state_stage:
            continue
        record, _ = _read_json(
            _stage_path(output_root, state_stage, "transport-accounting.json"),
            label="judge transport accounting",
        )
        if (
            record.get("schema_version") != report_judge_transport.ACCOUNTING_SCHEMA
            or record.get("stage_id") != state_stage["stage_id"]
        ):
            raise CompletionError("judge transport accounting changed")
        records.append(record)
    if not records:
        return None
    identity = {
        (item["model"], item["effort"], item["provider"], item["route"])
        for item in records
    }
    if len(identity) != 1:
        raise CompletionError("judge transport identity differs between stages")
    model, effort, provider, route = identity.pop()
    totals = {
        key: sum(int(item["totals"][key]) for item in records)
        for key in _JUDGE_TOKEN_FIELDS
    }
    usd = sum(
        (Decimal(str(item["totals"]["api_equivalent_usd"])) for item in records),
        Decimal("0.000000"),
    )
    complete = all(item["totals"].get("cost_status") == "complete" for item in records)
    return {
        "model": model,
        "effort": effort,
        "provider": provider,
        "route": route,
        "judge_cost": {
            **totals,
            "requests": sum(int(item["totals"]["requests"]) for item in records),
            "api_equivalent_usd": str(usd),
            "cost_status": "complete" if complete else "incomplete",
            "basis": "api-equivalent at pi-ai catalog rates; separate from agent run cost",
        },
        "transport_stages": [
            {
                "stage_id": item["stage_id"],
                "status": item["status"],
                "request_ids": [attempt["request_id"] for attempt in item["attempts"]],
                "response_ids": [
                    attempt.get("response_id") for attempt in item["attempts"]
                ],
                "reasoning_effort_observed": [
                    attempt.get("reasoning_effort_observed")
                    for attempt in item["attempts"]
                ],
                "api_equivalent_usd": item["totals"]["api_equivalent_usd"],
            }
            for item in records
        ],
    }


def live_judge_transport(
    recipe: Path | str | Mapping[str, Any], auth_file: Path | str
) -> report_judge_transport.LiveJudgeTransport:
    """Build the local broker-backed judge transport from a recipe judge block."""
    record, _ = _recipe(recipe)
    settings = report_judge_transport.JudgeSettings.from_mapping(
        record.get("judge", {})
    )
    broker = report_judge_transport.judge_broker(
        settings.model, _private_file(auth_file, label="judge auth file")
    )
    return report_judge_transport.LiveJudgeTransport(broker, settings)


def _completion_status(state: Mapping[str, Any], judge_status: str) -> str:
    if state.get("registration_status") == "error":
        return "error"
    statuses = [str(item["judge_status"]) for item in state["stages"]]
    if "stale" in statuses:
        return "stale"
    if "error" in statuses:
        return "error"
    if "malformed" in statuses:
        return "malformed"
    if "missing" in statuses:
        return "missing"
    if any(
        item == "failed" for item in state.get("trusted_grade_statuses", {}).values()
    ):
        return "failed"
    if judge_status == "experimental-uncalibrated":
        return "completed"
    if judge_status == "partial":
        return "partial"
    if judge_status == "not_requested":
        return "disabled"
    return judge_status


def _next_enriched_dir(
    output_root: Path, state: Mapping[str, Any], fingerprint: str
) -> Path:
    current = state.get("enriched_dir")
    if isinstance(current, str) and state.get("judge_fingerprint") == fingerprint:
        candidate = output_root / _safe_relative(current, label="enriched report path")
        if (
            candidate.is_dir()
            and (candidate / "input.json").is_file()
            and (candidate / "report.html").is_file()
        ):
            return candidate
    base = output_root / "enriched"
    if not base.exists():
        return base
    for index in range(2, 1000):
        candidate = output_root / f"enriched-v{index:03d}"
        if not candidate.exists():
            return candidate
    raise CompletionError("too many enriched report generations")


def _write_enriched(
    output_root: Path,
    preliminary: Path,
    data: Mapping[str, Any],
    judge: Mapping[str, Any],
    *,
    fingerprint: str,
    state: dict[str, Any],
) -> Path:
    target = _next_enriched_dir(output_root, state, fingerprint)
    if not target.exists():
        _copy_tree(preliminary, target)
        (target / "input.json").unlink(missing_ok=True)
        (target / "report.html").unlink(missing_ok=True)
    elif target.is_symlink() or not target.is_dir():
        raise CompletionError("enriched report path is unsafe")
    enriched = deepcopy(dict(data))
    enriched["judge"] = deepcopy(dict(judge))
    input_path = target / "input.json"
    if input_path.exists():
        existing, _ = _read_json(input_path, label="enriched input")
        if reference_judging._json_safe(existing) != reference_judging._json_safe(
            enriched
        ):
            raise CompletionError("enriched input collision")
    else:
        _write_json_new(input_path, enriched)
    report_path = target / "report.html"
    if not report_path.exists():
        benchmark_report.write_report(
            benchmark_report.render_benchmark_report(enriched), report_path
        )
    state["enriched_dir"] = target.relative_to(output_root).as_posix()
    state["judge_fingerprint"] = fingerprint
    state["enriched_report_digest"] = digest(report_path.read_bytes())
    return target


def _result(
    output_root: Path, state: Mapping[str, Any], judge: Mapping[str, Any]
) -> dict[str, Any]:
    status = _completion_status(state, str(judge["status"]))
    return {
        "schema_version": COMPLETION_SCHEMA_VERSION,
        "status": status,
        "judge_status": judge["status"],
        "trusted_grade_status": (
            "validated"
            if state.get("trusted_grade_statuses")
            and state.get("trusted_grade") is not None
            and all(
                item in {"passed", "failed"}
                for item in state["trusted_grade_statuses"].values()
            )
            else "unverified"
            if any(
                item == "unverified"
                for item in state.get("trusted_grade_statuses", {}).values()
            )
            else "ungraded"
        ),
        "trusted_grade_statuses": state.get("trusted_grade_statuses", {}),
        "output_dir": str(output_root),
        "enriched_dir": state.get("enriched_dir"),
        "preliminary_report_digest": state.get("preliminary_report_digest"),
        "enriched_report_digest": state.get("enriched_report_digest"),
        "registered": state.get("registration_status") == "registered",
        "stages": deepcopy(state.get("stages", [])),
        "limitations": [
            "This is an additive offline completion of retained evidence, not a new benchmark run.",
            "Trusted correctness and analyzer receipts remain distinct from advisory judge dimensions.",
        ],
    }


def _complete_benchmark_report(
    input_json: Path | str,
    source_manifest: Path | str,
    judge_recipe: Path | str | Mapping[str, Any],
    output_dir: Path | str,
    *,
    registry_path: Path | str | None = None,
    task_input: Path | str | None = None,
    collector: Collector | None = None,
    transport: JudgeTransport | None = None,
    requirement_fit_runner: RequirementFit | None = None,
    test_fairness_runner: TestFairness | None = None,
    grader: TrustedGrader | None = None,
) -> dict[str, Any]:
    """Complete one retained bundle through metrics, judge transport and registry.

    ``transport`` is an explicit offline injection. ``None`` writes a truthful
    preliminary/enriched report with judge status ``not_requested``. ``grader``
    is likewise opt-in and must wrap an existing trusted verifier adapter. Its
    returned private-local-grading-v1 record is structurally revalidated before
    it can affect the derived report.
    """

    input_path = _private_file(input_json, label="retained input")
    manifest_path = _private_file(source_manifest, label="source manifest")
    original_data, original_raw = _read_json(input_path, label="retained input")
    bundle = benchmark_report_inputs.load_benchmark_bundle_json(input_path)
    _ = bundle
    source_manifest_data, _ = _read_json(manifest_path, label="source manifest")
    task_id, lifecycle_id, report_id = _manifest_identity(original_data)
    task_path = _validate_task_link(task_input, task_id)
    recipe, recipe_digest = _recipe(judge_recipe)
    source_input_digest = digest(original_raw)
    source_manifest_digest = digest(canonical(source_manifest_data))
    root, existed = _output_root(output_dir)
    overlap_paths = [input_path, manifest_path]
    if task_input is not None:
        overlap_paths.append(_private_file(task_input, label="task input"))
    if isinstance(judge_recipe, (str, Path)):
        overlap_paths.append(_private_file(judge_recipe, label="judge recipe"))
    if any(path.is_relative_to(root) for path in overlap_paths):
        raise CompletionError("output directory overlaps retained input")
    state_path = root / "completion-state.json"
    if (
        existed
        and not state_path.exists()
        and all(item.name == ".completion.lock" for item in root.iterdir())
    ):
        existed = False

    if existed:
        if not state_path.is_file() or state_path.is_symlink():
            raise CompletionError("existing output has no resumable completion state")
        state, _ = _read_json(state_path, label="completion state")
        expected = {
            "schema_version": STATE_SCHEMA_VERSION,
            "source_input_digest": source_input_digest,
            "source_manifest_digest": source_manifest_digest,
            "recipe_digest": recipe_digest,
            "task_id": task_id,
            "lifecycle_id": lifecycle_id,
            "report_id": report_id,
        }
        if any(state.get(key) != value for key, value in expected.items()):
            raise CompletionError("completion input identity changed on resume")
    else:
        state = {
            "schema_version": STATE_SCHEMA_VERSION,
            "status": "analysis_pending",
            "source_input_digest": source_input_digest,
            "source_manifest_digest": source_manifest_digest,
            "recipe_digest": recipe_digest,
            "task_id": task_id,
            "lifecycle_id": lifecycle_id,
            "report_id": report_id,
            "trusted_grade_statuses": {},
            "stages": [],
            "registration_status": "not_requested"
            if registry_path is None
            else "pending",
        }
        _write_state(state_path, state)

    preliminary = root / "preliminary"
    if not preliminary.exists():
        try:
            if grader is not None:
                candidate_grade = grader(input_path, root)
                if not isinstance(candidate_grade, Mapping):
                    raise CompletionError("trusted grader returned a non-object")
                candidate = deepcopy(original_data)
                candidate["grade"] = deepcopy(dict(candidate_grade))
                candidate_statuses = _trusted_statuses(candidate)
                if any(value == "ungraded" for value in candidate_statuses.values()):
                    raise CompletionError(
                        "trusted grader returned unvalidated evidence"
                    )
                state["trusted_grade_statuses"] = candidate_statuses
                state["trusted_grade"] = deepcopy(dict(candidate_grade))
                state["trusted_grade_digest"] = digest(canonical(candidate_grade))
            language_backfill.backfill(
                input_path,
                manifest_path,
                preliminary,
                collector=collector,
            )
        except KeyboardInterrupt:
            raise
        except (CompletionError, OSError, TypeError, ValueError) as error:
            state["status"] = "error"
            state["error_type"] = type(error).__name__
            _write_state(state_path, state)
            raise
    preliminary_input = preliminary / "input.json"
    preliminary_data, _ = _read_json(preliminary_input, label="preliminary input")
    original_copy = preliminary / "input-original.json"
    if (
        not original_copy.is_file()
        or original_copy.is_symlink()
        or original_copy.read_bytes() != original_raw
    ):
        raise CompletionError("preliminary input no longer matches retained input")
    derived_manifest, _ = _read_json(
        preliminary / "source-manifest.json", label="derived source manifest"
    )
    if (
        digest(canonical(derived_manifest)) != source_manifest_digest
        or derived_manifest != source_manifest_data
    ):
        raise CompletionError("derived source manifest identity changed")
    receipts = _stage_receipts(preliminary, preliminary_data, derived_manifest)
    source_bindings = _source_bindings(preliminary, derived_manifest)
    retained_statuses = _trusted_statuses(preliminary_data)
    trusted = {
        stage_id: ("unverified" if status in {"passed", "failed"} else status)
        for stage_id, status in retained_statuses.items()
    }
    if not state["trusted_grade_statuses"]:
        state["trusted_grade_statuses"] = trusted
    report_data = deepcopy(preliminary_data)
    trusted_grade = state.get("trusted_grade")
    if trusted_grade is not None:
        report_data["grade"] = deepcopy(dict(trusted_grade))
    projected_preliminary = _ungraded_projection(
        report_data, state["trusted_grade_statuses"]
    )
    if projected_preliminary != preliminary_data:
        _write_state(preliminary_input, projected_preliminary)
        preliminary_report = preliminary / "report.html"
        if preliminary_report.is_symlink() or not preliminary_report.is_file():
            raise CompletionError("preliminary report path is unsafe")
        replacement = preliminary / ".report.html.projected"
        if replacement.exists() or replacement.is_symlink():
            raise CompletionError("preliminary report replacement already exists")
        benchmark_report.write_report(
            benchmark_report.render_benchmark_report(projected_preliminary),
            replacement,
        )
        os.replace(replacement, preliminary_report)
        preliminary_data = projected_preliminary
    recipe_inputs = _recipe_map(
        recipe,
        stage_ids=set(source_bindings),
    )
    if not state["stages"]:
        state["stages"] = _stage_states(
            preliminary_data,
            recipe_inputs,
            state["trusted_grade_statuses"],
            receipts,
        )
        state["status"] = "preliminary"
        state["preliminary_report_digest"] = digest(
            (preliminary / "report.html").read_bytes()
        )
        _write_state(state_path, state)
    if _bind_archive_sources(preliminary_data, state["stages"], source_bindings):
        _write_state(state_path, state)
    _project_core_verifier_artifacts(
        preliminary, state["stages"], state.get("trusted_grade")
    )

    if (
        registry_path is not None
        and state.get("registration_status") != "registered_preliminary"
    ):
        try:
            register_report(
                preliminary_input,
                preliminary / "report.html",
                registry_path,
                task_input=task_path,
            )
            state["registration_status"] = "registered_preliminary"
            _write_state(state_path, state)
        except (CompletionError, OSError, TypeError, ValueError) as error:
            state["registration_status"] = "error"
            state["error_type"] = type(error).__name__
            _write_state(state_path, state)
            return _result(root, state, {"status": "error"})

    for state_stage in state["stages"]:
        # Unsent stages (pending, or disabled for lack of a transport) are
        # re-prepared; an existing packet must be reproduced byte for byte.
        if state_stage["judge_status"] not in {"pending", "disabled"}:
            continue
        recipe_input = recipe_inputs.get(str(state_stage["stage_id"]))
        if recipe_input is None:
            continue
        try:
            _prepare_stage_packet(
                root,
                state_stage,
                recipe_input,
                receipts.get(str(state_stage["stage_id"])),
                task_id=task_id,
                lifecycle_id=lifecycle_id,
                retained_source_files=source_bindings[str(state_stage["stage_id"])],
            )
        except (CompletionError, OSError, TypeError, ValueError) as error:
            state_stage["judge_status"] = "malformed"
            state_stage["error_type"] = type(error).__name__
        _write_state(state_path, state)

    _recover_reserved(root, state, state_path)
    _transport_stages(root, state, state_path, transport=transport)
    _fit_stages(root, state, state_path, fit=requirement_fit_runner)
    judge = _judge_envelope(root, state, test_fairness_runner)
    fingerprint = digest(canonical(judge))
    report_data = deepcopy(preliminary_data)
    trusted_grade = state.get("trusted_grade")
    if trusted_grade is not None:
        if not isinstance(trusted_grade, Mapping) or digest(
            canonical(trusted_grade)
        ) != state.get("trusted_grade_digest"):
            raise CompletionError("configured trusted grade binding changed")
        report_data["grade"] = deepcopy(dict(trusted_grade))
    derived_data = _ungraded_projection(report_data, state["trusted_grade_statuses"])
    try:
        enriched = _write_enriched(
            root,
            preliminary,
            derived_data,
            judge,
            fingerprint=fingerprint,
            state=state,
        )
        if registry_path is not None:
            register_report(
                enriched / "input.json",
                enriched / "report.html",
                registry_path,
                task_input=task_path,
            )
            state["registration_status"] = "registered"
        state["status"] = _completion_status(state, str(judge["status"]))
        _write_state(state_path, state)
    except (CompletionError, OSError, TypeError, ValueError) as error:
        state["registration_status"] = "error"
        state["error_type"] = type(error).__name__
        _write_state(state_path, state)
    result = _result(root, state, judge)
    _write_json_new(root / "completion.json", result) if not (
        root / "completion.json"
    ).exists() else _write_state(root / "completion-result.json", result)
    return result


def complete_benchmark_report(
    input_json: Path | str,
    source_manifest: Path | str,
    judge_recipe: Path | str | Mapping[str, Any],
    output_dir: Path | str,
    *,
    registry_path: Path | str | None = None,
    task_input: Path | str | None = None,
    collector: Collector | None = None,
    transport: JudgeTransport | None = None,
    requirement_fit_runner: RequirementFit | None = None,
    test_fairness_runner: TestFairness | None = None,
    grader: TrustedGrader | None = None,
    repository_grading: Path | str | Sequence[Path | str] | None = None,
    repository: Path | str | None = None,
) -> dict[str, Any]:
    """Run completion while serializing all access to the derived output root."""
    if repository_grading is not None:
        if grader is not None:
            raise CompletionError(
                "repository grading cannot be combined with another grader"
            )
        grader = globals()["repository_grader"](
            repository_grading, repository=repository
        )
    elif repository is not None:
        raise CompletionError("repository requires repository grading")
    input_path = _private_file(input_json, label="retained input")
    manifest_path = _private_file(source_manifest, label="source manifest")
    original_data, _ = _read_json(input_path, label="retained input")
    task_id, _, _ = _manifest_identity(original_data)
    requested_root = Path(output_dir).expanduser()
    if not requested_root.is_absolute() or requested_root != requested_root.resolve():
        raise CompletionError("output directory must be absolute and resolved")
    overlap_paths = [input_path, manifest_path]
    if task_input is not None:
        task_path = _private_file(task_input, label="task input")
        _validate_task_link(task_path, task_id)
        overlap_paths.append(task_path)
    if isinstance(judge_recipe, (str, Path)):
        overlap_paths.append(_private_file(judge_recipe, label="judge recipe"))
    if any(path.is_relative_to(requested_root) for path in overlap_paths):
        raise CompletionError("output directory overlaps retained input")
    root, _ = _output_root(requested_root)
    with _output_lock(root):
        return _complete_benchmark_report(
            input_path,
            manifest_path,
            judge_recipe,
            root,
            registry_path=registry_path,
            task_input=task_input,
            collector=collector,
            transport=transport,
            requirement_fit_runner=requirement_fit_runner,
            test_fairness_runner=test_fairness_runner,
            grader=grader,
        )


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input", "--input-json", dest="input_json", type=Path, required=True
    )
    parser.add_argument("--source-manifest", type=Path, required=True)
    parser.add_argument("--judge-recipe", type=Path, required=True)
    parser.add_argument(
        "--output-dir", "--output-root", dest="output_dir", type=Path, required=True
    )
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--task-input", type=Path)
    parser.add_argument("--repository", type=Path)
    parser.add_argument(
        "--judge-auth-file",
        type=Path,
        help="enable the live OAuth judge; the broker sandbox binds this file",
    )
    parser.add_argument(
        "--repository-grading",
        type=Path,
        action="append",
        help="retained grading directory; repeat once per lifecycle stage",
    )
    args = parser.parse_args(argv)
    try:
        grader = (
            repository_grader(args.repository_grading, repository=args.repository)
            if args.repository_grading is not None
            else None
        )
        if args.repository is not None and args.repository_grading is None:
            raise CompletionError("repository requires repository grading")
        transport = (
            live_judge_transport(args.judge_recipe, args.judge_auth_file)
            if args.judge_auth_file is not None
            else None
        )
        result = complete_benchmark_report(
            args.input_json,
            args.source_manifest,
            args.judge_recipe,
            args.output_dir,
            registry_path=args.registry,
            task_input=args.task_input,
            grader=grader,
            transport=transport,
        )
    except (CompletionError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"benchmark report completion denied: {type(error).__name__}\n")
    print(
        json.dumps({"status": result["status"], "judge_status": result["judge_status"]})
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
