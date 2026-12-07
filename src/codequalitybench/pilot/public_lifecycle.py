"""Multi-stage public lifecycle runs for registered lifecycle drafts.

``cqb run --stages all`` sequences ordinary bounded public runs, one per
declared stage (two for the historical drafts), under one private lifecycle
root:

1. ``stage-1-initial/`` runs the visible prompt from pristine upstream source,
   then retains and auto-grades the final source (``--stage initial``).
2. Only when stage 1 *executed* to completion with a retained archive, the
   sealed future prompt is disclosed into a fresh copy of exactly those retained
   bytes and ``stage-2-future/`` runs a new agent session (context policy
   ``fresh_stage``) under its own per-stage limits, then is graded cumulatively
   (``--stage future``).
3. A lifecycle that declares more stages repeats step 2: ``stage-N-stageN/``
   starts from exactly the bytes retained by stage N-1, sees the sealed prompts
   of stages 2..N, and is graded cumulatively (``--stage stageN``).

Stage N is skipped, and the skip recorded, when stage N-1 did not complete
execution, retained no source, or was itself skipped. A correctness failure
does not skip the next stage (``continue-on-correctness-failure``) so
adaptation is still observed. Each stage directory is a complete public run
that ``cqb report`` can verify; ``lifecycle.json`` binds them together. Sealed
stage text is never written here.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from codequalitybench.harnesses import MINI_SWE_AGENT, control_request, harness_for
from codequalitybench.instruction_sets import InstructionSet
from codequalitybench.pilot.run_grading import (
    CORRECTNESS_OUTCOMES,
    EXECUTION_OUTCOMES,
    SOURCE_PATH,
    _read_source,
    discard_grading,
)
from codequalitybench.pilot.stage_redo import (
    REDO_DIRECTORY_SUFFIX,
    attempt_record,
    run_stage_attempts,
)
from codequalitybench.quality.language_metrics import canonical, digest
from codequalitybench.repository_task_drafts import (
    lifecycle_check_name,
    lifecycle_stage_names,
    lifecycle_stage_sequence,
    lifecycle_stages,
)

LIFECYCLE_RUN_SCHEMA = "public-lifecycle-run-v1"
LIFECYCLE_RUN_FILE = "lifecycle.json"
CONTEXT_POLICY = "fresh_stage"
CONTINUATION_POLICY = "continue-on-correctness-failure"
LIMIT_SCOPE = "per-stage"
_USAGE_FIELDS = (
    "input_tokens",
    "cached_input_tokens",
    "cache_write_tokens",
    "output_tokens",
    "reasoning_tokens",
    "total_tokens",
)


def stage_directory(stage: str) -> str:
    """The lifecycle-root directory of one stage: ``stage-<n>-<name>``."""
    return f"stage-{lifecycle_stage_sequence(stage)}-{stage}"


ExecuteStage = Callable[..., Mapping[str, Any]]
GradeStage = Callable[[Mapping[str, Any], Path, str], Mapping[str, Any]]


def stage_plan(task_id: str, limits: Mapping[str, Any]) -> dict[str, Any]:
    """Describe every stage without reading or exposing sealed stage text."""
    names = lifecycle_stages(task_id)
    stages: list[dict[str, Any]] = []
    for name in names:
        sequence = lifecycle_stage_sequence(name)
        if name == "initial":
            stages.append(
                {
                    "stage": name,
                    "directory": stage_directory(name),
                    "prompt": "visible",
                    "starts_from": "pristine-upstream-source",
                    "grading": "initial",
                    "limits": dict(limits),
                }
            )
            continue
        stages.append(
            {
                "stage": name,
                "directory": stage_directory(name),
                "prompt": f"sealed-until-stage-{sequence - 1}-retained",
                "starts_from": f"retained-stage-{sequence - 1}-final-source",
                "grading": f"{name}-cumulative",
                "skipped_when": (
                    f"stage-{sequence - 1}-execution-not-completed-or-source-missing"
                    if sequence == 2
                    else f"stage-{sequence - 1}-skipped-or-execution-not-completed"
                    "-or-source-missing"
                ),
                "limits": dict(limits),
            }
        )
    return {
        "task_id": task_id,
        "context_policy": CONTEXT_POLICY,
        "continuation_policy": CONTINUATION_POLICY,
        "limit_scope": LIMIT_SCOPE,
        "stages": stages,
    }


def _usage(result: Mapping[str, Any]) -> dict[str, Any]:
    receipt = result.get("terminal_receipt")
    receipt = receipt if isinstance(receipt, Mapping) else {}
    dispatch = receipt.get("dispatch")
    usage = receipt.get("usage")
    dispatch = dispatch if isinstance(dispatch, Mapping) else {}
    usage = usage if isinstance(usage, Mapping) else {}
    tokens = usage.get("usage")
    request_count = dispatch.get("request_count")
    return {
        "status": usage.get("status", "unknown"),
        "provider_requests": request_count if type(request_count) is int else None,
        "tokens": (
            {field: tokens.get(field) for field in _USAGE_FIELDS}
            if isinstance(tokens, Mapping)
            else None
        ),
        "cost_usd": usage.get("cost_usd"),
    }


def _total_usage(usages: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Sum usage records; any unknown one keeps the total unknown."""
    counts = [usage["provider_requests"] for usage in usages]
    tokens = [usage["tokens"] for usage in usages]
    complete = all(usage["status"] == "complete" for usage in usages)
    return {
        "status": "complete" if complete else "incomplete",
        "provider_requests": (
            sum(counts) if all(type(count) is int for count in counts) else None
        ),
        "tokens": (
            {field: sum(int(item[field]) for item in tokens) for field in _USAGE_FIELDS}
            if all(
                isinstance(item, Mapping)
                and all(type(item.get(field)) is int for field in _USAGE_FIELDS)
                for item in tokens
            )
            else None
        ),
    }


def _check_counts(
    grading: Mapping[str, Any] | None, names: tuple[str, ...]
) -> dict[str, Any] | None:
    """Sum retained per-check counts; ``None`` when not retained or incomplete."""
    checks = grading.get("checks") if isinstance(grading, Mapping) else None
    if not isinstance(checks, Mapping) or any(name not in checks for name in names):
        return None
    selected = [checks[name] for name in names]
    if any(
        not isinstance(check, Mapping)
        or type(check.get("passed")) is not int
        or type(check.get("collected")) is not int
        for check in selected
    ):
        return None
    return {
        "status": (
            "passed"
            if all(check.get("status") == "passed" for check in selected)
            else "failed"
        ),
        "passed": sum(check["passed"] for check in selected),
        "collected": sum(check["collected"] for check in selected),
    }


def stage_check_results(
    stage: str, grading: Mapping[str, Any] | None
) -> dict[str, Any] | None:
    """Split one stage grade into new-behavior and preserved-behavior counts.

    Every later stage is cumulative: its regression side is every earlier
    stage verifier plus the upstream regression suite.
    """
    sequence = lifecycle_stage_sequence(stage)
    earlier = lifecycle_stage_names(max(sequence, 2))[: sequence - 1]
    behavioral = lifecycle_check_name(stage)
    regression = (*(lifecycle_check_name(name) for name in earlier), "regression")
    new = _check_counts(grading, (behavioral,))
    kept = _check_counts(grading, regression)
    if new is None or kept is None:
        return None
    return {"behavioral": new, "regression": kept}


def _read_grading(output: Path, record: Mapping[str, Any]) -> Mapping[str, Any] | None:
    relative = record.get("grading_path")
    if not isinstance(relative, str):
        return None
    try:
        value = json.loads((output / relative).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, Mapping) else None


def _stage_grade(stage: str, output: Path, grade: Mapping[str, Any]) -> dict[str, Any]:
    """Project one stage's correctness record and retained check counts."""
    execution = grade.get("execution_outcome")
    correctness = grade.get("correctness_outcome")
    if execution not in EXECUTION_OUTCOMES or correctness not in CORRECTNESS_OUTCOMES:
        raise ValueError("lifecycle stage outcome is malformed")
    return {
        "execution_outcome": execution,
        "correctness_outcome": correctness,
        "correctness_reason": grade.get("correctness_reason"),
        "verdict": grade.get("verdict"),
        "check_results": stage_check_results(stage, _read_grading(output, grade)),
    }


def _stage_record(
    stage: str,
    root: Path,
    attempts: list[tuple[Path, Mapping[str, Any]]],
    grade: Mapping[str, Any],
) -> dict[str, Any]:
    """Project the final attempt of one stage plus every retained attempt."""
    output, result = attempts[-1]
    graded = _stage_grade(stage, output, grade)
    attempt_records = [
        attempt_record(
            index, path.relative_to(root).as_posix(), attempt, _usage(attempt)
        )
        for index, (path, attempt) in enumerate(attempts, start=1)
    ]
    return {
        "stage": stage,
        "status": "executed",
        "directory": output.relative_to(root).as_posix(),
        "run_id": result.get("run_id"),
        "stage_id": result.get("stage_id"),
        "lifecycle_stage_id": result.get("lifecycle_stage_id"),
        "task_prompt_digest": result.get("task_prompt_digest"),
        "prior_source_digest": result.get("prior_source_digest"),
        "source_digest": result.get("source_digest"),
        "execution_outcome": graded["execution_outcome"],
        "correctness_outcome": graded["correctness_outcome"],
        "correctness_reason": graded["correctness_reason"],
        "verdict": graded["verdict"],
        "check_results": graded["check_results"],
        "limits": dict(result.get("limits", {})),
        **{
            key: result[key]
            for key in ("limit_source", "limit_overrides", "harness", "treatment")
            if key in result
        },
        # Final attempt only: each attempt has its own fresh per-stage limits.
        "usage": _usage(result),
        "cleanup_status": result.get("cleanup_status"),
        "stage_attempts": len(attempts),
        "infra_reason": attempt_records[0]["infra_reason"]
        if len(attempts) > 1
        else None,
        "attempts": attempt_records,
        "attempts_usage": _total_usage([item["usage"] for item in attempt_records]),
        "request_retries": _merge_retries(
            [item["request_retries"] for item in attempt_records]
        ),
    }


def _merge_retries(values: list[Mapping[str, Any] | None]) -> dict[str, Any] | None:
    """Sum broker request retries by reason across attempts; None if unreported."""
    known = [value for value in values if isinstance(value, Mapping)]
    if not known:
        return None
    by_reason: dict[str, int] = {}
    for value in known:
        for reason, count in dict(value.get("by_reason") or {}).items():
            by_reason[reason] = by_reason.get(reason, 0) + int(count)
    return {"count": sum(by_reason.values()), "by_reason": by_reason}


def _write_exclusive(path: Path, value: Mapping[str, Any]) -> None:
    descriptor = os.open(
        path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _retained_stage_source(output: Path, result: Mapping[str, Any]) -> bytes | None:
    """Return a stage's retained archive only when bound to its result digest."""
    source_digest = result.get("source_digest")
    if (
        result.get("source_status") != "retained-not-executed"
        or not isinstance(source_digest, str)
        or result.get("evidence_root") != str(output / "evidence")
    ):
        return None
    try:
        raw = _read_source(output / SOURCE_PATH)
    except (OSError, ValueError):
        return None
    return raw if digest(raw) == source_digest else None


def execute_lifecycle(
    repository: Path,
    request: Mapping[str, Any],
    auth_file: Path,
    output: Path,
    *,
    execute_stage: ExecuteStage,
    grade_stage: GradeStage,
    instruction_set: InstructionSet | None = None,
) -> dict[str, Any]:
    """Run, retain and grade every lifecycle stage under one private root.

    ``instruction_set`` is the optional treatment; every stage receives it.
    """
    from codequalitybench.pilot.public_operator import (
        LIFECYCLE_RUN_TASK_IDS,
        LifecycleStageRequest,
    )

    task_id = request.get("task_id")
    if task_id not in LIFECYCLE_RUN_TASK_IDS:
        raise ValueError("task has no public lifecycle")
    names = lifecycle_stages(task_id)
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise FileExistsError("output already exists")
    output.mkdir(mode=0o700)
    stages: list[dict[str, Any]] = []
    # Retained bytes and run id of the previous stage; the loop ends as soon as
    # a stage cannot seed the next one.
    prior: bytes | None = None
    prior_run_id: Any = None

    for position, name in enumerate(names, start=1):
        directory = stage_directory(name)
        attempts = run_stage_attempts(
            execute_stage,
            (
                output / directory,
                output / f"{directory}{REDO_DIRECTORY_SUFFIX}",
            ),
            repository,
            dict(request),
            auth_file,
            # A redo starts from the same retained bytes as attempt 1.
            lifecycle_stage=(
                LifecycleStageRequest("initial", instruction_set=instruction_set)
                if prior is None
                else LifecycleStageRequest(
                    name,
                    prior_source=prior,
                    prior_source_digest=digest(prior),
                    instruction_set=instruction_set,
                )
            ),
        )
        stage_output, result = attempts[-1]
        grade = grade_stage(result, stage_output, name)
        executed_stage = _stage_record(name, output, attempts, grade)
        if position > 1:
            executed_stage["prior_run_id"] = prior_run_id
        stages.append(executed_stage)
        prior_run_id = result.get("run_id")
        if position == len(names):
            break
        skip_reason: str | None = None
        prior = None
        if grade["execution_outcome"] != "completed":
            skip_reason = f"stage-{position}-execution-{grade['execution_outcome']}"
        else:
            prior = _retained_stage_source(stage_output, result)
            if prior is None:
                skip_reason = f"stage-{position}-source-not-retained"
        if prior is None:
            # A skipped stage cascades: each later stage names its predecessor.
            for later in range(position + 1, len(names) + 1):
                stages.append(
                    _skipped_stage(
                        names[later - 1],
                        skip_reason
                        if later == position + 1
                        else f"stage-{later - 1}-skipped",
                    )
                )
            break
    executed = [stage for stage in stages if stage["status"] == "executed"]
    harness = harness_for(str(request.get("provider")))
    # The first stage's result names the exact harness version it ran. A
    # default-harness run whose first stage left no result still records its
    # instruction set; a harness-bound one has no version to record then.
    treatment = stages[0].get("treatment") or (
        instruction_set.treatment()
        if instruction_set is not None and harness == MINI_SWE_AGENT
        else None
    )
    record = {
        "schema_version": LIFECYCLE_RUN_SCHEMA,
        "task_id": task_id,
        "context_policy": CONTEXT_POLICY,
        "continuation_policy": CONTINUATION_POLICY,
        "limit_scope": LIMIT_SCOPE,
        "request_digest": digest(canonical(dict(request))),
        # A harness-bound route pairs with the same request on its API route.
        **(
            {"control_request_digest": digest(canonical(control_request(request)))}
            if harness != MINI_SWE_AGENT
            else {}
        ),
        **({"treatment": treatment} if treatment is not None else {}),
        "stages": stages,
        "stages_executed": len(executed),
        # Every stage executed; correctness is reported separately per stage.
        "lifecycle_complete": len(executed) == len(names),
        **_correctness_summary(stages),
        # Every attempt's dispatched requests count, including infra redos.
        "total_usage": _total_usage(
            [attempt["usage"] for stage in executed for attempt in stage["attempts"]]
        ),
        "future_disclosure": {
            "prompt": "sealed/FUTURE_TASK.md appended to the visible prompt",
            "disclosed": stages[1]["status"] == "executed",
            "after": "stage-1 retention and grading",
            "evaluator_paths_disclosed": False,
        },
    }
    if len(names) > 2:
        record["later_disclosures"] = [
            {
                "stage": stage["stage"],
                "prompt": (
                    f"sealed/STAGE{lifecycle_stage_sequence(stage['stage'])}_TASK.md "
                    "appended after the earlier sealed prompts"
                ),
                "disclosed": stage["status"] == "executed",
                "after": (
                    f"stage-{lifecycle_stage_sequence(stage['stage']) - 1} "
                    "retention and grading"
                ),
                "evaluator_paths_disclosed": False,
            }
            for stage in stages[2:]
        ]
    _write_exclusive(output / LIFECYCLE_RUN_FILE, record)
    return record


def _skipped_stage(stage: str, skip_reason: str | None) -> dict[str, Any]:
    return {
        "stage": stage,
        "status": "skipped",
        "directory": None,
        "skip_reason": skip_reason,
        "execution_outcome": None,
        "correctness_outcome": "not_graded",
        "usage": {
            "status": "complete",
            "provider_requests": 0,
            "tokens": dict.fromkeys(_USAGE_FIELDS, 0),
            "cost_usd": "0",
        },
    }


def _correctness_summary(stages: list[dict[str, Any]]) -> dict[str, Any]:
    """Lifecycle-level correctness derived from the per-stage records."""
    final = stages[-1]
    cumulative = final.get("check_results")
    return {
        "lifecycle_passed": all(
            stage["correctness_outcome"] == "pass" for stage in stages
        ),
        "cumulative_regression": (
            cumulative["regression"]
            if final["stage"] != "initial" and isinstance(cumulative, Mapping)
            else None
        ),
    }


def regrade_lifecycle(root: Path, grade_stage: GradeStage) -> dict[str, Any]:
    """Grade every executed stage of a retained lifecycle root again.

    Used after ``cqb cloud fetch`` has verified the fetched bytes: each final
    stage attempt loses any earlier ``correctness.json``/``grading/``, is graded
    exactly as ``execute_lifecycle`` grades it (later stages cumulatively),
    and ``lifecycle.json`` is rewritten with the new per-stage correctness.
    """
    path = root / LIFECYCLE_RUN_FILE
    if path.is_symlink() or not path.is_file():
        raise ValueError("lifecycle record is missing")
    record = json.loads(path.read_text(encoding="utf-8"))
    stages = record.get("stages") if isinstance(record, dict) else None
    try:
        names = lifecycle_stages(record.get("task_id"))
    except ValueError:
        names = None
    if (
        record.get("schema_version") != LIFECYCLE_RUN_SCHEMA
        or not isinstance(stages, list)
        or [stage.get("stage") for stage in stages] != list(names or ())
    ):
        raise ValueError("lifecycle record is malformed")
    for stage in stages:
        if stage.get("status") != "executed":
            continue
        directory = stage.get("directory")
        output = root / str(directory)
        if (
            not isinstance(directory, str)
            or output.resolve().parent != root.resolve()
            or output.is_symlink()
        ):
            raise ValueError("lifecycle stage directory is malformed")
        result = json.loads((output / "result.json").read_text(encoding="utf-8"))
        discard_grading(output)
        graded = _stage_grade(
            stage["stage"], output, grade_stage(result, output, stage["stage"])
        )
        if graded["execution_outcome"] != stage.get("execution_outcome"):
            raise ValueError("regraded stage execution outcome changed")
        stage.update(graded)
    record.update(_correctness_summary(stages))
    staged = root / f".{LIFECYCLE_RUN_FILE}.regrade"
    staged.unlink(missing_ok=True)
    _write_exclusive(staged, record)
    staged.replace(path)
    return record
