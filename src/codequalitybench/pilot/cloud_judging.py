"""Report-completion judge for a finished cloud lifecycle run.

Two steps share one ``scoring_root``:

``prepare_judge`` runs where the network is blocked and no secret exists. It
derives the retained report input (the same bundle ``cqb report`` registers),
a source manifest of changed non-test sources against the pinned upstream
tree, and a judge recipe, then runs report completion without a transport:
trusted grades are projected, analyzers run and one masked packet per stage is
prepared (``judge_status`` ``disabled``).

``run_judge`` runs in the controller, which already holds the OAuth broker
credential. It resumes the same completion with the live broker transport,
behind a durable at-most-once reservation and an operator USD cap enforced
before every stage request. Only masked packets cross the transport; the
credential never enters any judge input. A reserved run is judged again only
for stages its retained state proves never reached the provider (refused by
the cap before transport), with known retained spend counted against the cap.
"""

from __future__ import annotations

import ast
import difflib
import json
import os
import re
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final

import yaml

from codequalitybench.instruction_sets import InstructionSetError, task_requirements
from codequalitybench.pilot import (
    judge_references,
    model_prices,
    public_report,
    reference_judging,
    report_completion,
    report_judge_transport,
    requirement_fit,
    test_fairness,
)
from codequalitybench.pilot.language_backfill import is_skipped_stage
from codequalitybench.pilot.public_lifecycle import (
    LIFECYCLE_RUN_FILE,
    stage_directory,
)
from codequalitybench.pilot.report_browser import register_report
from codequalitybench.pilot.stage_redo import REDO_DIRECTORY_SUFFIX
from codequalitybench.quality.language_grading import REFERENCE_SIZE_SCHEMA
from codequalitybench.quality.language_metrics import canonical, digest
from codequalitybench.quality.language_tools import python_code_view
from codequalitybench.repository_task_drafts import lifecycle_stage_names
from codequalitybench.repository_tasks import MAX_ARCHIVE_BYTES, inspect_archive

# Upper bound on retained lifecycle stage directories scanned.
_MAX_STAGES: Final = 16
INPUT_DIR: Final = "judge-input"
COMPLETION_DIR: Final = "completion"
RESERVATION_FILE: Final = "judge-reservation.json"
RECIPE_SCHEMA: Final = "report-completion-judge-recipe-v1"
MANIFEST_SCHEMA: Final = "language-analyzer-backfill-v2"
RESERVATION_SCHEMA: Final = "cloud-judge-reservation-v1"
ARCHIVE_ROOT: Final = "repository"
# Repository settings the lint check reads, taken from the pinned upstream tree.
PINNED_CONFIG_FILES: Final = (".ruff.toml", "ruff.toml", "pyproject.toml")
# Chat framing per message; a BPE token always covers at least one byte, so
# UTF-8 bytes plus framing bound the input tokens from above.
_MESSAGE_OVERHEAD_TOKENS: Final = 64
_RETRY_PROMPT_TOKENS: Final = 1_024
# Characters per token assumed when sizing the judge message. BPE tokenizers
# average roughly 3.5-4 characters per token on source code, and the judge
# message adds short line-number prefixes ("  12| ") that tokenize densely.
# Three characters per token under-states capacity, so a message sized here
# fits the model's window with margin rather than being truncated or refused.
CODE_CHARS_PER_TOKEN: Final = 3


class JudgeInputError(ValueError):
    """The run cannot be turned into judge inputs; the message is safe to show."""


class JudgeSubmissionMissing(JudgeInputError):
    """A stage retained no submission archive, so there is nothing to judge."""


class JudgeCapReached(RuntimeError):
    """A stage request could exceed the operator USD cap; it is never sent."""


@dataclass(frozen=True, slots=True)
class JudgeRequest:
    """Operator judge configuration: model, reasoning effort and USD cap."""

    model: str
    effort: str
    usd_cap: Decimal | int | str

    def __post_init__(self) -> None:
        report_judge_transport.JudgeSettings.from_mapping(
            {"model": self.model, "effort": self.effort}
        )
        try:
            cap = Decimal(str(self.usd_cap))
        except InvalidOperation:
            raise ValueError("judge USD cap must be a decimal amount") from None
        if not cap.is_finite() or cap <= 0:
            raise ValueError("judge USD cap must be a positive amount")
        object.__setattr__(self, "usd_cap", cap)

    @property
    def cap(self) -> Decimal:
        """The validated cap; ``usd_cap`` is normalized to a Decimal."""
        return Decimal(str(self.usd_cap))

    def as_dict(self) -> dict[str, str]:
        return {
            "model": self.model,
            "effort": self.effort,
            "usd_cap": str(self.usd_cap),
        }


# --- Input builder -----------------------------------------------------------


def _repository_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)


def _write_json_new(path: Path, value: object) -> None:
    _write_new(path, json.dumps(value, indent=2, sort_keys=True).encode() + b"\n")


def _binding(data: bytes, rel_root: str, path: str) -> dict[str, str]:
    return {
        "digest": digest(data),
        "evidence_path": f"{rel_root}/{path}",
        "repository_path": path,
    }


def _file_record(path: str, role: str, content: str) -> dict[str, str]:
    return {
        "path": path,
        "role": role,
        "content": content,
        "digest": digest(content.encode()),
    }


def _read_tree(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise JudgeInputError("upstream repository contains a symlink")
        if path.is_file():
            files[path.relative_to(root).as_posix()] = path.read_bytes()
    return files


def _is_source(path: str) -> bool:
    return (
        path.endswith(".py")
        and "__pycache__" not in path.split("/")
        and not path.startswith("tests/")
    )


def _added_source_lines(start: Mapping[str, bytes], final: Mapping[str, bytes]) -> int:
    """Lines of code a stage added to its non-test sources.

    Comments, docstrings and blank lines are left out, as they are from the
    duplicated lines this count is the denominator of.
    """
    total = 0
    for path, content in final.items():
        before = start.get(path, b"")
        if not _is_source(path) or before == content:
            continue
        old = python_code_view(before.decode("utf-8", "replace"))[0].splitlines()
        new = python_code_view(content.decode("utf-8", "replace"))[0].splitlines()
        matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
        total += sum(
            1
            for tag, _, _, low, high in matcher.get_opcodes()
            if tag in ("replace", "insert")
            for line in new[low:high]
            if line.strip()
        )
    return total


_CACHE_PARTS: Final = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis"}
)


def _is_cache(path: str) -> bool:
    return path.endswith((".pyc", ".pyo")) or bool(
        _CACHE_PARTS.intersection(path.split("/"))
    )


def _file_role(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    if (
        path.startswith("tests/")
        or "/tests/" in f"/{path}"
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name == "conftest.py"
    ):
        return "test"
    return "source" if _is_source(path) else "support"


def _text_or_none(data: bytes | None) -> str | None:
    if data is None:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _stage_diff(
    start: Mapping[str, bytes], end: Mapping[str, bytes]
) -> tuple[str, list[str]]:
    """Unified diff of every non-cache path that differs; also the paths."""
    paths = sorted(
        path
        for path in set(start) | set(end)
        if not _is_cache(path) and start.get(path) != end.get(path)
    )
    chunks: list[str] = []
    for path in paths:
        before, after = start.get(path), end.get(path)
        old, new = _text_or_none(before), _text_or_none(after)
        if (before is not None and old is None) or (after is not None and new is None):
            chunks.append(f"Binary file {path} differs\n")
            continue
        chunks.extend(
            difflib.unified_diff(
                (old or "").splitlines(keepends=True),
                (new or "").splitlines(keepends=True),
                fromfile="/dev/null" if before is None else f"a/{path}",
                tofile="/dev/null" if after is None else f"b/{path}",
            )
        )
        if chunks and not chunks[-1].endswith("\n"):
            chunks[-1] += "\n\\ No newline at end of file\n"
    return "".join(chunks), paths


# Canary tests the grader injects under random names; counts never include them.
_CANARY_RE: Final = re.compile(
    r"(?:\.Test[0-9a-f]{12}\.test_[0-9a-f]{12}|::test_[0-9a-f]{12})$"
)
_MAX_TEST_IDS: Final = 50


def _receipt_tests(log: Path, check: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """Failing and skipped test IDs from the retained log's grading receipt.

    The receipt is used only when its non-canary counts equal the grade;
    otherwise the IDs are unknown and both lists are empty.
    """
    try:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return [], []
    for line in lines:
        if not line.startswith("FFB_RECEIPT ") or "{" not in line:
            continue
        try:
            receipt = json.loads(line[line.index("{") :])
            collected = [
                name for name in receipt["collected"] if not _CANARY_RE.search(name)
            ]
            outcomes = receipt["outcomes"]
        except (ValueError, KeyError, TypeError):
            continue
        if not isinstance(outcomes, dict):
            continue
        skipped = [name for name in collected if outcomes.get(name) == "skipped"]
        failing = [
            name
            for name in collected
            if outcomes.get(name) not in {"passed", "skipped"}
        ]
        if (
            len(collected) == check.get("collected")
            and len(failing) == check.get("failed")
            and len(skipped) == check.get("skipped")
        ):
            return failing[:_MAX_TEST_IDS], skipped[:_MAX_TEST_IDS]
    return [], []


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _stage_outcome(grading_dir: Path, raw: bytes) -> dict[str, Any]:
    """The stage's deterministic outcome and evaluator boundary from grading."""
    grading = json.loads(raw)
    checks_value = grading.get("checks")
    boundary = grading.get("evaluator_boundary")
    if not isinstance(checks_value, Mapping) or not isinstance(boundary, Mapping):
        raise JudgeInputError("grading record lacks checks or evaluator boundary")
    checks = []
    for name, check in sorted(checks_value.items()):
        if not isinstance(check, Mapping):
            raise JudgeInputError("grading check record is malformed")
        failing, skipped = _receipt_tests(grading_dir / f"{name}.log", check)
        reason = check.get("reason")
        checks.append(
            {
                "check": name,
                "status": str(check.get("status", "unknown")),
                "collected": _count(check.get("collected")),
                "expected_collected": _count(check.get("expected_collected")),
                "passed": _count(check.get("passed")),
                "failed": _count(check.get("failed")),
                "skipped": _count(check.get("skipped")),
                "reason": reason if isinstance(reason, str) and reason else None,
                "failing_tests": failing,
                "skipped_tests": skipped,
            }
        )
    return {
        "correctness": "passed" if grading.get("correctness") is True else "failed",
        "status": str(grading.get("status", "unknown")),
        "grading_digest": digest(raw),
        "checks": checks,
        "evaluator_boundary": {
            key: sorted(boundary.get(key) or [])
            for key in (
                "protected_roots",
                "restored_paths",
                "dropped_paths",
                "reinstated_paths",
            )
        },
    }


def _package_chain(path: str, files: Mapping[str, bytes]) -> tuple[str, list[str]]:
    """Return the import root and ``__init__.py`` files enclosing ``path``."""
    parts = path.split("/")[:-1]
    inits: list[str] = []
    while parts and "/".join((*parts, "__init__.py")) in files:
        inits.append("/".join((*parts, "__init__.py")))
        parts = parts[:-1]
    return "/".join(parts), inits


def _module_file(
    root: str, dotted: Sequence[str], files: Mapping[str, bytes]
) -> str | None:
    base = "/".join(filter(None, (root, *dotted)))
    for candidate in (f"{base}.py", f"{base}/__init__.py"):
        if candidate in files:
            return candidate
    return None


def _python_support(files: Mapping[str, bytes], changed: Sequence[str]) -> list[str]:
    """Unchanged local modules the changed sources import, plus package inits.

    The analyzer workspace needs these to resolve first-party imports; they are
    bound as support files, never analyzed as candidate source.
    """
    wanted: set[str] = set()
    for path in changed:
        root, inits = _package_chain(path, files)
        wanted.update(inits)
        package = path[len(root) :].lstrip("/").split("/")[:-1]
        top = package[0] if package else None
        try:
            tree = ast.parse(files[path])
        except (SyntaxError, ValueError):
            continue
        targets: list[list[str]] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level:
                    if node.level - 1 > len(package):
                        continue
                    base = package[: len(package) - (node.level - 1)]
                else:
                    base = []
                module = [*base, *(node.module.split(".") if node.module else [])]
                if not node.level and module[:1] != [top]:
                    continue
                targets.append(module)
                targets.extend([*module, alias.name] for alias in node.names)
            elif isinstance(node, ast.Import):
                targets.extend(
                    alias.name.split(".")
                    for alias in node.names
                    if alias.name.split(".")[0] == top
                )
        for module in targets:
            found = _module_file(root, module, files)
            if found is None:
                continue
            wanted.add(found)
            wanted.update(_package_chain(found, files)[1])
    return sorted(wanted - set(changed))


def _stage_dirs(output: Path) -> list[tuple[str, str]]:
    if not (output / LIFECYCLE_RUN_FILE).is_file():
        raise JudgeInputError("the judge scores lifecycle runs only")
    stages = []
    for stage_id in lifecycle_stage_names(_MAX_STAGES):
        directory = stage_directory(stage_id)
        if (output / (directory + REDO_DIRECTORY_SUFFIX)).exists():
            raise JudgeInputError(f"stage {stage_id} was redone; judge it manually")
        if (output / directory / "result.json").is_file():
            stages.append((stage_id, directory))
    if not stages or stages[0][0] != "initial":
        raise JudgeInputError("the run has no retained initial stage")
    return stages


def _rubric(repository: Path, name: str) -> dict[str, Any]:
    raw = (repository / "calibrations/core" / f"{name}.yaml").read_bytes()
    text = raw.decode("utf-8")
    return {
        "identity": name,
        "source_text": text,
        "source_digest": digest(raw),
        "document": yaml.safe_load(text),
    }


# New reviews rate the seven dimensions of rubric v4 (bench scoring v0.2).
RUBRIC: Final = reference_judging.V4_RUBRIC_IDENTITY


def _candidate_files(
    stage: Mapping[str, Any],
    candidate_files: Mapping[str, bytes],
    diff_paths: Sequence[str],
) -> list[dict[str, str]]:
    """Every source file the analyzers measured, plus every other text file
    the stage changed, in full (tests as ``test``, the rest as ``support``)."""
    records = [
        _file_record(path, "source", candidate_files[path].decode("utf-8"))
        for path in sorted(stage["files"])
    ]
    for path in diff_paths:
        if path in stage["files"] or path not in candidate_files:
            continue
        content = _text_or_none(candidate_files[path])
        if content is None:
            continue
        role = _file_role(path)
        # Analyzer receipts bind exactly the measured sources.
        records.append(
            _file_record(path, "test" if role == "test" else "support", content)
        )
    return records


def _judge_input(
    *,
    task_dir: Path,
    task_id: str,
    lifecycle_id: str,
    run_suffix: str,
    stage_order: Sequence[str],
    index: int,
    stage: Mapping[str, Any],
    candidate_files: Mapping[str, bytes],
    start_files: Mapping[str, bytes],
    outcome: Mapping[str, Any],
    gold: Mapping[str, Any],
    repository: Path,
    private: Mapping[str, str],
) -> dict[str, Any]:
    stage_id = stage["stage_id"]
    metadata = tomllib.loads((task_dir / "task.toml").read_text(encoding="utf-8"))[
        "metadata"
    ]
    if (
        metadata.get("task_id") != task_id
        or metadata.get("lifecycle_stage_id") != stage["stage_identity"]
    ):
        raise JudgeInputError(f"stage {stage_id} task package identity mismatch")
    try:
        # The judge grades against the task alone, never the instruction set.
        requirements = task_requirements(
            (task_dir / "instruction.md").read_bytes(), metadata
        ).decode("utf-8")
    except InstructionSetError as error:
        raise JudgeInputError(f"stage {stage_id} {error}") from error
    dockerfile = (task_dir / "environment/Dockerfile").read_text(encoding="utf-8")
    diff_text, diff_paths = _stage_diff(start_files, candidate_files)
    return {
        "schema_version": reference_judging.V3_INPUT_SCHEMA_VERSION,
        "task": {
            "task_id": task_id,
            "snapshot_id": f"{metadata['upstream_repository']}:{metadata['upstream_commit']}",
            "lifecycle_id": lifecycle_id,
        },
        "stage": {
            "stage_id": stage_id,
            "stage_identity": stage["stage_identity"],
            "ordinal": index + 1,
            "order": list(stage_order),
            "disclosure": "current" if index == 0 else "disclosed",
        },
        "condition": dict(reference_judging.V3_CONDITION),
        "rubric": _rubric(repository, RUBRIC),
        "requirements": {"text": requirements, "digest": digest(requirements.encode())},
        "outcome": dict(outcome),
        "gold": dict(gold),
        "candidate": {
            "files": _candidate_files(stage, candidate_files, diff_paths),
            "diff": {
                "base": "upstream" if index == 0 else "previous-stage",
                "text": diff_text,
                "digest": digest(diff_text.encode()),
            },
            "producer": {
                "inventory": [
                    _file_record("requirements.txt", "requirements", requirements)
                ],
                "build_context": [
                    _file_record("environment/Dockerfile", "support", dockerfile)
                ],
                "mounts": [
                    {
                        "name": "candidate-workspace",
                        "scope": "candidate",
                        "mode": "read-write",
                    }
                ],
            },
        },
        "references": [],
        # Never sent: these name the arm, so the packet masks them wherever
        # the candidate's own files repeat them.
        "provenance": {
            **private,
            "notes": [
                (
                    f"public lifecycle run {run_suffix} stage {stage_id}; retained "
                    f"submission archive {stage['source_archive']['digest']}"
                )
            ],
        },
    }


def build_judge_inputs(
    output: Path,
    dest: Path,
    request: JudgeRequest,
    *,
    repository: Path | None = None,
) -> dict[str, Any]:
    """Write ``input.json``, ``source-manifest.json`` and ``judge-recipe.json``.

    ``output`` is a finished, graded lifecycle run root. ``dest`` must not
    exist; it receives the report input, the recipe and exactly the evidence
    files the manifest binds (paths are relative to ``dest``).
    """
    repository = repository or _repository_root()
    if dest.exists() or dest.is_symlink():
        raise JudgeInputError("judge input directory already exists")
    stages_on_disk = _stage_dirs(output)
    bundle, report_id = public_report._bundle(output)
    manifest_record = bundle.get("manifest", {})
    task_id = manifest_record.get("task_id")
    lifecycle_id = manifest_record.get("lifecycle_id")
    if not isinstance(task_id, str) or not isinstance(lifecycle_id, str):
        raise JudgeInputError("report input lacks task or lifecycle identity")
    run_suffix = report_id.removeprefix("public-lifecycle-")

    initial_task = output / stage_directory("initial") / "evidence/task"
    metadata = tomllib.loads((initial_task / "task.toml").read_text(encoding="utf-8"))[
        "metadata"
    ]
    commit = metadata["upstream_commit"]
    upstream_name = f"{metadata['upstream_repository'].rsplit('/', 1)[-1]}-{commit}"
    # The initial stage starts from the pinned upstream tree unchanged.
    upstream = _read_tree(initial_task / "environment/repository")

    writes: dict[str, bytes] = {}
    stages: list[dict[str, Any]] = []
    candidates: dict[str, dict[str, bytes]] = {}
    private: dict[str, str] = {}
    outcomes: dict[str, dict[str, Any]] = {}
    for stage_id, stage_dir in stages_on_disk:
        run_stage = output / stage_dir
        stage_meta = tomllib.loads(
            (run_stage / "evidence/task/task.toml").read_text(encoding="utf-8")
        )["metadata"]
        if stage_meta.get("upstream_commit") != commit:
            raise JudgeInputError("stages disagree on the pinned upstream commit")
        archive_path = run_stage / "grading/submission.tar.gz"
        if not archive_path.is_file():
            raise JudgeSubmissionMissing(
                f"stage {stage_id} retained no submission archive"
            )
        archive = archive_path.read_bytes()
        if len(archive) > MAX_ARCHIVE_BYTES:
            raise JudgeInputError(f"stage {stage_id} submission archive is too large")
        members = inspect_archive(archive, ARCHIVE_ROOT)
        grading_raw = (run_stage / "grading/grading.json").read_bytes()
        grading = json.loads(grading_raw)
        result = json.loads((run_stage / "result.json").read_text())
        identity = result.get("lifecycle_stage_id")
        if not identity or grading.get("stage_id") != identity:
            raise JudgeInputError(f"stage {stage_id} grading identity mismatch")
        for key, field in (
            ("model", "model"),
            ("provider", "provider"),
            ("instruction_set", "instruction_set_id"),
        ):
            if isinstance(result.get(field), str) and result[field].strip():
                private[key] = result[field]
        changed = [
            path
            for path in sorted(members)
            if _is_source(path) and upstream.get(path) != members[path]
        ]
        if not changed:
            raise JudgeInputError(f"stage {stage_id} changed no source files")
        support = _python_support(members, changed)
        candidate_root = f"{stage_dir}/{ARCHIVE_ROOT}"
        upstream_root = f"upstream/{upstream_name}"
        entry: dict[str, Any] = {
            "files": {p: _binding(members[p], candidate_root, p) for p in changed},
            "language": "python",
            "source_archive": {
                "digest": digest(archive),
                "evidence_path": f"{stage_dir}/submission.tar.gz",
                "root": ARCHIVE_ROOT,
            },
            "stage_id": stage_id,
            "stage_identity": identity,
        }
        writes[f"{stage_dir}/submission.tar.gz"] = archive
        for path in (*changed, *support):
            writes[f"{candidate_root}/{path}"] = members[path]
        if support:
            entry["support_files"] = {
                p: _binding(members[p], candidate_root, p) for p in support
            }
        # Lint settings come from the untouched repository, never the submission.
        pinned = [path for path in PINNED_CONFIG_FILES if path in upstream]
        if pinned:
            entry["pinned_config_files"] = {
                p: _binding(upstream[p], upstream_root, p) for p in pinned
            }
            for path in pinned:
                writes[f"{upstream_root}/{path}"] = upstream[path]
        # A file the candidate added has no upstream side: upstream binds the
        # paths it has, and the comparison counts the rest as introduced.
        shared = [path for path in changed if path in upstream]
        if shared:
            shared_support = [path for path in support if path in upstream]
            entry["upstream"] = {
                "files": {p: _binding(upstream[p], upstream_root, p) for p in shared}
            }
            if shared_support:
                entry["upstream"]["support_files"] = {
                    p: _binding(upstream[p], upstream_root, p) for p in shared_support
                }
            for path in (*shared, *shared_support):
                writes[f"{upstream_root}/{path}"] = upstream[path]
        stages.append(entry)
        candidates[stage_id] = members
        outcomes[stage_id] = _stage_outcome(run_stage / "grading", grading_raw)
    # The manifest binds every retained report stage in order; a stage the
    # lifecycle skipped (it never ran) has no source and is not judged.
    judged = {stage["stage_id"]: stage for stage in stages}
    planned: list[dict[str, Any]] = []
    for retained in bundle.get("outcome", {}).get("stages", []):
        retained_id = (
            retained.get("stage_id") if isinstance(retained, Mapping) else None
        )
        if retained_id in judged:
            planned.append(judged.pop(retained_id))
        elif isinstance(retained, Mapping) and is_skipped_stage(retained):
            planned.append({"stage_id": retained_id, "status": "skipped"})
        else:
            raise JudgeInputError(f"report stage {retained_id} has no retained run")
    if judged:
        raise JudgeInputError("retained stage directories differ from the report")
    manifest = {
        "lifecycle_id": lifecycle_id,
        "schema_version": MANIFEST_SCHEMA,
        "stages": planned,
        "task_id": task_id,
    }
    order = [stage["stage_id"] for stage in stages]
    try:
        budget = context_budget(
            report_judge_transport.JudgeSettings.from_mapping(
                {"model": request.model, "effort": request.effort}
            ),
            load_price_table(request.model, repository),
        )
    except ValueError as error:
        raise JudgeInputError(f"judge context budget: {error}") from error
    recipe_stages = []
    for index, stage in enumerate(stages):
        stage_id = stage["stage_id"]
        # Stage 1 starts from the pinned upstream; stage N from stage N-1's
        # submission, so each diff shows only that stage's work.
        start = upstream if index == 0 else candidates[stages[index - 1]["stage_id"]]
        try:
            gold, gold_start, gold_final = judge_references.stage_gold(
                repository,
                task_id=task_id,
                upstream_repository=metadata["upstream_repository"],
                upstream_commit=commit,
                stage_id=stage_id,
                upstream_files=upstream,
                file_role=_file_role,
            )
        except judge_references.GoldReferenceError as error:
            raise JudgeInputError(f"stage {stage_id} gold: {error}") from error
        # Added lines of the stage and its reference, graded offline; never judged.
        reference_size = {
            "schema_version": REFERENCE_SIZE_SCHEMA,
            "candidate_added_lines": _added_source_lines(start, candidates[stage_id]),
            "reference_added_lines": _added_source_lines(gold_start, gold_final),
        }
        # The reference's own sources before and after the stage, so the
        # duplication it adds can be measured and not charged to the candidate.
        gold_changed = sorted(
            path
            for path in gold_final
            if _is_source(path) and upstream.get(path) != gold_final[path]
        )
        gold_shared = [path for path in gold_changed if path in gold_start]
        if gold_shared:
            gold_root = f"reference/{stage_directory(stage_id)}"
            stage["reference"] = {
                side: {
                    "files": {
                        p: _binding(tree[p], f"{gold_root}/{side}", p) for p in paths
                    }
                }
                for side, tree, paths in (
                    ("start", gold_start, gold_shared),
                    ("final", gold_final, gold_changed),
                )
            }
            for side, tree, paths in (
                ("start", gold_start, gold_shared),
                ("final", gold_final, gold_changed),
            ):
                for path in paths:
                    writes[f"{gold_root}/{side}/{path}"] = tree[path]
        record = _judge_input(
            task_dir=output / stage_directory(stage_id) / "evidence/task",
            task_id=task_id,
            lifecycle_id=lifecycle_id,
            run_suffix=run_suffix,
            stage_order=order,
            index=index,
            stage=stage,
            candidate_files=candidates[stage_id],
            start_files=start,
            outcome=outcomes[stage_id],
            gold=gold,
            repository=repository,
            private=private,
        )
        record["context_budget"] = budget
        # Fail before anything is written if a packet cannot be prepared,
        # including a stage whose evidence cannot fit the context budget.
        try:
            reference_judging.prepare_packet(record)
        except ValueError as error:
            raise JudgeInputError(f"stage {stage_id} judge packet: {error}") from error
        recipe_stages.append({"stage_id": stage["stage_id"], "input": record})
        stage["reference_size"] = reference_size
    recipe = {
        "schema_version": RECIPE_SCHEMA,
        "judge": {"model": request.model, "effort": request.effort},
        "stages": recipe_stages,
    }

    dest.mkdir(mode=0o700, parents=True)
    _write_new(dest / "input.json", canonical(bundle) + b"\n")
    for relative, data in sorted(writes.items()):
        _write_new(dest / relative, data)
    _write_json_new(dest / "source-manifest.json", manifest)
    _write_json_new(dest / "judge-recipe.json", recipe)
    return {
        "report_id": report_id,
        "task_id": task_id,
        "stages": [
            {
                "stage_id": stage["stage_id"],
                "files": sorted(stage["files"]),
                "support_files": sorted(stage.get("support_files", {})),
                "upstream": "upstream" in stage,
            }
            for stage in stages
        ],
    }


# --- Cost guard ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PriceTable:
    """The judge model's list rates and context window."""

    prices: model_prices.ModelPrices
    context_window: int
    # The route writes every prompt to its cache, at the cache-write rate.
    writes_prompt_cache: bool = False


def load_price_table(model: str, repository: Path | None = None) -> PriceTable:
    """Read the judge model's rates and context window.

    Codex-route models come from the pi-ai catalog, Claude-route models from
    ``report_judge_transport.CLAUDE_CODE_MODELS``.
    """
    claude = report_judge_transport.CLAUDE_CODE_MODELS.get(model)
    try:
        entry = claude or model_prices.load_catalog_entry(model, repository)
        prices = model_prices.ModelPrices.from_catalog_cost(entry.get("cost"))
        window = int(entry["contextWindow"])
    except (KeyError, TypeError, ValueError) as error:
        raise JudgeInputError(f"no catalog price for judge model {model}") from error
    if window <= 0:
        raise JudgeInputError(f"no context window for judge model {model}")
    return PriceTable(prices, window, writes_prompt_cache=claude is not None)


def context_budget(
    settings: report_judge_transport.JudgeSettings, prices: PriceTable
) -> dict[str, int]:
    """The largest judge user message, in characters, that fits every attempt.

    The window holds the prompt and the answer. A schema retry resends the
    conversation plus the rejected answer (at most ``max_output_tokens``) and a
    retry prompt, and must still leave room for a full new answer; framing
    covers the four chat messages. The system prompt is subtracted exactly.
    """
    reserve = (
        settings.max_output_tokens + _RETRY_PROMPT_TOKENS + 4 * _MESSAGE_OVERHEAD_TOKENS
    )
    system = len(report_judge_transport.SYSTEM_PROMPT)
    tokens = prices.context_window - settings.max_output_tokens - reserve
    chars = tokens * CODE_CHARS_PER_TOKEN - system
    if chars <= 0:
        raise JudgeInputError("judge model context window cannot hold a judge message")
    return {
        "context_window_tokens": prices.context_window,
        "max_output_tokens": settings.max_output_tokens,
        "reserve_tokens": reserve,
        "chars_per_token": CODE_CHARS_PER_TOKEN,
        "system_prompt_chars": system,
        "max_message_chars": chars,
    }


def _request_usd(prices: PriceTable, input_tokens: int, output_tokens: int) -> Decimal:
    # The provider rejects a request beyond the context window before billing.
    # Worst case: no cache discount, so every prompt token bills as input, or
    # as a cache write on a route that caches every prompt.
    prompt = min(input_tokens, prices.context_window)
    return prices.prices.request_cost(
        input_tokens=0 if prices.writes_prompt_cache else prompt,
        cached_input_tokens=0,
        cache_write_tokens=prompt if prices.writes_prompt_cache else 0,
        output_tokens=output_tokens,
    )


def worst_case_stage_usd(
    packet: Mapping[str, Any],
    settings: report_judge_transport.JudgeSettings,
    prices: PriceTable,
) -> Decimal:
    """Upper bound for one stage: every attempt, full output, no cache discount.

    UTF-8 bytes bound the prompt tokens from above (a token covers at least one
    byte); a schema retry resends the conversation plus the rejected answer.
    """
    prompt = len(report_judge_transport.SYSTEM_PROMPT.encode()) + len(
        report_judge_transport.render_payload(packet["masked_payload"]).encode()
    )
    input_tokens = prompt + 2 * _MESSAGE_OVERHEAD_TOKENS
    total = Decimal(0)
    for _ in range(report_judge_transport.MAX_ATTEMPTS):
        total += _request_usd(prices, input_tokens, settings.max_output_tokens)
        input_tokens += (
            settings.max_output_tokens
            + _RETRY_PROMPT_TOKENS
            + 2 * _MESSAGE_OVERHEAD_TOKENS
        )
    return total


def retained_judge_usd(completion_root: Path) -> Decimal:
    """Sum retained judge and requirement-fit accounting.

    Unknown cost refuses further sends.
    """
    judge = completion_root / "judge"
    total = Decimal(0)
    for path in sorted(
        [
            *judge.glob("stage-*/transport-accounting.json"),
            *judge.glob(f"stage-*/{requirement_fit.FIT_DIR}/*.accounting.json"),
        ]
    ):
        totals = json.loads(path.read_text(encoding="utf-8"))["totals"]
        if totals.get("cost_status") != "complete":
            raise JudgeCapReached("a retained judge request has unknown cost")
        total += Decimal(str(totals["api_equivalent_usd"]))
    return total


def _fit_runner(
    completion_root: Path,
    request: JudgeRequest,
    settings: report_judge_transport.JudgeSettings,
    prices: PriceTable,
    broker: report_judge_transport.JudgeBroker,
    repository: Path | None,
    commit: Callable[[], None],
) -> report_completion.RequirementFit:
    """Requirement-fit votes under the same reviewer, cap and at-most-once rule."""
    root = repository or _repository_root()

    def allow(question: Mapping[str, Any]) -> bool:
        try:
            used = retained_judge_usd(completion_root)
        except JudgeCapReached:
            return False
        worst = requirement_fit.worst_case_question_usd(
            question, lambda tokens, output: _request_usd(prices, tokens, output)
        )
        return used + worst <= request.cap

    def run(
        stage_id: str,
        stage_dir: Path,
        payload: Mapping[str, Any],
        record: Mapping[str, Any],
    ) -> None:
        document = requirement_fit.find_requirement_list(
            root, str(record["task"]["task_id"])
        )
        if document is None:
            return
        requirement_fit.run_stage(
            stage_dir,
            payload,
            requirement_fit.stage_requirements(
                document, stage_id, record["requirements"]
            ),
            record.get("outcome") or {},
            broker=broker,
            settings=settings,
            allow=allow,
            commit=commit,
        )

    return run


def _fit_pending(completion_root: Path, repository: Path | None) -> bool:
    """Every stage is judged and a listed requirement still lacks its votes."""
    state = _state(completion_root)
    if state is None or not state.get("stages"):
        return False
    root = repository or _repository_root()
    pending = False
    for stage in state["stages"]:
        if stage.get("judge_status") != "accepted":
            return False
        stage_dir = completion_root / str(stage["stage_dir"])
        record = json.loads((stage_dir / "input.json").read_text(encoding="utf-8"))
        if (
            requirement_fit.find_requirement_list(root, str(record["task"]["task_id"]))
            is None
        ):
            return False
        result = stage_dir / requirement_fit.FIT_DIR / requirement_fit.RESULT_FILE
        pending = pending or not (
            result.is_file()
            and json.loads(result.read_text(encoding="utf-8")).get("complete") is True
        )
    return pending


def _fairness_runner(repository: Path | None) -> report_completion.TestFairness:
    """Deterministic fairness labels for a stage's hidden failures. No reviewer."""
    root = repository or _repository_root()

    def run(record: Mapping[str, Any], output: str | None) -> Mapping[str, Any] | None:
        try:
            document = requirement_fit.find_requirement_list(
                root, str(record["task"]["task_id"])
            )
            if document is None:
                return None
            return test_fairness.stage_fairness(
                document, str(record["stage"]["stage_id"]), record, output
            )
        except (requirement_fit.RequirementFitError, test_fairness.TestFairnessError):
            return None

    return run


def _usd(value: Decimal, rounding: str) -> str:
    return str(value.quantize(Decimal("0.01"), rounding=rounding))


class CappedTransport:
    """Refuse a stage unless spent + its worst case stays within the cap.

    Report completion has already recorded the stage as ``reserved`` when this
    is called; ``commit`` makes that durable before any bytes leave. A refusal
    raises before the inner transport is called, so completion records the
    stage as ``judge_status=error`` with ``error_type=JudgeCapReached`` and
    nothing reaches the provider; ``run_judge`` may then retry that stage.
    """

    def __init__(
        self,
        transport: report_completion.JudgeTransport,
        *,
        cap: Decimal,
        spent: Callable[[], Decimal],
        estimate: Callable[[Mapping[str, Any]], Decimal],
        commit: Callable[[], None],
    ) -> None:
        self.transport = transport
        self.cap = cap
        self.spent = spent
        self.estimate = estimate
        self.commit = commit
        self.refused: list[dict[str, str]] = []

    def __call__(self, stage_id: str, packet: dict[str, Any]) -> Any:
        used = self.spent()
        worst = self.estimate(packet)
        if used + worst > self.cap:
            # Worst case rounds up and the remainder down: never understated.
            reason = (
                f"judge cap ${self.cap} below worst-case "
                f"${_usd(worst, ROUND_CEILING)} for stage {stage_id} "
                f"(spent ${_usd(used, ROUND_CEILING)}, "
                f"remaining ${_usd(max(self.cap - used, Decimal(0)), ROUND_FLOOR)})"
            )
            self.refused.append(
                {
                    "stage_id": stage_id,
                    "spent_usd": str(used),
                    "worst_case_usd": str(worst),
                    "reason": reason,
                }
            )
            raise JudgeCapReached(reason)
        self.commit()
        return self.transport(stage_id, packet)


# --- Pipeline -----------------------------------------------------------------


def _grading_roots(output: Path) -> list[Path]:
    return [output / directory / "grading" for _, directory in _stage_dirs(output)]


def _state(completion_root: Path) -> dict[str, Any] | None:
    path = completion_root / "completion-state.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _summary(scoring_root: Path, request: JudgeRequest, **extra: Any) -> dict[str, Any]:
    completion_root = scoring_root / COMPLETION_DIR
    state = _state(completion_root)
    summary: dict[str, Any] = {**request.as_dict(), **extra}
    if state is not None:
        summary["completion_status"] = state.get("status")
        summary["report_id"] = state.get("report_id")
        summary["enriched_dir"] = (
            f"{COMPLETION_DIR}/{state['enriched_dir']}"
            if state.get("enriched_dir")
            else None
        )
        summary["stages"] = [
            {
                key: item[key]
                for key in (
                    "stage_id",
                    "judge_status",
                    "error_type",
                    "error_reason",
                    "grade_status",
                    "metrics_status",
                    "requirement_fit_error",
                )
                if key in item
            }
            for item in state.get("stages", [])
        ]
        try:
            summary["api_equivalent_usd"] = str(retained_judge_usd(completion_root))
        except JudgeCapReached:
            summary["api_equivalent_usd"] = None
    return summary


def _error(
    scoring_root: Path, request: JudgeRequest, reason: str, **extra: Any
) -> dict[str, Any]:
    return _summary(
        scoring_root, request, judge_status="error", reason=reason[:300], **extra
    )


def _failure(error: BaseException) -> str:
    return f"{type(error).__name__}: {error}"


_EXPECTED = (
    JudgeInputError,
    JudgeCapReached,
    report_completion.CompletionError,
    OSError,
    TypeError,
    ValueError,
    KeyError,
)


def _complete(
    scoring_root: Path,
    output: Path,
    *,
    transport: report_completion.JudgeTransport | None,
    repository: Path | None,
    collector: Any,
    grade: bool,
    fit: report_completion.RequirementFit | None = None,
) -> dict[str, Any]:
    inputs = scoring_root / INPUT_DIR
    return report_completion.complete_benchmark_report(
        inputs / "input.json",
        inputs / "source-manifest.json",
        inputs / "judge-recipe.json",
        scoring_root / COMPLETION_DIR,
        collector=collector,
        transport=transport,
        requirement_fit_runner=fit,
        test_fairness_runner=_fairness_runner(repository),
        repository_grading=_grading_roots(output) if grade else None,
        repository=repository if grade else None,
    )


def prepare_judge(
    output: Path,
    scoring_root: Path,
    request: JudgeRequest,
    *,
    repository: Path | None = None,
    collector: Any = None,
) -> dict[str, Any]:
    """Build judge inputs and run completion without a transport. No network."""
    try:
        if not (scoring_root / INPUT_DIR).exists():
            build_judge_inputs(
                output, scoring_root / INPUT_DIR, request, repository=repository
            )
        result = _complete(
            scoring_root,
            output,
            transport=None,
            repository=repository,
            collector=collector,
            grade=_state(scoring_root / COMPLETION_DIR) is None,
        )
    except JudgeSubmissionMissing as error:
        # Nothing was submitted (for example a pre-dispatch budget denial), so
        # the judge is skipped with that reason rather than failed.
        return _summary(
            scoring_root,
            request,
            judge_status="skipped",
            reason=f"no-submission-to-judge: {error}"[:300],
        )
    except _EXPECTED as error:
        return _error(scoring_root, request, _failure(error))
    return _summary(
        scoring_root, request, judge_status="prepared", completion=result["status"]
    )


# A stage refused by ``CappedTransport`` raised before the inner transport was
# called; completion records exactly this error type for it.
_UNSENT_ERROR_TYPE: Final = JudgeCapReached.__name__
_SENT_STAGE_KEYS: Final = ("accounting_path", "response_path", "receipt_path")
_SENT_STAGE_FILES: Final = ("transport-accounting.json", "response.json")


def _stage_unsent(completion_root: Path, stage: Mapping[str, Any]) -> bool:
    """True only when retained state proves this stage never reached the provider."""
    if any(key in stage for key in _SENT_STAGE_KEYS):
        return False
    stage_dir = stage.get("stage_dir")
    if isinstance(stage_dir, str) and any(
        (completion_root / stage_dir / name).exists() for name in _SENT_STAGE_FILES
    ):
        return False
    if stage.get("transport_reserved") is False:
        return True
    return (
        stage.get("judge_status") == "error"
        and stage.get("error_type") == _UNSENT_ERROR_TYPE
    )


def _stage_resendable(completion_root: Path, stage: Mapping[str, Any]) -> bool:
    """An unsent stage completion would (re)send once it is pending again."""
    return _stage_unsent(completion_root, stage) and (
        stage.get("judge_status") in {"pending", "disabled"}
        or stage.get("error_type") == _UNSENT_ERROR_TYPE
    )


def _unsent_refusal(scoring_root: Path) -> str | None:
    """Why a new judge attempt is refused; ``None`` when it may send unsent stages.

    At least one stage must be provably unsent (never reserved for transport,
    or refused by the cap before the inner transport). Stages that may have
    reached the provider keep their recorded outcome and are never resent.
    Retained spend must be known and belong to recorded stages; the new cap
    counts it. Unknown or unreadable evidence refuses.
    """
    completion_root = scoring_root / COMPLETION_DIR
    try:
        state = _state(completion_root)
        if state is None or not isinstance(state.get("stages"), list):
            return "no completion state proves an unsent judge"
        stages = state["stages"]
        if not all(isinstance(stage, Mapping) for stage in stages):
            return "completion state holds a malformed stage"
        if not any(_stage_resendable(completion_root, stage) for stage in stages):
            sent = [
                str(stage.get("stage_id"))
                for stage in stages
                if not _stage_unsent(completion_root, stage)
            ]
            return (
                f"stage {', '.join(sent)} may have reached the provider"
                if sent
                else "no stage is left to judge"
            )
        recorded = {
            (completion_root / str(stage.get("stage_dir"))).resolve()
            for stage in stages
        }
        for path in (completion_root / "judge").glob("*/transport-accounting.json"):
            if path.parent.resolve() not in recorded:
                return "judge accounting exists outside the recorded stages"
        retained_judge_usd(completion_root)
    except (JudgeCapReached, OSError, ValueError, KeyError, TypeError) as error:
        return _failure(error)
    return None


def _prior_attempts(scoring_root: Path) -> int:
    return len(list(scoring_root.glob("judge-reservation-attempt-*.json")))


def _reopen_unsent(scoring_root: Path) -> int:
    """Archive the attempt's evidence and return its unsent stages to pending.

    Returns the archived attempt number. Stages that may have reached the
    provider keep their recorded outcome, so completion never resends them.
    The reservation moves first: were the process to stop midway, the next run
    proceeds as a plain attempt whose refused stages completion leaves alone.
    """
    number = _prior_attempts(scoring_root) + 1
    completion_root = scoring_root / COMPLETION_DIR
    state_path = completion_root / "completion-state.json"
    archived = scoring_root / f"judge-reservation-attempt-{number:03d}.json"
    if archived.exists() or archived.is_symlink():
        raise JudgeInputError("judge attempt archive already exists")
    os.rename(scoring_root / RESERVATION_FILE, archived)
    _write_new(
        completion_root / f"completion-state-attempt-{number:03d}.json",
        state_path.read_bytes(),
    )
    state = _state(completion_root)
    assert state is not None
    for stage in state["stages"]:
        if stage.get("error_type") == _UNSENT_ERROR_TYPE and _stage_resendable(
            completion_root, stage
        ):
            stage.update(judge_status="pending", transport_reserved=False)
            stage.pop("error_type", None)
            stage.pop("error_reason", None)
    report_completion._write_state(state_path, state)
    return number


def _record_refusals(
    completion_root: Path, refused: Sequence[Mapping[str, str]]
) -> None:
    """Keep each cap refusal's reason, with its figures, on the stage record."""
    state = _state(completion_root)
    if state is None:
        return
    reasons = {item["stage_id"]: item["reason"] for item in refused}
    for stage in state["stages"]:
        reason = reasons.get(str(stage.get("stage_id")))
        if reason is not None and stage.get("error_type") == _UNSENT_ERROR_TYPE:
            stage["error_reason"] = reason
    report_completion._write_state(completion_root / "completion-state.json", state)


def run_judge(
    output: Path,
    scoring_root: Path,
    request: JudgeRequest,
    *,
    auth_file: Path | None = None,
    transport_factory: Callable[[Mapping[str, Any]], report_completion.JudgeTransport]
    | None = None,
    commit: Callable[[], None] = lambda: None,
    repository: Path | None = None,
    collector: Any = None,
) -> dict[str, Any]:
    """Send each prepared stage through the capped live judge transport.

    A durable reservation precedes every send, so a stage is sent at most once.
    An existing reservation refuses a new attempt unless ``_unsent_refusal``
    finds a stage provably never sent; the prior reservation and completion
    state are then kept as ``*-attempt-NNN.json`` evidence.

    Judged stages of a task with a frozen requirement list then get their
    requirement-fit votes, each reserved and sent at most once under the same
    cap. A run whose stages are all judged but whose votes are incomplete (an
    earlier run, or votes the cap refused) collects only the missing votes.
    """
    reservation = scoring_root / RESERVATION_FILE
    completion_root = scoring_root / COMPLETION_DIR
    retry = reservation.exists() or reservation.is_symlink()
    fit_only = False
    if retry:
        refusal = _unsent_refusal(scoring_root)
        if refusal is not None:
            try:
                fit_only = _fit_pending(completion_root, repository)
            except _EXPECTED + (requirement_fit.RequirementFitError,):
                fit_only = False
            if not fit_only:
                return _error(
                    scoring_root,
                    request,
                    f"judge already reserved for this run; never resent ({refusal})",
                )
    elif _state(completion_root) is None:
        prepared = prepare_judge(
            output, scoring_root, request, repository=repository, collector=collector
        )
        if prepared["judge_status"] in {"error", "skipped"}:
            return prepared
    try:
        recipe_path = scoring_root / INPUT_DIR / "judge-recipe.json"
        recipe = json.loads(recipe_path.read_text(encoding="utf-8"))
        if recipe.get("judge") != {"model": request.model, "effort": request.effort}:
            raise JudgeInputError("prepared judge recipe differs from the request")
        settings = report_judge_transport.JudgeSettings.from_mapping(recipe["judge"])
        prices = load_price_table(request.model, repository)
        transport: report_completion.JudgeTransport
        if transport_factory is None:
            if auth_file is None:
                raise JudgeInputError("no judge credential is available")
            transport = report_completion.live_judge_transport(recipe, auth_file)
        else:
            transport = transport_factory(recipe)
        guarded = CappedTransport(
            transport,
            cap=request.cap,
            spent=lambda: retained_judge_usd(completion_root),
            estimate=lambda packet: worst_case_stage_usd(packet, settings, prices),
            commit=commit,
        )
        broker = getattr(transport, "broker", None)
        fit = (
            _fit_runner(
                completion_root, request, settings, prices, broker, repository, commit
            )
            if broker is not None
            else None
        )
        if fit_only and fit is None:
            raise JudgeInputError("no reviewer is available for requirement fit")
        attempt = 0
        if not fit_only:
            attempt = (
                _reopen_unsent(scoring_root) if retry else _prior_attempts(scoring_root)
            ) + 1
            _write_json_new(
                reservation,
                {
                    "schema_version": RESERVATION_SCHEMA,
                    **request.as_dict(),
                    "attempt": attempt,
                    "recipe_digest": digest(recipe_path.read_bytes()),
                    "reserved_at": datetime.now(UTC).isoformat(),
                },
            )
            commit()
    except _EXPECTED as error:
        return _error(scoring_root, request, _failure(error))
    extra: dict[str, Any] = {}
    try:
        result = _complete(
            scoring_root,
            output,
            transport=guarded,
            repository=repository,
            collector=collector,
            grade=False,
            fit=fit,
        )
        if guarded.refused:
            extra = {
                "cap_refusals": guarded.refused,
                "reason": "; ".join(item["reason"] for item in guarded.refused)[:300],
            }
            _record_refusals(completion_root, guarded.refused)
    except _EXPECTED as error:
        refusals = {"cap_refusals": guarded.refused} if guarded.refused else {}
        return _error(scoring_root, request, _failure(error), **refusals)
    finally:
        commit()
    if attempt > 1:
        extra["judge_attempt"] = attempt
    return _summary(scoring_root, request, judge_status=result["judge_status"], **extra)


def register_fetched(scoring_root: Path, registry: Path) -> dict[str, Any]:
    """Register a fetched run's completed (and judged) report in a local registry."""
    completion_root = scoring_root / COMPLETION_DIR
    state = _state(completion_root)
    if state is None or not state.get("enriched_dir"):
        raise JudgeInputError("the fetched run has no completed report")
    enriched = completion_root / state["enriched_dir"]
    register_report(
        enriched / "input.json",
        enriched / "report.html",
        registry,
        judge_samples_root=scoring_root,
    )
    return {
        "report_id": state.get("report_id"),
        "report_path": str(enriched / "report.html"),
        "status": "registered",
    }


__all__ = [
    "COMPLETION_DIR",
    "INPUT_DIR",
    "RESERVATION_FILE",
    "CappedTransport",
    "JudgeCapReached",
    "JudgeInputError",
    "JudgeRequest",
    "PriceTable",
    "build_judge_inputs",
    "load_price_table",
    "prepare_judge",
    "register_fetched",
    "retained_judge_usd",
    "run_judge",
    "worst_case_stage_usd",
]
