from __future__ import annotations

import argparse
import functools
import importlib
import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from codequalitybench.harnesses import (
    CLAUDE_CODE,
    harness_selection,
    harness_treatment,
    instruction_delivery,
)
from codequalitybench.instruction_sets import (
    INSTRUCTION_SET_ROOT,
    InstructionSet,
    InstructionSetError,
    load_instruction_set,
    treatment_pairs,
)
from codequalitybench.profiles import (
    LIMIT_SOURCE_DEFAULT,
    LIMIT_SOURCE_OVERRIDE,
    PROFILE_EFFORTS,
    REPOSITORY_COST_CEILING_USD,
    REPOSITORY_OVERRIDABLE_LIMITS,
    Profile,
    ProfileError,
    bind_future_repository_budget,
    check_model_reasoning_effort,
    limit_override_marker,
    repository_limit_overrides,
    resolve_profile,
)
from codequalitybench.provider_routes import (
    CredentialError,
    provider_routes,
    route_credential_file,
)
from codequalitybench.repository_task_authoring import (
    TaskAuthoringError,
    add_task_parser,
    run_task_command,
)
from codequalitybench.repository_task_drafts import (
    BABEL_TASK_ID,
    DRAFT_TASKS,
    LIFECYCLE_DRAFTS,
    STATIC_NO_NETWORK_TASK_IDS,
    lifecycle_stages,
)
from codequalitybench.repository_tasks import REPOSITORY_TASKS
from codequalitybench.task_identity import (
    PUBLIC_MICROTASK_IDS,
    PUBLIC_TASK_IDS,
    canonical_task_slug,
)

POLICY_VERSION = "bounded-cli-v1"
PROVIDER = "openai-codex"
AUTHENTICATION = "chatgpt-oauth"
# Each explicitly selectable provider has exactly one authentication route.
PROVIDER_ROUTES = provider_routes()
MODEL_EXAMPLES = (
    "gpt-6.2-astra",
    "gpt-6-astra",
    "gpt-6-luna",
    "gpt-6-sol",
    "gpt-6.1-sol",
    "gpt-5.6-luna",
    "gpt-5.6-terra",
    "gpt-5.6-sol",
)
# Vendor ids the repository tasks bind on ``--provider openrouter`` only. The
# DeepSeek 1017 snapshot is the default; the Sep build stays selectable so
# retained runs keep a comparable rerun target.
OPENROUTER_MODEL_EXAMPLES = (
    "deepseek/deepseek-v4.1-flash-1017",
    "deepseek/deepseek-v4.1-flash",
    "z-ai/glm-5.3-flash",
)
# Bare ids the repository tasks bind on ``--provider opencode-go`` only.
OPENCODE_GO_MODEL_EXAMPLES = ("glm-5.3-flash", "glm-5.3")
# The Claude Code route (lifecycle tasks, ``--stages all``) the published
# studies ran on.
CLAUDE_CODE_MODEL_EXAMPLES = ("claude-opus-5-5",)
TASK_LIBRARY_URL = "https://codequalitybench.pages.dev/tasks"
_TASK_PACKAGE_DIRECTORIES = ("repository-tasks", "repository-task-drafts", "tasks")
# Micro entries come only from the explicit public execution registry. Their
# immutable private-pilot packages still declare ``non_executable: true``; that
# flag means the package grants no authority, not that ``cqb run`` rejects them.
_DRAFT_TASK_IDS = frozenset(str(task["id"]) for task in DRAFT_TASKS)
# Lifecycle drafts runnable with ``--stages all``. TinyDB v2 keeps its historical
# initial-only draft entry; v3 supersedes it for lifecycle runs.
LIFECYCLE_TASK_IDS = frozenset(LIFECYCLE_DRAFTS) - _DRAFT_TASK_IDS
LIFECYCLE_TASKS: tuple[dict[str, Any], ...] = tuple(
    {
        "id": task_id,
        "name": str(entry["draft_id"]),
        "stage": "+".join(lifecycle_stages(task_id)),
        "stages": list(lifecycle_stages(task_id)),
        "experimental": True,
        "graded": True,
        "benchmark_kind": "repository-lifecycle-draft",
        "difficulty": str(entry["difficulty"]),
    }
    for task_id, entry in LIFECYCLE_DRAFTS.items()
    if task_id in LIFECYCLE_TASK_IDS
)
TASKS: tuple[dict[str, Any], ...] = (
    REPOSITORY_TASKS
    + DRAFT_TASKS
    + LIFECYCLE_TASKS
    + tuple(
        {
            "id": task_id,
            "name": task_id.split("-", 2)[2],
            "stage": "initial",
            "experimental": True,
            "graded": False,
            "benchmark_kind": "proof-of-concept-microbenchmark",
            "difficulty": "simple",
            "execution_admission": "public-cli-registry",
            "package_non_executable": "historical-private-pilot-package-flag",
        }
        for task_id in PUBLIC_MICROTASK_IDS
    )
)
_TASK_IDS = PUBLIC_TASK_IDS
if frozenset(task["id"] for task in TASKS) != _TASK_IDS:
    raise RuntimeError("public CLI task catalog identity drift")
_REPOSITORY_TASK_DIFFICULTIES = {
    **{str(task["id"]): str(task["difficulty"]) for task in REPOSITORY_TASKS},
    **{str(task["id"]): str(task["difficulty"]) for task in DRAFT_TASKS},
    **{str(task["id"]): str(task["difficulty"]) for task in LIFECYCLE_TASKS},
}
_LIMIT_FLAG_FIELDS = (
    "wall_seconds",
    "provider_requests",
    "total_reported_tokens",
    "output_plus_reasoning_tokens",
    "max_output_tokens_per_request",
)
# Mirrors public_operator._MODEL_SYNTAX: one optional vendor segment for
# OpenRouter's non-OpenAI catalog ids such as ``z-ai/glm-5.3-flash``.
_SAFE_MODEL = re.compile(
    r"^(?=.{1,128}$)[A-Za-z0-9][A-Za-z0-9._:-]*(?:/[A-Za-z0-9][A-Za-z0-9._:-]*)?$"
)


class CLIError(ValueError):
    """Raised for a pre-effect public CLI error."""


def _format_argument(argument: argparse.Namespace) -> str:
    if argument.json:
        return "json"
    return argument.format


def _add_format_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--json", action="store_true", help="format output as JSON")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cqb",
        allow_abbrev=False,
        description=(
            "CodeQualityBench public discovery, offline validation, and explicit "
            "bounded local execution. Preview is side-effect free."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    models = subparsers.add_parser(
        "models", help="list documented example model IDs offline", allow_abbrev=False
    )
    _add_format_arguments(models)

    profiles = subparsers.add_parser(
        "profiles",
        help="show builtin bounded profiles or inspect a JSON profile",
        allow_abbrev=False,
    )
    profiles.add_argument("name", nargs="?", help="builtin name or JSON profile path")
    _add_format_arguments(profiles)

    tasks = subparsers.add_parser(
        "tasks",
        help="list core repository tasks offline, or explicitly include microbenchmarks",
        allow_abbrev=False,
    )
    tasks.add_argument(
        "--collection",
        choices=("core", "micro", "all"),
        default="core",
        help="core repository tasks (default), optional microbenchmarks, or both",
    )
    tasks.add_argument(
        "--difficulty",
        choices=("simple", "medium", "upper-medium", "hard"),
        help="filter by design difficulty, not empirical calibration",
    )
    _add_format_arguments(tasks)

    doctor = subparsers.add_parser(
        "doctor",
        help="perform passive local tool and path presence checks",
        allow_abbrev=False,
    )
    doctor.add_argument(
        "--backend",
        choices=("local", "modal"),
        default="local",
        help="task sandbox backend to check, default: local",
    )
    _add_format_arguments(doctor)

    validate = subparsers.add_parser(
        "validate",
        help="validate static repository artifacts offline",
        allow_abbrev=False,
    )
    validate.add_argument(
        "path",
        nargs="?",
        default=".",
        metavar="PATH",
        help="trusted local repository, observability artifact, or report path",
    )
    _add_format_arguments(validate)

    run = subparsers.add_parser(
        "run",
        help="preview a bounded request or explicitly execute one local run",
        allow_abbrev=False,
    )
    run.add_argument(
        "--model",
        required=True,
        help=(
            "exact model identifier: bare for OpenAI models on every route, "
            "vendor/model for OpenRouter non-OpenAI models"
        ),
    )
    run.add_argument(
        "--profile", required=True, help="builtin profile name or credential-free JSON"
    )
    run.add_argument("--task", required=True, choices=sorted(_TASK_IDS))
    run.add_argument(
        "--stages",
        choices=("initial", "all"),
        default="initial",
        help=(
            "initial (default) runs one initial stage; all runs every stage of a "
            "lifecycle draft: stage 1, retention and grading, then a fresh session "
            "per later stage on the previous retained source with that stage's "
            "sealed prompt disclosed"
        ),
    )
    run.add_argument(
        "--provider",
        default=PROVIDER,
        choices=sorted(PROVIDER_ROUTES),
        help=(
            f"provider route, default: {PROVIDER}; openrouter, openai and "
            "anthropic are API-billed; opencode-go spends an OpenCode Go "
            "subscription allowance; claude-code runs the Claude Code program "
            "(`claude -p`) on a Claude subscription, lifecycle tasks only"
        ),
    )
    run.add_argument(
        "--effort",
        choices=PROFILE_EFFORTS,
        help="override the profile reasoning effort",
    )
    run.add_argument(
        "--instruction-set",
        metavar="NAME",
        help=(
            f"place {INSTRUCTION_SET_ROOT}/NAME.md before the task prompt of "
            "every stage, or install it as CLAUDE.md with --provider claude-code "
            "(lifecycle tasks only); recorded as the run treatment"
        ),
    )
    run.add_argument(
        "--repository",
        default=".",
        metavar="PATH",
        help="local repository path, default: current directory",
    )
    run.add_argument(
        "--output",
        metavar="ABS",
        help="new absolute output directory, required with --execute",
    )
    run.add_argument(
        "--auth-file",
        metavar="ABS",
        help=(
            "absolute credential file; required with --execute for openai-codex. "
            "For openrouter, openai, anthropic, opencode-go and claude-code: a "
            "0600 JSON object holding openrouter_api_key, openai_api_key, "
            "anthropic_api_key, opencode_api_key or claude_code_oauth_token "
            "(from `claude setup-token`); when omitted, the key is read from "
            "OPENROUTER_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, "
            "OPENCODE_API_KEY or CLAUDE_CODE_OAUTH_TOKEN"
        ),
    )
    run.add_argument(
        "--backend",
        choices=("local", "modal"),
        default="local",
        help=(
            "task sandbox backend, default: local Docker; modal runs the "
            "no-network task sandbox on Modal (static repository tasks only)"
        ),
    )
    run.add_argument(
        "--controller",
        choices=("local", "modal"),
        default="local",
        help=(
            "where the agent loop and broker run, default: local; modal runs the "
            "bounded run in a Modal Function and grades on this host after "
            "`cqb cloud fetch`, or on Modal with --score (requires --backend "
            "modal and a pushed `cqb cloud auth push` credential)"
        ),
    )
    run.add_argument(
        "--detach",
        action="store_true",
        help=(
            "with --controller modal: return after spawning, printing the cloud "
            "run id and its status/fetch/report commands"
        ),
    )
    run.add_argument(
        "--execute",
        action="store_true",
        help="explicitly approve and dispatch this one bounded run",
    )
    run.add_argument(
        "--no-grade",
        action="store_true",
        help="skip automatic retained-source grading after an executed run",
    )
    run.add_argument(
        "--evaluator-assets",
        metavar="ABS",
        help=(
            "absolute private evaluator-assets descriptor; required to grade "
            f"{BABEL_TASK_ID}, rejected for other tasks"
        ),
    )
    _add_scoring_arguments(run, default=None)
    for field in _LIMIT_FLAG_FIELDS:
        run.add_argument(
            f"--{field.replace('_', '-')}",
            type=int,
            metavar="N",
            help=f"override profile {field}",
        )
    run.add_argument(
        "--api-equivalent-usd",
        metavar="DECIMAL",
        help=(
            "override profile api_equivalent_usd, the per-stage API-equivalent "
            "cost cap; repository tasks allow at most "
            f"{REPOSITORY_COST_CEILING_USD} and mark it as an operator override"
        ),
    )
    _add_format_arguments(run)
    report = subparsers.add_parser(
        "report",
        help="publish a retained public run offline into a local report browser",
        allow_abbrev=False,
    )
    report.add_argument(
        "run_dir", metavar="RUN_DIR", help="absolute retained run output directory"
    )
    report.add_argument(
        "--registry",
        metavar="ABS",
        help="override the browser's default private registry",
    )
    _add_format_arguments(report)
    pairs = subparsers.add_parser(
        "pairs",
        help=(
            "list retained lifecycle runs that differ only in instruction set "
            "or harness (offline, read-only)"
        ),
        allow_abbrev=False,
    )
    pairs.add_argument(
        "run_dirs",
        metavar="RUN_DIR",
        nargs="+",
        help="retained lifecycle run output directory",
    )
    _add_format_arguments(pairs)
    compare = subparsers.add_parser(
        "compare",
        help=(
            "compare repeated retained lifecycle runs per arm; withholds a "
            "verdict below three scored runs per arm (offline, read-only)"
        ),
        allow_abbrev=False,
    )
    compare.add_argument(
        "run_dirs",
        metavar="RUN_DIR",
        nargs="+",
        help="retained lifecycle run output directory",
    )
    _add_format_arguments(compare)
    cloud = subparsers.add_parser(
        "cloud",
        help="manage --controller modal runs: credential push, status, logs, fetch, grade",
        allow_abbrev=False,
    )
    cloud_commands = cloud.add_subparsers(dest="cloud_command", required=True)
    auth = cloud_commands.add_parser(
        "auth", help="manage the Modal Secret the cloud broker reads"
    )
    auth_commands = auth.add_subparsers(dest="auth_command", required=True)
    push = auth_commands.add_parser(
        "push",
        help=(
            "create or replace the broker credential Secret from a local file; "
            "prints only a fingerprint and length"
        ),
        allow_abbrev=False,
    )
    push.add_argument("--auth-file", required=True, metavar="ABS")
    push.add_argument(
        "--provider",
        default=PROVIDER,
        choices=sorted(PROVIDER_ROUTES),
        help=f"provider route the credential serves, default: {PROVIDER}",
    )
    _add_format_arguments(push)
    status = cloud_commands.add_parser(
        "status", help="show one cloud run, or list all", allow_abbrev=False
    )
    status.add_argument("run_id", nargs="?", metavar="RUN_ID")
    status.add_argument(
        "--watch",
        action="store_true",
        help="with RUN_ID: print state and progress changes until the run ends",
    )
    _add_format_arguments(status)
    logs = cloud_commands.add_parser(
        "logs",
        help="print the Modal controller logs of one cloud run",
        allow_abbrev=False,
    )
    logs.add_argument("run_id", metavar="RUN_ID")
    logs.add_argument(
        "--follow", "-f", action="store_true", help="stream until the run stops"
    )
    cancel = cloud_commands.add_parser(
        "cancel",
        help="stop a cloud run: its controller call and its task sandboxes",
        allow_abbrev=False,
    )
    cancel.add_argument("run_id", metavar="RUN_ID")
    _add_format_arguments(cancel)
    fetch = cloud_commands.add_parser(
        "fetch",
        help="download a finished cloud run to its bound output path and verify it",
        allow_abbrev=False,
    )
    fetch.add_argument("run_id", metavar="RUN_ID")
    fetch.add_argument("--output", required=True, metavar="ABS")
    fetch.add_argument(
        "--repository",
        default=".",
        metavar="PATH",
        help="repository whose grader grades the fetched stages, default: .",
    )
    _add_fetched_evaluator_assets(fetch)
    fetch.add_argument(
        "--registry",
        metavar="ABS",
        help="report registry for a Modal-judged report, default: the browser's",
    )
    _add_format_arguments(fetch)
    grade = cloud_commands.add_parser(
        "grade",
        help=(
            "grade an already fetched cloud run again on this host, replacing "
            "its correctness records"
        ),
        allow_abbrev=False,
    )
    grade.add_argument("--output", required=True, metavar="ABS")
    grade.add_argument(
        "--repository",
        default=".",
        metavar="PATH",
        help="repository whose grader grades the fetched stages, default: .",
    )
    _add_fetched_evaluator_assets(grade)
    _add_format_arguments(grade)
    judge = cloud_commands.add_parser(
        "judge",
        help=(
            "judge an already fetched, graded cloud run on this host without "
            "Modal, keeping the judge state in its scoring directory"
        ),
        allow_abbrev=False,
    )
    judge.add_argument("--output", required=True, metavar="ABS")
    judge.add_argument(
        "--auth-file",
        required=True,
        metavar="ABS",
        help="judge provider login file, outside --repository",
    )
    judge.add_argument(
        "--repository",
        default=".",
        metavar="PATH",
        help="repository whose task packages and price table apply, default: .",
    )
    _add_judge_arguments(judge)
    judge.add_argument(
        "--rescore",
        action="store_true",
        help=(
            "move the current judge state to scoring/attempts/NNN (never "
            "deleted) and judge afresh under a fresh --judge-usd-cap"
        ),
    )
    judge.add_argument(
        "--registry",
        metavar="ABS",
        help="report registry for the judged report, default: the browser's",
    )
    _add_format_arguments(judge)
    score = cloud_commands.add_parser(
        "score",
        help=(
            "grade (and optionally judge) a finished cloud run on Modal; fetch "
            "it afterwards into a new --output"
        ),
        allow_abbrev=False,
    )
    score.add_argument("run_id", metavar="RUN_ID")
    score.add_argument(
        "--repository",
        default=".",
        metavar="PATH",
        help="clean checkout whose revision the scoring Functions run, default: .",
    )
    _add_scoring_arguments(score, default="deterministic")
    score.add_argument(
        "--rescore",
        action="store_true",
        help=(
            "archive the retained scoring state on the Volume as "
            "scoring-attempt-NNN (never deleted) and rerun the report completion "
            "and judge with this revision under a fresh --judge-usd-cap; needs "
            "--score deterministic,judge"
        ),
    )
    _add_format_arguments(score)
    add_task_parser(subparsers, _add_format_arguments)
    return parser


def _add_scoring_arguments(
    parser: argparse.ArgumentParser, *, default: str | None
) -> None:
    from codequalitybench.pilot.cloud_controller import (
        SCORE_CHOICES,
    )

    parser.add_argument(
        "--score",
        choices=SCORE_CHOICES,
        default=default,
        help=(
            (
                f"default: {default}. "
                if default
                else "default with --controller modal: deterministic (none with "
                "--no-grade or --evaluator-assets); otherwise none. "
            )
            + "deterministic grades on a "
            "network-blocked Modal Function before the run is retained; "
            "deterministic,judge also runs the report-completion judge on Modal; "
            "none leaves grading to `cqb cloud fetch`"
        ),
    )
    _add_judge_arguments(parser)


def _add_judge_arguments(parser: argparse.ArgumentParser) -> None:
    from codequalitybench.pilot.cloud_controller import (
        DEFAULT_JUDGE_EFFORT,
        DEFAULT_JUDGE_MODEL,
        DEFAULT_JUDGE_USD_CAP,
    )

    parser.add_argument(
        "--judge-model",
        metavar="MODEL",
        help=f"judge model, default when judging: {DEFAULT_JUDGE_MODEL}",
    )
    parser.add_argument(
        "--judge-effort",
        choices=PROFILE_EFFORTS,
        help=f"judge reasoning effort, default: {DEFAULT_JUDGE_EFFORT}",
    )
    parser.add_argument(
        "--judge-usd-cap",
        metavar="DECIMAL",
        help="API-equivalent USD cap for all judge requests of the run, checked "
        "against each request's worst case before it is sent; "
        f"default: {DEFAULT_JUDGE_USD_CAP}",
    )


def _scoring_plan(arguments: argparse.Namespace) -> Any:
    """Resolve and validate --score/--judge-* into a cloud ScoringPlan."""
    from codequalitybench.pilot.cloud_controller import (
        DEFAULT_JUDGE_EFFORT,
        DEFAULT_JUDGE_MODEL,
        DEFAULT_JUDGE_USD_CAP,
        CloudControllerError,
        ScoringPlan,
    )

    score = arguments.score
    if score is None:
        # Prefer Modal grading for Modal controller runs; --no-grade and private
        # evaluator assets keep the local `cqb cloud fetch` path.
        score = (
            "deterministic"
            if getattr(arguments, "controller", None) == "modal"
            and not getattr(arguments, "no_grade", False)
            and getattr(arguments, "evaluator_assets", None) is None
            else "none"
        )
    judging = score == "deterministic,judge"
    try:
        return ScoringPlan(
            score=score,
            judge_model=(arguments.judge_model or DEFAULT_JUDGE_MODEL)
            if judging
            else arguments.judge_model,
            judge_effort=(arguments.judge_effort or DEFAULT_JUDGE_EFFORT)
            if judging
            else arguments.judge_effort,
            judge_usd_cap=(arguments.judge_usd_cap or DEFAULT_JUDGE_USD_CAP)
            if judging
            else arguments.judge_usd_cap,
        )
    except CloudControllerError as exc:
        raise CLIError(str(exc)) from exc


def _add_fetched_evaluator_assets(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--evaluator-assets",
        metavar="ABS",
        help=(
            "absolute private evaluator-assets descriptor; required to grade "
            f"{BABEL_TASK_ID}"
        ),
    )


def _load_execute_request() -> Callable[..., Mapping[str, Any]]:
    """Import the optional runtime only after execute prerequisites are complete."""
    module = importlib.import_module("codequalitybench.pilot.public_operator")
    function = getattr(module, "execute_request", None)
    if not callable(function):
        raise ModuleNotFoundError(
            "codequalitybench.pilot.public_operator.execute_request"
        )
    return function


def _load_grader() -> tuple[Callable[..., Mapping[str, Any]], frozenset[str]]:
    """Import the existing retained-source grader only after an executed run."""
    module = importlib.import_module("codequalitybench.pilot.repository_grading")
    return module.grade_submission, frozenset(module._GRADING_TASK_IDS)


def _evaluator_assets(arguments: argparse.Namespace) -> Path | None:
    if arguments.evaluator_assets is None:
        return None
    if arguments.no_grade:
        raise CLIError("--evaluator-assets cannot be combined with --no-grade")
    if arguments.task != BABEL_TASK_ID:
        raise CLIError(f"--evaluator-assets is only supported for {BABEL_TASK_ID}")
    path = Path(arguments.evaluator_assets).expanduser()
    if not path.is_absolute():
        raise CLIError("--evaluator-assets must be an absolute path")
    return path


def _checked_evaluator_assets(value: str | Path | None) -> Path | None:
    """Validate an evaluator-assets descriptor before anything executes."""
    from codequalitybench.pilot.babel_evaluator import validate_evaluator_assets

    if value is None:
        return None
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise CLIError("--evaluator-assets must be an absolute path")
    try:
        validate_evaluator_assets(path)
    except (OSError, TypeError, ValueError) as exc:
        detail = str(exc).splitlines()[0][:240] or type(exc).__name__
        raise CLIError(f"--evaluator-assets rejected: {detail}") from exc
    return path


def _emit(value: object, output_format: str, text: str | None = None) -> None:
    if output_format == "json":
        print(json.dumps(value, indent=2, sort_keys=True))
    elif text is not None:
        print(text)
    else:
        print(value)


def _model(value: str, provider: str) -> str:
    if not _SAFE_MODEL.fullmatch(value):
        raise CLIError(
            "--model must be an exact syntactically safe identifier without "
            "whitespace or more than one path separator"
        )
    if "/" in value and (provider != "openrouter" or value.startswith("openai/")):
        raise CLIError(
            "--model vendor/model ids are OpenRouter non-OpenAI catalog ids; "
            "OpenAI models use the bare id"
        )
    return value


def _profile_for_run(arguments: argparse.Namespace) -> tuple[Profile, tuple[str, ...]]:
    """Resolve the run profile and the repository envelope fields it overrides."""
    try:
        profile = resolve_profile(arguments.profile)
    except ProfileError as exc:
        raise CLIError(str(exc)) from exc
    if arguments.effort is not None:
        profile = Profile(arguments.effort, dict(profile.limits))
    try:
        check_model_reasoning_effort(arguments.model, profile.reasoning_effort)
    except ProfileError as exc:
        raise CLIError(str(exc)) from exc
    envelope_overrides = {
        field: getattr(arguments, field)
        for field in REPOSITORY_OVERRIDABLE_LIMITS
        if getattr(arguments, field) is not None
    }
    difficulty = _REPOSITORY_TASK_DIFFICULTIES.get(arguments.task)
    if difficulty is not None and arguments.model == "gpt-6.3-astra":
        if arguments.provider != PROVIDER or profile.reasoning_effort != "medium":
            raise CLIError("Astra 6.3 repository preview requires openai-codex medium")
        if arguments.execute:
            raise CLIError("Astra 6.3 repository support is preview-only")
    # Repository tasks bind the envelope first; explicit flags then override it.
    overrides: dict[str, object] = (
        {} if difficulty is not None else dict(envelope_overrides)
    )
    if arguments.api_equivalent_usd is not None:
        overrides["api_equivalent_usd"] = arguments.api_equivalent_usd
    if overrides:
        document = profile.to_dict()
        document["limits"] = {**profile.limits, **overrides}
        try:
            from codequalitybench.profiles import _validate_profile_document

            profile = _validate_profile_document(document)
        except ProfileError as exc:
            raise CLIError(str(exc)) from exc
    if difficulty is None:
        return profile, ()
    try:
        profile = bind_future_repository_budget(
            profile,
            difficulty=difficulty,
            model=arguments.model,
            overrides=envelope_overrides,
        )
        overridden = repository_limit_overrides(
            profile.limits, difficulty=difficulty, model=arguments.model
        )
    except ProfileError as exc:
        if not envelope_overrides and arguments.api_equivalent_usd is None:
            raise CLIError(str(exc)) from exc
        raise CLIError(f"repository limit override rejected: {exc}") from exc
    return profile, overridden


def _repository(arguments: argparse.Namespace) -> Path:
    return Path(arguments.repository).expanduser().absolute()


def _instruction_set(arguments: argparse.Namespace) -> InstructionSet | None:
    """Load the named instruction set from the run's repository, if any."""
    if arguments.instruction_set is None:
        return None
    if arguments.task not in LIFECYCLE_TASK_IDS:
        raise CLIError(
            "--instruction-set requires a multi-stage lifecycle draft: "
            + ", ".join(sorted(LIFECYCLE_TASK_IDS))
        )
    try:
        return load_instruction_set(_repository(arguments), arguments.instruction_set)
    except InstructionSetError as exc:
        raise CLIError(str(exc)) from exc


def _execution_paths(
    arguments: argparse.Namespace, repository: Path
) -> tuple[Path, Path | None]:
    if not arguments.output:
        raise CLIError("--execute requires --output ABS")
    if repository.is_symlink():
        raise CLIError("--repository must not be a symlink")
    output_arg = Path(arguments.output).expanduser()
    if not output_arg.is_absolute():
        raise CLIError("--output must be an absolute path")
    output = output_arg.absolute()
    if output.is_symlink():
        raise CLIError("--output must not be a symlink")
    repository = repository.resolve()
    output = output.resolve()
    if output.exists():
        raise CLIError("--output must name a new directory that does not exist")
    if not repository.is_dir():
        raise CLIError(f"--repository is not an existing directory: {repository}")
    if output == repository or output.is_relative_to(repository):
        raise CLIError("--output must be outside --repository")
    if not arguments.auth_file:
        # API-key routes may read their host environment variable instead.
        return output, None
    if repository.is_symlink():
        raise CLIError("--repository must not be a symlink")
    return output, _checked_auth_file(arguments.auth_file, repository)


def _checked_auth_file(value: str, repository: Path) -> Path:
    auth_file_arg = Path(value).expanduser()
    if not auth_file_arg.is_absolute():
        raise CLIError("--auth-file must be an absolute path")
    auth_file = auth_file_arg.absolute()
    if auth_file.is_symlink():
        raise CLIError("--auth-file must not be a symlink")
    auth_file = auth_file.resolve()
    if auth_file == repository or auth_file.is_relative_to(repository):
        raise CLIError("--auth-file must be outside --repository")
    if not auth_file.is_file():
        raise CLIError(f"--auth-file is not an existing file: {auth_file}")
    return auth_file


def _check_claude_code_scope(arguments: argparse.Namespace) -> None:
    """The claude-code route runs offline lifecycle tasks only."""
    from codequalitybench.pilot.public_operator import CLAUDE_CODE_TASK_IDS

    if arguments.task not in CLAUDE_CODE_TASK_IDS:
        raise CLIError("--provider claude-code runs lifecycle tasks only")


def _harness_text(harness: Mapping[str, Any]) -> str:
    version = harness["version"] or "resolved at execution"
    return f"\nharness={harness['id']} version={version} reason={harness['reason']}"


def _treatment_text(treatment: Mapping[str, Any]) -> str:
    text = ""
    if isinstance(treatment.get("harness"), Mapping):
        text += (
            "\nNote: the harness is a treatment; compare this run only with runs "
            "of the same harness, or as a harness pair with every other control "
            "shared."
        )
    instruction_set = treatment.get("instruction_set")
    if isinstance(instruction_set, Mapping):
        placement = (
            "installed as the agent's CLAUDE.md"
            if instruction_set["delivery"] == "claude-md"
            else "placed before the task prompt of every stage"
        )
        text += (
            f"\ninstruction_set={instruction_set['id']} "
            f"digest={instruction_set['digest']} "
            f"delivery={instruction_set['delivery']}\n"
            f"Note: the instruction set is {placement}; compare this run only "
            "with runs that share every other control."
        )
    return text


def _run_config(
    arguments: argparse.Namespace, profile: Profile, overridden: tuple[str, ...]
) -> dict[str, Any]:
    config: dict[str, Any] = {
        "mode": "preview",
        "policy_version": POLICY_VERSION,
        "task_id": arguments.task,
        "task_slug": canonical_task_slug(arguments.task, boundary="cli"),
        "model": _model(arguments.model, arguments.provider),
        "provider": arguments.provider,
        "authentication": PROVIDER_ROUTES[arguments.provider],
        "reasoning_effort": profile.reasoning_effort,
        "limits": dict(profile.limits),
        "repository": str(_repository(arguments)),
        "availability_checked": False,
        "stages": arguments.stages,
    }
    if arguments.task in _REPOSITORY_TASK_DIFFICULTIES:
        config["limit_source"] = (
            LIMIT_SOURCE_OVERRIDE if overridden else LIMIT_SOURCE_DEFAULT
        )
        if overridden:
            config["limit_overrides"] = list(overridden)
    instruction_set = _instruction_set(arguments)
    harness = harness_selection(arguments.provider, None)
    config["harness"] = harness
    if harness["id"] == CLAUDE_CODE:
        _check_claude_code_scope(arguments)
    treatment = harness_treatment(harness)
    if instruction_set is not None:
        treatment.update(instruction_set.treatment(instruction_delivery(harness["id"])))
    if treatment:
        config["treatment"] = treatment
    if arguments.backend == "modal":
        from codequalitybench.pilot.modal_prerequisites import modal_prerequisites

        config["backend"] = "modal"
        config["modal"] = modal_prerequisites()
    if arguments.stages == "all":
        from codequalitybench.pilot.public_lifecycle import stage_plan

        config["lifecycle"] = stage_plan(arguments.task, profile.limits)
        if overridden:
            for stage in config["lifecycle"]["stages"]:
                stage["limit_source"] = LIMIT_SOURCE_OVERRIDE
    scoring = _scoring_plan(arguments)
    if arguments.controller != "modal" and scoring.score != "none":
        raise CLIError("--score runs on Modal and requires --controller modal")
    if scoring.grading and arguments.no_grade:
        raise CLIError("--score cannot be combined with --no-grade")
    if scoring.grading and arguments.evaluator_assets is not None:
        raise CLIError(
            "--score grades on Modal, where private evaluator assets are never "
            "shipped; use --score none and grade on fetch"
        )
    if arguments.controller == "modal":
        from codequalitybench.pilot.cloud_controller import (
            CloudControllerError,
            placement,
        )

        config["controller"] = "modal"
        try:
            config["cloud_controller"] = placement(
                config, detach=arguments.detach, scoring=scoring
            )
        except CloudControllerError as exc:
            raise CLIError(str(exc)) from exc
    return config


def _execution_exit_code(result: object) -> int:
    if not isinstance(result, Mapping):
        return 1
    outcome = result.get("outcome")
    if outcome not in {"completed", "completed-experimental-ungraded"}:
        return 1
    return 0 if result.get("cleanup_status") == "verified" else 1


def _run(arguments: argparse.Namespace) -> int:
    if arguments.task not in _TASK_IDS:
        raise CLIError(f"unsupported task: {arguments.task}")
    if not _has_task_packages(_repository(arguments)):
        print(
            f"cqb: warning: no task packages under {_repository(arguments)}: the "
            "public copy ships the runner without the benchmark tasks "
            f"(descriptions: {TASK_LIBRARY_URL}), so this task cannot run here; "
            "pass --repository for a checkout that has them",
            file=sys.stderr,
        )
    canonical_task_slug(arguments.task, boundary="cli")
    if arguments.stages == "all" and arguments.task not in LIFECYCLE_TASK_IDS:
        raise CLIError(
            "--stages all requires a multi-stage lifecycle draft: "
            + ", ".join(sorted(LIFECYCLE_TASK_IDS))
        )
    if (
        arguments.backend == "modal"
        and arguments.task not in STATIC_NO_NETWORK_TASK_IDS
    ):
        raise CLIError(
            "--backend modal requires a static no-network task: "
            + ", ".join(sorted(STATIC_NO_NETWORK_TASK_IDS))
        )
    if arguments.controller == "modal":
        if arguments.backend != "modal":
            raise CLIError("--controller modal requires --backend modal")
        if arguments.profile not in PROFILE_EFFORTS:
            raise CLIError(
                "--controller modal requires a builtin --profile name: "
                + ", ".join(PROFILE_EFFORTS)
            )
        if arguments.evaluator_assets is not None and arguments.detach:
            raise CLIError(
                "--evaluator-assets grades after the fetch; with --detach pass it "
                "to `cqb cloud fetch` instead"
            )
        if arguments.auth_file is not None:
            raise CLIError(
                "--controller modal reads the credential from its Modal Secret; "
                "run `cqb cloud auth push --provider P --auth-file ABS` instead of "
                "--auth-file"
            )
    elif arguments.detach:
        raise CLIError("--detach requires --controller modal")
    profile, overridden = _profile_for_run(arguments)
    config = _run_config(arguments, profile, overridden)
    output_format = _format_argument(arguments)
    evaluator_assets = _evaluator_assets(arguments)
    if not arguments.execute:
        _emit(config, output_format, _preview_text(config))
        return 0
    evaluator_assets = _checked_evaluator_assets(evaluator_assets)
    if arguments.controller == "modal":
        return _cloud_run(arguments, config, output_format, evaluator_assets)

    repository = _repository(arguments)
    output, auth_file = _execution_paths(arguments, repository)
    try:
        credential = route_credential_file(arguments.provider, auth_file)
        with credential as broker_auth_file:
            return _execute_run(
                arguments,
                config,
                profile,
                repository,
                output,
                broker_auth_file,
                evaluator_assets,
                output_format,
            )
    except CredentialError as exc:
        raise CLIError(str(exc)) from exc


def _execute_run(
    arguments: argparse.Namespace,
    config: Mapping[str, Any],
    profile: Profile,
    repository: Path,
    output: Path,
    auth_file: Path,
    evaluator_assets: Path | None,
    output_format: str,
) -> int:
    request: dict[str, Any] = {
        "policy_version": POLICY_VERSION,
        "task_id": arguments.task,
        "model": config["model"],
        "provider": config["provider"],
        "authentication": config["authentication"],
        "reasoning_effort": profile.reasoning_effort,
        "limits": dict(profile.limits),
        "approved": True,
        **limit_override_marker(config.get("limit_overrides", ())),
    }
    instruction_set = _instruction_set(arguments)
    if arguments.stages == "all":
        return _run_lifecycle(
            arguments,
            repository,
            request,
            auth_file,
            output,
            output_format,
            instruction_set,
        )
    lifecycle_stage = arguments.task in LIFECYCLE_TASK_IDS
    from codequalitybench.pilot.stage_redo import (
        SINGLE_STAGE_REDO_DIRECTORY,
        attempt_record,
        run_stage_attempts,
    )

    try:
        execute_request = _backend_execute_request(arguments)
        stage_kwargs: dict[str, Any] = {}
        if lifecycle_stage:
            from codequalitybench.pilot.public_operator import LifecycleStageRequest

            stage_kwargs["lifecycle_stage"] = LifecycleStageRequest(
                "initial", instruction_set=instruction_set
            )
        # One infra-only redo runs in a fresh directory inside the output root.
        attempts = run_stage_attempts(
            execute_request,
            (output, output / SINGLE_STAGE_REDO_DIRECTORY),
            repository,
            request,
            auth_file,
            **stage_kwargs,
        )
    except ModuleNotFoundError as exc:
        raise CLIError(
            "optional execution runtime is not installed; install the pilot extra "
            "(for example, `uv sync --extra pilot`) before using --execute"
        ) from exc
    except (OSError, RuntimeError, ValueError) as exc:
        detail = str(exc).splitlines()[0][:240] or type(exc).__name__
        raise CLIError(f"execution rejected: {detail}") from exc
    final_output, result = attempts[-1]
    presented = dict(result) if isinstance(result, Mapping) else result
    if isinstance(presented, dict):
        presented.update(
            _grade_executed_run(
                arguments,
                result,
                final_output,
                repository,
                evaluator_assets,
                stage="initial" if lifecycle_stage else None,
            )
        )
        if command := _report_command(result):
            presented["publish_command"] = command
        if len(attempts) > 1:
            records = [
                attempt_record(
                    index,
                    "." if path == output else path.relative_to(output).as_posix(),
                    attempt,
                    {"provider_requests": _request_count(attempt)},
                )
                for index, (path, attempt) in enumerate(attempts, start=1)
            ]
            presented["stage_attempts"] = len(records)
            presented["infra_reason"] = records[0]["infra_reason"]
            presented["attempts"] = records
            if "publish_command" in presented:
                presented["publish_command"] = f"cqb report {shlex.quote(str(output))}"
    _emit(presented, output_format, _execution_text(presented))
    _sync_evidence(output, repository)
    # Correctness never changes the exit status: it reflects execution only.
    code = _execution_exit_code(result)
    # Every attempt's sandbox cleanup must be verified, including an infra redo.
    if any(attempt.get("cleanup_status") != "verified" for _, attempt in attempts):
        code = 1
    return code


def _request_count(result: Mapping[str, Any]) -> int | None:
    receipt = result.get("terminal_receipt")
    dispatch = receipt.get("dispatch") if isinstance(receipt, Mapping) else None
    count = dispatch.get("request_count") if isinstance(dispatch, Mapping) else None
    return count if type(count) is int else None


def _run_lifecycle(
    arguments: argparse.Namespace,
    repository: Path,
    request: Mapping[str, Any],
    auth_file: Path,
    output: Path,
    output_format: str,
    instruction_set: InstructionSet | None,
) -> int:
    from codequalitybench.pilot.public_lifecycle import execute_lifecycle

    def grade_stage(
        result: Mapping[str, Any], stage_output: Path, stage: str
    ) -> Mapping[str, Any]:
        return _grade_executed_run(
            arguments, result, stage_output, repository, None, stage=stage
        )

    try:
        execute_request = _backend_execute_request(arguments)
        record = execute_lifecycle(
            repository,
            request,
            auth_file,
            output,
            execute_stage=execute_request,
            grade_stage=grade_stage,
            instruction_set=instruction_set,
        )
    except ModuleNotFoundError as exc:
        raise CLIError(
            "optional execution runtime is not installed; install the pilot extra "
            "(for example, `uv sync --extra pilot`) before using --execute"
        ) from exc
    except (OSError, RuntimeError, ValueError) as exc:
        detail = str(exc).splitlines()[0][:240] or type(exc).__name__
        raise CLIError(f"execution rejected: {detail}") from exc
    presented = {**record, "publish_command": f"cqb report {shlex.quote(str(output))}"}
    _emit(presented, output_format, _lifecycle_text(presented))
    _sync_evidence(output, repository)
    # Exit status reflects execution only: every executed stage must complete.
    return (
        0
        if all(
            stage["status"] == "executed"
            and stage["execution_outcome"] == "completed"
            and stage.get("cleanup_status") == "verified"
            and all(
                attempt.get("cleanup_status") == "verified"
                for attempt in stage.get("attempts", ())
            )
            for stage in record["stages"]
        )
        else 1
    )


def _lifecycle_text(record: Mapping[str, Any]) -> str:
    lines = [f"Lifecycle result: task={record['task_id']}"]
    for stage in record["stages"]:
        if stage["status"] == "skipped":
            lines.append(f"- {stage['stage']}: skipped ({stage['skip_reason']})")
            continue
        usage = stage["usage"]
        lines.append(
            f"- {stage['stage']}: {stage['verdict']} "
            f"(execution={stage['execution_outcome']} "
            f"correctness={stage['correctness_outcome']} "
            f"requests={usage['provider_requests']} "
            f"total_tokens={(usage['tokens'] or {}).get('total_tokens')})"
        )
        lines.extend(_retry_lines(stage))
    regression = record.get("cumulative_regression")
    if isinstance(regression, Mapping):
        lines.append(
            f"Cumulative regression: {regression['passed']}/{regression['collected']} "
            f"({regression['status']})"
        )
    total = record["total_usage"]
    lines.append(
        f"Total usage: requests={total['provider_requests']} "
        f"tokens={(total['tokens'] or {}).get('total_tokens')}"
    )
    lines.append(f"Publish offline: {record['publish_command']}")
    return "\n".join(lines)


def _retry_lines(result: Mapping[str, Any]) -> list[str]:
    """Indented request-retry and stage-redo lines; empty when neither happened."""
    lines: list[str] = []
    retries = result.get("request_retries")
    if isinstance(retries, Mapping) and retries.get("count"):
        reasons = ", ".join(
            f"{reason}={count}"
            for reason, count in sorted(dict(retries.get("by_reason") or {}).items())
        )
        lines.append(f"  request retries: {retries['count']} ({reasons})")
    if result.get("stage_attempts") == 2:
        lines.append(
            f"  stage attempts: 2 (attempt 1 infra_error: {result.get('infra_reason')})"
        )
    return lines


def _cloud_argv(arguments: argparse.Namespace) -> tuple[str, ...]:
    """Return the credential- and path-free ``cqb run`` arguments to replay."""
    argv = [
        "--model",
        arguments.model,
        "--profile",
        arguments.profile,
        "--task",
        arguments.task,
        "--stages",
        arguments.stages,
        "--provider",
        arguments.provider,
    ]
    if arguments.effort is not None:
        argv += ["--effort", arguments.effort]
    if arguments.instruction_set is not None:
        argv += ["--instruction-set", arguments.instruction_set]
    for field in _LIMIT_FLAG_FIELDS:
        value = getattr(arguments, field)
        if value is not None:
            argv += [f"--{field.replace('_', '-')}", str(value)]
    if arguments.api_equivalent_usd is not None:
        argv += ["--api-equivalent-usd", arguments.api_equivalent_usd]
    if arguments.no_grade:
        argv.append("--no-grade")
    return tuple(argv)


def _cloud_call(function: Callable[[], Any]) -> Any:
    """Run one Modal-facing step, mapping failures to safe CLI errors."""
    from codequalitybench.pilot.cloud_broker import CloudCredentialError
    from codequalitybench.pilot.cloud_controller import CloudControllerError

    try:
        return function()
    except (CloudControllerError, CloudCredentialError) as exc:
        raise CLIError(str(exc)) from exc
    except ModuleNotFoundError as exc:
        raise CLIError(
            "the modal extra is not installed; run "
            "`uv sync --frozen --all-groups --extra modal`"
        ) from exc
    except Exception as exc:
        if not type(exc).__module__.startswith(("modal", "grpclib", "synchronicity")):
            raise
        detail = str(exc).splitlines()[0][:240] if str(exc) else ""
        raise CLIError(f"Modal request failed: {type(exc).__name__}: {detail}") from exc


def _require_cloud_cap_admits_one_request(config: Mapping[str, Any]) -> None:
    """Refuse a too-low API-equivalent cap on the laptop, before any Modal spawn."""
    from codequalitybench.pilot.budget_admission import require_cap_admits_one_request
    from codequalitybench.pilot.public_operator import validate_provider_capability

    request: dict[str, Any] = {
        "policy_version": POLICY_VERSION,
        "task_id": config["task_id"],
        "model": config["model"],
        "provider": config["provider"],
        "authentication": config["authentication"],
        "reasoning_effort": config["reasoning_effort"],
        "limits": dict(config["limits"]),
        "approved": True,
        **limit_override_marker(config.get("limit_overrides", ())),
    }
    try:
        require_cap_admits_one_request(request, validate_provider_capability(request))
    except ModuleNotFoundError as exc:
        raise CLIError(
            "optional execution runtime is not installed; install the pilot extra "
            "(for example, `uv sync --extra pilot`) before using --execute"
        ) from exc
    except ValueError as exc:
        raise CLIError(f"cloud run rejected before submit: {exc}") from exc


def _cloud_run(
    arguments: argparse.Namespace,
    config: Mapping[str, Any],
    output_format: str,
    evaluator_assets: Path | None,
) -> int:
    from codequalitybench.pilot import cloud_controller as cloud

    if not arguments.output:
        raise CLIError(
            "--execute requires --output ABS: the new local directory "
            "`cqb cloud fetch` downloads into (the run executes at the same path)"
        )
    repository = _repository(arguments)
    scoring = _scoring_plan(arguments)

    def prepare() -> Any:
        output = cloud.validate_output_path(
            Path(arguments.output).expanduser(), repository
        )
        return cloud.CloudRunRequest(
            run_id=cloud.new_run_id(),
            source_revision=cloud.source_revision(repository),
            argv=_cloud_argv(arguments),
            task_id=arguments.task,
            stages=arguments.stages,
            provider=arguments.provider,
            output=str(output),
            config_digest=cloud.config_digest(config),
            timeout_seconds=cloud.function_timeout(config, scoring),
            scoring=scoring,
        )

    _require_cloud_cap_admits_one_request(config)
    request = _cloud_call(prepare)
    spawn = _cloud_call(lambda: cloud.submit(request, repository))
    follow_up = cloud.follow_up_commands(request.run_id, request.output)
    submitted = {
        "mode": "cloud-submitted",
        "controller": "modal",
        "run_id": request.run_id,
        "function_call_id": spawn["function_call_id"],
        "source_revision": request.source_revision,
        "output": request.output,
        "timeout_seconds": request.timeout_seconds,
        "detach": arguments.detach,
        "follow_up": follow_up,
    }
    text = (
        f"Cloud run {request.run_id} spawned on Modal "
        f"(app={cloud.APP_NAME} timeout={request.timeout_seconds}s "
        f"revision={request.source_revision[:12]}).\n"
        "Follow up:\n" + "\n".join(f"  {command}" for command in follow_up)
    )
    if arguments.detach:
        _emit(submitted, output_format, text)
        return 0
    print(text, file=sys.stderr, flush=True)
    status = _cloud_call(
        lambda: cloud.wait_for_finish(
            request.run_id, emit=lambda line: print(line, file=sys.stderr, flush=True)
        )
    )
    if status["state"] != "finished":
        _emit(
            {**submitted, "status": status},
            output_format,
            "\n".join(cloud.iter_status_lines(status)),
        )
        return 1
    fetched = _cloud_call(lambda: cloud.fetch_run(request.run_id, Path(request.output)))
    graded, judged = _score_fetched(
        Path(request.output), repository, evaluator_assets, fetched, None
    )
    presented = {
        **submitted,
        "status": status,
        "fetch": fetched,
        "grading": graded,
        "judge_report": judged,
        "publish_command": f"cqb report {shlex.quote(request.output)}",
    }
    _emit(
        presented,
        output_format,
        "\n".join(cloud.iter_status_lines(status))
        + f"\nFetched and verified {fetched['files']} files into {request.output}"
        + "".join(f"\n{line}" for line in _graded_lines(graded))
        + "".join(f"\n{line}" for line in _judged_lines(judged))
        + f"\nPublish offline: {presented['publish_command']}",
    )
    _sync_evidence(Path(request.output), repository)
    return 0 if status.get("exit_code") == 0 else 1


def _cloud(arguments: argparse.Namespace) -> int:
    from codequalitybench.pilot import cloud_controller as cloud

    if arguments.cloud_command == "logs":
        # Raw passthrough of ``modal app logs``: no --format/--json to read.
        argv = _cloud_call(
            lambda: cloud.logs_argv(arguments.run_id, follow=arguments.follow)
        )
        return subprocess.run(argv, check=False).returncode
    output_format = _format_argument(arguments)
    if arguments.cloud_command == "auth":
        auth_file = Path(arguments.auth_file).expanduser()
        result = _cloud_call(lambda: cloud.push_auth(auth_file, arguments.provider))
        _emit(
            result,
            output_format,
            f"{result['action'].capitalize()} Modal Secret {result['secret']} "
            f"for {result['provider']}: fingerprint={result['fingerprint']} "
            f"length={result['length_bytes']} bytes (value not printed)",
        )
        return 0
    if arguments.cloud_command == "status":
        if arguments.run_id is not None:
            if arguments.watch:
                status = _cloud_call(
                    lambda: cloud.wait_for_finish(
                        arguments.run_id,
                        emit=lambda line: print(line, file=sys.stderr, flush=True),
                    )
                )
            else:
                status = _cloud_call(lambda: cloud.run_status(arguments.run_id))
            _emit(status, output_format, "\n".join(cloud.iter_status_lines(status)))
            return 0
        if arguments.watch:
            raise CLIError("--watch needs a RUN_ID")
        statuses = _cloud_call(
            lambda: [cloud.run_status(run_id) for run_id in cloud.list_runs()]
        )
        _emit(
            statuses,
            output_format,
            "\n".join(
                line for status in statuses for line in cloud.iter_status_lines(status)
            )
            or "No cloud runs.",
        )
        return 0
    if arguments.cloud_command == "cancel":
        cancelled = _cloud_call(lambda: cloud.cancel_run(arguments.run_id))
        lines = [f"run_id={cancelled['run_id']} state={cancelled['state']}"]
        if cancelled["outcome"] == "already-terminal":
            lines.append("already ended; the recorded state is unchanged")
        else:
            lines.append(f"controller_call={cancelled['controller_call']}")
        cleanup = cancelled.get("sandbox_cleanup")
        if cleanup is not None:
            lines.append(
                f"sandbox_cleanup={cleanup['status']} "
                f"terminated={','.join(cleanup.get('terminated', ())) or '-'}"
            )
        lines.append(
            f"Partial evidence stays on the Volume: cqb cloud status {arguments.run_id}"
        )
        _emit(cancelled, output_format, "\n".join(lines))
        return 0
    if arguments.cloud_command == "score":
        plan = _scoring_plan(arguments)
        repository = _repository(arguments)
        spawn = _cloud_call(
            lambda: cloud.submit_score(
                arguments.run_id, plan, repository, rescore=arguments.rescore
            )
        )
        _emit(
            spawn,
            output_format,
            f"{'Rescoring' if arguments.rescore else 'Scoring'} {arguments.run_id} "
            f"on Modal ({plan.score}"
            + (
                f"; judge {plan.judge_model} effort={plan.judge_effort} "
                f"usd_cap={plan.judge_usd_cap}"
                if plan.judging
                else ""
            )
            + f"): function call {spawn['function_call_id']}\n"
            f"Follow up:\n  cqb cloud status {arguments.run_id} --watch\n"
            "  then fetch into a new directory at the run's bound --output",
        )
        return 0
    if arguments.cloud_command == "judge":
        return _judge_fetched(arguments, output_format)
    output = Path(arguments.output).expanduser()
    repository = _repository(arguments)
    evaluator_assets = _checked_evaluator_assets(arguments.evaluator_assets)
    if arguments.cloud_command == "grade":
        if not output.is_absolute() or not (output / cloud.RECEIPT_FILE).is_file():
            raise CLIError(
                "--output must be the absolute directory of a fetched cloud run"
            )
        graded = _grade_fetched(output, repository, evaluator_assets)
        _emit(
            {"output": str(output), "grading": graded},
            output_format,
            "\n".join(_graded_lines(graded))
            + f"\nPublish offline: cqb report {shlex.quote(str(output))}",
        )
        return 0
    fetched = _cloud_call(lambda: cloud.fetch_run(arguments.run_id, output))
    graded, judged = _score_fetched(
        output,
        repository,
        evaluator_assets,
        fetched,
        Path(arguments.registry).expanduser() if arguments.registry else None,
    )
    _emit(
        {**fetched, "grading": graded, "judge_report": judged},
        output_format,
        f"Fetched and verified {fetched['files']} files ({fetched['bytes']} bytes) "
        f"into {fetched['output']}\n"
        + (
            "Retained archived judge attempts "
            f"{', '.join(fetched['scoring_attempts'])} under scoring/attempts\n"
            if fetched.get("scoring_attempts")
            else ""
        )
        + "".join(f"{line}\n" for line in _graded_lines(graded))
        + "".join(f"{line}\n" for line in _judged_lines(judged))
        + f"Publish offline: cqb report {shlex.quote(fetched['output'])}",
    )
    _sync_evidence(output, repository)
    return 0


def _sync_evidence(output: Path, repository: Path) -> None:
    """Opt-in R2 upload of a finished run; warns and never alters the result."""
    from codequalitybench.pilot.evidence_sync import sync_run_evidence

    sync_run_evidence(output, repository)


def _judge_fetched(arguments: argparse.Namespace, output_format: str) -> int:
    """`cqb cloud judge`: run the report-completion judge on this host."""
    from codequalitybench.pilot import cloud_controller as cloud
    from codequalitybench.pilot.cloud_judging import register_fetched

    output = Path(arguments.output).expanduser()
    if not output.is_absolute() or not (output / cloud.RECEIPT_FILE).is_file():
        raise CLIError("--output must be the absolute directory of a fetched cloud run")
    repository = _repository(arguments)
    auth_file = _checked_auth_file(arguments.auth_file, repository)
    arguments.score = "deterministic,judge"
    plan = _scoring_plan(arguments)
    record = _cloud_call(
        lambda: cloud.judge_fetched(
            output,
            plan,
            auth_file=auth_file,
            repository=repository,
            rescore=arguments.rescore,
        )
    )
    judged: dict[str, Any] | None = None
    if record.get("judge_status") not in {"error", "skipped"}:
        registry = (
            Path(arguments.registry).expanduser()
            if arguments.registry
            else Path.home()
            / "benchmark-reports/factoryflowbench/browser/registry.json"
        )
        try:
            judged = register_fetched(output / cloud.SCORING_DIRECTORY, registry)
        except (OSError, TypeError, ValueError) as exc:
            detail = str(exc).splitlines()[0][:240] if str(exc) else type(exc).__name__
            judged = {"status": "not-registered", "reason": detail}
    lines = [f"Judge: {record.get('judge_status')}"]
    if record.get("reason"):
        lines.append(f"Reason: {record['reason']}")
    if record.get("api_equivalent_usd") is not None:
        lines.append(f"Judge API-equivalent USD: {record['api_equivalent_usd']}")
    lines.extend(_judged_lines(judged))
    _emit(
        {"output": str(output), "judge": record, "judge_report": judged},
        output_format,
        "\n".join(lines),
    )
    return 1 if record.get("judge_status") == "error" else 0


def _score_fetched(
    output: Path,
    repository: Path,
    evaluator_assets: Path | None,
    fetched: Mapping[str, Any],
    registry: Path | None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Use Modal's verified grading when present, else grade here; register
    the judged report when Modal completed one."""
    from codequalitybench.pilot import cloud_controller as cloud

    if cloud.modal_graded(output):
        graded = [
            {**stage, "graded_on": "modal"}
            for stage in _cloud_call(lambda: cloud.verify_modal_grading(output))
        ]
    elif fetched["grading_requested"]:
        graded = _grade_fetched(output, repository, evaluator_assets)
    else:
        graded = []
    scoring = output / cloud.SCORING_DIRECTORY
    if not scoring.is_dir():
        return graded, None
    from codequalitybench.pilot.cloud_judging import COMPLETION_DIR, register_fetched

    if not (scoring / COMPLETION_DIR).is_dir():
        return graded, None
    target = registry or (
        Path.home() / "benchmark-reports/factoryflowbench/browser/registry.json"
    )
    try:
        judged = register_fetched(scoring, target)
    except (OSError, TypeError, ValueError) as exc:
        detail = str(exc).splitlines()[0][:240] if str(exc) else type(exc).__name__
        judged = {"status": "not-registered", "reason": detail}
    return graded, judged


def _judged_lines(judged: Mapping[str, Any] | None) -> list[str]:
    if not judged:
        return []
    if judged.get("status") == "registered":
        return [
            f"Judged report {judged.get('report_id')} at {judged.get('report_path')}"
        ]
    return [f"Judged report not registered: {judged.get('reason')}"]


def _grade_fetched(
    root: Path, repository: Path, evaluator_assets: Path | None
) -> list[dict[str, Any]]:
    """Grade a verified cloud run on this host, exactly as a local run grades.

    The controller runs ``--no-grade``; each final stage attempt is graded here
    and its correctness record, ``grading/`` and ``lifecycle.json`` rewritten.
    Grading scratch trees live beside ``root`` on the same disk, never in
    ``/tmp``, which may be a small RAM-backed tmpfs with a per-user quota.
    """
    from codequalitybench.pilot.public_lifecycle import (
        LIFECYCLE_RUN_FILE,
        regrade_lifecycle,
    )
    from codequalitybench.pilot.run_grading import discard_grading
    from codequalitybench.pilot.stage_redo import SINGLE_STAGE_REDO_DIRECTORY

    scratch = Path(tempfile.mkdtemp(prefix=f".{root.name}.grade-", dir=root.parent))

    def grade(
        result: Mapping[str, Any], output: Path, stage: str | None
    ) -> dict[str, Any]:
        return _grade_retained(
            result.get("task_id"),
            result,
            output,
            repository,
            evaluator_assets,
            stage=stage,
            scratch_root=scratch,
        )

    fields = ("stage", "correctness_outcome", "correctness_reason", "verdict")
    try:
        if (root / LIFECYCLE_RUN_FILE).exists():
            record = regrade_lifecycle(root, grade)
            return [
                {key: stage.get(key) for key in fields} for stage in record["stages"]
            ]
        redo = root / SINGLE_STAGE_REDO_DIRECTORY
        final = redo if (redo / "result.json").is_file() else root
        result = json.loads((final / "result.json").read_text(encoding="utf-8"))
        stage = "initial" if result.get("task_id") in LIFECYCLE_TASK_IDS else None
        discard_grading(final)
        graded = grade(result, final, stage)
    except (OSError, ValueError) as exc:
        detail = str(exc).splitlines()[0][:240] or type(exc).__name__
        raise CLIError(f"grading the fetched run failed: {detail}") from exc
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    return [{**{key: graded.get(key) for key in fields}, "stage": stage or "initial"}]


def _graded_lines(graded: list[dict[str, Any]]) -> list[str]:
    return [
        f"Graded {'on Modal' if item.get('graded_on') == 'modal' else 'here'}: "
        f"{item['stage']} correctness={item['correctness_outcome']}"
        + (f" ({item['correctness_reason']})" if item.get("correctness_reason") else "")
        for item in graded
    ]


def _backend_execute_request(
    arguments: argparse.Namespace,
) -> Callable[..., Mapping[str, Any]]:
    execute_request = _load_execute_request()
    if arguments.backend == "local":
        return execute_request
    return functools.partial(execute_request, backend=arguments.backend)


def _grade_executed_run(
    arguments: argparse.Namespace,
    result: Mapping[str, Any],
    output: Path,
    repository: Path,
    evaluator_assets: Path | None,
    *,
    stage: str | None = None,
) -> dict[str, Any]:
    return _grade_retained(
        arguments.task,
        result,
        output,
        repository,
        evaluator_assets,
        stage=stage,
        enabled=not arguments.no_grade,
    )


def _grade_retained(
    task_id: object,
    result: Mapping[str, Any],
    output: Path,
    repository: Path,
    evaluator_assets: Path | None,
    *,
    stage: str | None,
    enabled: bool = True,
    scratch_root: Path | None = None,
) -> dict[str, Any]:
    from codequalitybench.pilot.run_grading import grade_retained_run

    grader: Callable[..., Mapping[str, Any]] | None = None
    gradable: frozenset[str] = frozenset()
    if enabled:
        try:
            grader, gradable = _load_grader()
        except (ImportError, AttributeError):
            grader = None
            gradable = frozenset({task_id}) if isinstance(task_id, str) else gradable
    return grade_retained_run(
        result,
        output,
        repository.resolve(),
        enabled=enabled,
        evaluator_assets=evaluator_assets,
        evaluator_assets_required=task_id == BABEL_TASK_ID,
        gradable_task_ids=gradable,
        grader=grader,
        stage=stage,
        scratch_root=scratch_root,
    )


def _preview_text(config: Mapping[str, Any]) -> str:
    limits = config["limits"]
    text = (
        "Preview only (no effects; add --execute to dispatch):\n"
        f"task={config['task_id']}\n"
        f"task_slug={config['task_slug']}\n"
        f"model={config['model']}\n"
        f"provider={config['provider']} authentication={config['authentication']}\n"
        f"reasoning_effort={config['reasoning_effort']}\n"
        "limits:\n" + "\n".join(f"  {key}={value}" for key, value in limits.items())
    )
    overrides = config.get("limit_overrides")
    if overrides:
        text += (
            f"\nlimit_source={config['limit_source']} "
            f"overrides={','.join(overrides)}\n"
            "Note: operator-overridden limits replace the default repository "
            "envelope; results are not directly comparable to default-envelope runs."
        )
    text += _harness_text(config["harness"])
    treatment = config.get("treatment")
    if isinstance(treatment, Mapping):
        text += _treatment_text(treatment)
    modal = config.get("modal")
    if isinstance(modal, Mapping):
        text += "\n" + "\n".join(
            _modal_prerequisite_lines(modal, controller=config.get("controller"))
        )
    cloud = config.get("cloud_controller")
    if isinstance(cloud, Mapping):
        text += "\n" + "\n".join(_cloud_controller_lines(cloud))
    lifecycle = config.get("lifecycle")
    if not isinstance(lifecycle, Mapping):
        return text
    lines = [
        text,
        (
            f"stages=all context_policy={lifecycle['context_policy']} "
            f"continuation_policy={lifecycle['continuation_policy']} "
            f"limit_scope={lifecycle['limit_scope']}"
        ),
    ]
    for number, stage in enumerate(lifecycle["stages"], start=1):
        lines.append(
            f"stage {number} {stage['stage']}: prompt={stage['prompt']} "
            f"starts_from={stage['starts_from']} grading={stage['grading']}"
        )
        if "skipped_when" in stage:
            lines.append(f"  skipped_when={stage['skipped_when']}")
        if "limit_source" in stage:
            lines.append(f"  limit_source={stage['limit_source']}")
        lines.extend(f"  {key}={value}" for key, value in stage["limits"].items())
    if len(lifecycle["stages"]) == 2:
        lines.append("Stage-2 prompt text stays sealed until stage 1 is retained.")
    else:
        lines.append(
            "Each later stage's prompt text stays sealed until the previous "
            "stage is retained."
        )
    return "\n".join(lines)


def _report_command(result: object) -> str | None:
    if not isinstance(result, Mapping):
        return None
    receipt = result.get("terminal_receipt")
    if (
        result.get("terminal_receipt_status") != "present"
        or result.get("outcome") not in {"completed-experimental-ungraded", "failed"}
        or not isinstance(receipt, Mapping)
        or not isinstance(receipt.get("receipt_id"), str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", receipt["receipt_id"])
    ):
        return None
    path = result.get("result_path")
    if isinstance(path, str) and Path(path).is_absolute():
        return f"cqb report {shlex.quote(str(Path(path).parent))}"
    return None


def _execution_text(result: object) -> str:
    if isinstance(result, Mapping):
        summary = (
            f"Execution result: status={result.get('outcome', 'unknown')} "
            f"cleanup={result.get('cleanup_status', 'unknown')} "
            f"evidence={result.get('evidence_root', result.get('evidence_path', 'unknown'))}"
        )
        if "correctness_outcome" in result:
            summary += (
                f"\nOutcome: {result.get('verdict', 'unknown')} "
                f"(execution={result.get('execution_outcome', 'unknown')} "
                f"correctness={result['correctness_outcome']})"
            )
            if result.get("correctness_reason"):
                summary += f"\nNot graded: {result['correctness_reason']}"
        retry_lines = _retry_lines(result)
        if retry_lines:
            summary += "\n" + "\n".join(line.strip() for line in retry_lines)
        if command := result.get("publish_command") or _report_command(result):
            summary += f"\nPublish offline: {command}"
        return summary
    return f"Execution result: {result}"


def _report(arguments: argparse.Namespace) -> int:
    try:
        from codequalitybench.pilot.public_report import publish_run
    except ModuleNotFoundError as exc:
        raise CLIError(
            "optional report dependencies are not installed; install the reports "
            "extra (for example, `uv sync --extra reports`) before using report"
        ) from exc

    try:
        result = publish_run(
            Path(arguments.run_dir),
            Path(arguments.registry) if arguments.registry else None,
        )
    except (OSError, TypeError, ValueError) as exc:
        raise CLIError(
            f"offline report rejected: {str(exc).splitlines()[0][:240]}"
        ) from exc
    _emit(
        result,
        _format_argument(arguments),
        f"Registered report {result['report_id']} "
        f"(correctness={result['correctness_outcome']}) at {result['report_path']}",
    )
    return 0


def _lifecycle_records(
    run_dirs: list[str],
) -> list[tuple[str, Mapping[str, Any]]]:
    from codequalitybench.pilot.public_lifecycle import LIFECYCLE_RUN_FILE

    records: list[tuple[str, Mapping[str, Any]]] = []
    for run_dir in run_dirs:
        path = Path(run_dir).expanduser() / LIFECYCLE_RUN_FILE
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise CLIError(f"not a retained lifecycle run: {run_dir}") from exc
        if not isinstance(record, Mapping):
            raise CLIError(f"not a retained lifecycle run: {run_dir}")
        records.append((run_dir, record))
    return records


def _pairs(arguments: argparse.Namespace) -> int:
    try:
        found = treatment_pairs(_lifecycle_records(arguments.run_dirs))
    except InstructionSetError as exc:
        raise CLIError(str(exc)) from exc

    def arm(run: Mapping[str, Any]) -> str:
        instruction_set = run["instruction_set"]
        name = "none" if instruction_set is None else instruction_set["id"]
        harness = run["harness"]
        return (
            f"{run['run']} (instruction_set={name} "
            f"harness={harness['id']}=={harness['version']})"
        )

    lines = [
        f"{pair['task_id']} [{pair['differs']}]: "
        f"{arm(pair['runs'][0])} vs {arm(pair['runs'][1])}"
        for pair in found
    ] or ["No runs differ in exactly one of instruction set and harness."]
    _emit({"pairs": found}, _format_argument(arguments), "\n".join(lines))
    return 0


def _compare(arguments: argparse.Namespace) -> int:
    from codequalitybench.compare import compare_runs, format_comparison

    try:
        result = compare_runs(_lifecycle_records(arguments.run_dirs))
    except InstructionSetError as exc:
        raise CLIError(str(exc)) from exc
    _emit(result, _format_argument(arguments), format_comparison(result))
    return 0


def _models(arguments: argparse.Namespace) -> int:
    examples = [(model, PROVIDER) for model in MODEL_EXAMPLES]
    examples += [(model, "openrouter") for model in OPENROUTER_MODEL_EXAMPLES]
    examples += [(model, "opencode-go") for model in OPENCODE_GO_MODEL_EXAMPLES]
    examples += [(model, "claude-code") for model in CLAUDE_CODE_MODEL_EXAMPLES]
    values: list[dict[str, Any]] = [
        {
            "id": model,
            "provider": provider,
            "authentication": PROVIDER_ROUTES[provider],
            "availability_checked": False,
            "note": "documented example only; provider availability was not checked",
        }
        for model, provider in examples
    ]
    output_format = _format_argument(arguments)
    text = "Models (offline examples; availability not checked):\n" + "\n".join(
        f"- {item['id']} ({item['provider']}/{item['authentication']})"
        for item in values
    )
    _emit(values, output_format, text)
    return 0


def _profiles(arguments: argparse.Namespace) -> int:
    names = PROFILE_EFFORTS if arguments.name is None else (arguments.name,)
    values: list[dict[str, Any]] = []
    for name in names:
        try:
            profile = resolve_profile(name)
        except ProfileError as exc:
            raise CLIError(str(exc)) from exc
        value = {"name": name, **profile.to_dict()}
        if arguments.name is not None and not name in PROFILE_EFFORTS:
            value["name"] = str(Path(name).expanduser().resolve())
        values.append(value)
    output_format = _format_argument(arguments)
    _emit(
        values[0] if arguments.name is not None else values,
        output_format,
        "\n".join(
            f"{item['name']}: effort={item['reasoning_effort']} "
            f"wall={item['limits']['wall_seconds']}s "
            f"requests={item['limits']['provider_requests']} "
            f"total_tokens={item['limits']['total_reported_tokens']} "
            f"output_reasoning={item['limits']['output_plus_reasoning_tokens']} "
            f"max_output={item['limits']['max_output_tokens_per_request']} "
            f"cost=${item['limits']['api_equivalent_usd']}"
            for item in values
        ),
    )
    return 0


def _has_task_packages(repository: Path) -> bool:
    return any(
        (repository / "benchmarks" / name).is_dir()
        for name in _TASK_PACKAGE_DIRECTORIES
    )


def _tasks(arguments: argparse.Namespace) -> int:
    output_format = _format_argument(arguments)
    values = [
        item
        for item in TASKS
        if (
            arguments.collection == "all"
            or (
                arguments.collection == "core"
                and item["benchmark_kind"] == "repository"
            )
            or (
                arguments.collection == "micro"
                and item["benchmark_kind"] == "proof-of-concept-microbenchmark"
            )
        )
        and (arguments.difficulty is None or item["difficulty"] == arguments.difficulty)
    ]
    text = "Tasks (initial stage; experimental and ungraded):\n" + "\n".join(
        f"- {item['id']} ({item['benchmark_kind']}; {item['name']}"
        + (
            "; executable via the public CLI registry; package non_executable "
            "is a historical private-pilot flag)"
            if item.get("execution_admission") == "public-cli-registry"
            else ")"
        )
        for item in values
    )
    from codequalitybench.pilot.repository_results_chart import CURRENT_TASKS

    text += (
        "\nThe published studies ran these multi-stage tasks "
        "(--collection all lists them; run with --stages all):\n"
        + "\n".join(f"- {task_id}" for task_id, _, _ in CURRENT_TASKS)
    )
    if not _has_task_packages(Path.cwd()):
        text += (
            "\nNo task packages in this checkout: the public copy ships the "
            "runner without the benchmark tasks, so these ids cannot run "
            f"here. Descriptions: {TASK_LIBRARY_URL}"
        )
    _emit(values, output_format, text)
    return 0


def _doctor(arguments: argparse.Namespace) -> int:
    tools = {}
    for name in ("git", "uv", "docker", "bwrap", "node"):
        path = shutil.which(name)
        tools[name] = {"present": path is not None, "path": path}
    python_path = Path(sys.executable)
    repository = Path.cwd().resolve()
    path_specs = {
        "source_runtime": repository / "src/codequalitybench/pilot/public_operator.py",
        "venv": repository / ".venv",
        "harbor_source": repository / "pilot",
        "broker_node_modules": repository / "pilot/broker/node_modules",
    }
    paths = {
        name: {"present": path.exists(), "path": str(path)}
        for name, path in path_specs.items()
    }
    fixes = [
        "uv sync --frozen --all-groups" if not paths["venv"]["present"] else None,
        "npm --prefix pilot/broker ci --ignore-scripts"
        if not paths["broker_node_modules"]["present"]
        else None,
    ]
    fixes.extend(
        f"install missing local tool: {name}"
        for name, item in tools.items()
        if not item["present"]
    )
    fixes = [fix for fix in fixes if fix is not None]
    modal = None
    if arguments.backend == "modal":
        from codequalitybench.pilot.modal_prerequisites import (
            modal_prerequisite_fixes,
            modal_prerequisites,
        )

        modal = modal_prerequisites()
        fixes.extend(modal_prerequisite_fixes(modal))
    checks: dict[str, Any] = {
        "python": {"present": python_path.is_file(), "path": str(python_path)},
        "tools": tools,
        "repository": str(repository),
        "paths": paths,
        "fixes": fixes,
        "containment_checked": False,
        "network_checked": False,
        "credentials_read": False,
    }
    if modal is not None:
        checks["modal"] = modal
    output_format = _format_argument(arguments)
    _emit(checks, output_format, _doctor_text(checks))
    return (
        0
        if checks["python"]["present"]
        and all(item["present"] for item in tools.values())
        and all(item["present"] for item in paths.values())
        and (
            modal is None
            or (modal["modal_package"]["present"] and modal["modal_auth"]["present"])
        )
        else 1
    )


def _cloud_controller_lines(cloud: Mapping[str, Any]) -> list[str]:
    lines = [
        f"controller=modal app={cloud['app']} function={cloud['function']} "
        f"timeout={cloud['function_timeout_seconds']}s detach="
        + ("true" if cloud["detach"] else "false"),
        "  timeout budget: "
        + " + ".join(f"{k}={v}s" for k, v in cloud["timeout_budget"].items())
        + f" = {cloud['function_timeout_seconds']}s",
        f"  credential: {cloud['credential']}",
    ]
    lines.extend(f"  {part}: {where}" for part, where in cloud["where"].items())
    scoring = cloud.get("scoring") or {"score": "none"}
    lines.append(f"  scoring: --score {scoring['score']}")
    if scoring.get("grading"):
        lines.append(f"    grading: {scoring['grading']}")
    judge = scoring.get("judge")
    if isinstance(judge, Mapping):
        lines.append(
            f"    judge: model={judge['model']} effort={judge['effort']} "
            f"usd_cap={judge['usd_cap']} (API-equivalent USD per run, all judge "
            "requests)"
        )
        lines.append(f"    judge where: {judge['where']}")
    lines.append(f"  fetch: {cloud['fetch']}")
    return lines


def _modal_prerequisite_lines(
    checks: Mapping[str, Any], *, controller: str | None = None
) -> list[str]:
    auth = checks["modal_auth"]
    placement = (
        "backend=modal (task sandbox on Modal; controller=modal also runs the "
        "agent loop and broker on Modal; grading runs here after fetch unless --score "
        "grades on Modal)"
        if controller == "modal"
        else "backend=modal (task sandbox on Modal; broker, controller and grading "
        "stay local; credentials stay in the host broker)"
    )
    return [
        placement,
        f"modal_package: {'present' if checks['modal_package']['present'] else 'missing'}",
        "modal_auth: "
        + (f"present ({auth['source']})" if auth["present"] else "missing"),
    ]


def _doctor_text(checks: Mapping[str, Any]) -> str:
    lines = [f"python: {'present' if checks['python']['present'] else 'missing'}"]
    for name, item in checks["tools"].items():
        lines.append(f"{name}: {'present' if item['present'] else 'missing'}")
    for name, item in checks["paths"].items():
        lines.append(f"{name}: {'present' if item['present'] else 'missing'}")
    modal = checks.get("modal")
    if isinstance(modal, Mapping):
        lines.extend(_modal_prerequisite_lines(modal))
    lines.append("containment: not checked by passive doctor")
    if checks["fixes"]:
        lines.append("fixes:")
        lines.extend(f"- {fix}" for fix in checks["fixes"])
    return "\n".join(lines)


def _validate(arguments: argparse.Namespace) -> int:
    from codequalitybench.validation import cli as legacy_cli

    result = legacy_cli.validate_repository(Path(arguments.path))
    diagnostics = [
        {"code": item.code, "path": item.path, "message": item.message}
        for item in result.diagnostics
    ]
    payload = {"ok": result.ok, "diagnostics": diagnostics}
    output_format = _format_argument(arguments)
    if output_format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif result.ok:
        print("CodeQualityBench validation passed")
    else:
        print("CodeQualityBench validation failed")
        for item in diagnostics:
            print(f"{item['code']} {item['path']}: {item['message']}")
    return 0 if result.ok else 1


def _task(arguments: argparse.Namespace) -> int:
    try:
        return run_task_command(arguments, _format_argument(arguments))
    except TaskAuthoringError as exc:
        raise CLIError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    try:
        namespace = parser.parse_args(arguments)
        if namespace.command == "models":
            return _models(namespace)
        if namespace.command == "profiles":
            return _profiles(namespace)
        if namespace.command == "tasks":
            return _tasks(namespace)
        if namespace.command == "doctor":
            return _doctor(namespace)
        if namespace.command == "validate":
            return _validate(namespace)
        if namespace.command == "run":
            return _run(namespace)
        if namespace.command == "cloud":
            return _cloud(namespace)
        if namespace.command == "report":
            return _report(namespace)
        if namespace.command == "pairs":
            return _pairs(namespace)
        if namespace.command == "compare":
            return _compare(namespace)
        if namespace.command == "task":
            return _task(namespace)
        raise CLIError(f"unknown command: {namespace.command}")
    except CLIError as exc:
        print(f"cqb: error: {exc}", file=sys.stderr)
        return 2
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1


if __name__ == "__main__":
    raise SystemExit(main())
