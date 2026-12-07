"""Fully cloud ``cqb run --controller modal`` runs on Modal.

The laptop resolves and validates one bounded run request, then spawns the
deployed Modal Function ``factoryflowbench-controller.run``. The Function
container runs trusted code only:

1. ``cloud_broker.prepare_cloud_credentials`` pops the Modal Secret variable
   first and hands the credential to the bwrap broker through a private tmpfs
   file. No other process receives it.
2. The unchanged operator path, ``cqb run --execute --backend modal --no-grade``,
   runs in a subprocess with an explicit credential-free environment. Its task
   sandbox is the existing network-blocked, secret-free, volume-free
   StaticModalEnvironment. It does not grade: the evaluator's no-network
   bubblewrap namespace cannot start under Modal's gVisor.
3. The retained output directory is copied to the ``ffb-runs`` Volume with a
   SHA-256 manifest and status markers.

The run executes at the exact absolute ``--output`` path the operator later
fetches into, because retained results bind their own absolute paths.

Scoring is configurable per run (``--score``). With ``none`` (the default)
``cqb cloud fetch`` verifies the manifest and the laptop grades each fetched
stage with the same grader a local ``cqb run`` uses. With ``deterministic`` the
controller stages the output on the Volume and calls the ``grade`` Function
(Modal ``block_network=True``, no secrets, the run Volume mounted read-only),
which first proves outbound connections fail, copies the staged output to the
same bound path and checks its manifest digest, grades correctness there with
bubblewrap sharing the already-blocked network, and streams back only the
changed files. It does not run the language analyzers: their receipts, and so
the report's deterministic diagnostic, come only from the report completion.
With ``deterministic,judge`` the ``grade`` Function also prepares that completion
(language analyzers and judge packets, still network-blocked), and the controller
then runs the report-completion judge through the bwrap credential broker under
an operator USD cap. ``cqb cloud score`` does the same for an already finished
run through the ``score`` Function. A retained judge state is resumed, never
replaced; ``cqb cloud score --rescore`` first archives it on the Volume as
``scoring-attempt-NNN`` and then scores afresh with the current code. ``cqb
report`` works unchanged.

This module imports only the standard library at import time. The Modal SDK is
imported only by functions that contact Modal.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path, PurePosixPath
from typing import Any, Protocol, Self

from codequalitybench.pilot.modal_prerequisites import MODAL_CONTAINER_NAMES
from codequalitybench.pilot.model_prices import ModelPrices, PriceUnavailable

APP_NAME = "factoryflowbench-controller"
FUNCTION_NAME = "run"
VOLUME_NAME = "ffb-runs"
VOLUME_MOUNT = "/runs"
REQUEST_SCHEMA = "ffb-cloud-run-request-v2"
# Modal-side scoring after the agent stages: deterministic grading in a
# network-blocked, secret-free Function that mounts the run Volume read-only,
# then optionally the report-completion judge in the controller (it needs the
# broker credential).
GRADE_FUNCTION_NAME = "grade"
# The grade Function mounts the run Volume read-only here, apart from
# VOLUME_MOUNT, and reads the output the controller staged under
# ``<run_id>/GRADE_INPUT_DIRECTORY``; it grades a copy at the bound path.
GRADE_INPUT_MOUNT = "/ffb-run-input"
GRADE_INPUT_DIRECTORY = "grade-input"
# Modal moves arguments and returns over 2 MiB through blob storage, which the
# network-blocked grade Function cannot reach, so it yields its result as a
# header and byte parts of at most GRADE_PART_BYTES each.
GRADE_PART_BYTES = 1024 * 1024
GRADE_PARTS_SCHEMA = "ffb-modal-grade-parts-v1"
SCORE_FUNCTION_NAME = "score"
SCORE_CHOICES = ("none", "deterministic", "deterministic,judge")
DEFAULT_JUDGE_MODEL = "gpt-6.2-astra"
DEFAULT_JUDGE_EFFORT = "medium"
# Per run, API-equivalent USD, checked against each request's worst case.
DEFAULT_JUDGE_USD_CAP = "20"
GRADING_TIMEOUT_SECONDS = 3600
JUDGE_TIMEOUT_SECONDS = 3600
GRADING_CPU = 4.0
GRADING_MEMORY_MIB = 8192
SCORING_FILE = "scoring.json"
# Scoring states that mean a scorer is still writing: status shows them as
# ``scoring`` and fetch/score refuse. ``retaining`` covers a rescore that has
# scored but not yet re-retained the output, manifest and ``finished.json``.
SCORING_ACTIVE_STATES = frozenset({"grading", "judging", "retaining"})
# Written into the run output by the grade Function; fetch skips local grading.
MODAL_GRADING_FILE = "modal-grading.json"
MODAL_GRADING_SCHEMA = "ffb-modal-grading-v1"
SCORING_DIRECTORY = "scoring"
# ``cqb cloud score --rescore`` archives a retained scoring state under this prefix.
SCORING_ATTEMPT_PREFIX = "scoring-attempt-"
_SCORING_ATTEMPT = re.compile(rf"{SCORING_ATTEMPT_PREFIX}([0-9]{{3}})\Z")
_ATTEMPT_STAGE = re.compile(r"stage-[0-9]{3}\Z")
# ``cqb cloud fetch`` keeps archived attempts' judge outputs here, read-only by
# convention: ``scoring/attempts/NNN`` mirrors ``scoring-attempt-NNN``.
FETCHED_ATTEMPTS = PurePosixPath(SCORING_DIRECTORY, "attempts")
SCORE_SPAWN_FILE = "score-spawn.json"
# Written by ``cqb cloud cancel``: the operator stopped the run on purpose.
CANCELLED_FILE = "cancelled.json"
IMAGE_ANALYZERS = PurePosixPath("/opt/ffb/analyzers")
GO_VERSION = "1.25.10"
GO_SHA256 = "42d4f7a32316aa66591eca7e89867256057a4264451aca10570a715b3637ba70"
PNPM_VERSION = "10.28.2"
MAX_SCORING_TRANSFER_BYTES = 1024 * 1024 * 1024
MANIFEST_SCHEMA = "ffb-cloud-run-manifest-v1"
RECEIPT_FILE = "cloud-controller.json"
# Written when a rescheduled controller container refuses to rerun a request.
RESTART_REFUSED_FILE = "restart-refused.json"
RESTART_REFUSED_REASON = "container restarted, likely preemption"
# Task-sandbox owner/run tags of every Modal stage attempt, mirrored to the
# Volume while the run is in flight so a refused restart can find them.
SANDBOX_OWNERS_FILE = "sandbox-owners.json"
# Stage, request count and API-equivalent cost so far, per stage attempt.
PROGRESS_FILE = "progress.json"
# Completed stage evidence mirrored to the Volume while the run is in flight,
# so losing the controller does not lose finished model work. The marker lists
# what was mirrored; the final retained ``output/`` copy stays authoritative.
STAGE_EVIDENCE_DIRECTORY = "stage-evidence"
RETAINED_STAGES_FILE = "retained-stages.json"
WATCH_INTERVAL_SECONDS = 15.0
# In-image layout. The repository is a clean checkout of the exact revision.
IMAGE_ROOT = PurePosixPath("/opt/ffb")
IMAGE_REPOSITORY = IMAGE_ROOT / "repo"
IMAGE_VENV = IMAGE_ROOT / "venv"
IMAGE_CONTEXT = IMAGE_ROOT / "context"
IMAGE_DEPENDENCIES = IMAGE_ROOT / "deps"
PYTHON_VERSION = "3.13"
UV_VERSION = "0.12.10"
NODE_VERSION = "24.21.0"
NODE_SHA256 = "fd8e59d5a511510f6a298afb548f18c7d2b1be404d8b4a27d94fbe49f56cb2d6"
# The Claude Code program for the claude-code route, from Anthropic's release
# bucket. The digest is the release manifest's linux-x64 checksum.
CLAUDE_CODE_VERSION = "2.1.319"
CLAUDE_CODE_SHA256 = "dabafec82ca1319fa43d8be36a10fc61b1d11821cb98ad5df04ad95e199b8eed"
CLAUDE_CODE_RELEASES = (
    "https://storage.googleapis.com/"
    "claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases"
)
# Controller resources: trusted orchestration and the bwrap broker.
CPU = 2.0
MEMORY_MIB = 4096
# Covers task-sandbox image builds, retention and Volume upload on top of the
# per-stage wall limits the operator already enforces.
TIMEOUT_MARGIN_SECONDS = 1800
MAX_FUNCTION_TIMEOUT_SECONDS = 24 * 60 * 60
CREDENTIAL_WORKDIR = Path("/dev/shm/ffb-cred")
# The operator refuses a broker socket directory under a world-writable,
# non-sticky ancestor; Modal's /tmp is mode 0777 without the sticky bit.
WORKSPACE_ROOT = Path("/dev/shm")
MAX_LOG_BYTES = 64 * 1024
# Concurrent Volume reads for `cqb cloud fetch`; each file is one round trip.
FETCH_WORKERS = 32
# Modal container identity forwarded to the trusted operator subprocess so the
# Harbor controller can create the task sandbox. Never forwarded to the sandbox.
CONTAINER_MODAL_NAMES = (*MODAL_CONTAINER_NAMES, "MODAL_ENVIRONMENT")
_RUN_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$")
_REVISION = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
# Container paths the local output may not shadow.
_RESERVED_OUTPUT_ROOTS = tuple(
    PurePosixPath(path)
    for path in (
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/run",
        "/runs",
        "/sbin",
        "/sys",
        "/usr",
        "/var",
    )
)
# Terminal fields safe to project into the status summary.
_SUMMARY_FIELDS = (
    "outcome",
    "status",
    "cleanup_status",
    "execution_outcome",
    "correctness_outcome",
    "verdict",
    "task_id",
    "model",
    "provider",
    "run_id",
    "error_type",
    "terminal_reason",
    "publish_command",
)
_STAGE_FIELDS = (
    "stage",
    "status",
    "verdict",
    "execution_outcome",
    "correctness_outcome",
    "cleanup_status",
)


class CloudControllerError(ValueError):
    """A pre-effect or verification failure; messages never hold secrets."""


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def new_run_id() -> str:
    """Return a sortable, unguessable cloud run id."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{secrets.token_hex(6)}"


def validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID.fullmatch(run_id):
        raise CloudControllerError(
            "cloud run id must look like 20260927T120000Z-0123456789ab"
        )
    return run_id


def config_digest(config: Mapping[str, Any]) -> str:
    """Digest the resolved run config independent of host-only fields."""
    projected = {
        key: value
        for key, value in config.items()
        if key
        not in {
            "repository",
            "modal",
            "availability_checked",
            "mode",
            "controller",
            "cloud_controller",
        }
    }
    return _sha256(_canonical(projected))


def timeout_budget(
    config: Mapping[str, Any], scoring: ScoringPlan | None = None
) -> dict[str, int]:
    """The parts of the controller Function timeout, in seconds."""
    lifecycle = config.get("lifecycle")
    if isinstance(lifecycle, Mapping):
        walls = [int(stage["limits"]["wall_seconds"]) for stage in lifecycle["stages"]]
    else:
        walls = [int(config["limits"]["wall_seconds"])]
    if not walls or any(wall <= 0 for wall in walls):
        raise CloudControllerError("cloud controller requires finite wall limits")
    budget = {
        "stages": sum(walls),
        "redo": sum(walls),
        "margin": TIMEOUT_MARGIN_SECONDS,
    }
    if scoring is not None and scoring.grading:
        budget["grading"] = GRADING_TIMEOUT_SECONDS
    if scoring is not None and scoring.judging:
        budget["judge"] = JUDGE_TIMEOUT_SECONDS
    return budget


def function_timeout(
    config: Mapping[str, Any], scoring: ScoringPlan | None = None
) -> int:
    """Budget every stage twice (one infrastructure redo each) plus the margin.

    Modal-side scoring adds its grading and judge budgets.
    """
    total = sum(timeout_budget(config, scoring).values())
    if total > MAX_FUNCTION_TIMEOUT_SECONDS:
        raise CloudControllerError(
            f"per-stage wall limits need {total}s, above the Modal Function "
            f"maximum of {MAX_FUNCTION_TIMEOUT_SECONDS}s"
        )
    return total


def validate_output_path(output: Path, repository: Path) -> Path:
    """Validate the fetch destination the container will also run at."""
    if not output.is_absolute():
        raise CloudControllerError("--output must be an absolute path")
    if output.is_symlink():
        raise CloudControllerError("--output must not be a symlink")
    normalized = Path(os.path.normpath(output))
    if normalized != output:
        raise CloudControllerError("--output must be a normalized absolute path")
    if output.exists():
        raise CloudControllerError(
            "--output must name a new directory that does not exist"
        )
    resolved = output.resolve()
    repository = repository.resolve()
    if resolved == repository or resolved.is_relative_to(repository):
        raise CloudControllerError("--output must be outside --repository")
    posix = PurePosixPath(resolved.as_posix())
    if len(posix.parts) < 3 or any(
        posix == root or posix.is_relative_to(root) for root in _RESERVED_OUTPUT_ROOTS
    ):
        raise CloudControllerError(
            "--output must be a user directory (for example under /home); system "
            "and controller paths are reserved in the Modal container"
        )
    return resolved


@dataclass(frozen=True, slots=True)
class ScoringPlan:
    """What Modal scores after the agent stages; ``none`` leaves it to fetch."""

    score: str = "none"
    judge_model: str | None = None
    judge_effort: str | None = None
    judge_usd_cap: str | None = None

    def __post_init__(self) -> None:
        if self.score not in SCORE_CHOICES:
            raise CloudControllerError(
                f"--score must be one of {', '.join(SCORE_CHOICES)}"
            )
        judge = (self.judge_model, self.judge_effort, self.judge_usd_cap)
        if not self.judging:
            if any(value is not None for value in judge):
                raise CloudControllerError(
                    "--judge-* options require --score ...,judge"
                )
            return
        if not self.judge_model or not self.judge_effort:
            raise CloudControllerError("the judge needs a model and an effort")
        if self.judge_usd_cap is None:
            raise CloudControllerError(
                "--score deterministic,judge requires --judge-usd-cap DECIMAL"
            )
        try:
            cap = Decimal(self.judge_usd_cap)
        except InvalidOperation:
            cap = Decimal("NaN")
        if not cap.is_finite() or cap <= 0:
            raise CloudControllerError("--judge-usd-cap must be a positive decimal")

    @property
    def grading(self) -> bool:
        return self.score != "none"

    @property
    def judging(self) -> bool:
        return self.score == "deterministic,judge"

    @property
    def timeout_seconds(self) -> int:
        return (GRADING_TIMEOUT_SECONDS if self.grading else 0) + (
            JUDGE_TIMEOUT_SECONDS if self.judging else 0
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "judge_model": self.judge_model,
            "judge_effort": self.judge_effort,
            "judge_usd_cap": self.judge_usd_cap,
        }

    @classmethod
    def from_dict(cls, value: object) -> ScoringPlan:
        if not isinstance(value, Mapping) or set(value) != set(cls().to_dict()):
            raise CloudControllerError("cloud scoring plan fields mismatch")
        return cls(**value)

    def describe(self) -> dict[str, Any]:
        """The preview/placement view of this plan."""
        described: dict[str, Any] = {"score": self.score}
        if self.grading:
            described["grading"] = (
                f"Modal Function {GRADE_FUNCTION_NAME}: network blocked (verified "
                "before grading), no secrets, run Volume mounted read-only; "
                "bubblewrap correctness checks (language analyzers run only in "
                "the judge's report completion); babel is not graded (private "
                "evaluator assets are not in the image)"
            )
        if self.judging:
            described["judge"] = {
                "model": self.judge_model,
                "effort": self.judge_effort,
                "usd_cap": self.judge_usd_cap,
                "where": "Modal controller Function via the bwrap credential "
                "broker (Modal Secret ffb-broker-auth, the openai-codex route); "
                "worst-case cost checked "
                "against the cap before every request; each stage sent at most "
                "once, re-judged only when no request left",
            }
        return described


@dataclass(frozen=True, slots=True)
class CloudRunRequest:
    """The resolved, credential-free request one controller Function executes."""

    run_id: str
    source_revision: str
    argv: tuple[str, ...]
    task_id: str
    stages: str
    provider: str
    output: str
    config_digest: str
    timeout_seconds: int
    scoring: ScoringPlan = ScoringPlan()
    schema: str = REQUEST_SCHEMA

    def __post_init__(self) -> None:
        validate_run_id(self.run_id)
        if not isinstance(self.scoring, ScoringPlan):
            raise CloudControllerError("cloud run request scoring plan is invalid")
        if self.schema != REQUEST_SCHEMA:
            raise CloudControllerError("cloud run request schema mismatch")
        if not _REVISION.fullmatch(self.source_revision):
            raise CloudControllerError("cloud run request revision is invalid")
        if not _SHA256.fullmatch(self.config_digest):
            raise CloudControllerError("cloud run request config digest is invalid")
        if not isinstance(self.argv, tuple) or not all(
            isinstance(item, str) for item in self.argv
        ):
            raise CloudControllerError("cloud run request argv must be strings")
        forbidden = {
            "--execute",
            "--output",
            "--auth-file",
            "--repository",
            "--controller",
            "--detach",
            "--backend",
            "--evaluator-assets",
            "--format",
            "--json",
            "--score",
            "--judge-model",
            "--judge-effort",
            "--judge-usd-cap",
        }
        if any(item.split("=", 1)[0] in forbidden for item in self.argv):
            raise CloudControllerError("cloud run request argv holds a host binding")
        if not PurePosixPath(self.output).is_absolute():
            raise CloudControllerError("cloud run request output must be absolute")
        if (
            not isinstance(self.timeout_seconds, int)
            or isinstance(self.timeout_seconds, bool)
            or not 0 < self.timeout_seconds <= MAX_FUNCTION_TIMEOUT_SECONDS
        ):
            raise CloudControllerError("cloud run request timeout is invalid")

    def to_json(self) -> str:
        return json.dumps(
            {
                "schema": self.schema,
                "run_id": self.run_id,
                "source_revision": self.source_revision,
                "argv": list(self.argv),
                "task_id": self.task_id,
                "stages": self.stages,
                "provider": self.provider,
                "output": self.output,
                "config_digest": self.config_digest,
                "timeout_seconds": self.timeout_seconds,
                "scoring": self.scoring.to_dict(),
            },
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, text: str) -> CloudRunRequest:
        value = json.loads(text)
        expected = {
            "schema",
            "run_id",
            "source_revision",
            "argv",
            "task_id",
            "stages",
            "provider",
            "output",
            "config_digest",
            "timeout_seconds",
            "scoring",
        }
        if not isinstance(value, dict) or set(value) != expected:
            raise CloudControllerError("cloud run request fields mismatch")
        if not isinstance(value["argv"], list):
            raise CloudControllerError("cloud run request argv must be a list")
        return cls(
            **{
                **value,
                "argv": tuple(value["argv"]),
                "scoring": ScoringPlan.from_dict(value["scoring"]),
            }
        )


def operator_argv(
    request: CloudRunRequest, *, repository: Path, auth_file: Path
) -> list[str]:
    """Return the exact in-container ``cqb run`` arguments."""
    return [
        "run",
        *request.argv,
        "--backend",
        "modal",
        "--repository",
        str(repository),
        "--output",
        request.output,
        "--auth-file",
        str(auth_file),
        "--execute",
        # Grading runs on the laptop after `cqb cloud fetch` verifies the bytes.
        "--no-grade",
        "--format",
        "json",
    ]


# --- source snapshot and image -------------------------------------------------


@dataclass(frozen=True, slots=True)
class SourceSnapshot:
    """Deterministic build context for one clean committed revision."""

    revision: str
    tree: str
    archive: Path
    commit_object: Path


def _git(repository: Path, *arguments: str, text: bool = True) -> Any:
    return subprocess.run(
        ["git", "-C", str(repository), *arguments],
        capture_output=True,
        check=True,
        text=text,
    ).stdout


def source_revision(repository: Path) -> str:
    """Return HEAD of a clean checkout; the image is built from exactly it."""
    try:
        dirty = _git(repository, "status", "--porcelain", "--untracked-files=all")
        revision = _git(repository, "rev-parse", "HEAD").strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        raise CloudControllerError("--repository is not a git checkout") from exc
    if dirty.strip():
        raise CloudControllerError(
            "--controller modal builds the controller image from the committed "
            "revision; commit or remove local changes first"
        )
    return revision


def source_snapshot(repository: Path, cache: Path | None = None) -> SourceSnapshot:
    """Write ``git archive`` bytes and the raw commit object for the image build.

    ``git archive`` output is deterministic for a revision, so Modal's content
    hash reuses cached layers until the source changes. The raw commit object
    lets the image recreate the real commit id over the extracted tree.
    """
    revision = source_revision(repository)
    root = (cache or Path.home() / ".cache/factoryflowbench/cloud-source") / revision
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    archive = root / "source.tar"
    commit_object = root / "commit.raw"
    if not archive.is_file():
        partial = root / f"source.tar.{secrets.token_hex(4)}"
        with partial.open("xb") as stream:
            subprocess.run(
                ["git", "-C", str(repository), "archive", "--format=tar", revision],
                stdout=stream,
                check=True,
            )
        partial.replace(archive)
    raw = _git(repository, "cat-file", "commit", revision, text=False)
    if not commit_object.is_file() or commit_object.read_bytes() != raw:
        commit_object.write_bytes(raw)
    tree = raw.split(b"\n", 1)[0].removeprefix(b"tree ").decode()
    return SourceSnapshot(revision, tree, archive, commit_object)


def _image_source_commands(snapshot: SourceSnapshot) -> list[str]:
    repo = IMAGE_REPOSITORY
    context = IMAGE_CONTEXT
    return [
        f"mkdir -p {repo} && tar -xf {context}/source.tar -C {repo}",
        # Recreate the exact commit over the extracted tree: tracked files only,
        # including any that match .gitignore, so the tree id must match.
        (
            f"cd {repo} && git init -q && git add -A -f "
            f'&& test "$(git write-tree)" = {snapshot.tree} '
            f"&& sha=$(git hash-object -t commit -w {context}/commit.raw) "
            f'&& test "$sha" = {snapshot.revision} '
            '&& echo "$sha" > .git/shallow && echo "$sha" > .git/HEAD && git reset -q'
        ),
        f"cd {repo} && uv sync --frozen --all-groups --extra modal",
        f"cp -a {IMAGE_DEPENDENCIES}/broker/node_modules {repo}/pilot/broker/",
        (
            f'cd {repo} && test -z "$(git status --porcelain --untracked-files=all)" '
            f'&& test "$(git rev-parse HEAD)" = {snapshot.revision}'
        ),
        f"{IMAGE_VENV}/bin/python -c 'import codequalitybench, harbor, modal'",
    ]


def controller_image(snapshot: SourceSnapshot, repository: Path) -> Any:
    """Build the controller image reproducibly from locked inputs and source."""
    import modal

    node = f"node-v{NODE_VERSION}-linux-x64"
    environment = {
        "UV_PROJECT_ENVIRONMENT": str(IMAGE_VENV),
        "UV_PYTHON": f"/usr/local/bin/python{PYTHON_VERSION}",
        "UV_PYTHON_DOWNLOADS": "never",
        "UV_LINK_MODE": "copy",
        "PATH": (
            f"{IMAGE_VENV}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:"
            "/sbin:/bin"
        ),
        "LANG": "C.UTF-8",
    }
    deps = IMAGE_DEPENDENCIES
    return (
        modal.Image.debian_slim(python_version=PYTHON_VERSION)
        .apt_install("git", "bubblewrap", "ca-certificates", "curl", "xz-utils")
        .run_commands(
            f"curl -fsSLo /tmp/{node}.tar.xz "
            f"https://nodejs.org/dist/v{NODE_VERSION}/{node}.tar.xz",
            f"echo '{NODE_SHA256}  /tmp/{node}.tar.xz' | sha256sum -c -",
            f"tar -xJf /tmp/{node}.tar.xz -C /usr/local --strip-components=1 "
            f"--exclude=CHANGELOG.md --exclude=LICENSE --exclude=README.md "
            f"&& rm /tmp/{node}.tar.xz",
            f"/usr/local/bin/python{PYTHON_VERSION} -m pip install "
            f"--no-cache-dir uv=={UV_VERSION}",
        )
        .run_commands(
            f"curl -fsSLo /usr/local/bin/claude "
            f"{CLAUDE_CODE_RELEASES}/{CLAUDE_CODE_VERSION}/linux-x64/claude",
            f"echo '{CLAUDE_CODE_SHA256}  /usr/local/bin/claude' | sha256sum -c -",
            "chmod 0755 /usr/local/bin/claude",
        )
        .env(environment)
        # Locked dependency layers first, so source changes reuse them.
        .add_local_file(
            repository / "pyproject.toml", f"{deps}/pyproject.toml", copy=True
        )
        .add_local_file(repository / "uv.lock", f"{deps}/uv.lock", copy=True)
        .add_local_file(
            repository / "pilot/broker/package.json",
            f"{deps}/broker/package.json",
            copy=True,
        )
        .add_local_file(
            repository / "pilot/broker/package-lock.json",
            f"{deps}/broker/package-lock.json",
            copy=True,
        )
        .run_commands(
            f"cd {deps} && uv sync --frozen --no-install-project --all-groups "
            "--extra modal",
            f"npm --prefix {deps}/broker ci --ignore-scripts --no-audit --no-fund",
        )
        .add_local_file(snapshot.archive, f"{IMAGE_CONTEXT}/source.tar", copy=True)
        .add_local_file(
            snapshot.commit_object, f"{IMAGE_CONTEXT}/commit.raw", copy=True
        )
        .run_commands(*_image_source_commands(snapshot))
    )


def grader_image(controller: Any) -> Any:
    """The controller image plus the pinned language analyzers and Go.

    Only the network-blocked grade Function uses it. The analyzers install
    outside the checkout, which stays clean.
    """
    go = f"go{GO_VERSION}.linux-amd64.tar.gz"
    analyzers = IMAGE_ANALYZERS
    repo = IMAGE_REPOSITORY
    return controller.run_commands(
        f"curl -fsSLo /tmp/{go} https://go.dev/dl/{go}",
        f"echo '{GO_SHA256}  /tmp/{go}' | sha256sum -c -",
        f"tar -xzf /tmp/{go} -C /usr/local && rm /tmp/{go}",
        f"npm install -g --no-audit --no-fund pnpm@{PNPM_VERSION}",
        f"mkdir -p {analyzers}",
        f"cp {repo}/pilot/analyzers/package.json {repo}/pilot/analyzers/pnpm-lock.yaml "
        f"{analyzers}/",
        f"pnpm --dir {analyzers} install --frozen-lockfile --ignore-scripts",
    ).env(
        {
            "FACTORYFLOWBENCH_ANALYZER_ROOT": str(analyzers),
            "PATH": (
                f"{IMAGE_VENV}/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:"
                "/usr/sbin:/usr/bin:/sbin:/bin"
            ),
        }
    )


def build_app(
    snapshot: SourceSnapshot, repository: Path, secret_names: Sequence[str]
) -> tuple[Any, Any]:
    """Return the controller App and its ``run`` Function for deployment.

    The App also holds the ``grade`` Function (network blocked, no secrets,
    run Volume mounted read-only) and the ``score`` Function that
    ``cqb cloud score`` spawns. ``run`` and ``score`` get the named provider
    credential Secrets.
    """
    import modal

    app = modal.App(APP_NAME)
    image = controller_image(snapshot, repository)
    secrets = [modal.Secret.from_name(name) for name in secret_names]
    app.function(
        name=GRADE_FUNCTION_NAME,
        image=grader_image(image),
        block_network=True,
        volumes={
            GRADE_INPUT_MOUNT: modal.Volume.from_name(
                VOLUME_NAME, create_if_missing=True
            ).read_only()
        },
        cpu=GRADING_CPU,
        memory=GRADING_MEMORY_MIB,
        timeout=GRADING_TIMEOUT_SECONDS,
        # No ``retries``: Modal refuses any retry policy (even 0) on generator
        # Functions, and never retries them.
        single_use_containers=True,
        include_source=False,
        serialized=True,
    )(grade)
    app.function(
        name=SCORE_FUNCTION_NAME,
        image=image,
        secrets=secrets,
        volumes={
            VOLUME_MOUNT: modal.Volume.from_name(VOLUME_NAME, create_if_missing=True)
        },
        cpu=CPU,
        memory=MEMORY_MIB,
        timeout=GRADING_TIMEOUT_SECONDS
        + JUDGE_TIMEOUT_SECONDS
        + TIMEOUT_MARGIN_SECONDS,
        retries=0,
        nonpreemptible=True,
        single_use_containers=True,
        include_source=False,
        serialized=True,
    )(score)
    function = app.function(
        name=FUNCTION_NAME,
        image=image,
        secrets=secrets,
        volumes={
            VOLUME_MOUNT: modal.Volume.from_name(VOLUME_NAME, create_if_missing=True)
        },
        cpu=CPU,
        memory=MEMORY_MIB,
        timeout=MAX_FUNCTION_TIMEOUT_SECONDS,
        retries=0,
        # A preempted input is rescheduled despite retries=0, and the restart
        # is refused, so preemption loses the run. Non-preemptible instances
        # cost 3x the CPU/memory list price for this Function only.
        nonpreemptible=True,
        single_use_containers=True,
        include_source=False,
        # By-reference pickle: the container imports this module from the image.
        serialized=True,
    )(run)
    return app, function


# --- Volume access ---------------------------------------------------------------


class RunStore(Protocol):
    """The subset of ``modal.Volume`` the laptop side uses."""

    def listdir(self, path: str, *, recursive: bool = False) -> list[Any]: ...

    def read_file(self, path: str) -> Iterable[bytes]: ...


def _volume() -> Any:
    import modal

    return modal.Volume.from_name(VOLUME_NAME, create_if_missing=True)


def _read_json(store: RunStore, path: str) -> dict[str, Any] | None:
    try:
        data = b"".join(store.read_file(path))
    except FileNotFoundError:
        return None
    except Exception as exc:  # Modal raises its own NotFoundError.
        if type(exc).__name__ in {"NotFoundError", "FileNotFoundError"}:
            return None
        raise
    value = json.loads(data)
    if not isinstance(value, dict):
        raise CloudControllerError(f"cloud run marker is not an object: {path}")
    return value


def _upload_json(volume: Any, files: Mapping[str, Mapping[str, Any]]) -> None:
    with volume.batch_upload(force=True) as batch:
        for path, value in files.items():
            batch.put_file(io.BytesIO(_canonical(value) + b"\n"), path)


# --- laptop side -----------------------------------------------------------------


def secret_fingerprint(payload: Mapping[str, str]) -> tuple[str, int]:
    """Return a short non-reversible fingerprint and the byte length."""
    data = _canonical(dict(payload))
    return "sha256:" + _sha256(data)[:12], sum(
        len(v.encode()) for v in payload.values()
    )


def push_auth(
    auth_file: Path,
    provider: str,
    *,
    secret_writer: Callable[[str, dict[str, str]], str] | None = None,
) -> dict[str, Any]:
    """Create or replace the provider's broker credential Secret; never return
    its value."""
    from codequalitybench.pilot.cloud_broker import (
        cloud_auth_secret_name,
        cloud_auth_secret_payload,
    )

    if not auth_file.is_absolute():
        raise CloudControllerError("--auth-file must be an absolute path")
    if auth_file.is_symlink() or not auth_file.is_file():
        raise CloudControllerError("--auth-file must be an existing regular file")
    payload = cloud_auth_secret_payload(auth_file, provider)
    fingerprint, length = secret_fingerprint(payload)
    name = cloud_auth_secret_name(provider)
    action = (secret_writer or _write_modal_secret)(name, payload)
    return {
        "secret": name,
        "action": action,
        "provider": provider,
        "fingerprint": fingerprint,
        "length_bytes": length,
        "value_printed": False,
    }


def _write_modal_secret(name: str, payload: dict[str, str]) -> str:
    import modal
    from modal.exception import AlreadyExistsError

    try:
        modal.Secret.objects.create(name, payload)
        return "created"
    except AlreadyExistsError:
        pass
    secret = modal.Secret.from_name(name)
    secret.hydrate()
    secret.update(payload)
    return "replaced"


def _deploy_secrets(required: Iterable[str]) -> list[str]:
    """Return every pushed provider Secret; fail if a required one is missing.

    The deployed App is shared by all runs, so it attaches every pushed
    provider Secret rather than this run's alone: a concurrent deploy for
    another provider then cannot detach the Secret a spawned run needs.
    """
    import modal
    from modal.exception import NotFoundError

    from codequalitybench.pilot.cloud_broker import cloud_auth_secret_name
    from codequalitybench.provider_routes import provider_routes

    required = set(required)
    present = []
    for provider in provider_routes():
        name = cloud_auth_secret_name(provider)
        try:
            modal.Secret.from_name(name).hydrate()
        except NotFoundError as exc:
            if provider in required:
                raise CloudControllerError(
                    f"Modal Secret {name} is missing; run `cqb cloud auth push "
                    f"--provider {provider} --auth-file ABS` first"
                ) from exc
            continue
        present.append(name)
    return present


def _required_providers(provider: str, plan: ScoringPlan) -> set[str]:
    """The run's own route, plus the judge's route when it judges."""
    from codequalitybench.pilot.report_judge_transport import PROVIDER

    return {provider, PROVIDER} if plan.judging else {provider}


def submit(request: CloudRunRequest, repository: Path) -> dict[str, Any]:
    """Deploy the controller for this revision and spawn one detached run."""
    import modal

    snapshot = source_snapshot(repository)
    if snapshot.revision != request.source_revision:
        raise CloudControllerError("repository revision changed after resolution")
    secret_names = _deploy_secrets(
        _required_providers(request.provider, request.scoring)
    )
    volume = _volume()
    if _read_json(volume, f"{request.run_id}/control/request.json") is not None:
        raise CloudControllerError("cloud run id already exists")
    app, _ = build_app(snapshot, repository, secret_names)
    app.deploy(name=APP_NAME)
    _upload_json(
        volume,
        {
            f"{request.run_id}/control/request.json": {
                **json.loads(request.to_json()),
                "submitted_at": _now(),
            }
        },
    )
    function = modal.Function.from_name(APP_NAME, FUNCTION_NAME)
    call = function.with_options(timeout=request.timeout_seconds).spawn(
        request.to_json()
    )
    spawn = {
        "run_id": request.run_id,
        "function_call_id": call.object_id,
        "app": APP_NAME,
        "function": FUNCTION_NAME,
        "timeout_seconds": request.timeout_seconds,
        "spawned_at": _now(),
    }
    _upload_json(volume, {f"{request.run_id}/control/spawn.json": spawn})
    return spawn


def _call_inputs(call: Any) -> dict[str, int] | None:
    """Per-status input counts of a FunctionCall, or None when unreadable.

    ``FunctionCall.get(timeout=0)`` raises ``TimeoutError`` for every input
    without an output yet, including one Modal already marked failed, so the
    call's own input counts decide whether it is still live.
    """
    import asyncio
    import inspect

    try:
        info = call.logs._get_function_call_info()
        if inspect.iscoroutine(info):
            info = asyncio.run(info)
        counts = {"total": int(info.total_inputs)}
        for name in ("pending", "succeeded", "failed", "timeout", "cancelled"):
            group = getattr(info, f"{name}_inputs")
            counts[name] = int(getattr(group, "total", group))
    except Exception:  # noqa: BLE001 - the counts are best effort.
        return None
    return counts


def _terminal_inputs(counts: Mapping[str, int]) -> str | None:
    """The terminal state of a call whose inputs have all ended, else None."""
    ended = sum(
        counts[name] for name in ("succeeded", "failed", "timeout", "cancelled")
    )
    if counts["total"] < 1 or counts["pending"] > 0 or ended != counts["total"]:
        return None
    for name in ("failed", "timeout", "cancelled"):
        if counts[name]:
            return f"{name}:input"
    return "returned"


def _call_state(function_call_id: str | None) -> str | None:
    if not function_call_id:
        return None
    import modal

    call = modal.FunctionCall.from_id(function_call_id)
    try:
        call.get(timeout=0)
    except TimeoutError:
        counts = _call_inputs(call)
        if counts is None:
            # No output yet and no way to tell whether the input is live.
            return "unverified"
        return _terminal_inputs(counts) or "running"
    except Exception as exc:  # noqa: BLE001 - report the class only.
        name = type(exc).__name__
        return "expired" if name == "OutputExpiredError" else f"failed:{name}"
    return "returned"


# Function-call states that are not an ended call; the run may still be live.
_LIVE_CALL_STATES = frozenset({"running", "unverified"})


def _ended_call_state(call_state: str) -> str:
    """Run state for a controller call that ended without a final marker."""
    if call_state.startswith("cancelled:"):
        return "cancelled"
    if call_state.endswith(":input"):
        # Modal itself marked the input failed or timed out: terminal, and the
        # controller never wrote ``finished.json``.
        return "failed"
    return "lost"


def run_status(
    run_id: str,
    *,
    store: RunStore | None = None,
    call_state: Callable[[str | None], str | None] = _call_state,
) -> dict[str, Any]:
    """Return one run's controller state from its Volume markers."""
    validate_run_id(run_id)
    store = store if store is not None else _volume()
    control = f"{run_id}/control"
    request = _read_json(store, f"{control}/request.json")
    if request is None:
        raise CloudControllerError(f"unknown cloud run: {run_id}")
    spawn = _read_json(store, f"{control}/spawn.json")
    started = _read_json(store, f"{control}/started.json")
    finished = _read_json(store, f"{control}/finished.json")
    summary = _read_json(store, f"{control}/summary.json")
    status: dict[str, Any] = {
        "run_id": run_id,
        "task_id": request.get("task_id"),
        "stages": request.get("stages"),
        "output": request.get("output"),
        "submitted_at": request.get("submitted_at"),
        "state": "finished"
        if finished
        else "running"
        if started
        else "spawned"
        if spawn
        else "submitted",
    }
    if spawn:
        status["function_call_id"] = spawn.get("function_call_id")
    if started:
        status["started_at"] = started.get("started_at")
        status["containment"] = started.get("containment")
    refused = _read_json(store, f"{control}/{RESTART_REFUSED_FILE}")
    if refused and not finished:
        # A rescheduled container refused to rerun the request: the run ended.
        status.update(
            state="lost",
            lost_reason=refused.get("reason"),
            restart_refused_at=refused.get("refused_at"),
            sandbox_cleanup=refused.get("sandbox_cleanup"),
        )
    cancelled = _read_json(store, f"{control}/{CANCELLED_FILE}")
    if cancelled and not finished:
        # Deliberate operator stop, not a failure; a final marker still wins.
        status.update(
            state="cancelled",
            cancelled_at=cancelled.get("cancelled_at"),
            sandbox_cleanup=cancelled.get("sandbox_cleanup"),
        )
    if not finished:
        call = call_state(spawn.get("function_call_id") if spawn else None)
        ended = call is not None and call not in _LIVE_CALL_STATES
        if ended and not refused and not cancelled:
            # The markers above were read before the call state: a controller
            # that committed them and returned in between has finished.
            finished = _read_json(store, f"{control}/finished.json")
            if finished:
                summary = _read_json(store, f"{control}/summary.json")
                status["state"] = "finished"
        if not finished and call is not None:
            status["function_call"] = call
            if ended and not refused and not cancelled:
                # The Function ended without writing its final marker.
                status["state"] = _ended_call_state(call)
    if finished:
        status.update(
            finished_at=finished.get("finished_at"),
            exit_code=finished.get("exit_code"),
            manifest_sha256=finished.get("manifest_sha256"),
        )
    if summary:
        status["summary"] = summary
    progress = _read_json(store, f"{control}/{PROGRESS_FILE}")
    if progress:
        status["progress"] = progress
    retained = _read_json(store, f"{control}/{RETAINED_STAGES_FILE}")
    if retained:
        status["retained_stages"] = {
            **retained,
            "volume_path": f"{run_id}/{STAGE_EVIDENCE_DIRECTORY}",
        }
    scoring = scoring_summary(_read_json(store, f"{control}/{SCORING_FILE}"))
    if scoring:
        status["scoring"] = scoring
        if finished and scoring.get("state") in SCORING_ACTIVE_STATES:
            # `cqb cloud score` is rescoring a finished run.
            status["state"] = "scoring"
            score_spawn = _read_json(store, f"{control}/{SCORE_SPAWN_FILE}")
            state = call_state(
                score_spawn.get("function_call_id") if score_spawn else None
            )
            if state is not None:
                status["score_call"] = state
                if state not in _LIVE_CALL_STATES:
                    status["state"] = "scoring-lost"
    return status


def _cancel_call(function_call_id: str) -> None:
    import modal

    modal.FunctionCall.from_id(function_call_id).cancel(terminate_containers=True)


def cancel_run(
    run_id: str,
    *,
    store: RunStore | None = None,
    call_state: Callable[[str | None], str | None] = _call_state,
    cancel_call: Callable[[str], None] = _cancel_call,
    sandboxes: SandboxApi | None = None,
    upload: Callable[[Mapping[str, Mapping[str, Any]]], None] | None = None,
) -> dict[str, Any]:
    """Stop one run: cancel its controller call and its task sandboxes.

    The controller is cancelled first so it cannot start another sandbox; then
    every sandbox tagged exactly for this run's recorded owners is terminated.
    The result is recorded in ``control/cancelled.json`` and shown as
    ``state=cancelled``. Nothing on the Volume is deleted: stage evidence and
    markers stay as they were. A run that already ended is not marked again;
    one whose controller ended without finishing (lost, failed) still has its
    recorded sandboxes terminated, since those can outlive it.
    """
    store = store if store is not None else _volume()
    reload = getattr(store, "reload", None)
    if callable(reload):
        reload()
    status = run_status(run_id, store=store, call_state=call_state)
    state = status["state"]
    control = f"{run_id}/control"
    owners = (_read_json(store, f"{control}/{SANDBOX_OWNERS_FILE}") or {}).get(
        "owners", []
    )

    def terminate() -> dict[str, Any]:
        try:
            return terminate_run_sandboxes(
                owners, sandboxes if sandboxes is not None else ModalSandboxApi()
            )
        except Exception as exc:  # noqa: BLE001 - retained as a class name only.
            return {"status": "error", "error_type": type(exc).__name__}

    if state == "scoring":
        raise CloudControllerError(
            "run already finished and is being rescored; cancelling a scoring call "
            "is not supported"
        )
    if state in TERMINAL_RUN_STATES:
        result: dict[str, Any] = {
            "run_id": run_id,
            "state": state,
            "outcome": "already-terminal",
        }
        if state in {"lost", "failed"}:
            result["sandbox_cleanup"] = terminate()
        return result
    spawn = _read_json(store, f"{control}/spawn.json")
    call_id = spawn.get("function_call_id") if spawn else None
    if isinstance(call_id, str):
        try:
            cancel_call(call_id)
        except Exception as exc:  # noqa: BLE001 - nothing is recorded as cancelled.
            raise CloudControllerError(
                f"could not cancel the controller call {call_id}: {type(exc).__name__}"
            ) from None
    marker = {
        "run_id": run_id,
        "cancelled_at": _now(),
        "state_before": state,
        "function_call_id": call_id,
        "controller_call": "cancel-requested" if call_id else "none-spawned",
        "sandbox_cleanup": terminate(),
    }
    put = upload if upload is not None else lambda files: _upload_json(store, files)
    put({f"{control}/{CANCELLED_FILE}": marker})
    return {**marker, "state": "cancelled", "outcome": "cancelled"}


def logs_argv(run_id: str, *, follow: bool, store: RunStore | None = None) -> list[str]:
    """``modal app logs`` for this run's controller FunctionCall only."""
    import importlib.util
    import sys

    if importlib.util.find_spec("modal") is None:
        raise CloudControllerError(
            "the Modal SDK is not installed: uv sync --extra modal"
        )
    validate_run_id(run_id)
    store = store if store is not None else _volume()
    spawn = _read_json(store, f"{run_id}/control/spawn.json")
    call_id = spawn.get("function_call_id") if spawn else None
    if not isinstance(call_id, str) or not call_id.startswith("fc-"):
        raise CloudControllerError(f"cloud run has no controller call yet: {run_id}")
    return [
        sys.executable,
        "-m",
        "modal",
        "app",
        "logs",
        APP_NAME,
        "--function-call",
        call_id,
        "--timestamps",
        *(("--follow",) if follow else ("--tail", "1000")),
    ]


def list_runs(store: RunStore | None = None) -> list[str]:
    store = store if store is not None else _volume()
    names = []
    for entry in store.listdir("/"):
        name = PurePosixPath(entry.path).name
        if _RUN_ID.fullmatch(name):
            names.append(name)
    return sorted(names)


def _entry_is_file(entry: Any) -> bool:
    kind = getattr(entry, "type", None)
    return getattr(kind, "name", str(kind)).upper().endswith("FILE")


def fetch_run(run_id: str, output: Path, *, store: RunStore | None = None) -> dict:
    """Download a finished run to its bound path and verify every byte."""
    validate_run_id(run_id)
    store = store if store is not None else _volume()
    control = f"{run_id}/control"
    request = _read_json(store, f"{control}/request.json")
    finished = _read_json(store, f"{control}/finished.json")
    if request is None:
        raise CloudControllerError(f"unknown cloud run: {run_id}")
    if finished is None:
        raise CloudControllerError(
            "cloud run has not finished; check `cqb cloud status`"
        )
    scoring = _read_json(store, f"{control}/{SCORING_FILE}")
    if isinstance(scoring, Mapping) and scoring.get("state") in SCORING_ACTIVE_STATES:
        raise CloudControllerError(
            "cloud run is being scored on Modal; check `cqb cloud status`"
        )
    if not output.is_absolute():
        raise CloudControllerError("--output must be an absolute path")
    if str(output) != request["output"]:
        raise CloudControllerError(
            "--output must equal the run's bound output path "
            f"{request['output']}: retained results bind their absolute path"
        )
    if output.exists() or output.is_symlink():
        raise CloudControllerError(
            "--output must name a new directory that does not exist"
        )
    manifest_bytes = b"".join(store.read_file(f"{control}/manifest.json"))
    if _sha256(manifest_bytes) != finished.get("manifest_sha256"):
        raise CloudControllerError("cloud run manifest digest mismatch")
    manifest = json.loads(manifest_bytes)
    if manifest.get("schema") != MANIFEST_SCHEMA or manifest.get("run_id") != run_id:
        raise CloudControllerError("cloud run manifest identity mismatch")
    files: dict[str, Mapping[str, Any]] = manifest["files"]
    prefix = f"{run_id}/output/"
    remote = {
        entry.path.lstrip("/").removeprefix(prefix)
        for entry in store.listdir(f"{run_id}/output", recursive=True)
        if _entry_is_file(entry)
    }
    if remote != set(files):
        raise CloudControllerError("cloud run output files differ from the manifest")
    attempts = _scoring_attempt_files(store, run_id)
    if any(
        PurePosixPath(relative).is_relative_to(FETCHED_ATTEMPTS) for relative in files
    ):
        raise CloudControllerError("cloud run output collides with scoring attempts")
    for relative in files:
        path = PurePosixPath(relative)
        if path.is_absolute() or ".." in path.parts:
            raise CloudControllerError("cloud run manifest path escapes output")
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.fetch-", dir=output.parent))
    try:
        targets = {
            relative: staging.joinpath(*PurePosixPath(relative).parts)
            for relative in sorted(files)
        }
        attempt_targets = {
            source: staging.joinpath(*PurePosixPath(relative).parts)
            for relative, source in sorted(attempts.items())
        }
        for target in (*targets.values(), *attempt_targets.values()):
            _mkdirs_private(staging, target.parent)
        # Each read is one small Volume round trip, so run them concurrently.
        with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
            pending = [
                pool.submit(_fetch_file, store, prefix + relative, target, meta)
                for relative, target in targets.items()
                for meta in (files[relative],)
            ] + [
                pool.submit(_fetch_attempt_file, store, source, target)
                for source, target in attempt_targets.items()
            ]
            try:
                for future in as_completed(pending):
                    future.result()
            except BaseException:
                pool.shutdown(wait=True, cancel_futures=True)
                raise
        os.chmod(staging, 0o700)
        staging.rename(output)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    fetched = {
        "run_id": run_id,
        "output": str(output),
        "files": len(files),
        "bytes": sum(int(meta["size"]) for meta in files.values()),
        "manifest_sha256": finished["manifest_sha256"],
        "verified": True,
        "exit_code": finished.get("exit_code"),
        # The laptop grades what it fetched, unless the run asked --no-grade
        # or Modal already graded it (`verify_modal_grading` checks that).
        "grading_requested": "--no-grade" not in request.get("argv", ())
        and not modal_graded(output),
        "scoring": scoring_summary(scoring),
        "report_command": f"cqb report {output}",
    }
    if attempts:
        # Archived rescoring states: judge outputs only, outside the manifest.
        fetched["scoring_attempts"] = sorted(
            {PurePosixPath(relative).parts[2] for relative in attempts}
        )
    return fetched


def _missing(exc: BaseException) -> bool:
    return type(exc).__name__ in {"NotFoundError", "FileNotFoundError"}


def _scoring_attempt_files(store: RunStore, run_id: str) -> dict[str, str]:
    """Judge outputs of every archived ``scoring-attempt-NNN`` on the Volume.

    Maps each fetched path (``scoring/attempts/NNN/completion/...``) to its
    Volume path. Only the completion state and each judged stage's input,
    response, receipt, binding and transport accounting are retained; an
    absent attempt or stage simply contributes nothing.
    """
    from codequalitybench.pilot.judge_samples import STAGE_FILES

    try:
        entries = store.listdir(run_id)
    except Exception as exc:  # Modal raises its own NotFoundError.
        if _missing(exc):
            return {}
        raise
    selected: dict[str, str] = {}
    for entry in entries:
        name = PurePosixPath(entry.path.lstrip("/")).name
        match = _SCORING_ATTEMPT.fullmatch(name)
        if match is None or _entry_is_file(entry):
            continue
        completion = f"{run_id}/{name}/completion"
        try:
            found = store.listdir(completion, recursive=True)
        except Exception as exc:
            if _missing(exc):
                continue
            raise
        for item in found:
            if not _entry_is_file(item):
                continue
            source = item.path.lstrip("/")
            parts = PurePosixPath(source.removeprefix(f"{completion}/")).parts
            if parts == ("completion-state.json",) or (
                len(parts) == 3
                and parts[0] == "judge"
                and _ATTEMPT_STAGE.fullmatch(parts[1])
                and parts[2] in STAGE_FILES
            ):
                local = (
                    FETCHED_ATTEMPTS / match.group(1) / "completion" / "/".join(parts)
                )
                selected[local.as_posix()] = source
    return selected


def _fetch_attempt_file(store: RunStore, remote: str, target: Path) -> None:
    """Download one archived judge output; its receipt binding is checked on use."""
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        for chunk in store.read_file(remote):
            stream.write(chunk)


def modal_graded(output: Path) -> bool:
    """Whether the Modal ``grade`` Function completed grading this output."""
    try:
        record = json.loads((output / MODAL_GRADING_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(record, Mapping) and record.get("status") == "graded"


def verify_modal_grading(output: Path) -> list[dict[str, Any]]:
    """Re-check a fetched Modal grading against the fetched records.

    Every byte already matched the manifest; this binds each correctness record
    to its grade, the grade to the Modal containment and the egress proof.
    """
    from codequalitybench.pilot.grading_containment import MODAL_GRADING_CONTAINMENT
    from codequalitybench.pilot.run_grading import CORRECTNESS_FILE

    record = json.loads((output / MODAL_GRADING_FILE).read_text(encoding="utf-8"))
    if (
        record.get("schema") != MODAL_GRADING_SCHEMA
        or record.get("status") != "graded"
        or record.get("containment") != MODAL_GRADING_CONTAINMENT
        or not record.get("egress_probe")
        or not all(item.get("blocked") is True for item in record["egress_probe"])
    ):
        raise CloudControllerError("Modal grading record is not a verified grade")
    scoring = output / SCORING_DIRECTORY
    for path in sorted(output.rglob(CORRECTNESS_FILE)):
        if path.is_relative_to(scoring):
            continue
        correctness = json.loads(path.read_text(encoding="utf-8"))
        grading_path = correctness.get("grading_path")
        outcome = correctness.get("correctness_outcome")
        if grading_path is None:
            if outcome != "not_graded":
                raise CloudControllerError(f"ungraded record claims {outcome}: {path}")
            continue
        grade = json.loads(
            (path.parent / _safe_relative_path(grading_path)).read_text(
                encoding="utf-8"
            )
        )
        if (
            grade.get("source_digest") != correctness.get("source_digest")
            or grade.get("containment") != MODAL_GRADING_CONTAINMENT
            or grade.get("correctness") is not (outcome == "pass")
        ):
            raise CloudControllerError(
                f"Modal grade does not match its correctness record: {path}"
            )
    stages = record.get("stages")
    return [dict(stage) for stage in stages] if isinstance(stages, list) else []


def submit_score(
    run_id: str,
    plan: ScoringPlan,
    repository: Path,
    *,
    store: Any = None,
    rescore: bool = False,
) -> dict[str, Any]:
    """Deploy this revision's App and spawn ``score`` for a finished run.

    ``rescore`` archives the run's retained scoring state on the Volume first,
    so the completion and judge run afresh with this revision's code.
    """
    validate_run_id(run_id)
    if not plan.grading:
        raise CloudControllerError(
            "cqb cloud score needs --score deterministic[,judge]"
        )
    if rescore and not plan.judging:
        raise CloudControllerError(
            "cqb cloud score --rescore needs --score deterministic,judge: only "
            "the judge's report completion produces the analyzer diagnostic"
        )
    import modal

    snapshot = source_snapshot(repository)
    volume = store if store is not None else _volume()
    control = f"{run_id}/control"
    stored = _read_json(volume, f"{control}/request.json")
    if stored is None:
        raise CloudControllerError(f"unknown cloud run: {run_id}")
    if _read_json(volume, f"{control}/finished.json") is None:
        raise CloudControllerError(
            "cloud run has not finished; check `cqb cloud status`"
        )
    scoring = _read_json(volume, f"{control}/{SCORING_FILE}")
    if isinstance(scoring, Mapping) and scoring.get("state") in SCORING_ACTIVE_STATES:
        raise CloudControllerError("cloud run is already being scored")
    # ``score`` opens only the judge's credential when judging, else the run's.
    from codequalitybench.pilot.report_judge_transport import PROVIDER

    secret_names = _deploy_secrets(
        {PROVIDER} if plan.judging else {str(stored["provider"])}
    )
    app, _ = build_app(snapshot, repository, secret_names)
    app.deploy(name=APP_NAME)
    call = modal.Function.from_name(APP_NAME, SCORE_FUNCTION_NAME).spawn(
        run_id, json.dumps(plan.to_dict(), sort_keys=True), rescore
    )
    spawn = {
        "run_id": run_id,
        "function_call_id": call.object_id,
        "function": SCORE_FUNCTION_NAME,
        "plan": plan.to_dict(),
        "rescore": rescore,
        "source_revision": snapshot.revision,
        "spawned_at": _now(),
    }
    _upload_json(volume, {f"{control}/{SCORE_SPAWN_FILE}": spawn})
    return spawn


def _fetch_file(
    store: RunStore, remote: str, target: Path, meta: Mapping[str, Any]
) -> None:
    """Download one manifest file and verify its size and SHA-256."""
    digest = hashlib.sha256()
    size = 0
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        for chunk in store.read_file(remote):
            digest.update(chunk)
            size += len(chunk)
            stream.write(chunk)
    if digest.hexdigest() != meta["sha256"] or size != meta["size"]:
        relative = remote.split("/output/", 1)[-1]
        raise CloudControllerError(f"cloud run file digest mismatch: {relative}")
    os.chmod(target, 0o700 if meta.get("mode", 0) & 0o100 else 0o600)


def _mkdirs_private(root: Path, directory: Path) -> None:
    current = root
    for part in directory.relative_to(root).parts:
        current = current / part
        if not current.exists():
            current.mkdir(mode=0o700)


# Run states that no later status poll will change.
TERMINAL_RUN_STATES = frozenset(
    {"finished", "lost", "failed", "cancelled", "scoring-lost"}
)


def wait_for_finish(
    run_id: str,
    *,
    emit: Callable[[str], None],
    interval: float = 15.0,
    store: RunStore | None = None,
) -> dict[str, Any]:
    """Stream state transitions until the run finishes or is lost."""
    store = store if store is not None else _volume()
    previous = None
    previous_progress = None
    while True:
        reload = getattr(store, "reload", None)
        if callable(reload):
            with contextlib.suppress(Exception):
                reload()
        status = run_status(run_id, store=store)
        if status["state"] != previous:
            emit(f"[{_now()}] cloud run {run_id}: {status['state']}")
            previous = status["state"]
        line = progress_line(status.get("progress"))
        if line is not None and line != previous_progress:
            emit(f"[{_now()}] cloud run {run_id}: {line}")
            previous_progress = line
        if status["state"] in TERMINAL_RUN_STATES:
            return status
        time.sleep(interval)


def progress_line(progress: object) -> str | None:
    """One line for the latest stage in a ``progress.json`` marker."""
    if not isinstance(progress, Mapping) or not progress.get("stages"):
        return None
    stage = progress["stages"][-1]
    return (
        f"stage={stage.get('stage')} state={stage.get('state')} "
        f"started_at={stage.get('started_at')} "
        f"provider_requests={progress.get('provider_requests')} "
        f"api_equivalent_usd={progress.get('api_equivalent_usd')}"
    )


# --- container side --------------------------------------------------------------


def build_manifest(run_id: str, root: Path) -> dict[str, Any]:
    """Hash every regular file under ``root``; symlinks are listed, not followed."""
    files: dict[str, dict[str, Any]] = {}
    symlinks: list[str] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            symlinks.append(relative)
        elif stat.S_ISREG(info.st_mode):
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1 << 20), b""):
                    digest.update(chunk)
            files[relative] = {
                "sha256": digest.hexdigest(),
                "size": info.st_size,
                "mode": stat.S_IMODE(info.st_mode),
            }
    return {
        "schema": MANIFEST_SCHEMA,
        "run_id": run_id,
        "files": files,
        "skipped_symlinks": symlinks,
    }


def _copy_tree(source: Path, target: Path) -> None:
    for path in sorted(source.rglob("*")):
        destination = target / path.relative_to(source)
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            destination.mkdir(parents=True, exist_ok=True)
        elif stat.S_ISREG(info.st_mode):
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, destination)


def _write_marker(path: Path, value: Mapping[str, Any]) -> bytes:
    data = _canonical(value) + b"\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return data


def terminal_summary(document: object) -> dict[str, Any]:
    """Project the credential-free terminal fields of the ``cqb run`` JSON."""
    if not isinstance(document, Mapping):
        return {"outcome": "unknown"}
    summary = {key: document[key] for key in _SUMMARY_FIELDS if key in document}
    stages = document.get("stages")
    if isinstance(stages, list):
        summary["stages"] = [
            {key: stage[key] for key in _STAGE_FIELDS if key in stage}
            for stage in stages
            if isinstance(stage, Mapping)
        ]
    return summary


def operator_environment(
    source: Mapping[str, str], *, runtime_dir: Path
) -> dict[str, str]:
    """Build the credential-free environment of the in-container operator.

    ``runtime_dir`` is the private ``XDG_RUNTIME_DIR`` the operator's broker
    socket requires; a Modal container has no login session to provide one.
    """
    from codequalitybench.pilot.cloud_broker import CLOUD_AUTH_ENV

    environment = {
        "PATH": source.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "UV_PROJECT_ENVIRONMENT": str(IMAGE_VENV),
        "PYTHONDONTWRITEBYTECODE": "1",
        "XDG_RUNTIME_DIR": str(runtime_dir),
    }
    environment.update(
        {name: source[name] for name in CONTAINER_MODAL_NAMES if source.get(name)}
    )
    if CLOUD_AUTH_ENV in environment:
        raise RuntimeError("credential variable reached the operator environment")
    return environment


# --- in-flight markers and refused restarts ---------------------------------------


class SandboxApi(Protocol):
    """List running task sandboxes that carry at least ``tags``."""

    def list(self, tags: Mapping[str, str]) -> Iterable[Any]: ...


class ModalSandboxApi:
    """``modal.Sandbox.list`` over the task-sandbox App only."""

    def list(self, tags: Mapping[str, str]) -> Iterable[Any]:
        import modal
        from modal.exception import NotFoundError

        from codequalitybench.pilot.static_modal import APP_NAME as SANDBOX_APP

        try:
            app = modal.App.lookup(SANDBOX_APP, create_if_missing=False)
        except NotFoundError:
            return []
        return list(modal.Sandbox.list(app_id=app.app_id, tags=dict(tags)))


def _runtime_files(output: Path) -> list[Path]:
    # Stage, stage-attempt and redo directories are at most two levels deep.
    patterns = ("evidence/runtime.json", "*/evidence/runtime.json")
    return sorted({path for pattern in patterns for path in output.glob(pattern)})


def sandbox_owners(output: Path) -> list[dict[str, str]]:
    """Return the task-sandbox owner/run tags of each Modal stage attempt.

    The operator writes each attempt's ``evidence/runtime.json`` before it
    creates that attempt's sandbox. A partially written file is skipped and
    read again on the next scan.
    """
    owners = []
    for path in _runtime_files(output):
        try:
            runtime = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(runtime, Mapping) or runtime.get("task_backend") != "modal":
            continue
        owner = runtime.get("container_owner")
        run_id = runtime.get("run_id")
        run = run_id.rsplit("/", 1)[-1] if isinstance(run_id, str) else ""
        if isinstance(owner, str) and _HEX32.fullmatch(owner) and _HEX32.fullmatch(run):
            owners.append(
                {
                    "owner": owner,
                    "run": run,
                    "directory": path.parent.parent.relative_to(output).as_posix(),
                }
            )
    return owners


def terminate_run_sandboxes(
    owners: Iterable[Mapping[str, str]], api: SandboxApi
) -> dict[str, Any]:
    """Terminate every running task sandbox tagged exactly for these owners.

    A listed sandbox whose tags are not exactly this run's owner/run pair is
    never touched, so sandboxes of other runs are safe.
    """
    from codequalitybench.pilot.static_docker import OWNER_LABEL
    from codequalitybench.pilot.static_modal import RUN_LABEL

    selectors = [
        {OWNER_LABEL: record["owner"], RUN_LABEL: record["run"]} for record in owners
    ]
    terminated: list[str] = []
    untouched: list[str] = []
    for tags in selectors:
        for sandbox in api.list(tags):
            if dict(sandbox.get_tags()) != tags:
                untouched.append(sandbox.object_id)
                continue
            sandbox.terminate()
            sandbox.wait(raise_on_termination=False)
            terminated.append(sandbox.object_id)
    remaining = [
        sandbox.object_id
        for tags in selectors
        for sandbox in api.list(tags)
        if dict(sandbox.get_tags()) == tags and sandbox.poll() is None
    ]
    return {
        "status": "no-owned-sandboxes-recorded"
        if not selectors
        else "owned-sandboxes-remain"
        if remaining
        else "owned-sandbox-absence-verified",
        "owners": len(selectors),
        "terminated": terminated,
        "remaining": remaining,
        "untouched_foreign": untouched,
    }


def refuse_restart(
    run_id: str,
    control: Path,
    *,
    sandboxes: SandboxApi,
    commit: Callable[[], None],
) -> dict[str, Any]:
    """Record a refused controller restart and stop the run's orphaned sandboxes."""
    owners = _read_marker(control / SANDBOX_OWNERS_FILE).get("owners", [])
    try:
        cleanup = terminate_run_sandboxes(owners, sandboxes)
    except Exception as exc:  # noqa: BLE001 - retained as a class name only.
        cleanup = {"status": "error", "error_type": type(exc).__name__}
    marker = {
        "run_id": run_id,
        "refused_at": _now(),
        "reason": RESTART_REFUSED_REASON,
        "sandbox_cleanup": cleanup,
    }
    _write_marker(control / RESTART_REFUSED_FILE, marker)
    commit()
    print(f"restart refused: {RESTART_REFUSED_REASON}; {cleanup['status']}", flush=True)
    return {**marker, "outcome": "controller-restart-refused"}


def _read_marker(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _stage_progress(runtime_path: Path, output: Path) -> dict[str, Any] | None:
    """Request count and API-equivalent cost of one stage attempt so far.

    Reads only the operator's own broker audit and accounting files under the
    attempt's ``evidence/``; the task sandbox never sees them. Before the broker
    writes its final accounting summary the cost is recomputed from the audited
    token counts with the attempt's pinned catalog list prices.
    """
    try:
        runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        started = runtime_path.stat().st_mtime
    except (OSError, ValueError):
        return None
    if not isinstance(runtime, Mapping):
        return None
    evidence = runtime_path.parent
    private = evidence / "broker-private"
    summary = _read_marker(private / "accounting-summary.json")
    requests = 0
    prices: ModelPrices | None
    try:
        prices = ModelPrices.from_config(runtime.get("list_pricing"))
    except PriceUnavailable:
        prices = None
    cost: Decimal | None = None if prices is None else Decimal(0)
    try:
        audit = (private / "broker.audit.jsonl").read_text(encoding="utf-8")
    except OSError:
        audit = ""
    for line in audit.splitlines():
        with contextlib.suppress(ValueError):
            event = json.loads(line)
            if not isinstance(event, Mapping) or "dispatch_id" not in event:
                continue
            requests += 1
            if prices is not None and cost is not None:
                cost += prices.request_cost(
                    input_tokens=int(event.get("input_tokens") or 0),
                    cached_input_tokens=int(event.get("cached_input_tokens") or 0),
                    cache_write_tokens=int(event.get("cache_write_tokens") or 0),
                    output_tokens=int(event.get("output_tokens") or 0),
                )
    finished = bool(summary)
    if finished:
        requests = int(summary.get("request_count") or requests)
        with contextlib.suppress(InvalidOperation, TypeError):
            cost = Decimal(str(summary["cost_usd"]))
    return {
        "stage": runtime.get("lifecycle_stage_id") or "single",
        "directory": evidence.parent.relative_to(output).as_posix(),
        "state": "finished" if finished else "running",
        "started_at": datetime.fromtimestamp(started, UTC).isoformat(),
        "provider_requests": requests,
        "api_equivalent_usd": None if cost is None else format(cost, "f"),
    }


def run_progress(output: Path) -> dict[str, Any]:
    """Per-attempt progress of an in-flight run, oldest attempt first."""
    stages = [
        stage
        for path in _runtime_files(output)
        if (stage := _stage_progress(path, output)) is not None
    ]
    stages.sort(key=lambda stage: stage["started_at"])
    costs = [stage["api_equivalent_usd"] for stage in stages]
    return {
        "stages": stages,
        "provider_requests": sum(stage["provider_requests"] for stage in stages),
        "api_equivalent_usd": None
        if None in costs
        else format(sum((Decimal(cost) for cost in costs), Decimal(0)), "f"),
    }


def _mirror_stage(
    source: Path,
    target: Path,
    seen: dict[Path, tuple[int, int]],
) -> dict[str, int]:
    """Copy one stage directory's regular files into ``target``, incrementally.

    A file is copied again only when its size or mtime changed since the last
    copy; each copy lands through a ``.part`` sibling and an atomic rename so a
    reader of the Volume never sees a torn file. Existing mirrored files are
    only ever overwritten with newer content of the same path, never deleted.
    """
    files = copied_bytes = unmirrored = 0
    for path in sorted(source.rglob("*")):
        try:
            info = path.lstat()
        except OSError:
            unmirrored += 1
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        signature = (info.st_size, info.st_mtime_ns)
        destination = target / path.relative_to(source)
        if seen.get(path) != signature:
            partial = destination.with_name(f".{destination.name}.part")
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, partial)
                os.replace(partial, destination)
            except OSError:
                unmirrored += 1
                continue
            seen[path] = signature
        files += 1
        copied_bytes += signature[0]
    return {"files": files, "bytes": copied_bytes, "unmirrored": unmirrored}


class ControllerWatch:
    """Mirror in-flight run facts from ``output`` to Volume markers.

    A daemon thread rescans every ``interval`` seconds while the operator runs
    and commits the Volume only when a marker changed. Scan errors never stop
    the run; the final scan happens on exit.

    Each stage attempt that finished is also copied under ``mirror`` (default
    ``<run>/stage-evidence``) and listed in ``retained-stages.json``, so the
    stage's source and agent output survive losing this controller before the
    final retained ``output/`` copy exists. The exit scan copies every stage
    attempt still present, finished or not, recording the state it saw.
    """

    def __init__(
        self,
        output: Path,
        control: Path,
        *,
        commit: Callable[[], None],
        interval: float = WATCH_INTERVAL_SECONDS,
        mirror: Path | None = None,
    ) -> None:
        self.output = output
        self.control = control
        self.commit = commit
        self.interval = interval
        self.mirror = (
            mirror if mirror is not None else control.parent / STAGE_EVIDENCE_DIRECTORY
        )
        self._written: dict[str, bytes] = {}
        self._seen: dict[Path, tuple[int, int]] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._loop, name="ffb-controller-watch", daemon=True
        )

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        self._thread.join()
        with contextlib.suppress(Exception):
            self.observe(final=True)

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            with contextlib.suppress(Exception):
                self.observe()

    def _retain_stages(
        self, progress: Mapping[str, Any], *, final: bool
    ) -> dict[str, Any] | None:
        stages = []
        for stage in progress["stages"]:
            if stage["state"] != "finished" and not final:
                continue
            directory = stage["directory"]
            counts = _mirror_stage(
                self.output / directory, self.mirror / directory, self._seen
            )
            stages.append(
                {
                    "directory": directory,
                    "stage": stage["stage"],
                    "state": stage["state"],
                    **counts,
                }
            )
        return {"stages": stages} if stages else None

    def markers(self, *, final: bool = False) -> dict[str, dict[str, Any]]:
        markers: dict[str, dict[str, Any]] = {}
        owners = sandbox_owners(self.output)
        if owners:
            markers[SANDBOX_OWNERS_FILE] = {"owners": owners}
        progress = run_progress(self.output)
        if progress["stages"]:
            markers[PROGRESS_FILE] = progress
            # The stage evidence lands before the markers that name it.
            retained = self._retain_stages(progress, final=final)
            if retained is not None:
                markers[RETAINED_STAGES_FILE] = retained
        return markers

    def observe(self, *, final: bool = False) -> None:
        changed = False
        for name, value in self.markers(final=final).items():
            data = _canonical(value) + b"\n"
            if self._written.get(name) != data:
                _write_marker(self.control / name, value)
                self._written[name] = data
                changed = True
                if name == PROGRESS_FILE:
                    # The controller's own log line, for ``cqb cloud logs``.
                    print(progress_line(value), flush=True)
        if changed:
            self.commit()


# --- Modal-side scoring -------------------------------------------------------------


def _safe_relative_path(relative: object) -> str:
    path = PurePosixPath(str(relative))
    if not isinstance(relative, str) or path.is_absolute() or ".." in path.parts:
        raise CloudControllerError("scoring transfer path escapes the output")
    return relative


def pack_tree(root: Path, relatives: Iterable[str] | None = None) -> bytes:
    """Tar regular files under ``root`` (all, or the given relative paths)."""
    if relatives is None:
        paths = [
            path
            for path in sorted(root.rglob("*"))
            if stat.S_ISREG(path.lstat().st_mode)
        ]
    else:
        paths = [root / _safe_relative_path(item) for item in sorted(relatives)]
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for path in paths:
            archive.add(
                path, arcname=path.relative_to(root).as_posix(), recursive=False
            )
    data = buffer.getvalue()
    if len(data) > MAX_SCORING_TRANSFER_BYTES:
        raise CloudControllerError("run output is too large to score on Modal")
    return data


def unpack_tree(data: bytes, root: Path) -> None:
    """Extract a ``pack_tree`` archive; only regular files inside ``root``."""
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r") as archive:
        members = archive.getmembers()
        for member in members:
            _safe_relative_path(member.name)
            if not (member.isfile() or member.isdir()):
                raise CloudControllerError("scoring transfer holds a non-file entry")
        archive.extractall(root, members=members, filter="data")


def _judge_request(plan: ScoringPlan) -> Any:
    from codequalitybench.pilot.cloud_judging import JudgeRequest

    return JudgeRequest(
        model=str(plan.judge_model),
        effort=str(plan.judge_effort),
        usd_cap=Decimal(str(plan.judge_usd_cap)),
    )


def _grade_output(output: Path, repository: Path) -> list[dict[str, Any]]:
    from codequalitybench import cli

    # Private evaluator assets never enter the image: babel records not_graded.
    return cli._grade_fetched(output, repository, None)


def _prepare_judge(output: Path, scoring_root: Path, plan: ScoringPlan) -> Any:
    from codequalitybench.pilot.cloud_judging import prepare_judge

    return prepare_judge(output, scoring_root, _judge_request(plan))


def grade(request_json: str, input_digest: str) -> Iterator[dict[str, Any] | bytes]:
    """Modal ``grade`` Function body: network blocked, no secrets, Volume read-only.

    A generator, so no result part reaches Modal's blob storage (see
    ``grade_parts``); the controller reads it with ``assemble_grade``.
    """
    import modal

    request = CloudRunRequest.from_json(request_json)
    # The fresh container already sees the controller's commit; reload anyway
    # and let the manifest digest decide.
    modal.Volume.from_name(VOLUME_NAME).reload()
    yield from grade_parts(
        grade_in_container(
            request,
            input_digest,
            input_root=Path(GRADE_INPUT_MOUNT)
            / validate_run_id(request.run_id)
            / GRADE_INPUT_DIRECTORY,
            repository=Path(str(IMAGE_REPOSITORY)),
        )
    )


def tree_digest(files: Mapping[str, Any]) -> str:
    """SHA-256 of a ``build_manifest`` file table (path, size, mode, sha256)."""
    return _sha256(_canonical(files))


def _stage_tree(source: Path, target: Path) -> None:
    """Copy directories and regular files with their permission bits.

    Symlinks and special files are skipped, never followed.
    """
    for path in sorted(source.rglob("*")):
        destination = target / path.relative_to(source)
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            destination.mkdir(parents=True, exist_ok=True)
        elif stat.S_ISREG(info.st_mode):
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, destination, follow_symlinks=False)
            destination.chmod(stat.S_IMODE(info.st_mode) & 0o777)


def _remove_staged(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def grade_in_container(
    request: CloudRunRequest,
    input_digest: str,
    *,
    input_root: Path,
    repository: Path,
    probe: Callable[[], list[dict[str, Any]]] | None = None,
    grade_output: Callable[[Path, Path], list[dict[str, Any]]] = _grade_output,
    prepare: Callable[[Path, Path, ScoringPlan], Any] = _prepare_judge,
    scoring_root: Path | None = None,
) -> dict[str, Any]:
    """Grade the staged run output at its bound path and return only what changed.

    Outbound connections are tried first; if any succeeds nothing is graded.
    The output staged under ``input_root`` (read-only) is copied to the bound
    path and graded only if its manifest digest is ``input_digest``.
    Grading and the judge's analyzer preparation run inside
    ``network_blocked_function``, so every grade records the Modal containment.
    """
    from codequalitybench.pilot import grading_containment as containment

    output = Path(request.output)
    scoring_root = (
        scoring_root
        if scoring_root is not None
        else Path(VOLUME_MOUNT) / request.run_id / SCORING_DIRECTORY
    )
    egress = (probe or containment.probe_egress)()
    record: dict[str, Any] = {
        "schema": MODAL_GRADING_SCHEMA,
        "run_id": request.run_id,
        "function": GRADE_FUNCTION_NAME,
        "network": "modal-block-network",
        "secrets": [],
        "volumes": [
            {"name": VOLUME_NAME, "mount": GRADE_INPUT_MOUNT, "read_only": True}
        ],
        "input_manifest_sha256": input_digest,
        "egress_probe": egress,
        "started_at": _now(),
    }
    with contextlib.suppress(Exception):
        record["grader_source_revision"] = source_revision(repository)
    empty = {"deleted": [], "output_tar": b"", "scoring_tar": b""}
    if not egress or not all(item.get("blocked") is True for item in egress):
        return {**record, **empty, "status": "refused", "reason": "network-not-blocked"}
    if output.exists() or output.is_symlink():
        return {**record, **empty, "status": "error", "reason": "output-path-exists"}
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    output.mkdir(mode=0o700)
    if input_root.is_symlink() or not input_root.is_dir():
        return {**record, **empty, "status": "error", "reason": "input-missing"}
    _stage_tree(input_root, output)
    before = build_manifest(request.run_id, output)["files"]
    if tree_digest(before) != input_digest:
        return {
            **record,
            **empty,
            "status": "error",
            "reason": "input-manifest-mismatch",
        }
    judge_prepare: Any = None
    with containment.network_blocked_function(probe=lambda: egress):
        record["containment"] = containment.grading_containment()
        try:
            record["stages"] = grade_output(output, repository)
            record["status"] = "graded"
        except Exception as exc:  # noqa: BLE001 - recorded, never raised.
            record.update(status="error", reason=_reason(exc))
        if record["status"] == "graded" and request.scoring.judging:
            try:
                judge_prepare = prepare(output, scoring_root, request.scoring)
            except Exception as exc:  # noqa: BLE001 - the judge stage reports it.
                judge_prepare = {"judge_status": "error", "reason": _reason(exc)}
    record["finished_at"] = _now()
    _write_marker(output / MODAL_GRADING_FILE, record)
    after = build_manifest(request.run_id, output)["files"]
    changed = [
        relative
        for relative, meta in after.items()
        if (before.get(relative) or {}).get("sha256") != meta["sha256"]
    ]
    return {
        **record,
        "judge_prepare": judge_prepare,
        "deleted": sorted(set(before) - set(after)),
        "output_tar": pack_tree(output, changed),
        "scoring_tar": pack_tree(scoring_root) if scoring_root.is_dir() else b"",
    }


_GRADE_PAYLOADS = ("output_tar", "scoring_tar")


def grade_parts(result: Mapping[str, Any]) -> Iterator[dict[str, Any] | bytes]:
    """Split a grade result into parts Modal passes inline.

    A header with the byte sizes comes first, then the JSON record (every
    non-tar field) and each tar in parts of at most ``GRADE_PART_BYTES``.
    """
    record = _canonical(
        {key: value for key, value in result.items() if key not in _GRADE_PAYLOADS}
    )
    payloads = [record, *(bytes(result.get(key) or b"") for key in _GRADE_PAYLOADS)]
    yield {"schema": GRADE_PARTS_SCHEMA, "sizes": [len(item) for item in payloads]}
    for payload in payloads:
        for start in range(0, len(payload), GRADE_PART_BYTES):
            yield payload[start : start + GRADE_PART_BYTES]


def assemble_grade(parts: Iterable[object]) -> dict[str, Any]:
    """Rebuild the ``grade_in_container`` result from ``grade_parts``."""
    iterator = iter(parts)
    header = next(iterator, None)
    sizes = header.get("sizes") if isinstance(header, Mapping) else None
    if (
        not isinstance(header, Mapping)
        or header.get("schema") != GRADE_PARTS_SCHEMA
        or not isinstance(sizes, list)
        or len(sizes) != 1 + len(_GRADE_PAYLOADS)
        or not all(type(size) is int and size >= 0 for size in sizes)
    ):
        raise CloudControllerError("grade Function returned no valid parts header")
    payloads: list[bytes] = []
    for size in sizes:
        buffer = bytearray()
        while len(buffer) < size:
            part = next(iterator, None)
            if not isinstance(part, bytes) or len(buffer) + len(part) > size:
                raise CloudControllerError("grade Function parts do not match sizes")
            buffer += part
        payloads.append(bytes(buffer))
    if next(iterator, None) is not None:
        raise CloudControllerError("grade Function returned extra parts")
    record = json.loads(payloads[0])
    if not isinstance(record, dict):
        raise CloudControllerError("grade Function record is not an object")
    return {**record, **dict(zip(_GRADE_PAYLOADS, payloads[1:], strict=True))}


def _reason(exc: BaseException) -> str:
    detail = str(exc).splitlines()[0][:240] if str(exc) else ""
    return f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__


def _remote_grade(request_json: str, input_digest: str) -> Mapping[str, Any]:
    import modal

    function = modal.Function.from_name(APP_NAME, GRADE_FUNCTION_NAME)
    return assemble_grade(function.remote_gen(request_json, input_digest))


def _run_judge(
    output: Path,
    scoring_root: Path,
    plan: ScoringPlan,
    *,
    auth_file: Path | None,
    commit: Callable[[], None],
) -> Mapping[str, Any]:
    from codequalitybench.pilot.cloud_judging import run_judge

    return run_judge(
        output, scoring_root, _judge_request(plan), auth_file=auth_file, commit=commit
    )


_GRADING_RECORD_FIELDS = (
    "status",
    "reason",
    "containment",
    "network",
    "egress_probe",
    "stages",
    "grader_source_revision",
    "started_at",
    "finished_at",
)


def score_output(
    request: CloudRunRequest,
    output: Path,
    run_root: Path,
    *,
    auth_file: Path | None,
    commit: Callable[[], None],
    grade_call: Callable[[str, str], Mapping[str, Any]] = _remote_grade,
    judge: Callable[..., Mapping[str, Any]] = _run_judge,
    archived_attempt: str | None = None,
    final_state: str = "finished",
) -> dict[str, Any]:
    """Grade ``output`` on the network-blocked Function, then maybe judge it.

    Runs in the controller (or ``score``) container. ``output`` is staged on
    the Volume under ``run_root/grade-input`` for the grade Function, which
    mounts it read-only; the staged copy is removed afterwards. Grading
    results are applied to ``output``; the judge's durable state lives on the
    Volume under ``run_root/scoring`` and is copied into ``output/scoring`` for
    fetch.
    Never raises for grading or judge failures: they are recorded.
    """
    plan = request.scoring
    control = run_root / "control"
    scoring_root = run_root / SCORING_DIRECTORY
    judged_before = scoring_root.exists()
    _write_marker(
        control / SCORING_FILE,
        {"state": "grading", "plan": plan.to_dict(), "started_at": _now()},
    )
    print(f"scoring run {request.run_id}: grading on Modal", flush=True)
    stale = output / SCORING_DIRECTORY
    if stale.is_dir() and not stale.is_symlink():
        shutil.rmtree(stale)
    grading: dict[str, Any]
    staged = run_root / GRADE_INPUT_DIRECTORY
    try:
        try:
            _remove_staged(staged)
            _stage_tree(output, staged)
            files = build_manifest(request.run_id, staged)["files"]
            if (
                sum(item["size"] for item in files.values())
                > MAX_SCORING_TRANSFER_BYTES
            ):
                raise CloudControllerError("run output is too large to score on Modal")
            input_digest = tree_digest(files)
            # The grade Function's read-only mount sees only committed Volume state.
            commit()
            result = grade_call(request.to_json(), input_digest)
        finally:
            with contextlib.suppress(OSError):
                _remove_staged(staged)
        for relative in result.get("deleted", ()):
            (output / _safe_relative_path(relative)).unlink(missing_ok=True)
        if result.get("output_tar"):
            unpack_tree(result["output_tar"], output)
        grading = {key: result.get(key) for key in _GRADING_RECORD_FIELDS}
    except Exception as exc:  # noqa: BLE001 - recorded, never raised.
        result = {}
        grading = {
            "status": "error",
            "reason": f"grade-function-failed: {_reason(exc)}",
        }
    judge_record: Mapping[str, Any] | None = None
    if plan.judging:
        prepared = result.get("judge_prepare")
        if grading.get("status") != "graded":
            judge_record = {
                "judge_status": "skipped",
                "reason": "grading-not-completed",
            }
        elif (
            judged_before
            and not (scoring_root / "completion" / "completion-state.json").is_file()
        ):
            # Only a prepared completion lets the judge prove what was sent.
            judge_record = {
                "judge_status": "error",
                "reason": "judge-state-already-exists-for-run",
            }
        elif (
            not judged_before
            and isinstance(prepared, Mapping)
            and prepared.get("judge_status") in {"error", "skipped"}
        ):
            judge_record = prepared
        else:
            # A retained judge state is resumed, never replaced: the judge
            # resends only when it proves no earlier request left (at most once).
            if not judged_before and result.get("scoring_tar"):
                unpack_tree(result["scoring_tar"], scoring_root)
            _write_marker(
                control / SCORING_FILE,
                {
                    "state": "judging",
                    "plan": plan.to_dict(),
                    "grading": grading,
                    "started_at": _now(),
                },
            )
            commit()
            print(f"scoring run {request.run_id}: judging", flush=True)
            try:
                judge_record = dict(
                    judge(
                        output,
                        scoring_root,
                        plan,
                        auth_file=auth_file,
                        commit=commit,
                    )
                )
            except Exception as exc:  # noqa: BLE001 - recorded, never raised.
                judge_record = {"judge_status": "error", "reason": _reason(exc)}
    if scoring_root.is_dir():
        _copy_tree(scoring_root, output / SCORING_DIRECTORY)
    scoring = {
        "state": final_state,
        "plan": plan.to_dict(),
        "grading": grading,
        "judge": judge_record,
        "finished_at": _now(),
    }
    if archived_attempt is not None:
        scoring["archived_attempt"] = archived_attempt
    _write_marker(control / SCORING_FILE, scoring)
    commit()
    print(
        f"scoring run {request.run_id}: grading={grading.get('status')}"
        + (f" judge={judge_record.get('judge_status')}" if judge_record else ""),
        flush=True,
    )
    return scoring


def scoring_summary(scoring: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The compact status view of a ``scoring.json`` marker."""
    if not isinstance(scoring, Mapping):
        return None

    def section(key: str) -> Mapping[str, Any]:
        value = scoring.get(key)
        return value if isinstance(value, Mapping) else {}

    grading, plan = section("grading"), section("plan")
    judge = section("judge") if isinstance(scoring.get("judge"), Mapping) else None
    summary: dict[str, Any] = {
        "state": scoring.get("state"),
        "score": plan.get("score"),
        "grading": grading.get("status"),
    }
    if grading.get("reason"):
        summary["grading_reason"] = grading["reason"]
    if grading.get("containment"):
        summary["containment"] = grading["containment"]
    if scoring.get("archived_attempt"):
        summary["archived_attempt"] = scoring["archived_attempt"]
    if judge is not None:
        summary["judge"] = judge.get("judge_status")
        for key in ("reason", "api_equivalent_usd"):
            if judge.get(key) is not None:
                summary[f"judge_{key}"] = judge[key]
    return summary


def archive_scoring(run_root: Path) -> str | None:
    """Move a retained ``scoring`` state aside as the next immutable attempt.

    The judge resumes a retained state and never replaces it, so a rescore with
    newer code needs a fresh one. Nothing is deleted: the earlier state, with
    its judge packets, responses and spend, stays on the Volume as
    ``scoring-attempt-NNN``. Returns that name, or ``None`` when nothing was
    retained.
    """
    scoring_root = run_root / SCORING_DIRECTORY
    if scoring_root.is_symlink():
        raise CloudControllerError("retained scoring state is a symlink")
    if not scoring_root.exists():
        return None
    if not scoring_root.is_dir():
        raise CloudControllerError("retained scoring state is not a directory")
    for index in range(1, 1000):
        name = f"{SCORING_ATTEMPT_PREFIX}{index:03d}"
        archived = run_root / name
        if not archived.exists() and not archived.is_symlink():
            scoring_root.rename(archived)
            return name
    raise CloudControllerError("too many archived scoring attempts")


def archive_fetched_scoring(output: Path) -> str | None:
    """Move a fetched run's current judge state to ``scoring/attempts/NNN``.

    The local counterpart of :func:`archive_scoring`, in the layout
    ``cqb cloud fetch`` writes. Nothing is deleted. Returns the attempt name,
    or ``None`` when there is no current judge state.
    """
    scoring_root = output / SCORING_DIRECTORY
    if scoring_root.is_symlink():
        raise CloudControllerError("fetched scoring state is a symlink")
    if not scoring_root.is_dir():
        return None
    current = [
        path for path in scoring_root.iterdir() if path.name != FETCHED_ATTEMPTS.name
    ]
    if not current:
        return None
    attempts = output / FETCHED_ATTEMPTS
    attempts.mkdir(exist_ok=True)
    for index in range(1, 1000):
        archived = attempts / f"{index:03d}"
        if not archived.exists() and not archived.is_symlink():
            archived.mkdir()
            for path in current:
                path.rename(archived / path.name)
            return archived.name
    raise CloudControllerError("too many archived scoring attempts")


def judge_fetched(
    output: Path,
    plan: ScoringPlan,
    *,
    auth_file: Path,
    repository: Path,
    rescore: bool = False,
) -> dict[str, Any]:
    """Judge an already fetched, graded run on this host; no Modal call.

    The judge state lives in ``output/scoring`` and keeps the at-most-once
    reservation: a run that already has one is refused unless ``rescore``
    archives it first. The fetched receipt's scoring summary is updated.
    """
    from codequalitybench.pilot.cloud_judging import run_judge

    receipt_path = output / RECEIPT_FILE
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    archived = archive_fetched_scoring(output) if rescore else None
    record = dict(
        run_judge(
            output,
            output / SCORING_DIRECTORY,
            _judge_request(plan),
            auth_file=auth_file,
            repository=repository,
        )
    )
    previous = receipt.get("scoring")
    summary = {
        key: value
        for key, value in (previous if isinstance(previous, Mapping) else {}).items()
        if not key.startswith("judge")
    }
    summary.update(score=plan.score, judge=record.get("judge_status"), judged_on="host")
    for key in ("reason", "api_equivalent_usd"):
        if record.get(key) is not None:
            summary[f"judge_{key}"] = record[key]
    if archived is not None:
        summary["archived_attempt"] = archived
    _write_marker(receipt_path, {**receipt, "scoring": summary})
    return record


def score(run_id: str, plan_json: str, rescore: bool = False) -> dict[str, Any]:
    """Modal ``score`` Function body: score an already finished run."""
    import functools

    import modal

    from codequalitybench.pilot.cloud_broker import cloud_credential_session
    from codequalitybench.pilot.report_judge_transport import PROVIDER

    volume_root = Path(VOLUME_MOUNT)
    stored = json.loads(
        (volume_root / validate_run_id(run_id) / "control/request.json").read_text()
    )
    plan = ScoringPlan.from_dict(json.loads(plan_json))
    # Scoring uses the credential only for the judge, which always calls the
    # judge provider, so an OpenRouter run is judged with the pushed OAuth Secret.
    provider = PROVIDER if plan.judging else stored["provider"]
    volume = modal.Volume.from_name(VOLUME_NAME)
    return score_in_container(
        run_id,
        plan,
        volume_root=volume_root,
        credential_session=functools.partial(
            cloud_credential_session, CREDENTIAL_WORKDIR, provider=provider
        ),
        commit=volume.commit,
        rescore=rescore,
    )


def score_in_container(
    run_id: str,
    plan: ScoringPlan,
    *,
    volume_root: Path,
    credential_session: Callable[..., contextlib.AbstractContextManager[Any]],
    commit: Callable[[], None],
    grade_call: Callable[[str, str], Mapping[str, Any]] = _remote_grade,
    judge: Callable[..., Mapping[str, Any]] = _run_judge,
    rescore: bool = False,
) -> dict[str, Any]:
    """Re-materialize a finished run at its bound path, score it, re-retain it.

    With ``rescore`` a retained scoring state is first archived (never deleted)
    so the completion and judge run afresh with the current code, under a new
    reservation and cap.
    """
    # Modal mounts the Volume as a symlink (/runs -> /__modal/volumes/<id>); the
    # judge refuses any path whose resolution differs, so work on the real path.
    run_root = volume_root.resolve() / validate_run_id(run_id)
    control = run_root / "control"
    stored = json.loads((control / "request.json").read_text(encoding="utf-8"))
    finished_path = control / "finished.json"
    if not finished_path.is_file():
        return {"run_id": run_id, "outcome": "run-not-finished"}
    if not plan.grading:
        return {"run_id": run_id, "outcome": "nothing-to-score"}
    if rescore and not plan.judging:
        return {"run_id": run_id, "outcome": "rescore-needs-judge"}
    request = CloudRunRequest(
        run_id=run_id,
        source_revision=stored["source_revision"],
        argv=tuple(stored["argv"]),
        task_id=stored["task_id"],
        stages=stored["stages"],
        provider=stored["provider"],
        output=stored["output"],
        config_digest=stored["config_digest"],
        timeout_seconds=stored["timeout_seconds"],
        scoring=plan,
    )
    output = Path(request.output)
    retained = run_root / "output"
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    archived_attempt = archive_scoring(run_root) if rescore else None
    _copy_tree(retained, output)
    workspace = Path(tempfile.mkdtemp(prefix="ffb-score-", dir=WORKSPACE_ROOT))
    try:
        with credential_session(
            evidence_path=workspace / "cloud-credential.json"
        ) as handle:
            scoring = score_output(
                request,
                output,
                run_root,
                auth_file=handle.auth_file,
                commit=commit,
                grade_call=grade_call,
                judge=judge,
                archived_attempt=archived_attempt,
                final_state="retaining",
            )
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
    scoring = {**scoring, "state": "finished"}
    summary = scoring_summary(scoring)
    receipt_path = output / RECEIPT_FILE
    if receipt_path.is_file() and not receipt_path.is_symlink():
        # The controller's receipt still carries the earlier attempt's scoring.
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        _write_marker(receipt_path, {**receipt, "scoring": summary})
    shutil.rmtree(retained)
    _copy_tree(output, retained)
    retained.mkdir(parents=True, exist_ok=True)
    manifest_bytes = _write_marker(
        control / "manifest.json", build_manifest(run_id, output)
    )
    finished = json.loads(finished_path.read_text(encoding="utf-8"))
    _write_marker(
        finished_path,
        {
            **finished,
            "manifest_sha256": _sha256(manifest_bytes),
            "scoring": summary,
            "rescored_at": _now(),
        },
    )
    # Only now may status and fetch treat the rescore as done.
    _write_marker(control / SCORING_FILE, scoring)
    commit()
    return {"run_id": run_id, "scoring": summary}


def run(request_json: str) -> dict[str, Any]:
    """Modal Function body: one bounded operator run, retained to the Volume.

    No subprocess starts before ``cloud_credential_session`` has scrubbed the
    Secret variable from this process.
    """
    import functools

    import modal

    from codequalitybench.pilot.cloud_broker import cloud_credential_session
    from codequalitybench.pilot.report_judge_transport import PROVIDER

    request = CloudRunRequest.from_json(request_json)
    volume = modal.Volume.from_name(VOLUME_NAME)
    return execute_in_container(
        request,
        credential_session=functools.partial(
            cloud_credential_session,
            CREDENTIAL_WORKDIR,
            provider=request.provider,
            judge_provider=PROVIDER if request.scoring.judging else None,
        ),
        volume_root=Path(VOLUME_MOUNT),
        repository=Path(str(IMAGE_REPOSITORY)),
        commit=volume.commit,
    )


def execute_in_container(
    request: CloudRunRequest,
    *,
    credential_session: Callable[..., contextlib.AbstractContextManager[Any]],
    volume_root: Path,
    repository: Path,
    commit: Callable[[], None],
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    environ: Mapping[str, str] | None = None,
    sandboxes: SandboxApi | None = None,
    watch_interval: float = WATCH_INTERVAL_SECONDS,
    grade_call: Callable[[str, str], Mapping[str, Any]] = _remote_grade,
    judge: Callable[..., Mapping[str, Any]] = _run_judge,
) -> dict[str, Any]:
    """Run the operator subprocess and retain its output with status markers.

    With a scoring plan, the output is graded on the network-blocked ``grade``
    Function and optionally judged here before it is retained.
    """
    environ = os.environ if environ is None else environ
    # Real path: the Volume mount is a symlink the judge's file checks refuse.
    run_root = volume_root.resolve() / request.run_id
    control = run_root / "control"
    started_path = control / "started.json"
    if (control / "finished.json").exists():
        # A duplicate delivery of a finished request: nothing to clean up.
        return {"run_id": request.run_id, "outcome": "controller-restart-refused"}
    if started_path.exists():
        # One attempt: a rescheduled container never reruns the request.
        return refuse_restart(
            request.run_id,
            control,
            sandboxes=sandboxes if sandboxes is not None else ModalSandboxApi(),
            commit=commit,
        )
    workspace = Path(tempfile.mkdtemp(prefix="ffb-controller-", dir=WORKSPACE_ROOT))
    evidence_path = workspace / "cloud-credential.json"
    exit_code = 1
    document: object = None
    revision: str | None = None
    scoring: Mapping[str, Any] | None = None
    output = Path(request.output)
    try:
        with credential_session(evidence_path=evidence_path) as handle:
            revision = source_revision(repository)
            _write_marker(
                started_path,
                {
                    "run_id": request.run_id,
                    "started_at": _now(),
                    "source_revision": revision,
                    "containment": handle.containment,
                },
            )
            commit()
            print(f"controller started run {request.run_id}", flush=True)
            if revision != request.source_revision:
                raise RuntimeError("controller image revision differs from request")
            _verify_resolved_config(request, repository)
            # The run binds the operator's absolute --output path; its parent
            # exists on the laptop but not in the controller image.
            output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            runtime_dir = workspace / "runtime"
            runtime_dir.mkdir(mode=0o700)
            with ControllerWatch(
                output, control, commit=commit, interval=watch_interval
            ):
                completed = runner(
                    [
                        str(IMAGE_VENV / "bin" / "cqb"),
                        *operator_argv(
                            request, repository=repository, auth_file=handle.auth_file
                        ),
                    ],
                    env=operator_environment(environ, runtime_dir=runtime_dir),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=request.timeout_seconds
                    - request.scoring.timeout_seconds
                    - TIMEOUT_MARGIN_SECONDS // 2,
                    check=False,
                )
            exit_code = completed.returncode
            with contextlib.suppress(ValueError):
                document = json.loads(completed.stdout)
            control.mkdir(parents=True, exist_ok=True)
            (control / "controller.stderr.log").write_bytes(
                completed.stderr.encode()[-MAX_LOG_BYTES:]
            )
            if request.scoring.grading and output.is_dir() and not output.is_symlink():
                try:
                    scoring = score_output(
                        request,
                        output,
                        run_root,
                        auth_file=handle.judge_auth_file,
                        commit=commit,
                        grade_call=grade_call,
                        judge=judge,
                    )
                except Exception as exc:  # noqa: BLE001 - the run result stands.
                    scoring = {"state": "error", "reason": _reason(exc)}
                    _write_marker(control / SCORING_FILE, scoring)
    except subprocess.TimeoutExpired:
        exit_code = 124
        document = {"outcome": "failed", "terminal_reason": "controller-timeout"}
    except Exception as exc:  # noqa: BLE001 - retained as a class name only.
        document = {"outcome": "failed", "error_type": type(exc).__name__}
    credential: Any = None
    with contextlib.suppress(OSError, ValueError):
        credential = json.loads(evidence_path.read_text())
    shutil.rmtree(workspace, ignore_errors=True)
    summary = terminal_summary(document)
    receipt = {
        "run_id": request.run_id,
        "controller": "modal",
        "app": APP_NAME,
        "function": FUNCTION_NAME,
        "source_revision": revision,
        "containment": credential.get("containment")
        if isinstance(credential, Mapping)
        else None,
        "credential": credential,
        "exit_code": exit_code,
    }
    if request.scoring.grading:
        receipt["scoring"] = scoring_summary(scoring) or {"state": "not-run"}
    retained = run_root / "output"
    if output.is_dir() and not output.is_symlink():
        _write_marker(output / RECEIPT_FILE, receipt)
        _copy_tree(output, retained)
        manifest = build_manifest(request.run_id, output)
    else:
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "run_id": request.run_id,
            "files": {},
            "skipped_symlinks": [],
        }
    retained.mkdir(parents=True, exist_ok=True)
    manifest_bytes = _write_marker(control / "manifest.json", manifest)
    if isinstance(document, Mapping):
        _write_marker(control / "ffb-run.json", document)
    _write_marker(control / "summary.json", summary)
    _write_marker(control / "exit.json", {"exit_code": exit_code})
    _write_marker(
        control / "finished.json",
        {
            **receipt,
            "finished_at": _now(),
            "manifest_sha256": _sha256(manifest_bytes),
        },
    )
    commit()
    print(f"controller finished run {request.run_id} exit_code={exit_code}", flush=True)
    return {**receipt, "summary": summary}


def _verify_resolved_config(request: CloudRunRequest, repository: Path) -> None:
    """Re-resolve the request argv in the image and bind it to the laptop's."""
    from codequalitybench import cli

    arguments = cli.build_parser().parse_args(
        ["run", *request.argv, "--backend", "modal", "--repository", str(repository)]
    )
    profile, overridden = cli._profile_for_run(arguments)
    config = cli._run_config(arguments, profile, overridden)
    if config_digest(config) != request.config_digest:
        raise RuntimeError("resolved run config differs from the submitted request")


def iter_status_lines(status: Mapping[str, Any]) -> Iterator[str]:
    yield f"run_id={status['run_id']} state={status['state']}"
    for key in (
        "task_id",
        "stages",
        "output",
        "submitted_at",
        "started_at",
        "finished_at",
        "containment",
        "function_call",
        "exit_code",
        "lost_reason",
        "restart_refused_at",
        "score_call",
        "cancelled_at",
    ):
        if status.get(key) is not None:
            yield f"  {key}={status[key]}"
    scoring = status.get("scoring")
    if isinstance(scoring, Mapping):
        yield "  scoring " + " ".join(f"{k}={v}" for k, v in scoring.items())
    progress = status.get("progress")
    line = progress_line(progress)
    if line is not None and isinstance(progress, Mapping):
        yield f"  progress {line}"
        if status["state"] == "running" and status.get("started_at"):
            with contextlib.suppress(ValueError, TypeError):
                started = datetime.fromisoformat(status["started_at"])
                elapsed = int((datetime.now(UTC) - started).total_seconds())
                yield f"  elapsed_seconds={elapsed}"
        for stage in progress["stages"][:-1]:
            yield (
                f"  earlier stage={stage.get('stage')} state={stage.get('state')} "
                f"provider_requests={stage.get('provider_requests')} "
                f"api_equivalent_usd={stage.get('api_equivalent_usd')}"
            )
    retained = status.get("retained_stages")
    if isinstance(retained, Mapping):
        yield f"  retained_stages volume_path={retained.get('volume_path')}"
        for stage in retained.get("stages", ()):
            yield "    retained " + " ".join(f"{k}={v}" for k, v in stage.items())
    cleanup = status.get("sandbox_cleanup")
    if isinstance(cleanup, Mapping):
        yield (
            f"  sandbox_cleanup={cleanup.get('status')} "
            f"terminated={','.join(cleanup.get('terminated', ())) or '-'}"
        )
    summary = status.get("summary")
    if isinstance(summary, Mapping):
        for key, value in summary.items():
            if key != "stages":
                yield f"  summary.{key}={value}"
        for stage in summary.get("stages", ()):
            yield "  stage " + " ".join(f"{k}={v}" for k, v in stage.items())


def follow_up_commands(run_id: str, output: str) -> list[str]:
    import shlex

    return [
        f"cqb cloud status {run_id} --watch",
        f"cqb cloud logs {run_id} --follow",
        f"cqb cloud fetch {run_id} --output {shlex.quote(output)}",
        f"cqb report {shlex.quote(output)}",
    ]


def placement(
    config: Mapping[str, Any], *, detach: bool, scoring: ScoringPlan | None = None
) -> dict[str, Any]:
    """Describe where each part of a controller=modal run executes."""
    from codequalitybench.pilot.cloud_broker import cloud_auth_secret_name

    scoring = scoring if scoring is not None else ScoringPlan()
    return {
        "controller": "modal",
        "app": APP_NAME,
        "function": FUNCTION_NAME,
        "volume": VOLUME_NAME,
        "credential": f"Modal Secret {cloud_auth_secret_name(config['provider'])}; "
        "read once by the controller and handed only to the bwrap broker",
        "where": {
            "agent_loop": "Modal controller Function (trusted code only)",
            "credential_broker": "Modal controller Function, bwrap-isolated",
            "task_sandbox": "Modal Sandbox, network-blocked, no secrets or volumes",
            "grading": f"Modal Function {GRADE_FUNCTION_NAME}, network blocked, "
            "no secrets or Volume, before the run is retained"
            if scoring.grading
            else "laptop, after `cqb cloud fetch` verifies every byte (bwrap)",
            **(
                {"judge": "Modal controller Function, after grading"}
                if scoring.judging
                else {}
            ),
            "outputs": f"Modal Volume {VOLUME_NAME}:/<run-id>/output",
        },
        "scoring": scoring.describe(),
        "function_timeout_seconds": function_timeout(config, scoring),
        "timeout_budget": timeout_budget(config, scoring),
        "detach": detach,
        "fetch": "cqb cloud fetch RUN_ID --output ABS, then cqb report ABS",
    }


__all__ = [
    "APP_NAME",
    "FUNCTION_NAME",
    "GRADE_FUNCTION_NAME",
    "SCORE_FUNCTION_NAME",
    "VOLUME_NAME",
    "CloudControllerError",
    "CloudRunRequest",
    "ControllerWatch",
    "ModalSandboxApi",
    "SandboxApi",
    "ScoringPlan",
    "assemble_grade",
    "build_app",
    "build_manifest",
    "cancel_run",
    "config_digest",
    "execute_in_container",
    "fetch_run",
    "function_timeout",
    "grade",
    "grade_in_container",
    "grade_parts",
    "grader_image",
    "list_runs",
    "logs_argv",
    "modal_graded",
    "new_run_id",
    "operator_argv",
    "pack_tree",
    "placement",
    "progress_line",
    "push_auth",
    "refuse_restart",
    "run",
    "run_progress",
    "run_status",
    "sandbox_owners",
    "score",
    "score_in_container",
    "score_output",
    "scoring_summary",
    "source_snapshot",
    "submit",
    "submit_score",
    "terminal_summary",
    "terminate_run_sandboxes",
    "timeout_budget",
    "tree_digest",
    "unpack_tree",
    "validate_output_path",
    "verify_modal_grading",
    "wait_for_finish",
]
