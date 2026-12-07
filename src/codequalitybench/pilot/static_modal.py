"""Strict Harbor 0.22 ModalEnvironment for generated no-network tasks.

The Modal backend reuses the static Docker adapter's contract: one Linux
service, an offline digest-pinned Dockerfile or image, no task environment
variables and no network. The sandbox is created with ``block_network=True``,
no Modal secrets, volumes, ports, GPUs or proxies, a finite lifetime derived
from the run wall budget, and exact owner/run tags in a dedicated Modal App.

Image builds use Modal's builder. The admitted Dockerfile is limited to one
digest-pinned ``FROM`` plus local ``WORKDIR``/``COPY``/``ENV``/``CMD``; it has
no ``RUN`` instruction, so no task-controlled code executes during the build.
Modal pulls only the pinned base digest. Every task command runs inside the
network-blocked sandbox.

Credentials stay in the host broker. Modal client auth stays in the trusted host
controller and host cleanup; it never enters the sandbox.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import copy
import hashlib
import importlib.metadata
import inspect
import json
import os
import re
import shlex
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, override

from harbor.environments import modal as harbor_modal  # type: ignore[import-untyped]
from harbor.environments.definition import (  # type: ignore[import-untyped]
    should_use_prebuilt_docker_image,
)
from harbor.models.task.config import (  # type: ignore[import-untyped]
    EnvironmentConfig,
    NetworkMode,
    NetworkPolicy,
    TaskOS,
)
from harbor.models.trial.config import (  # type: ignore[import-untyped]
    ResourceMode,
    ServiceVolumeConfig,
)
from harbor.models.trial.paths import TrialPaths  # type: ignore[import-untyped]

from codequalitybench.pilot.stage_redo import INFRA_FAILURE_FILE
from codequalitybench.pilot.static_docker import (
    OWNER_LABEL,
    SUPPORTED_HARBOR_VERSION,
    StaticNoNetworkEnvironmentError,
    _deny,
    _finite_positive,
    _validate_expected_owner,
    _validate_no_network_policy,
    load_validated_runtime,
    validate_mounts,
    validate_offline_dockerfile,
    validate_pinned_image,
)
from codequalitybench.repository_tasks import MAX_ARCHIVE_BYTES

ENVIRONMENT_IMPORT_PATH = (
    "codequalitybench.pilot.static_modal:StaticNoNetworkModalEnvironment"
)
APP_NAME = "factoryflowbench"
RUN_LABEL = "io.factoryflowbench.run"
KEEPALIVE = ("sh", "-c", "sleep infinity")
SANDBOX_TIMEOUT_MARGIN_SECONDS = 120
PROBE_TIMEOUT_SECONDS = 30
# The only sandbox file the host ever reads: the bounded repository snapshot
# written by repository_runtime.retain_repository_source before termination.
_RETAINED_SOURCE = re.compile(r"/tmp/ffb-repository-[0-9a-f]{32}\.tar\.gz")
_RETAINED_SOURCE_TIMEOUT_SECONDS = 20
# Modal exec return codes for a sandbox that timed out or was terminated.
_SANDBOX_EXIT_REASONS = {124: "sandbox-timeout", 137: "sandbox-terminated"}
# Explicit Modal client exceptions that mean task infrastructure failed. Any
# other error (including this adapter's own policy denials) is not infra.
_MODAL_EXEC_INFRA = {
    "SandboxTimeoutError": "sandbox-timeout",
    "SandboxTerminatedError": "sandbox-terminated",
}
_MODAL_START_INFRA = {
    "ImageBuildError": "image-build-failed",
    "SandboxTimeoutError": "sandbox-create-failed",
    "SandboxTerminatedError": "sandbox-create-failed",
    "InternalError": "sandbox-create-failed",
    "ServiceError": "sandbox-create-failed",
    "ResourceExhaustedError": "sandbox-create-failed",
    "ConnectionError": "sandbox-create-failed",
    "TimeoutError": "sandbox-create-failed",
    "RemoteError": "sandbox-create-failed",
}
# Emits one bounded regular file as base64 on stdout. Modal's filesystem API is
# not used: the snapshot travels over the same exec channel as agent commands.
_STREAM_SOURCE = f"""
import base64, os, stat, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW)
info = os.fstat(fd)
if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > {MAX_ARCHIVE_BYTES}:
    raise SystemExit(3)
chunks, size = [], 0
while chunk := os.read(fd, 1 << 20):
    size += len(chunk)
    if size > {MAX_ARCHIVE_BYTES}:
        raise SystemExit(3)
    chunks.append(chunk)
sys.stdout.write(base64.b64encode(b''.join(chunks)).decode('ascii'))
"""
_MAX_STREAM_CHARS = 4 * ((MAX_ARCHIVE_BYTES + 2) // 3)
_RUN_ID = r"[0-9a-f]{32}"
# Caller-supplied knobs that could add credentials, storage, networking or
# widen the lifetime. The adapter owns every one of them.
_FORBIDDEN_KWARGS = frozenset(
    {
        "secrets",
        "registry_secret",
        "volumes",
        "app_name",
        "sandbox_timeout_secs",
        "sandbox_idle_timeout_secs",
        "auto_labels",
        "labels",
        "keepalive",
        "region",
        "modal_vm_runtime",
        "modal_sandbox_v2",
        "override_gpus",
        "override_tpu",
    }
)
_CREATE_KEYS = frozenset(
    {
        "app",
        "image",
        "name",
        "tags",
        "timeout",
        "idle_timeout",
        "block_network",
        "secrets",
        "volumes",
        "cpu",
        "memory",
    }
)
_CREDENTIAL_PREFIXES = (
    "AWS_",
    "OPENAI_",
    "ANTHROPIC_",
    "OPENROUTER_",
    "OPENCODE_",
    "FFB_",
    "GOOGLE_",
    "AZURE_",
)
_CREDENTIAL_MARKERS = ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "API_KEY", "AUTH")
# Runs inside the sandbox before the first model step. It reports only
# variable names, never values, and proves outbound TCP is refused.
_PROBE = r"""
import json, os, socket
prefixes = __PREFIXES__
markers = __MARKERS__
reachable = []
for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("151.101.0.223", 443)):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3)
    try:
        sock.connect((host, port))
        reachable.append(host)
    except OSError:
        pass
    finally:
        sock.close()
names = sorted(
    name for name in os.environ
    if name.upper().startswith(prefixes) or any(m in name.upper() for m in markers)
)
print(json.dumps({"reachable": reachable, "credential_env_names": names}))
""".replace("__PREFIXES__", repr(_CREDENTIAL_PREFIXES)).replace(
    "__MARKERS__", repr(_CREDENTIAL_MARKERS)
)


def check_modal_harbor_compatibility() -> None:
    """Require the Harbor version and Modal hook shapes this adapter overrides."""
    try:
        installed = importlib.metadata.version("harbor")
    except importlib.metadata.PackageNotFoundError as error:
        raise RuntimeError(
            f"static Modal adapter requires Harbor {SUPPORTED_HARBOR_VERSION}"
        ) from error
    if installed != SUPPORTED_HARBOR_VERSION:
        raise RuntimeError(
            f"static Modal adapter requires Harbor {SUPPORTED_HARBOR_VERSION}, "
            f"found {installed}"
        )
    raw = inspect.unwrap(harbor_modal.ModalEnvironment._create_sandbox)
    if tuple(inspect.signature(raw).parameters) != (
        "self",
        "entrypoint",
        "block_network",
        "experimental_options",
    ):
        raise RuntimeError("unsupported Harbor 0.22 ModalEnvironment hook")
    if not hasattr(harbor_modal, "_ModalDirect"):
        raise RuntimeError("unsupported Harbor 0.22 Modal strategy")


def modal_infra_reason(error: BaseException, *, starting: bool) -> str | None:
    """Map one explicit ``modal.exception`` class to an infra reason, else None."""
    kind = type(error)
    if not kind.__module__.startswith("modal."):
        return None
    table = _MODAL_START_INFRA if starting else _MODAL_EXEC_INFRA
    return table.get(kind.__name__)


def _run_label(runtime: Mapping[str, Any]) -> str:
    run_id = runtime.get("run_id")
    value = run_id.rsplit("/", 1)[-1] if isinstance(run_id, str) else None
    if value is None or re.fullmatch(_RUN_ID, value) is None:
        _deny("static Modal adapter requires the existing run identity")
    return value


def _positive_wall_seconds(value: Any) -> int:
    if type(value) is not int or value <= 0:
        _deny("static Modal adapter requires a finite run wall budget")
    return value


def expected_create_record(
    *, owner: str, run: str, wall_seconds: int, cpus: float, memory_mb: int
) -> dict[str, Any]:
    """The only sandbox creation arguments this adapter may send to Modal."""
    timeout = wall_seconds + SANDBOX_TIMEOUT_MARGIN_SECONDS
    return {
        "args": list(KEEPALIVE),
        "keys": sorted(_CREATE_KEYS),
        "app_name": APP_NAME,
        "tags": {OWNER_LABEL: owner, RUN_LABEL: run},
        "timeout": timeout,
        # No separate idle timeout: the sandbox is idle while the agent waits
        # on one model turn, and reasoning turns exceed 10 minutes. The
        # absolute timeout and explicit termination bound its lifetime.
        "idle_timeout": timeout,
        "block_network": True,
        "secrets": 0,
        "volumes": 0,
        "cpu": [cpus, cpus],
        "memory": [memory_mb, memory_mb],
    }


class SandboxStream:
    """Text stdin and stdout of one controller-held sandbox command."""

    def __init__(self, process: Any) -> None:
        self._process = process

    def __aiter__(self) -> Any:
        return self._process.stdout.__aiter__()

    async def write(self, text: str) -> None:
        self._process.stdin.write(text)
        await self._process.stdin.drain.aio()

    async def close(self) -> None:
        self._process.stdin.write_eof()
        await self._process.stdin.drain.aio()


class StaticNoNetworkModalEnvironment(harbor_modal.ModalEnvironment):
    """Harbor 0.22 ModalEnvironment constrained to one network-blocked sandbox."""

    # Set by the untyped Harbor base class; declared so mypy can type our uses.
    _app: Any
    _image: Any
    _sandbox: Any

    @classmethod
    @override
    def preflight(cls) -> None:
        from codequalitybench.pilot.modal_prerequisites import modal_prerequisites

        if not modal_prerequisites()["modal_auth"]["present"]:
            raise SystemExit(
                "Modal requires authentication. Run 'modal token new' or set "
                "MODAL_TOKEN_ID and MODAL_TOKEN_SECRET."
            )

    def __init__(
        self,
        environment_dir: Path,
        environment_name: str,
        session_id: str,
        trial_paths: TrialPaths,
        task_env_config: EnvironmentConfig,
        network_policy: NetworkPolicy | None = None,
        phase_network_policies: Sequence[NetworkPolicy] | None = None,
        *args: Any,
        persistent_env: dict[str, str] | None = None,
        mounts: list[ServiceVolumeConfig] | None = None,
        extra_docker_compose: Sequence[Path | str] | None = None,
        expected_owner: str | None = None,
        expected_run: str | None = None,
        wall_seconds: int | None = None,
        evidence_dir: Path | None = None,
        **kwargs: Any,
    ) -> None:
        if args:
            _deny("static Modal adapter does not accept positional extension arguments")
        check_modal_harbor_compatibility()
        forbidden = sorted(
            key for key in _FORBIDDEN_KWARGS & set(kwargs) if kwargs[key] is not None
        )
        if forbidden:
            _deny("static Modal adapter owns sandbox settings: " + ", ".join(forbidden))
        for key in _FORBIDDEN_KWARGS:
            kwargs.pop(key, None)
        runtime: Mapping[str, Any] | None = None
        if expected_owner is None or expected_run is None or wall_seconds is None:
            runtime = load_validated_runtime()
            if runtime.get("task_backend") != "modal":
                _deny("static Modal adapter requires a Modal-bound run")
        self._expected_owner = _validate_expected_owner(
            expected_owner if expected_owner is not None else runtime["container_owner"]  # type: ignore[index]
        )
        self._expected_run = (
            expected_run if expected_run is not None else _run_label(runtime or {})
        )
        if re.fullmatch(_RUN_ID, self._expected_run) is None:
            _deny("static Modal adapter run identity is malformed")
        self._wall_seconds = _positive_wall_seconds(
            wall_seconds
            if wall_seconds is not None
            else (runtime or {}).get("max_wall_seconds")
        )
        if task_env_config.os != TaskOS.LINUX:
            _deny("static Modal adapter rejects Windows tasks")
        if (
            task_env_config.network_mode != NetworkMode.NO_NETWORK
            or task_env_config.allowed_hosts
        ):
            _deny("task environment network policy must be no-network")
        _validate_no_network_policy(network_policy, label="startup network policy")
        phases = tuple(phase_network_policies or ())
        for index, phase in enumerate(phases):
            _validate_no_network_policy(phase, label=f"phase network policy {index}")
        if extra_docker_compose or (environment_dir / "docker-compose.yaml").exists():
            _deny("Docker Compose tasks are not accepted on Modal")
        if task_env_config.healthcheck is not None:
            _deny("task healthchecks are not accepted")
        if task_env_config.workdir is not None:
            _deny("task working-directory startup injection is not accepted")
        if task_env_config.skills_dir is not None or task_env_config.mcp_servers:
            _deny("task startup injection is not accepted")
        if task_env_config.allow_internet is not None:
            _deny("legacy allow_internet configuration is not accepted")
        if task_env_config.env or persistent_env:
            _deny("Modal task sandboxes accept no environment variables")
        if task_env_config.gpus or task_env_config.tpu is not None:
            _deny("Modal task sandboxes accept no accelerators")
        validate_mounts(mounts, trial_paths=trial_paths)
        if task_env_config.docker_image is not None:
            validate_pinned_image(task_env_config.docker_image)
        override_cpus = kwargs.get("override_cpus")
        override_memory = kwargs.get("override_memory_mb")
        _finite_positive(
            task_env_config.cpus if override_cpus is None else override_cpus,
            label="task CPU resource",
        )
        _finite_positive(
            task_env_config.memory_mb if override_memory is None else override_memory,
            label="task memory resource",
        )
        for key in ("cpu_enforcement_policy", "memory_enforcement_policy"):
            try:
                mode = ResourceMode(kwargs.get(key, ResourceMode.AUTO))
            except ValueError as error:
                raise StaticNoNetworkEnvironmentError(f"unsupported {key}") from error
            if mode in {ResourceMode.REQUEST, ResourceMode.IGNORE}:
                _deny(f"static Modal adapter requires a finite {key} limit")

        self._evidence_dir = (
            evidence_dir
            if evidence_dir is not None
            else Path(runtime["run_dir"])
            if runtime is not None
            else None
        )
        self._sandbox_create_record: dict[str, Any] | None = None
        self._sandbox_id: str | None = None
        self._timings: dict[str, str] = {}
        self._lifecycle_written = False
        self._dockerfile_digest: str | None = None
        self._startup_attempted = False
        self._infra_failure: str | None = None
        timeout = self._wall_seconds + SANDBOX_TIMEOUT_MARGIN_SECONDS
        super().__init__(
            environment_dir=environment_dir,
            environment_name=environment_name,
            session_id=session_id,
            trial_paths=trial_paths,
            task_env_config=task_env_config.model_copy(deep=True),
            secrets=None,
            registry_secret=None,
            volumes=None,
            app_name=APP_NAME,
            sandbox_timeout_secs=timeout,
            sandbox_idle_timeout_secs=timeout,
            auto_labels=False,
            labels={OWNER_LABEL: self._expected_owner, RUN_LABEL: self._expected_run},
            extra_docker_compose=None,
            network_policy=copy.deepcopy(network_policy),
            phase_network_policies=copy.deepcopy(phases),
            persistent_env=None,
            mounts=copy.deepcopy(mounts),
            **kwargs,
        )
        if (
            self._compose_mode
            or self._dynamic_network
            or not self._network_disabled
            or not isinstance(self._strategy, harbor_modal._ModalDirect)
            or self._secrets
            or self._registry_secret is not None
            or self._volumes
            or self._persistent_env
            or self._effective_gpus
        ):
            _deny("static Modal adapter configuration drifted")

    @property
    def expected_owner(self) -> str:
        return self._expected_owner

    @property
    def expected_run(self) -> str:
        return self._expected_run

    @property
    def wall_seconds(self) -> int:
        return self._wall_seconds

    @property
    def sandbox_create_record(self) -> dict[str, Any] | None:
        return copy.deepcopy(self._sandbox_create_record)

    @property
    def timings(self) -> dict[str, str]:
        return dict(self._timings)

    def _mark(self, event: str) -> None:
        self._timings[event] = _utc_now()

    @override
    def _cpu_config(self) -> tuple[float, float]:
        cpus = self._effective_cpus
        if cpus is None:
            _deny("static Modal adapter requires a finite cpu limit")
        return (cpus, cpus)

    @override
    def _memory_config(self) -> tuple[int, int]:
        memory_mb = self._effective_memory_mb
        if memory_mb is None:
            _deny("static Modal adapter requires a finite memory limit")
        return (memory_mb, memory_mb)

    @override
    def _gpu_config(self) -> None:
        if self._effective_gpus:
            _deny("Modal task sandboxes accept no accelerators")

    @override
    def _secrets_config(self) -> list[Any]:
        return []

    @override
    def _volumes_config(self) -> dict[str, Any]:
        return {}

    @override
    def _sandbox_labels(self) -> dict[str, str]:
        return {OWNER_LABEL: self._expected_owner, RUN_LABEL: self._expected_run}

    @override
    async def _create_sandbox(
        self,
        *,
        entrypoint: list[str] | None = None,
        block_network: bool | None = None,
        experimental_options: dict[str, Any] | None = None,
    ) -> Any:
        if block_network is False or experimental_options:
            _deny("static Modal adapter requires a plain network-blocked sandbox")
        if tuple(entrypoint or ()) != KEEPALIVE:
            _deny("static Modal adapter requires the inert keepalive entrypoint")
        kwargs: dict[str, Any] = {
            "app": self._app,
            "image": self._image,
            "name": self.session_id,
            "tags": self._sandbox_labels(),
            "timeout": self._sandbox_timeout,
            "idle_timeout": self._sandbox_idle_timeout,
            "block_network": True,
            "secrets": self._secrets_config(),
            "volumes": self._volumes_config(),
            "cpu": self._cpu_config(),
            "memory": self._memory_config(),
        }
        self._sandbox_create_record = {
            "args": list(KEEPALIVE),
            "keys": sorted(kwargs),
            "app_name": self._app_name,
            "tags": dict(kwargs["tags"]),
            "timeout": kwargs["timeout"],
            "idle_timeout": kwargs["idle_timeout"],
            "block_network": kwargs["block_network"],
            "secrets": len(kwargs["secrets"]),
            "volumes": len(kwargs["volumes"]),
            "cpu": list(kwargs["cpu"]),
            "memory": list(kwargs["memory"]),
        }
        self._mark("create_requested_at")
        sandbox = await harbor_modal.Sandbox.create.aio(*KEEPALIVE, **kwargs)
        self._mark("created_at")
        self._sandbox_id = getattr(sandbox, "object_id", None)
        return sandbox

    @override
    async def _sdk_exec(
        self,
        command: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout_sec: int | None = None,
        shell: str = "bash",
        login: bool = False,
    ) -> Any:
        if self._merge_env(env):
            _deny("Modal task sandboxes accept no environment variables")
        try:
            result = await super()._sdk_exec(
                command,
                cwd=cwd,
                env=None,
                timeout_sec=timeout_sec,
                shell=shell,
                login=login,
            )
        except BaseException as error:
            self._note_infra_failure(modal_infra_reason(error, starting=False))
            raise
        # Modal reports 124/137 for a sandbox that timed out or was terminated
        # under the command. A command's own timeout leaves the keepalive
        # sandbox running, so only a sandbox that has itself exited counts.
        if result.return_code in _SANDBOX_EXIT_REASONS and await self._sandbox_exited():
            self._note_infra_failure(_SANDBOX_EXIT_REASONS[result.return_code])
        return result

    async def open_stream(self, command: str, timeout_sec: int) -> SandboxStream:
        """Start one command whose stdin and stdout the controller holds.

        The Claude Code route carries its gateway traffic over this channel.
        It adds no network, environment variable or mount to the sandbox.
        """
        if not self._sandbox:
            raise RuntimeError("Sandbox not found. Please start the environment first.")
        try:
            process = await self._sandbox.exec.aio(
                "bash", "-c", command, timeout=timeout_sec
            )
        except BaseException as error:
            self._note_infra_failure(modal_infra_reason(error, starting=False))
            raise
        return SandboxStream(process)

    async def _sandbox_exited(self) -> bool:
        sandbox = self._sandbox
        if sandbox is None:
            return False
        try:
            return await sandbox.poll.aio() is not None
        except Exception:  # noqa: BLE001 - unknown state is not infrastructure
            return False

    def _note_infra_failure(self, reason: str | None) -> None:
        """Retain the first classified infrastructure failure, owner-bound."""
        if reason is None or self._infra_failure is not None:
            return
        self._infra_failure = reason
        if self._evidence_dir is None:
            return
        from codequalitybench.pilot.local_operator import _exclusive_json

        try:
            _exclusive_json(
                self._evidence_dir / INFRA_FAILURE_FILE,
                {
                    "container_owner": self._expected_owner,
                    "reason": reason,
                    "source": "modal-sandbox",
                },
            )
        except OSError:
            pass

    @override
    async def upload_dir(self, source_dir: Path | str, target_dir: str) -> None:
        # Host agent logs never enter the sandbox; only the admitted task
        # environment directory may be staged (prebuilt-image tasks).
        if Path(source_dir) != self.environment_dir:
            _deny("host directories are not uploaded into the Modal sandbox")
        await super().upload_dir(source_dir, target_dir)

    @override
    async def download_file(self, source_path: str, target_path: Path | str) -> None:
        """Stream only the retained repository snapshot over exec stdout.

        The sandbox output is untrusted: it is length-bounded, strictly base64
        decoded and written to a fresh private host file. The caller then runs
        the same archive validation as the local Docker path.
        """
        if not _RETAINED_SOURCE.fullmatch(source_path):
            _deny("only the retained repository snapshot is downloaded")
        target = Path(target_path)
        command = shlex.join(
            ["/usr/local/bin/python3.13", "-I", "-S", "-c", _STREAM_SOURCE, source_path]
        )
        result = await self._sdk_exec(
            command, timeout_sec=_RETAINED_SOURCE_TIMEOUT_SECONDS
        )
        stdout = result.stdout
        if isinstance(stdout, bytes):
            stdout = stdout.decode("ascii", errors="strict")
        if (
            result.return_code != 0
            or not isinstance(stdout, str)
            or len(stdout) > _MAX_STREAM_CHARS
        ):
            _deny("retained repository snapshot stream is invalid")
        try:
            raw = base64.b64decode(stdout, validate=True)
        except (binascii.Error, ValueError):
            _deny("retained repository snapshot stream is invalid")
        if len(raw) > MAX_ARCHIVE_BYTES:
            _deny("retained repository snapshot stream is invalid")
        fd = os.open(
            target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)

    @override
    async def download_dir(self, source_dir: str, target_dir: Path | str) -> None:
        # The host-written trajectory and session logs are authoritative.
        # Sandbox directories are never merged over them.
        del source_dir, target_dir
        _deny("sandbox directories are not downloaded over host evidence")

    @override
    async def download_dir_filtered(self, **kwargs: Any) -> None:
        del kwargs
        _deny("sandbox directories are not downloaded over host evidence")

    def _validate_start_definition(self, force_build: bool) -> None:
        use_prebuilt = should_use_prebuilt_docker_image(
            self.environment_dir,
            docker_image=self.task_env_config.docker_image,
            force_build=force_build,
        )
        if use_prebuilt:
            if self.task_env_config.docker_image is None:
                _deny("prebuilt image selection is unavailable")
            validate_pinned_image(self.task_env_config.docker_image)
            return
        dockerfile = self._environment_definition_path
        validate_offline_dockerfile(dockerfile)
        self._dockerfile_digest = hashlib.sha256(dockerfile.read_bytes()).hexdigest()

    async def _terminate_owned_sandbox(self) -> None:
        sandbox = self._sandbox
        if sandbox is None:
            return
        self._mark("terminate_requested_at")
        try:
            await sandbox.terminate.aio()
            await sandbox.wait.aio(raise_on_termination=False)
            self._mark("terminated_at")
        finally:
            self._sandbox = None
            self._app = None
            self._image = None

    @override
    async def start(self, force_build: bool) -> None:
        self._startup_attempted = True
        self._validate_start_definition(force_build)
        try:
            await super().start(force_build)
            self._mark("ready_at")
        except BaseException as error:
            self._note_infra_failure(modal_infra_reason(error, starting=True))
            # A partially started sandbox is terminated on every failure path,
            # including cancellation and KeyboardInterrupt.
            await self._terminate_owned_sandbox()
            raise

    @override
    async def stop(self, delete: bool) -> None:
        del delete
        try:
            await self._terminate_owned_sandbox()
        finally:
            self._write_lifecycle_evidence()

    def _write_lifecycle_evidence(self) -> None:
        """Retain the sandbox identity and lifecycle timings beside the run.

        The host cleanup record still owns the absence verdict; this record is
        the controller's own view and never contains environment values.
        """
        if (
            self._evidence_dir is None
            or self._sandbox_id is None
            or self._lifecycle_written
        ):
            return
        self._lifecycle_written = True
        from codequalitybench.pilot.local_operator import _exclusive_json

        _exclusive_json(
            self._evidence_dir / "modal-sandbox.json",
            {
                "backend": "modal",
                "app": APP_NAME,
                "sandbox_id": self._sandbox_id,
                "owner": self._expected_owner,
                "run": self._expected_run,
                "timings": dict(self._timings),
            },
        )


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def validate_sandbox_create_record(
    record: Any, environment: StaticNoNetworkModalEnvironment
) -> None:
    """Require the exact recorded Modal creation arguments for this run."""
    cpus, _ = environment._cpu_config()
    memory_mb, _ = environment._memory_config()
    expected = expected_create_record(
        owner=environment.expected_owner,
        run=environment.expected_run,
        wall_seconds=environment.wall_seconds,
        cpus=cpus,
        memory_mb=memory_mb,
    )
    if record != expected:
        raise ValueError("actual Modal sandbox configuration mismatch")


async def inspect_modal_environment(
    environment: Any, runtime: dict[str, Any], logs_dir: Path
) -> None:
    """Trusted controller checks the Modal sandbox before its first model step."""
    from codequalitybench.pilot.local_operator import _exclusive_json, local_guard

    del logs_dir
    local_guard(runtime)
    if not isinstance(environment, StaticNoNetworkModalEnvironment):
        raise TypeError("Modal run requires the static no-network Modal environment")
    owner = runtime["container_owner"]
    if environment.expected_owner != owner:
        raise ValueError("Modal sandbox ownership mismatch")
    if environment.wall_seconds != runtime["max_wall_seconds"]:
        raise ValueError("Modal sandbox lifetime binding mismatch")
    sandbox = environment._sandbox
    sandbox_id = getattr(sandbox, "object_id", None)
    if sandbox is None or not isinstance(sandbox_id, str) or not sandbox_id:
        raise ValueError("exact owned Modal sandbox not found")
    # Observation is not acceptance: bind ownership before a rejected sandbox
    # can be torn down, and never retain environment values.
    _exclusive_json(
        Path(runtime["run_dir"]) / "owned-sandboxes.json",
        {
            "owner": owner,
            "app": APP_NAME,
            "sandboxes": [{"id": sandbox_id, "service": "main"}],
            "timings": environment.timings,
            "containment_accepted": False,
        },
    )
    validate_sandbox_create_record(environment.sandbox_create_record, environment)
    tags = await sandbox.get_tags.aio()
    if dict(tags) != {OWNER_LABEL: owner, RUN_LABEL: environment.expected_run}:
        raise ValueError("Modal sandbox tags do not match the run owner")
    command = shlex.join(["python3", "-I", "-S", "-c", _PROBE])
    result = await asyncio.wait_for(
        environment._sdk_exec(command, timeout_sec=PROBE_TIMEOUT_SECONDS),
        timeout=PROBE_TIMEOUT_SECONDS + 5,
    )
    if result.return_code != 0 or not result.stdout:
        raise ValueError("Modal containment probe failed")
    try:
        probe = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as error:
        raise ValueError("Modal containment probe returned invalid output") from error
    if not isinstance(probe, dict) or set(probe) != {
        "reachable",
        "credential_env_names",
    }:
        raise ValueError("Modal containment probe returned invalid output")
    if probe["reachable"]:
        raise ValueError("Modal sandbox network is not blocked")
    if probe["credential_env_names"]:
        raise ValueError("task environment credential name denied")
    local_guard(runtime)
    _exclusive_json(
        Path(runtime["run_dir"]) / "broker-private/local-containment.json",
        {
            "container_id": sandbox_id,
            "backend": "modal",
            "network_mode": "modal-block-network",
            "secrets": 0,
            "volumes": 0,
            "control_socket_mounts": [],
            "stage_id": runtime.get("stage_id", "initial"),
            "lifecycle_complete": False,
            "evidence_source": "modal-sandbox-config-tags-and-probe-before-model-step",
        },
    )


def cleanup_owned_modal_sandboxes(
    runtime: Mapping[str, Any], run_dir: Path, *, producer_stopped: bool = True
) -> str:
    """Terminate and verify absence of every sandbox tagged with this run owner.

    Runs in the host process after the controller stopped, so it also covers a
    killed controller, KeyboardInterrupt and startup failures. Unrelated
    sandboxes are never listed or touched because the owner tag is exact.
    """
    from codequalitybench.pilot.local_operator import _exclusive_json

    owner = runtime["container_owner"]
    result: dict[str, Any] = {
        "owner": owner,
        "backend": "modal",
        "app": APP_NAME,
        "containers": [],
        "status": "unverified",
        "timings": {"cleanup_started_at": _utc_now()},
    }
    try:
        import modal  # type: ignore[import-not-found]
        from modal.exception import NotFoundError  # type: ignore[import-not-found]

        selector = {OWNER_LABEL: owner}
        try:
            app = modal.App.lookup(APP_NAME, create_if_missing=False)
        except NotFoundError:
            app = None
        identities = []
        remaining: list[str] = []
        if app is not None:
            for sandbox in modal.Sandbox.list(app_id=app.app_id, tags=selector):
                if sandbox.get_tags().get(OWNER_LABEL) != owner:
                    raise ValueError("cleanup discovery owner mismatch")
                identities.append({"id": sandbox.object_id, "service": "main"})
                sandbox.terminate()
                sandbox.wait(raise_on_termination=False)
                result["timings"]["terminated_at"] = _utc_now()
            remaining = [
                sandbox.object_id
                for sandbox in modal.Sandbox.list(app_id=app.app_id, tags=selector)
                if sandbox.poll() is None
            ]
        _exclusive_json(
            run_dir / "cleanup-owned-ids.json",
            {"owner": owner, "containers": identities},
        )
        result["containers"] = identities
        if remaining:
            result["status"] = "owned-containers-remain"
        elif not producer_stopped:
            result["status"] = "unverified-controller-not-reaped"
        else:
            result["status"] = "owned-container-absence-verified"
        # Modal sandboxes own no networks; absence follows sandbox absence.
        result["owned_network_status"] = (
            "absence-verified"
            if result["status"] == "owned-container-absence-verified"
            else "unverified"
        )
        result["shared_images_volumes"] = "not-pruned"
    except Exception as error:  # noqa: BLE001 - retain sanitized cleanup failures
        result["error_type"] = type(error).__name__
    result["timings"]["cleanup_finished_at"] = _utc_now()
    _exclusive_json(run_dir / "cleanup.json", result)
    return result["status"]


__all__ = [
    "APP_NAME",
    "ENVIRONMENT_IMPORT_PATH",
    "RUN_LABEL",
    "SANDBOX_TIMEOUT_MARGIN_SECONDS",
    "StaticNoNetworkModalEnvironment",
    "check_modal_harbor_compatibility",
    "cleanup_owned_modal_sandboxes",
    "expected_create_record",
    "inspect_modal_environment",
    "validate_sandbox_create_record",
]
