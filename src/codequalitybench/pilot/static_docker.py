"""Strict Harbor 0.22 DockerEnvironment for generated no-network tasks.

The adapter is intentionally narrow. It admits only Linux tasks whose resolved
Compose project is one ``main`` service, uses Docker's native ``none`` network
namespace, and has an offline, digest-pinned build or image source. It never
falls back to Harbor's egress-control sidecar.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import importlib.metadata
import inspect
import json
import math
import os
import re
import shlex
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NoReturn, override

import yaml  # type: ignore[import-untyped]
from harbor.environments.base import (  # type: ignore[import-untyped]
    ExecResult,
    OutputCallback,
)
from harbor.environments.capabilities import (  # type: ignore[import-untyped]
    EnvironmentCapabilities,
)
from harbor.environments.definition import (  # type: ignore[import-untyped]
    should_use_prebuilt_docker_image,
)
from harbor.environments.docker.docker import (  # type: ignore[import-untyped]
    DockerEnvironment,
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

SUPPORTED_HARBOR_VERSION = "0.22.0"
ENVIRONMENT_IMPORT_PATH = (
    "codequalitybench.pilot.static_docker:StaticNoNetworkDockerEnvironment"
)
OFFLINE_BUILD_MARKER = "# factoryflowbench: offline-build-v1"
OWNER_LABEL = "io.factoryflowbench.owner"
PYTHON_IMAGE = (
    "python@sha256:9d7f287598e1a5a978c015ee176d8216435aaf335ed69ac3c38dd1bbb10e8d64"
)

_ENVIRONMENT_KEY = r"^[A-Za-z_][A-Za-z0-9_]*$"
_MEMORY_VALUE = r"^[1-9][0-9]*(?:[bkmg])?$"
_OWNER_VALUE = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
_OWNER_ID = r"^[0-9a-f]{32}$"
_PROJECT_VALUE = r"^[a-z0-9][a-z0-9_-]{0,127}$"

_ALLOWED_SERVICE_ENV = frozenset({"LANG", "LC_ALL", "TZ", "PYTHONUNBUFFERED"})
_ALLOWED_DOCKERFILE_ENV = _ALLOWED_SERVICE_ENV | frozenset(
    {
        "MALLOC_ARENA_MAX",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONPATH",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "WEBSOCKETS_TESTS_TIMEOUT_FACTOR",
    }
)
_ALLOWED_MOUNT_TARGETS = frozenset(
    {"/logs/agent", "/logs/artifacts", "/logs/user-agent", "/logs/verifier"}
)
_ALLOWED_TASK_COMPOSE_KEYS = frozenset({"services"})
_ALLOWED_TASK_SERVICE_KEYS = frozenset(
    {"cap_drop", "labels", "network_mode", "pids_limit", "privileged", "security_opt"}
)
_ALLOWED_RESOLVED_SERVICE_KEYS = frozenset(
    {
        "build",
        "cap_drop",
        "command",
        "cpus",
        "deploy",
        "entrypoint",
        "environment",
        "image",
        "labels",
        "mem_limit",
        "network_mode",
        "pids_limit",
        "privileged",
        "pull_policy",
        "security_opt",
        "volumes",
    }
)
_ALLOWED_BUILD_KEYS = frozenset({"context", "dockerfile", "network", "pull"})
_ALLOWED_DEPLOY_KEYS = frozenset({"resources"})
_ALLOWED_RESOURCE_KEYS = frozenset({"limits", "reservations"})
_ALLOWED_RESOURCE_VALUES = frozenset({"cpus", "memory"})
_ALLOWED_DOCKERFILE_INSTRUCTIONS = frozenset({"FROM", "WORKDIR", "COPY", "ENV", "CMD"})
_ALLOWED_COPY_ROOTS = frozenset({"repository", "test-toolchain"})


class StaticNoNetworkEnvironmentError(ValueError):
    """Raised when the explicit static no-network contract is not proven."""


def _deny(message: str) -> NoReturn:
    raise StaticNoNetworkEnvironmentError(message)


def _raw_signature(name: str) -> tuple[str, ...]:
    try:
        raw = inspect.getattr_static(DockerEnvironment, name)
    except AttributeError as error:
        raise RuntimeError(
            f"unsupported Harbor DockerEnvironment hook: {name}"
        ) from error
    if isinstance(raw, property):
        raw = raw.fget
    elif isinstance(raw, (staticmethod, classmethod)):
        raw = raw.__func__
    if raw is None or not callable(raw):
        raise RuntimeError(f"unsupported Harbor DockerEnvironment hook: {name}")
    return tuple(inspect.signature(raw).parameters)


def check_harbor_compatibility() -> None:
    """Require the Harbor version and hook shapes this adapter was written for."""
    try:
        installed = importlib.metadata.version("harbor")
    except importlib.metadata.PackageNotFoundError as error:
        raise RuntimeError(
            f"static adapter requires Harbor {SUPPORTED_HARBOR_VERSION}"
        ) from error
    if installed != SUPPORTED_HARBOR_VERSION:
        raise RuntimeError(
            f"static adapter requires Harbor {SUPPORTED_HARBOR_VERSION}, found {installed}"
        )

    expected_hooks = {
        "_requires_egress_control": (
            "startup_network_policy",
            "phase_network_policies",
        ),
        "_docker_compose_paths": ("self",),
        "_run_docker_compose_command": (
            "self",
            "command",
            "check",
            "timeout_sec",
            "stdin_data",
            "on_output",
        ),
        "start": ("self", "force_build"),
    }
    for name, expected in expected_hooks.items():
        if _raw_signature(name) != expected:
            raise RuntimeError(
                f"unsupported Harbor 0.22 DockerEnvironment hook: {name}"
            )


def validate_pinned_image(image: str) -> None:
    """Require the one trusted content-addressed Python image."""
    if image != PYTHON_IMAGE:
        _deny("static no-network images must use the trusted Python digest")


def re_fullmatch(pattern: str, value: str):
    """Small local wrapper for the adapter's regular-expression checks."""
    return re.fullmatch(pattern, value, flags=re.IGNORECASE)


def _docker(arguments: Sequence[str]) -> str:
    """Run one bounded, credential-free local Docker inspection operation."""
    completed = subprocess.run(
        ["docker", "--host", "unix:///var/run/docker.sock", *arguments],
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode:
        raise RuntimeError("owned local Docker operation failed")
    return completed.stdout


def _compose_project_name(session_id: str) -> str:
    """Mirror Harbor's project-name sanitizer for the expected binding."""
    if not isinstance(session_id, str) or not session_id:
        _deny("static adapter requires a non-empty Compose session identity")
    project = session_id.lower()
    if not project[0].isalnum():
        project = "0" + project
    project = re.sub(r"[^a-z0-9_-]", "-", project)
    if re_fullmatch(_PROJECT_VALUE, project) is None:
        _deny("static adapter Compose project identity is malformed")
    return project


def _validate_expected_owner(value: Any) -> str:
    if not isinstance(value, str) or re_fullmatch(_OWNER_ID, value) is None:
        _deny("static adapter requires the existing run owner identity")
    return value


def load_validated_runtime() -> Mapping[str, Any]:
    """Load the already validated controller runtime record bound to this run."""
    configured = os.environ.get("FFB_PILOT_RUNTIME_CONFIG")
    if not configured:
        _deny("static adapter requires the existing run owner binding")
    path = Path(configured)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        _deny("static adapter runtime ownership record is unavailable")
    try:
        runtime = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise StaticNoNetworkEnvironmentError(
            "static adapter runtime ownership record is unreadable"
        ) from error
    if not isinstance(runtime, Mapping):
        _deny("static adapter runtime ownership record is malformed")
    if "operator_policy_version" in runtime:
        from codequalitybench.pilot.local_luna_contract import validate_local_runtime

        try:
            validate_local_runtime(runtime)
        except (OSError, TypeError, ValueError, KeyError) as error:
            raise StaticNoNetworkEnvironmentError(
                "static adapter runtime ownership record is not validated"
            ) from error
    elif runtime.get("public_policy_version") == "bounded-cli-v1":
        from codequalitybench.pilot.public_operator import validate_public_runtime

        try:
            validate_public_runtime(runtime)
        except (OSError, TypeError, ValueError, KeyError) as error:
            raise StaticNoNetworkEnvironmentError(
                "static adapter runtime ownership record is not validated"
            ) from error
    else:
        _deny("static adapter runtime ownership policy is unknown")
    return runtime


def _load_runtime_owner() -> str:
    """Bind ownership to the already validated controller runtime record."""
    return _validate_expected_owner(load_validated_runtime().get("container_owner"))


def _container_ids(raw: str, *, label: str) -> list[str]:
    ids = raw.split()
    if any(re_fullmatch(r"[0-9a-f]{64}", value) is None for value in ids) or len(
        ids
    ) != len(set(ids)):
        _deny(f"{label} returned an invalid container identity")
    return ids


def _validate_env_mapping(values: Mapping[str, Any], *, label: str) -> None:
    if not isinstance(values, Mapping):
        _deny(f"{label} must be a mapping")
    for key, value in values.items():
        if (
            not isinstance(key, str)
            or re_fullmatch(_ENVIRONMENT_KEY, key) is None
            or key not in _ALLOWED_SERVICE_ENV
        ):
            _deny(f"{label} contains an unallowlisted variable")
        if not isinstance(value, str) or any(
            marker in value for marker in ("\x00", "\n", "\r", "$", "`")
        ):
            _deny(f"{label} contains an unsafe variable value")


def _reject_compose_interpolation(
    value: Any, *, path: str = "resolved compose"
) -> None:
    if isinstance(value, str):
        if "$" in value:
            _deny(f"{path} contains Compose interpolation")
        return
    if isinstance(value, Mapping):
        for key, nested in value.items():
            _reject_compose_interpolation(key, path=f"{path} key")
            _reject_compose_interpolation(nested, path=f"{path}[{key!r}]")
        return
    if isinstance(value, (list, tuple)):
        for index, nested in enumerate(value):
            _reject_compose_interpolation(nested, path=f"{path}[{index}]")


def _validate_owner_labels(value: Any, *, expected_owner: str | None = None) -> None:
    if not isinstance(value, Mapping):
        _deny("Compose labels must be a mapping")
    if set(value) - {OWNER_LABEL}:
        _deny("Compose labels contain an unallowlisted key")
    owner = value.get(OWNER_LABEL)
    if not isinstance(owner, str) or re_fullmatch(_OWNER_VALUE, owner) is None:
        _deny("Compose owner label is malformed")
    if expected_owner is not None and owner != expected_owner:
        _deny("Compose owner label does not match the expected run owner")


def _canonical_source(value: Any) -> str:
    if not isinstance(value, str) or not value or not Path(value).is_absolute():
        _deny("mount sources must be absolute host paths")
    source = Path(value)
    if source.is_symlink():
        _deny("mount source symlinks are not accepted")
    absolute = source.absolute()
    try:
        resolved = source.resolve()
    except OSError as error:
        raise StaticNoNetworkEnvironmentError("mount source is unreadable") from error
    if absolute != resolved:
        _deny("mount source path must not traverse symlinks")
    return str(resolved)


def _expected_mount_sources(trial_paths: TrialPaths) -> dict[str, str]:
    return {
        "/logs/agent": _canonical_source(str(trial_paths.agent_dir.absolute())),
        "/logs/verifier": _canonical_source(str(trial_paths.verifier_dir.absolute())),
        "/logs/user-agent": _canonical_source(
            str(trial_paths.user_agent_dir.absolute())
        ),
        "/logs/artifacts": _canonical_source(
            str(trial_paths.host_artifact_path("main", "/logs/artifacts").absolute())
        ),
    }


def validate_mounts(
    mounts: Sequence[Mapping[str, Any]] | None,
    *,
    trial_paths: TrialPaths,
) -> None:
    """Allow only Harbor's standard writable log bind mounts."""
    expected = _expected_mount_sources(trial_paths)
    seen: set[str] = set()
    for mount in mounts or ():
        if not isinstance(mount, Mapping):
            _deny("environment mounts must be mappings")
        if set(mount) - {"type", "source", "target", "read_only"}:
            _deny("environment mounts contain unsupported fields")
        if mount.get("type") != "bind":
            _deny("static no-network environments allow bind mounts only")
        if mount.get("read_only", False) is not False:
            _deny("static no-network log mounts must remain writable")
        target = mount.get("target")
        if not isinstance(target, str) or target not in _ALLOWED_MOUNT_TARGETS:
            _deny("environment mount target is not allowlisted")
        if target in seen:
            _deny("environment mount targets must be unique")
        seen.add(target)
        if _canonical_source(mount.get("source")) != expected[target]:
            _deny("environment mount source is not the owned Harbor path")


def _load_yaml_document(path: Path) -> Mapping[str, Any]:
    if path.is_symlink() or not path.is_file():
        _deny("compose definition must be a regular file")
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as error:
        raise StaticNoNetworkEnvironmentError(
            "compose definition is unreadable"
        ) from error
    if not isinstance(value, Mapping):
        _deny("compose definition must be a mapping")
    return value


def _validate_static_main_service(
    service: Mapping[str, Any], *, expected_owner: str | None = None
) -> None:
    if set(service) - _ALLOWED_TASK_SERVICE_KEYS:
        _deny("task compose contains unsupported startup or service fields")
    if "network_mode" in service and service["network_mode"] != "none":
        _deny("task compose must declare network_mode: none")
    if "privileged" in service and service["privileged"] is not False:
        _deny("task compose must not enable privileged mode")
    if "cap_drop" in service and service["cap_drop"] != ["ALL"]:
        _deny("task compose must drop all Linux capabilities")
    if "security_opt" in service and service["security_opt"] != [
        "no-new-privileges:true"
    ]:
        _deny("task compose must enable no-new-privileges")
    if "pids_limit" in service and service["pids_limit"] != 128:
        _deny("task compose must retain the fixed pids limit")
    if "labels" in service:
        _validate_owner_labels(service["labels"], expected_owner=expected_owner)
    elif expected_owner is not None:
        _deny("task Compose owner label is missing")


def validate_static_task_compose(
    document_or_path: Mapping[str, Any] | Path,
    *,
    expected_owner: str | None = None,
) -> None:
    """Validate the only task-authored Compose overlay this adapter accepts."""
    document = (
        _load_yaml_document(document_or_path)
        if isinstance(document_or_path, Path)
        else document_or_path
    )
    if not isinstance(document, Mapping) or set(document) != _ALLOWED_TASK_COMPOSE_KEYS:
        _deny(
            "task compose may not declare networks, volumes, or other top-level objects"
        )
    services = document.get("services")
    if not isinstance(services, Mapping) or set(services) != {"main"}:
        _deny("task compose must contain exactly the main service")
    service = services.get("main")
    if not isinstance(service, Mapping):
        _deny("task compose main service must be a mapping")
    _validate_static_main_service(service, expected_owner=expected_owner)


def _finite_positive(value: Any, *, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _deny(f"{label} must be a finite positive number")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        _deny(f"{label} must be a finite positive number")
    return number


def _memory_bytes(value: Any, *, label: str) -> int:
    if not isinstance(value, str) or re_fullmatch(_MEMORY_VALUE, value) is None:
        _deny(f"{label} must be a finite positive memory value")
    digits = value[:-1] if value[-1].lower() in "bkmg" else value
    unit = value[-1].lower() if value[-1].lower() in "bkmg" else ""
    return int(digits) * {"": 1, "b": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit]


def _validate_resource_mapping(value: Any, *, label: str) -> None:
    if not isinstance(value, Mapping) or set(value) - _ALLOWED_RESOURCE_VALUES:
        _deny(f"{label} contains unsupported resources")
    for key, resource in value.items():
        if key == "cpus":
            _finite_positive(resource, label=f"{label}.cpus")
        else:
            _memory_bytes(resource, label=f"{label}.memory")


def _validate_resolved_resources(
    service: Mapping[str, Any],
    *,
    expected_cpu_limit: int | None,
    expected_cpu_request: int | None,
    expected_memory_limit_mb: int | None,
    expected_memory_request_mb: int | None,
    enforce_binding: bool,
) -> None:
    cpus = service.get("cpus")
    _finite_positive(cpus, label="resolved compose cpu limit")
    if (
        enforce_binding
        and expected_cpu_limit is not None
        and cpus != expected_cpu_limit
    ):
        _deny("resolved compose changed the inherited cpu limit")

    memory = service.get("mem_limit")
    if _memory_bytes(memory, label="resolved compose memory limit") <= 0:
        _deny("resolved compose memory limit is invalid")
    if (
        enforce_binding
        and expected_memory_limit_mb is not None
        and _memory_bytes(memory, label="resolved compose memory limit")
        != expected_memory_limit_mb * 1024**2
    ):
        _deny("resolved compose changed the inherited memory limit")

    expected_reservations: dict[str, str] = {}
    if expected_cpu_request is not None:
        expected_reservations["cpus"] = str(expected_cpu_request)
    if expected_memory_request_mb is not None:
        expected_reservations["memory"] = f"{expected_memory_request_mb}M"

    deploy = service.get("deploy")
    if deploy is None:
        if enforce_binding and expected_reservations:
            _deny("resolved compose dropped inherited resource reservations")
        return
    if not isinstance(deploy, Mapping) or set(deploy) - _ALLOWED_DEPLOY_KEYS:
        _deny("resolved compose deploy settings are not allowlisted")
    resources = deploy.get("resources")
    if not isinstance(resources, Mapping) or set(resources) - _ALLOWED_RESOURCE_KEYS:
        _deny("resolved compose resource policy is not allowlisted")
    for key, resource in resources.items():
        _validate_resource_mapping(resource, label=f"deploy.resources.{key}")
    if enforce_binding and (
        set(resources) != {"reservations"}
        or resources["reservations"] != expected_reservations
    ):
        _deny("resolved compose resource reservations drifted")


def _normalize_volume_entries(value: Any) -> dict[str, tuple[str, str]]:
    if not isinstance(value, list):
        _deny("resolved compose volumes must be a list")
    actual: dict[str, tuple[str, str]] = {}
    for mount in value:
        if not isinstance(mount, Mapping):
            _deny("resolved compose volumes must be mappings")
        if set(mount) - {"source", "target", "type", "read_only"}:
            _deny("resolved compose volume contains unsupported fields")
        if mount.get("type") != "bind" or mount.get("read_only", False) is not False:
            _deny("resolved compose log mounts must be writable bind mounts")
        target = mount.get("target")
        if not isinstance(target, str) or target not in _ALLOWED_MOUNT_TARGETS:
            _deny("resolved compose volume target is not allowlisted")
        if target in actual:
            _deny("resolved compose volume targets must be unique")
        actual[target] = (_canonical_source(mount.get("source")), target)
    return actual


def _expected_volume_entries(
    expected_mounts: Sequence[Mapping[str, Any]] | None,
) -> dict[str, tuple[str, str]]:
    expected: dict[str, tuple[str, str]] = {}
    for mount in expected_mounts or ():
        if not isinstance(mount, Mapping):
            _deny("expected environment mounts must be mappings")
        target = mount.get("target")
        if not isinstance(target, str) or target not in _ALLOWED_MOUNT_TARGETS:
            _deny("expected environment mount target is not allowlisted")
        if target in expected:
            _deny("expected environment mount targets must be unique")
        expected[target] = (_canonical_source(mount.get("source")), target)
    return expected


def _validate_resolved_build(build: Any, *, environment_dir: Path | None) -> None:
    if not isinstance(build, Mapping) or set(build) - _ALLOWED_BUILD_KEYS:
        _deny("resolved compose build settings are not allowlisted")
    context = build.get("context")
    if not isinstance(context, str) or not Path(context).is_absolute():
        _deny("resolved compose build context must be absolute")
    if environment_dir is not None:
        expected = str(environment_dir.resolve().absolute())
        if context != expected:
            _deny("resolved compose build context is not the task environment")
    if build.get("dockerfile") != "Dockerfile":
        _deny("resolved compose must build the task Dockerfile")
    if build.get("network") != "none":
        _deny("resolved compose Dockerfile builds must use network=none")
    if build.get("pull", False) is not False:
        _deny("resolved compose Dockerfile builds must not pull images")


def validate_resolved_compose(
    document: Mapping[str, Any],
    *,
    environment_dir: Path | None = None,
    expected_image: str | None = None,
    expected_mounts: Sequence[Mapping[str, Any]] | None = None,
    expected_env: Mapping[str, str] | None = None,
    expected_owner: str | None = None,
    expected_project: str | None = None,
    expected_cpu_limit: int | None = None,
    expected_cpu_request: int | None = None,
    expected_memory_limit_mb: int | None = None,
    expected_memory_request_mb: int | None = None,
    enforce_resource_binding: bool = True,
) -> None:
    """Validate Docker Compose's resolved JSON without changing it."""
    _reject_compose_interpolation(document)
    if not isinstance(document, Mapping) or set(document) - {"name", "services"}:
        _deny("resolved compose may not contain networks or other top-level objects")
    if "name" in document and not isinstance(document["name"], str):
        _deny("resolved compose project name is malformed")
    if expected_project is not None and document.get("name") != expected_project:
        _deny("resolved compose project does not match the expected run project")
    services = document.get("services")
    if not isinstance(services, Mapping) or set(services) != {"main"}:
        _deny("resolved compose must contain exactly the main service")
    service = services.get("main")
    if not isinstance(service, Mapping):
        _deny("resolved compose main service must be a mapping")
    if set(service) - _ALLOWED_RESOLVED_SERVICE_KEYS:
        _deny("resolved compose contains an unsupported service or startup field")
    if service.get("network_mode") != "none":
        _deny("resolved compose main service must use network_mode=none only")
    if service.get("privileged", False) is not False:
        _deny("resolved compose must not enable privileged mode")
    if service.get("cap_drop") != ["ALL"]:
        _deny("resolved compose must drop all Linux capabilities")
    if service.get("security_opt") != ["no-new-privileges:true"]:
        _deny("resolved compose must enable no-new-privileges")
    if service.get("pids_limit") != 128:
        _deny("resolved compose must retain the fixed pids limit")
    if service.get("command") != ["sh", "-c", "sleep infinity"]:
        _deny("resolved compose startup command is not the fixed Harbor command")
    if "entrypoint" in service and service["entrypoint"] is not None:
        _deny("resolved compose may not inject an entrypoint")
    if "labels" in service:
        _validate_owner_labels(service["labels"], expected_owner=expected_owner)
    elif expected_owner is not None:
        _deny("resolved Compose owner label is missing")

    if "environment" in service:
        _validate_env_mapping(
            service["environment"], label="resolved compose environment"
        )
        if expected_env is not None and dict(service["environment"]) != dict(
            expected_env
        ):
            _deny("resolved compose environment changed the inherited values")
    elif expected_env:
        _deny("resolved compose dropped inherited environment variables")

    actual_mounts = (
        _normalize_volume_entries(service["volumes"]) if "volumes" in service else {}
    )
    if actual_mounts != _expected_volume_entries(expected_mounts):
        _deny("resolved compose mounts do not match the inherited Harbor log mounts")

    _validate_resolved_resources(
        service,
        expected_cpu_limit=expected_cpu_limit,
        expected_cpu_request=expected_cpu_request,
        expected_memory_limit_mb=expected_memory_limit_mb,
        expected_memory_request_mb=expected_memory_request_mb,
        enforce_binding=enforce_resource_binding,
    )

    has_build = "build" in service
    has_image = "image" in service
    if has_build == has_image:
        _deny("resolved compose must select exactly one build or image source")
    if expected_image is None:
        if not has_build:
            _deny("resolved compose must use the offline task build")
        _validate_resolved_build(service["build"], environment_dir=environment_dir)
        if service.get("pull_policy") != "build":
            _deny("resolved compose build pull policy drifted")
    else:
        if not has_image:
            _deny("resolved compose must use the requested pinned image")
        image = service.get("image")
        if not isinstance(image, str):
            _deny("resolved compose image is malformed")
        validate_pinned_image(image)
        if image != expected_image:
            _deny("resolved compose image is not the requested pinned image")
        if service.get("pull_policy") != "never":
            _deny("resolved compose prebuilt images must never be pulled")


def _validate_no_network_policy(
    policy: NetworkPolicy | None,
    *,
    label: str,
    required: bool = True,
) -> None:
    if policy is None:
        if required:
            _deny(f"{label} must be explicitly no-network")
        return
    if policy.network_mode != NetworkMode.NO_NETWORK or policy.allowed_hosts:
        _deny(f"{label} must be no-network with no allowed hosts")


def validate_offline_dockerfile(path: Path) -> None:
    """Require one pinned FROM and only local COPY-style build instructions."""
    if path.is_symlink() or not path.is_file():
        _deny("static no-network builds require a regular Dockerfile")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise StaticNoNetworkEnvironmentError("Dockerfile is unreadable") from error
    if "\x00" in text or text.count(OFFLINE_BUILD_MARKER) != 1:
        _deny("Dockerfile lacks the explicit offline-build marker")
    first_nonempty = next(
        (line.strip() for line in text.splitlines() if line.strip()), None
    )
    if first_nonempty != OFFLINE_BUILD_MARKER:
        _deny("Dockerfile must begin with the offline-build marker")

    seen_from = 0
    seen_workdir = 0
    seen_copy_repository = False
    seen_cmd = 0
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == OFFLINE_BUILD_MARKER:
            continue
        if raw_line.rstrip().endswith("\\") or stripped.startswith("\\"):
            _deny("Dockerfile line continuations are not allowed")
        parts = stripped.split(None, 1)
        instruction = parts[0].upper()
        argument = parts[1].strip() if len(parts) == 2 else ""
        if instruction not in _ALLOWED_DOCKERFILE_INSTRUCTIONS:
            _deny(f"Dockerfile instruction {instruction!r} is not allowlisted")

        if instruction == "FROM":
            tokens = _split_dockerfile_argument(argument, "FROM")
            if len(tokens) != 1:
                _deny("Dockerfile FROM must select one pinned image")
            validate_pinned_image(tokens[0])
            seen_from += 1
        elif instruction == "WORKDIR":
            if argument != "/app":
                _deny("Dockerfile WORKDIR must be the fixed /app directory")
            seen_workdir += 1
        elif instruction == "COPY":
            tokens = _split_dockerfile_argument(argument, "COPY")
            if len(tokens) < 2 or any(token.startswith("-") for token in tokens[:-1]):
                _deny("Dockerfile COPY contains an unsupported source")
            destination = tokens[-1]
            if destination not in {"/app/", "/opt/ffb-test-toolchain/"}:
                _deny("Dockerfile COPY destination is not allowlisted")
            for source in tokens[:-1]:
                source_path = Path(source)
                if (
                    not source
                    or source.startswith("/")
                    or any(part in {"", ".", ".."} for part in source_path.parts)
                    or any(marker in source for marker in ("$", "`", "://", "*", "?"))
                    or source_path.parts[0] not in _ALLOWED_COPY_ROOTS
                ):
                    _deny("Dockerfile COPY source is not a generated local asset")
                if source_path.parts[0] == "repository" and destination == "/app/":
                    seen_copy_repository = True
        elif instruction == "ENV":
            tokens = _split_dockerfile_argument(argument, "ENV")
            if not tokens:
                _deny("Dockerfile ENV must not be empty")
            for token in tokens:
                if "=" not in token:
                    _deny("Dockerfile ENV must use KEY=VALUE entries")
                key, value = token.split("=", 1)
                if (
                    key not in _ALLOWED_DOCKERFILE_ENV
                    or re_fullmatch(_ENVIRONMENT_KEY, key) is None
                ):
                    _deny("Dockerfile ENV key is not allowlisted")
                if any(marker in value for marker in ("\x00", "\n", "\r", "$", "`")):
                    _deny("Dockerfile ENV value is unsafe")
        elif instruction == "CMD":
            try:
                command = json.loads(argument)
            except json.JSONDecodeError as error:
                raise StaticNoNetworkEnvironmentError(
                    "Dockerfile CMD is not JSON"
                ) from error
            if command != ["sleep", "infinity"]:
                _deny("Dockerfile CMD must retain Harbor's inert keepalive")
            seen_cmd += 1

    if seen_from != 1 or seen_workdir != 1 or not seen_copy_repository or seen_cmd != 1:
        _deny(
            "Dockerfile must contain one pinned FROM, /app WORKDIR, repository COPY, and CMD"
        )


def _split_dockerfile_argument(argument: str, instruction: str) -> list[str]:
    try:
        return shlex.split(argument, posix=True)
    except ValueError as error:
        raise StaticNoNetworkEnvironmentError(
            f"Dockerfile {instruction} is not parseable"
        ) from error


class StaticNoNetworkDockerEnvironment(DockerEnvironment):
    """Harbor 0.22 DockerEnvironment constrained to one Linux static service."""

    def __init__(
        self,
        environment_dir: Path,
        environment_name: str,
        session_id: str,
        trial_paths: TrialPaths,
        task_env_config: EnvironmentConfig,
        keep_containers: bool = False,
        network_policy: NetworkPolicy | None = None,
        phase_network_policies: Sequence[NetworkPolicy] | None = None,
        *args: Any,
        persistent_env: dict[str, str] | None = None,
        mounts: list[ServiceVolumeConfig] | None = None,
        extra_docker_compose: Sequence[Path | str] | None = None,
        expected_owner: str | None = None,
        expected_project: str | None = None,
        **kwargs: Any,
    ) -> None:
        if args:
            _deny("static adapter does not accept positional extension arguments")
        check_harbor_compatibility()
        self._expected_owner = _validate_expected_owner(
            expected_owner if expected_owner is not None else _load_runtime_owner()
        )
        derived_project = _compose_project_name(session_id)
        if expected_project is not None and expected_project != derived_project:
            _deny("static adapter expected project does not match Harbor session")
        self._expected_project = expected_project or derived_project
        if sys.platform != "linux":
            _deny("static no-network DockerEnvironment requires a Linux host")
        if task_env_config.os != TaskOS.LINUX:
            _deny("static no-network DockerEnvironment rejects Windows tasks")
        if (
            task_env_config.network_mode != NetworkMode.NO_NETWORK
            or task_env_config.allowed_hosts
        ):
            _deny("task environment network policy must be no-network")
        _validate_no_network_policy(network_policy, label="startup network policy")
        phases = tuple(phase_network_policies or ())
        for index, phase in enumerate(phases):
            _validate_no_network_policy(phase, label=f"phase network policy {index}")
        if extra_docker_compose:
            _deny("extra Docker Compose overlays are not accepted")
        if task_env_config.healthcheck is not None:
            _deny("task healthchecks are not accepted")
        if task_env_config.workdir is not None:
            _deny("task working-directory startup injection is not accepted")
        if task_env_config.skills_dir is not None or task_env_config.mcp_servers:
            _deny("task startup injection is not accepted")
        if task_env_config.allow_internet is not None:
            _deny("legacy allow_internet configuration is not accepted")
        _validate_env_mapping(task_env_config.env, label="task environment")
        _validate_env_mapping(persistent_env or {}, label="persistent environment")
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
                _deny(
                    f"static adapter requires a finite {key.replace('_enforcement_policy', '')} limit"
                )

        self._static_compose_temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._static_runtime_compose_path: Path | None = None
        self._static_build_compose_path: Path | None = None
        self._static_prebuilt_compose_path: Path | None = None
        self._frozen_compose_path: Path | None = None
        self._frozen_compose_bytes: bytes | None = None
        self._frozen_compose_digest: str | None = None
        self._dockerfile_digest: str | None = None
        self._startup_attempted = False
        self._owned_container_ids: tuple[str, ...] | None = None

        super().__init__(
            environment_dir=environment_dir,
            environment_name=environment_name,
            session_id=session_id,
            trial_paths=trial_paths,
            task_env_config=task_env_config.model_copy(deep=True),
            keep_containers=keep_containers,
            network_policy=copy.deepcopy(network_policy),
            phase_network_policies=copy.deepcopy(phases),
            persistent_env=copy.deepcopy(persistent_env),
            mounts=copy.deepcopy(mounts),
            extra_docker_compose=None,
            **kwargs,
        )
        if self._resource_limit_value("cpu", auto_mode=ResourceMode.LIMIT) is None:
            _deny("static adapter requires a finite cpu limit")
        if self._resource_limit_value("memory", auto_mode=ResourceMode.LIMIT) is None:
            _deny("static adapter requires a finite memory limit")

    @staticmethod
    @override
    def _requires_egress_control(
        *,
        startup_network_policy: NetworkPolicy,
        phase_network_policies: Sequence[NetworkPolicy],
    ) -> bool:
        policies = (startup_network_policy, *phase_network_policies)
        if policies and all(
            policy.network_mode == NetworkMode.NO_NETWORK and not policy.allowed_hosts
            for policy in policies
        ):
            return False
        _deny("static adapter admits only explicit no-network policies")

    @property
    @override
    def capabilities(self) -> EnvironmentCapabilities:
        return EnvironmentCapabilities(
            disable_internet=True, mounted=True, docker_compose=True
        )

    @override
    def validate_network_policy_support(
        self, network_policy: NetworkPolicy | None = None
    ) -> None:
        effective = network_policy or self.network_policy
        _validate_no_network_policy(effective, label="network policy")
        super().validate_network_policy_support(effective)

    @override
    def _validate_definition(self) -> None:
        super()._validate_definition()
        task_compose = self._environment_docker_compose_path
        if task_compose.exists():
            validate_static_task_compose(
                task_compose, expected_owner=self._expected_owner
            )

    def _ensure_static_compose_files(self) -> None:
        if self._static_compose_temp_dir is not None:
            return
        temp_dir = tempfile.TemporaryDirectory(prefix="ffb-static-docker-")
        root = Path(temp_dir.name)
        runtime = root / "docker-compose-static-runtime.json"
        build = root / "docker-compose-static-build.json"
        prebuilt = root / "docker-compose-static-prebuilt.json"
        runtime.write_text(
            json.dumps(
                {
                    "services": {
                        "main": {
                            "network_mode": "none",
                            "privileged": False,
                            "cap_drop": ["ALL"],
                            "security_opt": ["no-new-privileges:true"],
                            "pids_limit": 128,
                        }
                    }
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        build.write_text(
            json.dumps(
                {"services": {"main": {"build": {"network": "none", "pull": False}}}},
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        prebuilt.write_text(
            json.dumps(
                {"services": {"main": {"pull_policy": "never"}}}, sort_keys=True
            ),
            encoding="utf-8",
        )
        for path in (runtime, build, prebuilt):
            path.chmod(0o400)
        self._static_compose_temp_dir = temp_dir
        self._static_runtime_compose_path = runtime
        self._static_build_compose_path = build
        self._static_prebuilt_compose_path = prebuilt

    @property
    @override
    def _docker_compose_paths(self) -> list[Path]:
        if self._frozen_compose_path is not None:
            return [self._frozen_compose_path]
        self._ensure_static_compose_files()
        paths = [*super()._docker_compose_paths]
        if self._static_runtime_compose_path is None:
            raise RuntimeError("static runtime Compose overlay is unavailable")
        paths.append(self._static_runtime_compose_path)
        if self._use_prebuilt:
            if self._static_prebuilt_compose_path is None:
                raise RuntimeError("static prebuilt Compose overlay is unavailable")
            paths.append(self._static_prebuilt_compose_path)
        else:
            if self._static_build_compose_path is None:
                raise RuntimeError("static build Compose overlay is unavailable")
            paths.append(self._static_build_compose_path)
        return paths

    def _expected_compose_kwargs(self) -> dict[str, Any]:
        return {
            "environment_dir": self.environment_dir,
            "expected_image": (
                self.task_env_config.docker_image if self._use_prebuilt else None
            ),
            "expected_mounts": self._mounts,
            "expected_env": self._startup_env(),
            "expected_owner": self._expected_owner,
            "expected_project": self._expected_project,
            "expected_cpu_limit": self._resource_limit_value(
                "cpu", auto_mode=ResourceMode.LIMIT
            ),
            "expected_cpu_request": self._resource_request_value(
                "cpu", auto_mode=ResourceMode.LIMIT
            ),
            "expected_memory_limit_mb": self._resource_limit_value(
                "memory", auto_mode=ResourceMode.LIMIT
            ),
            "expected_memory_request_mb": self._resource_request_value(
                "memory", auto_mode=ResourceMode.LIMIT
            ),
            "enforce_resource_binding": True,
        }

    def _freeze_compose(self, document: Mapping[str, Any]) -> None:
        self._ensure_static_compose_files()
        if self._static_compose_temp_dir is None:
            raise RuntimeError("static Compose temp directory is unavailable")
        frozen = (
            Path(self._static_compose_temp_dir.name)
            / "docker-compose-static-frozen.json"
        )
        frozen_bytes = (
            json.dumps(
                document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode()
            + b"\n"
        )
        fd = os.open(
            frozen,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, "wb") as output:
            output.write(frozen_bytes)
            output.flush()
            os.fsync(output.fileno())
        frozen.chmod(0o400)
        self._frozen_compose_path = frozen
        self._frozen_compose_bytes = frozen_bytes
        self._frozen_compose_digest = hashlib.sha256(frozen_bytes).hexdigest()

    def _assert_frozen_inputs_unchanged(self) -> None:
        path = self._frozen_compose_path
        expected = self._frozen_compose_bytes
        if path is None or expected is None or path.is_symlink() or not path.is_file():
            _deny("frozen Compose composition is unavailable")
        try:
            actual = path.read_bytes()
        except OSError as error:
            raise StaticNoNetworkEnvironmentError(
                "frozen Compose composition is unreadable"
            ) from error
        if (
            actual != expected
            or hashlib.sha256(actual).hexdigest() != self._frozen_compose_digest
        ):
            _deny("frozen Compose composition changed before use")
        if self._dockerfile_digest is not None:
            try:
                current = hashlib.sha256(self._dockerfile_path.read_bytes()).hexdigest()
            except OSError as error:
                raise StaticNoNetworkEnvironmentError(
                    "validated Dockerfile is unreadable"
                ) from error
            if current != self._dockerfile_digest:
                _deny("validated Dockerfile changed before use")

    async def _docker_output(self, arguments: Sequence[str], *, label: str) -> str:
        try:
            output = await asyncio.to_thread(_docker, arguments)
        except Exception as error:
            raise StaticNoNetworkEnvironmentError(
                f"{label} Docker inspection failed"
            ) from error
        if not isinstance(output, str):
            _deny(f"{label} Docker inspection returned invalid output")
        return output

    async def _inspect_containers(
        self, container_ids: Sequence[str], *, label: str
    ) -> list[dict[str, Any]]:
        if not container_ids:
            _deny(f"{label} container identity is missing")
        raw = await self._docker_output(
            ["inspect", *container_ids], label=f"{label} container"
        )
        try:
            records = json.loads(raw)
        except json.JSONDecodeError as error:
            raise StaticNoNetworkEnvironmentError(
                f"{label} container inspection returned invalid JSON"
            ) from error
        if not isinstance(records, list) or any(
            not isinstance(record, dict) for record in records
        ):
            _deny(f"{label} container inspection returned invalid records")
        if {record.get("Id") for record in records} != set(container_ids):
            _deny(f"{label} container inspection identity mismatch")
        return records

    def _validate_owned_container_records(
        self,
        records: Sequence[Mapping[str, Any]],
        container_ids: Sequence[str],
        *,
        label: str,
    ) -> None:
        if len(records) != 1 or len(container_ids) != 1:
            _deny(f"{label} must contain exactly one owned main container")
        for record in records:
            config = record.get("Config")
            labels = config.get("Labels") if isinstance(config, Mapping) else None
            if not isinstance(labels, Mapping):
                _deny(f"{label} container ownership is unknown")
            if (
                labels.get(OWNER_LABEL) != self._expected_owner
                or labels.get("com.docker.compose.project") != self._expected_project
                or labels.get("com.docker.compose.service") != "main"
            ):
                _deny(f"{label} container ownership does not match the run")

    async def _reject_preexisting_project_resources(self) -> None:
        project_filter = "label=com.docker.compose.project=" + self._expected_project
        raw_ids = await self._docker_output(
            [
                "ps",
                "--all",
                "--quiet",
                "--no-trunc",
                "--filter",
                project_filter,
            ],
            label="pre-start project",
        )
        container_ids = _container_ids(raw_ids, label="pre-start project")
        if container_ids:
            records = await self._inspect_containers(
                container_ids, label="pre-start project"
            )
            self._validate_owned_container_records(
                records, container_ids, label="pre-start project"
            )
            _deny("preexisting Compose project resources are not allowed")

        for resource, arguments in (
            (
                "network",
                ["network", "ls", "--quiet", "--filter", project_filter],
            ),
            (
                "volume",
                ["volume", "ls", "--quiet", "--filter", project_filter],
            ),
            (
                "image",
                ["image", "ls", "--quiet", "--no-trunc", "--filter", project_filter],
            ),
        ):
            output = await self._docker_output(
                arguments, label=f"pre-start project {resource}"
            )
            if output.strip():
                _deny("preexisting Compose project resources are not allowed")

    async def _bind_owned_container_ids(self) -> None:
        project_filter = "label=com.docker.compose.project=" + self._expected_project
        raw_ids = await self._docker_output(
            [
                "ps",
                "--all",
                "--quiet",
                "--no-trunc",
                "--filter",
                project_filter,
            ],
            label="started project",
        )
        container_ids = _container_ids(raw_ids, label="started project")
        if not container_ids:
            _deny("started project container identity is missing")
        records = await self._inspect_containers(container_ids, label="started project")
        self._validate_owned_container_records(
            records, container_ids, label="started project"
        )
        self._owned_container_ids = tuple(container_ids)

    async def _resolve_and_freeze(self, timeout_sec: int | None) -> ExecResult:
        resolved = await super()._run_docker_compose_command(
            ["config", "--format", "json"],
            check=True,
            timeout_sec=timeout_sec,
        )
        if not resolved.stdout:
            _deny("Docker Compose returned no resolved configuration")
        try:
            document = json.loads(resolved.stdout)
        except json.JSONDecodeError as error:
            raise StaticNoNetworkEnvironmentError(
                "Docker Compose returned invalid resolved JSON"
            ) from error
        validate_resolved_compose(document, **self._expected_compose_kwargs())
        if "build" in document["services"]["main"]:
            validate_offline_dockerfile(self._dockerfile_path)
            self._dockerfile_digest = hashlib.sha256(
                self._dockerfile_path.read_bytes()
            ).hexdigest()
        self._freeze_compose(document)
        return resolved

    @override
    async def _run_docker_compose_command(
        self,
        command: list[str],
        check: bool = True,
        timeout_sec: int | None = None,
        stdin_data: bytes | None = None,
        on_output: OutputCallback | None = None,
    ) -> ExecResult:
        if command == ["config", "--format", "json"]:
            if self._frozen_compose_path is not None:
                self._assert_frozen_inputs_unchanged()
                if self._frozen_compose_bytes is None:
                    _deny("frozen Compose composition is unavailable")
                return ExecResult(
                    stdout=self._frozen_compose_bytes.decode(),
                    return_code=0,
                )
            return await self._resolve_and_freeze(timeout_sec)
        if command and command[0] == "config":
            _deny("static adapter requires config --format json")
        if not command:
            _deny("static adapter requires a Docker Compose command")
        if self._frozen_compose_path is None:
            await self._resolve_and_freeze(timeout_sec)
        self._assert_frozen_inputs_unchanged()
        return await super()._run_docker_compose_command(
            command,
            check=check,
            timeout_sec=timeout_sec,
            stdin_data=stdin_data,
            on_output=on_output,
        )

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
        else:
            validate_offline_dockerfile(self._dockerfile_path)

    @override
    async def start(self, force_build: bool) -> None:
        self._startup_attempted = True
        self._validate_start_definition(force_build)
        self._mounts_compose_path = self._write_mounts_compose_file()
        self._resources_compose_path = self._write_resources_compose_file()
        self._env_compose_path = self._write_env_compose_file()
        self._write_egress_control_services_compose_file()

        self._use_prebuilt = should_use_prebuilt_docker_image(
            self.environment_dir,
            docker_image=self.task_env_config.docker_image,
            force_build=force_build,
        )
        self._validate_daemon_mode()

        # Resolve and freeze the exact inputs before inspecting or creating any
        # project resource.  The inherited start path's stale-project `down`
        # is intentionally not called.
        await self._run_docker_compose_command(["config", "--format", "json"])
        await self._reject_preexisting_project_resources()

        if not self._use_prebuilt:
            lock = self._image_build_locks.setdefault(
                self.environment_name, asyncio.Lock()
            )
            async with lock:
                await self._run_docker_compose_command(["build"])

        image_to_check = (
            self.task_env_config.docker_image
            if self._use_prebuilt
            else self._main_image_name
        )
        if image_to_check:
            await self._validate_image_os(image_to_check)

        await self._run_docker_compose_command(["up", "--detach", "--wait"])
        await self._bind_owned_container_ids()

        if not self._is_windows_container:
            await self.ensure_dirs(self._mount_targets(writable_only=True))
        await self._upload_environment_dir_after_start()

    def _cleanup_static_compose_files(self) -> None:
        temp_dir = self._static_compose_temp_dir
        self._static_compose_temp_dir = None
        self._static_runtime_compose_path = None
        self._static_build_compose_path = None
        self._static_prebuilt_compose_path = None
        self._frozen_compose_path = None
        self._frozen_compose_bytes = None
        self._frozen_compose_digest = None
        self._dockerfile_digest = None
        if temp_dir is not None:
            temp_dir.cleanup()

    @override
    async def stop(self, delete: bool) -> None:
        try:
            if not self._startup_attempted:
                return
            container_ids = self._owned_container_ids
            if container_ids is None:
                _deny("owned container binding is unavailable for cleanup")
            records = await self._inspect_containers(container_ids, label="cleanup")
            self._validate_owned_container_records(
                records, container_ids, label="cleanup"
            )
            if self._keep_containers:
                await self._docker_output(
                    ["stop", *container_ids], label="owned container stop"
                )
            else:
                del delete
                await self._docker_output(
                    ["rm", "--force", *container_ids], label="owned container cleanup"
                )
            self._owned_container_ids = ()
        finally:
            self._cleanup_mounts_compose_file()
            self._cleanup_resources_compose_file()
            self._cleanup_env_compose_file()
            self._cleanup_egress_control_services_compose_file()
            self._cleanup_static_compose_files()


__all__ = [
    "ENVIRONMENT_IMPORT_PATH",
    "OFFLINE_BUILD_MARKER",
    "OWNER_LABEL",
    "PYTHON_IMAGE",
    "SUPPORTED_HARBOR_VERSION",
    "StaticNoNetworkDockerEnvironment",
    "StaticNoNetworkEnvironmentError",
    "check_harbor_compatibility",
    "validate_mounts",
    "validate_offline_dockerfile",
    "validate_pinned_image",
    "validate_resolved_compose",
    "validate_static_task_compose",
]
