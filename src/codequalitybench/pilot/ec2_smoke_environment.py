"""Fail-closed selection and protected construction for one Harbor EC2 environment.

Selection consumes only caller-supplied immutable observations. Harbor is imported only
inside the protected factory after every exact binding and explicit constructor value
has been checked. Importing this module performs no credential discovery or I/O.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import import_module
from inspect import Parameter, signature
from typing import Any

from codequalitybench.pilot.cloud_contracts import (
    CoordinatorPrincipalBinding,
    ImmutableEC2Environment,
)
from codequalitybench.pilot.ec2_private_ssh import (
    ENVIRONMENT_IDENTITY,
    HostTrust,
    TunnelBinding,
    TunnelRouteDecision,
)


class EnvironmentSelectionError(ValueError):
    """Raised before protected activity when an environment binding is not exact."""


@dataclass(frozen=True, slots=True)
class SelectedEC2Environment:
    environment_id: str
    principal_id: str
    account_id: str
    region: str
    availability_zone: str
    vpc_id: str
    subnet_id: str
    security_group_id: str
    ami_id: str
    ami_digest: str
    instance_type: str
    architecture: str
    harbor_class: str
    harbor_version: str
    root_volume_gib: int


@dataclass(frozen=True, slots=True)
class ProtectedFactoryCapability:
    """Explicit non-serializable decision passed by a separately authorized caller."""

    authorized: bool
    environment_id: str
    principal_id: str


@dataclass(frozen=True, slots=True)
class HarborEC2FactoryConfig:
    """Reviewed Harbor values bound to one already-resolved private SSH tunnel."""

    environment_dir: str
    environment_name: str
    session_id: str
    trial_paths: tuple[str, ...]
    task_env_config: tuple[tuple[str, str], ...]
    region: str
    ami_id: str
    instance_type: str
    subnet_id: str
    security_group_ids: tuple[str, ...]
    root_volume_size_gb: int
    root_volume_type: str
    root_device_name: str
    tags: tuple[tuple[str, str], ...]
    docker_ready_timeout_sec: int
    instance_ready_timeout_sec: int
    compose_up_timeout_sec: int
    logger: object
    override_cpus: int
    override_memory_mb: int
    override_storage_mb: int
    tunnel_binding: TunnelBinding
    host_trust: HostTrust
    tunnel_route: TunnelRouteDecision


HarborConstructor = Callable[..., object]


def _mapping(value: object, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EnvironmentSelectionError(f"{label} must be an exact mapping")
    return value


def _nonempty(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EnvironmentSelectionError(f"{label} must be explicit and non-empty")
    return value


def select_exact_environment(
    *,
    candidates: Sequence[ImmutableEC2Environment],
    expected_environment_id: str,
    principal: CoordinatorPrincipalBinding,
    expected_account_id: str,
    expected_architecture: str,
) -> SelectedEC2Environment:
    """Select exactly one immutable, internally consistent caller observation."""

    if len(candidates) != 1:
        raise EnvironmentSelectionError("exactly one environment candidate is required")
    environment = candidates[0]
    if environment.identity != expected_environment_id:
        raise EnvironmentSelectionError("environment identity does not match readiness")
    value = environment.to_dict()
    if set(value) != {
        "schema_version",
        "record_kind",
        "aws_location",
        "image_and_compute",
        "harbor_implementation",
        "storage_and_network",
        "lease",
        "ownership_tags",
        "reaper",
        "budget_ref",
        "id",
    }:
        raise EnvironmentSelectionError(
            "environment contains an incomplete or expanded field set"
        )

    location = _mapping(value["aws_location"], "AWS location")
    image = _mapping(value["image_and_compute"], "image and compute")
    harbor = _mapping(value["harbor_implementation"], "Harbor implementation")
    storage = _mapping(value["storage_and_network"], "storage and network")
    lease = _mapping(value["lease"], "lease")
    tags = _mapping(value["ownership_tags"], "ownership tags")
    reaper = _mapping(value["reaper"], "reaper")

    account_id = _nonempty(location.get("account_id"), "AWS account")
    region = _nonempty(location.get("region"), "AWS region")
    zone = _nonempty(location.get("availability_zone"), "availability zone")
    if account_id != expected_account_id or not zone.startswith(region):
        raise EnvironmentSelectionError(
            "account, region, or availability zone mismatch"
        )
    if image.get("architecture") != expected_architecture:
        raise EnvironmentSelectionError("AMI and instance architecture mismatch")
    if (
        image.get("prebuilt_runtime") is not True
        or image.get("mutable_selector_allowed") is not False
    ):
        raise EnvironmentSelectionError("AMI must be prebuilt and selected immutably")
    if harbor != {
        "class": "harbor.environments.ec2.EC2Environment",
        "version": "0.22.0",
    }:
        raise EnvironmentSelectionError(
            "alternate or drifting Harbor implementation denied"
        )
    required_storage = {
        "encrypted_storage": True,
        "delete_on_termination": True,
        "persistent_storage_allowed": False,
        "snapshot_allowed": False,
        "public_ip_allowed": False,
        "public_ingress_allowed": False,
        "default_egress": "deny",
        "metadata_credentials_allowed": False,
        "instance_metadata_hop_limit": 1,
    }
    if storage != required_storage:
        raise EnvironmentSelectionError(
            "storage, network, or metadata posture is unsafe"
        )
    if (
        lease.get("finite") is not True
        or lease.get("renewal_allowed") is not False
        or lease.get("expiry_required") is not True
        or not isinstance(lease.get("lease_seconds"), int)
        or lease["lease_seconds"] <= 0
    ):
        raise EnvironmentSelectionError(
            "lease must be positive, finite, and non-renewable"
        )
    if tags.get("immutable") is not True or tags.get("expiry_tag") != "required":
        raise EnvironmentSelectionError("ownership and expiry tags must be immutable")
    if (
        reaper.get("required") is not True
        or reaper.get("startup_preflight") is not True
        or reaper.get("terminate_action") != "terminate"
        or reaper.get("absence_check_required") is not True
    ):
        raise EnvironmentSelectionError(
            "independent terminate-and-prove-absence reaper is required"
        )

    principal_value = principal.to_dict()
    principal_arn = _nonempty(principal_value.get("principal_arn"), "principal ARN")
    if (
        principal_arn.endswith(":root")
        or principal_value.get("root_allowed") is not False
        or principal_value.get("sandbox_allowed") is not False
        or f"::{account_id}:" not in principal_arn
        or principal_value.get("credential_source_class")
        != "trusted-coordinator-broker"
    ):
        raise EnvironmentSelectionError(
            "principal must be exact, account-matched, non-root, and coordinator-only"
        )

    return SelectedEC2Environment(
        environment_id=environment.identity,
        principal_id=principal.identity,
        account_id=account_id,
        region=region,
        availability_zone=zone,
        vpc_id=_nonempty(location.get("vpc_id"), "VPC"),
        subnet_id=_nonempty(location.get("subnet_id"), "subnet"),
        security_group_id=_nonempty(
            location.get("security_group_id"), "security group"
        ),
        ami_id=_nonempty(image.get("ami_id"), "AMI"),
        ami_digest=_nonempty(image.get("ami_digest"), "AMI digest"),
        instance_type=_nonempty(image.get("instance_type"), "instance type"),
        architecture=expected_architecture,
        harbor_class="harbor.environments.ec2.EC2Environment",
        harbor_version="0.22.0",
        root_volume_gib=16,
    )


def _validate_factory_config(
    selected: SelectedEC2Environment, config: HarborEC2FactoryConfig
) -> None:
    string_fields = (
        "environment_dir",
        "environment_name",
        "session_id",
        "region",
        "ami_id",
        "instance_type",
        "subnet_id",
        "root_volume_type",
        "root_device_name",
    )
    for field in string_fields:
        _nonempty(getattr(config, field), field)
    integer_fields = (
        "root_volume_size_gb",
        "docker_ready_timeout_sec",
        "instance_ready_timeout_sec",
        "compose_up_timeout_sec",
        "override_cpus",
        "override_memory_mb",
        "override_storage_mb",
    )
    if any(
        not isinstance(getattr(config, field), int) or getattr(config, field) <= 0
        for field in integer_fields
    ):
        raise EnvironmentSelectionError(
            "all capacity and deadline values must be positive finite integers"
        )
    if (
        config.region != selected.region
        or config.ami_id != selected.ami_id
        or config.instance_type != selected.instance_type
        or config.subnet_id != selected.subnet_id
        or config.security_group_ids != (selected.security_group_id,)
    ):
        raise EnvironmentSelectionError(
            "factory values do not match selected environment"
        )
    if config.environment_name != ENVIRONMENT_IDENTITY:
        raise EnvironmentSelectionError("factory environment identity must be exact")

    binding = config.tunnel_binding
    host_trust = config.host_trust
    route = config.tunnel_route
    if type(binding) is not TunnelBinding:
        raise EnvironmentSelectionError("exact private tunnel binding is required")
    if type(host_trust) is not HostTrust:
        raise EnvironmentSelectionError("exact immutable host trust is required")
    if type(route) is not TunnelRouteDecision:
        raise EnvironmentSelectionError(
            "exact resolved private tunnel route is required"
        )

    binding_value = binding.to_dict()
    host_trust_value = host_trust.to_dict()
    if (
        config.session_id != binding_value["attempt_id"]
        or route.attempt_id != binding_value["attempt_id"]
        or route.binding_id != binding.identity
        or route.host_trust_id != host_trust.identity
        or route.decision_code != "PRIVATE-EICE-TUNNEL-ACCEPT"
        or route.route_selected is not True
        or route.local_host != binding_value["local_host"]
        or route.local_port != binding_value["local_port"]
        or route.remote_port != binding_value["remote_port"]
        or route.terminal_cause is not None
        or route.fallback_count != 0
        or binding_value["fallback_allowed"] is not False
        or host_trust_value["strict_verification"] is not True
    ):
        raise EnvironmentSelectionError(
            "factory tunnel, host trust, and resolved route identities must match"
        )
    if not config.trial_paths or not config.task_env_config or not config.tags:
        raise EnvironmentSelectionError(
            "trial paths, task environment, and ownership tags are required"
        )
    required_tags = {
        "owner",
        "study",
        "cell",
        "policy",
        "revision",
        "lease-expiry",
        "cleanup",
    }
    tag_map = dict(config.tags)
    if (
        len(tag_map) != len(config.tags)
        or set(tag_map) != required_tags
        or any(not value for value in tag_map.values())
    ):
        raise EnvironmentSelectionError(
            "ownership tags must be exact, closed, and non-empty"
        )


def construct_exact_harbor_environment(
    *,
    selected: SelectedEC2Environment,
    capability: ProtectedFactoryCapability,
    config: HarborEC2FactoryConfig,
    constructor: HarborConstructor | None = None,
) -> object:
    """Construct Harbor only after exact authorization and configuration validation."""

    if (
        capability.authorized is not True
        or capability.environment_id != selected.environment_id
        or capability.principal_id != selected.principal_id
    ):
        raise EnvironmentSelectionError(
            "matching protected factory capability is required"
        )
    _validate_factory_config(selected, config)
    factory = constructor
    if factory is None:
        module = import_module("harbor.environments.ec2")
        factory = getattr(module, "EC2Environment", None)
        if not callable(factory):
            raise EnvironmentSelectionError(
                "pinned Harbor EC2 constructor is unavailable"
            )
    parameters = signature(factory).parameters
    required_private_parameters = {"ssh_host", "ssh_host_key_sha256"}
    if not required_private_parameters.issubset(parameters) or any(
        parameters[name].kind is Parameter.VAR_KEYWORD
        for name in required_private_parameters
    ):
        raise EnvironmentSelectionError(
            "Harbor constructor lacks the explicit private tunnel contract"
        )
    binding_value = config.tunnel_binding.to_dict()
    host_trust_value = config.host_trust.to_dict()
    route = config.tunnel_route
    return factory(
        environment_dir=config.environment_dir,
        environment_name=config.environment_name,
        session_id=config.session_id,
        trial_paths=list(config.trial_paths),
        task_env_config=dict(config.task_env_config),
        region=config.region,
        ami_id=config.ami_id,
        instance_type=config.instance_type,
        subnet_id=config.subnet_id,
        security_group_ids=list(config.security_group_ids),
        key_name=None,
        ssh_key_path=None,
        ssh_user=binding_value["ssh_user"],
        ssh_host=route.local_host,
        ssh_host_key_sha256=host_trust_value["host_key_sha256"],
        aws_profile=None,
        launch_mode="ephemeral",
        instance_id=None,
        use_public_ip=False,
        root_volume_size_gb=config.root_volume_size_gb,
        root_volume_type=config.root_volume_type,
        root_device_name=config.root_device_name,
        iam_instance_profile=None,
        tags=dict(config.tags),
        bootstrap_docker=False,
        ssh_port=route.local_port,
        ssh_connect_timeout_sec=binding_value["ssh_timeout_seconds"],
        docker_ready_timeout_sec=config.docker_ready_timeout_sec,
        instance_ready_timeout_sec=config.instance_ready_timeout_sec,
        compose_up_timeout_sec=config.compose_up_timeout_sec,
        strict_host_key_checking="yes",
        ssh_known_hosts_path=None,
        logger=config.logger,
        override_cpus=config.override_cpus,
        override_memory_mb=config.override_memory_mb,
        override_storage_mb=config.override_storage_mb,
    )


__all__ = [
    "EnvironmentSelectionError",
    "HarborEC2FactoryConfig",
    "ProtectedFactoryCapability",
    "SelectedEC2Environment",
    "construct_exact_harbor_environment",
    "select_exact_environment",
]
