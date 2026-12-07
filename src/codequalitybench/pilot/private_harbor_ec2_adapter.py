"""Protected one-attempt Harbor EC2 adapter with mandatory absence proof.

Importing this module performs no credential, network, AWS, Harbor, OAuth, model,
agent, benchmark, infrastructure, or paid activity. Protected capabilities are
constructed only by an already-admitted caller.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import shutil
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from codequalitybench.aws_accounts import TARGET_ACCOUNT_ID
from codequalitybench.identity import make_identity
from codequalitybench.pilot.broker import BrokerServer
from codequalitybench.pilot.cloud_ledger import SingularCapContract
from codequalitybench.pilot.private_harbor_workflow import (
    PracticalOfflineTrust,
    verify_runtime_caps,
)

_FIELDS = frozenset(
    {
        "schema_version",
        "repository_revision",
        "account_id",
        "principal_arn",
        "region",
        "availability_zone",
        "ami_id",
        "ami_digest",
        "instance_type",
        "architecture",
        "subnet_id",
        "security_group_id",
        "key_name",
        "ssh_key_path",
        "aws_profile",
        "root_volume_gib",
        "expires_at",
        "lease_seconds",
        "infrastructure_budget_usd",
        "run_id",
    }
)
_AWS_ID = re.compile(r"^(?:ami|subnet|sg)-[0-9a-f]{8,17}$")
_REVISION = re.compile(r"^[0-9a-f]{40}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_ACCOUNT = re.compile(r"^[0-9]{12}$")
_EXACT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,255}$")
_RESOURCE_CLASSES = (
    "instances",
    "volumes",
    "network_interfaces",
    "key_pairs",
    "security_groups",
)


class LiveAdapterDenied(ValueError):
    """Stable denial before or after one protected attempt."""


@dataclass(frozen=True, slots=True)
class EC2RunBindings:
    schema_version: str
    repository_revision: str
    account_id: str
    principal_arn: str
    region: str
    availability_zone: str
    ami_id: str
    ami_digest: str
    instance_type: str
    architecture: str
    subnet_id: str
    security_group_id: str
    key_name: str
    ssh_key_path: str
    aws_profile: str
    root_volume_gib: int
    expires_at: str
    lease_seconds: int
    infrastructure_budget_usd: str
    run_id: str

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> EC2RunBindings:
        if not isinstance(value, Mapping) or set(value) != _FIELDS:
            raise LiveAdapterDenied("EC2 bindings must be one closed exact object")
        try:
            result = cls(**dict(value))
        except TypeError as exc:
            raise LiveAdapterDenied("EC2 bindings are malformed") from exc
        result.validate()
        return result

    def validate(self) -> None:
        if self.schema_version != "1.0.0":
            raise LiveAdapterDenied("EC2 binding schema version is unsupported")
        if _REVISION.fullmatch(self.repository_revision) is None:
            raise LiveAdapterDenied("repository revision must be immutable")
        if _ACCOUNT.fullmatch(self.account_id) is None:
            raise LiveAdapterDenied("AWS account binding is invalid")
        if self.principal_arn.endswith(":root") or not self.principal_arn.startswith(
            f"arn:aws:sts::{self.account_id}:assumed-role/"
        ):
            raise LiveAdapterDenied(
                "AWS principal must be an exact non-root assumed role"
            )
        if self.region != "us-east-1" or not self.availability_zone.startswith(
            self.region
        ):
            raise LiveAdapterDenied("AWS location must be exact us-east-1")
        for value in (self.ami_id, self.subnet_id, self.security_group_id):
            if _AWS_ID.fullmatch(value) is None:
                raise LiveAdapterDenied("AWS resource binding is invalid")
        if _DIGEST.fullmatch(self.ami_digest) is None:
            raise LiveAdapterDenied("AMI digest must be immutable")
        if self.instance_type != "t3.medium" or self.architecture != "x86_64":
            raise LiveAdapterDenied("compute binding is outside the exact cell")
        for value in (self.key_name, self.aws_profile, self.run_id):
            if not isinstance(value, str) or _EXACT.fullmatch(value) is None:
                raise LiveAdapterDenied("operator binding is not one exact value")
        key_path = Path(self.ssh_key_path).expanduser().resolve()
        if (
            not key_path.is_file()
            or key_path.is_symlink()
            or key_path.stat().st_mode & 0o077
        ):
            raise LiveAdapterDenied("SSH key must be one external mode-0600 file")
        if self.root_volume_gib != 16 or self.lease_seconds != 3600:
            raise LiveAdapterDenied(
                "resource or lease binding is outside the exact cell"
            )
        if (
            re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", self.expires_at)
            is None
        ):
            raise LiveAdapterDenied("resource expiry must be one exact UTC timestamp")
        try:
            budget = Decimal(self.infrastructure_budget_usd)
        except InvalidOperation as exc:
            raise LiveAdapterDenied("infrastructure budget is invalid") from exc
        if budget != Decimal("2.00"):
            raise LiveAdapterDenied("infrastructure budget must be exact USD 2.00")

    def to_mapping(self) -> dict[str, Any]:
        return asdict(self)


class ProcessResult(Protocol):
    returncode: int


class OwnedEC2Resources(Protocol):
    def snapshot_account_resources(self) -> Mapping[str, Sequence[str]]: ...

    def discover_owned_resources(self, run_id: str) -> Mapping[str, Sequence[str]]: ...

    def terminate_owned_resources(
        self, run_id: str, resources: Mapping[str, Sequence[str]]
    ) -> None: ...

    def observe_absence(
        self, run_id: str, resources: Mapping[str, Sequence[str]]
    ) -> Mapping[str, int]: ...


class Boto3OwnedEC2Resources:
    """Use one admitted EC2 client only against the exact run ownership tag."""

    def __init__(self, client: Any) -> None:
        self._client = client

    @staticmethod
    def _filters(run_id: str) -> list[dict[str, object]]:
        if _EXACT.fullmatch(run_id) is None:
            raise LiveAdapterDenied("run identity is invalid")
        return [
            {"Name": "tag:FactoryFlowBenchPurpose", "Values": [run_id]},
            {"Name": "tag:FactoryFlowBenchOwner", "Values": ["factorybench-1"]},
        ]

    @staticmethod
    def _items(response: object, key: str) -> list[Mapping[str, Any]]:
        if not isinstance(response, Mapping):
            raise LiveAdapterDenied("AWS ownership observation is malformed")
        items = response.get(key)
        if not isinstance(items, list) or any(
            not isinstance(item, Mapping) for item in items
        ):
            raise LiveAdapterDenied("AWS ownership observation is malformed")
        return list(items)

    @staticmethod
    def _delete(call: Callable[..., object], **kwargs: str) -> None:
        try:
            call(**kwargs)
        except Exception as exc:
            response = getattr(exc, "response", None)
            error = response.get("Error") if isinstance(response, Mapping) else None
            code = error.get("Code") if isinstance(error, Mapping) else None
            if not isinstance(code, str) or "NotFound" not in code:
                raise

    @staticmethod
    def _pages(
        call: Callable[..., object], **kwargs: object
    ) -> list[Mapping[str, Any]]:
        pages: list[Mapping[str, Any]] = []
        next_token: str | None = None
        seen_tokens: set[str] = set()
        while True:
            request = dict(kwargs)
            if next_token is not None:
                request["NextToken"] = next_token
            response = call(**request)
            if not isinstance(response, Mapping):
                raise LiveAdapterDenied("AWS ownership observation is malformed")
            pages.append(response)
            token = response.get("NextToken")
            if token is None:
                return pages
            if not isinstance(token, str) or not token or token in seen_tokens:
                raise LiveAdapterDenied("AWS pagination token is malformed")
            seen_tokens.add(token)
            next_token = token

    def snapshot_account_resources(self) -> Mapping[str, Sequence[str]]:
        """Return an account-wide EC2 resource-ID snapshot for residual detection."""

        instances: set[str] = set()
        for page in self._pages(self._client.describe_instances):
            for reservation in self._items(page, "Reservations"):
                for instance in self._items(reservation, "Instances"):
                    state = instance.get("State")
                    if isinstance(state, Mapping) and state.get("Name") == "terminated":
                        continue
                    if isinstance(instance.get("InstanceId"), str):
                        instances.add(instance["InstanceId"])
        volumes = {
            item["VolumeId"]
            for page in self._pages(self._client.describe_volumes)
            for item in self._items(page, "Volumes")
            if isinstance(item.get("VolumeId"), str)
        }
        network_interfaces = {
            item["NetworkInterfaceId"]
            for page in self._pages(self._client.describe_network_interfaces)
            for item in self._items(page, "NetworkInterfaces")
            if isinstance(item.get("NetworkInterfaceId"), str)
        }
        key_pairs = {
            item["KeyPairId"]
            for page in self._pages(self._client.describe_key_pairs)
            for item in self._items(page, "KeyPairs")
            if isinstance(item.get("KeyPairId"), str)
        }
        security_groups = {
            item["GroupId"]
            for page in self._pages(self._client.describe_security_groups)
            for item in self._items(page, "SecurityGroups")
            if isinstance(item.get("GroupId"), str)
        }
        return {
            "instances": tuple(sorted(instances)),
            "volumes": tuple(sorted(volumes)),
            "network_interfaces": tuple(sorted(network_interfaces)),
            "key_pairs": tuple(sorted(key_pairs)),
            "security_groups": tuple(sorted(security_groups)),
        }

    def discover_owned_resources(self, run_id: str) -> Mapping[str, Sequence[str]]:
        filters = self._filters(run_id)
        describe_instances = self._client.describe_instances
        instances: set[str] = set()
        volumes: set[str] = set()
        network_interfaces: set[str] = set()
        for page in self._pages(describe_instances, Filters=filters):
            for reservation in self._items(page, "Reservations"):
                for instance in self._items(reservation, "Instances"):
                    instance_id = instance.get("InstanceId")
                    if isinstance(instance_id, str):
                        instances.add(instance_id)
                    for mapping in instance.get("BlockDeviceMappings", []):
                        if isinstance(mapping, Mapping) and isinstance(
                            mapping.get("Ebs"), Mapping
                        ):
                            volume_id = mapping["Ebs"].get("VolumeId")
                            if isinstance(volume_id, str):
                                volumes.add(volume_id)
                    for interface in instance.get("NetworkInterfaces", []):
                        if isinstance(interface, Mapping):
                            interface_id = interface.get("NetworkInterfaceId")
                            if isinstance(interface_id, str):
                                network_interfaces.add(interface_id)

        for page in self._pages(self._client.describe_volumes, Filters=filters):
            for item in self._items(page, "Volumes"):
                if isinstance(item.get("VolumeId"), str):
                    volumes.add(item["VolumeId"])
        for page in self._pages(
            self._client.describe_network_interfaces, Filters=filters
        ):
            for item in self._items(page, "NetworkInterfaces"):
                if isinstance(item.get("NetworkInterfaceId"), str):
                    network_interfaces.add(item["NetworkInterfaceId"])
        key_pairs = {
            item["KeyPairId"]
            for page in self._pages(self._client.describe_key_pairs, Filters=filters)
            for item in self._items(page, "KeyPairs")
            if isinstance(item.get("KeyPairId"), str)
        }
        security_groups = {
            item["GroupId"]
            for page in self._pages(
                self._client.describe_security_groups, Filters=filters
            )
            for item in self._items(page, "SecurityGroups")
            if isinstance(item.get("GroupId"), str)
        }
        return {
            "instances": tuple(sorted(instances)),
            "volumes": tuple(sorted(volumes)),
            "network_interfaces": tuple(sorted(network_interfaces)),
            "key_pairs": tuple(sorted(key_pairs)),
            "security_groups": tuple(sorted(security_groups)),
        }

    def terminate_owned_resources(
        self, run_id: str, resources: Mapping[str, Sequence[str]]
    ) -> None:
        self._filters(run_id)
        instances = sorted(resources["instances"])
        if instances:
            self._client.terminate_instances(InstanceIds=instances)
            self._client.get_waiter("instance_terminated").wait(
                InstanceIds=instances,
                WaiterConfig={"Delay": 5, "MaxAttempts": 60},
            )
        for volume_id in sorted(resources["volumes"]):
            self._delete(self._client.delete_volume, VolumeId=volume_id)
        for interface_id in sorted(resources["network_interfaces"]):
            self._delete(
                self._client.delete_network_interface,
                NetworkInterfaceId=interface_id,
            )
        for key_pair_id in sorted(resources["key_pairs"]):
            self._delete(self._client.delete_key_pair, KeyPairId=key_pair_id)
        for group_id in sorted(resources["security_groups"]):
            self._delete(self._client.delete_security_group, GroupId=group_id)

    def observe_absence(
        self, run_id: str, resources: Mapping[str, Sequence[str]]
    ) -> Mapping[str, int]:
        del resources
        remaining = self.discover_owned_resources(run_id)
        return {name: len(remaining[name]) for name in _RESOURCE_CLASSES}


def create_boto3_owned_resources(
    bindings: EC2RunBindings,
    *,
    session_factory: Callable[..., object] | None = None,
) -> Boto3OwnedEC2Resources:
    """Construct AWS clients only after admission and verify exact caller identity."""

    _session, resources = _create_boto3_session_and_resources(
        bindings, session_factory=session_factory
    )
    return resources


def _create_boto3_session_and_resources(
    bindings: EC2RunBindings,
    *,
    session_factory: Callable[..., object] | None,
) -> tuple[Any, Boto3OwnedEC2Resources]:

    bindings.validate()
    factory = session_factory
    config: object | None = None
    if factory is None:
        import boto3  # type: ignore[import-untyped]
        import botocore.config  # type: ignore[import-untyped]

        factory = boto3.Session
        config = botocore.config.Config(retries={"max_attempts": 1, "mode": "standard"})
    session = factory(
        profile_name=bindings.aws_profile,
        region_name=bindings.region,
    )
    client_method = getattr(session, "client", None)
    if not callable(client_method):
        raise LiveAdapterDenied("AWS session does not expose exact clients")
    sts = (
        client_method("sts", config=config)
        if config is not None
        else client_method("sts")
    )
    identity = sts.get_caller_identity()
    if (
        not isinstance(identity, Mapping)
        or identity.get("Account") != bindings.account_id
        or identity.get("Arn") != bindings.principal_arn
        or str(identity.get("Arn", "")).endswith(":root")
    ):
        raise LiveAdapterDenied(
            "AWS caller identity does not match the approved binding"
        )
    ec2 = (
        client_method("ec2", config=config)
        if config is not None
        else client_method("ec2")
    )
    images = ec2.describe_images(ImageIds=[bindings.ami_id])
    image_items = Boto3OwnedEC2Resources._items(images, "Images")
    if len(image_items) != 1 or _ami_digest(image_items[0]) != bindings.ami_digest:
        raise LiveAdapterDenied("AMI identity does not match the approved digest")
    return session, Boto3OwnedEC2Resources(ec2)


def _ami_digest(image: Mapping[str, Any]) -> str:
    """Digest stable AMI identity fields returned by AWS."""

    stable = {
        name: image.get(name)
        for name in (
            "Architecture",
            "BlockDeviceMappings",
            "BootMode",
            "EnaSupport",
            "ImageId",
            "Name",
            "OwnerId",
            "RootDeviceName",
            "RootDeviceType",
            "TpmSupport",
            "VirtualizationType",
        )
    }
    payload = json.dumps(
        stable,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def bootstrap_ephemeral_bindings(
    *,
    repository_revision: str,
    aws_profile: str,
    coordinator_cidr: str,
    run_id: str,
    expires_at: str,
    output_dir: Path,
    session_factory: Callable[..., object] | None = None,
) -> dict[str, Any]:
    """Create only the free, temporary EC2 prerequisites for one exact run."""

    if _REVISION.fullmatch(repository_revision) is None:
        raise LiveAdapterDenied("repository revision must be immutable")
    if _EXACT.fullmatch(aws_profile) is None or _EXACT.fullmatch(run_id) is None:
        raise LiveAdapterDenied("operator binding is not one exact value")
    try:
        network = ipaddress.ip_network(coordinator_cidr, strict=True)
    except ValueError as exc:
        raise LiveAdapterDenied("coordinator CIDR must be one exact IPv4 /32") from exc
    if network.version != 4 or network.prefixlen != 32 or not network.is_global:
        raise LiveAdapterDenied("coordinator CIDR must be one exact public IPv4 /32")
    if not expires_at.endswith("Z"):
        raise LiveAdapterDenied("resource expiry must be one exact UTC timestamp")
    output_dir = output_dir.expanduser().resolve()
    if output_dir.exists():
        raise LiveAdapterDenied("bootstrap output directory must be fresh")
    output_dir.mkdir(parents=True, mode=0o700)

    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH,
        serialization.PublicFormat.OpenSSH,
    )
    key_path = output_dir / "ec2-run-key"
    key_path.write_bytes(private_bytes)
    key_path.chmod(0o600)

    factory = session_factory
    config: object | None = None
    if factory is None:
        import boto3  # type: ignore[import-untyped]
        import botocore.config  # type: ignore[import-untyped]

        factory = boto3.Session
        config = botocore.config.Config(retries={"max_attempts": 1, "mode": "standard"})
    session = factory(profile_name=aws_profile, region_name="us-east-1")
    client_method = getattr(session, "client", None)
    if not callable(client_method):
        raise LiveAdapterDenied("AWS session does not expose exact clients")
    sts = (
        client_method("sts", config=config)
        if config is not None
        else client_method("sts")
    )
    identity = sts.get_caller_identity()
    principal = identity.get("Arn") if isinstance(identity, Mapping) else None
    if (
        not isinstance(identity, Mapping)
        or identity.get("Account") != TARGET_ACCOUNT_ID
        or not isinstance(principal, str)
        or principal.endswith(":root")
        or not principal.startswith(f"arn:aws:sts::{TARGET_ACCOUNT_ID}:assumed-role/")
    ):
        raise LiveAdapterDenied("AWS caller identity is outside the exact account role")
    ec2 = (
        client_method("ec2", config=config)
        if config is not None
        else client_method("ec2")
    )
    vpcs = Boto3OwnedEC2Resources._items(
        ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}]),
        "Vpcs",
    )
    if len(vpcs) != 1 or not isinstance(vpcs[0].get("VpcId"), str):
        raise LiveAdapterDenied("exact default VPC is unavailable")
    vpc_id = vpcs[0]["VpcId"]
    subnets = Boto3OwnedEC2Resources._items(
        ec2.describe_subnets(
            Filters=[
                {"Name": "vpc-id", "Values": [vpc_id]},
                {"Name": "default-for-az", "Values": ["true"]},
                {"Name": "state", "Values": ["available"]},
            ]
        ),
        "Subnets",
    )
    eligible = sorted(
        (
            item
            for item in subnets
            if item.get("MapPublicIpOnLaunch") is True
            and isinstance(item.get("SubnetId"), str)
            and isinstance(item.get("AvailabilityZone"), str)
        ),
        key=lambda item: (str(item["AvailabilityZone"]), str(item["SubnetId"])),
    )
    if not eligible:
        raise LiveAdapterDenied("eligible default public subnet is unavailable")
    subnet = eligible[0]
    images = Boto3OwnedEC2Resources._items(
        ec2.describe_images(
            Owners=["099720109477"],
            Filters=[
                {
                    "Name": "name",
                    "Values": [
                        "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"
                    ],
                },
                {"Name": "architecture", "Values": ["x86_64"]},
                {"Name": "state", "Values": ["available"]},
                {"Name": "root-device-type", "Values": ["ebs"]},
                {"Name": "virtualization-type", "Values": ["hvm"]},
            ],
        ),
        "Images",
    )
    eligible_images = sorted(
        (item for item in images if isinstance(item.get("CreationDate"), str)),
        key=lambda item: str(item["CreationDate"]),
        reverse=True,
    )
    if not eligible_images or not isinstance(eligible_images[0].get("ImageId"), str):
        raise LiveAdapterDenied("exact Ubuntu 24.04 AMI is unavailable")
    image = eligible_images[0]
    tags = [
        {"Key": "FactoryFlowBenchOwner", "Value": "factorybench-1"},
        {"Key": "FactoryFlowBenchPurpose", "Value": run_id},
        {"Key": "FactoryFlowBenchExpiresAt", "Value": expires_at},
    ]
    group_id: str | None = None
    key_pair_id: str | None = None
    key_name = run_id
    try:
        group = ec2.create_security_group(
            Description="One temporary FactoryFlowBench Harbor EC2 run",
            GroupName=run_id,
            VpcId=vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": tags}],
        )
        group_id = group.get("GroupId") if isinstance(group, Mapping) else None
        if not isinstance(group_id, str):
            raise LiveAdapterDenied("temporary security group creation was incomplete")
        ec2.authorize_security_group_ingress(
            GroupId=group_id,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": coordinator_cidr}],
                }
            ],
        )
        key = ec2.import_key_pair(
            KeyName=key_name,
            PublicKeyMaterial=public_bytes,
            TagSpecifications=[{"ResourceType": "key-pair", "Tags": tags}],
        )
        key_pair_id = key.get("KeyPairId") if isinstance(key, Mapping) else None
        if not isinstance(key_pair_id, str):
            raise LiveAdapterDenied("temporary key registration was incomplete")
    except Exception as exc:
        cleanup_failed = False
        try:
            if key_pair_id is not None:
                ec2.delete_key_pair(KeyPairId=key_pair_id)
            if group_id is not None:
                ec2.delete_security_group(GroupId=group_id)
        except Exception:  # noqa: BLE001 - preserve a stable fail-closed denial.
            cleanup_failed = True
        shutil.rmtree(output_dir, ignore_errors=True)
        message = (
            "temporary EC2 bootstrap cleanup failed"
            if cleanup_failed
            else "temporary EC2 bootstrap failed after cleanup"
        )
        raise LiveAdapterDenied(message) from exc
    return {
        "schema_version": "1.0.0",
        "repository_revision": repository_revision,
        "account_id": TARGET_ACCOUNT_ID,
        "principal_arn": principal,
        "region": "us-east-1",
        "availability_zone": subnet["AvailabilityZone"],
        "ami_id": image["ImageId"],
        "ami_digest": _ami_digest(image),
        "instance_type": "t3.medium",
        "architecture": "x86_64",
        "subnet_id": subnet["SubnetId"],
        "security_group_id": group_id,
        "key_name": key_name,
        "ssh_key_path": str(key_path),
        "aws_profile": aws_profile,
        "root_volume_gib": 16,
        "expires_at": expires_at,
        "lease_seconds": 3600,
        "infrastructure_budget_usd": "2.00",
        "run_id": run_id,
    }


@dataclass(frozen=True, slots=True)
class Boto3Runtime:
    resources: Boto3OwnedEC2Resources
    environment: Mapping[str, str] = field(repr=False)


def create_boto3_runtime(
    bindings: EC2RunBindings,
    *,
    session_factory: Callable[..., object] | None = None,
) -> Boto3Runtime:
    """Resolve one temporary AWS session for Harbor and cleanup after admission."""

    session, resources = _create_boto3_session_and_resources(
        bindings, session_factory=session_factory
    )
    credentials = session.get_credentials()
    if credentials is None:
        raise LiveAdapterDenied("temporary AWS coordinator credentials are unavailable")
    frozen = credentials.get_frozen_credentials()
    access_key = getattr(frozen, "access_key", None)
    secret_key = getattr(frozen, "secret_key", None)
    token = getattr(frozen, "token", None)
    if (
        not isinstance(access_key, str)
        or not access_key
        or not isinstance(secret_key, str)
        or not secret_key
        or not isinstance(token, str)
        or not token
    ):
        raise LiveAdapterDenied("temporary AWS coordinator credentials are incomplete")
    return Boto3Runtime(
        resources=resources,
        environment={
            "AWS_ACCESS_KEY_ID": access_key,
            "AWS_SECRET_ACCESS_KEY": secret_key,
            "AWS_SESSION_TOKEN": token,
            "AWS_DEFAULT_REGION": bindings.region,
            "AWS_REGION": bindings.region,
        },
    )


def _environment_kwarg(name: str, value: object) -> tuple[str, str]:
    encoded = (
        json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
        if isinstance(value, dict | list | bool) or value is None
        else str(value)
    )
    return "--environment-kwarg", f"{name}={encoded}"


def build_harbor_ec2_command(
    *,
    harbor_executable: Path,
    task_path: Path,
    jobs_dir: Path,
    bindings: EC2RunBindings,
    expires_at: str,
) -> tuple[str, ...]:
    """Build the exact one-attempt Luna/max OAuth Harbor EC2 command."""

    bindings.validate()
    if not isinstance(expires_at, str) or not expires_at.endswith("Z"):
        raise LiveAdapterDenied("resource expiry must be one exact UTC timestamp")
    tags = {
        "FactoryFlowBenchOwner": "factorybench-1",
        "FactoryFlowBenchPurpose": bindings.run_id,
        "FactoryFlowBenchExpiresAt": expires_at,
    }
    command = [
        str(harbor_executable),
        "run",
        "--job-name",
        bindings.run_id,
        "--jobs-dir",
        str(jobs_dir),
        "--n-attempts",
        "1",
        "--n-concurrent",
        "1",
        "--max-retries",
        "0",
        "--agent",
        "codequalitybench.pilot.harbor_agent:FactoryFlowPilotAgent",
        "--model",
        "gpt-5.6-luna",
        "--path",
        str(task_path),
        "--env",
        "ec2",
        "--delete",
        "--yes",
        "--quiet",
    ]
    for name, value in (
        ("region", bindings.region),
        ("ami_id", bindings.ami_id),
        ("instance_type", bindings.instance_type),
        ("subnet_id", bindings.subnet_id),
        ("security_group_ids", [bindings.security_group_id]),
        ("key_name", bindings.key_name),
        ("ssh_key_path", str(Path(bindings.ssh_key_path).resolve())),
        ("aws_profile", bindings.aws_profile),
        ("launch_mode", "ephemeral"),
        ("use_public_ip", True),
        ("root_volume_size_gb", bindings.root_volume_gib),
        ("root_volume_type", "gp3"),
        ("iam_instance_profile", None),
        ("tags", tags),
        ("bootstrap_docker", True),
    ):
        command.extend(_environment_kwarg(name, value))
    return tuple(command)


class V2TerminalError(LiveAdapterDenied):
    """Sanitized v2 failure with independently retained terminal evidence."""

    def __init__(self, receipt: dict[str, Any]) -> None:
        self.terminal_receipt = receipt
        super().__init__("v2 execution or cleanup evidence failed")


def _v2_error_class(error: BaseException) -> str:
    # The existing runner wrapper deliberately retains only phase/type metadata.
    code = type(error).__name__
    if (
        type(error).__module__ == "codequalitybench.pilot.live_runner"
        and code == "CellExecutionError"
    ):
        code = getattr(error, "error_code", code)
    return (
        code
        if isinstance(code, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", code)
        else "Exception"
    )


def _v2_inventory(value: object) -> dict[str, tuple[str, ...]]:
    if not isinstance(value, Mapping) or set(value) != set(_RESOURCE_CLASSES):
        raise LiveAdapterDenied("v2 resource inventory is incomplete")
    prefixes = dict(
        zip(_RESOURCE_CLASSES, ("i", "vol", "eni", "key", "sg"), strict=True)
    )
    result = {}
    for name in _RESOURCE_CLASSES:
        values = value[name]
        if not isinstance(values, (list, tuple)) or any(
            not isinstance(item, str)
            or re.fullmatch(prefixes[name] + r"-[0-9a-f]{8,17}", item) is None
            for item in values
        ):
            raise LiveAdapterDenied("v2 resource identifiers are unverified")
        if len(values) != len(set(values)):
            raise LiveAdapterDenied("v2 resource inventory is duplicated")
        result[name] = tuple(sorted(values))
    return result


def _execute_v2_terminal(
    *,
    command: Sequence[str],
    bindings: EC2RunBindings | _PracticalTerminalBindings,
    run_process: Callable[[Sequence[str], int], ProcessResult],
    ec2: OwnedEC2Resources,
    sleep: Callable[[float], None],
    observe_time: Callable[[], float],
    ensure_deadline: Callable[[], float],
    observation_interval: float,
    cleanup_headroom: float,
    cap_request: Mapping[str, Any],
    deadline: float,
    cleanup_deadline: float | None = None,
    ensure_cleanup_deadline: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """One admitted operation and bounded, best-effort known-owned cleanup only.

    Local collection timestamps identify distinct calls, not authoritative cloud
    timestamps. The admitted resource capability owns freshness and pagination of
    its API reads. This evidence neither verifies allocation nor guarantees billing.
    """
    operational: dict[str, Any] = {
        "status": "not_started",
        "returncode": None,
        "error_class": None,
    }
    accounting: dict[str, Any] = {
        "status": "unavailable",
        "error_class": None,
        "source": "not-established-by-lifecycle",
    }
    cleanup_errors: list[dict[str, str]] = []
    attempts: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    baseline: dict[str, tuple[str, ...]] | None = None
    owned: dict[str, tuple[str, ...]] | None = None

    try:
        baseline = _v2_inventory(ec2.snapshot_account_resources())
    except BaseException as error:  # noqa: BLE001 - retain cleanup after interruption
        operational["error_class"] = _v2_error_class(error)
        cleanup_errors.append(
            {"stage": "baseline", "error_class": _v2_error_class(error)}
        )
    try:
        owned = _v2_inventory(ec2.discover_owned_resources(bindings.run_id))
    except BaseException as error:  # noqa: BLE001 - sanitized terminal evidence and cleanup
        operational["error_class"] = operational["error_class"] or _v2_error_class(
            error
        )

    if baseline is not None and owned is not None:
        try:
            timeout = math.floor(ensure_deadline() - cleanup_headroom)
            if timeout <= 0:
                raise LiveAdapterDenied("v2 workload has no cleanup headroom")
            operational["status"] = "failed"
            code = run_process(
                tuple(command), min(bindings.lease_seconds, timeout)
            ).returncode
            if type(code) is not int:
                raise LiveAdapterDenied("v2 process result is invalid")
            operational.update(
                status="passed" if code == 0 else "failed", returncode=code
            )
        except BaseException as error:  # noqa: BLE001 - sanitized terminal evidence and cleanup
            operational["error_class"] = _v2_error_class(error)
    if operational["error_class"] in {"CloudLedgerDenied", "CreditLedgerDenied"}:
        accounting.update(status="failed", error_class=operational["error_class"])

    # Never retain cached IDs for destruction after failed current discovery.
    # Account/region scope remains the admitted capability's contract, not a
    # new provenance or physical-cleanup guarantee supplied by this collector.
    owned = None
    try:
        owned = _v2_inventory(ec2.discover_owned_resources(bindings.run_id))
    except BaseException as error:  # noqa: BLE001 - sanitized terminal evidence and cleanup
        cleanup_errors.append(
            {"stage": "discovery", "error_class": _v2_error_class(error)}
        )

    if owned is not None:
        # Isolate each safe target so one failed deletion cannot suppress the rest.
        targets = [
            dict.fromkeys(_RESOURCE_CLASSES, ()) | {name: (resource_id,)}
            for name in _RESOURCE_CLASSES
            for resource_id in owned[name]
        ]
        if not targets:
            targets = [dict.fromkeys(_RESOURCE_CLASSES, ())]
        for target in targets:
            attempt: dict[str, Any] = {
                "resources": target,
                "status": "failed",
                "error_class": None,
            }
            try:
                # Mandatory known-owned termination precedes every timeout check.
                ec2.terminate_owned_resources(bindings.run_id, target)
                attempt["status"] = "completed"
            except BaseException as error:  # noqa: BLE001 - sanitized terminal evidence and cleanup
                attempt["error_class"] = _v2_error_class(error)
                cleanup_errors.append(
                    {"stage": "termination", "error_class": _v2_error_class(error)}
                )
            attempts.append(attempt)
    else:
        cleanup_errors.append(
            {"stage": "ownership-unavailable", "error_class": "LiveAdapterDenied"}
        )

    absence_deadline = deadline if cleanup_deadline is None else cleanup_deadline
    absence_check = (
        ensure_deadline if ensure_cleanup_deadline is None else ensure_cleanup_deadline
    )
    consecutive = 0
    previous_sample: float | None = None
    while owned is not None and consecutive < 3:
        sample: dict[str, Any] = {
            "index": len(observations) + 1,
            "observed_at": None,
            "tagged_counts": None,
            "account_delta_counts": None,
            "valid": False,
            "consecutive_zero": 0,
            "provenance": {
                "request_digest": cap_request["request_digest"],
                "run_id": bindings.run_id,
                "account_id": bindings.account_id,
                "region": bindings.region,
                "clock": "collector-monotonic",
                "sources": ["observe_absence", "snapshot_account_resources"],
            },
        }
        try:
            absence_check()
            raw = ec2.observe_absence(bindings.run_id, owned)
            if (
                not isinstance(raw, Mapping)
                or set(raw) != set(_RESOURCE_CLASSES)
                or any(
                    type(value) is not int or value < 0 or value > 2**63 - 1
                    for value in raw.values()
                )
            ):
                raise LiveAdapterDenied("v2 absence counts are incomplete or invalid")
            sample["tagged_counts"] = dict(raw)
            account = _v2_inventory(ec2.snapshot_account_resources())
            if baseline is None:
                raise LiveAdapterDenied("v2 account baseline remains unavailable")
            sample["account_delta_counts"] = {
                name: len(set(account[name]) - set(baseline[name]))
                for name in _RESOURCE_CLASSES
            }
            observed = observe_time()
            sample["observed_at"] = observed
            if observed > absence_deadline or (
                previous_sample is not None
                and observed - previous_sample < observation_interval
            ):
                raise LiveAdapterDenied(
                    "v2 absence observation is stale, unspaced or expired"
                )
            previous_sample = observed
            zero = not any(sample["tagged_counts"].values()) and not any(
                sample["account_delta_counts"].values()
            )
            consecutive = consecutive + 1 if zero else 0
            sample.update(valid=True, consecutive_zero=consecutive)
            observations.append(sample)
            if consecutive < 3:
                if absence_check() < observation_interval:
                    raise LiveAdapterDenied(
                        "v2 absence deadline cannot fit another sample"
                    )
                sleep(observation_interval)
        except BaseException as error:  # noqa: BLE001 - sanitized terminal evidence and cleanup
            sample["error_class"] = _v2_error_class(error)
            if not sample["valid"]:
                observations.append(sample)
            cleanup_errors.append(
                {"stage": "observation", "error_class": _v2_error_class(error)}
            )
            break

    all_absent = consecutive == 3 and not cleanup_errors
    cleanup = {
        "status": "passed" if all_absent else "failed",
        "error_class": cleanup_errors[0]["error_class"] if cleanup_errors else None,
        "errors": cleanup_errors,
        "termination_attempts": attempts,
        "residual_uncertainty": not all_absent,
    }
    body = {
        "schema_version": "2.0.0",
        "request_digest": cap_request["request_digest"],
        "repository_revision": bindings.repository_revision,
        "run_id": bindings.run_id,
        "protected_deadline": deadline,
        "all_absent": all_absent,
        "harbor_returncode": operational["returncode"],
        "operational": operational,
        "accounting": accounting,
        "cleanup": cleanup,
        "owned_resources": owned,
        "observations": observations,
        "stabilized_observations": observations[-3:] if consecutive == 3 else [],
    }
    if cleanup_deadline is not None:
        body["cleanup_deadline"] = cleanup_deadline
    receipt = body | {
        "receipt_id": make_identity("private-harbor-ec2-terminal-v2", body)
    }
    if operational["error_class"] is not None or not all_absent:
        # No raw exception object, text, traceback or credential value is retained.
        raise V2TerminalError(receipt) from None
    return receipt


def execute_harbor_ec2(
    *,
    command: Sequence[str],
    bindings: EC2RunBindings,
    admit: Callable[[], None],
    run_process: Callable[[Sequence[str], int], ProcessResult],
    ec2: OwnedEC2Resources,
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
    lifecycle_seconds: float = 900.0,
    observation_interval: float = 5.0,
    cap_runtime: Mapping[str, Any] | None = None,
    verified_exposure_digest: str | None = None,
) -> dict[str, Any]:
    """Apply a local timeout, then terminate and observe absence on every outcome.

    This local timer is not evidence of bounded external cancellation, termination
    or billing. It cannot establish the prospective hard lifecycle ceiling.
    """

    cleanup_headroom = 2 * observation_interval
    cap_request = None
    if cap_runtime is not None:
        cap_request = verify_runtime_caps(cap_runtime)
        if cap_request is None or cap_request["bindings"] != asdict(bindings):
            raise LiveAdapterDenied("v2 lifecycle request binding mismatch")
        contract = SingularCapContract.from_mapping(cap_request["caps"])
        if verified_exposure_digest != contract.evidence_digest:
            raise LiveAdapterDenied("v2 lifecycle exposure is unverified")
        lifecycle_seconds = min(lifecycle_seconds, cap_runtime["max_wall_seconds"])
        cleanup_headroom = max(
            cleanup_headroom, contract.to_dict()["exposure"]["cleanup_seconds"]
        )
    elif verified_exposure_digest is not None:
        raise LiveAdapterDenied("v2 lifecycle downgrade")
    bindings.validate()
    if (
        any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value <= 0
            for value in (lifecycle_seconds, observation_interval)
        )
        or lifecycle_seconds <= 2 * observation_interval
    ):
        raise LiveAdapterDenied("lifecycle bounds are invalid")
    previous: float | None = None

    def observe_time() -> float:
        nonlocal previous
        observed = monotonic()
        if (
            isinstance(observed, bool)
            or not isinstance(observed, (int, float))
            or not math.isfinite(observed)
            or observed < 0
            or (previous is not None and observed < previous)
        ):
            raise LiveAdapterDenied("monotonic observation is invalid")
        previous = observed
        return observed

    started_at = observe_time()
    if cap_runtime is not None:
        if cap_runtime["protected_origin"] > started_at:
            raise LiveAdapterDenied("v2 lifecycle origin is in the future")
        started_at = cap_runtime["protected_origin"]
    admit()

    def ensure_deadline() -> float:
        remaining = lifecycle_seconds - (observe_time() - started_at)
        if remaining < 0:
            raise LiveAdapterDenied("bounded lifecycle deadline exceeded")
        return remaining

    if cap_request is not None:
        return _execute_v2_terminal(
            command=command,
            bindings=bindings,
            run_process=run_process,
            ec2=ec2,
            sleep=sleep,
            observe_time=observe_time,
            ensure_deadline=ensure_deadline,
            observation_interval=observation_interval,
            cleanup_headroom=cleanup_headroom,
            cap_request=cap_request,
            deadline=started_at + lifecycle_seconds,
        )

    process_error: Exception | None = None
    returncode: int | None = None
    resources: Mapping[str, Sequence[str]] = dict.fromkeys(_RESOURCE_CLASSES, ())
    baseline = ec2.snapshot_account_resources()
    if set(baseline) != set(_RESOURCE_CLASSES):
        raise LiveAdapterDenied("account resource baseline is incomplete")
    try:
        # Preserve historical signed lease identity. The local subprocess timeout
        # is smaller and leaves the known observation spacing, not a fabricated
        # cloud termination/billing guarantee.
        timeout = math.floor(ensure_deadline() - cleanup_headroom)
        if timeout <= 0:
            raise LiveAdapterDenied("insufficient local observation headroom")
        returncode = run_process(
            tuple(command), min(bindings.lease_seconds, timeout)
        ).returncode
    except Exception as exc:  # noqa: BLE001 - cleanup must run for every failure.
        process_error = exc
    finally:
        try:
            # Exhausted execution time must never bypass owned-resource termination.
            tagged = ec2.discover_owned_resources(bindings.run_id)
            resources = tagged
            if set(resources) != set(_RESOURCE_CLASSES):
                raise LiveAdapterDenied("owned-resource inventory is incomplete")
            ec2.terminate_owned_resources(bindings.run_id, resources)
            observations: list[dict[str, int]] = []
            for index in range(3):
                ensure_deadline()
                tagged_counts = dict(ec2.observe_absence(bindings.run_id, resources))
                ensure_deadline()
                account = ec2.snapshot_account_resources()
                ensure_deadline()
                counts = {
                    name: tagged_counts[name]
                    + len(set(account[name]) - set(baseline[name]))
                    for name in _RESOURCE_CLASSES
                }
                observations.append(counts)
                if any(counts.values()):
                    raise LiveAdapterDenied("cleanup absence observation was not zero")
                if index < 2:
                    sleep(observation_interval)
                    ensure_deadline()
        except Exception as exc:
            raise LiveAdapterDenied("cleanup or absence proof failed") from exc
    if set(counts) != set(_RESOURCE_CLASSES) or any(
        type(value) is not int or value != 0 for value in counts.values()
    ):
        raise LiveAdapterDenied("cleanup or absence proof failed")
    if process_error is not None:
        raise LiveAdapterDenied(
            "Harbor execution failed after complete cleanup"
        ) from process_error
    receipt_body = {
        **(
            {
                "request_digest": cap_request["request_digest"],
                "protected_deadline": cap_runtime["protected_deadline"],
            }
            if cap_request is not None and cap_runtime is not None
            else {}
        ),
        "all_absent": True,
        "harbor_returncode": returncode,
        "observed_counts": counts,
        "stabilized_observations": observations,
        "owned_resources": {
            name: sorted(str(item) for item in resources[name])
            for name in _RESOURCE_CLASSES
        },
        "repository_revision": bindings.repository_revision,
        "run_id": bindings.run_id,
        "schema_version": "1.0.0",
        "lifecycle_seconds": lifecycle_seconds,
    }
    return {
        **receipt_body,
        "receipt_id": make_identity("private-harbor-ec2-absence", receipt_body),
    }


__all__ = [
    "Boto3OwnedEC2Resources",
    "Boto3Runtime",
    "EC2RunBindings",
    "LiveAdapterDenied",
    "OwnedEC2Resources",
    "bootstrap_ephemeral_bindings",
    "build_harbor_ec2_command",
    "create_boto3_owned_resources",
    "create_boto3_runtime",
    "execute_harbor_ec2",
]


@dataclass(frozen=True)
class _PracticalTerminalBindings:
    repository_revision: str
    run_id: str
    account_id: str
    region: str
    lease_seconds: int


class _PracticalOwnedResources:
    """Scope injected owned-resource ports, including cleanup after workload expiry."""

    def __init__(
        self, delegate: OwnedEC2Resources, check: Callable[[], None], run_id: str
    ) -> None:
        self.delegate, self.check, self.run_id = delegate, check, run_id

    def snapshot_account_resources(self) -> Mapping[str, Sequence[str]]:
        self.check()
        return self.delegate.snapshot_account_resources()

    def _owned(self, run_id: str) -> None:
        if run_id != self.run_id:
            raise LiveAdapterDenied("practical cleanup ownership mismatch")
        self.check()

    def discover_owned_resources(self, run_id: str) -> Mapping[str, Sequence[str]]:
        self._owned(run_id)
        return self.delegate.discover_owned_resources(run_id)

    def terminate_owned_resources(
        self, run_id: str, resources: Mapping[str, Sequence[str]]
    ) -> None:
        self._owned(run_id)
        self.delegate.terminate_owned_resources(run_id, resources)

    def observe_absence(
        self, run_id: str, resources: Mapping[str, Sequence[str]]
    ) -> Mapping[str, int]:
        self._owned(run_id)
        return self.delegate.observe_absence(run_id, resources)


def exercise_practical_successor(
    *,
    manifest: Mapping[str, Any],
    readiness: Mapping[str, Any],
    approval: Mapping[str, Any],
    admission: Mapping[str, Any],
    trust: PracticalOfflineTrust,
    state_dir: Path,
    provider: Callable[[dict[str, Any]], dict[str, Any]],
    run_workload: Callable[[BrokerServer, int], int],
    ec2: OwnedEC2Resources,
    monotonic: Callable[[], float],
    utc_now: Callable[[], datetime],
    sleep: Callable[[float], None],
) -> dict[str, Any]:
    """Exercise a verified chain through existing broker/ledger/terminal seams.

    All effect ports are caller-injected offline doubles. This function constructs
    no credential, cloud, network, subprocess or model capability. Its records
    expressly deny live authority and are not accepted by any live service.
    """
    import os

    from codequalitybench.pilot.broker_service import build_broker_server
    from codequalitybench.pilot.cloud_ledger import AtomicPrivateHarborBudgetLedger
    from codequalitybench.pilot.private_harbor_workflow import (
        v2_runtime_fields,
        verify_practical_admission,
        verify_practical_cleanup,
    )

    # Snapshot inputs before passing them across any injected callback boundary.
    manifest, readiness, approval, admission = (
        json.loads(json.dumps(value))
        for value in (manifest, readiness, approval, admission)
    )
    value = verify_practical_admission(
        manifest,
        readiness,
        approval,
        admission,
        trust=trust,
        evaluation_time=utc_now(),
    )
    request = value["request"]
    contract = SingularCapContract.from_mapping(request["caps"])
    origin = monotonic()
    runtime = v2_runtime_fields(request, protected_origin=origin)
    initial_utc = utc_now()
    workload_remaining = (
        datetime.fromisoformat(approval["workload_expires_at"]) - initial_utc
    ).total_seconds()
    cleanup_remaining = (
        datetime.fromisoformat(approval["cleanup_expires_at"]) - initial_utc
    ).total_seconds()
    deadline = min(runtime["protected_deadline"], origin + workload_remaining)
    cleanup_deadline = origin + cleanup_remaining
    if workload_remaining <= 0 or cleanup_remaining <= 10:
        raise LiveAdapterDenied("practical approval cannot fit a bounded lifecycle")
    env = request["bindings"]
    bindings = _PracticalTerminalBindings(
        env["repository_revision"],
        env["run_id"],
        env["account_id"],
        env["region"],
        env["resource_lifetime_seconds"],
    )
    ledger = AtomicPrivateHarborBudgetLedger(
        state_dir / "ledger.json",
        contract.budgets(request_digest=request["request_digest"]),
        monotonic_seconds=monotonic,
    )
    # Consume the human approval, not a replaceable admission timestamp/identity.
    ledger.reserve_attempt(approval["id"], value["attempt_id"])
    last = origin

    def observe_time() -> float:
        nonlocal last
        now = monotonic()
        if (
            isinstance(now, bool)
            or not isinstance(now, (int, float))
            or not math.isfinite(now)
            or now < last
        ):
            raise LiveAdapterDenied("practical monotonic clock is invalid")
        last = now
        return now

    def workload_check() -> float:
        verify_practical_admission(
            manifest,
            readiness,
            approval,
            admission,
            trust=trust,
            evaluation_time=utc_now(),
        )
        remaining = deadline - observe_time()
        if remaining <= 0:
            raise LiveAdapterDenied("practical workload deadline expired")
        return remaining

    def cleanup_check() -> None:
        verify_practical_cleanup(
            manifest,
            readiness,
            approval,
            admission,
            trust=trust,
            evaluation_time=utc_now(),
        )

    def cleanup_time() -> float:
        cleanup_check()
        remaining = cleanup_deadline - observe_time()
        if remaining <= 0:
            raise LiveAdapterDenied("practical cleanup observation deadline expired")
        return remaining

    def checked_provider(payload: dict[str, Any]) -> dict[str, Any]:
        workload_check()
        return provider(payload)

    def process(_command: Sequence[str], timeout: int) -> ProcessResult:
        workload_check()
        config = runtime | {
            "provider_mode": "fake",
            "socket_path": str(state_dir / "unused.sock"),
            "audit_path": str(state_dir / "audit.jsonl"),
            "readiness_digest": readiness["id"],
            "allowed_uid": os.getuid(),
            "allowed_gid": os.getgid(),
            "model": request["selections"]["model"],
            "reasoning": request["selections"]["reasoning_effort"],
            "input_cost_per_million": max(
                contract.to_dict()["prices"]["cents_per_million"][name]
                for name in ("input", "cache_read", "cache_write")
            )
            / 100,
            "output_cost_per_million": contract.to_dict()["prices"][
                "cents_per_million"
            ]["output"]
            / 100,
            "allow_preflight": True,
        }
        broker = build_broker_server(
            config,
            provider=checked_provider,
            capability="offline-exercise",
            cap_ledger=ledger,
            cap_attempt_id=value["attempt_id"],
            verified_exposure_digest=contract.evidence_digest,
            monotonic_seconds=monotonic,
        )
        from types import SimpleNamespace

        returncode = run_workload(broker, timeout)
        workload_check()
        return SimpleNamespace(returncode=returncode)

    try:
        terminal = _execute_v2_terminal(
            command=("injected-offline-workload",),
            bindings=bindings,
            run_process=process,
            ec2=_PracticalOwnedResources(ec2, cleanup_check, bindings.run_id),
            sleep=sleep,
            observe_time=observe_time,
            ensure_deadline=workload_check,
            observation_interval=5.0,
            cleanup_headroom=contract.to_dict()["exposure"]["cleanup_seconds"],
            cap_request=request,
            deadline=deadline,
            cleanup_deadline=cleanup_deadline,
            ensure_cleanup_deadline=cleanup_time,
        )
    except V2TerminalError as exc:
        terminal = exc.terminal_receipt
    body = {
        "record_kind": "practical-oauth-exercise",
        "schema_version": "1.0.0",
        "manifest_id": manifest["id"],
        "admission_id": admission["id"],
        "live_authorized": False,
        "subscription_consumption": "unknown",
        "infrastructure_accounting": "estimated_not_hard_charge_cap",
        "reserved": dict(ledger.snapshot().consumed),
        "terminal": terminal,
    }
    return body | {"id": make_identity("practical-oauth-exercise", body)}
