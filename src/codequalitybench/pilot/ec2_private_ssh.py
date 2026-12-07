"""Immutable, side-effect-free contracts for private EC2 SSH preparation.

These records are target-specific, non-canonical operational metadata. They only
validate caller-supplied mappings and derive deterministic content identities.
The module performs no environment discovery, credential access, network I/O,
provider import, subprocess execution, or benchmark activity.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from types import MappingProxyType
from typing import Any, ClassVar, NoReturn, Self

from codequalitybench.identity import canonical_bytes, make_identity

ENVIRONMENT_IDENTITY = "factoryflowbench-dty"
SCHEMA_VERSION = "1.0.0"

_IDENTITY_RE = re.compile(r"^ffb:(?P<kind>[a-z0-9-]+):sha256:[0-9a-f]{64}$")
_ACCOUNT_ID_RE = re.compile(r"^[0-9]{12}$")
_REGION_RE = re.compile(r"^[a-z]{2}(?:-gov)?-[a-z]+-[0-9]$")
_AWS_RESOURCE_RE = re.compile(r"^(?P<prefix>vpc|subnet|eice|i)-[0-9a-f]{17}$")
_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_HOST_KEY_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
_UTC_TIMESTAMP_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
)
_PLACEHOLDERS = frozenset(
    {
        "any",
        "default",
        "n/a",
        "na",
        "none",
        "null",
        "placeholder",
        "tbd",
        "todo",
        "unknown",
        "unset",
    }
)

_TRANSPORT_ACTIONS = (
    "ec2-instance-connect:OpenTunnel",
    "ec2-instance-connect:SendSSHPublicKey",
)
_METRIC_ACTIONS = (
    "cloudwatch:GetMetricData",
    "cloudwatch:GetMetricStatistics",
    "cloudwatch:ListMetrics",
)
_PRICING_ACTIONS = (
    "pricing:DescribeServices",
    "pricing:GetAttributeValues",
    "pricing:GetProducts",
)

_REQUIRED_OFFLINE_CHECKS = (
    "private-eice-contracts",
    "private-eice-infrastructure",
    "private-eice-tunnel",
    "private-eice-lifecycle",
    "private-eice-reaper",
    "private-eice-evidence",
    "private-eice-policy",
)
_REQUIRED_REVIEW_DIMENSIONS = (
    "resource-counts",
    "tags",
    "security-group-rules",
    "public-address-absence",
    "monitoring-state",
    "iam-action-differences",
    "endpoint-and-subnet-bindings",
    "deletes",
    "replacements",
    "total-proposed-effects",
)
_EXPECTED_PLAN_UNKNOWNS = (
    "module.private_eice_ssh.aws_ec2_instance_connect_endpoint.this.id",
)

_REVIEWED_ACCOUNT_ID = "000000000000"
_REVIEWED_REGION = "us-west-2"
_TUNNEL_ACCEPT = "PRIVATE-EICE-TUNNEL-ACCEPT"
_TUNNEL_REQUEST_FIELDS = frozenset(
    {
        "environment_identity",
        "account_id",
        "region",
        "attempt_id",
        "endpoint_id",
        "endpoint_available",
        "instance_id",
        "ssh_user",
        "ephemeral_public_key_sha256",
        "ephemeral_key_count",
        "host_key_sha256",
        "strict_host_verification",
        "local_host",
        "local_port",
        "remote_port",
        "requested_at",
        "lease_expires_at",
        "open_timeout_seconds",
        "readiness_timeout_seconds",
        "ssh_timeout_seconds",
        "use_timeout_seconds",
        "close_timeout_seconds",
        "outcome",
        "direct_route",
        "public_address_route",
        "ssm_route",
        "profile_route",
        "proxy_jump_route",
        "bastion_route",
        "vpn_route",
        "ambient_configuration",
        "alternate_endpoint_route",
        "retry_allowed",
        "replacement_allowed",
        "fallback_allowed",
    }
)


class PrivateEICEContractError(ValueError):
    """A stable, sanitized rejection of one private EICE contract field."""

    def __init__(self, code: str, field: str, message: str) -> None:
        self.code = code
        self.field = field
        super().__init__(f"{code}: {field}: {message}")


def _deny(code: str, field: str, message: str) -> NoReturn:
    raise PrivateEICEContractError(code, field, message)


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _freeze(item) for key, item in value.items()}
        )
    if isinstance(value, list | tuple):
        return tuple(_freeze(item) for item in value)
    if value is None or isinstance(value, bool | int | str):
        return value
    _deny(
        "PRIVATE-EICE-NON-CANONICAL-VALUE",
        "$",
        "records must contain only finite canonical JSON values",
    )


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _require_string(value: Mapping[str, Any], field: str) -> str:
    candidate = value.get(field)
    if not isinstance(candidate, str):
        _deny("PRIVATE-EICE-FIELD-TYPE", field, "must be a string")
    if candidate != candidate.strip() or not candidate:
        _deny("PRIVATE-EICE-FIELD-VALUE", field, "must be a non-empty exact value")
    normalized = candidate.casefold()
    if normalized in _PLACEHOLDERS or "*" in candidate or "?" in candidate:
        _deny(
            "PRIVATE-EICE-AMBIGUOUS-VALUE",
            field,
            "wildcard and placeholder values are prohibited",
        )
    return candidate


def _require_bool(value: Mapping[str, Any], field: str) -> bool:
    candidate = value.get(field)
    if not isinstance(candidate, bool):
        _deny("PRIVATE-EICE-FIELD-TYPE", field, "must be a boolean")
    return candidate


def _require_int(
    value: Mapping[str, Any], field: str, *, minimum: int, maximum: int
) -> int:
    candidate = value.get(field)
    if not isinstance(candidate, int) or isinstance(candidate, bool):
        _deny("PRIVATE-EICE-FIELD-TYPE", field, "must be an integer")
    if candidate < minimum or candidate > maximum:
        _deny("PRIVATE-EICE-FIELD-VALUE", field, "is outside the allowed range")
    return candidate


def _require_exact(value: Mapping[str, Any], field: str, expected: Any) -> None:
    if value.get(field) != expected:
        _deny("PRIVATE-EICE-EXACT-VALUE", field, "does not match the closed contract")


def _require_pattern(
    value: Mapping[str, Any], field: str, pattern: re.Pattern[str]
) -> str:
    candidate = _require_string(value, field)
    if pattern.fullmatch(candidate) is None:
        _deny("PRIVATE-EICE-FIELD-FORMAT", field, "has an invalid exact format")
    return candidate


def _require_identity_reference(
    value: Mapping[str, Any], field: str, expected_kind: str
) -> str:
    candidate = _require_string(value, field)
    match = _IDENTITY_RE.fullmatch(candidate)
    if match is None or match.group("kind") != expected_kind:
        _deny(
            "PRIVATE-EICE-IDENTITY-REFERENCE",
            field,
            "must reference the required immutable identity kind",
        )
    return candidate


def _require_string_sequence(
    value: Mapping[str, Any], field: str, expected: tuple[str, ...]
) -> None:
    candidate = value.get(field)
    if (
        not isinstance(candidate, Sequence)
        or isinstance(candidate, str | bytes)
        or any(not isinstance(item, str) for item in candidate)
    ):
        _deny("PRIVATE-EICE-FIELD-TYPE", field, "must be a string array")
    assert isinstance(candidate, Sequence) and not isinstance(candidate, str | bytes)
    if tuple(candidate) != expected:
        _deny(
            "PRIVATE-EICE-PERMISSION-ALLOWLIST",
            field,
            "must equal the ordered least-privilege allowlist",
        )


def _require_utc_timestamp(value: Mapping[str, Any], field: str) -> None:
    candidate = _require_string(value, field)
    if _UTC_TIMESTAMP_RE.fullmatch(candidate) is None:
        _deny("PRIVATE-EICE-FIELD-FORMAT", field, "must be an explicit UTC timestamp")
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        _deny("PRIVATE-EICE-FIELD-FORMAT", field, "must be a valid UTC timestamp")


def _require_mapping(value: Mapping[str, Any], field: str) -> Mapping[str, Any]:
    candidate = value.get(field)
    if not isinstance(candidate, Mapping):
        _deny("PRIVATE-EICE-FIELD-TYPE", field, "must be an object")
    return candidate


def _require_string_items(value: Mapping[str, Any], field: str) -> tuple[str, ...]:
    candidate = value.get(field)
    if (
        not isinstance(candidate, Sequence)
        or isinstance(candidate, str | bytes)
        or any(not isinstance(item, str) for item in candidate)
    ):
        _deny("PRIVATE-EICE-FIELD-TYPE", field, "must be a string array")
    return tuple(candidate)


def _timestamp(value: Mapping[str, Any], field: str) -> datetime | None:
    candidate = value.get(field)
    if not isinstance(candidate, str) or _UTC_TIMESTAMP_RE.fullmatch(candidate) is None:
        return None
    try:
        return datetime.fromisoformat(candidate)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class TunnelRouteDecision:
    """Pure accept-or-deny result for one exact private tunnel route."""

    attempt_id: str
    binding_id: str
    host_trust_id: str
    decision_code: str
    route_selected: bool
    local_host: str | None
    local_port: int | None
    remote_port: int | None
    terminal_cause: str | None
    fallback_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempt_id": self.attempt_id,
            "binding_id": self.binding_id,
            "decision_code": self.decision_code,
            "fallback_count": self.fallback_count,
            "host_trust_id": self.host_trust_id,
            "local_host": self.local_host,
            "local_port": self.local_port,
            "remote_port": self.remote_port,
            "route_selected": self.route_selected,
            "terminal_cause": self.terminal_cause,
        }

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())


@dataclass(frozen=True)
class _PrivateEICERecord:
    """Base for one closed immutable private-EICE JSON record."""

    _value: Mapping[str, Any]

    record_kind: ClassVar[str]
    identity_kind: ClassVar[str]
    fields: ClassVar[frozenset[str]]
    _COMMON_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"id", "schema_version", "environment_identity", "record_kind"}
    )

    def __post_init__(self) -> None:
        if not isinstance(self._value, Mapping):
            _deny("PRIVATE-EICE-RECORD-TYPE", "$", "record input must be a mapping")
        value = _thaw(self._value)
        if not isinstance(value, dict):  # pragma: no cover - defensive typing guard
            _deny("PRIVATE-EICE-RECORD-TYPE", "$", "record input must be a mapping")

        expected_fields = self._COMMON_FIELDS | self.fields
        observed_fields = frozenset(value)
        missing = expected_fields - observed_fields
        unknown = observed_fields - expected_fields
        if missing:
            _deny(
                "PRIVATE-EICE-MISSING-FIELD",
                min(missing),
                "required closed-contract field is missing",
            )
        if unknown:
            _deny(
                "PRIVATE-EICE-UNKNOWN-FIELD",
                min(unknown),
                "unknown fields are prohibited",
            )

        _require_exact(value, "schema_version", SCHEMA_VERSION)
        _require_exact(value, "record_kind", self.record_kind)
        if value.get("environment_identity") != ENVIRONMENT_IDENTITY:
            _deny(
                "PRIVATE-EICE-ENVIRONMENT-BINDING",
                "environment_identity",
                "must equal the sole reviewed environment identity",
            )

        self._validate_fields(value)
        observed_identity = _require_string(value, "id")
        expected_identity = make_identity(self.identity_kind, value)
        if observed_identity != expected_identity:
            _deny(
                "PRIVATE-EICE-IDENTITY-MISMATCH",
                "id",
                "must be the content-bound identity of the validated record",
            )
        object.__setattr__(self, "_value", _freeze(value))

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        raise NotImplementedError

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Self:
        if not isinstance(value, Mapping):
            _deny("PRIVATE-EICE-RECORD-TYPE", "$", "record input must be a mapping")
        return cls(_freeze(value))

    @property
    def identity(self) -> str:
        identity = self._value["id"]
        assert isinstance(identity, str)
        return identity

    @property
    def environment_identity(self) -> str:
        environment = self._value["environment_identity"]
        assert isinstance(environment, str)
        return environment

    def to_dict(self) -> dict[str, Any]:
        value = _thaw(self._value)
        assert isinstance(value, dict)
        return value

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())

    def __hash__(self) -> int:
        return hash((type(self), self.canonical_bytes()))


@dataclass(frozen=True)
class EnvironmentIdentity(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-environment-identity"
    identity_kind: ClassVar[str] = "private-eice-environment-identity"
    fields: ClassVar[frozenset[str]] = frozenset({"name"})

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        if value.get("name") != ENVIRONMENT_IDENTITY:
            _deny(
                "PRIVATE-EICE-ENVIRONMENT-BINDING",
                "name",
                "must equal the sole reviewed environment identity",
            )


@dataclass(frozen=True)
class AWSLocation(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-aws-location"
    identity_kind: ClassVar[str] = "private-eice-aws-location"
    fields: ClassVar[frozenset[str]] = frozenset(
        {"account_id", "region", "vpc_id", "subnet_id", "private_subnet"}
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_pattern(value, "account_id", _ACCOUNT_ID_RE)
        _require_pattern(value, "region", _REGION_RE)
        for field, prefix in (("vpc_id", "vpc"), ("subnet_id", "subnet")):
            candidate = _require_pattern(value, field, _AWS_RESOURCE_RE)
            if not candidate.startswith(prefix + "-"):
                _deny("PRIVATE-EICE-FIELD-FORMAT", field, "has the wrong AWS ID kind")
        _require_exact(value, "private_subnet", True)


@dataclass(frozen=True)
class ReviewedTags(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-reviewed-tags"
    identity_kind: ClassVar[str] = "private-eice-reviewed-tags"
    fields: ClassVar[frozenset[str]] = frozenset({"owner", "purpose", "expires_at"})

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_exact(value, "owner", ENVIRONMENT_IDENTITY)
        _require_exact(value, "purpose", "harbor-private-ssh-eice")
        _require_utc_timestamp(value, "expires_at")


@dataclass(frozen=True)
class TopologyIdentity(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-topology"
    identity_kind: ClassVar[str] = "private-eice-topology"
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "endpoint_count",
            "endpoint_security_group_count",
            "sandbox_security_group_count",
            "client_ip_preservation",
            "remote_protocol",
            "remote_port",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        for field in (
            "endpoint_count",
            "endpoint_security_group_count",
            "sandbox_security_group_count",
        ):
            _require_exact(value, field, 1)
        _require_exact(value, "client_ip_preservation", False)
        _require_exact(value, "remote_protocol", "tcp")
        _require_exact(value, "remote_port", 22)


@dataclass(frozen=True)
class TunnelBinding(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-tunnel-binding"
    identity_kind: ClassVar[str] = "private-eice-tunnel-binding"
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "attempt_id",
            "endpoint_id",
            "instance_id",
            "ssh_user",
            "local_host",
            "local_port",
            "remote_port",
            "open_timeout_seconds",
            "ssh_timeout_seconds",
            "fallback_allowed",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_identity_reference(value, "attempt_id", "attempt")
        for field, prefix in (("endpoint_id", "eice"), ("instance_id", "i")):
            candidate = _require_pattern(value, field, _AWS_RESOURCE_RE)
            if not candidate.startswith(prefix + "-"):
                _deny("PRIVATE-EICE-FIELD-FORMAT", field, "has the wrong AWS ID kind")
        ssh_user = _require_pattern(value, "ssh_user", _SSH_USER_RE)
        if ssh_user == "root":
            _deny("PRIVATE-EICE-ROOT-SSH-DENIED", "ssh_user", "root is prohibited")
        _require_exact(value, "local_host", "127.0.0.1")
        _require_int(value, "local_port", minimum=1024, maximum=65535)
        _require_exact(value, "remote_port", 22)
        _require_int(value, "open_timeout_seconds", minimum=1, maximum=300)
        _require_int(value, "ssh_timeout_seconds", minimum=1, maximum=300)
        _require_exact(value, "fallback_allowed", False)


@dataclass(frozen=True)
class HostTrust(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-host-trust"
    identity_kind: ClassVar[str] = "private-eice-host-trust"
    fields: ClassVar[frozenset[str]] = frozenset(
        {"algorithm", "host_key_sha256", "strict_verification"}
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_exact(value, "algorithm", "ssh-ed25519")
        _require_pattern(value, "host_key_sha256", _HOST_KEY_RE)
        _require_exact(value, "strict_verification", True)


def _tunnel_denial(
    binding: TunnelBinding, host_trust: HostTrust, reason: str
) -> TunnelRouteDecision:
    code = f"PRIVATE-EICE-TUNNEL-DENY-{reason}"
    return TunnelRouteDecision(
        attempt_id=str(binding._value["attempt_id"]),
        binding_id=binding.identity,
        host_trust_id=host_trust.identity,
        decision_code=code,
        route_selected=False,
        local_host=None,
        local_port=None,
        remote_port=None,
        terminal_cause=code,
    )


def _matches_exact(value: Any, expected: Any) -> bool:
    return type(value) is type(expected) and value == expected


def _parse_resolver_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or _UTC_TIMESTAMP_RE.fullmatch(value) is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() != UTC.utcoffset(parsed):
        return None
    return parsed


def resolve_tunnel_route(
    binding: TunnelBinding,
    host_trust: HostTrust,
    request: Mapping[str, Any],
) -> TunnelRouteDecision:
    """Select only the exact reviewed local EICE route, otherwise deny.

    The resolver is deliberately closed and side-effect free. It does not discover
    configuration, credentials, profiles, addresses, endpoints, or alternate
    transports, and it never returns retry or replacement advice.
    """

    if type(binding) is not TunnelBinding:
        raise TypeError("binding must be an exact TunnelBinding")
    if type(host_trust) is not HostTrust:
        raise TypeError("host_trust must be an exact HostTrust")
    if not isinstance(request, Mapping):
        return _tunnel_denial(binding, host_trust, "REQUEST-TYPE")

    observed_fields = frozenset(request)
    if _TUNNEL_REQUEST_FIELDS - observed_fields:
        return _tunnel_denial(binding, host_trust, "MISSING-FIELD")
    if observed_fields - _TUNNEL_REQUEST_FIELDS:
        return _tunnel_denial(binding, host_trust, "UNKNOWN-FIELD")

    binding_value = binding.to_dict()
    host_trust_value = host_trust.to_dict()
    exact_fields = (
        ("environment_identity", ENVIRONMENT_IDENTITY),
        ("account_id", _REVIEWED_ACCOUNT_ID),
        ("region", _REVIEWED_REGION),
        ("attempt_id", binding_value["attempt_id"]),
        ("endpoint_id", binding_value["endpoint_id"]),
        ("endpoint_available", True),
        ("instance_id", binding_value["instance_id"]),
        ("ssh_user", binding_value["ssh_user"]),
        ("ephemeral_key_count", 1),
        ("host_key_sha256", host_trust_value["host_key_sha256"]),
        ("strict_host_verification", True),
        ("local_host", binding_value["local_host"]),
        ("local_port", binding_value["local_port"]),
        ("remote_port", binding_value["remote_port"]),
        ("open_timeout_seconds", binding_value["open_timeout_seconds"]),
        ("readiness_timeout_seconds", binding_value["open_timeout_seconds"]),
        ("ssh_timeout_seconds", binding_value["ssh_timeout_seconds"]),
        ("use_timeout_seconds", 300),
        ("close_timeout_seconds", binding_value["open_timeout_seconds"]),
        ("outcome", "ready"),
    )
    for field, expected in exact_fields:
        if not _matches_exact(request[field], expected):
            return _tunnel_denial(binding, host_trust, field.upper().replace("_", "-"))

    public_key_digest = request["ephemeral_public_key_sha256"]
    if (
        not isinstance(public_key_digest, str)
        or _DIGEST_RE.fullmatch(public_key_digest) is None
    ):
        return _tunnel_denial(binding, host_trust, "EPHEMERAL-PUBLIC-KEY")

    requested_at = _parse_resolver_timestamp(request["requested_at"])
    lease_expires_at = _parse_resolver_timestamp(request["lease_expires_at"])
    if requested_at is None:
        return _tunnel_denial(binding, host_trust, "REQUESTED-AT")
    if lease_expires_at is None or lease_expires_at <= requested_at:
        return _tunnel_denial(binding, host_trust, "LEASE")

    denied_route_flags = (
        "direct_route",
        "public_address_route",
        "ssm_route",
        "profile_route",
        "proxy_jump_route",
        "bastion_route",
        "vpn_route",
        "ambient_configuration",
        "alternate_endpoint_route",
        "retry_allowed",
        "replacement_allowed",
        "fallback_allowed",
    )
    for field in denied_route_flags:
        if not _matches_exact(request[field], False):
            return _tunnel_denial(binding, host_trust, field.upper().replace("_", "-"))

    return TunnelRouteDecision(
        attempt_id=str(binding_value["attempt_id"]),
        binding_id=binding.identity,
        host_trust_id=host_trust.identity,
        decision_code=_TUNNEL_ACCEPT,
        route_selected=True,
        local_host=str(binding_value["local_host"]),
        local_port=int(binding_value["local_port"]),
        remote_port=int(binding_value["remote_port"]),
        terminal_cause=None,
    )


@dataclass(frozen=True)
class PermissionInventory(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-permission-inventory"
    identity_kind: ClassVar[str] = "private-eice-permission-inventory"
    fields: ClassVar[frozenset[str]] = frozenset(
        {"transport_actions", "metric_actions", "pricing_actions"}
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_string_sequence(value, "transport_actions", _TRANSPORT_ACTIONS)
        _require_string_sequence(value, "metric_actions", _METRIC_ACTIONS)
        _require_string_sequence(value, "pricing_actions", _PRICING_ACTIONS)


@dataclass(frozen=True)
class ObservationMissingness(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-observation-missingness"
    identity_kind: ClassVar[str] = "private-eice-observation-missingness"
    fields: ClassVar[frozenset[str]] = frozenset(
        {"observation_kind", "status", "reason_code", "diagnostic_only"}
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_exact(value, "observation_kind", "basic-ec2-metrics")
        _require_exact(value, "status", "missing")
        _require_exact(value, "reason_code", "PRIVATE-EICE-OBSERVATION-NOT-COLLECTED")
        _require_exact(value, "diagnostic_only", True)


@dataclass(frozen=True)
class EvidenceReferences(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-evidence-references"
    identity_kind: ClassVar[str] = "private-eice-evidence-references"
    fields: ClassVar[frozenset[str]] = frozenset(
        {"transport_id", "tunnel_id", "host_trust_id", "evidence_status"}
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_identity_reference(value, "transport_id", "private-eice-topology")
        _require_identity_reference(value, "tunnel_id", "private-eice-tunnel-binding")
        _require_identity_reference(value, "host_trust_id", "private-eice-host-trust")
        _require_exact(value, "evidence_status", "complete")


@dataclass(frozen=True)
class ReplacementPlanMetadata(_PrivateEICERecord):
    record_kind: ClassVar[str] = "private-eice-replacement-plan-metadata"
    identity_kind: ClassVar[str] = "private-eice-replacement-plan-metadata"
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "revision",
            "clean_revision",
            "plan_digest",
            "provider_lock_digest",
            "offline_checks_passed",
            "review_complete",
            "apply_approved",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_pattern(value, "revision", _REVISION_RE)
        _require_exact(value, "clean_revision", True)
        _require_pattern(value, "plan_digest", _DIGEST_RE)
        _require_pattern(value, "provider_lock_digest", _DIGEST_RE)
        _require_exact(value, "offline_checks_passed", True)
        _require_exact(value, "review_complete", True)
        _require_exact(value, "apply_approved", False)


@dataclass(frozen=True)
class OfflineCheckEvidence(_PrivateEICERecord):
    """Immutable receipt for the exact offline checks that precede a plan."""

    record_kind: ClassVar[str] = "private-eice-offline-check-evidence"
    identity_kind: ClassVar[str] = "private-eice-offline-check-evidence"
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "revision",
            "required_checks",
            "passed_checks",
            "failed_checks",
            "completed_at",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_pattern(value, "revision", _REVISION_RE)
        for field in ("required_checks", "passed_checks", "failed_checks"):
            _require_string_items(value, field)
        _require_utc_timestamp(value, "completed_at")


@dataclass(frozen=True)
class ReplacementPlan(_PrivateEICERecord):
    """Immutable identity of exact replacement-plan bytes and their inputs."""

    record_kind: ClassVar[str] = "private-eice-replacement-plan"
    identity_kind: ClassVar[str] = "private-eice-replacement-plan"
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "revision",
            "feature_revision",
            "includes_feature_revision",
            "clean_revision",
            "generated_after_offline_checks",
            "plan_digest",
            "provider_lock_digest",
            "inputs",
            "inputs_digest",
            "offline_evidence_id",
            "generated_at",
            "supersedes_plan_ids",
            "expected_unknowns",
            "unexpected_effects",
            "critical_unknowns",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_pattern(value, "revision", _REVISION_RE)
        _require_pattern(value, "feature_revision", _REVISION_RE)
        _require_bool(value, "includes_feature_revision")
        _require_bool(value, "clean_revision")
        _require_bool(value, "generated_after_offline_checks")
        _require_pattern(value, "plan_digest", _DIGEST_RE)
        _require_pattern(value, "provider_lock_digest", _DIGEST_RE)
        _require_mapping(value, "inputs")
        _require_pattern(value, "inputs_digest", _DIGEST_RE)
        _require_identity_reference(
            value, "offline_evidence_id", "private-eice-offline-check-evidence"
        )
        _require_utc_timestamp(value, "generated_at")
        for field in (
            "supersedes_plan_ids",
            "expected_unknowns",
            "unexpected_effects",
            "critical_unknowns",
        ):
            _require_string_items(value, field)


@dataclass(frozen=True)
class PlanReview(_PrivateEICERecord):
    """Immutable complete review of one exact replacement plan."""

    record_kind: ClassVar[str] = "private-eice-plan-review"
    identity_kind: ClassVar[str] = "private-eice-plan-review"
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "plan_id",
            "plan_digest",
            "revision",
            "inputs_digest",
            "provider_lock_digest",
            "coverage",
            "expected_unknowns",
            "unexpected_effects",
            "critical_unknowns",
            "decision",
            "reviewed_at",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_identity_reference(value, "plan_id", "private-eice-replacement-plan")
        _require_pattern(value, "plan_digest", _DIGEST_RE)
        _require_pattern(value, "revision", _REVISION_RE)
        _require_pattern(value, "inputs_digest", _DIGEST_RE)
        _require_pattern(value, "provider_lock_digest", _DIGEST_RE)
        _require_mapping(value, "coverage")
        for field in ("expected_unknowns", "unexpected_effects", "critical_unknowns"):
            _require_string_items(value, field)
        _require_string(value, "decision")
        _require_utc_timestamp(value, "reviewed_at")


@dataclass(frozen=True)
class ApplyApproval(_PrivateEICERecord):
    """Separate approval bound to one exact plan and review identity."""

    record_kind: ClassVar[str] = "private-eice-apply-approval"
    identity_kind: ClassVar[str] = "private-eice-apply-approval"
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "plan_id",
            "review_id",
            "plan_digest",
            "revision",
            "inputs_digest",
            "decision",
            "approved_at",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _require_identity_reference(value, "plan_id", "private-eice-replacement-plan")
        _require_identity_reference(value, "review_id", "private-eice-plan-review")
        _require_pattern(value, "plan_digest", _DIGEST_RE)
        _require_pattern(value, "revision", _REVISION_RE)
        _require_pattern(value, "inputs_digest", _DIGEST_RE)
        _require_string(value, "decision")
        _require_utc_timestamp(value, "approved_at")


@dataclass(frozen=True, slots=True)
class ReplacementPlanGateDecision:
    """One deterministic state from the non-applying replacement-plan gate."""

    code: str
    status: str
    apply_denied: bool
    prerequisites: tuple[str, ...]
    prohibited_actions: tuple[str, ...]
    next_permitted_action: str
    protected_event_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "apply_denied": self.apply_denied,
            "code": self.code,
            "next_permitted_action": self.next_permitted_action,
            "prerequisites": self.prerequisites,
            "prohibited_actions": self.prohibited_actions,
            "protected_event_count": self.protected_event_count,
            "status": self.status,
        }

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())


def _plan_gate_denial(
    code: str,
    prerequisite: str,
    *,
    status: str = "replacement-plan-denied",
    next_action: str = "repair-and-repeat-offline-review",
) -> ReplacementPlanGateDecision:
    return ReplacementPlanGateDecision(
        code=code,
        status=status,
        apply_denied=True,
        prerequisites=(prerequisite,),
        prohibited_actions=("apply", "infer-approval", "reuse-superseded-plan"),
        next_permitted_action=next_action,
    )


def _artifact_value(record: _PrivateEICERecord) -> dict[str, Any]:
    return record.to_dict()


def reduce_replacement_plan_gate(
    *,
    plan_bytes: bytes,
    plan: Mapping[str, object],
    offline_evidence: Mapping[str, object],
    review: Mapping[str, object],
    approval: Mapping[str, object],
    repository_signals: Mapping[str, bool] | None = None,
    protected_boundaries: Mapping[str, object] | None = None,
) -> ReplacementPlanGateDecision:
    """Reduce supplied artifacts without consulting repository or protected state.

    Repository completion, issue state, and injected boundary callables are ignored
    by design. They cannot substitute for an exact separately supplied approval.
    """

    _ = repository_signals, protected_boundaries
    if not isinstance(plan_bytes, bytes):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-DIGEST-MISMATCH", "supply-exact-plan-bytes"
        )

    try:
        evidence_record = OfflineCheckEvidence.from_dict(offline_evidence)
    except (PrivateEICEContractError, TypeError, ValueError):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-OFFLINE-EVIDENCE",
            "complete-exact-offline-check-evidence",
        )
    evidence_value = _artifact_value(evidence_record)
    if (
        tuple(evidence_value["required_checks"]) != _REQUIRED_OFFLINE_CHECKS
        or tuple(evidence_value["passed_checks"]) != _REQUIRED_OFFLINE_CHECKS
        or tuple(evidence_value["failed_checks"])
    ):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-OFFLINE-EVIDENCE",
            "pass-every-required-offline-check",
        )

    try:
        plan_record = ReplacementPlan.from_dict(plan)
    except (PrivateEICEContractError, TypeError, ValueError):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-DIGEST-MISMATCH",
            "supply-one-valid-immutable-replacement-plan",
        )
    plan_value = _artifact_value(plan_record)
    if not plan_value["includes_feature_revision"]:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-SUPERSEDED", "generate-plan-after-feature-revision"
        )
    if not plan_value["clean_revision"]:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-DIRTY-REVISION", "use-clean-exact-revision"
        )
    if plan_value["revision"] != evidence_value["revision"]:
        if (
            isinstance(review, Mapping)
            and review.get("revision") == plan_value["revision"]
        ):
            return _plan_gate_denial(
                "PRIVATE-EICE-PLAN-DENY-OFFLINE-EVIDENCE",
                "bind-offline-evidence-to-plan-revision",
            )
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-REVISION-MISMATCH",
            "bind-plan-to-offline-evidence-revision",
        )
    if plan_value["offline_evidence_id"] != evidence_record.identity:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-OFFLINE-EVIDENCE",
            "bind-plan-to-exact-offline-evidence",
        )
    plan_generated_at = _timestamp(plan_value, "generated_at")
    checks_completed_at = _timestamp(evidence_value, "completed_at")
    if (
        not plan_value["generated_after_offline_checks"]
        or plan_generated_at is None
        or checks_completed_at is None
        or plan_generated_at <= checks_completed_at
    ):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-WORKFLOW-ORDER",
            "generate-plan-after-offline-checks",
        )
    observed_digest = f"sha256:{sha256(plan_bytes).hexdigest()}"
    if plan_value["plan_digest"] != observed_digest:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-DIGEST-MISMATCH",
            "restore-exact-reviewed-plan-bytes",
        )
    inputs = plan_value["inputs"]
    if (
        not isinstance(inputs, Mapping)
        or inputs.get("environment_identity") != ENVIRONMENT_IDENTITY
        or plan_value["inputs_digest"]
        != f"sha256:{sha256(canonical_bytes(inputs)).hexdigest()}"
    ):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-REVIEW-MISMATCH", "restore-exact-reviewed-inputs"
        )

    if not review:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-REVIEW-MISSING",
            "complete-independent-exact-plan-review",
            status="eligible-for-plan-review",
            next_action="review-exact-replacement-plan",
        )
    try:
        review_record = PlanReview.from_dict(review)
    except (PrivateEICEContractError, TypeError, ValueError):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-REVIEW-MISMATCH",
            "replace-invalid-plan-review",
        )
    review_value = _artifact_value(review_record)
    review_bindings = {
        "plan_id": plan_record.identity,
        "plan_digest": plan_value["plan_digest"],
        "revision": plan_value["revision"],
        "inputs_digest": plan_value["inputs_digest"],
        "provider_lock_digest": plan_value["provider_lock_digest"],
    }
    if any(
        review_value[field] != expected for field, expected in review_bindings.items()
    ):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-REVIEW-MISMATCH", "review-exact-current-plan"
        )
    coverage = review_value["coverage"]
    if (
        not isinstance(coverage, Mapping)
        or tuple(sorted(coverage)) != tuple(sorted(_REQUIRED_REVIEW_DIMENSIONS))
        or any(coverage[item] != "pass" for item in _REQUIRED_REVIEW_DIMENSIONS)
    ):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-REVIEW-INCOMPLETE",
            "pass-every-required-review-dimension",
        )
    if review_value["unexpected_effects"] or plan_value["unexpected_effects"]:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-UNEXPECTED-EFFECT", "resolve-all-unexpected-effects"
        )
    if review_value["critical_unknowns"] or plan_value["critical_unknowns"]:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-CRITICAL-UNKNOWN", "resolve-all-critical-unknowns"
        )
    if (
        tuple(plan_value["expected_unknowns"]) != _EXPECTED_PLAN_UNKNOWNS
        or tuple(review_value["expected_unknowns"]) != _EXPECTED_PLAN_UNKNOWNS
    ):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-UNKNOWN-ALLOWLIST",
            "restore-closed-provider-id-unknown-allowlist",
        )
    if review_value["decision"] != "reviewed-exact":
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-REVIEW-INCOMPLETE", "record-exact-review-decision"
        )
    reviewed_at = _timestamp(review_value, "reviewed_at")
    if (
        reviewed_at is None
        or plan_generated_at is None
        or reviewed_at <= plan_generated_at
    ):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-WORKFLOW-ORDER", "review-plan-after-generation"
        )

    if not approval:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-APPROVAL-MISSING",
            "obtain-exact-separate-apply-approval",
            status="eligible-for-separate-apply-approval",
            next_action="obtain-exact-separate-apply-approval",
        )
    try:
        approval_record = ApplyApproval.from_dict(approval)
    except (PrivateEICEContractError, TypeError, ValueError):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-APPROVAL-MISMATCH",
            "replace-invalid-apply-approval",
        )
    approval_value = _artifact_value(approval_record)
    approval_bindings = {
        "plan_id": plan_record.identity,
        "review_id": review_record.identity,
        "plan_digest": plan_value["plan_digest"],
        "revision": plan_value["revision"],
        "inputs_digest": plan_value["inputs_digest"],
        "decision": "approve-exact-protected-apply",
    }
    if any(
        approval_value[field] != expected
        for field, expected in approval_bindings.items()
    ):
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-APPROVAL-MISMATCH",
            "obtain-approval-for-exact-plan-and-review",
        )
    approved_at = _timestamp(approval_value, "approved_at")
    if approved_at is None or reviewed_at is None or approved_at <= reviewed_at:
        return _plan_gate_denial(
            "PRIVATE-EICE-PLAN-DENY-WORKFLOW-ORDER", "approve-only-after-exact-review"
        )

    return ReplacementPlanGateDecision(
        code="PRIVATE-EICE-PLAN-EXACT-APPROVED",
        status="eligible-for-separately-authorized-protected-apply",
        apply_denied=False,
        prerequisites=(),
        prohibited_actions=("infer-broader-authorization",),
        next_permitted_action="protected-apply-outside-this-feature",
    )


__all__ = [
    "ENVIRONMENT_IDENTITY",
    "AWSLocation",
    "ApplyApproval",
    "EnvironmentIdentity",
    "EvidenceReferences",
    "HostTrust",
    "ObservationMissingness",
    "OfflineCheckEvidence",
    "PermissionInventory",
    "PlanReview",
    "PrivateEICEContractError",
    "ReplacementPlan",
    "ReplacementPlanGateDecision",
    "ReplacementPlanMetadata",
    "ReviewedTags",
    "TopologyIdentity",
    "TunnelBinding",
    "reduce_replacement_plan_gate",
]
