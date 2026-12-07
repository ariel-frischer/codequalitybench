"""Immutable, side-effect-free contracts for the inactive public EC2 smoke path.

These records are non-canonical pilot-layer artifacts. They validate only explicit
local mappings, derive content-bound identities, and never inspect credentials,
environment variables, networks, providers, cloud APIs, or execution runtimes.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any, ClassVar, NoReturn, Self

from codequalitybench.aws_accounts import MANAGEMENT_ACCOUNT_ID, TARGET_ACCOUNT_ID
from codequalitybench.identity import IDENTITY_RE, canonical_bytes, make_identity

SCHEMA_VERSION = "1.0.0"
TARGET_REGION = "us-east-1"
PROPOSAL_REVISION = "a" * 40
IDENTITY_BINDING_REVISION = "b" * 40
REPOSITORY_REVISION = "c" * 40

_PLACEHOLDERS = frozenset(
    {"placeholder", "example", "changeme", "unknown", "unset", "none", "null"}
)
_GIT_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
_AWS_ID_RE = re.compile(r"^(?P<kind>vpc|subnet|i|vol|eni|sg|key)-[0-9a-f]{8,17}$")
_IPV4_32_RE = re.compile(
    r"^(?:(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}"
    r"(?:[0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])/32$"
)
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_RESOURCE_CLASSES = (
    "instance",
    "volume",
    "network-interface",
    "ephemeral-key",
    "security-group",
)
_PROTECTED_ACTIONS = frozenset(
    {"discovery", "plan", "apply", "ec2-ssh-launch", "harbor", "smoke", "pilot"}
)


class PublicEC2SmokeContractError(ValueError):
    """Stable, sanitized rejection of one public EC2 smoke contract field."""

    def __init__(self, code: str, field: str, message: str) -> None:
        self.code = code
        self.field = field
        super().__init__(f"{code}: {field}: {message}")


def _deny(code: str, field: str, message: str) -> NoReturn:
    raise PublicEC2SmokeContractError(f"PUBLIC-EC2-SMOKE-{code}", field, message)


def _freeze(value: Any, field: str = "$") -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _freeze(item, f"{field}.{key}") for key, item in value.items()}
        )
    if isinstance(value, list | tuple):
        return tuple(_freeze(item, field) for item in value)
    if value is None or isinstance(value, bool | int | str):
        return value
    _deny("NON-CANONICAL-VALUE", field, "must contain finite canonical JSON values")


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _closed_fields(
    value: Mapping[str, Any], required: frozenset[str], *, prefix: str = ""
) -> None:
    observed = frozenset(value)
    allowed = required | frozenset({"id"})
    missing = required - observed
    unknown = observed - allowed
    if missing:
        field = min(missing)
        _deny("MISSING-FIELD", f"{prefix}{field}", "required field is missing")
    if unknown:
        field = min(unknown)
        _deny("UNKNOWN-FIELD", f"{prefix}{field}", "unknown fields are prohibited")


def _string(value: Mapping[str, Any], field: str, *, prefix: str = "") -> str:
    candidate = value.get(field)
    path = f"{prefix}{field}"
    if not isinstance(candidate, str):
        _deny("FIELD-TYPE", path, "must be a string")
    if not candidate or candidate != candidate.strip():
        _deny("FIELD-VALUE", path, "must be a non-empty exact value")
    if candidate.casefold() in _PLACEHOLDERS or "*" in candidate or "?" in candidate:
        _deny("AMBIGUOUS-VALUE", path, "wildcards and placeholders are prohibited")
    return candidate


def _exact(
    value: Mapping[str, Any], field: str, expected: Any, *, prefix: str = ""
) -> None:
    if value.get(field) != expected:
        _deny("EXACT-VALUE", f"{prefix}{field}", "does not match the closed contract")


def _integer(
    value: Mapping[str, Any],
    field: str,
    minimum: int,
    maximum: int,
    *,
    prefix: str = "",
) -> int:
    candidate = value.get(field)
    path = f"{prefix}{field}"
    if not isinstance(candidate, int) or isinstance(candidate, bool):
        _deny("FIELD-TYPE", path, "must be an integer")
    if not minimum <= candidate <= maximum:
        _deny("FIELD-VALUE", path, "is outside the allowed finite range")
    return candidate


def _mapping(
    value: Mapping[str, Any], field: str, *, prefix: str = ""
) -> Mapping[str, Any]:
    candidate = value.get(field)
    if not isinstance(candidate, Mapping):
        _deny("FIELD-TYPE", f"{prefix}{field}", "must be an object")
    return candidate


def _sequence(
    value: Mapping[str, Any], field: str, *, prefix: str = ""
) -> Sequence[Any]:
    candidate = value.get(field)
    if not isinstance(candidate, Sequence) or isinstance(candidate, str | bytes):
        _deny("FIELD-TYPE", f"{prefix}{field}", "must be an array")
    return candidate


def _identity(value: Mapping[str, Any], field: str, kind: str) -> str:
    candidate = _string(value, field)
    match = IDENTITY_RE.fullmatch(candidate)
    if match is None or match.group("kind") != kind:
        _deny("IDENTITY-REFERENCE", field, "must reference the required immutable kind")
    return candidate


def _revision(value: Mapping[str, Any], field: str, expected: str | None = None) -> str:
    candidate = _string(value, field)
    if _GIT_REVISION_RE.fullmatch(candidate) is None:
        _deny("REVISION", field, "must be one exact lowercase Git revision")
    if expected is not None and candidate != expected:
        _deny("REVISION", field, "does not match the reviewed immutable revision")
    return candidate


def _money(
    value: Mapping[str, Any], field: str, maximum: Decimal, *, prefix: str = ""
) -> Decimal:
    candidate = value.get(field)
    path = f"{prefix}{field}"
    if not isinstance(candidate, str) or re.fullmatch(r"\d+\.\d{2}", candidate) is None:
        _deny("FIELD-TYPE", path, "must be a finite decimal string with two places")
    try:
        amount = Decimal(candidate)
    except InvalidOperation:
        _deny("FIELD-VALUE", path, "must be a finite decimal amount")
    if not amount.is_finite() or amount < 0 or amount > maximum:
        _deny("FIELD-VALUE", path, "is outside the allowed finite ceiling")
    return amount


def _aws_id(value: Mapping[str, Any], field: str, kind: str) -> str:
    candidate = _string(value, field)
    match = _AWS_ID_RE.fullmatch(candidate)
    if match is None or match.group("kind") != kind:
        _deny(
            "AWS-RESOURCE-ID",
            field,
            "must be an explicit resource ID of the required kind",
        )
    return candidate


@dataclass(frozen=True)
class _PublicEC2SmokeRecord:
    """One closed immutable local record with a content-bound identity."""

    _value: Mapping[str, Any]

    record_kind: ClassVar[str]
    identity_kind: ClassVar[str]
    fields: ClassVar[frozenset[str]]
    _COMMON_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "record_kind"}
    )

    def __post_init__(self) -> None:
        if not isinstance(self._value, Mapping):
            _deny("RECORD-TYPE", "$", "record input must be a mapping")
        raw = _thaw(self._value)
        if not isinstance(raw, dict):
            _deny("RECORD-TYPE", "$", "record input must be a mapping")
        _closed_fields(raw, self._COMMON_FIELDS | self.fields)
        _exact(raw, "schema_version", SCHEMA_VERSION)
        _exact(raw, "record_kind", self.record_kind)

        # Security and scope validation deliberately precede identity generation.
        self._validate_fields(raw)
        observed_identity = raw.get("id")
        expected_identity = make_identity(self.identity_kind, raw)
        if observed_identity is None:
            raw["id"] = expected_identity
        elif (
            not isinstance(observed_identity, str)
            or observed_identity != expected_identity
        ):
            _deny(
                "IDENTITY-MISMATCH", "id", "must equal the validated content identity"
            )
        object.__setattr__(self, "_value", _freeze(raw))

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        raise NotImplementedError

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Self:
        if not isinstance(value, Mapping):
            _deny("RECORD-TYPE", "$", "record input must be a mapping")
        return cls(_thaw(value))

    @property
    def id(self) -> str:
        candidate = self._value["id"]
        assert isinstance(candidate, str)
        return candidate

    @property
    def identity(self) -> str:
        return self.id

    def to_dict(self) -> dict[str, Any]:
        value = _thaw(self._value)
        assert isinstance(value, dict)
        return value

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())

    def __hash__(self) -> int:
        return hash((type(self), self.canonical_bytes()))


@dataclass(frozen=True)
class PublicIPSmokeProposal(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-ip-smoke-proposal"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {"proposal_revision", "authority_state", "account_id", "region", "ceilings"}
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _revision(value, "proposal_revision", PROPOSAL_REVISION)
        _exact(value, "authority_state", "inactive-non-authorizing")
        _exact(value, "account_id", TARGET_ACCOUNT_ID)
        _exact(value, "region", TARGET_REGION)
        ceilings = _mapping(value, "ceilings")
        expected = frozenset(
            {
                "instance_count",
                "instance_type",
                "security_group_count",
                "public_ipv4_count",
                "lease_minutes",
                "infrastructure_budget_usd",
                "fallback_allowed",
            }
        )
        _closed_fields(ceilings, expected, prefix="ceilings.")
        _exact(ceilings, "instance_count", 1, prefix="ceilings.")
        _exact(ceilings, "instance_type", "t3.medium", prefix="ceilings.")
        _exact(ceilings, "security_group_count", 1, prefix="ceilings.")
        _exact(ceilings, "public_ipv4_count", 1, prefix="ceilings.")
        _exact(ceilings, "lease_minutes", 60, prefix="ceilings.")
        _money(
            ceilings, "infrastructure_budget_usd", Decimal("2.00"), prefix="ceilings."
        )
        _exact(ceilings, "infrastructure_budget_usd", "2.00", prefix="ceilings.")
        _exact(ceilings, "fallback_allowed", False, prefix="ceilings.")


@dataclass(frozen=True)
class CoordinatorIdentityBinding(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-smoke-coordinator-identity-binding"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "proposal_id",
            "binding_revision",
            "username",
            "user_cardinality",
            "group_name",
            "group_cardinality",
            "assignment_principal",
            "identity_creation_allowed",
            "target_account_id",
            "region",
            "permission_policy_id",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "proposal_id", PublicIPSmokeProposal.identity_kind)
        _revision(value, "binding_revision", IDENTITY_BINDING_REVISION)
        _exact(value, "username", "factorybench-1")
        _exact(value, "user_cardinality", 1)
        _exact(value, "group_name", "FactoryFlowBench Pilot Coordinators")
        _exact(value, "group_cardinality", 1)
        _exact(value, "assignment_principal", "group")
        _exact(value, "identity_creation_allowed", False)
        _exact(value, "target_account_id", TARGET_ACCOUNT_ID)
        _exact(value, "region", TARGET_REGION)
        _identity(value, "permission_policy_id", "public-smoke-permission-policy")


@dataclass(frozen=True)
class ImmutableSmokeBinding(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "immutable-public-smoke-binding"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "proposal_id",
            "coordinator_identity_binding_id",
            "repository_revision",
            "account_id",
            "region",
            "lease_minutes",
            "infrastructure_budget_usd",
            "fallback_allowed",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "proposal_id", PublicIPSmokeProposal.identity_kind)
        _identity(
            value,
            "coordinator_identity_binding_id",
            CoordinatorIdentityBinding.identity_kind,
        )
        _revision(value, "repository_revision", REPOSITORY_REVISION)
        _exact(value, "account_id", TARGET_ACCOUNT_ID)
        _exact(value, "region", TARGET_REGION)
        _exact(value, "lease_minutes", 60)
        _money(value, "infrastructure_budget_usd", Decimal("2.00"))
        _exact(value, "infrastructure_budget_usd", "2.00")
        _exact(value, "fallback_allowed", False)


@dataclass(frozen=True)
class DefaultNetworkObservation(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-smoke-default-network-observation"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "binding_id",
            "account_id",
            "region",
            "vpc_id",
            "subnet_id",
            "vpc_is_default",
            "subnet_is_default",
            "ambiguous",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "binding_id", ImmutableSmokeBinding.identity_kind)
        _exact(value, "account_id", TARGET_ACCOUNT_ID)
        _exact(value, "region", TARGET_REGION)
        _aws_id(value, "vpc_id", "vpc")
        _aws_id(value, "subnet_id", "subnet")
        _exact(value, "vpc_is_default", True)
        _exact(value, "subnet_is_default", True)
        _exact(value, "ambiguous", False)


@dataclass(frozen=True)
class CoordinatorCIDRBinding(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-smoke-coordinator-cidr-binding"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "binding_id",
            "account_id",
            "region",
            "ipv4_cidr",
            "reviewed_at",
            "expires_at",
            "fallback_allowed",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "binding_id", ImmutableSmokeBinding.identity_kind)
        _exact(value, "account_id", TARGET_ACCOUNT_ID)
        _exact(value, "region", TARGET_REGION)
        cidr = _string(value, "ipv4_cidr")
        if _IPV4_32_RE.fullmatch(cidr) is None:
            _deny("COORDINATOR-CIDR", "ipv4_cidr", "must be one explicit IPv4 /32")
        for field in ("reviewed_at", "expires_at"):
            if _UTC_RE.fullmatch(_string(value, field)) is None:
                _deny("TIMESTAMP", field, "must be an explicit UTC timestamp")
        _exact(value, "fallback_allowed", False)


@dataclass(frozen=True)
class RunOwnedResourceSet(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-smoke-run-owned-resource-set"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "binding_id",
            "account_id",
            "region",
            "instance_id",
            "volume_ids",
            "network_interface_ids",
            "ephemeral_key_id",
            "security_group_id",
            "ownership_tags",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "binding_id", ImmutableSmokeBinding.identity_kind)
        _exact(value, "account_id", TARGET_ACCOUNT_ID)
        _exact(value, "region", TARGET_REGION)
        _aws_id(value, "instance_id", "i")
        for field, kind in (("volume_ids", "vol"), ("network_interface_ids", "eni")):
            items = _sequence(value, field)
            if not items or len(set(items)) != len(items):
                _deny("RESOURCE-SET", field, "must be a non-empty unique ordered array")
            for item in items:
                if (
                    not isinstance(item, str)
                    or _AWS_ID_RE.fullmatch(item) is None
                    or not item.startswith(kind + "-")
                ):
                    _deny("AWS-RESOURCE-ID", field, "contains an invalid resource ID")
        _aws_id(value, "ephemeral_key_id", "key")
        _aws_id(value, "security_group_id", "sg")
        tags = _mapping(value, "ownership_tags")
        _closed_fields(
            tags,
            frozenset(
                {
                    "FactoryFlowBenchOwner",
                    "FactoryFlowBenchPurpose",
                    "FactoryFlowBenchExpiresAt",
                }
            ),
            prefix="ownership_tags.",
        )
        for field in tags:
            _string(tags, field, prefix="ownership_tags.")


@dataclass(frozen=True)
class CleanupOutcome(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-smoke-cleanup-outcome"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "binding_id",
            "resource_set_id",
            "terminal_cause",
            "ordered_actions",
            "residual_resource_ids",
            "terminal_status",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "binding_id", ImmutableSmokeBinding.identity_kind)
        _identity(value, "resource_set_id", RunOwnedResourceSet.identity_kind)
        _string(value, "terminal_cause")
        actions = _sequence(value, "ordered_actions")
        if (
            not actions
            or actions[0] != "terminate-instance"
            or "stop-instance" in actions
        ):
            _deny(
                "CLEANUP-ORDER",
                "ordered_actions",
                "must begin with termination and never stop",
            )
        if any(not isinstance(item, str) for item in actions):
            _deny("FIELD-TYPE", "ordered_actions", "must contain only action names")
        residuals = _sequence(value, "residual_resource_ids")
        if any(not isinstance(item, str) for item in residuals):
            _deny(
                "FIELD-TYPE", "residual_resource_ids", "must contain only resource IDs"
            )
        status = _string(value, "terminal_status")
        if status not in {
            "cleanup-complete",
            "residual-resources",
            "observation-failed",
        }:
            _deny(
                "TERMINAL-STATUS", "terminal_status", "must be a closed cleanup status"
            )
        if status == "cleanup-complete" and residuals:
            _deny(
                "RESIDUALS",
                "residual_resource_ids",
                "must be empty for successful cleanup",
            )


@dataclass(frozen=True)
class ReaperObservation(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-smoke-reaper-observation"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "binding_id",
            "account_id",
            "region",
            "resource_class",
            "resource_id",
            "exact_ownership",
            "expired",
            "ambiguous",
            "decision",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "binding_id", ImmutableSmokeBinding.identity_kind)
        _exact(value, "account_id", TARGET_ACCOUNT_ID)
        _exact(value, "region", TARGET_REGION)
        resource_class = _string(value, "resource_class")
        if resource_class not in _RESOURCE_CLASSES:
            _deny(
                "RESOURCE-CLASS", "resource_class", "must be one exact ephemeral class"
            )
        _string(value, "resource_id")
        for field in ("exact_ownership", "expired", "ambiguous"):
            if not isinstance(value.get(field), bool):
                _deny("FIELD-TYPE", field, "must be a boolean")
        decision = _string(value, "decision")
        expected = (
            "select"
            if value["exact_ownership"] and value["expired"] and not value["ambiguous"]
            else ("deny-ambiguous" if value["ambiguous"] else "skip")
        )
        if decision != expected:
            _deny(
                "REAPER-DECISION",
                "decision",
                "does not match exact ownership and expiry",
            )


@dataclass(frozen=True)
class AbsenceReceipt(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-smoke-absence-receipt"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {"binding_id", "cleanup_id", "queried_classes", "counts", "terminal_status"}
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "binding_id", ImmutableSmokeBinding.identity_kind)
        _identity(value, "cleanup_id", CleanupOutcome.identity_kind)
        queried = _sequence(value, "queried_classes")
        if tuple(queried) != _RESOURCE_CLASSES:
            _deny(
                "ABSENCE-CLASSES",
                "queried_classes",
                "must equal the five ordered resource classes",
            )
        counts = _mapping(value, "counts")
        _closed_fields(counts, frozenset(_RESOURCE_CLASSES), prefix="counts.")
        for resource_class in _RESOURCE_CLASSES:
            _integer(counts, resource_class, 0, 2**31 - 1, prefix="counts.")
        status = _string(value, "terminal_status")
        all_zero = all(counts[item] == 0 for item in _RESOURCE_CLASSES)
        if (status == "zero-resources") != all_zero:
            _deny(
                "ABSENCE-STATUS",
                "terminal_status",
                "must reflect all five observed counts",
            )
        if status not in {"zero-resources", "residual-resources", "observation-failed"}:
            _deny(
                "ABSENCE-STATUS", "terminal_status", "must be a closed absence status"
            )


@dataclass(frozen=True)
class ProtectedActionDecision(_PublicEC2SmokeRecord):
    record_kind: ClassVar[str] = "public-smoke-protected-action-decision"
    identity_kind: ClassVar[str] = record_kind
    fields: ClassVar[frozenset[str]] = frozenset(
        {
            "binding_id",
            "action",
            "policy_id",
            "review_id",
            "approval_id",
            "admitted",
            "fallback_allowed",
        }
    )

    @classmethod
    def _validate_fields(cls, value: Mapping[str, Any]) -> None:
        _identity(value, "binding_id", ImmutableSmokeBinding.identity_kind)
        action = _string(value, "action")
        if action not in _PROTECTED_ACTIONS:
            _deny(
                "PROTECTED-ACTION", "action", "must be one separately authorized action"
            )
        for field in ("policy_id", "review_id", "approval_id"):
            candidate = value.get(field)
            if candidate is not None:
                _string(value, field)
        _exact(value, "admitted", False)
        _exact(value, "fallback_allowed", False)


__all__ = [
    "MANAGEMENT_ACCOUNT_ID",
    "SCHEMA_VERSION",
    "TARGET_ACCOUNT_ID",
    "TARGET_REGION",
    "AbsenceReceipt",
    "CleanupOutcome",
    "CoordinatorCIDRBinding",
    "CoordinatorIdentityBinding",
    "DefaultNetworkObservation",
    "ImmutableSmokeBinding",
    "ProtectedActionDecision",
    "PublicEC2SmokeContractError",
    "PublicIPSmokeProposal",
    "ReaperObservation",
    "RunOwnedResourceSet",
]
