"""Offline-only contracts for an inactive Harbor EC2 activation proposal.

This module owns non-canonical, runner-specific validation records only. It can
parse and compare local JSON-compatible values, but it cannot discover
credentials, contact a network, construct Harbor, reserve an attempt, invoke a
model or agent, execute a benchmark, mutate infrastructure, or authorize paid
activity.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any, ClassVar, Literal, Self

_SEMVER_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_KIND_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_DECIMAL_RE = re.compile(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?")
_TIMESTAMP_RE = re.compile(
    r"[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z"
)
_DIAGNOSTIC_RE = re.compile(r"[A-Z0-9]+(?:-[A-Z0-9]+)*")
_PATH_RE = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*")
_SHA256_RE = re.compile(r"sha256:[0-9a-f]{64}")
_REVISION_RE = re.compile(r"[0-9a-f]{40}")
_ACCOUNT_RE = re.compile(r"[0-9]{12}")
_AWS_RESOURCE_RE = re.compile(r"(?:vpc|subnet|sg|ami)-[0-9a-f]{8,17}")
_IDENTITY_RE = re.compile(r"ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}")
_RESOURCE_CLASSES = (
    "instances",
    "volumes",
    "network_interfaces",
    "key_pairs",
    "security_groups",
)
_EXACT_SELECTION = {
    "task": "medium-001-deterministic-dag-scheduler",
    "model": "gpt-5.6-luna",
    "reasoning_effort": "max",
    "auth_mode": "chatgpt-oauth",
    "runner": "harbor.amazon_ec2:0.22.0",
}
_EXACT_ATTEMPT_POLICY = {
    "primary_attempts": 1,
    "maximum_concurrency": 1,
    "retry": False,
    "replacement": False,
    "substitution": False,
    "refund_reentry": False,
    "fallback": False,
}


class ActivationContractError(ValueError):
    """Raised when an activation record is not closed and canonical."""


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ActivationContractError("activation object keys must be strings")
            frozen[key] = _freeze(item)
        return MappingProxyType(frozen)
    if isinstance(value, list | tuple):
        return tuple(_freeze(item) for item in value)
    if value is None or isinstance(value, bool | int | str):
        return value
    raise ActivationContractError(
        f"activation values must use exact JSON types, got {type(value).__name__}"
    )


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def canonical_activation_bytes(record: Mapping[str, Any]) -> bytes:
    """Return stable UTF-8 JSON excluding only the declared top-level identity."""

    if not isinstance(record, Mapping):
        raise ActivationContractError("activation record must be an object")
    try:
        payload = _thaw(
            _freeze({key: value for key, value in record.items() if key != "id"})
        )
        return json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, ActivationContractError):
            raise
        raise ActivationContractError(
            "activation record is not canonical JSON"
        ) from exc


def activation_authority_signing_bytes(record: Mapping[str, Any]) -> bytes:
    """Return the exact unsigned authority envelope bytes for Ed25519."""

    return canonical_activation_bytes(
        {key: value for key, value in record.items() if key not in {"id", "signature"}}
    )


def make_activation_identity(kind: str, record: Mapping[str, Any]) -> str:
    """Create a content identity whose digest is separated by record domain."""

    if not isinstance(kind, str) or not _KIND_RE.fullmatch(kind):
        raise ActivationContractError("activation identity kind is invalid")
    digest = hashlib.sha256(
        b"factoryflowbench-activation-v1\x00"
        + kind.encode("ascii")
        + b"\x00"
        + canonical_activation_bytes(record)
    ).hexdigest()
    return f"ffb:{kind}:sha256:{digest}"


def normalize_utc_timestamp(value: str) -> datetime:
    """Parse the sole accepted second-precision normalized UTC representation."""

    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise ActivationContractError("timestamp must be normalized UTC seconds")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ActivationContractError("timestamp must be a valid UTC instant") from exc
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ActivationContractError("timestamp must be normalized UTC seconds")
    return parsed


def parse_exact_decimal(value: str) -> Decimal:
    """Parse canonical finite non-negative decimal text without numeric coercion."""

    if not isinstance(value, str) or not _DECIMAL_RE.fullmatch(value):
        raise ActivationContractError("decimal must use canonical non-negative text")
    try:
        parsed = Decimal(value)
    except InvalidOperation as exc:  # pragma: no cover - regex rejects malformed text
        raise ActivationContractError("decimal is invalid") from exc
    if not parsed.is_finite():
        raise ActivationContractError("decimal must be finite")
    return parsed


def _mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ActivationContractError(f"{path} must be an object")
    return value


def _closed(value: Any, fields: set[str], path: str) -> Mapping[str, Any]:
    result = _mapping(value, path)
    if set(result) != fields:
        raise ActivationContractError(f"{path} must be closed")
    return result


def _matches(value: Any, pattern: re.Pattern[str], path: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ActivationContractError(f"{path} is invalid")
    return value


@dataclass(frozen=True, slots=True)
class _ActivationRecord:
    """Frozen closed object with exact fields and a content-derived identity."""

    _value: Mapping[str, Any]

    record_kind: ClassVar[str]
    allowed_fields: ClassVar[frozenset[str]]

    def __post_init__(self) -> None:
        if not isinstance(self._value, Mapping):
            raise ActivationContractError("activation record must be an object")
        value = _thaw(_freeze(self._value))
        fields = set(value)
        missing = self.allowed_fields - fields
        unknown = fields - self.allowed_fields
        if missing:
            raise ActivationContractError(f"missing required field: {min(missing)}")
        if unknown:
            raise ActivationContractError(f"unknown field: {min(unknown)}")
        if value["record_kind"] != self.record_kind:
            raise ActivationContractError("record_kind does not match contract")
        version = value["schema_version"]
        if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
            raise ActivationContractError("schema_version must be semantic")
        observed = value["id"]
        expected = make_activation_identity(self.record_kind, value)
        if observed != expected:
            raise ActivationContractError("identity mismatch for activation record")
        self._validate(value)
        object.__setattr__(self, "_value", _freeze(value))

    @classmethod
    def _validate(cls, value: Mapping[str, Any]) -> None:
        """Validate shared semantic constraints before later phase-specific checks."""

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Self:
        if not isinstance(value, Mapping):
            raise ActivationContractError("activation record must be an object")
        return cls(_freeze(value))

    @property
    def identity(self) -> str:
        value = self._value["id"]
        assert isinstance(value, str)
        return value

    @property
    def schema_version(self) -> str:
        value = self._value["schema_version"]
        assert isinstance(value, str)
        return value

    def to_dict(self) -> dict[str, Any]:
        return _thaw(self._value)

    def canonical_bytes(self) -> bytes:
        return canonical_activation_bytes(self.to_dict())


_COMMON = frozenset({"id", "record_kind", "schema_version"})


@dataclass(frozen=True, slots=True)
class ProposedSafetyPolicyCell(_ActivationRecord):
    record_kind: ClassVar[str] = "harbor-ec2-activation-policy"
    allowed_fields: ClassVar[frozenset[str]] = _COMMON | {
        "lifecycle_state",
        "selection",
        "attempt_policy",
    }

    @classmethod
    def _validate(cls, value: Mapping[str, Any]) -> None:
        if value["schema_version"] != "1.0.0":
            raise ActivationContractError(
                "legacy proposal schema version must be exact"
            )
        if value["lifecycle_state"] != "inactive_proposal":
            raise ActivationContractError("proposal lifecycle must remain inactive")
        selection = _mapping(value["selection"], "selection")
        if dict(selection) != _EXACT_SELECTION:
            raise ActivationContractError("proposal selection must be the exact cell")
        attempt_policy = _mapping(value["attempt_policy"], "attempt_policy")
        if dict(attempt_policy) != _EXACT_ATTEMPT_POLICY:
            raise ActivationContractError("proposal attempt policy must be exact")


def _practical_policy_body() -> dict[str, Any]:
    """Exact inactive successor, not a template for constructing executable cells."""

    return {
        "record_kind": "harbor-ec2-activation-policy",
        "schema_version": "2.0.0",
        "policy_id": "private-pilot-v1",
        "authorization_version": "singular-oauth-ec2-0001",
        "lifecycle_state": "inactive_proposal",
        "executable_cells": [],
        "selection": {
            "task": None,
            "model": "gpt-5.6-luna",
            "reasoning_effort": None,
            "auth_mode": "chatgpt-oauth",
            "runner": None,
            "account": None,
            "region": None,
        },
        "eligibility": {
            "permitted_task_candidates": [
                "simple-001-diagnostic-bag",
                "simple-002-canonical-header-map",
            ],
            "accepted_fixture_required": True,
            "independent_revision_bound_evidence_required": True,
            "candidate_selection_is_acceptance": False,
            "repository_runtime_authority": False,
        },
        "attempt_policy": {
            **_EXACT_ATTEMPT_POLICY,
            "tasks": 1,
            "instances": 1,
            "batches": False,
        },
        "subscription": {
            "oauth_allocation_status": "unavailable",
            "remaining_allocation": None,
            "quota_fraction_cap": None,
            "consumption": "unknown",
            "subscription_exhaustion_risk": True,
            "shared_account_availability_risk": True,
            "api_equivalent_is_subscription_debit": False,
        },
        "limits": {
            "provider_requests": 10,
            "total_provider_accounted_tokens": 100_000,
            "output_plus_reasoning_tokens": 20_000,
            "api_equivalent_usd": "5.00",
            "local_workload_seconds": 900,
            "deadline_action": "stop_dispatch_and_initiate_owned_cleanup",
            "immediate_remote_cancellation_guaranteed": False,
        },
        "dispatch": {
            "boundary": "sole_credential_owning_broker",
            "count_provider_preflight": True,
            "hidden_requests_or_reconnect_bypass": False,
            "request_counter": "crash_safe_irreversible_consume_once_before_dispatch",
            "reservation": "atomic_durable_conservative_maximum_before_every_dispatch",
            "required_maxima": [
                "input",
                "output",
                "reasoning",
                "context_tool_overhead",
            ],
            "exact_route_model_units_and_prices_required": True,
            "unsupported_maximum_or_price": "deny_dispatch",
            "usage_reconciliation": "after_dispatch_not_overshoot_prevention",
            "missing_invalid_or_excess_usage": "retain_unknowns_and_full_reservation_stop_attempt",
            "reservation_refund": False,
            "accounting_failure_may_block_cleanup": False,
        },
        "infrastructure": {
            "estimated_guardrail_usd": "1.00",
            "hard_charge_cap": False,
            "required_estimate_bindings": [
                "region",
                "instance_type",
                "storage",
                "network",
                "price_timestamp",
                "billing_rounding",
                "cleanup_headroom",
            ],
            "cleanup_overrun_risk": True,
            "threshold_action": "stop_workload_continue_owned_cleanup",
            "abandon_resources_at_threshold": False,
        },
        "approval": {
            "human_approvals": 1,
            "scope": ["launch", "run", "terminate", "verify_absence"],
            "exact_post_binding_approval_required": True,
            "accept_unknown_subscription_consumption": True,
            "accept_infrastructure_overrun_risk": True,
            "unchanged_owned_cleanup_requires_reapproval": False,
            "drift_action": "deny_new_workload_preserve_owned_cleanup_authority",
            "independent_trust_signatures_remain_required": True,
            "discovery_requires_separate_exact_authority": True,
        },
        "binding_order": {
            "readiness": [
                "reviewed_policy",
                "unsigned_request",
                "fixture_acceptance",
                "capability_evidence",
                "environment_evidence",
                "trust_evidence",
            ],
            "approval": ["readiness"],
            "admission": ["readiness", "approval"],
            "effect_checks": ["admission"],
        },
        "compatibility": {
            "legacy_signed_credit_semantics": "unchanged",
            "legacy_identities_and_debits": "retain_without_refund_or_reinterpretation",
            "new_attempt_and_request_identities_required": True,
            "cross_version_reuse_or_downgrade": False,
            "retained_stricter_limits": [
                "profile",
                "study",
                "agent_steps",
                "per_request_output",
                "network",
                "storage",
                "resource_lifetime",
                "isolation",
                "artifacts",
                "cleanup",
            ],
            "replaced_successor_dimensions": [
                "signed_subscription_allocation_and_debit",
                "request_token_api_equivalent_bounds",
                "local_workload_deadline",
                "infrastructure_estimate",
                "human_approval_order",
            ],
            "automatic_supersession_or_activation": False,
        },
    }


@dataclass(frozen=True, slots=True)
class PracticalOAuthPolicy(_ActivationRecord):
    """Versioned policy meaning only. Missing activation inputs cannot be filled here."""

    record_kind: ClassVar[str] = "harbor-ec2-activation-policy"
    allowed_fields: ClassVar[frozenset[str]] = frozenset(_practical_policy_body()) | {
        "id"
    }

    @classmethod
    def _validate(cls, value: Mapping[str, Any]) -> None:
        # Canonical comparison distinguishes JSON booleans from integer limits.
        if canonical_activation_bytes(value) != canonical_activation_bytes(
            _practical_policy_body()
        ):
            raise ActivationContractError(
                "practical successor policy must be exact and inactive"
            )


def practical_oauth_policy() -> PracticalOAuthPolicy:
    """Return the sole inactive successor contract without granting any authority."""

    body = _practical_policy_body()
    body["id"] = make_activation_identity("harbor-ec2-activation-policy", body)
    return PracticalOAuthPolicy.from_dict(body)


def select_activation_policy(
    records: Sequence[Mapping[str, Any]], *, schema_version: str
) -> ProposedSafetyPolicyCell | PracticalOAuthPolicy:
    """Select exactly one explicit version, never fallback or reinterpret history."""

    if len(records) != 1:
        raise ActivationContractError("exactly one policy record is required")
    value = records[0]
    if not isinstance(value, Mapping) or value.get("schema_version") != schema_version:
        raise ActivationContractError("policy version binding mismatch")
    if schema_version == "1.0.0":
        return ProposedSafetyPolicyCell.from_dict(value)
    if schema_version == "2.0.0":
        return PracticalOAuthPolicy.from_dict(value)
    raise ActivationContractError("unsupported activation policy version")


@dataclass(frozen=True, slots=True)
class ImmutableBindingManifest(_ActivationRecord):
    record_kind: ClassVar[str] = "harbor-ec2-activation-manifest"
    allowed_fields: ClassVar[frozenset[str]] = _COMMON | {
        "proposal_id",
        "closed_at",
        "repository_binding",
        "aws_authority_and_network",
        "compute_storage_and_ownership",
        "budget_set_id",
        "allocation_and_replay",
        "lease_reaper_and_evidence",
    }

    @classmethod
    def _validate(cls, value: Mapping[str, Any]) -> None:
        normalize_utc_timestamp(value["closed_at"])
        _matches(value["proposal_id"], _IDENTITY_RE, "proposal_id")
        _matches(value["budget_set_id"], _IDENTITY_RE, "budget_set_id")
        repository = _closed(
            value["repository_binding"],
            {"revision", "review_receipt_id"},
            "repository_binding",
        )
        _matches(repository["revision"], _REVISION_RE, "repository_binding.revision")
        _matches(
            repository["review_receipt_id"],
            _SHA256_RE,
            "repository_binding.review_receipt_id",
        )
        aws = _closed(
            value["aws_authority_and_network"],
            {
                "account_id",
                "region",
                "principal_arn",
                "vpc_id",
                "subnet_id",
                "security_group_id",
                "coordinator_cidr",
            },
            "aws_authority_and_network",
        )
        account = _matches(aws["account_id"], _ACCOUNT_RE, "aws.account_id")
        if account == "000000000000" or aws["region"] != "us-east-1":
            raise ActivationContractError("AWS account and region must be concrete")
        principal = aws["principal_arn"]
        if not isinstance(principal, str) or not principal.startswith(
            f"arn:aws:sts::{account}:assumed-role/AWSReservedSSO_"
        ):
            raise ActivationContractError(
                "AWS principal must be an AWSReservedSSO assumed role"
            )
        for field in ("vpc_id", "subnet_id", "security_group_id"):
            _matches(aws[field], _AWS_RESOURCE_RE, f"aws.{field}")
        try:
            coordinator = ipaddress.ip_network(aws["coordinator_cidr"], strict=True)
        except (TypeError, ValueError) as exc:
            raise ActivationContractError("coordinator CIDR is invalid") from exc
        if coordinator.version != 4 or coordinator.prefixlen != 32:
            raise ActivationContractError("coordinator CIDR must be one IPv4 /32")
        compute = _closed(
            value["compute_storage_and_ownership"],
            {
                "ami_id",
                "ami_digest",
                "instance_type",
                "architecture",
                "root_volume_gib",
                "ownership_tags",
            },
            "compute_storage_and_ownership",
        )
        _matches(compute["ami_id"], _AWS_RESOURCE_RE, "compute.ami_id")
        _matches(compute["ami_digest"], _SHA256_RE, "compute.ami_digest")
        if (
            compute["instance_type"] != "t3.medium"
            or compute["architecture"] != "x86_64"
            or compute["root_volume_gib"] != 16
            or compute["ownership_tags"]
            != {"owner": "factoryflowbench", "cleanup": "terminate"}
        ):
            raise ActivationContractError("compute and ownership binding is invalid")
        allocation = _closed(
            value["allocation_and_replay"],
            {
                "oauth_allocation_receipt_id",
                "ledger_id",
                "replay_id",
                "attempt_id",
                "consumed",
                "refund_reentry",
            },
            "allocation_and_replay",
        )
        for field in (
            "oauth_allocation_receipt_id",
            "ledger_id",
            "replay_id",
            "attempt_id",
        ):
            _matches(allocation[field], _IDENTITY_RE, f"allocation.{field}")
        if (
            allocation["consumed"] is not False
            or allocation["refund_reentry"] is not False
        ):
            raise ActivationContractError(
                "allocation must be unused and non-refundable"
            )
        lease = _closed(
            value["lease_reaper_and_evidence"],
            {
                "lease_seconds",
                "reaper_id",
                "cleanup_action",
                "terminal_artifact_id",
                "absence_receipt_id",
                "resource_classes",
            },
            "lease_reaper_and_evidence",
        )
        if lease["lease_seconds"] != 3600 or lease["cleanup_action"] != "terminate":
            raise ActivationContractError("lease and cleanup action must be exact")
        for field in ("reaper_id", "terminal_artifact_id", "absence_receipt_id"):
            _matches(lease[field], _IDENTITY_RE, f"lease.{field}")
        if tuple(lease["resource_classes"]) != _RESOURCE_CLASSES:
            raise ActivationContractError("cleanup resource classes must be complete")


@dataclass(frozen=True, slots=True)
class IndependentBudgetSet(_ActivationRecord):
    record_kind: ClassVar[str] = "harbor-ec2-activation-budget-set"
    allowed_fields: ClassVar[frozenset[str]] = _COMMON | {
        "model_budget",
        "infrastructure_budget",
        "exhaustion_behavior",
    }

    @classmethod
    def _validate(cls, value: Mapping[str, Any]) -> None:
        expected = {
            "model_budget": (Decimal("20.00"), "api-equivalent-usd"),
            "infrastructure_budget": (Decimal("2.00"), "usd"),
        }
        for field, (amount, unit) in expected.items():
            budget = _mapping(value[field], field)
            if set(budget) != {"amount", "unit"}:
                raise ActivationContractError(
                    f"{field} must be a closed amount-unit object"
                )
            if (
                parse_exact_decimal(budget["amount"]) != amount
                or budget["unit"] != unit
            ):
                raise ActivationContractError(f"{field} must match the exact ceiling")
        if value["exhaustion_behavior"] != (
            "deny-next-action-and-terminate-if-resources-exist"
        ):
            raise ActivationContractError("budget exhaustion behavior must fail closed")


@dataclass(frozen=True, slots=True)
class AuthorityEnvelope(_ActivationRecord):
    record_kind: ClassVar[str] = "harbor-ec2-activation-authority"
    allowed_fields: ClassVar[frozenset[str]] = _COMMON | {
        "manifest_id",
        "issuer_id",
        "algorithm",
        "verification_key_id",
        "not_before",
        "expires_at",
        "revocation",
        "nonce",
        "signature",
    }

    @classmethod
    def _validate(cls, value: Mapping[str, Any]) -> None:
        if value["algorithm"] != "Ed25519":
            raise ActivationContractError("authority algorithm must be Ed25519")
        not_before = normalize_utc_timestamp(value["not_before"])
        expires_at = normalize_utc_timestamp(value["expires_at"])
        if not_before >= expires_at:
            raise ActivationContractError("authority validity interval is invalid")
        revocation = _closed(
            value["revocation"], {"snapshot_id", "status"}, "revocation"
        )
        _matches(revocation["snapshot_id"], _SHA256_RE, "revocation.snapshot_id")
        if revocation["status"] != "not-revoked":
            raise ActivationContractError("authority must not be revoked")
        for field in ("issuer_id", "verification_key_id", "nonce", "signature"):
            if not isinstance(value[field], str) or not value[field]:
                raise ActivationContractError(f"authority {field} is required")


@dataclass(frozen=True, slots=True)
class PostBindingUserApproval(_ActivationRecord):
    record_kind: ClassVar[str] = "harbor-ec2-activation-approval"
    allowed_fields: ClassVar[frozenset[str]] = _COMMON | {
        "proposal_id",
        "manifest_id",
        "authority_nonce",
        "approver_id",
        "created_at",
        "expires_at",
        "scope",
        "single_use",
        "revoked",
    }

    @classmethod
    def _validate(cls, value: Mapping[str, Any]) -> None:
        created_at = normalize_utc_timestamp(value["created_at"])
        expires_at = normalize_utc_timestamp(value["expires_at"])
        if created_at >= expires_at:
            raise ActivationContractError("approval validity interval is invalid")
        if value["single_use"] is not True or value["revoked"] is not False:
            raise ActivationContractError(
                "approval must be explicit, live, and single-use"
            )
        if not isinstance(value["approver_id"], str) or not value["approver_id"]:
            raise ActivationContractError("approval approver is required")
        _mapping(value["scope"], "scope")


@dataclass(frozen=True, slots=True)
class CleanupEvidence(_ActivationRecord):
    record_kind: ClassVar[str] = "harbor-ec2-activation-cleanup"
    allowed_fields: ClassVar[frozenset[str]] = _COMMON | {
        "manifest_id",
        "terminal_artifact_id",
        "absence_receipt_id",
        "resource_scope",
        "cleanup_action",
        "remaining_resource_counts",
    }

    @classmethod
    def _validate(cls, value: Mapping[str, Any]) -> None:
        if value["cleanup_action"] != "terminate":
            raise ActivationContractError("cleanup action must be terminate")
        _matches(value["manifest_id"], _IDENTITY_RE, "manifest_id")
        _matches(value["terminal_artifact_id"], _IDENTITY_RE, "terminal_artifact_id")
        _matches(value["absence_receipt_id"], _IDENTITY_RE, "absence_receipt_id")
        if tuple(value["resource_scope"]) != _RESOURCE_CLASSES:
            raise ActivationContractError("cleanup resource scope must be complete")
        counts = _closed(
            value["remaining_resource_counts"],
            set(_RESOURCE_CLASSES),
            "remaining_resource_counts",
        )
        if any(type(item) is not int or item != 0 for item in counts.values()):
            raise ActivationContractError("cleanup must prove zero owned resources")


@dataclass(frozen=True, order=True, slots=True)
class ActivationDiagnostic:
    """Stable non-secret diagnostic for activation-package validation."""

    code: str
    path: str
    message: str = "activation package validation denied"

    def __post_init__(self) -> None:
        if not _DIAGNOSTIC_RE.fullmatch(self.code):
            raise ActivationContractError("diagnostic code is invalid")
        if not _PATH_RE.fullmatch(self.path):
            raise ActivationContractError("diagnostic path is invalid")
        if self.message != "activation package validation denied":
            raise ActivationContractError("diagnostic message must remain redacted")

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


@dataclass(frozen=True, slots=True)
class ActivationOfflineViews:
    """Injected local-only state reserved for later trust and replay checks."""

    clock: object | None = None
    trust: object | None = None
    revocation: object | None = None
    replay: object | None = None


@dataclass(frozen=True, slots=True)
class ActivationDecision:
    """A validation result that can report readiness but can never authorize."""

    proposal_state: Literal["inactive_proposal", "denied"]
    structural_state: Literal["eligible-for-later-approval", "denied"]
    approval_condition: Literal["not-evaluated", "absent", "satisfied", "denied"]
    authorization_state: Literal["denied"] = "denied"
    authorized: Literal[False] = False
    diagnostics: tuple[ActivationDiagnostic, ...] = ()

    def __post_init__(self) -> None:
        if self.authorization_state != "denied" or self.authorized is not False:
            raise ActivationContractError("inactive proposal cannot authorize activity")
        if self.diagnostics != tuple(sorted(self.diagnostics)):
            raise ActivationContractError("diagnostics must use stable sorted order")

    @classmethod
    def denied(cls, code: str, path: str) -> Self:
        return cls(
            proposal_state="denied",
            structural_state="denied",
            approval_condition="not-evaluated",
            diagnostics=(ActivationDiagnostic(code=code, path=path),),
        )

    @classmethod
    def structurally_eligible(cls, *, approval_present: bool = False) -> Self:
        return cls(
            proposal_state="inactive_proposal",
            structural_state="eligible-for-later-approval",
            approval_condition="satisfied" if approval_present else "absent",
        )

    @classmethod
    def approval_denied(cls, code: str, path: str) -> Self:
        return cls(
            proposal_state="inactive_proposal",
            structural_state="eligible-for-later-approval",
            approval_condition="denied",
            diagnostics=(ActivationDiagnostic(code=code, path=path),),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_state": self.proposal_state,
            "structural_state": self.structural_state,
            "approval_condition": self.approval_condition,
            "authorization_state": self.authorization_state,
            "authorized": self.authorized,
            "diagnostics": [item.to_dict() for item in self.diagnostics],
        }
