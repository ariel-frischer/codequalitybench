"""Fail-closed validation for signed provider allocation evidence.

The guard validates serialized synthetic or externally supplied evidence only. It has
no account-inspection, credential, cloud, broker, provider, model, benchmark,
network, attempt-reservation, or paid-service capability. A passing decision is
explicitly non-authorizing and is only eligible for later independent checks.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from codequalitybench.identity import canonical_bytes, make_credit_identity
from codequalitybench.pilot.credit_contracts import AllocationReceipt

PROTECTED_CREDIT_BOUNDARIES = (
    "aws_inspection",
    "aws_allocation",
    "credential_discovery",
    "oauth_access",
    "broker_dispatch",
    "provider_preflight",
    "provider_call",
    "model_invocation",
    "coding_agent_invocation",
    "container_start",
    "benchmark_start",
    "network_egress",
    "live_attempt_reservation",
    "paid_activity",
    "branch_push",
    "main_modification",
)

_ACCOUNT_FINGERPRINT_RE = re.compile(r"^[A-Za-z0-9._~-]{16,128}$")
_SECRET_SHAPED_ACCOUNT_RE = re.compile(
    r"(?:@|authorization|bearer|cookie|oauth|token|secret|password|sk[-_])",
    re.IGNORECASE,
)
MAX_CREDIT_INTEGER = 2**63 - 1


@dataclass(frozen=True, slots=True)
class AllocationSignerTrust:
    """Pinned public trust input supplied outside the receipt."""

    signer_id: str
    public_key: str
    revocation_snapshot_id: str
    revoked: bool = False

    def key_bytes(self) -> bytes:
        if not self.signer_id.strip():
            raise ValueError("trusted signer identity is required")
        try:
            if "=" in self.public_key:
                raise ValueError("public key must be unpadded base64url")
            decoded = base64.urlsafe_b64decode(
                self.public_key + "=" * (-len(self.public_key) % 4)
            )
        except (ValueError, binascii.Error) as exc:
            raise ValueError("trusted public key is invalid") from exc
        if len(decoded) != 32:
            raise ValueError("trusted public key must contain 32 bytes")
        return decoded


@dataclass(frozen=True, slots=True)
class AllocationReceiptExpectation:
    """Exact immutable scope against which one receipt is evaluated."""

    account_fingerprint: str
    source_evidence_id: str
    bound_identities: Mapping[str, str]
    allocation_unit: str = "provider-credit-unit"
    plan: str = "ChatGPT 20x"
    route: str = "chatgpt-oauth"
    known_non_official_source_evidence_ids: frozenset[str] = frozenset()
    maximum_observation_age: timedelta = timedelta(hours=24)
    maximum_validity: timedelta = timedelta(hours=24)

    def __post_init__(self) -> None:
        if self.maximum_observation_age <= timedelta(0):
            raise ValueError("maximum observation age must be positive")
        if self.maximum_validity <= timedelta(0):
            raise ValueError("maximum validity must be positive")
        object.__setattr__(
            self,
            "bound_identities",
            MappingProxyType(dict(self.bound_identities)),
        )


@dataclass(frozen=True, slots=True)
class AllocationReceiptDecision:
    """Stable, secret-free result from allocation evidence validation."""

    allowed_for_further_checks: bool
    non_authorizing: bool
    code: str
    message: str
    receipt_identity: str | None
    blocked_boundaries: tuple[str, ...]

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "allowed_for_further_checks": self.allowed_for_further_checks,
                "blocked_boundaries": list(self.blocked_boundaries),
                "code": self.code,
                "message": self.message,
                "non_authorizing": self.non_authorizing,
                "receipt_identity": self.receipt_identity,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


@dataclass(frozen=True, slots=True)
class IndependentLimit:
    """One preserved finite limit evaluated without cross-dimension borrowing."""

    name: str
    unit: str
    used: int
    requested: int
    maximum: int

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("independent limit name is required")
        if not isinstance(self.unit, str) or not self.unit.strip():
            raise ValueError("independent limit canonical unit is required")
        _checked_non_negative_integer(self.used, f"{self.name} used")
        _checked_non_negative_integer(self.requested, f"{self.name} requested")
        _checked_non_negative_integer(self.maximum, f"{self.name} maximum")

    @property
    def exhausted_by_request(self) -> bool:
        """Return whether the request exceeds this limit without overflowing."""

        return self.used > self.maximum or self.requested > self.maximum - self.used


@dataclass(frozen=True, slots=True)
class RestrictiveLimitDecision:
    """Stable non-authorizing result of composing additive hard limits."""

    allowed_for_further_checks: bool
    non_authorizing: bool
    code: str
    message: str
    exhausted_limit: str | None
    credit_ceiling: int | None
    blocked_boundaries: tuple[str, ...]

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "allowed_for_further_checks": self.allowed_for_further_checks,
                "blocked_boundaries": list(self.blocked_boundaries),
                "code": self.code,
                "credit_ceiling": self.credit_ceiling,
                "exhausted_limit": self.exhausted_limit,
                "message": self.message,
                "non_authorizing": self.non_authorizing,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


def _checked_non_negative_integer(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field} must be an exact integer")
    if value < 0:
        raise ValueError(f"{field} must be non-negative")
    if value > MAX_CREDIT_INTEGER:
        raise ValueError(f"{field} exceeds the closed arithmetic range")
    return value


def derive_exact_credit_ceiling(
    *,
    allocation: int,
    allocation_unit: str,
    declared_ceiling: int,
    ceiling_unit: str,
) -> int:
    """Validate and return an exact signed one-fifth aggregate ceiling."""

    checked_allocation = _checked_non_negative_integer(allocation, "allocation")
    checked_ceiling = _checked_non_negative_integer(
        declared_ceiling, "declared ceiling"
    )
    if not isinstance(allocation_unit, str) or not isinstance(ceiling_unit, str):
        raise TypeError("allocation and ceiling canonical units must be strings")
    if not allocation_unit.strip() or not ceiling_unit.strip():
        raise ValueError("a canonical unit is required")
    if allocation_unit != ceiling_unit:
        raise ValueError("allocation and ceiling must use the same canonical unit")
    if checked_allocation % 5:
        raise ValueError("allocation must be exactly divisible by five")
    if checked_ceiling != checked_allocation // 5:
        raise ValueError("declared ceiling must equal the exact one-fifth value")
    return checked_ceiling


def _limit_decision(
    *,
    allowed: bool,
    code: str,
    message: str,
    exhausted_limit: str | None,
    credit_ceiling: int | None,
) -> RestrictiveLimitDecision:
    return RestrictiveLimitDecision(
        allowed_for_further_checks=allowed,
        non_authorizing=True,
        code=code,
        message=message,
        exhausted_limit=exhausted_limit,
        credit_ceiling=credit_ceiling,
        blocked_boundaries=() if allowed else PROTECTED_CREDIT_BOUNDARIES,
    )


def assess_restrictive_limits(
    *,
    allocation: int,
    allocation_unit: str,
    declared_credit_ceiling: int,
    credit_ceiling_unit: str,
    reserved_credit: int,
    requested_credit: int,
    independent_limits: Sequence[IndependentLimit],
) -> RestrictiveLimitDecision:
    """Compose credit with existing hard limits without replacement or borrowing.

    Existing limits are evaluated in their declared order. Credit capacity never
    offsets an exhausted request, token, time, cost, attempt, infrastructure,
    cleanup, isolation, artifact, evidence, or other independent dimension.
    """

    try:
        ceiling = derive_exact_credit_ceiling(
            allocation=allocation,
            allocation_unit=allocation_unit,
            declared_ceiling=declared_credit_ceiling,
            ceiling_unit=credit_ceiling_unit,
        )
        reserved = _checked_non_negative_integer(reserved_credit, "reserved credit")
        requested = _checked_non_negative_integer(requested_credit, "requested credit")
    except (TypeError, ValueError):
        return _limit_decision(
            allowed=False,
            code="CREDIT-ARITHMETIC-INVALID",
            message="exact credit arithmetic or unit validation failed",
            exhausted_limit="credit.aggregate",
            credit_ceiling=None,
        )

    for limit in independent_limits:
        if limit.exhausted_by_request:
            return _limit_decision(
                allowed=False,
                code="CREDIT-INDEPENDENT-LIMIT-EXHAUSTED",
                message="an independent preserved limit is exhausted",
                exhausted_limit=limit.name,
                credit_ceiling=ceiling,
            )

    if reserved > ceiling or requested > ceiling - reserved:
        return _limit_decision(
            allowed=False,
            code="CREDIT-CEILING-EXHAUSTED",
            message="the exact aggregate credit ceiling is exhausted",
            exhausted_limit="credit.aggregate",
            credit_ceiling=ceiling,
        )

    return _limit_decision(
        allowed=True,
        code="CREDIT-LIMITS-ELIGIBLE",
        message="all independent limits permit later ledger checks",
        exhausted_limit=None,
        credit_ceiling=ceiling,
    )


def allocation_receipt_signing_bytes(receipt: Mapping[str, object]) -> bytes:
    """Return canonical bytes covered by the external Ed25519 signer.

    The content identity and signed envelope are excluded to avoid cyclic values.
    Every other receipt field is covered.
    """

    payload = {
        key: value for key, value in receipt.items() if key not in {"id", "signature"}
    }
    return canonical_bytes(payload)


def _deny(
    code: str, message: str, receipt: Mapping[str, object]
) -> AllocationReceiptDecision:
    identity = receipt.get("id")
    return AllocationReceiptDecision(
        allowed_for_further_checks=False,
        non_authorizing=True,
        code=code,
        message=message,
        receipt_identity=identity if isinstance(identity, str) else None,
        blocked_boundaries=PROTECTED_CREDIT_BOUNDARIES,
    )


def _parse_time(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z") or "." in value:
        raise ValueError(f"{field} must be UTC RFC 3339 whole seconds")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{field} is invalid") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must be timezone-aware")
    return parsed.astimezone(UTC)


def _mapping(value: object) -> Mapping[str, object] | None:
    return value if isinstance(value, Mapping) else None


def _signature_value(receipt: Mapping[str, object]) -> str | None:
    envelope = _mapping(receipt.get("signature"))
    if envelope is None or set(envelope) != {"algorithm", "value"}:
        return None
    if envelope.get("algorithm") != "Ed25519":
        return None
    value = envelope.get("value")
    return value if isinstance(value, str) and value else None


def _decode_signature(value: str) -> bytes:
    if "=" in value:
        raise ValueError("signed evidence must use unpadded base64url")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error) as exc:
        raise ValueError("signed evidence encoding is invalid") from exc
    if len(decoded) != 64:
        raise ValueError("signed evidence must contain 64 bytes")
    return decoded


def assess_allocation_receipt(
    receipt: Mapping[str, object],
    expectation: AllocationReceiptExpectation,
    trust: AllocationSignerTrust,
    *,
    now: datetime,
    consumed_nonces: Collection[str] = (),
) -> AllocationReceiptDecision:
    """Evaluate one allocation receipt without crossing a protected boundary."""

    if not isinstance(receipt, Mapping):
        return _deny("CREDIT-RECEIPT-MALFORMED", "receipt must be a closed object", {})
    if "available_allocation" not in receipt:
        return _deny(
            "CREDIT-ALLOCATION-MISSING",
            "official measurable allocation is unavailable",
            receipt,
        )
    if "signature" not in receipt:
        return _deny("CREDIT-SIGNATURE-MISSING", "signed evidence is required", receipt)
    if isinstance(receipt.get("signature"), list | tuple):
        return _deny(
            "CREDIT-SIGNATURE-COUNT",
            "exactly one signed evidence envelope is required",
            receipt,
        )

    account = receipt.get("account_fingerprint")
    if (
        not isinstance(account, str)
        or not _ACCOUNT_FINGERPRINT_RE.fullmatch(account)
        or _SECRET_SHAPED_ACCOUNT_RE.search(account)
    ):
        return _deny(
            "CREDIT-ACCOUNT-FINGERPRINT-SECRET",
            "account binding is malformed or secret-shaped",
            receipt,
        )
    if account != expectation.account_fingerprint:
        return _deny(
            "CREDIT-ACCOUNT-MISMATCH", "account binding does not match", receipt
        )

    plan_and_route = _mapping(receipt.get("plan_and_route"))
    if plan_and_route is None or plan_and_route.get("plan") != expectation.plan:
        return _deny(
            "CREDIT-PLAN-MISMATCH", "exact plan binding does not match", receipt
        )
    if plan_and_route.get("route") != expectation.route:
        return _deny(
            "CREDIT-ROUTE-MISMATCH", "exact route binding does not match", receipt
        )

    source_evidence_id = receipt.get("source_evidence_id")
    if source_evidence_id != expectation.source_evidence_id:
        code = (
            "CREDIT-ALLOCATION-NOT-OFFICIAL"
            if source_evidence_id in expectation.known_non_official_source_evidence_ids
            else "CREDIT-SOURCE-UNVERIFIABLE"
        )
        return _deny(
            code,
            "allocation source is not the pinned measurable source",
            receipt,
        )
    if receipt.get("allocation_unit") != expectation.allocation_unit:
        return _deny("CREDIT-UNIT-UNKNOWN", "allocation unit is not pinned", receipt)

    allocation = receipt.get("available_allocation")
    ceiling = receipt.get("aggregate_ceiling")
    if (
        isinstance(allocation, bool)
        or not isinstance(allocation, int)
        or allocation < 0
    ):
        return _deny(
            "CREDIT-ALLOCATION-TYPE",
            "allocation must be a non-negative exact integer",
            receipt,
        )
    if allocation > MAX_CREDIT_INTEGER:
        return _deny(
            "CREDIT-ALLOCATION-OVERFLOW",
            "allocation exceeds the closed arithmetic range",
            receipt,
        )
    if allocation % 5 != 0:
        return _deny(
            "CREDIT-CEILING-NONEXACT",
            "allocation has no exact one-fifth value",
            receipt,
        )
    if ceiling != allocation // 5:
        return _deny(
            "CREDIT-CEILING-ARITHMETIC",
            "aggregate ceiling is not the exact one-fifth value",
            receipt,
        )

    bindings = _mapping(receipt.get("bound_identities"))
    if bindings is None:
        return _deny(
            "CREDIT-SCOPE-BINDING-MISMATCH",
            "immutable scope bindings do not match",
            receipt,
        )
    binding_codes = {
        "safety_policy_id": "CREDIT-POLICY-MISMATCH",
        "authorization_version_id": "CREDIT-AUTHORIZATION-MISMATCH",
        "repository_revision_id": "CREDIT-REVISION-MISMATCH",
        "matrix_id": "CREDIT-MATRIX-MISMATCH",
    }
    for name, expected in expectation.bound_identities.items():
        if bindings.get(name) != expected:
            return _deny(
                binding_codes.get(name, "CREDIT-SCOPE-BINDING-MISMATCH"),
                "immutable scope bindings do not match",
                receipt,
            )
    if set(bindings) != set(expectation.bound_identities):
        return _deny(
            "CREDIT-SCOPE-BINDING-MISMATCH",
            "immutable scope bindings do not match",
            receipt,
        )

    if receipt.get("signer_id") != trust.signer_id:
        return _deny("CREDIT-SIGNER-UNTRUSTED", "signer is not trusted", receipt)
    if trust.revoked:
        return _deny("CREDIT-SIGNER-REVOKED", "signer trust is revoked", receipt)
    if receipt.get("revocation_snapshot_id") != trust.revocation_snapshot_id:
        return _deny(
            "CREDIT-REVOCATION-BINDING-MISMATCH",
            "revocation binding does not match pinned trust",
            receipt,
        )

    freshness = _mapping(receipt.get("freshness_policy"))
    if freshness != {
        "status": "fresh",
        "revocation_status": "not-revoked",
        "replay_protection": "nonce-bound-single-use",
    }:
        return _deny(
            "CREDIT-FRESHNESS-INVALID",
            "freshness or revocation declaration is invalid",
            receipt,
        )

    current = now.astimezone(UTC) if now.tzinfo is not None else None
    if current is None:
        return _deny(
            "CREDIT-VALIDATION-TIME-INVALID",
            "validation time must be timezone-aware",
            receipt,
        )
    try:
        issued_at = _parse_time(receipt.get("issued_at"), "issued_at")
        valid_from = _parse_time(receipt.get("valid_from"), "valid_from")
        expires_at = _parse_time(receipt.get("expires_at"), "expires_at")
        observed_at = _parse_time(receipt.get("observed_at"), "observed_at")
    except ValueError:
        return _deny(
            "CREDIT-TIME-BINDING-INVALID", "time binding is malformed", receipt
        )
    if current < valid_from:
        return _deny("CREDIT-RECEIPT-EARLY", "receipt is not yet valid", receipt)
    if current >= expires_at:
        return _deny("CREDIT-RECEIPT-EXPIRED", "receipt has expired", receipt)
    if (
        expires_at <= valid_from
        or expires_at - valid_from > expectation.maximum_validity
    ):
        return _deny(
            "CREDIT-VALIDITY-WINDOW-INVALID", "validity window is invalid", receipt
        )
    if issued_at > current or issued_at > valid_from:
        return _deny(
            "CREDIT-ISSUANCE-TIME-INVALID", "issuance time is invalid", receipt
        )
    if (
        observed_at > current
        or current - observed_at > expectation.maximum_observation_age
    ):
        return _deny(
            "CREDIT-RECEIPT-STALE", "allocation observation is not fresh", receipt
        )

    nonce = receipt.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        return _deny("CREDIT-NONCE-MISSING", "single-use nonce is required", receipt)
    if nonce in consumed_nonces:
        return _deny("CREDIT-RECEIPT-REPLAY", "receipt replay is prohibited", receipt)

    expected_identity = make_credit_identity("credit-allocation-receipt", receipt)
    if receipt.get("id") != expected_identity:
        return _deny(
            "CREDIT-RECEIPT-IDENTITY-MISMATCH",
            "receipt content identity does not match",
            receipt,
        )

    signature_value = _signature_value(receipt)
    if signature_value is None:
        return _deny(
            "CREDIT-SIGNATURE-MALFORMED", "signed evidence envelope is invalid", receipt
        )
    try:
        Ed25519PublicKey.from_public_bytes(trust.key_bytes()).verify(
            _decode_signature(signature_value),
            allocation_receipt_signing_bytes(receipt),
        )
    except (InvalidSignature, ValueError):
        return _deny(
            "CREDIT-SIGNATURE-INVALID", "signed evidence could not be verified", receipt
        )

    try:
        validated = AllocationReceipt.from_dict(receipt)
    except (TypeError, ValueError):
        return _deny(
            "CREDIT-RECEIPT-MALFORMED", "receipt violates the closed contract", receipt
        )

    return AllocationReceiptDecision(
        allowed_for_further_checks=True,
        non_authorizing=True,
        code="CREDIT-ALLOCATION-EVIDENCE-ELIGIBLE",
        message="official allocation evidence is eligible for later independent checks",
        receipt_identity=validated.identity,
        blocked_boundaries=(),
    )
