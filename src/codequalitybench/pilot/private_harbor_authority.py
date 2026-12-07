"""Deterministic, fail-closed dual authority for one private Harbor run.

This module evaluates already-loaded data through injected cryptographic and replay
capabilities. It never constructs credentials, network, cloud, Harbor, provider, model,
agent, benchmark, infrastructure, or paid-service capabilities.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from codequalitybench.identity import canonical_bytes, make_identity

PROTECTED_EVENT_NAMES: Final = (
    "credential_discovery_or_access",
    "oauth_access",
    "socket_or_network_egress",
    "subprocess_execution",
    "aws_api",
    "harbor_import_construction_or_launch",
    "provider_or_model_api",
    "model_invocation",
    "coding_agent_invocation",
    "benchmark_execution",
    "infrastructure_plan_or_mutation",
    "live_attempt_reservation",
    "paid_activity",
)
_ALLOW: Final = (
    "POLICY_CELL_MATCHED",
    "EXTERNAL_AUTHORITY_VERIFIED",
    "AUTHORITY_BINDINGS_MATCHED",
    "DUAL_AUTHORITY_MATCHED",
    "PRE_SIDE_EFFECT_GATES_PASSED",
    "INJECTED_FAKE_PATH_ONLY",
)
_REQUEST_FIELDS: Final = frozenset(
    {
        "request_id",
        "candidate_id",
        "task",
        "model",
        "reasoning_effort",
        "auth_mode",
        "runner",
        "repository_revision",
    }
)
_POLICY_FIELDS: Final = frozenset(
    {
        "policy_id",
        "policy_version",
        "source_kind",
        "status",
        "matching_cell_count",
        "cells",
    }
)
_AUTHORITY_FIELDS: Final = frozenset(
    {
        "schema_version",
        "record_kind",
        "authority_id",
        "immutable",
        "externally_issued",
        "repository_derived",
        "issuer",
        "bindings",
        "validity",
        "revocation",
        "anti_replay",
        "signature",
    }
)
_BINDING_FIELDS: Final = frozenset(
    {
        "request_id",
        "candidate_id",
        "task",
        "model",
        "reasoning_effort",
        "auth_mode",
        "runner",
        "policy_id",
        "policy_version",
        "policy_cell_id",
        "repository_revision",
        "issuer_id",
        "verification_identity",
        "authority_nonce",
        "authority_validity",
        "attempts",
        "maximum_concurrency",
        "budgets",
        "cleanup",
        "continuation",
        "evidence",
    }
)
_BUDGET_FIELDS: Final = frozenset(
    {
        "provider_requests",
        "agent_steps",
        "total_provider_accounted_tokens",
        "output_plus_reasoning_tokens",
        "per_request_output_tokens",
        "elapsed_seconds",
        "model_cost_equivalent",
        "infrastructure_cost",
        "attempts",
    }
)
_ID_RE: Final = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
_REVISION_RE: Final = re.compile(r"^[0-9a-f]{40}$")
_SELECTION_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+/-]{0,255}$")
_AMBIGUOUS: Final = frozenset({"*", "all", "any", "auto", "default", "latest"})
_AUTH_MODE_ALIASES: Final = frozenset({"oauth"})
_ACTIVE_POLICY_SOURCES: Final = frozenset(
    {"authoritative-versioned-policy", "injected-synthetic-policy"}
)

SignatureVerifier = Callable[[Mapping[str, Any], tuple[Mapping[str, Any], ...]], bool]
ReplayReservation = Callable[[str, str], bool]


@dataclass(frozen=True, slots=True)
class AuthorityDecision:
    """Immutable normalized authority result with explicit zero-event evidence."""

    admitted: bool
    categories: tuple[str, ...]
    request_id: str | None
    policy_cell_id: str | None
    authority_id: str | None
    replay_consumed: bool
    protected_events: Mapping[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "admitted": self.admitted,
            "authority_id": self.authority_id,
            "categories": list(self.categories),
            "policy_cell_id": self.policy_cell_id,
            "protected_events": dict(self.protected_events),
            "replay_consumed": self.replay_consumed,
            "request_id": self.request_id,
        }

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())


def normalize_authority_decision(decision: AuthorityDecision) -> bytes:
    if not isinstance(decision, AuthorityDecision):
        raise TypeError("authority decision required")
    return decision.canonical_bytes()


def authority_signing_bytes(authority: Mapping[str, Any]) -> bytes:
    """Canonical signed payload, excluding cyclic identity and signature fields."""

    payload = deepcopy(dict(authority))
    payload.pop("authority_id", None)
    payload.pop("signature", None)
    return canonical_bytes(payload)


def derive_authority_identity(authority: Mapping[str, Any]) -> str:
    """Derive the immutable authority identity from every non-identity field."""

    payload = deepcopy(dict(authority))
    payload.pop("authority_id", None)
    return make_identity("private-harbor-authority", payload)


def verify_ed25519_signature(
    authority: Mapping[str, Any], trusted_verifiers: tuple[Mapping[str, Any], ...]
) -> bool:
    """Verify against exactly one separately trusted public verifier."""

    issuer = _map(authority.get("issuer"))
    signature = _map(authority.get("signature"))
    if issuer is None or signature is None or signature.get("algorithm") != "Ed25519":
        return False
    matches = tuple(
        item
        for item in trusted_verifiers
        if item.get("issuer_id") == issuer.get("issuer_id")
        and item.get("verification_identity") == issuer.get("verification_identity")
    )
    if len(matches) != 1:
        return False
    try:
        key = _b64(matches[0].get("public_key_base64url"), 32)
        value = _b64(signature.get("value_base64url"), 64)
        Ed25519PublicKey.from_public_bytes(key).verify(
            value, authority_signing_bytes(authority)
        )
    except (TypeError, ValueError, binascii.Error, InvalidSignature):
        return False
    return True


def _map(value: object) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _selection(value: object) -> bool:
    return (
        isinstance(value, str)
        and _SELECTION_RE.fullmatch(value) is not None
        and value.lower() not in _AMBIGUOUS
    )


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.endswith("Z"):
        return None
    try:
        result = datetime.fromisoformat(value)
    except ValueError:
        return None
    return result.astimezone(UTC) if result.tzinfo is not None else None


def _b64(value: object, length: int) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise ValueError("non-canonical base64url")
    result = base64.b64decode(
        value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
    )
    if len(result) != length:
        raise ValueError("unexpected decoded length")
    return result


def _identity(value: object) -> bool:
    return isinstance(value, str) and _ID_RE.fullmatch(value) is not None


def _decision(
    categories: Sequence[str],
    *,
    request: Mapping[str, Any],
    cell_id: str | None = None,
    authority_id: str | None = None,
    admitted: bool = False,
    consumed: bool = False,
) -> AuthorityDecision:
    request_id = request.get("request_id")
    return AuthorityDecision(
        admitted=admitted,
        categories=tuple(categories),
        request_id=request_id if _identity(request_id) else None,
        policy_cell_id=cell_id,
        authority_id=authority_id,
        replay_consumed=consumed,
        protected_events=dict.fromkeys(PROTECTED_EVENT_NAMES, 0),
    )


def _valid_request(value: Mapping[str, Any]) -> bool:
    return (
        set(value) == _REQUEST_FIELDS
        and all(
            _selection(value.get(name))
            for name in ("task", "model", "reasoning_effort", "runner")
        )
        and value.get("auth_mode") == "chatgpt-oauth"
        and _identity(value.get("request_id"))
        and _identity(value.get("candidate_id"))
        and isinstance(value.get("repository_revision"), str)
        and _REVISION_RE.fullmatch(value["repository_revision"]) is not None
    )


def _money(value: object, unit: str) -> bool:
    item = _map(value)
    if item is None or set(item) != {"amount", "unit"} or item.get("unit") != unit:
        return False
    amount = item.get("amount")
    if not isinstance(amount, str):
        return False
    try:
        number = float(amount)
    except ValueError:
        return False
    return math.isfinite(number) and number >= 0


def _binding_shape(value: Mapping[str, Any]) -> bool:
    if set(value) != _BINDING_FIELDS:
        return False
    if not all(
        _selection(value.get(name))
        for name in (
            "task",
            "model",
            "reasoning_effort",
            "runner",
            "issuer_id",
            "policy_version",
            "authority_nonce",
        )
    ):
        return False
    if (
        not _selection(value.get("auth_mode"))
        or value.get("auth_mode") in _AUTH_MODE_ALIASES
    ):
        return False
    if not all(
        _identity(value.get(name))
        for name in (
            "request_id",
            "candidate_id",
            "policy_id",
            "policy_cell_id",
            "verification_identity",
        )
    ):
        return False
    revision = value.get("repository_revision")
    if not isinstance(revision, str) or _REVISION_RE.fullmatch(revision) is None:
        return False
    validity = _map(value.get("authority_validity"))
    if (
        validity is None
        or set(validity) != {"not_before", "expires_at"}
        or any(_time(validity.get(name)) is None for name in validity)
    ):
        return False
    budgets = _map(value.get("budgets"))
    if budgets is None or set(budgets) != _BUDGET_FIELDS:
        return False
    integers = _BUDGET_FIELDS - {"model_cost_equivalent", "infrastructure_cost"}
    if any(
        type(budgets.get(name)) is not int or budgets[name] <= 0 for name in integers
    ):
        return False
    if not _money(budgets.get("model_cost_equivalent"), "usd-equivalent") or not _money(
        budgets.get("infrastructure_cost"), "usd"
    ):
        return False
    cleanup = _map(value.get("cleanup"))
    continuation = _map(value.get("continuation"))
    evidence = _map(value.get("evidence"))
    return (
        cleanup is not None
        and set(cleanup) == {"compute_action", "absence_receipt_required"}
        and isinstance(cleanup.get("compute_action"), str)
        and type(cleanup.get("absence_receipt_required")) is bool
        and continuation is not None
        and set(continuation) == {"retry", "replacement", "substitution", "fallback"}
        and all(type(item) is bool for item in continuation.values())
        and evidence is not None
        and set(evidence)
        == {
            "identity_complete_terminal_artifact_required",
            "resource_absence_receipt_required",
        }
        and all(type(item) is bool for item in evidence.values())
        and type(value.get("attempts")) is int
        and type(value.get("maximum_concurrency")) is int
    )


def _policy_cell(
    request: Mapping[str, Any], policy: Mapping[str, Any]
) -> tuple[Mapping[str, Any] | None, tuple[str, ...] | None]:
    status = policy.get("status")
    if status == "not-evaluated-before-authority":
        return None, ("GATE_ORDER_DENIED", "PROTECTED_EVENTS_ZERO")
    if status == "no-active-harbor-ec2-cell":
        if policy.get("source_kind") != "authoritative-current-policy-summary":
            return None, ("POLICY_CELL_DENIED", "FAIL_CLOSED_DENIAL")
        return None, ("POLICY_INACTIVE_DENIED", "FAIL_CLOSED_DENIAL")
    cells = policy.get("cells")
    if (
        set(policy) != _POLICY_FIELDS
        or status != "active"
        or policy.get("source_kind") not in _ACTIVE_POLICY_SOURCES
        or not isinstance(cells, list | tuple)
        or policy.get("matching_cell_count") != 1
        or len(cells) != 1
    ):
        return None, ("POLICY_CELL_DENIED", "FAIL_CLOSED_DENIAL")
    cell = _map(cells[0])
    if (
        cell is None
        or set(cell) != {"cell_id", "active", "bindings"}
        or cell.get("active") is not True
    ):
        return None, ("POLICY_CELL_DENIED", "FAIL_CLOSED_DENIAL")
    bindings = _map(cell.get("bindings"))
    if bindings is None or not _binding_shape(bindings):
        return None, ("POLICY_CELL_DENIED", "FAIL_CLOSED_DENIAL")
    if (
        cell.get("cell_id") != bindings.get("policy_cell_id")
        or policy.get("policy_id") != bindings.get("policy_id")
        or policy.get("policy_version") != bindings.get("policy_version")
        or any(request.get(name) != bindings.get(name) for name in _REQUEST_FIELDS)
    ):
        return None, ("POLICY_CELL_DENIED", "FAIL_CLOSED_DENIAL")
    return cell, None


def _authority_envelope(value: Mapping[str, Any], now: datetime) -> bool:
    if set(value) != _AUTHORITY_FIELDS or value.get("schema_version") != "1.0.0":
        return False
    if (
        value.get("record_kind")
        not in {
            "private-harbor-external-authority",
            "synthetic-private-harbor-external-authority",
        }
        or value.get("immutable") is not True
        or value.get("externally_issued") is not True
        or value.get("repository_derived") is not False
        or not _identity(value.get("authority_id"))
        or value.get("authority_id") != derive_authority_identity(value)
    ):
        return False
    issuer = _map(value.get("issuer"))
    replay = _map(value.get("anti_replay"))
    revoked = _map(value.get("revocation"))
    validity = _map(value.get("validity"))
    signature = _map(value.get("signature"))
    if (
        issuer is None
        or set(issuer) != {"issuer_id", "verification_identity"}
        or not _selection(issuer.get("issuer_id"))
        or not _identity(issuer.get("verification_identity"))
    ):
        return False
    if (
        replay is None
        or set(replay) != {"nonce", "single_use"}
        or not _selection(replay.get("nonce"))
        or replay.get("single_use") is not True
    ):
        return False
    if (
        revoked is None
        or set(revoked) != {"status", "checked_at"}
        or revoked.get("status") != "not-revoked"
    ):
        return False
    checked = _time(revoked.get("checked_at"))
    if checked is None or checked > now:
        return False
    if validity is None or set(validity) != {
        "issued_at",
        "not_before",
        "fresh_until",
        "expires_at",
    }:
        return False
    issued, begins, fresh, expires = (
        _time(validity.get(name))
        for name in ("issued_at", "not_before", "fresh_until", "expires_at")
    )
    if (
        issued is None
        or begins is None
        or fresh is None
        or expires is None
        or not (issued <= begins <= now <= fresh <= expires and now < expires)
    ):
        return False
    allowed_signature = {"algorithm", "value_base64url"}
    if value.get("record_kind") == "synthetic-private-harbor-external-authority":
        allowed_signature.add("fixture_verification")
    if (
        signature is None
        or set(signature) != allowed_signature
        or signature.get("algorithm") != "Ed25519"
    ):
        return False
    if (
        "fixture_verification" in allowed_signature
        and signature.get("fixture_verification")
        != "accepted-by-deterministic-injected-verifier"
    ):
        return False
    try:
        _b64(signature.get("value_base64url"), 64)
    except (TypeError, ValueError, binascii.Error):
        return False
    return True


def _trusted(
    authority: Mapping[str, Any], verifiers: tuple[Mapping[str, Any], ...]
) -> bool:
    issuer = _map(authority.get("issuer"))
    if issuer is None:
        return False
    if not isinstance(verifiers, tuple) or any(
        not isinstance(item, Mapping) for item in verifiers
    ):
        return False
    matches = [
        item
        for item in verifiers
        if item.get("issuer_id") == issuer.get("issuer_id")
        and item.get("verification_identity") == issuer.get("verification_identity")
    ]
    if len(matches) != 1:
        return False
    item = matches[0]
    if set(item) != {
        "issuer_id",
        "verification_identity",
        "trust_status",
        "public_key_base64url",
    } or item.get("trust_status") not in {"trusted", "synthetic-test-only"}:
        return False
    try:
        _b64(item.get("public_key_base64url"), 32)
    except (TypeError, ValueError, binascii.Error):
        return False
    return True


def _safe_singular_bindings(value: Mapping[str, Any]) -> bool:
    """Enforce hard controls even if two unsafe authority sources agree."""

    budgets = _map(value.get("budgets"))
    cleanup = _map(value.get("cleanup"))
    continuation = _map(value.get("continuation"))
    evidence = _map(value.get("evidence"))
    return (
        value.get("auth_mode") == "chatgpt-oauth"
        and value.get("attempts") == 1
        and value.get("maximum_concurrency") == 1
        and budgets is not None
        and budgets.get("attempts") == 1
        and cleanup == {"compute_action": "terminate", "absence_receipt_required": True}
        and continuation
        == {
            "retry": False,
            "replacement": False,
            "substitution": False,
            "fallback": False,
        }
        and evidence
        == {
            "identity_complete_terminal_artifact_required": True,
            "resource_absence_receipt_required": True,
        }
    )


def evaluate_dual_authority(
    *,
    request: Mapping[str, Any],
    policy: Mapping[str, Any],
    authority_bundles: tuple[Mapping[str, Any], ...],
    trusted_public_verifiers: tuple[Mapping[str, Any], ...],
    evaluation_time: str,
    replay_state: Mapping[str, Any],
    verify_signature: SignatureVerifier = verify_ed25519_signature,
    reserve_replay: ReplayReservation,
) -> AuthorityDecision:
    """Admit only one exact active policy cell plus one exact external authority."""

    safe_request: Mapping[str, Any] = request if isinstance(request, Mapping) else {}
    if not _valid_request(safe_request):
        return _decision(
            ("AUTHORITY_BINDING_DENIED", "FAIL_CLOSED_DENIAL"), request=safe_request
        )
    if not isinstance(policy, Mapping):
        return _decision(
            ("POLICY_CELL_DENIED", "FAIL_CLOSED_DENIAL"), request=safe_request
        )
    cell, denial = _policy_cell(safe_request, policy)
    if denial is not None:
        return _decision(denial, request=safe_request)
    assert cell is not None
    cell_id = cell.get("cell_id") if isinstance(cell.get("cell_id"), str) else None
    if not isinstance(authority_bundles, tuple) or not authority_bundles:
        return _decision(
            ("AUTHORITY_REQUIRED", "EXTERNAL_AUTHORITY_DENIED"),
            request=safe_request,
            cell_id=cell_id,
        )
    if len(authority_bundles) != 1 or not isinstance(authority_bundles[0], Mapping):
        return _decision(
            ("EXTERNAL_AUTHORITY_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
        )
    authority = authority_bundles[0]
    authority_id = (
        authority.get("authority_id")
        if isinstance(authority.get("authority_id"), str)
        else None
    )
    now = _time(evaluation_time)
    if now is None or not _authority_envelope(authority, now):
        return _decision(
            ("EXTERNAL_AUTHORITY_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    bindings = _map(authority.get("bindings"))
    if bindings is None or not _binding_shape(bindings):
        return _decision(
            ("AUTHORITY_BINDING_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    if not _trusted(authority, trusted_public_verifiers):
        return _decision(
            ("EXTERNAL_AUTHORITY_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    replay = _map(authority.get("anti_replay"))
    assert replay is not None and authority_id is not None
    nonce = replay.get("nonce")
    if not isinstance(replay_state, Mapping):
        return _decision(
            ("EXTERNAL_AUTHORITY_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    consumed_ids = replay_state.get("consumed_authority_ids")
    consumed_nonces = replay_state.get("consumed_nonces")
    if (
        not isinstance(nonce, str)
        or set(replay_state) != {"consumed_authority_ids", "consumed_nonces"}
        or not isinstance(consumed_ids, list | tuple | set | frozenset)
        or not isinstance(consumed_nonces, list | tuple | set | frozenset)
        or authority_id in consumed_ids
        or nonce in consumed_nonces
    ):
        return _decision(
            ("EXTERNAL_AUTHORITY_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    try:
        signature_valid = verify_signature(authority, trusted_public_verifiers)
    except (TypeError, ValueError, RuntimeError, OSError):
        signature_valid = False
    if signature_valid is not True:
        return _decision(
            ("EXTERNAL_AUTHORITY_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    policy_bindings = _map(cell.get("bindings"))
    issuer = _map(authority.get("issuer"))
    validity = _map(authority.get("validity"))
    assert policy_bindings is not None and issuer is not None and validity is not None
    if (
        dict(bindings) != dict(policy_bindings)
        or bindings.get("issuer_id") != issuer.get("issuer_id")
        or bindings.get("verification_identity") != issuer.get("verification_identity")
        or bindings.get("authority_nonce") != nonce
        or bindings.get("authority_validity")
        != {
            "not_before": validity.get("not_before"),
            "expires_at": validity.get("expires_at"),
        }
    ):
        return _decision(
            ("DUAL_AUTHORITY_MISMATCH", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    if not _safe_singular_bindings(bindings):
        return _decision(
            ("AUTHORITY_BINDING_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    try:
        consumed = reserve_replay(authority_id, nonce)
    except (TypeError, ValueError, RuntimeError, OSError):
        consumed = False
    if consumed is not True:
        return _decision(
            ("EXTERNAL_AUTHORITY_DENIED", "FAIL_CLOSED_DENIAL"),
            request=safe_request,
            cell_id=cell_id,
            authority_id=authority_id,
        )
    return _decision(
        _ALLOW,
        request=safe_request,
        cell_id=cell_id,
        authority_id=authority_id,
        admitted=True,
        consumed=True,
    )
