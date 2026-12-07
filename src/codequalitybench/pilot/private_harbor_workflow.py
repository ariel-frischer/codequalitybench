"""Pure artifacts for a guided single Harbor EC2 run workflow.

The module creates and verifies local JSON artifacts only. It performs no credential,
network, AWS, OAuth, Harbor, provider, model, agent, benchmark, or paid activity.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from codequalitybench.aws_accounts import TARGET_ACCOUNT_ID
from codequalitybench.pilot.cloud_ledger import CloudLedgerDenied, SingularCapContract

_SELECTION_KEYS = frozenset(
    {"task", "model", "reasoning_effort", "auth_mode", "runner"}
)


class WorkflowContractError(ValueError):
    """Raised when guided workflow artifacts do not agree exactly."""


def _canonical_bytes(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise WorkflowContractError("workflow artifact must be canonical JSON") from exc


def _digest(value: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(_canonical_bytes(value)).hexdigest()


def authority_signing_bytes(value: Mapping[str, Any]) -> bytes:
    """Return the canonical payload signed by the independent authority issuer."""

    return _canonical_bytes(value)


def approval_signing_bytes(value: Mapping[str, Any]) -> bytes:
    """Return the canonical bytes covered by explicit user approval."""

    return _canonical_bytes(value)


def derive_live_authority_id(value: Mapping[str, Any]) -> str:
    """Derive the immutable identity of one unsigned external authority body."""

    return "ffb:private-harbor-ec2-authority:" + _digest(value)


def derive_policy_environment_digest(bindings: Mapping[str, Any]) -> str:
    """Bind stable environment inputs while leaving revision to later authority."""

    if not isinstance(bindings, Mapping) or "repository_revision" not in bindings:
        raise WorkflowContractError("environment bindings are incomplete")
    stable = dict(bindings)
    stable.pop("repository_revision")
    return _digest(stable)


def issue_live_authorization(
    package: Mapping[str, Any],
    trust: Mapping[str, Any],
    private_key_bytes: bytes,
    *,
    confirmation: str,
    approver_id: str,
    approved_at: datetime,
    expires_at: datetime,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Issue exact short-lived authority and approval with an external private key."""

    request = _verified_request(package)
    if request["schema_version"] == "2.0.0":
        raise WorkflowContractError("no active v2 execution authorization")
    if confirmation != request["request_digest"]:
        raise WorkflowContractError(
            "explicit confirmation does not match request digest"
        )
    if approved_at >= expires_at:
        raise WorkflowContractError("authorization expiry must follow approval time")
    trust_fields = {
        "issuer_id",
        "public_key_base64url",
        "schema_version",
        "trust_status",
    }
    if (
        not isinstance(trust, Mapping)
        or set(trust) != trust_fields
        or trust.get("schema_version") != "1.0.0"
        or trust.get("trust_status") != "trusted"
        or not isinstance(trust.get("issuer_id"), str)
    ):
        raise WorkflowContractError("trusted signer configuration is invalid")
    try:
        private_key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    except ValueError as exc:
        raise WorkflowContractError("authority private key is invalid") from exc
    public_key = private_key.public_key().public_bytes_raw()
    if public_key != _decode_base64url(
        trust.get("public_key_base64url"), 32, "authority public key"
    ):
        raise WorkflowContractError(
            "authority private key does not match trusted signer"
        )
    unsigned = {
        "expires_at": _timestamp(expires_at),
        "issuer_id": trust["issuer_id"],
        "kind": "private-harbor-ec2-external-authority",
        "nonce": secrets.token_urlsafe(24),
        "not_before": _timestamp(approved_at),
        "request_digest": request["request_digest"],
        "schema_version": "1.0.0",
        "single_use": True,
    }
    authority = {
        **unsigned,
        "authority_id": derive_live_authority_id(unsigned),
        "signature_base64url": base64.urlsafe_b64encode(
            private_key.sign(authority_signing_bytes(unsigned))
        )
        .rstrip(b"=")
        .decode("ascii"),
    }
    approval_body = approve_request_package(
        request,
        authority,
        confirmation=confirmation,
        approver_id=approver_id,
        approved_at=approved_at,
        expires_at=expires_at,
    )
    approval = {
        **approval_body,
        "approval_issuer_id": trust["issuer_id"],
        "approval_signature_base64url": base64.urlsafe_b64encode(
            private_key.sign(approval_signing_bytes(approval_body))
        )
        .rstrip(b"=")
        .decode("ascii"),
    }
    return authority, approval


def _closed_mapping(
    value: Mapping[str, Any], keys: frozenset[str], name: str
) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != keys:
        raise WorkflowContractError(f"{name} must contain exactly the required fields")
    result = dict(value)
    if any(not isinstance(item, str) or not item for item in result.values()):
        raise WorkflowContractError(f"{name} values must be non-empty strings")
    return result


def _timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() != UTC.utcoffset(value):
        raise WorkflowContractError("workflow timestamps must use UTC")
    return (
        value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )


def prepare_request_package(
    selections: Mapping[str, Any],
    bindings: Mapping[str, Any],
    *,
    caps: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Create one immutable digest over exact selections and supplied bindings."""

    exact_selections = _closed_mapping(selections, _SELECTION_KEYS, "selections")
    if exact_selections["auth_mode"] != "chatgpt-oauth":
        raise WorkflowContractError("auth mode must be exact chatgpt-oauth")
    if not isinstance(bindings, Mapping) or not bindings:
        raise WorkflowContractError("bindings must be one non-empty object")
    body: dict[str, Any] = {
        "bindings": dict(bindings),
        "kind": "private-harbor-run-request-package",
        "schema_version": "1.0.0",
        "selections": exact_selections,
    }
    if caps is not None:
        try:
            body["caps"] = SingularCapContract.from_mapping(caps).to_dict()
        except CloudLedgerDenied as exc:
            raise WorkflowContractError(str(exc)) from exc
        body["schema_version"] = "2.0.0"
    return {**body, "request_digest": _digest(body)}


def build_active_policy(
    package: Mapping[str, Any],
    trust: Mapping[str, Any],
    *,
    valid_from: datetime,
    expires_at: datetime,
) -> dict[str, Any]:
    """Build the one reviewed policy document from exact external bindings."""

    request = _verified_request(package)
    if request["schema_version"] == "2.0.0":
        raise WorkflowContractError("no active v2 execution authorization")
    exact_cell = {
        "task": "medium-001-deterministic-dag-scheduler",
        "model": "gpt-5.6-luna",
        "reasoning_effort": "max",
        "auth_mode": "chatgpt-oauth",
        "runner": "harbor.amazon_ec2:0.22.0",
    }
    if request["selections"] != exact_cell:
        raise WorkflowContractError("exact Luna Harbor EC2 cell is required")
    bindings = request["bindings"]
    if (
        bindings.get("account_id") != TARGET_ACCOUNT_ID
        or bindings.get("region") != "us-east-1"
        or bindings.get("infrastructure_budget_usd") != "2.00"
    ):
        raise WorkflowContractError("exact AWS environment bindings are required")
    trust_fields = {
        "issuer_id",
        "public_key_base64url",
        "schema_version",
        "trust_status",
    }
    if (
        not isinstance(trust, Mapping)
        or set(trust) != trust_fields
        or trust.get("schema_version") != "1.0.0"
        or trust.get("trust_status") != "trusted"
    ):
        raise WorkflowContractError("trusted signer configuration is invalid")
    _decode_base64url(trust.get("public_key_base64url"), 32, "authority public key")
    if valid_from >= expires_at:
        raise WorkflowContractError("policy expiry must follow activation time")
    return {
        "account_id": TARGET_ACCOUNT_ID,
        "attempts": 1,
        "auth_mode": "chatgpt-oauth",
        "cleanup": "terminate-and-prove-absence",
        "environment_digest": derive_policy_environment_digest(bindings),
        "expires_at": _timestamp(expires_at),
        "fallback": False,
        "infrastructure_budget_usd": "2.00",
        "kind": "private-harbor-ec2-active-policy",
        "maximum_concurrency": 1,
        "model": "gpt-5.6-luna",
        "model_budget_usd": "20.00",
        "policy_id": "private-harbor-ec2-single-v2",
        "reasoning_effort": "max",
        "region": "us-east-1",
        "replacement": False,
        "retry": False,
        "runner": "harbor.amazon_ec2:0.22.0",
        "schema_version": "1.0.0",
        "status": "active",
        "task": "medium-001-deterministic-dag-scheduler",
        "trust_digest": _digest(trust),
        "valid_from": _timestamp(valid_from),
    }


def _verified_request(package: Mapping[str, Any]) -> dict[str, Any]:
    required = {
        "bindings",
        "kind",
        "request_digest",
        "schema_version",
        "selections",
    }
    if isinstance(package, Mapping) and package.get("schema_version") == "2.0.0":
        required.add("caps")
    if not isinstance(package, Mapping) or set(package) != required:
        raise WorkflowContractError("request package is not closed")
    body = {key: package[key] for key in required if key != "request_digest"}
    if package["kind"] != "private-harbor-run-request-package":
        raise WorkflowContractError("request package kind is invalid")
    if package["schema_version"] not in {"1.0.0", "2.0.0"}:
        raise WorkflowContractError("request package schema version is invalid")
    if package["schema_version"] == "2.0.0":
        try:
            SingularCapContract.from_mapping(package["caps"])
        except CloudLedgerDenied as exc:
            raise WorkflowContractError(str(exc)) from exc
    if package["request_digest"] != _digest(body):
        raise WorkflowContractError("request digest mismatch")
    selections = _closed_mapping(package["selections"], _SELECTION_KEYS, "selections")
    if selections["auth_mode"] != "chatgpt-oauth":
        raise WorkflowContractError("request package auth mode is invalid")
    if not isinstance(package["bindings"], Mapping) or not package["bindings"]:
        raise WorkflowContractError("request package bindings are invalid")
    return dict(package)


def approve_request_package(
    package: Mapping[str, Any],
    authority: Mapping[str, Any],
    *,
    confirmation: str,
    approver_id: str,
    approved_at: datetime,
    expires_at: datetime,
) -> dict[str, Any]:
    """Create a single-use approval after one exact digest confirmation."""

    request = _verified_request(package)
    if confirmation != request["request_digest"]:
        raise WorkflowContractError("confirmation does not match request digest")
    if not isinstance(authority, Mapping) or not authority:
        raise WorkflowContractError("authority must be one non-empty object")
    if not isinstance(approver_id, str) or not approver_id:
        raise WorkflowContractError("approver id is required")
    if approved_at >= expires_at:
        raise WorkflowContractError("approval expiry must follow approval time")
    body: dict[str, Any] = {
        "approved_at": _timestamp(approved_at),
        "approver_id": approver_id,
        "authority_digest": _digest(authority),
        "expires_at": _timestamp(expires_at),
        "kind": "private-harbor-run-user-approval",
        "request_digest": request["request_digest"],
        "schema_version": "1.0.0",
        "single_use": True,
    }
    return {**body, "approval_digest": _digest(body)}


def verify_execution_package(
    package: Mapping[str, Any],
    authority: Mapping[str, Any],
    approval: Mapping[str, Any],
    *,
    evaluation_time: datetime,
) -> dict[str, str]:
    """Verify exact artifact agreement before any protected dispatch is constructed."""

    request = _verified_request(package)
    required = {
        "approval_digest",
        "approved_at",
        "approver_id",
        "authority_digest",
        "expires_at",
        "kind",
        "request_digest",
        "schema_version",
        "single_use",
    }
    if not isinstance(approval, Mapping) or set(approval) != required:
        raise WorkflowContractError("approval artifact is not closed")
    body = {key: approval[key] for key in required if key != "approval_digest"}
    if approval["approval_digest"] != _digest(body):
        raise WorkflowContractError("approval digest mismatch")
    if (
        approval["kind"] != "private-harbor-run-user-approval"
        or approval["schema_version"] != "1.0.0"
    ):
        raise WorkflowContractError("approval artifact kind is invalid")
    if approval["request_digest"] != request["request_digest"]:
        raise WorkflowContractError("approval request digest mismatch")
    if approval["authority_digest"] != _digest(authority):
        raise WorkflowContractError("authority digest mismatch")
    if approval["single_use"] is not True:
        raise WorkflowContractError("approval must be single use")
    checked_at = _timestamp(evaluation_time)
    if checked_at < approval["approved_at"]:
        raise WorkflowContractError("approval is not yet valid")
    if checked_at >= approval["expires_at"]:
        raise WorkflowContractError("approval expired")
    selections = _closed_mapping(request["selections"], _SELECTION_KEYS, "selections")
    return {key: str(value) for key, value in selections.items()}


def _parse_timestamp(value: object, name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z") or "." in value:
        raise WorkflowContractError(f"{name} must be UTC whole seconds")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise WorkflowContractError(f"{name} is invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != UTC.utcoffset(parsed):
        raise WorkflowContractError(f"{name} must use UTC")
    return parsed.astimezone(UTC)


def _decode_base64url(value: object, length: int, name: str) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise WorkflowContractError(f"{name} is invalid")
    try:
        decoded = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (ValueError, binascii.Error) as exc:
        raise WorkflowContractError(f"{name} is invalid") from exc
    if len(decoded) != length:
        raise WorkflowContractError(f"{name} is invalid")
    return decoded


def verify_live_authorization(
    package: Mapping[str, Any],
    authority: Mapping[str, Any],
    policy: Mapping[str, Any],
    trust: Mapping[str, Any],
    approval: Mapping[str, Any],
    *,
    evaluation_time: datetime,
    reserve_nonce: Any,
) -> dict[str, str]:
    """Require exact policy, external signature, approval, and replay reservation."""

    request = _verified_request(package)
    if request["schema_version"] == "2.0.0":
        raise WorkflowContractError("no active v2 execution authorization")
    policy_fields = {
        "account_id",
        "attempts",
        "auth_mode",
        "cleanup",
        "environment_digest",
        "expires_at",
        "fallback",
        "infrastructure_budget_usd",
        "kind",
        "maximum_concurrency",
        "model",
        "model_budget_usd",
        "policy_id",
        "reasoning_effort",
        "region",
        "replacement",
        "retry",
        "runner",
        "schema_version",
        "status",
        "task",
        "trust_digest",
        "valid_from",
    }
    if (
        not isinstance(policy, Mapping)
        or set(policy) != policy_fields
        or policy.get("schema_version") != "1.0.0"
        or policy.get("kind") != "private-harbor-ec2-active-policy"
        or policy.get("policy_id") != "private-harbor-ec2-single-v2"
        or policy.get("status") != "active"
    ):
        raise WorkflowContractError("exact active policy is required")
    bindings = request.get("bindings")
    if not isinstance(bindings, Mapping):
        raise WorkflowContractError("request bindings are invalid")
    now = evaluation_time.astimezone(UTC)
    if (
        policy.get("environment_digest") != derive_policy_environment_digest(bindings)
        or policy.get("trust_digest") != _digest(trust)
        or not (
            _parse_timestamp(policy.get("valid_from"), "valid_from")
            <= now
            < _parse_timestamp(policy.get("expires_at"), "expires_at")
        )
        or policy.get("account_id") != bindings.get("account_id")
        or policy.get("region") != bindings.get("region")
        or policy.get("infrastructure_budget_usd")
        != bindings.get("infrastructure_budget_usd")
        or policy.get("account_id") != TARGET_ACCOUNT_ID
        or policy.get("region") != "us-east-1"
        or policy.get("model_budget_usd") != "20.00"
        or policy.get("infrastructure_budget_usd") != "2.00"
        or policy.get("attempts") != 1
        or policy.get("maximum_concurrency") != 1
        or policy.get("retry") is not False
        or policy.get("replacement") is not False
        or policy.get("fallback") is not False
        or policy.get("cleanup") != "terminate-and-prove-absence"
    ):
        raise WorkflowContractError("active policy does not match the exact request")

    exact_cell = {
        "task": "medium-001-deterministic-dag-scheduler",
        "model": "gpt-5.6-luna",
        "reasoning_effort": "max",
        "auth_mode": "chatgpt-oauth",
        "runner": "harbor.amazon_ec2:0.22.0",
    }
    if request["selections"] != exact_cell or any(
        policy.get(name) != value for name, value in exact_cell.items()
    ):
        raise WorkflowContractError("exact Luna Harbor EC2 cell is required")

    approval_fields = {
        "approval_digest",
        "approved_at",
        "approver_id",
        "authority_digest",
        "expires_at",
        "kind",
        "request_digest",
        "schema_version",
        "single_use",
    }
    live_approval_fields = approval_fields | {
        "approval_issuer_id",
        "approval_signature_base64url",
    }
    if not isinstance(approval, Mapping) or set(approval) != live_approval_fields:
        raise WorkflowContractError("signed user approval is required")
    approval_body = {key: approval[key] for key in approval_fields}
    unsigned_fields = {
        "expires_at",
        "issuer_id",
        "kind",
        "nonce",
        "not_before",
        "request_digest",
        "schema_version",
        "single_use",
    }
    authority_fields = unsigned_fields | {"authority_id", "signature_base64url"}
    if not isinstance(authority, Mapping) or set(authority) != authority_fields:
        raise WorkflowContractError("external authority is invalid")
    unsigned = {key: authority[key] for key in unsigned_fields}
    authority_id = authority.get("authority_id")
    if (
        authority.get("schema_version") != "1.0.0"
        or authority.get("kind") != "private-harbor-ec2-external-authority"
        or authority.get("request_digest") != request["request_digest"]
        or authority.get("single_use") is not True
        or authority_id != derive_live_authority_id(unsigned)
    ):
        raise WorkflowContractError("external authority does not match the request")
    if not (
        _parse_timestamp(authority.get("not_before"), "not_before")
        <= now
        < _parse_timestamp(authority.get("expires_at"), "expires_at")
    ):
        raise WorkflowContractError("external authority is not currently valid")

    trust_fields = {
        "issuer_id",
        "public_key_base64url",
        "schema_version",
        "trust_status",
    }
    if (
        not isinstance(trust, Mapping)
        or set(trust) != trust_fields
        or trust.get("schema_version") != "1.0.0"
        or trust.get("trust_status") != "trusted"
        or trust.get("issuer_id") != authority.get("issuer_id")
    ):
        raise WorkflowContractError("external authority issuer is not trusted")
    public_key = _decode_base64url(
        trust.get("public_key_base64url"), 32, "authority public key"
    )
    signature = _decode_base64url(
        authority.get("signature_base64url"), 64, "authority signature"
    )
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, authority_signing_bytes(unsigned)
        )
    except InvalidSignature as exc:
        raise WorkflowContractError("external authority signature is invalid") from exc
    if approval.get("approval_issuer_id") != trust.get("issuer_id"):
        raise WorkflowContractError("user approval signer is not trusted")
    approval_signature = _decode_base64url(
        approval.get("approval_signature_base64url"), 64, "approval signature"
    )
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            approval_signature, approval_signing_bytes(approval_body)
        )
    except InvalidSignature as exc:
        raise WorkflowContractError("user approval signature is invalid") from exc
    selections = verify_execution_package(
        request, authority, approval_body, evaluation_time=evaluation_time
    )
    reservation_scope = (
        f"{exact_cell['task']}\0{exact_cell['model']}\0"
        f"{exact_cell['reasoning_effort']}\0{exact_cell['auth_mode']}\0"
        f"{exact_cell['runner']}"
    )
    if (
        not isinstance(authority_id, str)
        or not callable(reserve_nonce)
        or reserve_nonce(str(policy["policy_id"]), reservation_scope) is not True
    ):
        raise WorkflowContractError(
            "exact policy cell already consumed its one attempt"
        )
    return selections


_V2_RUNTIME_MARKERS = {
    "cap_request",
    "cap_request_digest",
    "request_schema_version",
    "protected_origin",
    "protected_deadline",
}


def v2_runtime_fields(
    package: Mapping[str, Any], *, protected_origin: float
) -> dict[str, Any]:
    """Translate one verified request to existing consumer limits without authority."""
    request = _verified_request(package)
    if request["schema_version"] != "2.0.0":
        raise WorkflowContractError("v2 runtime requires a v2 request")
    if (
        isinstance(protected_origin, bool)
        or not isinstance(protected_origin, (int, float))
        or not math.isfinite(protected_origin)
        or protected_origin < 0
    ):
        raise WorkflowContractError("v2 protected origin is invalid")
    contract = SingularCapContract.from_mapping(request["caps"])
    dimensions = contract.budgets(request_digest=request["request_digest"]).dimensions
    return {
        "cap_request": json.loads(_canonical_bytes(request)),
        "cap_request_digest": request["request_digest"],
        "request_schema_version": "2.0.0",
        "protected_origin": protected_origin,
        "protected_deadline": protected_origin + dimensions["elapsed_seconds"].ceiling,
        "manifest_digest": request["request_digest"],
        "max_requests": dimensions["provider_requests"].ceiling,
        "max_total_tokens": dimensions["total_provider_accounted_tokens"].ceiling,
        "max_output_tokens": dimensions["output_plus_reasoning_tokens"].ceiling,
        "max_output_tokens_per_request": dimensions[
            "per_request_output_tokens"
        ].ceiling,
        "max_wall_seconds": dimensions["elapsed_seconds"].ceiling,
        "max_cost_usd": dimensions["model_cost_equivalent"].ceiling / 100,
        "step_limit": dimensions["agent_steps"].ceiling,
    }


def verify_runtime_caps(runtime: Mapping[str, Any]) -> dict[str, Any] | None:
    """Reject cap mutation/downgrade before consumer capability construction."""
    if not _V2_RUNTIME_MARKERS.intersection(runtime):
        return None
    if not _V2_RUNTIME_MARKERS <= set(runtime):
        raise WorkflowContractError("v2 runtime binding is incomplete")
    expected = v2_runtime_fields(
        runtime["cap_request"], protected_origin=runtime["protected_origin"]
    )
    if any(
        type(runtime.get(name)) is not type(value) or runtime.get(name) != value
        for name, value in expected.items()
    ):
        raise WorkflowContractError("v2 runtime request, limits or deadline mismatch")
    return expected["cap_request"]


# These records deliberately do not participate in the legacy live verifier.
# They exercise injected, independently checked offline capabilities only.
_PRACTICAL_FIELDS = {
    "manifest": {
        "policy_identity",
        "request",
        "attempt_id",
        "fixture_identity",
        "evidence",
        "closed_at",
        "capability_requirements",
        "subscription_consumption",
        "infrastructure_accounting",
    },
    "readiness": {"manifest_id", "evidence_digest", "trust_digest", "closed_at"},
    "approval": {
        "manifest_id",
        "readiness_id",
        "approver_id",
        "approved_at",
        "workload_expires_at",
        "cleanup_expires_at",
        "scope",
        "risk_acceptance",
        "signature",
    },
    "admission": {
        "manifest_id",
        "readiness_id",
        "approval_id",
        "admitted_at",
        "workload_expires_at",
        "cleanup_expires_at",
        "signature",
    },
}
_PRACTICAL_SCOPE = ["launch", "run", "terminate", "verify_absence"]
_PRACTICAL_RISKS = {
    "unknown_subscription_consumption": True,
    "infrastructure_overrun": True,
}
_PRACTICAL_ENV_FIELDS = {
    "repository_revision",
    "account_id",
    "principal_arn",
    "region",
    "run_id",
    "instance_type",
    "root_volume_gib",
    "ami_digest",
    "network_digest",
    "isolation_digest",
    "ownership_digest",
    "resource_lifetime_seconds",
}


@dataclass(frozen=True)
class PracticalOfflineTrust:
    """Injected independent offline verification, never trusted data from JSON.

    verify_evidence must check each exact manifest-bound receipt against its
    independently retained acceptance/capability/environment/trust evidence,
    including current validity and revocation. No live implementation or signer
    installation is supplied here. Public keys verify the distinct approval and
    admission signatures, not provider subscription allocation.
    """

    approval_public_key: bytes
    admission_public_key: bytes
    verify_evidence: Callable[[str, str, str], bool]

    @property
    def digest(self) -> str:
        if not callable(self.verify_evidence):
            raise WorkflowContractError("independent evidence verifier is absent")
        for key in (self.approval_public_key, self.admission_public_key):
            if not isinstance(key, bytes) or len(key) != 32:
                raise WorkflowContractError("independent public trust key is invalid")
        return _digest(
            {
                "approval_key": self.approval_public_key.hex(),
                "admission_key": self.admission_public_key.hex(),
            }
        )


def _practical_record(kind: str, body: Mapping[str, Any]) -> dict[str, Any]:
    from codequalitybench.pilot.harbor_ec2_activation import make_activation_identity

    value = dict(body) | {
        "record_kind": "practical-oauth-" + kind,
        "schema_version": "1.0.0",
        "execution_mode": "offline-contract-exercise",
        "live_authorized": False,
    }
    value["id"] = make_activation_identity(value["record_kind"], value)
    return value


def _check_practical_record(value: Mapping[str, Any], kind: str) -> dict[str, Any]:
    from codequalitybench.pilot.harbor_ec2_activation import make_activation_identity

    fields = _PRACTICAL_FIELDS[kind] | {
        "id",
        "record_kind",
        "schema_version",
        "execution_mode",
        "live_authorized",
    }
    if not isinstance(value, Mapping) or set(value) != fields:
        raise WorkflowContractError("practical " + kind + " must be closed")
    if (
        value["record_kind"] != "practical-oauth-" + kind
        or value["schema_version"] != "1.0.0"
        or value["execution_mode"] != "offline-contract-exercise"
        or value["live_authorized"] is not False
    ):
        raise WorkflowContractError("practical record version or mode mismatch")
    try:
        if value["id"] != make_activation_identity(value["record_kind"], value):
            raise WorkflowContractError("practical record identity mismatch")
        return json.loads(_canonical_bytes(value))
    except (TypeError, ValueError) as exc:
        raise WorkflowContractError("practical record is invalid") from exc


def _practical_digest(value: object) -> str:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None
    ):
        raise WorkflowContractError("practical evidence digest is absent or invalid")
    return value


def prepare_practical_manifest(
    package: Mapping[str, Any],
    *,
    attempt_id: str,
    fixture_identity: str,
    fixture_acceptance_digest: str,
    trust: PracticalOfflineTrust,
    closed_at: datetime,
) -> dict[str, Any]:
    """Bind unsigned request-v2 to inactive policy-v2 without legacy reinterpretation."""
    from codequalitybench.pilot.harbor_ec2_activation import practical_oauth_policy

    request = _verified_request(package)
    if request["schema_version"] != "2.0.0":
        raise WorkflowContractError("practical manifest requires exact request-v2")
    policy = practical_oauth_policy()
    selection = request["selections"]
    if (
        selection["task"]
        not in policy.to_dict()["eligibility"]["permitted_task_candidates"]
        or selection["model"] != "gpt-5.6-luna"
        or selection["auth_mode"] != "chatgpt-oauth"
        or any(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:+/-]{0,255}", item) is None
            or item.lower() in {"auto", "default", "latest", "any", "all"}
            for item in selection.values()
        )
    ):
        raise WorkflowContractError("practical selection is ineligible or ambiguous")
    for value, kind in (
        (attempt_id, "practical-oauth-attempt"),
        (fixture_identity, "task"),
    ):
        if (
            not isinstance(value, str)
            or re.fullmatch("ffb:" + kind + r":sha256:[0-9a-f]{64}", value) is None
        ):
            raise WorkflowContractError("practical immutable identity is invalid")
    env = request["bindings"]
    if set(env) != _PRACTICAL_ENV_FIELDS:
        raise WorkflowContractError("practical environment must be exact and complete")
    for name in (
        "ami_digest",
        "network_digest",
        "isolation_digest",
        "ownership_digest",
    ):
        _practical_digest(env[name])
    if (
        not isinstance(env["repository_revision"], str)
        or re.fullmatch(r"[0-9a-f]{40}", env["repository_revision"]) is None
        or not isinstance(env["account_id"], str)
        or re.fullmatch(r"[0-9]{12}", env["account_id"]) is None
        or not isinstance(env["principal_arn"], str)
        or not env["principal_arn"].startswith(
            f"arn:aws:sts::{env['account_id']}:assumed-role/"
        )
        or not isinstance(env["region"], str)
        or re.fullmatch(r"[a-z]{2}-[a-z]+-[0-9]", env["region"]) is None
        or not isinstance(env["run_id"], str)
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", env["run_id"]) is None
        or env["instance_type"] != "t3.medium"
        or type(env["root_volume_gib"]) is not int
        or env["root_volume_gib"] != 16
        or type(env["resource_lifetime_seconds"]) is not int
        or env["resource_lifetime_seconds"] != 3600
    ):
        raise WorkflowContractError("practical environment binding is invalid")
    caps = SingularCapContract.from_mapping(request["caps"])
    return _practical_record(
        "manifest",
        {
            "policy_identity": policy.identity,
            "request": request,
            "attempt_id": attempt_id,
            "fixture_identity": fixture_identity,
            "evidence": {
                "fixture_acceptance": _practical_digest(fixture_acceptance_digest),
                "capability": caps.evidence_digest,
                "environment": _digest(env),
                "trust": trust.digest,
            },
            "closed_at": _timestamp(closed_at),
            "capability_requirements": [
                "input_including_cache_context_tool_overhead",
                "output_including_reasoning",
                "exact_prices_and_units",
                "no_hidden_requests_or_retries",
            ],
            "subscription_consumption": "unknown",
            "infrastructure_accounting": "estimated_not_hard_charge_cap",
        },
    )


def _verified_practical_manifest(
    manifest: Mapping[str, Any], trust: PracticalOfflineTrust
) -> dict[str, Any]:
    value = _check_practical_record(manifest, "manifest")
    try:
        expected = prepare_practical_manifest(
            value["request"],
            attempt_id=value["attempt_id"],
            fixture_identity=value["fixture_identity"],
            fixture_acceptance_digest=value["evidence"]["fixture_acceptance"],
            trust=trust,
            closed_at=_parse_timestamp(value["closed_at"], "closed_at"),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise WorkflowContractError("practical manifest bindings are invalid") from exc
    if value != expected:
        raise WorkflowContractError(
            "practical manifest does not match its exact bindings"
        )
    return value


def _practical_evidence(
    manifest: Mapping[str, Any], trust: PracticalOfflineTrust, kinds: tuple[str, ...]
) -> None:
    for kind in kinds:
        if (
            trust.verify_evidence(kind, manifest["evidence"][kind], manifest["id"])
            is not True
        ):
            raise WorkflowContractError(
                "independent practical " + kind + " evidence denied"
            )


def prepare_practical_readiness(
    manifest: Mapping[str, Any], *, trust: PracticalOfflineTrust
) -> dict[str, Any]:
    value = _verified_practical_manifest(manifest, trust)
    _practical_evidence(
        value, trust, ("fixture_acceptance", "capability", "environment", "trust")
    )
    return _practical_record(
        "readiness",
        {
            "manifest_id": value["id"],
            "evidence_digest": _digest(value["evidence"]),
            "trust_digest": trust.digest,
            "closed_at": value["closed_at"],
        },
    )


def prepare_practical_approval(
    readiness: Mapping[str, Any],
    *,
    confirmation: str,
    approver_id: str,
    approved_at: datetime,
    workload_expires_at: datetime,
    cleanup_expires_at: datetime,
) -> dict[str, Any]:
    """Prepare one unsigned human approval body. Signing is external, not implied."""
    ready = _check_practical_record(readiness, "readiness")
    if (
        confirmation != ready["id"]
        or not isinstance(approver_id, str)
        or not approver_id
        or not _parse_timestamp(ready["closed_at"], "closed_at")
        < approved_at
        < workload_expires_at
        <= cleanup_expires_at
        or workload_expires_at > approved_at + timedelta(seconds=900)
    ):
        raise WorkflowContractError(
            "practical approval order, confirmation or limits invalid"
        )
    return _practical_record(
        "approval",
        {
            "manifest_id": ready["manifest_id"],
            "readiness_id": ready["id"],
            "approver_id": approver_id,
            "approved_at": _timestamp(approved_at),
            "workload_expires_at": _timestamp(workload_expires_at),
            "cleanup_expires_at": _timestamp(cleanup_expires_at),
            "scope": list(_PRACTICAL_SCOPE),
            "risk_acceptance": dict(_PRACTICAL_RISKS),
            "signature": None,
        },
    )


def _verify_practical_signature(record: Mapping[str, Any], public_key: bytes) -> None:
    from codequalitybench.pilot.harbor_ec2_activation import (
        activation_authority_signing_bytes,
    )

    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            _decode_base64url(record["signature"], 64, "practical signature"),
            activation_authority_signing_bytes(record),
        )
    except (InvalidSignature, ValueError) as exc:
        raise WorkflowContractError(
            "practical signature is not independently trusted"
        ) from exc


def _practical_chain(
    manifest: Mapping[str, Any],
    readiness: Mapping[str, Any],
    approval: Mapping[str, Any],
    trust: PracticalOfflineTrust,
    evaluation_time: datetime,
    *,
    cleanup: bool = False,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    value = _verified_practical_manifest(manifest, trust)
    ready = _check_practical_record(readiness, "readiness")
    expected = _practical_record(
        "readiness",
        {
            "manifest_id": value["id"],
            "evidence_digest": _digest(value["evidence"]),
            "trust_digest": trust.digest,
            "closed_at": value["closed_at"],
        },
    )
    if ready != expected:
        raise WorkflowContractError("practical readiness binding mismatch")
    approved = _check_practical_record(approval, "approval")
    unsigned = prepare_practical_approval(
        ready,
        confirmation=ready["id"],
        approver_id=approved["approver_id"],
        approved_at=_parse_timestamp(approved["approved_at"], "approved_at"),
        workload_expires_at=_parse_timestamp(
            approved["workload_expires_at"], "workload_expires_at"
        ),
        cleanup_expires_at=_parse_timestamp(
            approved["cleanup_expires_at"], "cleanup_expires_at"
        ),
    )
    body_fields = set(unsigned) - {"id", "signature"}
    if _canonical_bytes(
        {key: approved[key] for key in body_fields}
    ) != _canonical_bytes({key: unsigned[key] for key in body_fields}):
        raise WorkflowContractError("practical approval scope mismatch")
    _verify_practical_signature(approved, trust.approval_public_key)
    approved_at = _parse_timestamp(approved["approved_at"], "approved_at")
    cleanup_until = _parse_timestamp(
        approved["cleanup_expires_at"], "cleanup_expires_at"
    )
    if cleanup_until > approved_at + timedelta(
        seconds=value["request"]["bindings"]["resource_lifetime_seconds"]
    ):
        raise WorkflowContractError("practical cleanup exceeds resource lifetime")
    expiry = (
        cleanup_until
        if cleanup
        else _parse_timestamp(approved["workload_expires_at"], "workload_expires_at")
    )
    _timestamp(evaluation_time)
    if not approved_at <= evaluation_time < expiry:
        raise WorkflowContractError("practical effect approval is expired or early")
    # Expired workload/capability or unknown usage cannot revoke already-owned cleanup.
    kinds = (
        ("environment", "trust")
        if cleanup
        else ("fixture_acceptance", "capability", "environment", "trust")
    )
    _practical_evidence(value, trust, kinds)
    return value, ready, approved


def prepare_practical_admission(
    manifest: Mapping[str, Any],
    readiness: Mapping[str, Any],
    approval: Mapping[str, Any],
    *,
    trust: PracticalOfflineTrust,
    evaluation_time: datetime,
) -> dict[str, Any]:
    """Prepare distinct unsigned admission only after verifying the one approval."""
    value, ready, approved = _practical_chain(
        manifest, readiness, approval, trust, evaluation_time
    )
    return _practical_record(
        "admission",
        {
            "manifest_id": value["id"],
            "readiness_id": ready["id"],
            "approval_id": approved["id"],
            "admitted_at": _timestamp(evaluation_time),
            "workload_expires_at": approved["workload_expires_at"],
            "cleanup_expires_at": approved["cleanup_expires_at"],
            "signature": None,
        },
    )


def verify_practical_admission(
    manifest: Mapping[str, Any],
    readiness: Mapping[str, Any],
    approval: Mapping[str, Any],
    admission: Mapping[str, Any],
    *,
    trust: PracticalOfflineTrust,
    evaluation_time: datetime,
) -> dict[str, Any]:
    return _verify_practical_effect(
        manifest, readiness, approval, admission, trust, evaluation_time, cleanup=False
    )


def verify_practical_cleanup(
    manifest: Mapping[str, Any],
    readiness: Mapping[str, Any],
    approval: Mapping[str, Any],
    admission: Mapping[str, Any],
    *,
    trust: PracticalOfflineTrust,
    evaluation_time: datetime,
) -> dict[str, Any]:
    """Verify only current owned cleanup scope, never grant workload permission."""
    return _verify_practical_effect(
        manifest, readiness, approval, admission, trust, evaluation_time, cleanup=True
    )


def _verify_practical_effect(
    manifest: Mapping[str, Any],
    readiness: Mapping[str, Any],
    approval: Mapping[str, Any],
    admission: Mapping[str, Any],
    trust: PracticalOfflineTrust,
    evaluation_time: datetime,
    *,
    cleanup: bool,
) -> dict[str, Any]:
    value, ready, approved = _practical_chain(
        manifest, readiness, approval, trust, evaluation_time, cleanup=cleanup
    )
    admitted = _check_practical_record(admission, "admission")
    expected = {
        "manifest_id": value["id"],
        "readiness_id": ready["id"],
        "approval_id": approved["id"],
        "workload_expires_at": approved["workload_expires_at"],
        "cleanup_expires_at": approved["cleanup_expires_at"],
    }
    if any(admitted[key] != item for key, item in expected.items()):
        raise WorkflowContractError("practical admission binding mismatch")
    admitted_at = _parse_timestamp(admitted["admitted_at"], "admitted_at")
    if (
        not _parse_timestamp(approved["approved_at"], "approved_at")
        <= admitted_at
        < _parse_timestamp(approved["workload_expires_at"], "workload_expires_at")
        or admitted_at > evaluation_time
    ):
        raise WorkflowContractError("practical admission time mismatch")
    _verify_practical_signature(admitted, trust.admission_public_key)
    return value
