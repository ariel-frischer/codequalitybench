"""Pure offline assessment of cloud-runner admission and later approval.

This module validates only caller-supplied, credential-free mappings. It has no
cloud, network, credential, container, provider, model, agent, benchmark,
reservation, or billing capability. A successful result is structural evidence
only and never an executable authorization.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Callable, Mapping, MutableSet, Sequence
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from codequalitybench.aws_accounts import TARGET_ACCOUNT_ID
from codequalitybench.identity import IDENTITY_RE, content_digest, verify_identity
from codequalitybench.pilot.cloud_contracts import LaterUserApproval, SignedAdmission
from codequalitybench.pilot.cloud_policy import validate_cloud_runner_policy

_MAX_VALIDITY = timedelta(hours=24)
_PUBLIC_SMOKE_ACTIONS = frozenset(
    {"discovery", "plan", "apply", "ec2-ssh-launch", "harbor", "smoke", "pilot"}
)
_PUBLIC_SMOKE_MAX_FRESHNESS = timedelta(hours=1)
_PUBLIC_SMOKE_APPROVAL_SOURCES = frozenset(
    {"fresh-exact-user-approval", "synthetic-unaccepted-approval"}
)


@dataclass(frozen=True, slots=True)
class AdmissionExpectation:
    """Exact proposal values that admission and approval must repeat."""

    safety_policy_identity: str
    cloud_runner_policy_id: str
    topology_id: str
    environment_id: str
    ledger_binding_id: str
    study_id: str
    cell_ids: tuple[str, ...]
    artifact_contract_id: str
    max_concurrency: int
    infrastructure_cost_ceiling_usd: str
    network_policy_digest: str
    resource_policy_digest: str
    lifetime_cleanup_policy_digest: str
    attempts_per_cell: int = 1
    fallback_allowed: bool = False
    credit_bindings_digest: str | None = None
    credit_receipt_identity: str | None = None
    credit_ledger_identity: str | None = None
    credit_ledger_state_identity: str | None = None

    @classmethod
    def from_proposal(
        cls,
        proposal: Mapping[str, Any],
        *,
        artifact_contract_id: str,
        cell_ids: Sequence[str] | None = None,
    ) -> AdmissionExpectation:
        """Derive exact bindings without selecting defaults or alternate values."""

        policy = _mapping(proposal.get("policy"), "policy")
        topology = _mapping(proposal.get("topology"), "topology")
        environment = _mapping(proposal.get("environment"), "environment")
        ledger = _mapping(proposal.get("ledger_binding"), "ledger_binding")
        controller = _mapping(proposal.get("controller"), "controller")
        credit_value = proposal.get("credit_accounting")
        credit = (
            _mapping(credit_value, "credit_accounting")
            if credit_value is not None
            else None
        )
        if credit is not None and set(credit) != {
            "bindings_digest",
            "receipt_identity",
            "ledger_identity",
            "ledger_state_identity",
        }:
            raise ValueError("credit_accounting must contain exact immutable bindings")
        bound_cells = tuple(cell_ids or (str(controller.get("cell_id", "")),))
        return cls(
            safety_policy_identity=_string(
                policy.get("safety_policy_identity"), "safety_policy_identity"
            ),
            cloud_runner_policy_id=_string(policy.get("id"), "policy id"),
            topology_id=_string(topology.get("id"), "topology id"),
            environment_id=_string(environment.get("id"), "environment id"),
            ledger_binding_id=_string(ledger.get("id"), "ledger binding id"),
            study_id=_string(ledger.get("study_id"), "study id"),
            cell_ids=bound_cells,
            artifact_contract_id=_string(artifact_contract_id, "artifact contract id"),
            max_concurrency=_integer(ledger.get("max_concurrency"), "max_concurrency"),
            infrastructure_cost_ceiling_usd=_string(
                _mapping(ledger.get("study_limits"), "study_limits").get(
                    "infrastructure_cost_usd"
                ),
                "infrastructure cost ceiling",
            ),
            network_policy_digest=content_digest(
                _mapping(environment.get("network_policy"), "network_policy")
            ),
            resource_policy_digest=content_digest(
                _mapping(environment.get("resource_limits"), "resource_limits")
            ),
            lifetime_cleanup_policy_digest=content_digest(
                _mapping(
                    environment.get("lifetime_cleanup_policy"),
                    "lifetime_cleanup_policy",
                )
            ),
            credit_bindings_digest=(
                _string(credit.get("bindings_digest"), "credit bindings digest")
                if credit is not None
                else None
            ),
            credit_receipt_identity=(
                _string(credit.get("receipt_identity"), "credit receipt identity")
                if credit is not None
                else None
            ),
            credit_ledger_identity=(
                _string(credit.get("ledger_identity"), "credit ledger identity")
                if credit is not None
                else None
            ),
            credit_ledger_state_identity=(
                _string(
                    credit.get("ledger_state_identity"),
                    "credit ledger state identity",
                )
                if credit is not None
                else None
            ),
        )

    def bound_identities(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "safety_policy_identity": self.safety_policy_identity,
            "cloud_runner_policy_id": self.cloud_runner_policy_id,
            "topology_id": self.topology_id,
            "environment_id": self.environment_id,
            "ledger_binding_id": self.ledger_binding_id,
            "study_id": self.study_id,
            "cell_ids": list(self.cell_ids),
            "artifact_contract_id": self.artifact_contract_id,
        }
        if self.credit_bindings_digest is not None:
            result.update(
                {
                    "credit_bindings_digest": self.credit_bindings_digest,
                    "credit_receipt_identity": self.credit_receipt_identity,
                    "credit_ledger_identity": self.credit_ledger_identity,
                    "credit_ledger_state_identity": self.credit_ledger_state_identity,
                }
            )
        return result

    def cloud_bindings(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "cloud_runner_policy_id": self.cloud_runner_policy_id,
            "environment_id": self.environment_id,
            "ledger_binding_id": self.ledger_binding_id,
            "max_concurrency": self.max_concurrency,
            "infrastructure_cost_ceiling_usd": self.infrastructure_cost_ceiling_usd,
            "network_policy_digest": self.network_policy_digest,
            "resource_policy_digest": self.resource_policy_digest,
            "lifetime_cleanup_policy_digest": self.lifetime_cleanup_policy_digest,
            "cell_ids": list(self.cell_ids),
            "attempts_per_cell": self.attempts_per_cell,
            "fallback_allowed": self.fallback_allowed,
        }
        if self.credit_bindings_digest is not None:
            result.update(
                {
                    "credit_bindings_digest": self.credit_bindings_digest,
                    "credit_receipt_identity": self.credit_receipt_identity,
                    "credit_ledger_identity": self.credit_ledger_identity,
                    "credit_ledger_state_identity": self.credit_ledger_state_identity,
                }
            )
        return result


@dataclass(frozen=True, slots=True)
class AdmissionTrust:
    """Pinned synthetic or externally governed public verification material."""

    issuer_id: str
    public_key_base64: str
    public_key_fingerprint: str
    revoked: bool = False

    def key_bytes(self) -> bytes:
        try:
            key = base64.b64decode(self.public_key_base64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("admission public key is invalid") from exc
        if len(key) != 32:
            raise ValueError("admission public key must contain 32 bytes")
        fingerprint = f"sha256:{hashlib.sha256(key).hexdigest()}"
        if fingerprint != self.public_key_fingerprint:
            raise ValueError("admission public key fingerprint mismatch")
        return key


@dataclass(frozen=True, slots=True)
class CloudAdmissionDecision:
    """Sanitized deterministic result that never grants execution capability."""

    eligible: bool
    code: str
    message: str
    admission_id: str | None = None
    approval_id: str | None = None
    non_authorizing: bool = True
    executable: bool = False


@dataclass(frozen=True, slots=True)
class SmokeAdmissionDecision:
    """Independent operator-facing states for the prospective smoke pilot."""

    structurally_complete: bool
    code: str
    message: str
    proposal_status: str
    readiness_status: str
    admission_status: str
    approval_status: str
    execution_eligibility_status: str
    next_permitted_action: str
    readiness_id: str | None = None
    admission_id: str | None = None
    approval_id: str | None = None
    non_authorizing: bool = True
    executable: bool = False


_SMOKE_READINESS_FIELDS = {
    "id",
    "schema_version",
    "record_kind",
    "repository_revision",
    "revision_state",
    "proposal_digest",
    "bindings",
    "environment",
    "principal",
    "critical_cell",
    "signer",
    "validity",
    "non_authorizing",
}
_SMOKE_ADMISSION_FIELDS = {
    "id",
    "schema_version",
    "record_kind",
    "repository_revision",
    "readiness_digest",
    "signer",
    "replay_revocation",
    "non_authorizing_status",
}
_SMOKE_APPROVAL_FIELDS = {
    "id",
    "schema_version",
    "record_kind",
    "admission_id",
    "readiness_digest",
    "repository_revision",
    "critical_cell",
    "approved_at",
    "expires_at",
    "explicit_user_decision",
    "distinct_from_admission",
    "single_use",
    "non_substitutable",
}


def smoke_admission_signing_bytes(admission: Mapping[str, Any]) -> bytes:
    """Canonical bytes signed by a smoke admission, excluding cyclic fields."""

    payload = deepcopy(dict(admission))
    payload.pop("id", None)
    signer = payload.get("signer")
    if isinstance(signer, dict):
        signer.pop("signature", None)
    return json.dumps(
        payload,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def assess_smoke_admission(
    proposal: Mapping[str, Any],
    *,
    environment: Mapping[str, Any],
    principal: Mapping[str, Any],
    critical_cell: Mapping[str, Any],
    readiness: Mapping[str, Any] | None,
    admission: Mapping[str, Any] | None,
    approval: Mapping[str, Any] | None,
    trust: AdmissionTrust,
    repository_revision: str,
    landed_revisions: frozenset[str],
    active_policy_id: str | None,
    now: datetime,
    replay_nonces: MutableSet[str],
    protected_boundaries: Mapping[str, Callable[[], object]] | None = None,
    schema_root: Path | None = None,
) -> SmokeAdmissionDecision:
    """Validate the exact smoke authorization chain without granting capability."""

    del protected_boundaries
    from codequalitybench.pilot.cloud_policy import (
        validate_smoke_pilot_policy_proposal,
    )

    policy = validate_smoke_pilot_policy_proposal(proposal, schema_root=schema_root)
    if not policy.eligible:
        return _smoke_deny("SMOKE-PROPOSAL-INVALID", "proposal is not exact")
    if readiness is None:
        return _smoke_deny(
            "SMOKE-READINESS-REQUIRED",
            "finalized readiness is required",
            next_action="finalize-clean-landed-readiness",
        )
    if not isinstance(readiness, Mapping):
        return _smoke_deny(
            "SMOKE-READINESS-AMBIGUOUS", "readiness must be exactly one record"
        )
    if set(readiness) != _SMOKE_READINESS_FIELDS or not verify_identity(
        readiness, expected_kind="smoke-readiness-envelope"
    ):
        return _smoke_deny("SMOKE-READINESS-MALFORMED", "readiness is malformed")
    if not _exact_revision(repository_revision):
        return _smoke_deny(
            "SMOKE-READINESS-CLEAN-REVISION", "revision must be one exact commit"
        )
    revision_state = readiness.get("revision_state")
    if (
        readiness.get("repository_revision") != repository_revision
        or repository_revision not in landed_revisions
        or not isinstance(revision_state, Mapping)
        or revision_state
        != {
            "clean": True,
            "landed": True,
            "integration_branch": "dev",
        }
    ):
        return _smoke_deny(
            "SMOKE-READINESS-CLEAN-REVISION",
            "readiness must bind a clean landed dev revision",
        )

    proposal_digest = f"sha256:{str(proposal.get('id', '')).rsplit(':', 1)[-1]}"
    bindings = readiness.get("bindings")
    readiness_environment = readiness.get("environment")
    readiness_principal = readiness.get("principal")
    if (
        readiness.get("proposal_digest") != proposal_digest
        or readiness.get("critical_cell") != dict(critical_cell)
        or not isinstance(bindings, Mapping)
        or bindings.get("proposal_id") != proposal.get("id")
        or bindings.get("environment_id") != environment.get("id")
        or bindings.get("principal_binding_id") != principal.get("id")
        or not isinstance(readiness_environment, Mapping)
        or readiness_environment != {"environment_id": environment.get("id")}
        or not isinstance(readiness_principal, Mapping)
        or readiness_principal
        != {"principal_binding_id": principal.get("id"), "root_allowed": False}
        or critical_cell.get("revision") != repository_revision
    ):
        return _smoke_deny(
            "SMOKE-READINESS-BINDINGS", "readiness bindings do not match exactly"
        )

    current = _aware_utc(now)
    validity = readiness.get("validity")
    if current is None or not isinstance(validity, Mapping):
        return _smoke_deny("SMOKE-READINESS-FRESHNESS", "readiness time is invalid")
    if validity.get("revocation_checked") is not True:
        return _smoke_deny("SMOKE-READINESS-REVOKED", "revocation is unchecked")
    try:
        readiness_issued = _parse_time(validity["issued_at"])
        readiness_from = _parse_time(validity["valid_from"])
        readiness_expires = _parse_time(validity["expires_at"])
    except (KeyError, TypeError, ValueError):
        return _smoke_deny("SMOKE-READINESS-FRESHNESS", "readiness time is invalid")
    if not (
        readiness_issued <= readiness_from <= current < readiness_expires
        and readiness_expires - readiness_from <= _MAX_VALIDITY
    ):
        return _smoke_deny("SMOKE-READINESS-FRESHNESS", "readiness is stale")

    readiness_id = str(readiness["id"])
    readiness_digest = content_digest(readiness)
    if admission is None:
        return _smoke_deny(
            "SMOKE-ADMISSION-REQUIRED",
            "fresh signed admission is required",
            readiness_status="finalized-clean-landed",
            readiness_id=readiness_id,
            next_action="obtain-fresh-signed-admission",
        )
    if (
        not isinstance(admission, Mapping)
        or set(admission) != _SMOKE_ADMISSION_FIELDS
        or not verify_identity(admission, expected_kind="smoke-signed-admission")
    ):
        return _smoke_deny("SMOKE-ADMISSION-MALFORMED", "admission is malformed")
    if admission.get("repository_revision") != repository_revision:
        return _smoke_deny("SMOKE-ADMISSION-REVISION", "admission revision mismatch")
    if admission.get("readiness_digest") != readiness_digest:
        return _smoke_deny("SMOKE-ADMISSION-READINESS", "admission readiness mismatch")

    signer = admission.get("signer")
    replay = admission.get("replay_revocation")
    if not isinstance(signer, Mapping) or not isinstance(replay, Mapping):
        return _smoke_deny("SMOKE-ADMISSION-MALFORMED", "admission is malformed")
    if trust.revoked or replay.get("revocation_checked") is not True:
        return _smoke_deny("SMOKE-ADMISSION-REVOKED", "admission signer is revoked")
    if (
        signer.get("issuer_id") != trust.issuer_id
        or signer.get("public_key_fingerprint") != trust.public_key_fingerprint
        or signer.get("algorithm") != "ed25519"
    ):
        return _smoke_deny("SMOKE-ADMISSION-SIGNER", "admission signer mismatch")
    freshness = replay.get("freshness")
    if not isinstance(freshness, Mapping):
        return _smoke_deny("SMOKE-ADMISSION-FRESHNESS", "admission time is invalid")
    try:
        issued = _parse_time(freshness["issued_at"])
        valid_from = _parse_time(freshness["valid_from"])
        expires = _parse_time(freshness["expires_at"])
    except (KeyError, TypeError, ValueError):
        return _smoke_deny("SMOKE-ADMISSION-FRESHNESS", "admission time is invalid")
    if not (
        readiness_from <= issued <= valid_from <= current < expires <= readiness_expires
        and expires - valid_from <= _MAX_VALIDITY
    ):
        return _smoke_deny("SMOKE-ADMISSION-FRESHNESS", "admission is not fresh")
    nonce = freshness.get("nonce")
    if not isinstance(nonce, str) or nonce in replay_nonces:
        return _smoke_deny("SMOKE-ADMISSION-REPLAY", "admission nonce was consumed")
    try:
        signature = base64.b64decode(str(signer["signature"]), validate=True)
        Ed25519PublicKey.from_public_bytes(trust.key_bytes()).verify(
            signature, smoke_admission_signing_bytes(admission)
        )
    except (KeyError, ValueError, binascii.Error, InvalidSignature):
        return _smoke_deny(
            "SMOKE-ADMISSION-SIGNATURE", "admission signature is invalid"
        )

    admission_id = str(admission["id"])
    if approval is None:
        return _smoke_deny(
            "SMOKE-APPROVAL-REQUIRED",
            "distinct later user approval is required",
            readiness_status="finalized-clean-landed",
            admission_status="valid-fresh-single-use",
            readiness_id=readiness_id,
            admission_id=admission_id,
            next_action="obtain-distinct-later-user-approval",
        )
    if (
        not isinstance(approval, Mapping)
        or set(approval) != _SMOKE_APPROVAL_FIELDS
        or not verify_identity(approval, expected_kind="later-smoke-user-approval")
    ):
        return _smoke_deny("SMOKE-APPROVAL-MALFORMED", "approval is malformed")
    if approval.get("admission_id") != admission_id:
        return _smoke_deny("SMOKE-APPROVAL-ADMISSION", "approval admission mismatch")
    if approval.get("repository_revision") != repository_revision:
        return _smoke_deny("SMOKE-APPROVAL-REVISION", "approval revision mismatch")
    if (
        approval.get("readiness_digest") != readiness_digest
        or approval.get("critical_cell") != dict(critical_cell)
        or approval.get("distinct_from_admission") is not True
        or approval.get("single_use") is not True
        or approval.get("non_substitutable") is not True
    ):
        return _smoke_deny("SMOKE-APPROVAL-BINDINGS", "approval bindings mismatch")
    try:
        approved_at = _parse_time(approval["approved_at"])
        approval_expires = _parse_time(approval["expires_at"])
    except (KeyError, TypeError, ValueError):
        return _smoke_deny("SMOKE-APPROVAL-FRESHNESS", "approval time is invalid")
    if not (
        valid_from <= approved_at <= current < approval_expires <= expires
        and approval_expires - approved_at <= _MAX_VALIDITY
    ):
        return _smoke_deny("SMOKE-APPROVAL-FRESHNESS", "approval is not fresh")

    replay_nonces.add(nonce)
    exact_policy_active = active_policy_id == proposal.get("id")
    return SmokeAdmissionDecision(
        structurally_complete=True,
        code=(
            "SMOKE-AUTHORIZATION-CHAIN-COMPLETE"
            if exact_policy_active
            else "SMOKE-AUTHORIZATION-CHAIN-NON-AUTHORIZING"
        ),
        message="exact artifacts match; this validator grants no execution capability",
        proposal_status="inactive-non-authorizing",
        readiness_status="finalized-clean-landed",
        admission_status="valid-fresh-single-use",
        approval_status="valid-distinct-later-approval",
        execution_eligibility_status=(
            "eligible-for-protected-preflight"
            if exact_policy_active
            else "denied-active-policy-mismatch"
        ),
        next_permitted_action=(
            "perform-separately-authorized-protected-preflight"
            if exact_policy_active
            else "review-and-activate-exact-policy-separately"
        ),
        readiness_id=readiness_id,
        admission_id=admission_id,
        approval_id=str(approval["id"]),
    )


def _smoke_deny(
    code: str,
    message: str,
    *,
    readiness_status: str = "missing-or-invalid",
    admission_status: str = "missing-or-invalid",
    approval_status: str = "missing-or-invalid",
    readiness_id: str | None = None,
    admission_id: str | None = None,
    next_action: str = "correct-invalid-artifact-offline",
) -> SmokeAdmissionDecision:
    return SmokeAdmissionDecision(
        structurally_complete=False,
        code=code,
        message=message,
        proposal_status="inactive-non-authorizing",
        readiness_status=readiness_status,
        admission_status=admission_status,
        approval_status=approval_status,
        execution_eligibility_status="denied",
        next_permitted_action=next_action,
        readiness_id=readiness_id,
        admission_id=admission_id,
    )


_CREDIT_ADMISSION_FIELDS = {
    "account_fingerprint",
    "receipt_id",
    "effective_ceiling_id",
    "reservation_ledger_id",
    "reservation_state_id",
    "signer_id",
    "canonical_unit",
    "effective_ceiling",
    "receipt_validated",
    "fresh",
    "official_measurement",
    "account_specific",
    "signature_verified",
    "validity_checked",
    "revocation_checked",
    "replay_protected",
    "readiness_bound",
    "admission_bound",
    "approval_bound",
    "secret_free",
}


def assess_shared_credit_guard_binding(
    binding: Mapping[str, Any], *, expectation: Mapping[str, Any]
) -> CloudAdmissionDecision:
    """Bind an already validated shared credit graph without revalidating receipts.

    The caller supplies identity-only results from feature 015. This function has
    no signer, replay-registry, ledger, credential, or provider capability.
    """

    if (
        not isinstance(binding, Mapping)
        or not isinstance(expectation, Mapping)
        or set(binding) != _CREDIT_ADMISSION_FIELDS
        or set(expectation) != _CREDIT_ADMISSION_FIELDS
        or dict(binding) != dict(expectation)
    ):
        return _deny(
            "CLOUD-CREDIT-BINDING-MISMATCH",
            "shared credit identities must match readiness, admission, and approval exactly",
        )
    account = binding["account_fingerprint"]
    if not isinstance(account, str) or any(
        marker in account.lower()
        for marker in ("bearer", "oauth", "token", "secret", "password", "@")
    ):
        return _deny(
            "CLOUD-CREDIT-BINDING-SECRET",
            "shared credit bindings must contain no credential-shaped account data",
        )
    identity_fields = (
        "receipt_id",
        "effective_ceiling_id",
        "reservation_ledger_id",
        "reservation_state_id",
        "signer_id",
    )
    required_true = _CREDIT_ADMISSION_FIELDS - {
        "account_fingerprint",
        *identity_fields,
        "canonical_unit",
        "effective_ceiling",
    }
    if (
        any(
            not isinstance(binding[field], str)
            or IDENTITY_RE.fullmatch(binding[field]) is None
            for field in identity_fields
        )
        or binding["canonical_unit"] != "provider-credit-unit"
        or isinstance(binding["effective_ceiling"], bool)
        or not isinstance(binding["effective_ceiling"], int)
        or binding["effective_ceiling"] <= 0
        or any(binding[field] is not True for field in required_true)
    ):
        return _deny(
            "CLOUD-CREDIT-BINDING-MISMATCH",
            "shared credit validation and authorization bindings are incomplete",
        )
    return CloudAdmissionDecision(
        eligible=True,
        code="CLOUD-CREDIT-BINDING-ELIGIBLE-NON-AUTHORIZING",
        message="shared credit identities match; execution remains separately denied",
    )


def admission_signing_bytes(admission: Mapping[str, Any]) -> bytes:
    """Return canonical bytes covered by the Ed25519 signature.

    The content identity and signature fields are excluded to avoid a cyclic
    representation. Every other admission field remains signed.
    """

    payload = deepcopy(dict(admission))
    payload.pop("id", None)
    signer = payload.get("signer")
    if isinstance(signer, dict):
        signer.pop("signature", None)
    return json.dumps(
        payload,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def assess_cloud_admission(
    proposal: Mapping[str, Any],
    *,
    expectation: AdmissionExpectation,
    admission: Mapping[str, Any] | None,
    approval: Mapping[str, Any] | None,
    trust: AdmissionTrust,
    repository_revision: str,
    now: datetime,
    replay_nonces: MutableSet[str],
    protected_boundaries: Mapping[str, Callable[[], object]] | None = None,
) -> CloudAdmissionDecision:
    """Assess exact admission and later approval without crossing a boundary."""

    del (
        protected_boundaries
    )  # capability-shaped sentinels are intentionally never called
    policy_decision = validate_cloud_runner_policy(proposal)
    if not policy_decision.eligible:
        return _deny(
            "CLOUD-ADMISSION-POLICY", "cloud policy is not structurally eligible"
        )
    if not _exact_revision(repository_revision):
        return _deny(
            "CLOUD-ADMISSION-REVISION", "repository revision must be one exact commit"
        )
    try:
        observed = AdmissionExpectation.from_proposal(
            proposal,
            artifact_contract_id=expectation.artifact_contract_id,
            cell_ids=expectation.cell_ids,
        )
    except (TypeError, ValueError):
        return _deny("CLOUD-ADMISSION-BINDINGS", "proposal bindings are incomplete")
    if observed != expectation:
        return _deny(
            "CLOUD-ADMISSION-BINDINGS", "proposal bindings do not match expectation"
        )
    if admission is None:
        return _deny("CLOUD-ADMISSION-REQUIRED", "fresh signed admission is required")
    if approval is None:
        return _deny(
            "CLOUD-APPROVAL-REQUIRED", "separate later user approval is required"
        )

    try:
        admission_record = SignedAdmission.from_dict(admission)
    except (TypeError, ValueError):
        return _deny("CLOUD-ADMISSION-MALFORMED", "signed admission is malformed")
    admission_value = admission_record.to_dict()
    if admission_value["repository_revision"] != repository_revision:
        return _deny("CLOUD-ADMISSION-REVISION", "signed admission revision mismatch")
    if admission_value["bound_identities"] != expectation.bound_identities():
        return _deny("CLOUD-ADMISSION-BINDINGS", "signed admission bindings mismatch")

    signer = _mapping(admission_value["signer"], "signer")
    if trust.revoked or signer.get("revocation_checked") is not True:
        return _deny(
            "CLOUD-ADMISSION-REVOKED", "admission signer is revoked or unchecked"
        )
    if signer.get("issuer_id") != trust.issuer_id:
        return _deny("CLOUD-ADMISSION-SIGNER", "admission signer mismatch")
    if signer.get("public_key_fingerprint") != trust.public_key_fingerprint:
        return _deny("CLOUD-ADMISSION-SIGNER", "admission key fingerprint mismatch")

    current = _aware_utc(now)
    if current is None:
        return _deny("CLOUD-ADMISSION-TIME", "assessment time must be timezone-aware")
    freshness = _mapping(admission_value["freshness"], "freshness")
    try:
        issued = _parse_time(freshness["issued_at"])
        valid_from = _parse_time(freshness["valid_from"])
        expires = _parse_time(freshness["expires_at"])
    except (KeyError, TypeError, ValueError):
        return _deny("CLOUD-ADMISSION-FRESHNESS", "admission freshness is invalid")
    if not (issued <= valid_from <= current < expires):
        return _deny(
            "CLOUD-ADMISSION-FRESHNESS", "admission is early, stale, or expired"
        )
    if expires - valid_from > _MAX_VALIDITY:
        return _deny("CLOUD-ADMISSION-FRESHNESS", "admission validity is too broad")
    nonce = freshness.get("nonce")
    if not isinstance(nonce, str) or nonce in replay_nonces:
        return _deny("CLOUD-ADMISSION-REPLAY", "admission nonce was already consumed")

    try:
        signature = base64.b64decode(str(signer["signature"]), validate=True)
        Ed25519PublicKey.from_public_bytes(trust.key_bytes()).verify(
            signature, admission_signing_bytes(admission_value)
        )
    except (KeyError, ValueError, binascii.Error, InvalidSignature):
        return _deny("CLOUD-ADMISSION-SIGNATURE", "admission signature is invalid")

    try:
        approval_record = LaterUserApproval.from_dict(approval)
    except (TypeError, ValueError):
        return _deny("CLOUD-APPROVAL-MALFORMED", "later user approval is malformed")
    approval_value = approval_record.to_dict()
    if approval_value["admission_id"] != admission_record.identity:
        return _deny("CLOUD-APPROVAL-ADMISSION", "later approval admission mismatch")
    if approval_value["repository_revision"] != repository_revision:
        return _deny("CLOUD-APPROVAL-REVISION", "later approval revision mismatch")
    if approval_value["cloud_bindings"] != expectation.cloud_bindings():
        return _deny("CLOUD-APPROVAL-BINDINGS", "later approval bindings mismatch")
    try:
        approved_at = _parse_time(approval_value["approved_at"])
        approval_expires = _parse_time(approval_value["expires_at"])
    except (TypeError, ValueError):
        return _deny("CLOUD-APPROVAL-FRESHNESS", "later approval freshness is invalid")
    if not (valid_from <= approved_at <= current < approval_expires):
        return _deny(
            "CLOUD-APPROVAL-FRESHNESS", "later approval is early, stale, or expired"
        )
    if approval_expires - approved_at > _MAX_VALIDITY:
        return _deny("CLOUD-APPROVAL-FRESHNESS", "later approval validity is too broad")

    replay_nonces.add(nonce)
    return CloudAdmissionDecision(
        eligible=True,
        code="CLOUD-ADMISSION-COMPLETE-NON-EXECUTING",
        message="exact admission and later approval are structurally complete; execution remains unavailable",
        admission_id=admission_record.identity,
        approval_id=approval_record.identity,
    )


def _deny(code: str, message: str) -> CloudAdmissionDecision:
    return CloudAdmissionDecision(eligible=False, code=code, message=message)


def _mapping(value: object, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{name} must be a mapping")
    return value


def _string(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _integer(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an integer")
    return value


def _exact_revision(value: str) -> bool:
    return len(value) == 40 and all(
        character in "0123456789abcdef" for character in value
    )


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z") or "." in value:
        raise ValueError("time must be UTC RFC 3339 whole seconds")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("time must include a timezone")
    return parsed.astimezone(UTC)


def _aware_utc(value: datetime) -> datetime | None:
    if value.tzinfo is None:
        return None
    return value.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class PublicEC2SmokeAdmissionDecision:
    """A deterministic, sanitized decision that cannot grant execution capability."""

    action: str
    admitted: bool
    executable: bool
    non_authorizing: bool
    code: str
    message: str
    policy_id: str | None = None
    review_id: str | None = None
    approval_id: str | None = None


def assess_public_ec2_smoke_action(
    *,
    action: str,
    proposal: Mapping[str, Any],
    binding: Mapping[str, Any],
    policy: Mapping[str, Any] | None,
    review: Mapping[str, Any] | None,
    approval: Mapping[str, Any] | None,
    repository_revision: str,
    now: datetime,
    attempt_number: int,
    protected_boundaries: Mapping[str, Callable[..., Any]] | None = None,
) -> PublicEC2SmokeAdmissionDecision:
    """Assess exact public-smoke authority using local data and no protected ports.

    ``protected_boundaries`` is accepted only so tests and future callers can prove
    denial occurs before any credential, provider, network, or runner boundary. It
    is deliberately never inspected or invoked.
    """

    del protected_boundaries
    if action not in _PUBLIC_SMOKE_ACTIONS:
        return _public_smoke_deny(
            action, "ACTION", "requested action is not in the closed action set"
        )
    if attempt_number != 1:
        return _public_smoke_deny(
            action, "ATTEMPT", "only the first exact action attempt is eligible"
        )
    current = _aware_utc(now)
    if current is None:
        return _public_smoke_deny(action, "TIME", "assessment time must be aware UTC")
    if not isinstance(repository_revision, str) or not _exact_revision(
        repository_revision
    ):
        return _public_smoke_deny(
            action, "REVISION", "repository revision must be one exact commit"
        )

    proposal_value = _public_smoke_record(
        action,
        proposal,
        "PROPOSAL",
        frozenset(
            {
                "schema_version",
                "record_kind",
                "proposal_revision",
                "authority_state",
                "account_id",
                "region",
                "ceilings",
                "id",
            }
        ),
        "public-ip-smoke-proposal",
    )
    if isinstance(proposal_value, PublicEC2SmokeAdmissionDecision):
        return proposal_value
    if proposal_value.get("authority_state") != "inactive-non-authorizing":
        return _public_smoke_deny(
            action, "PROPOSAL-AUTHORITY", "proposal authority state is invalid"
        )
    if (
        proposal_value.get("account_id") != TARGET_ACCOUNT_ID
        or proposal_value.get("region") != "us-east-1"
    ):
        return _public_smoke_deny(
            action, "PROPOSAL-SCOPE", "proposal scope does not match the closed target"
        )
    proposal_id = str(proposal_value["id"])

    binding_value = _public_smoke_record(
        action,
        binding,
        "BINDING",
        frozenset(
            {
                "schema_version",
                "record_kind",
                "proposal_id",
                "coordinator_identity_binding_id",
                "repository_revision",
                "account_id",
                "region",
                "lease_minutes",
                "infrastructure_budget_usd",
                "fallback_allowed",
                "id",
            }
        ),
        "immutable-public-smoke-binding",
    )
    if isinstance(binding_value, PublicEC2SmokeAdmissionDecision):
        return binding_value
    if (
        binding_value.get("proposal_id") != proposal_id
        or binding_value.get("repository_revision") != repository_revision
        or binding_value.get("account_id") != proposal_value.get("account_id")
        or binding_value.get("region") != proposal_value.get("region")
    ):
        return _public_smoke_deny(
            action, "BINDING-MISMATCH", "immutable binding does not match the proposal"
        )
    if binding_value.get("fallback_allowed") is not False:
        return _public_smoke_deny(
            action, "BINDING-FALLBACK", "immutable binding must prohibit fallback"
        )
    binding_id = str(binding_value["id"])

    if policy is None:
        return _public_smoke_deny(action, "POLICY-ABSENT", "action policy is required")
    policy_value = _public_smoke_record(
        action,
        policy,
        "POLICY",
        frozenset(
            {
                "proposal_id",
                "binding_id",
                "repository_revision",
                "action",
                "authority_state",
                "issued_at",
                "expires_at",
                "attempts_allowed",
                "fallback_allowed",
                "id",
            }
        ),
        "public-smoke-action-policy",
    )
    if isinstance(policy_value, PublicEC2SmokeAdmissionDecision):
        return policy_value
    policy_link_error = _public_smoke_links(
        action,
        policy_value,
        proposal_id=proposal_id,
        binding_id=binding_id,
        repository_revision=repository_revision,
    )
    if policy_link_error is not None:
        return policy_link_error
    if policy_value.get("action") != action:
        return _public_smoke_deny(
            action, "POLICY-ACTION", "policy is not exact for the requested action"
        )
    if policy_value.get("attempts_allowed") != 1:
        return _public_smoke_deny(
            action, "POLICY-ATTEMPTS", "policy must allow exactly one attempt"
        )
    if policy_value.get("fallback_allowed") is not False:
        return _public_smoke_deny(
            action, "POLICY-FALLBACK", "policy must prohibit fallback"
        )
    policy_times = _public_smoke_times(
        action,
        "POLICY",
        policy_value.get("issued_at"),
        policy_value.get("expires_at"),
        current,
    )
    if isinstance(policy_times, PublicEC2SmokeAdmissionDecision):
        return policy_times
    policy_issued, _policy_expires = policy_times
    policy_id = str(policy_value["id"])

    if review is None:
        return _public_smoke_deny(
            action, "REVIEW-ABSENT", "independent review is required"
        )
    review_value = _public_smoke_record(
        action,
        review,
        "REVIEW",
        frozenset(
            {
                "proposal_id",
                "binding_id",
                "policy_id",
                "repository_revision",
                "action",
                "independent",
                "status",
                "reviewed_at",
                "expires_at",
                "id",
            }
        ),
        "public-smoke-action-review",
    )
    if isinstance(review_value, PublicEC2SmokeAdmissionDecision):
        return review_value
    review_link_error = _public_smoke_links(
        action,
        review_value,
        proposal_id=proposal_id,
        binding_id=binding_id,
        repository_revision=repository_revision,
        policy_id=policy_id,
    )
    if review_link_error is not None:
        return review_link_error
    if review_value.get("action") != action:
        return _public_smoke_deny(
            action, "REVIEW-ACTION", "review is not exact for the requested action"
        )
    if (
        review_value.get("independent") is not True
        or review_value.get("status") != "approved"
    ):
        return _public_smoke_deny(
            action, "REVIEW-INDEPENDENCE", "review must be independent and approved"
        )
    review_times = _public_smoke_times(
        action,
        "REVIEW",
        review_value.get("reviewed_at"),
        review_value.get("expires_at"),
        current,
        not_before=policy_issued,
    )
    if isinstance(review_times, PublicEC2SmokeAdmissionDecision):
        return review_times
    reviewed_at, _review_expires = review_times
    review_id = str(review_value["id"])

    if approval is None:
        return _public_smoke_deny(
            action, "APPROVAL-ABSENT", "fresh exact approval is required"
        )
    approval_value = _public_smoke_record(
        action,
        approval,
        "APPROVAL",
        frozenset(
            {
                "proposal_id",
                "binding_id",
                "policy_id",
                "review_id",
                "repository_revision",
                "action",
                "source",
                "approved_at",
                "expires_at",
                "attempts_allowed",
                "fallback_allowed",
                "id",
            }
        ),
        "public-smoke-action-approval",
    )
    if isinstance(approval_value, PublicEC2SmokeAdmissionDecision):
        return approval_value
    approval_link_error = _public_smoke_links(
        action,
        approval_value,
        proposal_id=proposal_id,
        binding_id=binding_id,
        repository_revision=repository_revision,
        policy_id=policy_id,
        review_id=review_id,
    )
    if approval_link_error is not None:
        return approval_link_error
    if approval_value.get("action") != action:
        return _public_smoke_deny(
            action, "APPROVAL-ACTION", "approval is not exact for the requested action"
        )
    if approval_value.get("source") not in _PUBLIC_SMOKE_APPROVAL_SOURCES:
        return _public_smoke_deny(
            action,
            "APPROVAL-SOURCE",
            "approval cannot be inferred from preparation, tests, or prior intent",
        )
    if approval_value.get("attempts_allowed") != 1:
        return _public_smoke_deny(
            action, "APPROVAL-ATTEMPTS", "approval must allow exactly one attempt"
        )
    if approval_value.get("fallback_allowed") is not False:
        return _public_smoke_deny(
            action, "APPROVAL-FALLBACK", "approval must prohibit fallback"
        )
    approval_times = _public_smoke_times(
        action,
        "APPROVAL",
        approval_value.get("approved_at"),
        approval_value.get("expires_at"),
        current,
        not_before=reviewed_at,
    )
    if isinstance(approval_times, PublicEC2SmokeAdmissionDecision):
        return approval_times

    # The current proposal and its synthetic fixtures are explicitly inert. Even
    # an exact structural chain is evidence for review only, never authorization.
    return PublicEC2SmokeAdmissionDecision(
        action=action,
        admitted=False,
        executable=False,
        non_authorizing=True,
        code="PUBLIC-EC2-SMOKE-NON-AUTHORIZING",
        message="exact local artifacts remain inactive and cannot authorize execution",
        policy_id=policy_id,
        review_id=review_id,
        approval_id=str(approval_value["id"]),
    )


def _public_smoke_record(
    action: str,
    value: object,
    label: str,
    fields: frozenset[str],
    identity_kind: str,
) -> Mapping[str, Any] | PublicEC2SmokeAdmissionDecision:
    if not isinstance(value, Mapping):
        return _public_smoke_deny(
            action, f"{label}-TYPE", f"{label.lower()} must be an object"
        )
    if frozenset(value) != fields:
        return _public_smoke_deny(
            action,
            f"{label}-FIELDS",
            f"{label.lower()} fields must match the closed contract",
        )
    if not verify_identity(value, expected_kind=identity_kind):
        return _public_smoke_deny(
            action, f"{label}-IDENTITY", f"{label.lower()} identity is invalid"
        )
    return value


def _public_smoke_links(
    action: str,
    value: Mapping[str, Any],
    *,
    proposal_id: str,
    binding_id: str,
    repository_revision: str,
    policy_id: str | None = None,
    review_id: str | None = None,
) -> PublicEC2SmokeAdmissionDecision | None:
    expected: dict[str, str] = {
        "proposal_id": proposal_id,
        "binding_id": binding_id,
        "repository_revision": repository_revision,
    }
    if policy_id is not None:
        expected["policy_id"] = policy_id
    if review_id is not None:
        expected["review_id"] = review_id
    for field, expected_value in expected.items():
        if value.get(field) != expected_value:
            return _public_smoke_deny(
                action,
                f"{field.upper().replace('_', '-')}-MISMATCH",
                f"{field.replace('_', ' ')} does not match the immutable chain",
            )
    return None


def _public_smoke_times(
    action: str,
    label: str,
    issued_value: object,
    expires_value: object,
    current: datetime,
    *,
    not_before: datetime | None = None,
) -> tuple[datetime, datetime] | PublicEC2SmokeAdmissionDecision:
    try:
        issued = _parse_time(issued_value)
        expires = _parse_time(expires_value)
    except (TypeError, ValueError):
        return _public_smoke_deny(
            action,
            f"{label}-TIME",
            f"{label.lower()} times must be strict UTC timestamps",
        )
    if not_before is not None and issued < not_before:
        return _public_smoke_deny(
            action, f"{label}-ORDER", f"{label.lower()} predates its prerequisite"
        )
    if not (issued <= current < expires):
        return _public_smoke_deny(
            action, f"{label}-EXPIRED", f"{label.lower()} is early, stale, or expired"
        )
    if current - issued > _PUBLIC_SMOKE_MAX_FRESHNESS:
        return _public_smoke_deny(
            action, f"{label}-STALE", f"{label.lower()} is not fresh"
        )
    if expires - issued > _PUBLIC_SMOKE_MAX_FRESHNESS:
        return _public_smoke_deny(
            action, f"{label}-EXPIRY", f"{label.lower()} validity is too broad"
        )
    return issued, expires


def _public_smoke_deny(
    action: str, code: str, message: str
) -> PublicEC2SmokeAdmissionDecision:
    return PublicEC2SmokeAdmissionDecision(
        action=action,
        admitted=False,
        executable=False,
        non_authorizing=True,
        code=f"PUBLIC-EC2-SMOKE-{code}",
        message=message,
    )


__all__ = [
    "AdmissionExpectation",
    "AdmissionTrust",
    "CloudAdmissionDecision",
    "PublicEC2SmokeAdmissionDecision",
    "SmokeAdmissionDecision",
    "admission_signing_bytes",
    "assess_cloud_admission",
    "assess_public_ec2_smoke_action",
    "assess_smoke_admission",
    "smoke_admission_signing_bytes",
]
