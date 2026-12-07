from __future__ import annotations

import base64
import binascii
import fcntl
import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from codequalitybench.pilot.approval import IssuerTrust, SignedApprovalReceipt
from codequalitybench.pilot.live_policy import (
    LIVE_PACKAGE_IDENTITY as PRIVATE_PACKAGE_IDENTITY,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_ID as PRIVATE_PILOT_ID,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_POLICY as PRIVATE_PILOT_POLICY,
)
from codequalitybench.pilot.policy import PilotDenied, select_cell, select_policy
from codequalitybench.pilot.readiness import (
    RevisionBoundReadinessReceipt,
    StudyReadinessBindings,
)
from codequalitybench.validation.private_pilot_contract import AuthorizedCell


def admit_private_pilot(
    *,
    request: Mapping[str, object],
    policy_digest: str,
    activation: ActivationRecord | None,
    readiness: RevisionBoundReadinessReceipt | None,
    approval: SignedApprovalReceipt | None,
    issuer_trust: IssuerTrust | None,
    readiness_dependent_identities: tuple[str, ...],
    readiness_check_digests: Mapping[str, str],
    readiness_study_bindings: StudyReadinessBindings,
    now: datetime,
) -> AuthorizedCell:
    """Validate every authority input and return a cell without side effects.

    Callers must invoke this function before credential access, provider
    discovery, attempt reservation, container startup, or any workload action.
    """

    select_policy(request.get("policy_id"), policy_digest)
    if activation is None:
        raise PilotDenied("private-pilot-v1 activation record is required")
    activation.validate()
    if activation.policy_digest != policy_digest:
        raise PilotDenied("activation does not match policy digest")
    if readiness is None:
        raise PilotDenied("matching non-authorizing readiness is required")
    readiness.assert_matches(
        policy_digest=policy_digest,
        package_identity=activation.package_identity,
        repository_revision=activation.repository_revision,
        activation_digest=activation.activation_digest,
        dependent_identities=readiness_dependent_identities,
        check_digests=readiness_check_digests,
        study_bindings=readiness_study_bindings,
        now=now,
    )
    if approval is None or issuer_trust is None:
        raise PilotDenied("one separate external approval signature is required")
    approval_request = approval.request
    expected = (
        policy_digest,
        activation.package_identity,
        activation.repository_revision,
        readiness.receipt_digest,
        readiness.study_bindings.bindings_digest,
        readiness.study_bindings.matrix_digest,
        tuple(cell.digest for cell in PRIVATE_PILOT_POLICY.cells),
        readiness.study_bindings.task_lifecycle_identities,
        readiness.study_bindings.retained_result_identities,
        readiness.study_bindings.controls_digest,
        readiness.study_bindings.budgets_digest,
        issuer_trust.public_key_fingerprint,
        issuer_trust.revocation_snapshot_digest,
        issuer_trust.revocation_snapshot_at,
    )
    actual = (
        approval_request.policy_digest,
        approval_request.package_identity,
        approval_request.repository_revision,
        approval_request.readiness_digest,
        approval_request.readiness_bindings_digest,
        approval_request.matrix_digest,
        approval_request.cell_identities,
        approval_request.task_lifecycle_identities,
        approval_request.retained_result_identities,
        approval_request.controls_digest,
        approval_request.budgets_digest,
        approval_request.public_key_fingerprint,
        approval_request.revocation_snapshot_digest,
        approval_request.revocation_snapshot_at,
    )
    if actual != expected:
        raise PilotDenied("approval request does not match activation and readiness")
    created_at = datetime.fromisoformat(readiness.created_at)
    approval.verify(issuer_trust, now=now, readiness_created_at=created_at)
    cell_fields = set(AuthorizedCell.__dataclass_fields__)
    expected_request_fields = cell_fields | {"policy_id"}
    if set(request) != expected_request_fields:
        raise PilotDenied("admission request must contain the exact cell field set")
    cell_request = {key: value for key, value in request.items() if key in cell_fields}
    cell = select_cell(cell_request)
    if cell.digest not in approval_request.cell_identities:
        raise PilotDenied("cell is outside the external approval scope")
    return cell


class ManifestError(ValueError):
    """Raised when a pilot request drifts from the sole authorized tuple."""


class AttemptLimitReached(RuntimeError):
    """Raised when the lifetime pilot attempt budget is exhausted."""


@dataclass(frozen=True, slots=True)
class ActivationRecord:
    """Immutable non-authorizing binding required before admission."""

    policy_id: str
    policy_digest: str
    package_identity: str
    repository_revision: str
    tuple_digest: str
    execution_authorized: bool
    activation_digest: str

    @classmethod
    def create(
        cls,
        *,
        policy_digest: str,
        package_identity: str,
        repository_revision: str,
    ) -> ActivationRecord:
        if policy_digest != PRIVATE_PILOT_POLICY.digest:
            raise PilotDenied("activation policy digest mismatch")
        if package_identity != PRIVATE_PACKAGE_IDENTITY:
            raise PilotDenied("activation package identity mismatch")
        if len(repository_revision) != 40 or any(
            c not in "0123456789abcdef" for c in repository_revision
        ):
            raise PilotDenied("activation repository revision is invalid")
        body = {
            "policy_id": PRIVATE_PILOT_ID,
            "policy_digest": policy_digest,
            "package_identity": package_identity,
            "repository_revision": repository_revision,
            "tuple_digest": PRIVATE_PILOT_POLICY.tuple_digest,
            "execution_authorized": False,
        }
        return cls(
            policy_id=PRIVATE_PILOT_ID,
            policy_digest=policy_digest,
            package_identity=package_identity,
            repository_revision=repository_revision,
            tuple_digest=PRIVATE_PILOT_POLICY.tuple_digest,
            execution_authorized=False,
            activation_digest=_canonical_digest(body),
        )

    def validate(self) -> None:
        body = asdict(self)
        digest = body.pop("activation_digest")
        if self.execution_authorized or digest != _canonical_digest(body):
            raise PilotDenied("activation record is invalid or authorizing")


def _canonical_digest(value: Mapping[str, Any]) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _is_digest(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    suffix = value.removeprefix("sha256:")
    return len(suffix) == 64 and all(
        character in "0123456789abcdef" for character in suffix
    )


@dataclass(frozen=True)
class PilotManifest:
    schema_version: str
    pilot_id: str
    task_id: str
    seed: int
    inner_harness: str
    inner_harness_version: str
    outer_workflow: str
    runner: str
    runner_version: str
    auth_mode: str
    model: str
    reasoning_effort: str
    broker_provider: str
    broker_provider_version: str
    attempt_limit: int
    request_limit: int
    total_token_limit: int
    output_reasoning_token_limit: int
    time_limit_seconds: int
    task_digest: str
    verifier_digest: str
    task_image_digest: str
    verifier_image_digest: str

    EXACT: ClassVar[dict[str, object]] = {
        "schema_version": "1",
        "pilot_id": "private-pilot-v1",
        "seed": 0,
        "inner_harness": "mini-swe-agent-v2",
        "inner_harness_version": "2.4.6",
        "outer_workflow": "direct_single_agent",
        "runner": "harbor",
        "runner_version": "0.22.0",
        "auth_mode": "chatgpt-oauth",
        "broker_provider": "@earendil-works/pi-ai",
        "broker_provider_version": "0.84.3",
        "attempt_limit": 1,
        "request_limit": 30,
        "total_token_limit": 500_000,
        "output_reasoning_token_limit": 150_000,
        "time_limit_seconds": 3_600,
    }
    DIGEST_FIELDS: ClassVar[tuple[str, ...]] = (
        "task_digest",
        "verifier_digest",
        "task_image_digest",
        "verifier_image_digest",
    )

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> PilotManifest:
        expected_fields = set(cls.__dataclass_fields__) - {"EXACT", "DIGEST_FIELDS"}
        unexpected = set(value) - expected_fields
        missing = expected_fields - set(value)
        if unexpected or missing:
            raise ManifestError(
                f"manifest shape: missing={sorted(missing)} unexpected={sorted(unexpected)}"
            )
        for field, expected in cls.EXACT.items():
            if value.get(field) != expected:
                raise ManifestError(f"{field} must equal {expected!r}")
        if not any(
            value.get("task_id") == cell.task_id
            and value.get("model") == cell.model
            and value.get("reasoning_effort") == cell.reasoning_effort
            for cell in PRIVATE_PILOT_POLICY.cells
        ):
            raise ManifestError(
                "task_id/model/reasoning_effort must identify one exact cell"
            )
        for field in cls.DIGEST_FIELDS:
            if not _is_digest(value.get(field)):
                raise ManifestError(f"{field} must be an immutable sha256 digest")
        return cls(**value)  # type: ignore[arg-type]

    @property
    def digest(self) -> str:
        return _canonical_digest(asdict(self))


@dataclass(frozen=True)
class ReadinessReceipt:
    schema_version: str
    manifest_digest: str
    checks: dict[str, str]
    created_at: str
    expires_at: str
    receipt_digest: str

    REQUIRED_CHECKS: ClassVar[frozenset[str]] = frozenset(
        {
            "policy_tests",
            "mock_broker",
            "harbor_dry_run",
            "package_checks",
            "container_inspection",
            "secret_scan",
            "input_integrity",
        }
    )
    MAX_VALIDITY: ClassVar[timedelta] = timedelta(hours=1)

    @classmethod
    def create(
        cls,
        *,
        manifest: PilotManifest,
        checks: Mapping[str, str],
        created_at: datetime,
        expires_at: datetime,
    ) -> ReadinessReceipt:
        if set(checks) != cls.REQUIRED_CHECKS:
            raise ManifestError("readiness checks must match the exact required set")
        if not all(_is_digest(digest) for digest in checks.values()):
            raise ManifestError("readiness checks must be immutable sha256 digests")
        if created_at.tzinfo is None or expires_at.tzinfo is None:
            raise ManifestError("readiness timestamps must be timezone-aware")
        created_at = created_at.astimezone(UTC)
        expires_at = expires_at.astimezone(UTC)
        if expires_at <= created_at:
            raise ManifestError("readiness expiration must follow creation")
        if expires_at - created_at > cls.MAX_VALIDITY:
            raise ManifestError("readiness validity exceeds one hour")
        normalized_checks = dict(sorted(checks.items()))
        created_value = created_at.isoformat().replace("+00:00", "Z")
        expires_value = expires_at.isoformat().replace("+00:00", "Z")
        body = {
            "schema_version": "1",
            "manifest_digest": manifest.digest,
            "checks": normalized_checks,
            "created_at": created_value,
            "expires_at": expires_value,
        }
        return cls(
            schema_version="1",
            manifest_digest=manifest.digest,
            checks=normalized_checks,
            created_at=created_value,
            expires_at=expires_value,
            receipt_digest=_canonical_digest(body),
        )

    def assert_admissible(self, manifest: PilotManifest, *, now: datetime) -> None:
        if self.manifest_digest != manifest.digest:
            raise ManifestError("readiness receipt does not match manifest")
        if now.tzinfo is None:
            raise ManifestError("admission time must be timezone-aware")
        expires_at = datetime.fromisoformat(self.expires_at)
        if now.astimezone(UTC) >= expires_at:
            raise ManifestError("readiness receipt expired")
        body = {
            "schema_version": self.schema_version,
            "manifest_digest": self.manifest_digest,
            "checks": self.checks,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }
        if self.receipt_digest != _canonical_digest(body):
            raise ManifestError("readiness receipt digest is invalid")


@dataclass(frozen=True)
class ApprovalReceipt:
    """Immutable evidence that a user approved one exact policy-bound pilot."""

    schema_version: str
    manifest_digest: str
    policy_id: str
    policy_digest: str
    approver_id: str
    approval_evidence_digest: str
    created_at: str
    expires_at: str
    receipt_digest: str
    issuer_public_key: bytes
    signature: str

    MAX_VALIDITY: ClassVar[timedelta] = timedelta(hours=1)
    AUTHORIZED_APPROVER_IDS: ClassVar[frozenset[str]] = frozenset({"user:ariel"})
    TRUSTED_ISSUER_PUBLIC_KEY_SHA256: ClassVar[str | None] = None

    @classmethod
    def create(
        cls,
        *,
        manifest: PilotManifest,
        policy_id: str,
        policy_digest: str,
        approver_id: str,
        approval_evidence_digest: str,
        created_at: datetime,
        expires_at: datetime,
        issuer_public_key: bytes,
        signature: str,
    ) -> ApprovalReceipt:
        trusted_fingerprint = cls.TRUSTED_ISSUER_PUBLIC_KEY_SHA256
        if trusted_fingerprint is None:
            raise ManifestError("trusted approval issuer is not configured")
        issuer_fingerprint = f"sha256:{hashlib.sha256(issuer_public_key).hexdigest()}"
        if issuer_fingerprint != trusted_fingerprint:
            raise ManifestError(
                "approval was not signed by the trusted approval issuer"
            )
        if not policy_id.strip():
            raise ManifestError("approval policy identity is required")
        if not _is_digest(policy_digest):
            raise ManifestError("approval policy digest must be immutable")
        if approver_id not in cls.AUTHORIZED_APPROVER_IDS:
            raise ManifestError("approval does not name an authorized approver")
        if not _is_digest(approval_evidence_digest):
            raise ManifestError("approval evidence digest must be immutable")
        if created_at.tzinfo is None or expires_at.tzinfo is None:
            raise ManifestError("approval timestamps must be timezone-aware")
        created_at = created_at.astimezone(UTC)
        expires_at = expires_at.astimezone(UTC)
        if expires_at <= created_at:
            raise ManifestError("approval expiration must follow creation")
        if expires_at - created_at > cls.MAX_VALIDITY:
            raise ManifestError("approval validity exceeds one hour")
        created_value = created_at.isoformat().replace("+00:00", "Z")
        expires_value = expires_at.isoformat().replace("+00:00", "Z")
        body = {
            "schema_version": "1",
            "manifest_digest": manifest.digest,
            "policy_id": policy_id,
            "policy_digest": policy_digest,
            "approver_id": approver_id,
            "approval_evidence_digest": approval_evidence_digest,
            "created_at": created_value,
            "expires_at": expires_value,
        }
        receipt = cls(
            **body,
            receipt_digest=_canonical_digest(body),
            issuer_public_key=issuer_public_key,
            signature=signature,
        )
        receipt._assert_signature(body)
        return receipt

    def _assert_signature(self, body: Mapping[str, Any]) -> None:
        trusted_fingerprint = self.TRUSTED_ISSUER_PUBLIC_KEY_SHA256
        if trusted_fingerprint is None:
            raise ManifestError("trusted approval issuer is not configured")
        issuer_fingerprint = (
            f"sha256:{hashlib.sha256(self.issuer_public_key).hexdigest()}"
        )
        if issuer_fingerprint != trusted_fingerprint:
            raise ManifestError(
                "approval was not signed by the trusted approval issuer"
            )
        try:
            signature = base64.b64decode(self.signature, validate=True)
            Ed25519PublicKey.from_public_bytes(self.issuer_public_key).verify(
                signature,
                json.dumps(body, sort_keys=True, separators=(",", ":")).encode(),
            )
        except (ValueError, binascii.Error, InvalidSignature) as exc:
            raise ManifestError("approval receipt signature is invalid") from exc

    def assert_admissible(
        self,
        manifest: PilotManifest,
        *,
        policy_id: str,
        policy_digest: str,
        now: datetime,
    ) -> None:
        if self.manifest_digest != manifest.digest:
            raise ManifestError("approval receipt does not match manifest")
        if self.policy_id != policy_id:
            raise ManifestError("approval receipt does not match policy identity")
        if self.policy_digest != policy_digest:
            raise ManifestError("approval receipt does not match policy digest")
        if now.tzinfo is None:
            raise ManifestError("admission time must be timezone-aware")
        created_at = datetime.fromisoformat(self.created_at)
        expires_at = datetime.fromisoformat(self.expires_at)
        admitted_at = now.astimezone(UTC)
        if admitted_at < created_at:
            raise ManifestError("approval receipt is not yet valid")
        if admitted_at >= expires_at:
            raise ManifestError("approval receipt expired")
        body = {
            "schema_version": self.schema_version,
            "manifest_digest": self.manifest_digest,
            "policy_id": self.policy_id,
            "policy_digest": self.policy_digest,
            "approver_id": self.approver_id,
            "approval_evidence_digest": self.approval_evidence_digest,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }
        if self.receipt_digest != _canonical_digest(body):
            raise ManifestError("approval receipt digest is invalid")
        if self.approver_id not in self.AUTHORIZED_APPROVER_IDS:
            raise ManifestError("approval does not name an authorized approver")
        self._assert_signature(body)


class AttemptLedger:
    def __init__(
        self,
        path: Path,
        *,
        limit: int,
        policy_id: str,
        policy_digest: str,
    ) -> None:
        if limit != PilotManifest.EXACT["attempt_limit"]:
            raise ManifestError("attempt limit must match the authorized manifest")
        if not policy_id.strip() or not _is_digest(policy_digest):
            raise ManifestError("active policy identity and digest are required")
        self.path = path
        self.limit = limit
        self.policy_id = policy_id
        self.policy_digest = policy_digest
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _events(self, handle: Any) -> list[dict[str, Any]]:
        handle.seek(0)
        return [json.loads(line) for line in handle if line.strip()]

    def _append(self, handle: Any, event: Mapping[str, Any]) -> None:
        handle.seek(0, os.SEEK_END)
        handle.write(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
        handle.flush()
        os.fsync(handle.fileno())

    def reserve(
        self,
        manifest: PilotManifest,
        readiness_receipt: ReadinessReceipt,
        approval_receipt: ApprovalReceipt,
        *,
        now: datetime,
    ) -> int:
        readiness_receipt.assert_admissible(manifest, now=now)
        approval_receipt.assert_admissible(
            manifest,
            policy_id=self.policy_id,
            policy_digest=self.policy_digest,
            now=now,
        )
        with self.path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            events = self._events(handle)
            reservations = [event for event in events if event["type"] == "reserved"]
            if len(reservations) >= self.limit:
                raise AttemptLimitReached("pilot attempt budget exhausted")
            if reservations:
                previous = len(reservations)
                finished = next(
                    (
                        event
                        for event in reversed(events)
                        if event["type"] == "finished" and event["attempt"] == previous
                    ),
                    None,
                )
                if finished is None:
                    raise RuntimeError("previous attempt is not terminal")
                if finished["state"] == "failed":
                    diagnosed = any(
                        event["type"] == "diagnosis" and event["attempt"] == previous
                        for event in events
                    )
                    if not diagnosed:
                        raise RuntimeError("diagnosis is required before retry")
                    repaired = any(
                        event["type"] == "repair" and event["attempt"] == previous
                        for event in events
                    )
                    if not repaired:
                        raise RuntimeError("repair receipt is required before retry")
                else:
                    raise RuntimeError("successful or stopped pilot cannot be retried")
            attempt = len(reservations) + 1
            self._append(
                handle,
                {
                    "type": "reserved",
                    "attempt": attempt,
                    "manifest_digest": manifest.digest,
                    "readiness_receipt_digest": readiness_receipt.receipt_digest,
                    "approval_receipt_digest": approval_receipt.receipt_digest,
                },
            )
            return attempt

    def finish(
        self,
        attempt: int,
        state: Literal["completed", "failed", "stopped"],
        *,
        failure_class: str | None = None,
    ) -> None:
        event: dict[str, Any] = {"type": "finished", "attempt": attempt, "state": state}
        if state == "failed":
            if not failure_class:
                raise ValueError("failure_class is required for failed attempts")
            event["failure_class"] = failure_class
        with self.path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            self._append(handle, event)

    def record_diagnosis(self, attempt: int, summary: str) -> None:
        if not summary.strip():
            raise ValueError("diagnosis summary is required")
        with self.path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            self._append(
                handle, {"type": "diagnosis", "attempt": attempt, "summary": summary}
            )

    def record_repair(self, attempt: int, receipt_digest: str) -> None:
        if not _is_digest(receipt_digest):
            raise ValueError("repair receipt must be an immutable sha256 digest")
        with self.path.open("a+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            self._append(
                handle,
                {
                    "type": "repair",
                    "attempt": attempt,
                    "receipt_digest": receipt_digest,
                },
            )


@dataclass(frozen=True)
class UsageTotals:
    input: int
    cached_input: int
    output: int
    cache_write: int


@dataclass(frozen=True)
class CostSummary:
    actual_marginal_billing_status: str
    actual_marginal_amount_usd: None
    api_equivalent_amount_usd: float
    price_table_version: str
    reasoning_tokens_status: str


def api_equivalent_cost(usage: UsageTotals) -> CostSummary:
    if min(asdict(usage).values()) < 0:
        raise ValueError("usage values must be non-negative")
    amount = (
        usage.input * 0.20
        + usage.cached_input * 0.02
        + usage.output * 1.20
        + usage.cache_write * 0.25
    ) / 1_000_000
    return CostSummary(
        actual_marginal_billing_status="unknown",
        actual_marginal_amount_usd=None,
        api_equivalent_amount_usd=round(amount, 12),
        price_table_version="openai-gpt-5.6-luna-2026-08-26",
        reasoning_tokens_status="unavailable-separate-from-output",
    )
