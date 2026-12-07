"""Offline approval request and one-signature receipt verification."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from codequalitybench.pilot.live_policy import (
    LIVE_PACKAGE_IDENTITY as PRIVATE_PACKAGE_IDENTITY,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_ID as PRIVATE_PILOT_ID,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_POLICY as PRIVATE_PILOT_POLICY,
)
from codequalitybench.pilot.readiness import (
    RevisionBoundReadinessReceipt,
    StudyReadinessBindings,
)
from codequalitybench.validation.private_pilot_contract import (
    PrivatePilotError,
    canonical_digest,
)

MAX_APPROVAL_VALIDITY = timedelta(hours=24)
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
PRIVATE_CELL_DIGESTS = tuple(cell.digest for cell in PRIVATE_PILOT_POLICY.cells)
PRIVATE_LUNA_CELL_DIGESTS = tuple(
    cell.digest
    for cell in PRIVATE_PILOT_POLICY.cells
    if cell.profile_id == "gpt-5.6-luna-max"
)


def _time(value: datetime, name: str) -> str:
    if value.tzinfo is None or value.microsecond:
        raise PrivatePilotError(f"{name} must be UTC RFC 3339 whole seconds")
    normalized = value.astimezone(UTC)
    return normalized.isoformat().replace("+00:00", "Z")


def _parse(value: str, name: str) -> datetime:
    if not value.endswith("Z") or "." in value:
        raise PrivatePilotError(f"{name} must be UTC RFC 3339 whole seconds")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise PrivatePilotError(f"{name} is invalid") from exc
    return parsed.astimezone(UTC)


def _b64url(value: str, name: str) -> bytes:
    if "=" in value:
        raise PrivatePilotError(f"{name} must be unpadded base64url")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error) as exc:
        raise PrivatePilotError(f"{name} is invalid base64url") from exc


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    schema_version: str
    policy_id: str
    policy_digest: str
    package_identity: str
    repository_revision: str
    readiness_digest: str
    readiness_bindings_digest: str
    matrix_digest: str
    cell_identities: tuple[str, ...]
    task_lifecycle_identities: tuple[tuple[str, str, str], ...]
    retained_result_identities: tuple[str, ...]
    controls_digest: str
    budgets_digest: str
    issuer_id: str
    approver_id: str
    public_key_fingerprint: str
    revocation_snapshot_digest: str
    revocation_snapshot_at: str
    valid_from: str
    expires_at: str
    credit_bindings_digest: str | None
    credit_receipt_identity: str | None
    credit_ledger_identity: str | None
    credit_ledger_state_identity: str | None
    request_digest: str

    def _body(self) -> dict[str, object]:
        body = asdict(self)
        body.pop("request_digest")
        body["cell_identities"] = list(self.cell_identities)
        body["task_lifecycle_identities"] = [
            list(item) for item in self.task_lifecycle_identities
        ]
        body["retained_result_identities"] = list(self.retained_result_identities)
        return body

    def validate(self) -> None:
        if self.policy_id != PRIVATE_PILOT_ID:
            raise PrivatePilotError("approval request policy identity mismatch")
        if self.policy_digest != PRIVATE_PILOT_POLICY.digest:
            raise PrivatePilotError("approval request policy digest mismatch")
        if self.package_identity != PRIVATE_PACKAGE_IDENTITY:
            raise PrivatePilotError("approval request package identity mismatch")
        if self.cell_identities != PRIVATE_CELL_DIGESTS:
            raise PrivatePilotError("approval request matrix membership mismatch")
        if self.matrix_digest != PRIVATE_PILOT_POLICY.matrix_digest:
            raise PrivatePilotError("approval request matrix digest mismatch")
        for value in (
            self.readiness_digest,
            self.readiness_bindings_digest,
            self.controls_digest,
            self.budgets_digest,
            self.public_key_fingerprint,
            self.revocation_snapshot_digest,
        ):
            if not _DIGEST_RE.fullmatch(value):
                raise PrivatePilotError("approval request immutable digest is invalid")
        credit_values = (
            self.credit_bindings_digest,
            self.credit_receipt_identity,
            self.credit_ledger_identity,
            self.credit_ledger_state_identity,
        )
        if any(value is not None for value in credit_values):
            if not all(isinstance(value, str) and value for value in credit_values):
                raise PrivatePilotError("approval credit bindings are incomplete")
            if not _DIGEST_RE.fullmatch(self.credit_bindings_digest or ""):
                raise PrivatePilotError("approval credit bindings digest is invalid")
        _parse(self.valid_from, "valid_from")
        _parse(self.expires_at, "expires_at")
        _parse(self.revocation_snapshot_at, "revocation_snapshot_at")
        if self.request_digest != canonical_digest(self._body()):
            raise PrivatePilotError("approval request digest is invalid")

    @classmethod
    def from_mapping(cls, value: Mapping[str, object]) -> ApprovalRequest:
        expected = set(cls.__dataclass_fields__)
        if set(value) != expected:
            raise PrivatePilotError(
                "approval request contains missing or unknown fields"
            )
        try:
            cell_values = value["cell_identities"]
            task_values = value["task_lifecycle_identities"]
            retained_values = value["retained_result_identities"]
            if (
                not isinstance(cell_values, Sequence)
                or isinstance(cell_values, (str, bytes))
                or not isinstance(task_values, Sequence)
                or isinstance(task_values, (str, bytes))
                or not isinstance(retained_values, Sequence)
                or isinstance(retained_values, (str, bytes))
            ):
                raise TypeError
            cells = tuple(str(item) for item in cell_values)
            tasks = tuple(
                tuple(str(part) for part in item)
                for item in task_values
                if isinstance(item, Sequence) and not isinstance(item, (str, bytes))
            )
            if len(tasks) != len(task_values):
                raise TypeError
            retained = tuple(str(item) for item in retained_values)
            scalar_values: dict[str, Any] = {
                key: (None if item is None else str(item))
                for key, item in value.items()
                if key
                not in {
                    "cell_identities",
                    "task_lifecycle_identities",
                    "retained_result_identities",
                }
            }
            request = cls(
                **{key: item for key, item in scalar_values.items()},
                cell_identities=cells,
                task_lifecycle_identities=tasks,  # type: ignore[arg-type]
                retained_result_identities=retained,
            )
        except (KeyError, TypeError) as exc:
            raise PrivatePilotError("approval request is malformed") from exc
        request.validate()
        return request

    @classmethod
    def create_for_readiness(
        cls,
        *,
        readiness: RevisionBoundReadinessReceipt,
        trust: IssuerTrust,
        repository_revision: str,
        approver_id: str,
        valid_from: datetime,
        expires_at: datetime,
    ) -> ApprovalRequest:
        """Finalize a request only after complete current readiness validates."""

        readiness.assert_matches(
            policy_digest=PRIVATE_PILOT_POLICY.digest,
            package_identity=PRIVATE_PACKAGE_IDENTITY,
            repository_revision=repository_revision,
            activation_digest=readiness.activation_digest,
            dependent_identities=readiness.dependent_identities,
            check_digests=dict(readiness.check_digests),
            study_bindings=readiness.study_bindings,
            now=valid_from,
        )
        trust.key_bytes()
        return cls.create(
            policy_digest=PRIVATE_PILOT_POLICY.digest,
            package_identity=PRIVATE_PACKAGE_IDENTITY,
            repository_revision=repository_revision,
            readiness_digest=readiness.receipt_digest,
            study_bindings=readiness.study_bindings,
            cell_identities=PRIVATE_CELL_DIGESTS,
            issuer_id=trust.issuer_id,
            approver_id=approver_id,
            public_key_fingerprint=trust.public_key_fingerprint,
            revocation_snapshot_digest=trust.revocation_snapshot_digest,
            revocation_snapshot_at=_parse(
                trust.revocation_snapshot_at, "revocation_snapshot_at"
            ),
            valid_from=valid_from,
            expires_at=expires_at,
        )

    @classmethod
    def create(
        cls,
        *,
        policy_digest: str,
        package_identity: str,
        repository_revision: str,
        readiness_digest: str,
        study_bindings: StudyReadinessBindings,
        cell_identities: Sequence[str],
        issuer_id: str,
        approver_id: str,
        public_key_fingerprint: str,
        revocation_snapshot_digest: str,
        revocation_snapshot_at: datetime,
        valid_from: datetime,
        expires_at: datetime,
        credit_bindings_digest: str | None = None,
        credit_receipt_identity: str | None = None,
        credit_ledger_identity: str | None = None,
        credit_ledger_state_identity: str | None = None,
    ) -> ApprovalRequest:
        cells = tuple(cell_identities)
        expected = PRIVATE_CELL_DIGESTS
        if cells != expected:
            raise PrivatePilotError(
                "approval request requires the ordered ten-cell study matrix"
            )
        if policy_digest != PRIVATE_PILOT_POLICY.digest:
            raise PrivatePilotError("approval request policy digest mismatch")
        if package_identity != PRIVATE_PACKAGE_IDENTITY:
            raise PrivatePilotError("approval request package identity mismatch")
        if len(repository_revision) != 40 or any(
            c not in "0123456789abcdef" for c in repository_revision
        ):
            raise PrivatePilotError("approval request revision is invalid")
        study_bindings.validate()
        credit = study_bindings.credit_bindings
        if credit is not None:
            credit.validate(now=valid_from)
            if credit.repository_revision != repository_revision:
                raise PrivatePilotError("approval credit revision mismatch")
        derived_credit = (
            credit.bindings_digest if credit is not None else None,
            credit.receipt_identity if credit is not None else None,
            credit.ledger_identity if credit is not None else None,
            credit.ledger_state_identity if credit is not None else None,
        )
        supplied_credit = (
            credit_bindings_digest,
            credit_receipt_identity,
            credit_ledger_identity,
            credit_ledger_state_identity,
        )
        if (
            any(value is not None for value in supplied_credit)
            and supplied_credit != derived_credit
        ):
            raise PrivatePilotError(
                "approval supplied credit bindings mismatch readiness"
            )
        for name, value in (
            ("readiness_digest", readiness_digest),
            ("public_key_fingerprint", public_key_fingerprint),
            ("revocation_snapshot_digest", revocation_snapshot_digest),
        ):
            if (
                not isinstance(value, str)
                or len(value) != 71
                or not value.startswith("sha256:")
            ):
                raise PrivatePilotError(f"{name} is invalid")
        if not issuer_id.strip() or not approver_id.strip() or issuer_id == approver_id:
            raise PrivatePilotError(
                "external issuer and approver identities are required"
            )
        start, end = _time(valid_from, "valid_from"), _time(expires_at, "expires_at")
        revocation_at = _time(revocation_snapshot_at, "revocation_snapshot_at")
        if expires_at.astimezone(UTC) <= valid_from.astimezone(UTC):
            raise PrivatePilotError("approval expiration must follow valid_from")
        if expires_at - valid_from > MAX_APPROVAL_VALIDITY:
            raise PrivatePilotError("approval validity exceeds 24 hours")
        body = {
            "schema_version": "1",
            "policy_id": PRIVATE_PILOT_ID,
            "policy_digest": policy_digest,
            "package_identity": package_identity,
            "repository_revision": repository_revision,
            "readiness_digest": readiness_digest,
            "readiness_bindings_digest": study_bindings.bindings_digest,
            "matrix_digest": study_bindings.matrix_digest,
            "cell_identities": cells,
            "task_lifecycle_identities": study_bindings.task_lifecycle_identities,
            "retained_result_identities": study_bindings.retained_result_identities,
            "controls_digest": study_bindings.controls_digest,
            "budgets_digest": study_bindings.budgets_digest,
            "issuer_id": issuer_id,
            "approver_id": approver_id,
            "public_key_fingerprint": public_key_fingerprint,
            "revocation_snapshot_digest": revocation_snapshot_digest,
            "revocation_snapshot_at": revocation_at,
            "valid_from": start,
            "expires_at": end,
            "credit_bindings_digest": (
                credit.bindings_digest if credit is not None else None
            ),
            "credit_receipt_identity": (
                credit.receipt_identity if credit is not None else None
            ),
            "credit_ledger_identity": (
                credit.ledger_identity if credit is not None else None
            ),
            "credit_ledger_state_identity": (
                credit.ledger_state_identity if credit is not None else None
            ),
        }
        return cls(
            schema_version="1",
            policy_id=PRIVATE_PILOT_ID,
            policy_digest=policy_digest,
            package_identity=package_identity,
            repository_revision=repository_revision,
            readiness_digest=readiness_digest,
            readiness_bindings_digest=study_bindings.bindings_digest,
            matrix_digest=study_bindings.matrix_digest,
            cell_identities=cells,
            task_lifecycle_identities=study_bindings.task_lifecycle_identities,
            retained_result_identities=study_bindings.retained_result_identities,
            controls_digest=study_bindings.controls_digest,
            budgets_digest=study_bindings.budgets_digest,
            issuer_id=issuer_id,
            approver_id=approver_id,
            public_key_fingerprint=public_key_fingerprint,
            revocation_snapshot_digest=revocation_snapshot_digest,
            revocation_snapshot_at=revocation_at,
            valid_from=start,
            expires_at=end,
            credit_bindings_digest=(
                credit.bindings_digest if credit is not None else None
            ),
            credit_receipt_identity=(
                credit.receipt_identity if credit is not None else None
            ),
            credit_ledger_identity=(
                credit.ledger_identity if credit is not None else None
            ),
            credit_ledger_state_identity=(
                credit.ledger_state_identity if credit is not None else None
            ),
            request_digest=canonical_digest(body),
        )

    def signed_payload(self, signed_at: str) -> bytes:
        body = self._body()
        body["request_digest"] = self.request_digest
        body["signed_at"] = signed_at
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


@dataclass(frozen=True, slots=True)
class IssuerTrust:
    issuer_id: str
    public_key: str
    public_key_fingerprint: str
    revocation_snapshot_digest: str
    revocation_snapshot_at: str
    revoked: bool = False

    def key_bytes(self) -> bytes:
        if not self.issuer_id.strip():
            raise PrivatePilotError("issuer identity is required")
        if not _DIGEST_RE.fullmatch(self.revocation_snapshot_digest):
            raise PrivatePilotError("issuer revocation snapshot digest is invalid")
        key = _b64url(self.public_key, "public_key")
        if len(key) != 32:
            raise PrivatePilotError("issuer public key must contain 32 bytes")
        fingerprint = f"sha256:{hashlib.sha256(key).hexdigest()}"
        if fingerprint != self.public_key_fingerprint:
            raise PrivatePilotError("issuer public key fingerprint mismatch")
        _parse(self.revocation_snapshot_at, "revocation_snapshot_at")
        return key


@dataclass(frozen=True, slots=True)
class SignedApprovalReceipt:
    request: ApprovalRequest
    signed_at: str
    signatures: tuple[str, ...]
    receipt_digest: str

    @classmethod
    def create(
        cls, *, request: ApprovalRequest, signed_at: datetime, signature: str
    ) -> SignedApprovalReceipt:
        signed = _time(signed_at, "signed_at")
        if not signature or "=" in signature:
            raise PrivatePilotError(
                "approval requires one unpadded base64url signature"
            )
        body = {
            "request_digest": request.request_digest,
            "signed_at": signed,
            "signatures": [signature],
        }
        return cls(request, signed, (signature,), canonical_digest(body))

    def verify(
        self,
        trust: IssuerTrust,
        *,
        now: datetime,
        readiness_created_at: datetime,
        consumed_receipt_digests: Collection[str] = (),
    ) -> None:
        self.request.validate()
        if len(self.signatures) != 1:
            raise PrivatePilotError("approval requires exactly one signature")
        if self.receipt_digest in consumed_receipt_digests:
            raise PrivatePilotError("approval receipt replay is prohibited")
        if trust.issuer_id != self.request.issuer_id or trust.revoked:
            raise PrivatePilotError("approval issuer is untrusted or revoked")
        if (
            trust.public_key_fingerprint != self.request.public_key_fingerprint
            or trust.revocation_snapshot_digest
            != self.request.revocation_snapshot_digest
            or trust.revocation_snapshot_at != self.request.revocation_snapshot_at
        ):
            raise PrivatePilotError("approval trust or revocation binding mismatch")
        current = now.astimezone(UTC) if now.tzinfo else None
        if current is None:
            raise PrivatePilotError("validation time must be timezone-aware")
        start = _parse(self.request.valid_from, "valid_from")
        end = _parse(self.request.expires_at, "expires_at")
        signed = _parse(self.signed_at, "signed_at")
        snapshot = _parse(trust.revocation_snapshot_at, "revocation_snapshot_at")
        if not (start <= current < end):
            raise PrivatePilotError("approval is not currently valid")
        if signed < start:
            raise PrivatePilotError("approval signature predates request validity")
        if signed < readiness_created_at.astimezone(UTC) or signed > current:
            raise PrivatePilotError("approval signature is not fresh after readiness")
        if snapshot < signed:
            raise PrivatePilotError("revocation snapshot is stale")
        body = {
            "request_digest": self.request.request_digest,
            "signed_at": self.signed_at,
            "signatures": list(self.signatures),
        }
        if self.receipt_digest != canonical_digest(body):
            raise PrivatePilotError("approval receipt digest is invalid")
        try:
            signature = _b64url(self.signatures[0], "signature")
            Ed25519PublicKey.from_public_bytes(trust.key_bytes()).verify(
                signature, self.request.signed_payload(self.signed_at)
            )
        except InvalidSignature as exc:
            raise PrivatePilotError("approval signature is invalid") from exc


def require_external_path(path: Path, repository_root: Path) -> Path:
    """Reject symlinks and any operator material located inside the repository."""
    current = path
    while True:
        if current.is_symlink():
            raise PrivatePilotError("operator path must not contain a symlink")
        if current == current.parent:
            break
        current = current.parent
    resolved = path.resolve(strict=False)
    root = repository_root.resolve()
    if resolved == root or root in resolved.parents:
        raise PrivatePilotError("operator material must remain outside the repository")
    return resolved


__all__ = [
    "PRIVATE_LUNA_CELL_DIGESTS",
    "ApprovalRequest",
    "IssuerTrust",
    "SignedApprovalReceipt",
    "require_external_path",
]
