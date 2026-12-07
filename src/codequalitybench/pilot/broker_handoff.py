"""Deployment-pinned, secret-free production broker evidence verification.

No deployment anchors are installed by this repository. Request JSON is never a
source of trust. Signatures attest issuer provenance, not backend enforcement.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from codequalitybench.pilot.cloud_ledger import SingularCapContract
from codequalitybench.pilot.harbor_ec2_activation import (
    activation_authority_signing_bytes,
    make_activation_identity,
    practical_oauth_policy,
)
from codequalitybench.pilot.private_harbor_workflow import (
    WorkflowContractError,
    _decode_base64url,
    _digest,
    _parse_timestamp,
    verify_runtime_caps,
)


@dataclass(frozen=True)
class DeploymentPins:
    """Installed by release ownership, never deserialized from task input.

    The protected host UTC clock and read-only release metadata are deployment
    prerequisites. Tests install synthetic anchors explicitly, not through JSON.
    """

    bundle_path: Path
    bundle_digest: str
    root_public_key: bytes
    scope_digest: str
    revocation_digest: str
    deployment_uid: int
    ledger_path: Path
    broker_uid: int
    ipc_gid: int
    boot_id: str
    clock_source: str = "protected-host-utc"


# Deliberately absent. A future reviewed image must provision independent pins.
DEPLOYMENT_PINS: DeploymentPins | None = None
ROLES = frozenset(
    {
        "fixture_acceptance",
        "capability",
        "environment",
        "readiness",
        "approval",
        "admission",
    }
)


def _closed(value: Any, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise WorkflowContractError("production evidence shape is not exact")
    return value


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise WorkflowContractError("duplicate production evidence field")
        result[key] = value
    return result


def _readonly_json(path: Path, owner: int) -> dict[str, Any]:
    """Descriptor-walk fixed deployment paths, rejecting links and unsafe owners."""
    if not path.is_absolute() or ".." in path.parts:
        raise WorkflowContractError("deployment path must be absolute")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor
            )
            os.close(descriptor)
            descriptor = child
            info = os.fstat(descriptor)
            # A root-owned sticky directory protects an owned child (e.g. /tmp).
            sticky_root = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if info.st_uid not in {0, owner} or (
                info.st_mode & 0o022 and not sticky_root
            ):
                raise WorkflowContractError("untrusted deployment directory")
        file_fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor
        )
        with os.fdopen(file_fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != owner
                or info.st_mode & 0o222
                or info.st_nlink != 1
                or info.st_size > 1_048_576
            ):
                raise WorkflowContractError("deployment bundle is not immutable/owned")
            raw = handle.read(1_048_577)
        return json.loads(raw, object_pairs_hook=_unique)
    finally:
        os.close(descriptor)


def _current(record: dict[str, Any], now: datetime) -> None:
    if not (
        _parse_timestamp(record["not_before"], "not_before")
        <= now
        < _parse_timestamp(record["expires_at"], "expires_at")
    ):
        raise WorkflowContractError("production evidence expired or not yet valid")


def _signature(record: dict[str, Any], key: bytes) -> None:
    if record.get("id") != make_activation_identity(record["record_kind"], record):
        raise WorkflowContractError("production evidence identity mismatch")
    signature = _decode_base64url(record["signature"], 64, "evidence signature")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            signature, activation_authority_signing_bytes(record)
        )
    except (InvalidSignature, ValueError) as exc:
        raise WorkflowContractError("production evidence signature denied") from exc


def _host_boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def _load_bundle(pins: DeploymentPins, now: datetime) -> dict[str, Any]:
    if (
        pins.clock_source != "protected-host-utc"
        or len(pins.root_public_key) != 32
        or pins.boot_id != _host_boot_id()
    ):
        raise WorkflowContractError("independent deployment clock/root is missing")
    bundle = _closed(
        _readonly_json(pins.bundle_path, pins.deployment_uid),
        {
            "schema_version",
            "record_kind",
            "id",
            "signature",
            "scope",
            "issuers",
            "revocation",
            "not_before",
            "expires_at",
        },
    )
    if (
        bundle["schema_version"] != "1.0.0"
        or bundle["record_kind"] != "production-broker-trust"
        or _digest(bundle) != pins.bundle_digest
        or _digest(bundle["scope"]) != pins.scope_digest
    ):
        raise WorkflowContractError("independent deployment pin mismatch")
    _signature(bundle, pins.root_public_key)
    _current(bundle, now)
    scope = _closed(
        bundle["scope"],
        {
            "policy_identity",
            "safety_policy_id",
            "broker_boot_id",
            "policy_schema_version",
            "authorization_state",
            "request_digest",
            "repository_revision",
        },
    )
    if (
        not isinstance(scope["policy_identity"], str)
        or re.fullmatch(
            r"ffb:[a-z][a-z0-9-]*:sha256:[0-9a-f]{64}", scope["policy_identity"]
        )
        is None
        or not isinstance(scope["repository_revision"], str)
        or re.fullmatch(r"[0-9a-f]{40}", scope["repository_revision"]) is None
        or scope["safety_policy_id"] != "private-pilot-v1"
        or scope["broker_boot_id"] != pins.boot_id
        or scope["policy_schema_version"] != "2.0.0"
        or scope["authorization_state"] != "active"
        or scope["policy_identity"] == practical_oauth_policy().identity
    ):
        raise WorkflowContractError(
            "inactive/offline policy cannot authorize production"
        )
    revocation = _closed(
        bundle["revocation"],
        {
            "schema_version",
            "record_kind",
            "id",
            "signature",
            "not_before",
            "expires_at",
            "revoked_issuers",
            "revoked_receipts",
        },
    )
    if (
        revocation["schema_version"] != "1.0.0"
        or revocation["record_kind"] != "production-broker-revocation"
        or _digest(revocation) != pins.revocation_digest
    ):
        raise WorkflowContractError("independent revocation snapshot mismatch")
    _signature(revocation, pins.root_public_key)
    _current(revocation, now)
    for name in ("revoked_issuers", "revoked_receipts"):
        values = revocation[name]
        if (
            not isinstance(values, list)
            or any(not isinstance(v, str) for v in values)
            or len(set(values)) != len(values)
        ):
            raise WorkflowContractError("invalid revocation snapshot")
    if not isinstance(bundle["issuers"], list) or len(bundle["issuers"]) != len(ROLES):
        raise WorkflowContractError("exact role issuers required")
    roles, keys, identities = set(), set(), set()
    for issuer in bundle["issuers"]:
        _closed(issuer, {"issuer_id", "role", "public_key"})
        key = _decode_base64url(issuer["public_key"], 32, "issuer key")
        role, identity = issuer["role"], issuer["issuer_id"]
        if (
            role not in ROLES
            or role in roles
            or key in keys
            or key == pins.root_public_key
            or identity in identities
            or identity in revocation["revoked_issuers"]
        ):
            raise WorkflowContractError("unknown, duplicate or revoked role issuer")
        if not isinstance(identity, str) or not identity:
            raise WorkflowContractError("invalid issuer identity")
        roles.add(role)
        keys.add(key)
        identities.add(identity)
    return bundle


@dataclass(frozen=True)
class VerifiedBrokerHandoff:
    """Private immutable verification result, never decoded from a config."""

    config_bytes: bytes
    attempt_id: str
    approval_id: str
    admission_id: str
    capability_digest: str
    exposure_digest: str
    ledger_path: Path
    broker_uid: int
    ipc_gid: int

    @property
    def config(self) -> dict[str, Any]:
        return json.loads(self.config_bytes)


def verify_production_handoff(config: dict[str, Any]) -> VerifiedBrokerHandoff:
    """Verify independently pinned signed receipts before any capability effects."""
    pins = DEPLOYMENT_PINS
    if pins is None:
        raise WorkflowContractError("production deployment trust is not provisioned")
    now = datetime.now(UTC)
    bundle = _load_bundle(pins, now)
    handoff = _closed(
        config.get("production_handoff"),
        {"schema_version", "record_kind", "binding", "receipts"},
    )
    if (
        handoff["schema_version"] != "1.0.0"
        or handoff["record_kind"] != "production-broker-handoff"
    ):
        raise WorkflowContractError(
            "offline/unknown handoff cannot authorize production"
        )
    runtime = {
        key: value for key, value in config.items() if key != "production_handoff"
    }
    request = verify_runtime_caps(runtime)
    if request is None or runtime.get("provider_mode") != "oauth":
        raise WorkflowContractError(
            "production handoff requires exact OAuth request-v2"
        )
    scope = bundle["scope"]
    if (
        request["request_digest"] != scope["request_digest"]
        or request["bindings"].get("repository_revision")
        != scope["repository_revision"]
    ):
        raise WorkflowContractError("request does not match independently pinned scope")
    selection = request["selections"]
    if (
        selection["task"]
        not in practical_oauth_policy().to_dict()["eligibility"][
            "permitted_task_candidates"
        ]
        or selection["model"] != "gpt-5.6-luna"
        or selection["reasoning_effort"] not in {"low", "max"}
        or selection["auth_mode"] != "chatgpt-oauth"
        or runtime.get("model") != selection["model"]
        or runtime.get("reasoning") != selection["reasoning_effort"]
    ):
        raise WorkflowContractError("production task/model route mismatch")
    binding = _closed(
        handoff["binding"],
        {
            "runtime_digest",
            "policy_identity",
            "request_digest",
            "attempt_id",
            "repository_revision",
            "capability_digest",
            "environment_digest",
            "ledger_path",
            "broker_uid",
            "fixture_identity",
        },
    )
    if binding != {
        "runtime_digest": _digest(
            {k: v for k, v in runtime.items() if k != "readiness_digest"}
        ),
        "policy_identity": scope["policy_identity"],
        "request_digest": request["request_digest"],
        "attempt_id": binding["attempt_id"],
        "repository_revision": scope["repository_revision"],
        "capability_digest": binding["capability_digest"],
        "environment_digest": _digest(request["bindings"]),
        "ledger_path": str(pins.ledger_path),
        "broker_uid": pins.broker_uid,
        "fixture_identity": binding["fixture_identity"],
    }:
        raise WorkflowContractError("production handoff binding mismatch")
    if (
        not isinstance(binding["fixture_identity"], str)
        or re.fullmatch(r"ffb:task:sha256:[0-9a-f]{64}", binding["fixture_identity"])
        is None
        or not isinstance(binding["attempt_id"], str)
        or re.fullmatch(
            r"ffb:production-broker-attempt:sha256:[0-9a-f]{64}", binding["attempt_id"]
        )
        is None
        or not isinstance(binding["capability_digest"], str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", binding["capability_digest"]) is None
        or type(binding["broker_uid"]) is not int
        or pins.broker_uid != os.getuid()
        or type(pins.ipc_gid) is not int
        or pins.ipc_gid not in {os.getgid(), *os.getgroups()}
        or type(runtime.get("allowed_gid")) is not int
        or runtime["allowed_gid"] != pins.ipc_gid
        or type(runtime.get("allowed_uid")) is not int
        or runtime["allowed_uid"] == pins.broker_uid
        or not isinstance(request["bindings"].get("run_id"), str)
        or runtime["protected_origin"] > time.monotonic()
        or runtime["protected_deadline"] <= time.monotonic()
    ):
        raise WorkflowContractError("production attempt/owner/deadline mismatch")
    receipts = handoff["receipts"]
    if not isinstance(receipts, list) or len(receipts) != len(ROLES):
        raise WorkflowContractError("production role evidence is incomplete")
    verified: dict[str, dict[str, Any]] = {}
    for receipt in receipts:
        _closed(
            receipt,
            {
                "schema_version",
                "record_kind",
                "id",
                "signature",
                "issuer_id",
                "role",
                "binding_digest",
                "issued_at",
                "content",
                "not_before",
                "expires_at",
            },
        )
        role = receipt["role"]
        if (
            receipt["schema_version"] != "1.0.0"
            or receipt["record_kind"] != "production-broker-receipt"
            or role not in ROLES
            or role in verified
        ):
            raise WorkflowContractError("unknown/offline/duplicate production receipt")
        issuer = next(item for item in bundle["issuers"] if item["role"] == role)
        if (
            receipt["issuer_id"] != issuer["issuer_id"]
            or receipt["id"] in bundle["revocation"]["revoked_receipts"]
            or receipt["binding_digest"] != _digest(binding)
        ):
            raise WorkflowContractError(
                "receipt issuer, revocation or binding mismatch"
            )
        _signature(receipt, _decode_base64url(issuer["public_key"], 32, "issuer key"))
        _current(receipt, now)
        if not (
            _parse_timestamp(receipt["not_before"], "not_before")
            <= _parse_timestamp(receipt["issued_at"], "issued_at")
            <= now
        ):
            raise WorkflowContractError("receipt issuance time mismatch")
        verified[role] = receipt
    if not (
        max(
            _parse_timestamp(verified[role]["issued_at"], "issued_at")
            for role in ("fixture_acceptance", "capability", "environment")
        )
        <= _parse_timestamp(verified["readiness"]["issued_at"], "issued_at")
        < _parse_timestamp(verified["approval"]["issued_at"], "issued_at")
        < _parse_timestamp(verified["admission"]["issued_at"], "issued_at")
    ):
        raise WorkflowContractError("readiness/approval/admission chronology mismatch")
    contract = SingularCapContract.from_mapping(request["caps"])
    rates = request["caps"]["prices"]["cents_per_million"]
    if (
        runtime.get("input_cost_per_million") != rates["input"] / 100
        or runtime.get("output_cost_per_million") != rates["output"] / 100
    ):
        raise WorkflowContractError(
            "runtime pricing does not match capability evidence"
        )
    expected_content = {
        "fixture_acceptance": {
            "task": selection["task"],
            "fixture_identity": binding["fixture_identity"],
            "accepted": True,
        },
        "capability": {"caps": request["caps"], "selections": selection},
        "environment": request["bindings"],
        "readiness": {
            name: verified[name]["id"]
            for name in ("fixture_acceptance", "capability", "environment")
        },
        "approval": {
            "readiness_id": verified["readiness"]["id"],
            "scope": "one-broker-attempt",
            "single_use": True,
        },
        "admission": {
            "readiness_id": verified["readiness"]["id"],
            "approval_id": verified["approval"]["id"],
            "single_use": True,
        },
    }
    if any(
        verified[role]["content"] != content
        for role, content in expected_content.items()
    ):
        raise WorkflowContractError("production evidence chain/content mismatch")
    if runtime.get("readiness_digest") != verified["readiness"]["id"]:
        raise WorkflowContractError("runtime readiness does not match verified receipt")
    # The signed runtime includes the workload monotonic origin and cannot reset
    # its deadline across processes on this same protected broker host.
    return VerifiedBrokerHandoff(
        json.dumps(runtime, sort_keys=True, separators=(",", ":")).encode(),
        binding["attempt_id"],
        verified["approval"]["id"],
        verified["admission"]["id"],
        binding["capability_digest"],
        contract.evidence_digest,
        pins.ledger_path,
        pins.broker_uid,
        pins.ipc_gid,
    )
