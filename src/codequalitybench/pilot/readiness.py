from __future__ import annotations

"""Local-only readiness generation for a clean, immutable source revision.

This module invokes only the trusted local Git executable. It never contacts a
provider, reads credentials, reserves attempts, starts a runtime, or executes a
benchmark workload.
"""

import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from ipaddress import IPv4Network, ip_network
from pathlib import Path
from typing import Any, NoReturn

import yaml  # type: ignore[import-untyped]

from codequalitybench.pilot.ec2_public_smoke import (
    TARGET_ACCOUNT_ID as PUBLIC_SMOKE_ACCOUNT_ID,
)
from codequalitybench.pilot.ec2_public_smoke import (
    TARGET_REGION as PUBLIC_SMOKE_REGION,
)
from codequalitybench.pilot.ec2_public_smoke import (
    CoordinatorCIDRBinding,
    CoordinatorIdentityBinding,
    DefaultNetworkObservation,
    ImmutableSmokeBinding,
    PublicEC2SmokeContractError,
    PublicIPSmokeProposal,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PACKAGE_IDENTITY as PRIVATE_PACKAGE_IDENTITY,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_ID as PRIVATE_PILOT_ID,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_POLICY as PRIVATE_PILOT_POLICY,
)
from codequalitybench.pilot.live_policy import TASK_IDENTITIES
from codequalitybench.validation.private_pilot import (
    OfflineReadinessReceipt,
    _build_offline_readiness_receipt,
)
from codequalitybench.validation.private_pilot_contract import (
    PrivatePilotError,
    canonical_digest,
)

_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ACCOUNT_FINGERPRINT_RE = re.compile(r"^[a-f0-9]{16,128}$")

_CREDIT_BLOCKED_BOUNDARIES = (
    "aws",
    "credentials",
    "oauth",
    "broker",
    "provider",
    "model",
    "agent",
    "benchmark",
    "network",
    "paid",
)

_PUBLIC_SMOKE_PROTECTED_EVENTS = (
    "credential_access",
    "credential_chain_resolution",
    "socket_or_network_egress",
    "aws_api",
    "provider_discovery_or_call",
    "opentofu_plan",
    "opentofu_apply",
    "ec2_launch_or_mutation",
    "ssh_process_or_library_call",
    "harbor_construction_or_launch",
    "oauth_access",
    "model_invocation",
    "coding_agent_invocation",
    "benchmark_execution",
    "paid_activity",
    "branch_push",
    "main_branch_action",
)


@dataclass(frozen=True, slots=True)
class CreditReadinessBindings:
    """Exact, secret-free credit evidence shared by every admission boundary."""

    receipt_identity: str
    account_fingerprint: str
    plan: str
    route: str
    available_allocation: int
    aggregate_ceiling: int
    canonical_unit: str
    signer_identity: str
    ledger_identity: str
    ledger_state_identity: str
    study_identity: str
    safety_policy_identity: str
    authorization_version: str
    matrix_identity: str
    repository_revision: str
    observed_at: str
    expires_at: str
    official_measurable: bool
    signature_verified: bool
    revocation_checked: bool
    reserved_total: int = 0
    permanently_blocked: bool = False

    @property
    def bindings_digest(self) -> str:
        return canonical_digest(asdict(self))

    def validate(self, *, now: datetime | None = None) -> None:
        if self.plan != "ChatGPT 20x" or self.route != "chatgpt-oauth":
            raise PrivatePilotError("credit readiness plan or route mismatch")
        if not _ACCOUNT_FINGERPRINT_RE.fullmatch(self.account_fingerprint):
            raise PrivatePilotError("credit readiness account fingerprint is invalid")
        if not _REVISION_RE.fullmatch(self.repository_revision):
            raise PrivatePilotError("credit readiness revision is invalid")
        for name in (
            "receipt_identity",
            "signer_identity",
            "ledger_identity",
            "ledger_state_identity",
            "study_identity",
            "safety_policy_identity",
            "authorization_version",
            "matrix_identity",
            "canonical_unit",
        ):
            if not getattr(self, name):
                raise PrivatePilotError(f"credit readiness {name} is missing")
        if (
            isinstance(self.available_allocation, bool)
            or not isinstance(self.available_allocation, int)
            or self.available_allocation < 0
            or self.available_allocation % 5
            or self.aggregate_ceiling != self.available_allocation // 5
        ):
            raise PrivatePilotError("credit readiness one-fifth ceiling is invalid")
        if (
            isinstance(self.reserved_total, bool)
            or not isinstance(self.reserved_total, int)
            or self.reserved_total != 0
            or self.permanently_blocked
        ):
            raise PrivatePilotError(
                "credit readiness ledger is not in its initial state"
            )
        if not (
            self.official_measurable
            and self.signature_verified
            and self.revocation_checked
        ):
            raise PrivatePilotError("credit readiness evidence is unverifiable")
        observed = _credit_time(self.observed_at, "observed_at")
        expires = _credit_time(self.expires_at, "expires_at")
        if expires <= observed:
            raise PrivatePilotError("credit readiness validity interval is invalid")
        if now is not None:
            current = now.astimezone(UTC) if now.tzinfo is not None else None
            if current is None or not (observed <= current < expires):
                raise PrivatePilotError("credit readiness evidence is stale or early")


@dataclass(frozen=True, slots=True)
class CreditReadinessDecision:
    eligible_for_admission: bool
    non_authorizing: bool
    code: str
    message: str
    bindings_digest: str | None
    blocked_boundaries: tuple[str, ...] = _CREDIT_BLOCKED_BOUNDARIES


def assess_credit_readiness(
    bindings: CreditReadinessBindings | None,
    *,
    now: datetime,
    protected_boundaries: Mapping[str, object] | None = None,
) -> CreditReadinessDecision:
    """Validate local credit evidence without invoking capability-shaped sentinels."""

    del protected_boundaries
    if bindings is None:
        return CreditReadinessDecision(
            False,
            True,
            "CREDIT-READINESS-REQUIRED",
            "official signed credit evidence is required",
            None,
        )
    try:
        bindings.validate(now=now)
    except PrivatePilotError as exc:
        return CreditReadinessDecision(
            False,
            True,
            "CREDIT-READINESS-DENIED",
            str(exc),
            None,
        )
    return CreditReadinessDecision(
        True,
        True,
        "CREDIT-READINESS-VERIFIED-NON-AUTHORIZING",
        "credit evidence is structurally ready but grants no execution authority",
        bindings.bindings_digest,
    )


def _credit_time(value: str, name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z") or "." in value:
        raise PrivatePilotError(f"credit readiness {name} is invalid")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise PrivatePilotError(f"credit readiness {name} is invalid") from exc
    return parsed.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class PublicEC2SmokeReadinessDecision:
    """Offline readiness evidence that deliberately carries no authority."""

    ready: bool
    non_authorizing: bool
    execution_authorized: bool
    code: str
    message: str
    binding_id: str | None
    checked_protected_events: tuple[str, ...] = _PUBLIC_SMOKE_PROTECTED_EVENTS


class _PublicSmokeReadinessError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _readiness_deny(code: str, message: str) -> NoReturn:
    raise _PublicSmokeReadinessError(f"PUBLIC-EC2-SMOKE-READINESS-{code}", message)


def _readiness_mapping(value: object, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _readiness_deny("INCOMPLETE", f"{name} must be a closed object")
    return value


def _readiness_closed(
    value: Mapping[str, Any], expected: frozenset[str], name: str
) -> None:
    missing = expected - frozenset(value)
    unknown = frozenset(value) - expected
    if missing:
        _readiness_deny("INCOMPLETE", f"{name}.{min(missing)} is required")
    if unknown:
        _readiness_deny("UNSUPPORTED", f"{name}.{min(unknown)} is unsupported")


def _readiness_time(value: object, name: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z") or "." in value:
        _readiness_deny("STALE", f"{name} must be UTC RFC 3339 whole seconds")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        _readiness_deny("STALE", f"{name} must be UTC RFC 3339 whole seconds")
    if parsed.tzinfo is None:
        _readiness_deny("STALE", f"{name} must include UTC timezone data")
    return parsed.astimezone(UTC)


def _readiness_money(value: object, name: str) -> Decimal:
    if not isinstance(value, str) or re.fullmatch(r"\d+\.\d{2}", value) is None:
        _readiness_deny("BUDGET", f"{name} must be a finite two-place amount")
    try:
        amount = Decimal(value)
    except InvalidOperation:
        _readiness_deny("BUDGET", f"{name} must be a finite amount")
    if not amount.is_finite():
        _readiness_deny("BUDGET", f"{name} must be finite")
    return amount


def _validate_public_smoke_review(
    review: object,
    *,
    proposal_id: str,
    binding_id: str,
    network_id: str,
    cidr_id: str,
    repository_revision: str,
    now: datetime,
) -> None:
    value = _readiness_mapping(review, "review")
    fields = frozenset(
        {
            "proposal_id",
            "binding_id",
            "network_observation_id",
            "coordinator_cidr_binding_id",
            "repository_revision",
            "independent",
            "status",
            "reviewed_at",
            "expires_at",
        }
    )
    _readiness_closed(value, fields, "review")
    expected = {
        "proposal_id": proposal_id,
        "binding_id": binding_id,
        "network_observation_id": network_id,
        "coordinator_cidr_binding_id": cidr_id,
        "repository_revision": repository_revision,
        "independent": True,
        "status": "approved",
    }
    for field, expected_value in expected.items():
        if value.get(field) != expected_value:
            _readiness_deny("CHANGED-BINDING", f"review.{field} does not match")
    reviewed_at = _readiness_time(value["reviewed_at"], "review.reviewed_at")
    expires_at = _readiness_time(value["expires_at"], "review.expires_at")
    if not reviewed_at <= now < expires_at:
        _readiness_deny("STALE", "independent review is not currently fresh")


def _validate_public_smoke_launch(
    launch: object,
    *,
    binding_id: str,
    network_id: str,
    cidr_id: str,
    cidr: str,
    repository_revision: str,
    now: datetime,
) -> None:
    value = _readiness_mapping(launch, "launch")
    fields = frozenset(
        {
            "account_id",
            "region",
            "binding_id",
            "network_observation_id",
            "coordinator_cidr_binding_id",
            "repository_revision",
            "instance_count",
            "instance_type",
            "public_ipv4_count",
            "public_ipv6_count",
            "elastic_ip_count",
            "replacement_attempts",
            "security_groups",
            "ingress_rules",
            "storage",
            "instance_profile",
            "task_sandbox_aws_credentials",
            "oauth_credentials",
            "ownership_tags",
            "lease_minutes",
            "estimated_cost_usd",
            "fallback_allowed",
        }
    )
    _readiness_closed(value, fields, "launch")
    exact = {
        "account_id": PUBLIC_SMOKE_ACCOUNT_ID,
        "region": PUBLIC_SMOKE_REGION,
        "binding_id": binding_id,
        "network_observation_id": network_id,
        "coordinator_cidr_binding_id": cidr_id,
        "repository_revision": repository_revision,
        "instance_count": 1,
        "instance_type": "t3.medium",
        "public_ipv4_count": 1,
        "public_ipv6_count": 0,
        "elastic_ip_count": 0,
        "replacement_attempts": 0,
        "security_groups": 1,
        "instance_profile": None,
        "task_sandbox_aws_credentials": False,
        "oauth_credentials": False,
        "lease_minutes": 60,
        "fallback_allowed": False,
    }
    for field, expected in exact.items():
        if value.get(field) != expected:
            code = "CHANGED-BINDING" if field.endswith("_id") else "UNSUPPORTED"
            if field == "lease_minutes":
                code = "LEASE"
            _readiness_deny(code, f"launch.{field} does not match the closed lease")

    ingress = value["ingress_rules"]
    if ingress != [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr": cidr}]:
        _readiness_deny("UNSUPPORTED", "launch ingress is not the exact reviewed /32")
    storage = value["storage"]
    if storage != [
        {
            "volume_type": "gp3",
            "encrypted": True,
            "delete_on_termination": True,
            "snapshot_id": None,
        }
    ]:
        _readiness_deny("UNSUPPORTED", "launch storage is not encrypted ephemeral gp3")

    tags = _readiness_mapping(value["ownership_tags"], "launch.ownership_tags")
    tag_fields = frozenset(
        {
            "FactoryFlowBenchOwner",
            "FactoryFlowBenchPurpose",
            "FactoryFlowBenchExpiresAt",
        }
    )
    _readiness_closed(tags, tag_fields, "launch.ownership_tags")
    for field in ("FactoryFlowBenchOwner", "FactoryFlowBenchPurpose"):
        tag = tags[field]
        if (
            not isinstance(tag, str)
            or not tag.strip()
            or tag.casefold()
            in {
                "placeholder",
                "example",
                "unknown",
            }
        ):
            _readiness_deny("UNSUPPORTED", f"launch.ownership_tags.{field} is invalid")
    expires_at = _readiness_time(
        tags["FactoryFlowBenchExpiresAt"],
        "launch.ownership_tags.FactoryFlowBenchExpiresAt",
    )
    if not now < expires_at <= now + timedelta(minutes=60):
        _readiness_deny("LEASE", "ownership-tag expiry exceeds the finite lease")
    if _readiness_money(
        value["estimated_cost_usd"], "launch.estimated_cost_usd"
    ) > Decimal("2.00"):
        _readiness_deny("BUDGET", "launch estimate exceeds USD 2.00")


def assess_public_ec2_smoke_readiness(
    *,
    proposal: Mapping[str, Any],
    coordinator_identity: Mapping[str, Any],
    binding: Mapping[str, Any],
    network: Mapping[str, Any],
    coordinator_cidr: Mapping[str, Any],
    launch: Mapping[str, Any],
    review: Mapping[str, Any],
    repository_revision: str,
    now: datetime,
    protected_event_counts: Mapping[str, int] | None = None,
    protected_boundaries: Mapping[str, object] | None = None,
) -> PublicEC2SmokeReadinessDecision:
    """Assess only offline preparation and never invoke capability-shaped ports."""

    del protected_boundaries
    binding_id: str | None = None
    try:
        if now.tzinfo is None or now.microsecond:
            _readiness_deny(
                "STALE", "assessment time must be timezone-aware whole seconds"
            )
        current = now.astimezone(UTC)
        if protected_event_counts is None:
            counts = dict.fromkeys(_PUBLIC_SMOKE_PROTECTED_EVENTS, 0)
        else:
            counts = dict(protected_event_counts)
        if set(counts) != set(_PUBLIC_SMOKE_PROTECTED_EVENTS) or any(
            isinstance(count, bool) or not isinstance(count, int) or count != 0
            for count in counts.values()
        ):
            _readiness_deny(
                "PROTECTED-EVENT", "all protected-event counters must be zero"
            )

        proposal_record = PublicIPSmokeProposal.from_dict(proposal)
        identity_record = CoordinatorIdentityBinding.from_dict(coordinator_identity)
        binding_record = ImmutableSmokeBinding.from_dict(binding)
        network_record = DefaultNetworkObservation.from_dict(network)
        cidr_record = CoordinatorCIDRBinding.from_dict(coordinator_cidr)
        binding_id = binding_record.id
        if repository_revision != binding_record.to_dict()["repository_revision"]:
            _readiness_deny(
                "CHANGED-BINDING", "repository revision changed after review"
            )
        if identity_record.to_dict()["proposal_id"] != proposal_record.id:
            _readiness_deny(
                "CHANGED-BINDING", "coordinator identity does not bind proposal"
            )
        binding_value = binding_record.to_dict()
        if (
            binding_value["proposal_id"] != proposal_record.id
            or binding_value["coordinator_identity_binding_id"] != identity_record.id
        ):
            _readiness_deny(
                "CHANGED-BINDING", "immutable binding closure does not match"
            )
        network_value = network_record.to_dict()
        cidr_value = cidr_record.to_dict()
        if network_value["binding_id"] != binding_record.id:
            _readiness_deny("CHANGED-BINDING", "default-network observation changed")
        if cidr_value["binding_id"] != binding_record.id:
            _readiness_deny("CHANGED-BINDING", "coordinator /32 binding changed")
        try:
            parsed_network = ip_network(cidr_value["ipv4_cidr"], strict=True)
        except ValueError:
            _readiness_deny("UNSUPPORTED", "coordinator address is malformed")
        if not isinstance(parsed_network, IPv4Network) or not parsed_network.is_global:
            _readiness_deny(
                "UNSUPPORTED", "coordinator address must be a public IPv4 /32"
            )
        reviewed_at = _readiness_time(
            cidr_value["reviewed_at"], "coordinator_cidr.reviewed_at"
        )
        expires_at = _readiness_time(
            cidr_value["expires_at"], "coordinator_cidr.expires_at"
        )
        if not reviewed_at <= current < expires_at:
            _readiness_deny("STALE", "coordinator /32 binding is not currently fresh")
        if expires_at > reviewed_at + timedelta(minutes=60):
            _readiness_deny("LEASE", "coordinator /32 validity exceeds the lease")

        _validate_public_smoke_launch(
            launch,
            binding_id=binding_record.id,
            network_id=network_record.id,
            cidr_id=cidr_record.id,
            cidr=cidr_value["ipv4_cidr"],
            repository_revision=repository_revision,
            now=current,
        )
        _validate_public_smoke_review(
            review,
            proposal_id=proposal_record.id,
            binding_id=binding_record.id,
            network_id=network_record.id,
            cidr_id=cidr_record.id,
            repository_revision=repository_revision,
            now=current,
        )
    except PublicEC2SmokeContractError as exc:
        return PublicEC2SmokeReadinessDecision(
            False,
            True,
            False,
            "PUBLIC-EC2-SMOKE-READINESS-CONTRACT",
            str(exc),
            binding_id,
        )
    except _PublicSmokeReadinessError as exc:
        return PublicEC2SmokeReadinessDecision(
            False, True, False, exc.code, str(exc), binding_id
        )
    return PublicEC2SmokeReadinessDecision(
        True,
        True,
        False,
        "PUBLIC-EC2-SMOKE-READINESS-VERIFIED-NON-AUTHORIZING",
        "offline bindings are ready but policy authorization and exact user approval remain required",
        binding_id,
    )


@dataclass(frozen=True, slots=True)
class StudyReadinessBindings:
    """Canonical closure over every immutable study authorization input."""

    matrix_digest: str
    task_lifecycle_identities: tuple[tuple[str, str, str], ...]
    governance_receipt_identities: tuple[str, ...]
    controls_digest: str
    budgets_digest: str
    retained_result_identities: tuple[str, ...]
    check_registry_digest: str
    check_results_digest: str
    ledger_baseline_digest: str
    credit_bindings: CreditReadinessBindings | None = None

    @property
    def bindings_digest(self) -> str:
        return canonical_digest(asdict(self))

    def validate(self) -> None:
        digest_fields = (
            self.matrix_digest,
            self.controls_digest,
            self.budgets_digest,
            self.check_registry_digest,
            self.check_results_digest,
            self.ledger_baseline_digest,
        )
        if not all(_DIGEST_RE.fullmatch(value) for value in digest_fields):
            raise PrivatePilotError("readiness study binding digest is invalid")
        if self.task_lifecycle_identities != TASK_IDENTITIES:
            raise PrivatePilotError(
                "readiness task and lifecycle bindings are incomplete"
            )
        if (
            len(self.governance_receipt_identities) != 2
            or len(set(self.governance_receipt_identities)) != 2
            or not all(
                value.startswith("ffb:governance-review:sha256:")
                for value in self.governance_receipt_identities
            )
        ):
            raise PrivatePilotError("readiness governance receipts are incomplete")
        expected_retained = tuple(
            item.result_identity for item in PRIVATE_PILOT_POLICY.retained_results
        )
        if self.retained_result_identities != expected_retained:
            raise PrivatePilotError("readiness retained-result bindings are incomplete")
        if self.credit_bindings is not None:
            self.credit_bindings.validate()


def _read_yaml_mapping(path: Path) -> Mapping[str, object]:
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise PrivatePilotError(
            f"readiness evidence is missing or malformed: {path}"
        ) from exc
    if not isinstance(value, Mapping):
        raise PrivatePilotError(f"readiness evidence is missing or malformed: {path}")
    return value


def _file_digest(path: Path) -> str:
    try:
        return canonical_digest({"bytes": path.read_bytes().hex()})
    except OSError as exc:
        raise PrivatePilotError(
            f"readiness evidence is missing or malformed: {path}"
        ) from exc


def build_study_readiness_bindings(
    root: Path,
    *,
    ledger_path: Path,
    check_results: Mapping[str, object],
    repository_revision: str,
) -> StudyReadinessBindings:
    """Build the exact non-secret closure required before external approval."""

    if not _REVISION_RE.fullmatch(repository_revision):
        raise PrivatePilotError("readiness check revision is invalid")
    from codequalitybench.pilot.ledger import validate_readiness_ledger

    try:
        ledger_baseline_digest = validate_readiness_ledger(ledger_path)
    except Exception as exc:
        raise PrivatePilotError("readiness ledger baseline is invalid") from exc
    repository = root.resolve()
    evidence_root = repository / "specs/012-promote-medium-study/evidence"
    promotion_path = evidence_root / "promotion-receipts.yaml"
    check_registry_path = evidence_root / "check-registry.yaml"
    promotion = _read_yaml_mapping(promotion_path)
    registry = _read_yaml_mapping(check_registry_path)
    registry_checks = registry.get("checks")
    if not isinstance(registry_checks, list):
        raise PrivatePilotError("readiness check registry is malformed")
    required_check_ids = tuple(
        str(item.get("id"))
        for item in registry_checks
        if isinstance(item, Mapping) and item.get("id")
    )
    if len(required_check_ids) != len(registry_checks) or len(
        set(required_check_ids)
    ) != len(required_check_ids):
        raise PrivatePilotError("readiness check registry is incomplete or ambiguous")
    if set(check_results) != set(required_check_ids):
        raise PrivatePilotError("readiness check results are incomplete")
    normalized_results: dict[str, dict[str, str]] = {}
    for check_id in required_check_ids:
        result = check_results[check_id]
        if not isinstance(result, Mapping):
            raise PrivatePilotError("readiness check result is malformed")
        if set(result) != {"status", "evidence_digest", "repository_revision"}:
            raise PrivatePilotError("readiness check result contains unknown fields")
        if (
            result.get("status") != "pass"
            or result.get("repository_revision") != repository_revision
            or not isinstance(result.get("evidence_digest"), str)
            or not _DIGEST_RE.fullmatch(str(result["evidence_digest"]))
        ):
            raise PrivatePilotError(
                "readiness check closure is not passing and revision-bound"
            )
        normalized_results[check_id] = {
            "status": "pass",
            "evidence_digest": str(result["evidence_digest"]),
            "repository_revision": repository_revision,
        }
    promotions = promotion.get("promotions")
    if promotion.get("status") != "pass" or not isinstance(promotions, list):
        raise PrivatePilotError("readiness evidence promotion closure is incomplete")
    governance: list[str] = []
    expected_medium = TASK_IDENTITIES[2:]
    for item, expected in zip(promotions, expected_medium, strict=True):
        if not isinstance(item, Mapping):
            raise PrivatePilotError("readiness evidence promotion closure is malformed")
        task_id, task_identity, lifecycle_identity = expected
        if (
            item.get("candidate_id") != task_id
            or item.get("task_identity") != task_identity
            or item.get("lifecycle_identity") != lifecycle_identity
            or item.get("decision") != "accepted"
        ):
            raise PrivatePilotError("readiness evidence promotion closure drifted")
        governance.append(str(item.get("governance_identity", "")))
    controls = {
        "cells": [
            {
                "outer_workflow": cell.outer_workflow,
                "session_topology": cell.session_topology,
                "inner_harness": cell.inner_harness,
                "inner_harness_version": cell.inner_harness_version,
                "seed": cell.seed,
                "authentication": cell.authentication,
                "fallback": cell.fallback,
                "attempts": cell.attempts,
                "replicate_id": cell.replicate_id,
            }
            for cell in PRIVATE_PILOT_POLICY.cells
        ],
        "max_concurrency": PRIVATE_PILOT_POLICY.max_concurrency,
        "retries_allowed": PRIVATE_PILOT_POLICY.retries_allowed,
        "replacements_allowed": PRIVATE_PILOT_POLICY.replacements_allowed,
    }
    budgets = {
        "per_cell": dict(PRIVATE_PILOT_POLICY.per_cell_budget),
        "profiles": dict(PRIVATE_PILOT_POLICY.profile_cost_caps),
        "study": dict(PRIVATE_PILOT_POLICY.study_budget),
    }
    bindings = StudyReadinessBindings(
        matrix_digest=PRIVATE_PILOT_POLICY.matrix_digest,
        task_lifecycle_identities=TASK_IDENTITIES,
        governance_receipt_identities=tuple(governance),
        controls_digest=canonical_digest(controls),
        budgets_digest=canonical_digest(budgets),
        retained_result_identities=tuple(
            item.result_identity for item in PRIVATE_PILOT_POLICY.retained_results
        ),
        check_registry_digest=_file_digest(check_registry_path),
        check_results_digest=canonical_digest(normalized_results),
        ledger_baseline_digest=ledger_baseline_digest,
    )
    bindings.validate()
    return bindings


@dataclass(frozen=True, slots=True)
class RevisionBoundReadinessReceipt:
    """Deterministic preparation evidence that never authorizes execution."""

    schema_version: str
    policy_id: str
    policy_digest: str
    package_identity: str
    repository_revision: str
    activation_digest: str
    tuple_digest: str
    dependent_identities: tuple[str, ...]
    check_digests: tuple[tuple[str, str], ...]
    study_bindings: StudyReadinessBindings
    created_at: str
    valid_from: str
    expires_at: str
    attempt_reservations: int
    execution_trajectories: int
    execution_authorized: bool
    receipt_digest: str

    @classmethod
    def create(
        cls,
        *,
        policy_digest: str,
        package_identity: str,
        repository_revision: str,
        activation_digest: str,
        dependent_identities: Sequence[str],
        check_digests: Mapping[str, str],
        study_bindings: StudyReadinessBindings,
        created_at: datetime,
        valid_from: datetime | None = None,
        expires_at: datetime | None = None,
    ) -> RevisionBoundReadinessReceipt:
        if policy_digest != PRIVATE_PILOT_POLICY.digest:
            raise PrivatePilotError("readiness policy digest mismatch")
        if not _REVISION_RE.fullmatch(repository_revision):
            raise PrivatePilotError(
                "readiness revision must be exact lowercase Git SHA"
            )
        if package_identity != PRIVATE_PACKAGE_IDENTITY:
            raise PrivatePilotError("readiness package identity mismatch")
        if not _DIGEST_RE.fullmatch(activation_digest):
            raise PrivatePilotError("readiness activation digest is invalid")
        identities = tuple(dependent_identities)
        if not identities or len(identities) != len(set(identities)):
            raise PrivatePilotError(
                "readiness dependent identities must be complete and unique"
            )
        checks = tuple(sorted(check_digests.items()))
        if not checks or not all(
            name and _DIGEST_RE.fullmatch(value) for name, value in checks
        ):
            raise PrivatePilotError(
                "readiness checks require ordered immutable digests"
            )
        study_bindings.validate()
        if study_bindings.credit_bindings is not None:
            if (
                study_bindings.credit_bindings.repository_revision
                != repository_revision
            ):
                raise PrivatePilotError("credit readiness revision mismatch")
            study_bindings.credit_bindings.validate(now=created_at)
        cls._validate_study_checks(dict(checks), study_bindings)
        if created_at.tzinfo is None or created_at.microsecond:
            raise PrivatePilotError(
                "readiness creation time must be timezone-aware whole seconds"
            )
        created = created_at.astimezone(UTC).isoformat().replace("+00:00", "Z")
        valid_start = valid_from or created_at
        valid_end = expires_at or (valid_start + timedelta(hours=24))
        if (
            valid_start.tzinfo is None
            or valid_start.microsecond
            or valid_end.tzinfo is None
            or valid_end.microsecond
        ):
            raise PrivatePilotError(
                "readiness validity must use UTC RFC 3339 whole seconds"
            )
        valid_start = valid_start.astimezone(UTC)
        valid_end = valid_end.astimezone(UTC)
        if valid_start < created_at.astimezone(UTC):
            raise PrivatePilotError("readiness valid_from cannot precede created_at")
        if valid_end <= valid_start:
            raise PrivatePilotError("readiness expires_at must follow valid_from")
        valid_from_value = valid_start.isoformat().replace("+00:00", "Z")
        expires_value = valid_end.isoformat().replace("+00:00", "Z")
        body = {
            "schema_version": "1",
            "policy_id": PRIVATE_PILOT_ID,
            "policy_digest": policy_digest,
            "package_identity": package_identity,
            "repository_revision": repository_revision,
            "activation_digest": activation_digest,
            "tuple_digest": PRIVATE_PILOT_POLICY.tuple_digest,
            "dependent_identities": identities,
            "check_digests": checks,
            "study_bindings": asdict(study_bindings),
            "created_at": created,
            "valid_from": valid_from_value,
            "expires_at": expires_value,
            "attempt_reservations": 0,
            "execution_trajectories": 0,
            "execution_authorized": False,
        }
        return cls(
            schema_version="1",
            policy_id=PRIVATE_PILOT_ID,
            policy_digest=policy_digest,
            package_identity=package_identity,
            repository_revision=repository_revision,
            activation_digest=activation_digest,
            tuple_digest=PRIVATE_PILOT_POLICY.tuple_digest,
            dependent_identities=identities,
            check_digests=checks,
            study_bindings=study_bindings,
            created_at=created,
            valid_from=valid_from_value,
            expires_at=expires_value,
            attempt_reservations=0,
            execution_trajectories=0,
            execution_authorized=False,
            receipt_digest=canonical_digest(body),
        )

    def assert_matches(
        self,
        *,
        policy_digest: str,
        package_identity: str,
        repository_revision: str,
        activation_digest: str,
        dependent_identities: Sequence[str],
        check_digests: Mapping[str, str],
        study_bindings: StudyReadinessBindings,
        now: datetime | None = None,
    ) -> None:
        expected_identities = tuple(dependent_identities)
        expected_checks = tuple(sorted(check_digests.items()))
        expected = (
            "1",
            PRIVATE_PILOT_ID,
            policy_digest,
            package_identity,
            repository_revision,
            activation_digest,
            PRIVATE_PILOT_POLICY.tuple_digest,
            expected_identities,
            expected_checks,
            study_bindings,
        )
        actual = (
            self.schema_version,
            self.policy_id,
            self.policy_digest,
            self.package_identity,
            self.repository_revision,
            self.activation_digest,
            self.tuple_digest,
            self.dependent_identities,
            self.check_digests,
            self.study_bindings,
        )
        if actual != expected:
            raise PrivatePilotError("readiness binding mismatch")
        study_bindings.validate()
        if study_bindings.credit_bindings is not None:
            if (
                study_bindings.credit_bindings.repository_revision
                != repository_revision
            ):
                raise PrivatePilotError("credit readiness revision mismatch")
            study_bindings.credit_bindings.validate(now=now)
        self._validate_study_checks(dict(expected_checks), study_bindings)
        if not expected_identities or len(expected_identities) != len(
            set(expected_identities)
        ):
            raise PrivatePilotError(
                "readiness expected dependent identities must be complete and unique"
            )
        if not expected_checks or not all(
            name and _DIGEST_RE.fullmatch(value) for name, value in expected_checks
        ):
            raise PrivatePilotError(
                "readiness expected checks require immutable digests"
            )
        valid_from = datetime.fromisoformat(self.valid_from)
        expires_at = datetime.fromisoformat(self.expires_at)
        created_at = datetime.fromisoformat(self.created_at)
        if not (created_at <= valid_from < expires_at):
            raise PrivatePilotError("readiness validity interval is invalid")
        if now is not None:
            if now.tzinfo is None or now.microsecond:
                raise PrivatePilotError(
                    "readiness validation time must be UTC whole seconds"
                )
            current = now.astimezone(UTC)
            if not (valid_from <= current < expires_at):
                raise PrivatePilotError("readiness receipt is stale or not yet valid")
        body = asdict(self)
        body.pop("receipt_digest")
        if self.receipt_digest != canonical_digest(body):
            raise PrivatePilotError("readiness receipt digest is invalid")
        if (
            self.execution_authorized
            or self.attempt_reservations
            or self.execution_trajectories
        ):
            raise PrivatePilotError("readiness is non-authorizing")

    @staticmethod
    def _validate_study_checks(
        checks: Mapping[str, str], study_bindings: StudyReadinessBindings
    ) -> None:
        required = {
            "private-pilot-ledger-history": study_bindings.ledger_baseline_digest,
            "feature-check-registry": study_bindings.check_registry_digest,
            "feature-check-results": study_bindings.check_results_digest,
        }
        if any(checks.get(name) != digest for name, digest in required.items()):
            raise PrivatePilotError(
                "readiness checks require complete registry, results, and ledger closure"
            )


def verify_clean_repository_revision(root: Path) -> str:
    """Return the exact HEAD only when ``root`` is the clean Git worktree root."""

    repository = root.resolve()
    git = shutil.which("git")
    if git is None:
        raise PrivatePilotError("readiness requires a trusted local Git executable")

    def run(*args: str) -> str:
        completed = subprocess.run(
            [git, "-C", str(repository), *args],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            raise PrivatePilotError(f"readiness Git verification failed: {detail}")
        return completed.stdout.strip()

    top_level = Path(run("rev-parse", "--show-toplevel")).resolve()
    if top_level != repository:
        raise PrivatePilotError("readiness root must be the exact Git worktree root")
    if run("status", "--porcelain=v1", "--untracked-files=all"):
        raise PrivatePilotError("readiness requires a clean Git worktree")
    revision = run("rev-parse", "--verify", "HEAD")
    if not _REVISION_RE.fullmatch(revision):
        raise PrivatePilotError("readiness requires an exact lowercase Git HEAD")
    return revision


def generate_offline_readiness_receipt(root: Path) -> OfflineReadinessReceipt:
    """Generate a non-authorizing receipt bound to the verified clean Git HEAD."""

    revision = verify_clean_repository_revision(root)
    return _build_offline_readiness_receipt(
        root.resolve(), repository_revision=revision
    )


__all__ = [
    "RevisionBoundReadinessReceipt",
    "StudyReadinessBindings",
    "build_study_readiness_bindings",
    "generate_offline_readiness_receipt",
    "verify_clean_repository_revision",
]
