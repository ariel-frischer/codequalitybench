"""Deterministic offline validation for non-authorizing cloud-runner proposals.

This module only evaluates local mappings. It deliberately has no credential,
network, cloud, container, provider, model, agent, benchmark, reservation, or
billing capability and never invokes capabilities supplied by callers.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from typing import Any

from codequalitybench.pilot.cloud_contracts import (
    AggregateBudgetLedgerBinding,
    CloudRunnerPolicy,
    EC2BaseEnvironmentIdentity,
    HarborControllerProposal,
    SmokePilotPolicyProposal,
    TrustedBrokerTopology,
)
from codequalitybench.pilot.cloud_ledger import EC2BudgetDenied, EC2BudgetPolicy

_EXPECTED_SECTIONS = (
    "topology",
    "environment",
    "ledger_binding",
    "policy",
    "controller",
)
_FALLBACK_FIELDS = (
    "retries_allowed",
    "replacements_allowed",
    "speculative_duplicates_allowed",
    "provider_fallback_allowed",
    "model_fallback_allowed",
    "authentication_fallback_allowed",
    "api_billed_fallback_allowed",
)
_FORBIDDEN_ROUTE_KEYS = frozenset(
    {
        "alternate_auth",
        "alternate_authentication",
        "alternate_provider",
        "api_key",
        "api_keys",
        "auth_route",
        "authorization_header",
        "fallback_route",
        "openrouter",
        "provider_environment_variable",
        "provider_key",
        "provider_key_environment_variable",
        "provider_route",
        "provider_routes",
    }
)
_FORBIDDEN_ROUTE_VALUES = frozenset(
    {
        "api-key",
        "api_key",
        "openrouter",
        "openrouter.ai",
    }
)
_EXPECTED_TOPOLOGY = {
    "credential_owner": "coordinator-side-broker",
    "authenticated_egress_owner": "coordinator-side-broker",
    "broker_count": 1,
    "controller_location": "external-to-task-sandbox",
    "sandbox_credential_posture": "credential-free",
    "sandbox_broker_reachability": "denied",
    "sandbox_provider_reachability": "denied",
}
_EXPECTED_REQUEST_FIELDS = frozenset(
    {"conversation_messages", "model_route_id", "request_budget_id"}
)
_EXPECTED_RESPONSE_FIELDS = frozenset(
    {"assistant_message", "request_count", "token_usage", "stop_reason"}
)
_EXPECTED_FORBIDDEN_DATA_CLASSES = frozenset(
    {
        "authorization-data",
        "broker-control",
        "credentials",
        "hidden-verifier",
        "sandbox-handle",
        "workspace-content",
    }
)
_PROHIBITED_PROPAGATION_KEYS = frozenset(
    {
        "access_token",
        "authorization",
        "authorization_header",
        "broker_control",
        "broker_control_socket",
        "broker_socket",
        "cookie",
        "credential_mount",
        "credential_volume",
        "credentials",
        "hidden_verifier_content",
        "hidden_verifier_payload",
        "id_token",
        "image_credentials",
        "oauth_token",
        "openai_api_key",
        "provider_key_environment_variable",
        "refresh_token",
        "sandbox_handle",
        "unrestricted_path",
        "user_data_credentials",
        "workspace_content",
        "workspace_payload",
    }
)
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_AMI_RE = re.compile(r"^ami-[0-9a-f]{17}$")
_REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-[0-9]+$")
_ACCOUNT_RE = re.compile(r"^[0-9]{12}$")
_VPC_RE = re.compile(r"^vpc-[0-9a-f]{17}$")
_SUBNET_RE = re.compile(r"^subnet-[0-9a-f]{17}$")
_ENVIRONMENT_FIELDS = frozenset(
    {
        "id",
        "schema_version",
        "record_kind",
        "provider",
        "harbor_environment_implementation",
        "image_identity",
        "location_identity",
        "instance_configuration",
        "resource_limits",
        "network_policy",
        "lifetime_cleanup_policy",
    }
)
_RESOURCE_FIELDS = frozenset({"vcpu", "memory_mib", "disk_gib", "processes"})
_CLEANUP_RECEIPT_RESOURCE_TYPES = frozenset(
    {"instance", "volume", "eni", "public-ip", "snapshot", "other-billable-resource"}
)
_MONEY_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]{2})$")
_FORBIDDEN_NETWORK_MARKERS = frozenset(
    {
        "auth",
        "broker",
        "credential",
        "model",
        "oauth",
        "openrouter",
        "provider",
        "token",
    }
)
_SMOKE_PROPOSAL_FIELDS = frozenset(
    {
        "schema_version",
        "record_kind",
        "status",
        "cell_identity",
        "control_identities",
        "id",
    }
)
_SMOKE_CELL = {
    "task_id": "medium-001-deterministic-dag-scheduler",
    "model_id": "gpt-5.6-luna",
    "effort": "max",
    "replicate_id": "replicate-0005",
    "authentication": "chatgpt-oauth",
    "attempts": 1,
    "concurrency": 1,
    "retries_allowed": False,
    "replacements_allowed": False,
    "fallback_allowed": False,
}
_SMOKE_CONTROLS = {
    "workflow_id": "ffb:workflow:sha256:" + "6" * 64,
    "harness_id": "ffb:harness:sha256:" + "7" * 64,
    "seed_id": "ffb:seed:sha256:" + "8" * 64,
    "lifecycle_id": "ffb:lifecycle:sha256:" + "9" * 64,
    "verifier_id": "ffb:verifier:sha256:" + "a" * 64,
    "evidence_id": "ffb:evidence:sha256:" + "b" * 64,
    "environment_id": "ffb:immutable-ec2-environment:sha256:1ac169ab3a611c237b778507b95517d511b1503acf1d5ff3821e1893bbcd18ad",
    "principal_binding_id": "ffb:coordinator-principal-binding:sha256:8bfc7ed185da051f1fbd56f22017b7b3f81a9df54570f8dc1be93b2a86f4734a",
    "credit_guard_id": "ffb:credit-guard-binding:sha256:1f82cc9539d5f7c3ba49183c5f0ac6671d46d07c10a37a298641ee29a50c59f9",
}
_SMOKE_PROPOSAL_ID = (
    "ffb:smoke-pilot-policy-proposal:sha256:"
    "227e2828e4387e9f2008c8de9adf01981908ded4fe7aa6e1bfa67ffa49899bec"
)
_SMOKE_ISOLATION_FIELDS = frozenset(
    {
        "schema_version",
        "record_kind",
        "authorities",
        "sandbox",
        "metadata",
        "network",
        "storage",
        "propagation",
    }
)
_SMOKE_PROPAGATION_FIELDS = frozenset(
    {
        "bootstrap",
        "mounts",
        "files",
        "environment_variables",
        "process_arguments",
        "logs",
        "trajectory",
        "workspace",
        "retained_artifacts",
    }
)


@dataclass(frozen=True, slots=True)
class CloudPolicyDecision:
    """A stable, sanitized, non-authorizing structural decision."""

    eligible: bool
    code: str
    message: str
    policy_id: str | None = None
    non_authorizing: bool = True
    next_permitted_action: str | None = None


@dataclass(frozen=True, slots=True)
class SmokeBudgetPolicyDecision:
    """Sanitized effective limits and identities without reserving usage."""

    eligible: bool
    code: str
    message: str
    effective_ceilings: Mapping[str, int] | None = None
    accounting_identities: Mapping[str, str] | None = None
    non_authorizing: bool = True


def validate_smoke_budget_policy(
    value: Mapping[str, Any],
) -> SmokeBudgetPolicyDecision:
    """Validate preserved limits and independent accounting without side effects."""

    try:
        policy = EC2BudgetPolicy.from_dict(value)
    except (EC2BudgetDenied, TypeError, ValueError):
        return SmokeBudgetPolicyDecision(
            eligible=False,
            code="CLOUD-SMOKE-BUDGET-DENIED",
            message="budget bindings are missing, increased, stale, ambiguous, or cross-subsidized",
        )
    ceilings = dict(policy.effective_limits)
    ceilings["shared_credit"] = policy.shared_credit.effective_ceiling
    ceilings["infrastructure_cost"] = policy.infrastructure.ceiling
    identities = {
        "credit_receipt_id": policy.shared_credit.receipt_id,
        "credit_effective_ceiling_id": policy.shared_credit.effective_ceiling_id,
        "credit_reservation_ledger_id": policy.shared_credit.reservation_ledger_id,
        "infrastructure_ledger_id": policy.infrastructure.ledger_id,
    }
    return SmokeBudgetPolicyDecision(
        eligible=True,
        code="CLOUD-SMOKE-BUDGET-VALID-NON-AUTHORIZING",
        message="all independent ceilings are exact; no usage has been reserved",
        effective_ceilings=MappingProxyType(ceilings),
        accounting_identities=MappingProxyType(identities),
    )


def _decision(
    code: str,
    message: str,
    *,
    eligible: bool = False,
    policy_id: str | None = None,
    next_permitted_action: str | None = None,
) -> CloudPolicyDecision:
    return CloudPolicyDecision(
        eligible=eligible,
        code=code,
        message=message,
        policy_id=policy_id,
        next_permitted_action=next_permitted_action,
    )


def validate_smoke_pilot_policy_proposal(
    proposal: Mapping[str, Any],
    *,
    protected_boundaries: Mapping[str, Callable[[], object]] | None = None,
    schema_root: Path | None = None,
) -> CloudPolicyDecision:
    """Validate the one frozen inactive smoke proposal without external effects."""

    del protected_boundaries
    if not isinstance(proposal, Mapping) or set(proposal) != _SMOKE_PROPOSAL_FIELDS:
        return _decision(
            "CLOUD-SMOKE-BINDING",
            "the smoke proposal must contain only the closed required bindings",
        )

    cell = _mapping(proposal.get("cell_identity"))
    controls = _mapping(proposal.get("control_identities"))
    if (
        cell is None
        or controls is None
        or set(cell) != set(_SMOKE_CELL)
        or set(controls) != set(_SMOKE_CONTROLS)
    ):
        return _decision(
            "CLOUD-SMOKE-BINDING",
            "the smoke proposal must contain only the closed required bindings",
        )
    if proposal.get("status") != "inactive-non-authorizing":
        return _decision(
            "CLOUD-SMOKE-INACTIVE",
            "the smoke proposal must remain inactive and non-authorizing",
        )
    if proposal.get("schema_version") != "2.0.0" or proposal.get("record_kind") != (
        "smoke-pilot-policy-proposal"
    ):
        return _decision(
            "CLOUD-SMOKE-BINDING",
            "the smoke proposal contract identity is not exact",
        )

    if any(
        cell.get(field) != _SMOKE_CELL[field]
        for field in ("task_id", "model_id", "effort", "replicate_id")
    ):
        return _decision(
            "CLOUD-SMOKE-SCOPE",
            "the proposed task model effort and replicate scope must match exactly",
        )
    if cell.get("authentication") != _SMOKE_CELL["authentication"]:
        return _decision(
            "CLOUD-SMOKE-ROUTE",
            "the proposed authentication and provider route must match exactly",
        )
    if cell.get("attempts") != 1:
        return _decision(
            "CLOUD-SMOKE-ATTEMPT",
            "the proposal permits exactly one primary attempt",
        )
    if cell.get("concurrency") != 1:
        return _decision(
            "CLOUD-SMOKE-CONCURRENCY",
            "the proposal permits concurrency one only",
        )
    if any(
        cell.get(field) is not False
        for field in ("retries_allowed", "replacements_allowed", "fallback_allowed")
    ):
        return _decision(
            "CLOUD-SMOKE-NO-FALLBACK",
            "retry replacement refund re-entry substitution and fallback are prohibited",
        )
    if any(controls.get(field) != value for field, value in _SMOKE_CONTROLS.items()):
        return _decision(
            "CLOUD-SMOKE-CONTROL-BINDING",
            "the workflow harness seed lifecycle verifier evidence environment principal and ceiling controls must match exactly",
        )
    if proposal.get("id") != _SMOKE_PROPOSAL_ID:
        return _decision(
            "CLOUD-SMOKE-IDENTITY",
            "the immutable smoke proposal identity must match the reviewed record",
        )

    try:
        model = SmokePilotPolicyProposal.from_dict(proposal, schema_root=schema_root)
    except (TypeError, ValueError):
        return _decision(
            "CLOUD-SMOKE-SCHEMA",
            "the smoke proposal failed closed structural validation",
        )
    return _decision(
        "CLOUD-SMOKE-PROPOSAL-VALID-NON-AUTHORIZING",
        "proposal is structurally valid; live activity remains denied",
        eligible=True,
        policy_id=model.identity,
        next_permitted_action="review-readiness-inputs-offline",
    )


def _contains_forbidden_route(value: object) -> bool:
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = str(raw_key).strip().lower().replace("-", "_")
            if key in _FORBIDDEN_ROUTE_KEYS:
                return True
            if _contains_forbidden_route(item):
                return True
        return False
    if isinstance(value, list | tuple):
        return any(_contains_forbidden_route(item) for item in value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        return normalized in _FORBIDDEN_ROUTE_VALUES
    return False


def _normalized_key(value: object) -> str:
    return str(value).strip().lower().replace("-", "_")


def _contains_prohibited_propagation(value: object) -> bool:
    """Detect declared credential/control paths without inspecting real credentials."""

    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            key = _normalized_key(raw_key)
            if key in _PROHIBITED_PROPAGATION_KEYS:
                return True
            if key == "iam_instance_profile" and item is not None:
                return True
            if key == "credential_inputs" and item != []:
                return True
            if key == "credential_user_data" and item is not False:
                return True
            if key.endswith(("_credentials", "_credential")) and item not in (
                None,
                False,
                [],
                {},
                "",
            ):
                return True
            if _contains_prohibited_propagation(item):
                return True
        return False
    if isinstance(value, list | tuple):
        return any(_contains_prohibited_propagation(item) for item in value)
    return False


def _valid_topology(topology: Mapping[str, Any]) -> bool:
    if any(
        topology.get(key) != expected for key, expected in _EXPECTED_TOPOLOGY.items()
    ):
        return False
    request_fields = topology.get("allowed_request_fields")
    response_fields = topology.get("allowed_response_fields")
    forbidden_classes = topology.get("forbidden_data_classes")
    return (
        isinstance(request_fields, list)
        and frozenset(request_fields) == _EXPECTED_REQUEST_FIELDS
        and len(request_fields) == len(_EXPECTED_REQUEST_FIELDS)
        and isinstance(response_fields, list)
        and frozenset(response_fields) == _EXPECTED_RESPONSE_FIELDS
        and len(response_fields) == len(_EXPECTED_RESPONSE_FIELDS)
        and isinstance(forbidden_classes, list)
        and frozenset(forbidden_classes) == _EXPECTED_FORBIDDEN_DATA_CLASSES
        and len(forbidden_classes) == len(_EXPECTED_FORBIDDEN_DATA_CLASSES)
    )


def _mapping(value: object) -> Mapping[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    return value


def _positive_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_environment_identity(
    environment: Mapping[str, Any],
) -> CloudPolicyDecision | None:
    """Require one closed immutable EC2 identity without lookup or inference."""

    if environment.get("provider") != "amazon-ec2":
        return _decision(
            "CLOUD-POLICY-PROVIDER", "provider must be exact value amazon-ec2"
        )
    if set(environment) != _ENVIRONMENT_FIELDS:
        return _decision(
            "CLOUD-POLICY-ENVIRONMENT-IDENTITY",
            "EC2 environment identity must contain the exact closed field set",
        )
    if environment.get("harbor_environment_implementation") != (
        "harbor.amazon_ec2:0.22.0"
    ):
        return _decision(
            "CLOUD-POLICY-ENVIRONMENT-IDENTITY",
            "Harbor EC2 implementation must be pinned to the reviewed exact version",
        )

    image = _mapping(environment.get("image_identity"))
    if (
        image is None
        or set(image) != {"ami_id", "build_digest", "mutable_tags_allowed"}
        or not isinstance(image.get("ami_id"), str)
        or _AMI_RE.fullmatch(image["ami_id"]) is None
        or not isinstance(image.get("build_digest"), str)
        or _DIGEST_RE.fullmatch(image["build_digest"]) is None
        or image.get("mutable_tags_allowed") is not False
    ):
        return _decision(
            "CLOUD-POLICY-ENVIRONMENT-IDENTITY",
            "EC2 image identity must use one immutable AMI and build digest",
        )

    location = _mapping(environment.get("location_identity"))
    location_fields = {
        "region",
        "availability_zone",
        "account_or_tenancy_id",
        "vpc_id",
        "subnet_id",
    }
    if location is None or set(location) != location_fields:
        return _decision(
            "CLOUD-POLICY-ENVIRONMENT-IDENTITY",
            "EC2 location identity must be complete and unambiguous",
        )
    region = location.get("region")
    zone = location.get("availability_zone")
    if (
        not isinstance(region, str)
        or _REGION_RE.fullmatch(region) is None
        or not isinstance(zone, str)
        or re.fullmatch(rf"{re.escape(region)}[a-z]", zone) is None
        or not isinstance(location.get("account_or_tenancy_id"), str)
        or _ACCOUNT_RE.fullmatch(location["account_or_tenancy_id"]) is None
        or not isinstance(location.get("vpc_id"), str)
        or _VPC_RE.fullmatch(location["vpc_id"]) is None
        or not isinstance(location.get("subnet_id"), str)
        or _SUBNET_RE.fullmatch(location["subnet_id"]) is None
    ):
        return _decision(
            "CLOUD-POLICY-ENVIRONMENT-IDENTITY",
            "EC2 region zone tenancy VPC and subnet identities must be exact and consistent",
        )

    instance = _mapping(environment.get("instance_configuration"))
    instance_fields = {
        "instance_type",
        "architecture",
        "root_volume_gib",
        "bootstrap_digest",
        "configuration_digest",
        "iam_instance_profile",
        "credential_user_data",
    }
    if (
        instance is None
        or set(instance) != instance_fields
        or not isinstance(instance.get("instance_type"), str)
        or not instance["instance_type"]
        or instance.get("architecture") not in {"x86_64", "arm64"}
        or not _positive_int(instance.get("root_volume_gib"))
        or not isinstance(instance.get("bootstrap_digest"), str)
        or _DIGEST_RE.fullmatch(instance["bootstrap_digest"]) is None
        or not isinstance(instance.get("configuration_digest"), str)
        or _DIGEST_RE.fullmatch(instance["configuration_digest"]) is None
        or instance.get("iam_instance_profile") is not None
        or instance.get("credential_user_data") is not False
    ):
        return _decision(
            "CLOUD-POLICY-ENVIRONMENT-IDENTITY",
            "EC2 instance configuration must be immutable role-free and credential-free",
        )
    return None


def _validate_resource_limits(
    environment: Mapping[str, Any], ledger: Mapping[str, Any]
) -> CloudPolicyDecision | None:
    concurrency = ledger.get("max_concurrency")
    if not _positive_int(concurrency):
        return _decision(
            "CLOUD-POLICY-CONCURRENCY",
            "maximum concurrency must be an explicit positive finite integer",
        )
    limits = _mapping(environment.get("resource_limits"))
    per_sandbox = _mapping(limits.get("per_sandbox")) if limits else None
    aggregate = _mapping(limits.get("aggregate")) if limits else None
    if (
        limits is None
        or set(limits) != {"per_sandbox", "aggregate"}
        or per_sandbox is None
        or aggregate is None
        or set(per_sandbox) != _RESOURCE_FIELDS
        or set(aggregate) != _RESOURCE_FIELDS
        or any(not _positive_int(per_sandbox.get(name)) for name in _RESOURCE_FIELDS)
        or any(not _positive_int(aggregate.get(name)) for name in _RESOURCE_FIELDS)
    ):
        return _decision(
            "CLOUD-POLICY-RESOURCE-LIMIT",
            "resource limits must be complete positive finite integers",
        )
    assert isinstance(concurrency, int)
    if any(
        aggregate[name] < per_sandbox[name] * concurrency for name in _RESOURCE_FIELDS
    ):
        return _decision(
            "CLOUD-POLICY-RESOURCE-LIMIT",
            "aggregate resource limits must cover every concurrent sandbox",
        )
    return None


def _validate_network_policy(
    environment: Mapping[str, Any],
) -> CloudPolicyDecision | None:
    network = _mapping(environment.get("network_policy"))
    expected_fields = {
        "default_action",
        "rules",
        "sandbox_authentication_egress",
        "sandbox_model_provider_egress",
    }
    if (
        network is None
        or set(network) != expected_fields
        or network.get("default_action") != "deny"
        or network.get("sandbox_authentication_egress") != "denied"
        or network.get("sandbox_model_provider_egress") != "denied"
    ):
        return _decision(
            "CLOUD-POLICY-NETWORK",
            "network policy must deny by default and prohibit authentication and provider egress",
        )
    rules = network.get("rules")
    if not isinstance(rules, list):
        return _decision(
            "CLOUD-POLICY-NETWORK", "network rules must be an explicit closed list"
        )
    forbidden_destinations = {
        "*",
        "0.0.0.0/0",
        "::/0",
        "oauth-broker-control",
        "model-provider",
        "openrouter",
    }
    for rule in rules:
        item = _mapping(rule)
        if item is None or set(item) != {
            "direction",
            "destination",
            "protocol",
            "ports",
            "purpose",
        }:
            return _decision(
                "CLOUD-POLICY-NETWORK", "network rules must be complete and closed"
            )
        destination = item.get("destination")
        ports = item.get("ports")
        purpose = item.get("purpose")
        destination_tokens = (
            re.split(r"[^a-z0-9]+", destination.lower())
            if isinstance(destination, str)
            else []
        )
        purpose_tokens = (
            re.split(r"[^a-z0-9]+", purpose.lower()) if isinstance(purpose, str) else []
        )
        if (
            item.get("direction") not in {"ingress", "egress"}
            or not isinstance(destination, str)
            or destination.strip().lower() in forbidden_destinations
            or bool(_FORBIDDEN_NETWORK_MARKERS.intersection(destination_tokens))
            or item.get("protocol") not in {"https", "ssh", "tcp", "udp"}
            or not isinstance(ports, list)
            or not ports
            or any(not _positive_int(port) or port > 65535 for port in ports)
            or len(set(ports)) != len(ports)
            or not isinstance(purpose, str)
            or not purpose.strip()
            or bool(_FORBIDDEN_NETWORK_MARKERS.intersection(purpose_tokens))
        ):
            return _decision(
                "CLOUD-POLICY-NETWORK",
                "network destinations protocols ports and purposes must be exact",
            )
    return None


def _validate_lifetime_cleanup(
    environment: Mapping[str, Any],
) -> CloudPolicyDecision | None:
    cleanup = _mapping(environment.get("lifetime_cleanup_policy"))
    if cleanup is None:
        return _decision(
            "CLOUD-POLICY-LIFETIME", "finite lifetime and cleanup policy is required"
        )
    if cleanup.get("launch_mode") != "ephemeral":
        return _decision(
            "CLOUD-POLICY-LIFETIME", "only ephemeral EC2 launch mode is allowed"
        )
    lifetime_fields = (
        "sandbox_timeout_seconds",
        "agent_timeout_seconds",
        "evidence_timeout_seconds",
        "instance_lease_seconds",
        "cleanup_timeout_seconds",
    )
    if any(not _positive_int(cleanup.get(name)) for name in lifetime_fields):
        return _decision(
            "CLOUD-POLICY-LIFETIME",
            "all sandbox agent evidence and instance lifetimes must be finite",
        )
    assert all(isinstance(cleanup[name], int) for name in lifetime_fields)
    if cleanup["instance_lease_seconds"] < (
        cleanup["agent_timeout_seconds"]
        + cleanup["evidence_timeout_seconds"]
        + cleanup["cleanup_timeout_seconds"]
    ):
        return _decision(
            "CLOUD-POLICY-LIFETIME",
            "instance lease must cover agent evidence and bounded cleanup deadlines",
        )
    required_true = (
        "delete_on_termination",
        "immutable_owner_tag_required",
        "expiry_tag_required",
        "startup_stale_resource_preflight_required",
        "stale_resource_reaper_required",
        "cleanup_receipt_required",
    )
    required_false = (
        "persistent_resources_allowed",
        "retained_ebs_allowed",
        "snapshots_allowed",
        "elastic_ips_allowed",
        "nat_gateways_allowed",
        "aws_budget_alarm_satisfies_hard_stop",
    )
    resource_types = cleanup.get("cleanup_receipt_resource_types")
    if (
        cleanup.get("termination_action") != "terminate"
        or not _positive_int(cleanup.get("cleanup_retry_limit"))
        or any(cleanup.get(name) is not True for name in required_true)
        or any(cleanup.get(name) is not False for name in required_false)
        or not isinstance(resource_types, list)
        or frozenset(resource_types) != _CLEANUP_RECEIPT_RESOURCE_TYPES
        or len(resource_types) != len(_CLEANUP_RECEIPT_RESOURCE_TYPES)
    ):
        return _decision(
            "CLOUD-POLICY-CLEANUP",
            "terminate-not-stop cleanup must prove absence of every owned billable resource",
        )
    return None


def _money(value: object) -> Decimal | None:
    if not isinstance(value, str) or _MONEY_RE.fullmatch(value) is None:
        return None
    try:
        return Decimal(value)
    except InvalidOperation:  # pragma: no cover - guarded by exact expression
        return None


def _validate_cost_policy(ledger: Mapping[str, Any]) -> CloudPolicyDecision | None:
    per_cell = _mapping(ledger.get("per_cell_limits"))
    study = _mapping(ledger.get("study_limits"))
    if (
        ledger.get("cost_dimensions_separate") is not True
        or ledger.get("cross_subsidization_allowed") is not False
        or ledger.get("aws_budget_warning_only") is not True
        or per_cell is None
        or study is None
    ):
        return _decision(
            "CLOUD-POLICY-INFRASTRUCTURE-COST",
            "infrastructure cost must be a separate non-offsettable hard ceiling",
        )
    per_infra = _money(per_cell.get("infrastructure_cost_usd"))
    study_infra = _money(study.get("infrastructure_cost_usd"))
    per_model = _money(per_cell.get("model_cost_equivalent_usd"))
    study_model = _money(study.get("model_cost_equivalent_usd"))
    if (
        per_infra is None
        or study_infra is None
        or per_model is None
        or study_model is None
        or study_infra < per_infra
        or study_model < per_model
    ):
        return _decision(
            "CLOUD-POLICY-INFRASTRUCTURE-COST",
            "finite per-cell and study infrastructure cost ceilings are required",
        )
    return None


def validate_smoke_sandbox_boundary(
    boundary: Mapping[str, Any],
    *,
    protected_boundaries: Mapping[str, Callable[[], object]] | None = None,
) -> CloudPolicyDecision:
    """Validate the credential-free Harbor EC2 sandbox boundary offline.

    The protected capability mapping is accepted only for zero-call assertions. It
    is deliberately discarded before any structural validation occurs.
    """

    del protected_boundaries
    if not isinstance(boundary, Mapping) or set(boundary) != _SMOKE_ISOLATION_FIELDS:
        return _decision(
            "CLOUD-SMOKE-ISOLATION-BINDING",
            "sandbox isolation must contain only the closed required fields",
        )
    if (
        boundary.get("schema_version") != "1.0.0"
        or boundary.get("record_kind") != "harbor-ec2-smoke-sandbox-boundary"
    ):
        return _decision(
            "CLOUD-SMOKE-ISOLATION-BINDING",
            "sandbox isolation must contain only the closed required fields",
        )

    authorities = _mapping(boundary.get("authorities"))
    aws = _mapping(authorities.get("aws_coordinator")) if authorities else None
    broker = _mapping(authorities.get("oauth_broker")) if authorities else None
    if (
        authorities is None
        or set(authorities)
        != {"aws_coordinator", "oauth_broker", "separate_authorities"}
        or aws is None
        or set(aws) != {"owner", "purpose", "principal_posture", "exposed_to_sandbox"}
        or broker is None
        or set(broker)
        != {
            "owner",
            "purpose",
            "count",
            "exposed_to_sandbox",
            "direct_provider_route",
            "credential_file_exposed",
        }
    ):
        return _decision(
            "CLOUD-SMOKE-ISOLATION-BINDING",
            "sandbox isolation must contain only the closed required fields",
        )
    if broker.get("credential_file_exposed") is not False:
        return _decision(
            "CLOUD-SMOKE-CREDENTIAL",
            "sandbox credential or control route is prohibited",
        )
    if (
        authorities.get("separate_authorities") is not True
        or aws.get("owner") != "trusted-aws-coordinator"
        or aws.get("purpose") != "exact-ec2-lifecycle-control"
        or aws.get("principal_posture") != "least-privilege-non-root"
        or aws.get("exposed_to_sandbox") is not False
        or broker.get("owner") != "trusted-oauth-broker"
        or broker.get("purpose") != "chatgpt-oauth-and-authenticated-model-egress"
        or broker.get("count") != 1
        or broker.get("exposed_to_sandbox") is not False
        or broker.get("direct_provider_route") is not False
        or aws.get("owner") == broker.get("owner")
    ):
        return _decision(
            "CLOUD-SMOKE-AUTHORITY", "sandbox authority boundary is invalid"
        )

    sandbox = _mapping(boundary.get("sandbox"))
    sandbox_fields = {
        "aws_control_authority",
        "aws_credentials",
        "oauth_material",
        "provider_key",
        "authorization_header",
        "broker_control",
    }
    if sandbox is None or set(sandbox) != sandbox_fields:
        return _decision(
            "CLOUD-SMOKE-ISOLATION-BINDING",
            "sandbox isolation must contain only the closed required fields",
        )
    if sandbox.get("aws_control_authority") is not False:
        return _decision(
            "CLOUD-SMOKE-AUTHORITY", "sandbox authority boundary is invalid"
        )
    if any(
        sandbox.get(field) is not False
        for field in sandbox_fields - {"aws_control_authority"}
    ):
        return _decision(
            "CLOUD-SMOKE-CREDENTIAL",
            "sandbox credential or control route is prohibited",
        )

    metadata = _mapping(boundary.get("metadata"))
    if (
        metadata is None
        or set(metadata)
        != {
            "aws_profile",
            "iam_instance_profile",
            "imdsv2_required",
            "instance_metadata_hop_limit",
            "credential_metadata",
        }
        or metadata.get("aws_profile") is not None
        or metadata.get("iam_instance_profile") is not None
        or metadata.get("imdsv2_required") is not True
        or metadata.get("instance_metadata_hop_limit") != 1
        or metadata.get("credential_metadata") != "denied"
    ):
        return _decision(
            "CLOUD-SMOKE-METADATA",
            "instance profile and credential metadata must be disabled",
        )

    network = _mapping(boundary.get("network"))
    network_fields = {
        "private_subnet_only",
        "public_ip",
        "public_ingress",
        "default_action",
        "wildcard_egress",
        "direct_aws_control_egress",
        "direct_broker_control_egress",
        "direct_authentication_egress",
        "direct_metadata_egress",
        "direct_model_provider_egress",
        "allowed_routes",
    }
    expected_route = {
        "direction": "egress",
        "destination": "coordinator-artifact-endpoint",
        "protocol": "https",
        "ports": [443],
        "purpose": "credential-free-artifact-transfer",
    }
    if (
        network is None
        or set(network) != network_fields
        or network.get("private_subnet_only") is not True
        or network.get("public_ip") is not False
        or network.get("public_ingress") is not False
        or network.get("default_action") != "deny"
        or network.get("wildcard_egress") is not False
        or any(
            network.get(field) != "denied"
            for field in (
                "direct_aws_control_egress",
                "direct_broker_control_egress",
                "direct_authentication_egress",
                "direct_metadata_egress",
                "direct_model_provider_egress",
            )
        )
        or network.get("allowed_routes") != [expected_route]
    ):
        return _decision(
            "CLOUD-SMOKE-NETWORK",
            "sandbox network policy must be private and deny protected routes",
        )

    storage = _mapping(boundary.get("storage"))
    root_volume = _mapping(storage.get("root_volume")) if storage else None
    attached_volume = _mapping(storage.get("attached_volume")) if storage else None
    volume_fields = {
        "volume_type",
        "size_gib",
        "encrypted",
        "delete_on_termination",
        "ephemeral",
    }

    def valid_volume(volume: Mapping[str, Any] | None) -> bool:
        return bool(
            volume is not None
            and set(volume) == volume_fields
            and volume.get("volume_type") == "gp3"
            and _positive_int(volume.get("size_gib"))
            and volume.get("encrypted") is True
            and volume.get("delete_on_termination") is True
            and volume.get("ephemeral") is True
        )

    if (
        storage is None
        or set(storage)
        != {
            "root_volume",
            "attached_volume",
            "persistent_volumes",
            "snapshots",
            "elastic_ip",
            "other_billable_resources",
        }
        or not valid_volume(root_volume)
        or not valid_volume(attached_volume)
        or storage.get("persistent_volumes") is not False
        or storage.get("snapshots") is not False
        or storage.get("elastic_ip") is not False
        or storage.get("other_billable_resources") is not False
    ):
        return _decision(
            "CLOUD-SMOKE-STORAGE",
            "sandbox storage must be finite encrypted ephemeral and delete on termination",
        )

    propagation = _mapping(boundary.get("propagation"))
    if propagation is None or set(propagation) != _SMOKE_PROPAGATION_FIELDS:
        return _decision(
            "CLOUD-SMOKE-ISOLATION-BINDING",
            "sandbox isolation must contain only the closed required fields",
        )
    if any(propagation.get(field) != [] for field in _SMOKE_PROPAGATION_FIELDS):
        return _decision(
            "CLOUD-SMOKE-CREDENTIAL",
            "sandbox credential or control route is prohibited",
        )

    return _decision(
        "CLOUD-SMOKE-ISOLATION-VALID-NON-AUTHORIZING",
        "sandbox isolation is structurally valid; live activity remains denied",
        eligible=True,
    )


def validate_cloud_runner_policy(
    proposal: Mapping[str, Any],
    *,
    protected_boundaries: Mapping[str, Callable[[], object]] | None = None,
    schema_root: Path | None = None,
) -> CloudPolicyDecision:
    """Validate an exact local proposal without crossing a protected boundary.

    ``protected_boundaries`` exists only so tests can install sentinels proving
    that structural eligibility and denial never invoke execution capabilities.
    The mapping is intentionally not read or called.
    """

    del protected_boundaries
    if not isinstance(proposal, Mapping):
        return _decision(
            "CLOUD-POLICY-BINDING", "cloud proposal must be a closed mapping"
        )

    sections = {name: _mapping(proposal.get(name)) for name in _EXPECTED_SECTIONS}
    if any(section is None for section in sections.values()):
        return _decision(
            "CLOUD-POLICY-BINDING", "required cloud contract binding is missing"
        )
    if set(proposal) != set(_EXPECTED_SECTIONS):
        return _decision(
            "CLOUD-POLICY-BINDING", "cloud proposal contains an unknown binding"
        )

    topology = sections["topology"]
    environment = sections["environment"]
    ledger = sections["ledger_binding"]
    policy = sections["policy"]
    controller = sections["controller"]
    assert topology is not None
    assert environment is not None
    assert ledger is not None
    assert policy is not None
    assert controller is not None

    if _contains_prohibited_propagation(proposal):
        return _decision(
            "CLOUD-POLICY-CREDENTIAL-PROPAGATION",
            "credential or broker-control propagation is forbidden",
        )
    if _contains_forbidden_route(proposal):
        return _decision(
            "CLOUD-POLICY-FORBIDDEN-ROUTE",
            "forbidden authentication or provider route declared",
        )
    if policy.get("auth_mode") != "chatgpt-oauth":
        return _decision(
            "CLOUD-POLICY-AUTH-MODE",
            "auth_mode must be exact value chatgpt-oauth",
        )
    if policy.get("api_billing_allowed") is not False:
        return _decision(
            "CLOUD-POLICY-API-BILLING",
            "api_billing_allowed must be explicit boolean false",
        )
    if not _valid_topology(topology):
        return _decision(
            "CLOUD-POLICY-TOPOLOGY",
            "trusted broker topology must preserve external credential-free isolation",
        )

    environment_decision = _validate_environment_identity(environment)
    if environment_decision is not None:
        return environment_decision
    for decision in (
        _validate_resource_limits(environment, ledger),
        _validate_network_policy(environment),
        _validate_lifetime_cleanup(environment),
        _validate_cost_policy(ledger),
    ):
        if decision is not None:
            return decision

    attempt_policy = _mapping(policy.get("attempt_policy"))
    if (
        attempt_policy is None
        or attempt_policy.get("attempts_per_cell") != 1
        or any(attempt_policy.get(field) is not False for field in _FALLBACK_FIELDS)
        or controller.get("attempt_number") != 1
    ):
        return _decision(
            "CLOUD-POLICY-ATTEMPT",
            "exactly one attempt with no retry replacement duplicate or fallback is required",
        )

    required_policy_bindings = ("topology_id", "environment_id", "ledger_binding_id")
    if any(
        not isinstance(policy.get(field), str) for field in required_policy_bindings
    ):
        return _decision(
            "CLOUD-POLICY-BINDING", "required cloud contract binding is missing"
        )

    expected_references = (
        (policy.get("topology_id"), topology.get("id")),
        (policy.get("environment_id"), environment.get("id")),
        (policy.get("ledger_binding_id"), ledger.get("id")),
        (controller.get("broker_topology_id"), topology.get("id")),
        (controller.get("sandbox_environment_id"), environment.get("id")),
        (controller.get("ledger_binding_id"), ledger.get("id")),
    )
    if any(observed != expected for observed, expected in expected_references):
        return _decision(
            "CLOUD-POLICY-REFERENCE",
            "cloud contract identities do not bind one exact proposal",
        )

    try:
        TrustedBrokerTopology.from_dict(topology, schema_root=schema_root)
        environment_model = EC2BaseEnvironmentIdentity.from_dict(
            environment, schema_root=schema_root
        )
        ledger_model = AggregateBudgetLedgerBinding.from_dict(
            ledger, schema_root=schema_root
        )
        policy_model = CloudRunnerPolicy.from_dict(policy, schema_root=schema_root)
        HarborControllerProposal.from_dict(controller, schema_root=schema_root)
    except (TypeError, ValueError):
        return _decision(
            "CLOUD-POLICY-SCHEMA",
            "cloud contract failed closed structural validation",
        )

    assert environment_model.provider == "amazon-ec2"
    if ledger_model.max_concurrency < 1:
        return _decision(
            "CLOUD-POLICY-BINDING", "maximum concurrency must be positive and finite"
        )
    return _decision(
        "CLOUD-POLICY-ELIGIBLE-NON-AUTHORIZING",
        "structurally eligible; live activity remains unauthorized",
        eligible=True,
        policy_id=policy_model.identity,
    )


__all__ = [
    "CloudPolicyDecision",
    "validate_cloud_runner_policy",
    "validate_smoke_pilot_policy_proposal",
    "validate_smoke_sandbox_boundary",
]
