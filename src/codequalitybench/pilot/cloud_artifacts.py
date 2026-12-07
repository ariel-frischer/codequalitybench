"""Canonical redaction and terminal retention for synthetic cloud outcomes.

This module accepts only local JSON-compatible values, rejects authentication
material before retention, and derives identities from the declared canonical
redacted representation. It has no credential, cloud, runtime, or provider
integration.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from codequalitybench.aws_accounts import TARGET_ACCOUNT_ID
from codequalitybench.identity import canonical_bytes, make_identity
from codequalitybench.pilot.cloud_contracts import RedactedTerminalArtifact
from codequalitybench.pilot.cloud_ledger import AtomicCloudLedger, CloudLedgerDenied
from codequalitybench.pilot.ec2_smoke_lifecycle import (
    LifecycleDenied,
    evaluate_private_harbor_cleanup,
)

_COMPLETE_CLEANUP_STATES = {
    "not-started-no-cloud-resource-created",
    "termination-confirmed",
}
_EVIDENCE_MANIFEST_ID = re.compile(r"^ffb:evidence-manifest:sha256:[0-9a-f]{64}$")
_CLEANUP_RECEIPT_ID = re.compile(r"^ffb:cleanup-receipt:sha256:[0-9a-f]{64}$")
_RESOURCE_ABSENCE_KEYS = frozenset(
    {"instance", "volume", "eni", "public_ip", "snapshot", "other_billable_resource"}
)
SMOKE_RESOURCE_CLASSES = frozenset(
    {
        "instance",
        "volume",
        "network_interface",
        "public_address",
        "snapshot",
        "other_billable_resource",
    }
)
SMOKE_TERMINAL_BINDINGS = (
    "policy_id",
    "readiness_id",
    "approval_id",
    "study_id",
    "cell_id",
    "attempt_id",
    "environment_id",
    "coordinator_id",
    "broker_id",
    "model_ledger_id",
    "infrastructure_ledger_id",
    "git_evidence_id",
    "trajectory_id",
    "verifier_id",
    "usage_id",
    "model_cost_id",
    "infrastructure_cost_id",
    "termination_id",
    "cleanup_id",
    "reaper_id",
    "resource_absence_receipt_id",
    "terminal_evidence_id",
)
PRIVATE_EICE_TERMINAL_BINDINGS = (
    "endpoint_id",
    "endpoint_security_group_id",
    "sandbox_security_group_id",
    "tunnel_id",
    "ephemeral_key_id",
    "host_key_id",
    "termination_id",
    "cleanup_id",
    "reaper_id",
    "resource_absence_receipt_id",
    "git_evidence_id",
    "trajectory_id",
    "verifier_id",
    "usage_id",
    "model_cost_id",
    "infrastructure_cost_id",
    "terminal_evidence_id",
)
_PRIVATE_EICE_IDENTITY_KINDS = {
    "endpoint_id": "private-eice-endpoint",
    "endpoint_security_group_id": "private-eice-endpoint-security-group",
    "sandbox_security_group_id": "private-eice-sandbox-security-group",
    "tunnel_id": "private-eice-tunnel-binding",
    "ephemeral_key_id": "private-eice-ephemeral-key",
    "host_key_id": "private-eice-host-trust",
    "termination_id": "termination-receipt",
    "cleanup_id": "cleanup-receipt",
    "reaper_id": "reaper-disposition",
    "resource_absence_receipt_id": "resource-absence-receipt",
    "git_evidence_id": "git-evidence",
    "trajectory_id": "trajectory",
    "verifier_id": "verifier-result",
    "usage_id": "usage",
    "model_cost_id": "model-cost",
    "infrastructure_cost_id": "infrastructure-cost",
    "terminal_evidence_id": "terminal-evidence",
}
SMOKE_TERMINAL_CLASSES = frozenset(
    {
        "success",
        "failure",
        "denial",
        "timeout",
        "interruption",
        "quota-exhaustion",
        "oauth-failure",
        "infrastructure-failure",
        "verifier-failure",
        "evidence-failure",
        "cleanup-failure",
    }
)
_CONTENT_ID = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
_ACCOUNT_ID = re.compile(r"^[0-9]{12}$")
_REGION = re.compile(r"^[a-z]{2}(?:-gov)?-[a-z]+-[0-9]+$")
_DECIMAL = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")
_METRIC_NAME = re.compile(r"^[A-Z][A-Za-z0-9_]{1,127}$")
_PROHIBITED_KEY = re.compile(
    r"(?:authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"oauth[_-]?(?:file|state|token)|cookie|credential|secret|"
    r"broker[_-]?(?:control|socket)|provider[_-]?key)",
    re.IGNORECASE,
)
_PROHIBITED_VALUE = re.compile(
    r"(?:\bbearer\s+|authorization:|auth\.json|openai_api_key|"
    r"anthropic_api_key|openrouter_api_key|opencode_api_key|session=|"
    r"harmless-secret-marker|"
    r"broker[-_ ]control)",
    re.IGNORECASE,
)
_PRIVATE_HARBOR_BINDING_FIELDS = frozenset(
    {
        "request_id",
        "candidate_id",
        "policy_id",
        "policy_version",
        "policy_cell_id",
        "authority_id",
        "repository_revision",
        "attempt_id",
    }
)
_PRIVATE_HARBOR_RESOURCE_FIELDS = frozenset(
    {"ownership_binding_id", "resource_id", "resource_type"}
)

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


class TerminalArtifactError(ValueError):
    """Raised when terminal evidence is inconsistent or cannot be retained."""


class ProhibitedArtifactData(TerminalArtifactError):
    """Raised when credential or authentication material reaches retention."""


def build_resource_absence_receipt(
    *,
    account_id: str,
    region: str,
    ownership_id: str,
    lease_id: str,
    lifecycle_id: str,
    cleanup_id: str,
    query_scope_id: str,
    observed_at: str,
    resource_counts: Mapping[str, int],
) -> dict[str, object]:
    """Build immutable, scoped evidence accounting for every billable class.

    The builder is deliberately local and data-only. It does not discover
    credentials, resolve an SDK chain, or query a cloud API.
    """

    body: dict[str, object] = {
        "schema_version": "1.0.0",
        "record_kind": "harbor-ec2-resource-absence-receipt",
        "account_id": account_id,
        "region": region,
        "ownership_id": ownership_id,
        "lease_id": lease_id,
        "lifecycle_id": lifecycle_id,
        "cleanup_id": cleanup_id,
        "query_scope_id": query_scope_id,
        "observed_at": observed_at,
        "resource_counts": dict(sorted(resource_counts.items())),
    }
    assert_credential_free(body)
    _validate_resource_absence_body(body)
    return {"id": make_identity("resource-absence-receipt", body), **body}


def _private_harbor_bindings(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise TerminalArtifactError("private Harbor receipt bindings are malformed")
    missing = _PRIVATE_HARBOR_BINDING_FIELDS.difference(value)
    if missing:
        field = min(missing)
        raise TerminalArtifactError(
            f"private Harbor receipt binding {field} is required"
        )
    if set(value) != _PRIVATE_HARBOR_BINDING_FIELDS:
        raise TerminalArtifactError("private Harbor receipt bindings are closed")

    bindings: dict[str, str] = {}
    for field in sorted(_PRIVATE_HARBOR_BINDING_FIELDS):
        item = value[field]
        if not isinstance(item, str) or not item:
            raise TerminalArtifactError(
                f"private Harbor receipt binding {field} is invalid"
            )
        if field not in {
            "policy_version",
            "repository_revision",
        } and not _CONTENT_ID.fullmatch(item):
            raise TerminalArtifactError(
                f"private Harbor receipt binding {field} is invalid"
            )
        bindings[field] = item
    if not re.fullmatch(
        r"[0-9a-f]{40}(?:[0-9a-f]{24})?", bindings["repository_revision"]
    ):
        raise TerminalArtifactError(
            "private Harbor receipt binding repository_revision is invalid"
        )
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", bindings["policy_version"]):
        raise TerminalArtifactError(
            "private Harbor receipt binding policy_version is invalid"
        )
    return bindings


def _private_harbor_resource(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping) or set(value) != _PRIVATE_HARBOR_RESOURCE_FIELDS:
        raise TerminalArtifactError("private Harbor receipt resource is malformed")
    resource: dict[str, str] = {}
    for field in sorted(_PRIVATE_HARBOR_RESOURCE_FIELDS):
        item = value[field]
        if not isinstance(item, str) or not item:
            raise TerminalArtifactError(
                f"private Harbor receipt resource {field} is invalid"
            )
        resource[field] = item
    if not _CONTENT_ID.fullmatch(resource["ownership_binding_id"]):
        raise TerminalArtifactError(
            "private Harbor receipt ownership_binding_id is invalid"
        )
    return resource


def build_private_harbor_resource_absence_receipt(
    contract: Mapping[str, object],
    *,
    evaluation_time: str,
) -> dict[str, object]:
    """Build one data-only receipt without treating it as execution authority."""

    if not isinstance(contract, Mapping):
        raise TerminalArtifactError("private Harbor receipt contract is malformed")
    retained_payload = contract.get("retained_payload")
    if retained_payload is not None:
        assert_credential_free(retained_payload)

    bindings = _private_harbor_bindings(contract.get("bindings"))
    try:
        cleanup = evaluate_private_harbor_cleanup(
            contract, evaluation_time=evaluation_time
        )
    except LifecycleDenied as error:
        raise TerminalArtifactError(
            "private Harbor receipt contract is invalid"
        ) from error

    owned_value = contract.get("owned_resources")
    observations_value = contract.get("observations")
    if isinstance(owned_value, (str, bytes)) or not isinstance(owned_value, Sequence):
        raise TerminalArtifactError("private Harbor owned resources are malformed")
    if isinstance(observations_value, (str, bytes)) or not isinstance(
        observations_value, Sequence
    ):
        raise TerminalArtifactError("private Harbor observations are malformed")
    owned = tuple(_private_harbor_resource(item) for item in owned_value)

    observations: dict[tuple[str, str, str], Mapping[str, object]] = {}
    for value in observations_value:
        if not isinstance(value, Mapping):
            raise TerminalArtifactError("private Harbor observation is malformed")
        resource = _private_harbor_resource(value.get("resource"))
        key = (
            resource["ownership_binding_id"],
            resource["resource_id"],
            resource["resource_type"],
        )
        observations[key] = value

    resources: list[dict[str, object]] = []
    for resource in owned:
        key = (
            resource["ownership_binding_id"],
            resource["resource_id"],
            resource["resource_type"],
        )
        observation = observations.get(key)
        if observation is None:
            continue
        observation_id = observation.get("observation_id")
        termination_action = observation.get("termination_action")
        termination_state = observation.get("termination_state")
        absence_state = observation.get("absence_state")
        if not all(
            isinstance(value, str) and value
            for value in (
                observation_id,
                termination_action,
                termination_state,
                absence_state,
            )
        ):
            raise TerminalArtifactError("private Harbor observation is malformed")
        termination_evidence = json.loads(
            json.dumps(observation.get("termination_evidence_id"))
        )
        resources.append(
            {
                "resource": dict(resource),
                "termination_action": termination_action,
                "termination_state": termination_state,
                "termination_evidence_id": termination_evidence,
                "observation_id": observation_id,
                "absence_state": absence_state,
            }
        )
    if not resources:
        raise TerminalArtifactError(
            "private Harbor receipt requires at least one observed owned resource"
        )

    observer_id = contract.get("observer_id")
    observed_at = contract.get("observed_at")
    if not isinstance(observer_id, str) or not observer_id:
        raise TerminalArtifactError("private Harbor receipt observer_id is invalid")
    if not _CONTENT_ID.fullmatch(observer_id):
        raise TerminalArtifactError("private Harbor receipt observer_id is invalid")
    if not isinstance(observed_at, str) or not observed_at:
        raise TerminalArtifactError("private Harbor receipt observed_at is invalid")

    missingness = cleanup["missingness"]
    if missingness is None:
        result: dict[str, object] = {
            "status": "all-absent",
            "observed_resource_count": len(owned),
        }
    else:
        assert isinstance(missingness, Mapping)
        result = {
            "status": "incomplete",
            "reason": missingness["reason"],
            "detail": missingness["detail"],
        }
    body: dict[str, object] = {
        "record_kind": "private-harbor-resource-absence-receipt",
        "schema_version": "1.0.0",
        "bindings": bindings,
        "resources": resources,
        "observer_id": observer_id,
        "observed_at": observed_at,
        "result": result,
        "immutable": True,
    }
    assert_credential_free(body)
    return {
        "receipt_id": make_identity("private-harbor-resource-absence-receipt", body),
        **body,
    }


def build_terminal_evidence_manifest(
    *,
    operational_terminal_class: str,
    stop_reason: str,
    expected_bindings: Mapping[str, str],
    observed_bindings: Mapping[str, str] | Sequence[tuple[str, str]],
    cleanup_state: str,
    resource_absence_receipt: Mapping[str, object],
) -> dict[str, object]:
    """Build a complete manifest or typed incomplete evidence without relabeling outcome."""

    if operational_terminal_class not in SMOKE_TERMINAL_CLASSES:
        raise TerminalArtifactError("operational terminal class is unsupported")
    if not stop_reason:
        raise TerminalArtifactError("terminal stop reason is required")
    _validate_expected_bindings(expected_bindings)
    receipt = _validate_resource_absence_receipt(resource_absence_receipt)
    observed, duplicates = _normalize_observed_bindings(observed_bindings)
    assert_credential_free(observed)

    missingness: list[dict[str, str]] = []
    for field in SMOKE_TERMINAL_BINDINGS:
        if field in duplicates:
            missingness.append({"code": "mandatory-identity-duplicate", "field": field})
        if field not in observed:
            missingness.append({"code": "mandatory-identity-missing", "field": field})
        elif observed[field] != expected_bindings[field]:
            missingness.append({"code": "mandatory-identity-mismatch", "field": field})
    for field in sorted(set(observed).difference(SMOKE_TERMINAL_BINDINGS)):
        missingness.append({"code": "unexpected-identity", "field": field})

    counts = receipt["resource_counts"]
    if not isinstance(counts, Mapping):  # pragma: no cover - validated above
        raise TerminalArtifactError("resource absence counts are malformed")
    resources_absent = all(count == 0 for count in counts.values())
    if not resources_absent:
        missingness.append(
            {
                "code": "owned-resource-remains",
                "field": "resource_absence_receipt_id",
            }
        )
    effective_cleanup = cleanup_state
    if cleanup_state not in _COMPLETE_CLEANUP_STATES:
        missingness.append({"code": "cleanup-incomplete", "field": "cleanup_id"})
        effective_cleanup = "incomplete"
    elif not resources_absent:
        effective_cleanup = "incomplete"

    missingness.sort(key=lambda item: (item["field"], item["code"]))
    body: dict[str, object] = {
        "schema_version": "1.0.0",
        "record_kind": "harbor-ec2-terminal-evidence-manifest",
        "operational_terminal_class": operational_terminal_class,
        "stop_reason": stop_reason,
        "cleanup_state": effective_cleanup,
        "evidence_state": "complete" if not missingness else "incomplete",
        "bindings": dict(sorted(observed.items())),
        "missingness": missingness,
        "resource_absence_receipt_id": receipt["id"],
    }
    assert_credential_free(body)
    return {"id": make_identity("terminal-evidence", body), **body}


def build_private_eice_terminal_evidence_manifest(
    *,
    operational_terminal_class: str,
    stop_reason: str,
    expected_bindings: Mapping[str, str],
    observed_bindings: Mapping[str, str] | Sequence[tuple[str, str]],
    metric_observation: Mapping[str, object],
    price_observation: Mapping[str, object],
) -> dict[str, object]:
    """Attach private transport evidence without changing the factual outcome.

    Metric and price records are retained only as diagnostic, content-addressed
    observations. They are deliberately absent from attempt, eligibility, budget,
    accounting, and terminal-cause inputs, so they cannot alter those decisions.
    """

    if operational_terminal_class not in SMOKE_TERMINAL_CLASSES:
        raise TerminalArtifactError("operational terminal class is unsupported")
    if not stop_reason:
        raise TerminalArtifactError("terminal stop reason is required")
    _validate_identity_bindings(
        expected_bindings,
        required=PRIVATE_EICE_TERMINAL_BINDINGS,
        label="private EICE terminal",
    )
    for field, kind in _PRIVATE_EICE_IDENTITY_KINDS.items():
        if not expected_bindings[field].startswith(f"ffb:{kind}:sha256:"):
            raise TerminalArtifactError(
                f"expected private EICE terminal {field} kind is invalid"
            )
    observed, duplicates = _normalize_observed_bindings(observed_bindings)
    assert_credential_free(observed)

    missingness: list[dict[str, str]] = []
    for field in PRIVATE_EICE_TERMINAL_BINDINGS:
        if field in duplicates:
            missingness.append({"code": "mandatory-identity-duplicate", "field": field})
        if field not in observed:
            missingness.append({"code": "mandatory-identity-missing", "field": field})
        elif observed[field] != expected_bindings[field]:
            missingness.append({"code": "mandatory-identity-mismatch", "field": field})
    for field in sorted(set(observed).difference(PRIVATE_EICE_TERMINAL_BINDINGS)):
        missingness.append({"code": "unexpected-identity", "field": field})

    observations: dict[str, dict[str, object]] = {}
    for slot, observation in (
        ("metric", metric_observation),
        ("price", price_observation),
    ):
        normalized, valid = _normalize_private_eice_observation(observation, slot=slot)
        observations[slot] = normalized
        if not valid:
            missingness.append(
                {
                    "code": "evidence-identity-tampered",
                    "field": f"{slot}_observation_id",
                }
            )

    missingness.sort(key=lambda item: (item["field"], item["code"]))
    complete = not missingness
    body: dict[str, object] = {
        "schema_version": "1.0.0",
        "record_kind": "private-eice-terminal-evidence-manifest",
        "operational_terminal_class": operational_terminal_class,
        "stop_reason": stop_reason,
        "evidence_state": "complete" if complete else "incomplete",
        "analysis_eligible": complete,
        "bindings": dict(sorted(observed.items())),
        "observations": observations,
        "missingness": missingness,
    }
    assert_credential_free(body)
    return {"id": make_identity("private-eice-terminal-evidence", body), **body}


def _normalize_private_eice_observation(
    observation: Mapping[str, object], *, slot: str
) -> tuple[dict[str, object], bool]:
    """Return a canonical diagnostic observation and whether its identity is valid."""

    assert_credential_free(observation)
    normalized = _json_object_copy(observation)
    identity = normalized.get("id")
    body = {key: value for key, value in normalized.items() if key != "id"}
    expected_kind = "basic-ec2-metrics" if slot == "metric" else "public-ec2-price"
    expected_reason = (
        "PRIVATE-EICE-OBSERVATION-NOT-COLLECTED"
        if slot == "metric"
        else "PRIVATE-EICE-PRICE-NOT-COLLECTED"
    )
    status = body.get("status")
    common_valid = (
        body.get("schema_version") == "1.0.0"
        and body.get("environment_identity") == "factoryflowbench-dty"
        and body.get("observation_kind") == expected_kind
        and body.get("diagnostic_only") is True
        and isinstance(identity, str)
        and _CONTENT_ID.fullmatch(identity) is not None
    )
    if status == "missing":
        shape_valid = (
            set(normalized)
            == {
                "id",
                "schema_version",
                "record_kind",
                "environment_identity",
                "observation_kind",
                "status",
                "reason_code",
                "diagnostic_only",
            }
            and body.get("record_kind") == "private-eice-observation-missingness"
            and body.get("reason_code") == expected_reason
        )
        identity_kind = "private-eice-observation-missingness"
    elif status == "observed":
        values = body.get("values")
        shape_valid = (
            set(normalized)
            == {
                "id",
                "schema_version",
                "record_kind",
                "environment_identity",
                "observation_kind",
                "status",
                "values",
                "diagnostic_only",
            }
            and body.get("record_kind") == "private-eice-observation"
            and isinstance(values, Mapping)
            and _valid_private_eice_observation_values(values, slot=slot)
        )
        identity_kind = "private-eice-observation"
    else:
        shape_valid = False
        identity_kind = "private-eice-observation-missingness"
    identity_valid = identity == make_identity(identity_kind, body)
    return normalized, common_valid and shape_valid and identity_valid


def _valid_private_eice_observation_values(
    values: Mapping[object, object], *, slot: str
) -> bool:
    """Validate one closed diagnostic value without granting accounting meaning."""

    if slot == "metric":
        if set(values) != {"metric_name", "statistic", "unit", "value", "observed_at"}:
            return False
        if _METRIC_NAME.fullmatch(str(values.get("metric_name", ""))) is None:
            return False
        if values.get("statistic") not in {
            "Average",
            "Maximum",
            "Minimum",
            "SampleCount",
            "Sum",
        }:
            return False
        if values.get("unit") not in {
            "Bytes",
            "Bytes/Second",
            "Count",
            "Count/Second",
            "Percent",
            "Seconds",
        }:
            return False
    else:
        if set(values) != {
            "instance_type",
            "currency",
            "unit",
            "value",
            "observed_at",
        }:
            return False
        instance_type = values.get("instance_type")
        if not isinstance(instance_type, str) or not instance_type.strip():
            return False
        if values.get("currency") != "USD" or values.get("unit") != "Hrs":
            return False
    value = values.get("value")
    if not isinstance(value, str) or _DECIMAL.fullmatch(value) is None:
        return False
    observed_at = values.get("observed_at")
    if not isinstance(observed_at, str):
        return False
    try:
        return datetime.fromisoformat(observed_at).tzinfo is not None
    except ValueError:
        return False


def _validate_resource_absence_body(body: Mapping[str, object]) -> None:
    if _ACCOUNT_ID.fullmatch(str(body.get("account_id", ""))) is None:
        raise TerminalArtifactError("resource absence account identity is invalid")
    if _REGION.fullmatch(str(body.get("region", ""))) is None:
        raise TerminalArtifactError("resource absence region is invalid")
    for field in (
        "ownership_id",
        "lease_id",
        "lifecycle_id",
        "cleanup_id",
        "query_scope_id",
    ):
        if _CONTENT_ID.fullmatch(str(body.get(field, ""))) is None:
            raise TerminalArtifactError(f"resource absence {field} is invalid")
    observed_at = body.get("observed_at")
    if not isinstance(observed_at, str):
        raise TerminalArtifactError("resource absence observation time is invalid")
    try:
        parsed = datetime.fromisoformat(observed_at)
    except ValueError as exc:
        raise TerminalArtifactError(
            "resource absence observation time is invalid"
        ) from exc
    if parsed.tzinfo is None:
        raise TerminalArtifactError("resource absence observation time is invalid")
    counts = body.get("resource_counts")
    if not isinstance(counts, Mapping) or set(counts) != SMOKE_RESOURCE_CLASSES:
        raise TerminalArtifactError("resource absence resource classes are incomplete")
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise TerminalArtifactError(
            "resource absence counts must be non-negative integers"
        )


def _validate_resource_absence_receipt(
    receipt: Mapping[str, object],
) -> dict[str, object]:
    assert_credential_free(receipt)
    if set(receipt) != {
        "id",
        "schema_version",
        "record_kind",
        "account_id",
        "region",
        "ownership_id",
        "lease_id",
        "lifecycle_id",
        "cleanup_id",
        "query_scope_id",
        "observed_at",
        "resource_counts",
    }:
        raise TerminalArtifactError("resource absence receipt is not a closed record")
    body = {key: value for key, value in receipt.items() if key != "id"}
    if (
        body.get("schema_version") != "1.0.0"
        or body.get("record_kind") != "harbor-ec2-resource-absence-receipt"
    ):
        raise TerminalArtifactError("resource absence receipt metadata is invalid")
    _validate_resource_absence_body(body)
    if receipt.get("id") != make_identity("resource-absence-receipt", body):
        raise TerminalArtifactError("resource absence receipt identity is invalid")
    return _json_object_copy(receipt)


def _validate_expected_bindings(bindings: Mapping[str, str]) -> None:
    _validate_identity_bindings(
        bindings,
        required=SMOKE_TERMINAL_BINDINGS,
        label="terminal",
    )


def _validate_identity_bindings(
    bindings: Mapping[str, str], *, required: Sequence[str], label: str
) -> None:
    if set(bindings) != set(required):
        raise TerminalArtifactError(
            f"expected {label} identity bindings are incomplete"
        )
    if any(_CONTENT_ID.fullmatch(value) is None for value in bindings.values()):
        raise TerminalArtifactError(f"expected {label} identity binding is invalid")
    if len(set(bindings.values())) != len(bindings):
        raise TerminalArtifactError(
            f"expected {label} identity bindings are not unique"
        )


def _normalize_observed_bindings(
    bindings: Mapping[str, str] | Sequence[tuple[str, str]],
) -> tuple[dict[str, str], frozenset[str]]:
    items = (
        tuple(bindings.items()) if isinstance(bindings, Mapping) else tuple(bindings)
    )
    observed: dict[str, str] = {}
    duplicates: set[str] = set()
    for item in items:
        if not isinstance(item, tuple) or len(item) != 2:
            raise TerminalArtifactError("observed terminal bindings are malformed")
        field, identity = item
        if not isinstance(field, str) or not isinstance(identity, str):
            raise TerminalArtifactError("observed terminal bindings must be strings")
        if _CONTENT_ID.fullmatch(identity) is None:
            raise TerminalArtifactError("observed terminal identity binding is invalid")
        if field in observed:
            duplicates.add(field)
        else:
            observed[field] = identity
    return observed, frozenset(duplicates)


def _json_object_copy(value: Mapping[str, object]) -> dict[str, object]:
    copied = json.loads(json.dumps(value, sort_keys=True, allow_nan=False))
    if not isinstance(copied, dict):  # pragma: no cover - mapping guarantees this
        raise TerminalArtifactError("canonical evidence object is malformed")
    return copied


def assert_credential_free(value: object, *, path: str = "$redacted") -> None:
    """Recursively reject prohibited keys and secret-like values without echoing them."""

    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TerminalArtifactError("retained JSON object keys must be strings")
            if _PROHIBITED_KEY.search(key):
                raise ProhibitedArtifactData(
                    f"prohibited authentication data at sanitized path {path}"
                )
            assert_credential_free(item, path=f"{path}.*")
        return
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        for item in value:
            assert_credential_free(item, path=f"{path}[]")
        return
    if isinstance(value, str) and _PROHIBITED_VALUE.search(value):
        raise ProhibitedArtifactData(
            f"prohibited authentication data at sanitized path {path}"
        )
    if value is not None and not isinstance(value, bool | int | str):
        raise TerminalArtifactError("retained artifact inputs must be canonical JSON")


def build_terminal_artifact(
    *,
    cell_id: str,
    outcome_id: str,
    terminal_disposition: str,
    policy_provenance: Mapping[str, object],
    runtime_provenance: Mapping[str, object],
    terminal_evidence: Mapping[str, object],
    retained_payload: object | None = None,
) -> RedactedTerminalArtifact:
    """Build one schema-valid immutable artifact after fail-closed redaction scans."""

    for supplied in (
        policy_provenance,
        runtime_provenance,
        terminal_evidence,
        retained_payload,
    ):
        assert_credential_free(supplied)
    _validate_terminal_evidence(terminal_disposition, terminal_evidence)

    basis: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "cloud-runner-terminal-artifact",
        "cell_id": cell_id,
        "outcome_id": outcome_id,
        "terminal_disposition": terminal_disposition,
        "policy_provenance": _json_copy(policy_provenance),
        "runtime_provenance": _json_copy(runtime_provenance),
        "terminal_evidence": _json_copy(terminal_evidence),
    }
    normalized_digest = f"sha256:{hashlib.sha256(canonical_bytes(basis)).hexdigest()}"
    record = {
        **basis,
        "redaction_attestation": {
            "representation": "canonical-redacted-json-v1",
            "credential_fields_present": False,
            "authorization_data_present": False,
            "sensitive_headers_present": False,
            "sandbox_secrets_present": False,
            "scan_passed": True,
            "normalized_digest": normalized_digest,
        },
    }
    record["id"] = make_identity("cloud-runner-terminal-artifact", record)
    return RedactedTerminalArtifact.from_dict(record)


def retain_terminal_artifact(
    path: Path, artifact: RedactedTerminalArtifact
) -> tuple[RedactedTerminalArtifact, ...]:
    """Retain exactly one immutable artifact for each expected cell."""

    state, handle, lock = _open_store(path)
    try:
        cell_id = artifact.to_dict()["cell_id"]
        existing = state["artifacts"].get(cell_id)
        if existing is not None:
            existing_artifact = RedactedTerminalArtifact.from_dict(existing)
            if existing_artifact.identity == artifact.identity:
                return _artifacts_from_state(state)
            raise TerminalArtifactError(
                "each expected cell permits exactly one terminal record"
            )
        state["artifacts"][cell_id] = artifact.to_dict()
        _write_store(handle, state)
        return _artifacts_from_state(state)
    finally:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()
        lock.release()


def load_retained_artifacts(path: Path) -> tuple[RedactedTerminalArtifact, ...]:
    if not path.exists():
        return ()
    state, handle, lock = _open_store(path)
    try:
        return _artifacts_from_state(state)
    finally:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()
        lock.release()


def finalize_terminal_artifact(
    ledger: AtomicCloudLedger,
    artifact_path: Path,
    artifact: RedactedTerminalArtifact,
) -> None:
    """Reconcile the ledger stop with one retained artifact and no new attempt."""

    value = artifact.to_dict()
    cell_id = value["cell_id"]
    stop_reason = value["terminal_evidence"]["stop_reason"]
    snapshot = ledger.snapshot()
    if cell_id in snapshot.terminal_artifacts:
        raise TerminalArtifactError("cell already has a terminal artifact")
    if snapshot.stop_reasons.get(cell_id) != stop_reason:
        raise TerminalArtifactError(
            "terminal artifact stop reason does not reconcile with ledger"
        )
    retain_terminal_artifact(artifact_path, artifact)
    try:
        ledger.terminalize(cell_id, artifact.identity, stop_reason)
    except CloudLedgerDenied as exc:
        reconciled = ledger.snapshot().terminal_artifacts.get(cell_id)
        if reconciled == artifact.identity:
            return
        raise TerminalArtifactError(
            "terminal artifact ledger reconciliation failed"
        ) from exc


def _validate_terminal_evidence(
    terminal_disposition: str, evidence: Mapping[str, object]
) -> None:
    complete = evidence.get("mandatory_evidence_complete")
    cleanup_state = evidence.get("cleanup_state")
    result_state = evidence.get("result_state")
    evidence_manifest_id = evidence.get("evidence_manifest_id")
    cleanup_receipt_id = evidence.get("cleanup_receipt_id")
    resource_absence = evidence.get("resource_absence")
    absence_confirmed = (
        isinstance(resource_absence, Mapping)
        and set(resource_absence) == _RESOURCE_ABSENCE_KEYS
        and all(value == "absent-confirmed" for value in resource_absence.values())
    )
    if complete is True and (
        cleanup_state not in _COMPLETE_CLEANUP_STATES
        or not isinstance(evidence_manifest_id, str)
        or _EVIDENCE_MANIFEST_ID.fullmatch(evidence_manifest_id) is None
        or not isinstance(cleanup_receipt_id, str)
        or _CLEANUP_RECEIPT_ID.fullmatch(cleanup_receipt_id) is None
        or not absence_confirmed
    ):
        raise TerminalArtifactError(
            "mandatory evidence cannot be complete without evidence, cleanup, and resource absence receipts"
        )
    if terminal_disposition == "missing-evidence" and complete is not False:
        raise TerminalArtifactError(
            "missing evidence cannot be represented as complete"
        )
    if terminal_disposition == "success" and (
        complete is not True or result_state != "success"
    ):
        raise TerminalArtifactError("success requires complete successful evidence")
    expected_results = {
        "denied": "denied",
        "failed": "failed",
        "early-stop": "early-stop",
        "cleanup-failure": "failed",
        "missing-evidence": "missing-evidence",
    }
    expected = expected_results.get(terminal_disposition)
    if expected is not None and result_state != expected:
        raise TerminalArtifactError("terminal disposition and result state mismatch")
    if terminal_disposition in {
        "orphan-detected",
        "reaper-action",
    } and result_state != ("unavailable-with-cause"):
        raise TerminalArtifactError(
            "resource terminal state must preserve unavailable cause"
        )


def _json_copy(value: Mapping[str, object]) -> dict[str, Any]:
    try:
        copied = json.loads(
            json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True)
        )
    except (TypeError, ValueError) as exc:
        raise TerminalArtifactError(
            "terminal artifact input is not canonical JSON"
        ) from exc
    if not isinstance(copied, dict):
        raise TerminalArtifactError("terminal artifact object is malformed")
    return copied


def _path_lock(path: Path) -> threading.Lock:
    with _PATH_LOCKS_GUARD:
        return _PATH_LOCKS.setdefault(str(path.resolve()), threading.Lock())


def _open_store(path: Path) -> tuple[dict[str, Any], Any, threading.Lock]:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock = _path_lock(path)
    lock.acquire()
    handle = None
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        handle = os.fdopen(descriptor, "r+b", closefd=True)
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise TerminalArtifactError(
                "terminal artifact store must be a regular file"
            )
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        raw = handle.read()
        state = (
            _decode_store(raw) if raw else {"schema_version": "1.0.0", "artifacts": {}}
        )
        return state, handle, lock
    except Exception:
        if handle is not None:
            handle.close()
        lock.release()
        raise


def _decode_store(raw: bytes) -> dict[str, Any]:
    try:
        state = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TerminalArtifactError("terminal artifact store is malformed") from exc
    if (
        not isinstance(state, dict)
        or set(state) != {"schema_version", "artifacts"}
        or state["schema_version"] != "1.0.0"
        or not isinstance(state["artifacts"], dict)
    ):
        raise TerminalArtifactError("terminal artifact store is malformed")
    for cell_id, value in state["artifacts"].items():
        if not isinstance(cell_id, str) or not isinstance(value, Mapping):
            raise TerminalArtifactError("terminal artifact store is malformed")
        artifact = RedactedTerminalArtifact.from_dict(value)
        if artifact.to_dict()["cell_id"] != cell_id:
            raise TerminalArtifactError("terminal artifact cell identity mismatch")
    return state


def _write_store(handle: Any, state: Mapping[str, object]) -> None:
    encoded = (
        json.dumps(state, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        + "\n"
    ).encode()
    handle.seek(0)
    handle.write(encoded)
    handle.truncate()
    handle.flush()
    os.fsync(handle.fileno())


def _artifacts_from_state(
    state: Mapping[str, Any],
) -> tuple[RedactedTerminalArtifact, ...]:
    return tuple(
        RedactedTerminalArtifact.from_dict(state["artifacts"][cell_id])
        for cell_id in sorted(state["artifacts"])
    )


__all__ = [
    "ProhibitedArtifactData",
    "TerminalArtifactError",
    "assert_credential_free",
    "build_terminal_artifact",
    "finalize_terminal_artifact",
    "load_retained_artifacts",
    "retain_terminal_artifact",
]


PUBLIC_ABSENCE_CLASSES = (
    "instance",
    "volume",
    "network-interface",
    "ephemeral-key",
    "security-group",
)
_PUBLIC_AWS_ID = re.compile(r"^(?:i|vol|eni|key|sg)-[0-9a-f]{8,17}$")
_PUBLIC_GIT_REVISION = re.compile(r"^[0-9a-f]{40}$")
_PUBLIC_CLEANUP_ACTIONS = (
    "terminate-instance",
    "wait-for-termination",
    "cleanup-owned-dependencies",
    "delete-ephemeral-key",
    "delete-security-group",
    "observe-absence",
)


class PublicArtifactError(TerminalArtifactError):
    """Raised when public smoke evidence is incomplete or scope-ambiguous."""


def _public_id(value: object, kind: str, field: str) -> str:
    if not isinstance(value, str) or _CONTENT_ID.fullmatch(value) is None:
        raise PublicArtifactError(
            f"public {field} must be an immutable content identity"
        )
    if value.split(":", 2)[1] != kind:
        raise PublicArtifactError(f"public {field} has the wrong identity kind")
    return value


def _public_resource_id(value: object, field: str) -> str:
    if not isinstance(value, str) or _PUBLIC_AWS_ID.fullmatch(value) is None:
        raise PublicArtifactError(
            f"public {field} must be an exact ephemeral resource ID"
        )
    return value


def _public_revision(value: object) -> str:
    if not isinstance(value, str) or _PUBLIC_GIT_REVISION.fullmatch(value) is None:
        raise PublicArtifactError(
            "public revision must be one lowercase immutable revision"
        )
    return value


def _public_time(value: object) -> str:
    if not isinstance(value, str):
        raise PublicArtifactError("public observation time must be an RFC3339 string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise PublicArtifactError("public observation time is invalid") from exc
    if parsed.tzinfo is None:
        raise PublicArtifactError("public observation time must be timezone-aware")
    return value


def build_public_resource_set(
    *,
    binding_id: str,
    account_id: str,
    region: str,
    instance_id: str,
    volume_ids: Sequence[str],
    network_interface_ids: Sequence[str],
    ephemeral_key_id: str,
    security_group_id: str,
    ownership_tags: Mapping[str, str],
) -> dict[str, object]:
    """Build one immutable closed resource set without accepting private data."""

    _public_id(binding_id, "immutable-public-smoke-binding", "binding_id")
    if account_id != TARGET_ACCOUNT_ID or region != "us-east-1":
        raise PublicArtifactError("public resource set has an unauthorized location")
    instance = _public_resource_id(instance_id, "instance_id")
    volumes = tuple(_public_resource_id(item, "volume_ids") for item in volume_ids)
    enis = tuple(
        _public_resource_id(item, "network_interface_ids")
        for item in network_interface_ids
    )
    key = _public_resource_id(ephemeral_key_id, "ephemeral_key_id")
    group = _public_resource_id(security_group_id, "security_group_id")
    if (
        not volumes
        or not enis
        or len(set(volumes + enis + (instance, key, group)))
        != len(volumes + enis + (instance, key, group))
    ):
        raise PublicArtifactError(
            "public resource set IDs must be non-empty and unique"
        )
    expected_tags = {
        "FactoryFlowBenchOwner",
        "FactoryFlowBenchPurpose",
        "FactoryFlowBenchExpiresAt",
    }
    if set(ownership_tags) != expected_tags or any(
        not isinstance(value, str) or not value for value in ownership_tags.values()
    ):
        raise PublicArtifactError("public resource ownership tags are incomplete")
    body: dict[str, object] = {
        "schema_version": "1.0.0",
        "record_kind": "public-smoke-run-owned-resource-set",
        "binding_id": binding_id,
        "account_id": account_id,
        "region": region,
        "instance_id": instance,
        "volume_ids": list(volumes),
        "network_interface_ids": list(enis),
        "ephemeral_key_id": key,
        "security_group_id": group,
        "ownership_tags": dict(sorted(ownership_tags.items())),
    }
    assert_credential_free(body)
    body["id"] = make_identity("public-smoke-run-owned-resource-set", body)
    return body


def build_public_cleanup_outcome(
    *,
    binding_id: str,
    resource_set_id: str,
    terminal_cause: str,
    ordered_actions: Sequence[str],
    residual_resource_ids: Sequence[str],
    terminal_status: str,
) -> dict[str, object]:
    """Build an exact cleanup result while preserving residual failures."""

    _public_id(binding_id, "immutable-public-smoke-binding", "binding_id")
    _public_id(
        resource_set_id, "public-smoke-run-owned-resource-set", "resource_set_id"
    )
    if not isinstance(terminal_cause, str) or not terminal_cause.strip():
        raise PublicArtifactError("public cleanup terminal cause is required")
    actions = tuple(ordered_actions)
    if actions != _PUBLIC_CLEANUP_ACTIONS:
        raise PublicArtifactError("public cleanup actions are not dependency-safe")
    if terminal_status not in {
        "cleanup-complete",
        "residual-resources",
        "observation-failed",
    }:
        raise PublicArtifactError(
            "public cleanup status is outside the closed vocabulary"
        )
    residuals = tuple(
        _public_resource_id(item, "residual_resource_ids")
        for item in residual_resource_ids
    )
    if len(set(residuals)) != len(residuals):
        raise PublicArtifactError("public cleanup residual IDs must be unique")
    if terminal_status == "cleanup-complete" and residuals:
        raise PublicArtifactError("complete cleanup cannot retain residual resources")
    if terminal_status == "residual-resources" and not residuals:
        raise PublicArtifactError("residual cleanup status requires residual evidence")
    body: dict[str, object] = {
        "schema_version": "1.0.0",
        "record_kind": "public-smoke-cleanup-outcome",
        "binding_id": binding_id,
        "resource_set_id": resource_set_id,
        "terminal_cause": terminal_cause,
        "ordered_actions": list(actions),
        "residual_resource_ids": list(residuals),
        "terminal_status": terminal_status,
    }
    assert_credential_free(body)
    body["id"] = make_identity("public-smoke-cleanup-outcome", body)
    return body


def build_public_reaper_observation(
    *,
    binding_id: str,
    account_id: str,
    region: str,
    resource_class: str,
    resource_id: str,
    exact_ownership: bool,
    expired: bool,
    ambiguous: bool,
) -> dict[str, object]:
    """Build a factual exact-scope reaper observation and decision."""

    _public_id(binding_id, "immutable-public-smoke-binding", "binding_id")
    if account_id != TARGET_ACCOUNT_ID or region != "us-east-1":
        raise PublicArtifactError(
            "public reaper observation has an unauthorized location"
        )
    if resource_class not in PUBLIC_ABSENCE_CLASSES:
        raise PublicArtifactError("public reaper resource class is not ephemeral")
    resource = _public_resource_id(resource_id, "resource_id")
    if not all(
        isinstance(value, bool) for value in (exact_ownership, expired, ambiguous)
    ):
        raise PublicArtifactError("public reaper decision inputs must be booleans")
    decision = (
        "select"
        if exact_ownership and expired and not ambiguous
        else ("deny-ambiguous" if ambiguous else "skip")
    )
    body: dict[str, object] = {
        "schema_version": "1.0.0",
        "record_kind": "public-smoke-reaper-observation",
        "binding_id": binding_id,
        "account_id": account_id,
        "region": region,
        "resource_class": resource_class,
        "resource_id": resource,
        "exact_ownership": exact_ownership,
        "expired": expired,
        "ambiguous": ambiguous,
        "decision": decision,
    }
    assert_credential_free(body)
    body["id"] = make_identity("public-smoke-reaper-observation", body)
    return body


def build_public_absence_receipt(
    *,
    binding_id: str,
    resource_set_id: str,
    account_id: str,
    region: str,
    revision: str,
    observed_at: str,
    counts: Mapping[str, int],
    evidence_identity: str,
    queried_classes: Sequence[str] | None = None,
    terminal_status: str = "zero-resources",
    run_id: str | None = None,
) -> dict[str, object]:
    """Build fresh five-class absence evidence, never inferring missing classes."""

    _public_id(binding_id, "immutable-public-smoke-binding", "binding_id")
    _public_id(
        resource_set_id, "public-smoke-run-owned-resource-set", "resource_set_id"
    )
    _public_id(evidence_identity, "public-smoke-evidence", "evidence_identity")
    if account_id != TARGET_ACCOUNT_ID or region != "us-east-1":
        raise PublicArtifactError("public absence receipt has an unauthorized location")
    _public_revision(revision)
    timestamp = _public_time(observed_at)
    classes = tuple(
        PUBLIC_ABSENCE_CLASSES if queried_classes is None else queried_classes
    )
    if classes != PUBLIC_ABSENCE_CLASSES:
        raise PublicArtifactError(
            "public absence receipt must query all five ordered classes"
        )
    if set(counts) != set(PUBLIC_ABSENCE_CLASSES) or any(
        type(value) is not int or value < 0 for value in counts.values()
    ):
        raise PublicArtifactError("public absence counts are incomplete or invalid")
    normalized_counts = {name: counts[name] for name in PUBLIC_ABSENCE_CLASSES}
    all_zero = all(value == 0 for value in normalized_counts.values())
    expected_status = "zero-resources" if all_zero else "residual-resources"
    if terminal_status != expected_status:
        raise PublicArtifactError(
            "public absence status does not match every observed count"
        )
    if run_id is not None:
        _public_id(run_id, "public-smoke-run", "run_id")
    body: dict[str, object] = {
        "schema_version": "1.0.0",
        "record_kind": "public-smoke-absence-receipt",
        "binding_id": binding_id,
        "resource_set_id": resource_set_id,
        "run_id": run_id,
        "account_id": account_id,
        "region": region,
        "revision": revision,
        "observed_at": timestamp,
        "queried_classes": list(classes),
        "counts": normalized_counts,
        "evidence_identity": evidence_identity,
        "terminal_status": terminal_status,
    }
    assert_credential_free(body)
    body["id"] = make_identity("public-smoke-absence-receipt", body)
    return body


__all__ += [
    "PUBLIC_ABSENCE_CLASSES",
    "PublicArtifactError",
    "build_public_absence_receipt",
    "build_public_cleanup_outcome",
    "build_public_reaper_observation",
    "build_public_resource_set",
]

build_public_smoke_absence_receipt = build_public_absence_receipt
build_public_smoke_cleanup_outcome = build_public_cleanup_outcome
build_public_smoke_reaper_observation = build_public_reaper_observation
build_public_smoke_resource_set = build_public_resource_set

__all__ += [
    "build_public_smoke_absence_receipt",
    "build_public_smoke_cleanup_outcome",
    "build_public_smoke_reaper_observation",
    "build_public_smoke_resource_set",
]
