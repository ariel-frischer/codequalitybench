"""Pure deterministic coordinator reducer and dependency-injected effect driver."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any, cast

from codequalitybench.identity import make_identity


class LifecycleDenied(ValueError):
    """Raised when an event would bypass a predecessor, lease, or one-attempt gate."""


class CoordinatorState(StrEnum):
    PROPOSAL = "proposal"
    AUTHORIZED = "authorized"
    SELECTED = "selected"
    RESERVED = "reserved"
    CONSTRUCTED = "constructed"
    LAUNCHING = "launching"
    READY = "ready"
    SUPERVISING = "supervising"
    CAPTURING = "capturing"
    TERMINATING = "terminating"
    CLEANING = "cleaning"
    VERIFYING_ABSENCE = "verifying-absence"
    TERMINAL = "terminal"


class TransportState(StrEnum):
    """Closed private-tunnel substates subordinate to one coordinator attempt."""

    PENDING = "pending"
    OPENING = "opening"
    READY = "ready"
    IN_USE = "in-use"
    CLOSING = "closing"
    CLOSED = "closed"
    TIMED_OUT = "timed-out"
    INTERRUPTED = "interrupted"
    FAILED = "failed"


class CoordinatorEventKind(StrEnum):
    AUTHORIZATION_ADMITTED = "authorization-admitted"
    ENVIRONMENT_SELECTED = "environment-selected"
    BUDGET_RESERVED = "budget-reserved"
    HARBOR_CONSTRUCTED = "harbor-constructed"
    HARBOR_LAUNCHED = "harbor-launched"
    TUNNEL_READY = "tunnel-ready"
    TUNNEL_CLOSED = "tunnel-closed"
    TUNNEL_TIMED_OUT = "tunnel-timed-out"
    TUNNEL_INTERRUPTED = "tunnel-interrupted"
    TUNNEL_FAILED = "tunnel-failed"
    READY = "ready"
    SUPERVISION_COMPLETED = "supervision-completed"
    EVIDENCE_CAPTURED = "evidence-captured"
    TERMINATED = "terminated"
    CLEANED = "cleaned"
    ABSENCE_VERIFIED = "absence-verified"
    FINALIZED = "finalized"
    FAILURE = "failure"
    CANCELLED = "cancelled"
    INCOMPLETE = "incomplete"
    TIMEOUT = "timeout"
    INTERRUPTED = "interrupted"
    AUTHORIZATION_INVALIDATED = "authorization-invalidated"
    QUOTA_EXHAUSTED = "quota-exhausted"
    OAUTH_FAILED = "oauth-failed"
    INFRASTRUCTURE_FAILED = "infrastructure-failed"
    VERIFIER_FAILED = "verifier-failed"
    EVIDENCE_FAILED = "evidence-failed"
    CLEANUP_FAILED = "cleanup-failed"


class EffectKind(StrEnum):
    SELECT_ENVIRONMENT = "select-environment"
    RESERVE_BUDGET = "reserve-budget"
    CONSTRUCT_HARBOR = "construct-harbor"
    LAUNCH_HARBOR = "launch-harbor"
    OPEN_TUNNEL = "open-tunnel"
    CLOSE_TUNNEL = "close-tunnel"
    AWAIT_READINESS = "await-readiness"
    SUPERVISE = "supervise"
    CAPTURE_EVIDENCE = "capture-evidence"
    TERMINATE = "terminate"
    CLEANUP = "cleanup"
    VERIFY_ABSENCE = "verify-absence"
    FINALIZE = "finalize"


_FAILURE_KINDS = frozenset(
    {
        CoordinatorEventKind.FAILURE,
        CoordinatorEventKind.CANCELLED,
        CoordinatorEventKind.INCOMPLETE,
        CoordinatorEventKind.TIMEOUT,
        CoordinatorEventKind.INTERRUPTED,
        CoordinatorEventKind.AUTHORIZATION_INVALIDATED,
        CoordinatorEventKind.QUOTA_EXHAUSTED,
        CoordinatorEventKind.OAUTH_FAILED,
        CoordinatorEventKind.INFRASTRUCTURE_FAILED,
        CoordinatorEventKind.VERIFIER_FAILED,
        CoordinatorEventKind.EVIDENCE_FAILED,
        CoordinatorEventKind.CLEANUP_FAILED,
        CoordinatorEventKind.TUNNEL_TIMED_OUT,
        CoordinatorEventKind.TUNNEL_INTERRUPTED,
        CoordinatorEventKind.TUNNEL_FAILED,
    }
)

_PRIVATE_HARBOR_LIFECYCLE_FIELDS = frozenset(
    {
        "active_attempts_before",
        "alternate_cell_requested",
        "auth_substitution_requested",
        "authorized_cell_id",
        "duplicate_reservation_requested",
        "effort_substitution_requested",
        "fallback_requested",
        "maximum_concurrency",
        "model_substitution_requested",
        "primary_attempt_limit",
        "provider_substitution_requested",
        "refund_reentry_requested",
        "replacement_requested",
        "requested_attempt_ordinal",
        "requested_cell_count",
        "requested_cell_id",
        "requested_transition",
        "reservation_state_before",
        "retry_requested",
        "runner_substitution_requested",
    }
)
_PRIVATE_HARBOR_CONTINUATION_FIELDS = (
    "alternate_cell_requested",
    "auth_substitution_requested",
    "duplicate_reservation_requested",
    "effort_substitution_requested",
    "fallback_requested",
    "model_substitution_requested",
    "provider_substitution_requested",
    "refund_reentry_requested",
    "replacement_requested",
    "retry_requested",
    "runner_substitution_requested",
)
_PRIVATE_HARBOR_CLEANUP_FIELDS = frozenset(
    {
        "attempt_count",
        "bindings",
        "continuation",
        "evaluated_at",
        "fresh_through",
        "observations",
        "observed_at",
        "observer_id",
        "operational_outcome",
        "owned_resources",
        "requested_cleanup_effect",
        "trusted_observer_ids",
    }
)
_PRIVATE_HARBOR_RESOURCE_FIELDS = frozenset(
    {"ownership_binding_id", "resource_id", "resource_type"}
)
_PRIVATE_HARBOR_OBSERVATION_FIELDS = frozenset(
    {
        "absence_state",
        "observation_id",
        "observed_at",
        "observer_id",
        "resource",
        "termination_action",
        "termination_evidence_id",
        "termination_state",
    }
)
_PRIVATE_HARBOR_OPERATIONAL_OUTCOMES = frozenset(
    {"success", "failure", "cancelled", "interrupted", "timed-out", "incomplete"}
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
_PRIVATE_HARBOR_CONTENT_ID = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
_PRIVATE_HARBOR_RESOURCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$")
_PRIVATE_HARBOR_RESOURCE_TYPES = frozenset(
    {
        "ec2-instance",
        "ebs-volume",
        "network-interface",
        "public-ip",
        "snapshot",
        "other-billable-resource",
    }
)


def _singular_int(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise LifecycleDenied(f"{field} must be a non-negative integer")
    return value


def _singular_bool(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise LifecycleDenied(f"{field} must be boolean")
    return value


def _singular_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise LifecycleDenied(f"{field} must be exact")
    return value


@dataclass(frozen=True, slots=True)
class PrivateHarborLifecycleContract:
    """Closed reservation request for exactly one irreversible primary attempt."""

    requested_cell_count: int
    requested_attempt_ordinal: int
    primary_attempt_limit: int
    maximum_concurrency: int
    active_attempts_before: int
    reservation_state_before: str
    requested_cell_id: str
    authorized_cell_id: str
    requested_transition: str


def validate_private_harbor_lifecycle_contract(
    value: Mapping[str, object],
) -> PrivateHarborLifecycleContract:
    """Fail closed unless the request is the one authorized primary reservation."""

    if not isinstance(value, Mapping) or set(value) != _PRIVATE_HARBOR_LIFECYCLE_FIELDS:
        raise LifecycleDenied("private Harbor lifecycle contract is malformed")

    requested_cell_count = _singular_int(
        value["requested_cell_count"], "requested_cell_count"
    )
    requested_attempt_ordinal = _singular_int(
        value["requested_attempt_ordinal"], "requested_attempt_ordinal"
    )
    primary_attempt_limit = _singular_int(
        value["primary_attempt_limit"], "primary_attempt_limit"
    )
    maximum_concurrency = _singular_int(
        value["maximum_concurrency"], "maximum_concurrency"
    )
    active_attempts_before = _singular_int(
        value["active_attempts_before"], "active_attempts_before"
    )
    reservation_state_before = _singular_text(
        value["reservation_state_before"], "reservation_state_before"
    )
    requested_cell_id = _singular_text(value["requested_cell_id"], "requested_cell_id")
    authorized_cell_id = _singular_text(
        value["authorized_cell_id"], "authorized_cell_id"
    )
    requested_transition = _singular_text(
        value["requested_transition"], "requested_transition"
    )

    if requested_cell_count != 1 or requested_cell_id != authorized_cell_id:
        raise LifecycleDenied("exactly one authorized cell is required")
    if requested_attempt_ordinal != 1 or primary_attempt_limit != 1:
        raise LifecycleDenied("exactly one primary attempt is permitted")
    if maximum_concurrency != 1 or active_attempts_before != 0:
        raise LifecycleDenied("concurrency one would be exceeded")
    if reservation_state_before != "unreserved":
        raise LifecycleDenied("attempt reservation is create-once")
    if requested_transition != "reserve-primary-attempt":
        raise LifecycleDenied("only primary attempt reservation is permitted")
    for field in _PRIVATE_HARBOR_CONTINUATION_FIELDS:
        if _singular_bool(value[field], field):
            raise LifecycleDenied(
                "retry, replacement, substitution, and fallback are prohibited"
            )

    return PrivateHarborLifecycleContract(
        requested_cell_count=requested_cell_count,
        requested_attempt_ordinal=requested_attempt_ordinal,
        primary_attempt_limit=primary_attempt_limit,
        maximum_concurrency=maximum_concurrency,
        active_attempts_before=active_attempts_before,
        reservation_state_before=reservation_state_before,
        requested_cell_id=requested_cell_id,
        authorized_cell_id=authorized_cell_id,
        requested_transition=requested_transition,
    )


def _cleanup_timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise LifecycleDenied(f"private Harbor cleanup {field} must be exact")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise LifecycleDenied(
            f"private Harbor cleanup {field} must be a timestamp"
        ) from error
    if parsed.tzinfo is None:
        raise LifecycleDenied(f"private Harbor cleanup {field} must be timezone-aware")
    return parsed


def _cleanup_resource(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping) or set(value) != _PRIVATE_HARBOR_RESOURCE_FIELDS:
        raise LifecycleDenied("private Harbor cleanup resource is malformed")
    resource = {
        field: _singular_text(value[field], field)
        for field in sorted(_PRIVATE_HARBOR_RESOURCE_FIELDS)
    }
    if (
        not _PRIVATE_HARBOR_CONTENT_ID.fullmatch(resource["ownership_binding_id"])
        or not _PRIVATE_HARBOR_RESOURCE_ID.fullmatch(resource["resource_id"])
        or resource["resource_type"] not in _PRIVATE_HARBOR_RESOURCE_TYPES
    ):
        raise LifecycleDenied("private Harbor cleanup resource is malformed")
    return resource


def _cleanup_resource_key(resource: Mapping[str, str]) -> tuple[str, str, str]:
    return (
        resource["ownership_binding_id"],
        resource["resource_id"],
        resource["resource_type"],
    )


def evaluate_private_harbor_cleanup(
    contract: Mapping[str, object],
    *,
    evaluation_time: str,
) -> Mapping[str, object]:
    """Evaluate one synthetic terminate-to-absence cleanup contract.

    The reducer is data-only. It emits declarative terminate instructions and never
    constructs a cloud, credential, network, runtime, provider, model, or agent adapter.
    """

    if not isinstance(contract, Mapping):
        raise LifecycleDenied("private Harbor cleanup contract is malformed")
    allowed_fields = _PRIVATE_HARBOR_CLEANUP_FIELDS | {
        "receipt_mutation",
        "retained_payload",
    }
    if not _PRIVATE_HARBOR_CLEANUP_FIELDS.issubset(contract) or not set(
        contract
    ).issubset(allowed_fields):
        raise LifecycleDenied("private Harbor cleanup contract is malformed")
    if contract["requested_cleanup_effect"] != "terminate":
        raise LifecycleDenied("private Harbor cleanup is terminate-only")
    if contract["attempt_count"] != 1:
        raise LifecycleDenied("private Harbor cleanup requires one existing attempt")

    bindings_value = contract["bindings"]
    if (
        not isinstance(bindings_value, Mapping)
        or set(bindings_value) != _PRIVATE_HARBOR_BINDING_FIELDS
    ):
        raise LifecycleDenied("private Harbor cleanup bindings are malformed")
    bindings: dict[str, str] = {}
    for field in sorted(_PRIVATE_HARBOR_BINDING_FIELDS):
        bindings[field] = _singular_text(bindings_value[field], field)
    expected_ownership_id = make_identity("private-harbor-ownership", bindings)

    continuation = contract["continuation"]
    if (
        not isinstance(continuation, Mapping)
        or set(continuation) != {"fallback", "replacement", "retry"}
        or any(value is not False for value in continuation.values())
    ):
        raise LifecycleDenied("private Harbor cleanup cannot create continuation")

    outcome = contract["operational_outcome"]
    if outcome not in _PRIVATE_HARBOR_OPERATIONAL_OUTCOMES:
        raise LifecycleDenied("private Harbor cleanup outcome is unsupported")

    owned_value = contract["owned_resources"]
    if isinstance(owned_value, (str, bytes)) or not isinstance(owned_value, Iterable):
        raise LifecycleDenied("private Harbor owned resources are malformed")
    owned = tuple(_cleanup_resource(value) for value in owned_value)
    owned_keys = tuple(_cleanup_resource_key(resource) for resource in owned)
    if (
        not owned
        or len(set(owned_keys)) != len(owned_keys)
        or any(
            resource["ownership_binding_id"] != expected_ownership_id
            for resource in owned
        )
    ):
        raise LifecycleDenied("private Harbor owned resources must be unique")

    observations_value = contract["observations"]
    if isinstance(observations_value, (str, bytes)) or not isinstance(
        observations_value, Iterable
    ):
        raise LifecycleDenied("private Harbor observations are malformed")
    observations: list[dict[str, object]] = []
    for value in observations_value:
        if (
            not isinstance(value, Mapping)
            or set(value) != _PRIVATE_HARBOR_OBSERVATION_FIELDS
        ):
            raise LifecycleDenied("private Harbor observation is malformed")
        observation = {
            "absence_state": _singular_text(value["absence_state"], "absence_state"),
            "observation_id": _singular_text(value["observation_id"], "observation_id"),
            "observed_at": _singular_text(value["observed_at"], "observed_at"),
            "observer_id": _singular_text(value["observer_id"], "observer_id"),
            "resource": _cleanup_resource(value["resource"]),
            "termination_action": _singular_text(
                value["termination_action"], "termination_action"
            ),
            "termination_evidence_id": value["termination_evidence_id"],
            "termination_state": _singular_text(
                value["termination_state"], "termination_state"
            ),
        }
        if (
            observation["absence_state"]
            not in {"absent-confirmed", "present", "unobservable", "ambiguous"}
            or observation["termination_action"]
            not in {"terminate", "none-already-absent"}
            or observation["termination_state"]
            not in {"confirmed", "failed", "not-required"}
            or not _PRIVATE_HARBOR_CONTENT_ID.fullmatch(
                cast(str, observation["observation_id"])
            )
            or not _PRIVATE_HARBOR_CONTENT_ID.fullmatch(
                cast(str, observation["observer_id"])
            )
        ):
            raise LifecycleDenied("private Harbor observation is malformed")
        termination_evidence = observation["termination_evidence_id"]
        if observation["termination_action"] == "none-already-absent":
            if (
                observation["termination_state"] != "not-required"
                or observation["absence_state"] != "absent-confirmed"
                or not isinstance(termination_evidence, Mapping)
                or set(termination_evidence) != {"record_kind", "reason", "detail"}
                or termination_evidence.get("record_kind") != "missing"
                or termination_evidence.get("reason") != "not-applicable"
                or not isinstance(termination_evidence.get("detail"), str)
                or not 1 <= len(cast(str, termination_evidence["detail"])) <= 512
            ):
                raise LifecycleDenied(
                    "private Harbor already-absent evidence is malformed"
                )
        elif (
            observation["termination_state"] not in {"confirmed", "failed"}
            or not isinstance(termination_evidence, str)
            or not _PRIVATE_HARBOR_CONTENT_ID.fullmatch(termination_evidence)
        ):
            raise LifecycleDenied("private Harbor termination evidence is malformed")
        observations.append(observation)

    observed_at_text = _singular_text(contract["observed_at"], "observed_at")
    observed_at = _cleanup_timestamp(observed_at_text, "observed_at")
    evaluated_at = _cleanup_timestamp(contract["evaluated_at"], "evaluated_at")
    trusted_evaluation_time = _cleanup_timestamp(evaluation_time, "evaluation_time")
    fresh_through = _cleanup_timestamp(contract["fresh_through"], "fresh_through")
    observer_id = _singular_text(contract["observer_id"], "observer_id")
    trusted_value = contract["trusted_observer_ids"]
    if isinstance(trusted_value, (str, bytes)) or not isinstance(
        trusted_value, Iterable
    ):
        raise LifecycleDenied("private Harbor trusted observers are malformed")
    trusted_observers = tuple(
        _singular_text(value, "trusted_observer_id") for value in trusted_value
    )

    observation_by_key: dict[tuple[str, str, str], dict[str, object]] = {}
    duplicate_observation = False
    for observation in observations:
        resource = observation["resource"]
        assert isinstance(resource, Mapping)
        key = _cleanup_resource_key(resource)
        if key in observation_by_key:
            duplicate_observation = True
        observation_by_key[key] = observation

    owned_key_set = set(owned_keys)
    observed_key_set = set(observation_by_key)
    accounted_resource_ids = tuple(
        resource["resource_id"]
        for resource, key in zip(owned, owned_keys, strict=True)
        if key in observed_key_set
    )
    instructions = tuple(
        {"action": "terminate", "resource_id": resource["resource_id"]}
        for resource, key in zip(owned, owned_keys, strict=True)
        if observation_by_key.get(key, {}).get("termination_action")
        != "none-already-absent"
    )

    missingness_reason: str | None = None
    if any(
        observation["termination_state"] == "failed" for observation in observations
    ):
        missingness_reason = "termination-failed"
    elif any(observation["absence_state"] == "present" for observation in observations):
        missingness_reason = "resource-present"
    elif any(
        observation["absence_state"] == "unobservable" for observation in observations
    ):
        missingness_reason = "resource-unobservable"
    elif any(
        observation["absence_state"] == "ambiguous" for observation in observations
    ):
        missingness_reason = "resource-ambiguous"
    elif duplicate_observation or observed_key_set != owned_key_set:
        missingness_reason = "resource-unaccounted"
    else:
        stale = (
            evaluated_at != trusted_evaluation_time
            or observed_at != trusted_evaluation_time
            or trusted_evaluation_time > fresh_through
            or any(
                _cleanup_timestamp(
                    observation["observed_at"], "observation observed_at"
                )
                != trusted_evaluation_time
                for observation in observations
            )
        )
        if stale:
            missingness_reason = "observation-stale"
        elif (
            observer_id not in trusted_observers
            or any(
                observation["observer_id"] != observer_id
                for observation in observations
            )
            or any(
                observation["termination_action"]
                not in {"terminate", "none-already-absent"}
                or observation["termination_state"] not in {"confirmed", "not-required"}
                or observation["absence_state"] != "absent-confirmed"
                for observation in observations
            )
            or "receipt_mutation" in contract
        ):
            missingness_reason = "evidence-incomplete"

    cleanup_disposition = (
        "absence-confirmed" if missingness_reason is None else "cleanup-incomplete"
    )
    missingness = (
        None
        if missingness_reason is None
        else {
            "record_kind": "missing",
            "reason": missingness_reason,
            "detail": f"private Harbor cleanup evidence is {missingness_reason}",
        }
    )
    return MappingProxyType(
        {
            "operational_outcome": outcome,
            "cleanup_disposition": cleanup_disposition,
            "termination_instructions": instructions,
            "accounted_resource_ids": accounted_resource_ids,
            "missingness": missingness,
            "safely_complete": outcome == "success" and missingness_reason is None,
            "observation_continues": missingness_reason
            in {
                "termination-failed",
                "resource-present",
                "resource-unobservable",
                "resource-ambiguous",
                "observation-stale",
            },
            "new_attempt_count": 0,
            "retry_created": False,
            "replacement_created": False,
            "fallback_created": False,
        }
    )


_TRANSPORT_FAILURE_STATES = {
    CoordinatorEventKind.TUNNEL_TIMED_OUT: TransportState.TIMED_OUT,
    CoordinatorEventKind.TUNNEL_INTERRUPTED: TransportState.INTERRUPTED,
    CoordinatorEventKind.TUNNEL_FAILED: TransportState.FAILED,
}


@dataclass(frozen=True, slots=True)
class TerminalCause:
    """First factual terminal cause, retained through cleanup and finalization."""

    kind: CoordinatorEventKind
    reason: str


@dataclass(frozen=True, slots=True)
class LifecycleConfig:
    lifecycle_id: str
    proposal_id: str
    cell_id: str
    attempt_id: str
    environment_id: str
    model_ledger_id: str
    infrastructure_ledger_id: str
    evidence_manifest_id: str
    broker_id: str
    model_ceiling: int
    infrastructure_ceiling: int
    launch_deadline: datetime
    readiness_deadline: datetime
    supervision_deadline: datetime
    evidence_deadline: datetime
    cleanup_deadline: datetime
    lease_expires_at: datetime

    def __post_init__(self) -> None:
        deadlines = (
            self.launch_deadline,
            self.readiness_deadline,
            self.supervision_deadline,
            self.evidence_deadline,
            self.cleanup_deadline,
            self.lease_expires_at,
        )
        if (
            any(value.tzinfo is None for value in deadlines)
            or tuple(sorted(deadlines)) != deadlines
        ):
            raise LifecycleDenied(
                "phase deadlines must be timezone-aware and monotonically ordered"
            )
        if self.model_ceiling <= 0 or self.infrastructure_ceiling <= 0:
            raise LifecycleDenied("independent ceilings must be positive and finite")


@dataclass(frozen=True, slots=True)
class CoordinatorEvent:
    kind: CoordinatorEventKind
    sequence: int
    observed_at: datetime
    data: tuple[tuple[str, object], ...] = ()

    @property
    def identity(self) -> str:
        return make_identity(
            "coordinator-event",
            {
                "kind": self.kind.value,
                "sequence": self.sequence,
                "observed_at": self.observed_at.isoformat(),
                "data": dict(self.data),
            },
        )

    @property
    def values(self) -> Mapping[str, object]:
        return MappingProxyType(dict(self.data))


@dataclass(frozen=True, slots=True)
class CoordinatorEffect:
    kind: EffectKind
    lifecycle_id: str
    sequence: int
    data: tuple[tuple[str, object], ...] = ()

    @property
    def identity(self) -> str:
        return make_identity(
            "coordinator-effect",
            {
                "kind": self.kind.value,
                "lifecycle_id": self.lifecycle_id,
                "sequence": self.sequence,
                "data": dict(self.data),
            },
        )


@dataclass(frozen=True, slots=True)
class LifecycleSnapshot:
    config: LifecycleConfig
    state: CoordinatorState
    sequence: int
    processed_event_ids: tuple[str, ...]
    attempt_number: int
    retry_count: int
    reservation_id: str | None = None
    construction_id: str | None = None
    launch_id: str | None = None
    resource_id: str | None = None
    evidence_id: str | None = None
    absence_receipt_id: str | None = None
    stop_reason: str | None = None
    transport_state: TransportState = TransportState.PENDING
    tunnel_binding_id: str | None = None
    terminal_cause: TerminalCause | None = None

    @property
    def decision_identity(self) -> str:
        return make_identity(
            "coordinator-decision",
            {
                "lifecycle_id": self.config.lifecycle_id,
                "state": self.state.value,
                "sequence": self.sequence,
                "processed_event_ids": list(self.processed_event_ids),
                "attempt_number": self.attempt_number,
                "retry_count": self.retry_count,
                "reservation_id": self.reservation_id,
                "construction_id": self.construction_id,
                "launch_id": self.launch_id,
                "resource_id": self.resource_id,
                "evidence_id": self.evidence_id,
                "absence_receipt_id": self.absence_receipt_id,
                "stop_reason": self.stop_reason,
                "transport_state": self.transport_state.value,
                "tunnel_binding_id": self.tunnel_binding_id,
                "terminal_cause": (
                    None
                    if self.terminal_cause is None
                    else {
                        "kind": self.terminal_cause.kind.value,
                        "reason": self.terminal_cause.reason,
                    }
                ),
            },
        )


def initial_lifecycle(config: LifecycleConfig) -> LifecycleSnapshot:
    return LifecycleSnapshot(
        config=config,
        state=CoordinatorState.PROPOSAL,
        sequence=0,
        processed_event_ids=(),
        attempt_number=0,
        retry_count=0,
    )


def _effect(
    snapshot: LifecycleSnapshot, kind: EffectKind, **data: object
) -> CoordinatorEffect:
    return CoordinatorEffect(
        kind=kind,
        lifecycle_id=snapshot.config.lifecycle_id,
        sequence=snapshot.sequence,
        data=tuple(sorted(data.items())),
    )


def _required(event: CoordinatorEvent, name: str) -> str:
    value = event.values.get(name)
    if not isinstance(value, str) or not value:
        raise LifecycleDenied(f"event requires exact {name}")
    return value


def _deadline_for(state: CoordinatorState, config: LifecycleConfig) -> datetime:
    return {
        CoordinatorState.AUTHORIZED: config.launch_deadline,
        CoordinatorState.SELECTED: config.launch_deadline,
        CoordinatorState.RESERVED: config.launch_deadline,
        CoordinatorState.CONSTRUCTED: config.launch_deadline,
        CoordinatorState.LAUNCHING: config.readiness_deadline,
        CoordinatorState.READY: config.supervision_deadline,
        CoordinatorState.SUPERVISING: config.evidence_deadline,
        CoordinatorState.CAPTURING: config.evidence_deadline,
        CoordinatorState.TERMINATING: config.cleanup_deadline,
        CoordinatorState.CLEANING: config.cleanup_deadline,
        CoordinatorState.VERIFYING_ABSENCE: config.lease_expires_at,
    }.get(state, config.lease_expires_at)


def reduce_lifecycle(
    snapshot: LifecycleSnapshot, event: CoordinatorEvent
) -> tuple[LifecycleSnapshot, tuple[CoordinatorEffect, ...]]:
    """Apply one immutable event and emit only the next allowed protected effect."""

    if event.identity in snapshot.processed_event_ids:
        return snapshot, ()
    if event.sequence != snapshot.sequence + 1:
        raise LifecycleDenied("events must be unique and strictly sequential")
    if event.observed_at > snapshot.config.lease_expires_at:
        raise LifecycleDenied("event occurs after the finite lifecycle lease")
    if (
        event.kind is not CoordinatorEventKind.TIMEOUT
        and event.observed_at > _deadline_for(snapshot.state, snapshot.config)
    ):
        raise LifecycleDenied("phase deadline passed before event")

    base = replace(
        snapshot,
        sequence=event.sequence,
        processed_event_ids=(*snapshot.processed_event_ids, event.identity),
    )
    if event.kind in _FAILURE_KINDS:
        reason = str(event.values.get("reason", event.kind.value))
        transport_state = _TRANSPORT_FAILURE_STATES.get(event.kind)
        if transport_state is not None:
            if snapshot.resource_id is None or snapshot.tunnel_binding_id is None:
                raise LifecycleDenied(
                    "transport failure requires one owned tunnel attempt"
                )
            if snapshot.transport_state not in {
                TransportState.OPENING,
                TransportState.READY,
                TransportState.IN_USE,
                TransportState.CLOSING,
            }:
                raise LifecycleDenied(
                    f"{event.kind.value} cannot follow {snapshot.transport_state.value}"
                )
        cause = snapshot.terminal_cause or TerminalCause(event.kind, reason)
        failure_updates: dict[str, Any] = {
            "stop_reason": snapshot.stop_reason or reason,
            "terminal_cause": cause,
        }
        if transport_state is not None:
            failure_updates["transport_state"] = transport_state
        if snapshot.state in {CoordinatorState.PROPOSAL, CoordinatorState.TERMINAL}:
            return replace(base, state=CoordinatorState.TERMINAL, **failure_updates), ()
        if snapshot.state in {
            CoordinatorState.TERMINATING,
            CoordinatorState.CLEANING,
            CoordinatorState.VERIFYING_ABSENCE,
        }:
            return replace(base, **failure_updates), ()
        return (
            replace(base, state=CoordinatorState.TERMINATING, **failure_updates),
            (
                _effect(
                    base,
                    EffectKind.TERMINATE,
                    resource_id=snapshot.resource_id or "unmaterialized",
                ),
            ),
        )

    transitions: dict[
        tuple[CoordinatorState, CoordinatorEventKind],
        tuple[CoordinatorState, EffectKind | None],
    ] = {
        (CoordinatorState.PROPOSAL, CoordinatorEventKind.AUTHORIZATION_ADMITTED): (
            CoordinatorState.AUTHORIZED,
            EffectKind.SELECT_ENVIRONMENT,
        ),
        (CoordinatorState.AUTHORIZED, CoordinatorEventKind.ENVIRONMENT_SELECTED): (
            CoordinatorState.SELECTED,
            EffectKind.RESERVE_BUDGET,
        ),
        (CoordinatorState.SELECTED, CoordinatorEventKind.BUDGET_RESERVED): (
            CoordinatorState.RESERVED,
            EffectKind.CONSTRUCT_HARBOR,
        ),
        (CoordinatorState.RESERVED, CoordinatorEventKind.HARBOR_CONSTRUCTED): (
            CoordinatorState.CONSTRUCTED,
            EffectKind.LAUNCH_HARBOR,
        ),
        (CoordinatorState.CONSTRUCTED, CoordinatorEventKind.HARBOR_LAUNCHED): (
            CoordinatorState.LAUNCHING,
            EffectKind.AWAIT_READINESS,
        ),
        (CoordinatorState.LAUNCHING, CoordinatorEventKind.READY): (
            CoordinatorState.READY,
            EffectKind.SUPERVISE,
        ),
        (CoordinatorState.READY, CoordinatorEventKind.SUPERVISION_COMPLETED): (
            CoordinatorState.SUPERVISING,
            EffectKind.CAPTURE_EVIDENCE,
        ),
        (CoordinatorState.SUPERVISING, CoordinatorEventKind.EVIDENCE_CAPTURED): (
            CoordinatorState.CAPTURING,
            EffectKind.TERMINATE,
        ),
        (CoordinatorState.CAPTURING, CoordinatorEventKind.TERMINATED): (
            CoordinatorState.CLEANING,
            EffectKind.CLEANUP,
        ),
        (CoordinatorState.TERMINATING, CoordinatorEventKind.TERMINATED): (
            CoordinatorState.CLEANING,
            EffectKind.CLEANUP,
        ),
        (CoordinatorState.CLEANING, CoordinatorEventKind.CLEANED): (
            CoordinatorState.VERIFYING_ABSENCE,
            EffectKind.VERIFY_ABSENCE,
        ),
        (CoordinatorState.VERIFYING_ABSENCE, CoordinatorEventKind.ABSENCE_VERIFIED): (
            CoordinatorState.TERMINAL,
            EffectKind.FINALIZE,
        ),
        (CoordinatorState.VERIFYING_ABSENCE, CoordinatorEventKind.FINALIZED): (
            CoordinatorState.TERMINAL,
            None,
        ),
    }
    transition = transitions.get((snapshot.state, event.kind))
    if event.kind is CoordinatorEventKind.TUNNEL_READY:
        if (
            snapshot.state is not CoordinatorState.LAUNCHING
            or snapshot.transport_state is not TransportState.OPENING
            or snapshot.tunnel_binding_id is None
        ):
            raise LifecycleDenied(
                f"tunnel-ready cannot follow {snapshot.transport_state.value}"
            )
        next_snapshot = replace(base, transport_state=TransportState.READY)
        return next_snapshot, (_effect(next_snapshot, EffectKind.AWAIT_READINESS),)
    if event.kind is CoordinatorEventKind.TUNNEL_CLOSED:
        if (
            snapshot.state is not CoordinatorState.SUPERVISING
            or snapshot.transport_state is not TransportState.CLOSING
            or snapshot.tunnel_binding_id is None
        ):
            raise LifecycleDenied(
                f"tunnel-closed cannot follow {snapshot.transport_state.value}"
            )
        next_snapshot = replace(base, transport_state=TransportState.CLOSED)
        return next_snapshot, (_effect(next_snapshot, EffectKind.CAPTURE_EVIDENCE),)
    if transition is None:
        raise LifecycleDenied(
            f"{event.kind.value} cannot follow {snapshot.state.value}"
        )
    next_state, effect_kind = transition
    updates: dict[str, Any] = {"state": next_state}
    if event.kind is CoordinatorEventKind.BUDGET_RESERVED:
        updates.update(
            reservation_id=_required(event, "reservation_id"), attempt_number=1
        )
    elif event.kind is CoordinatorEventKind.HARBOR_CONSTRUCTED:
        updates["construction_id"] = _required(event, "construction_id")
    elif event.kind is CoordinatorEventKind.HARBOR_LAUNCHED:
        tunnel_binding_id = event.values.get("tunnel_binding_id")
        if tunnel_binding_id is not None and (
            not isinstance(tunnel_binding_id, str) or not tunnel_binding_id
        ):
            raise LifecycleDenied("event requires exact tunnel_binding_id")
        updates.update(
            launch_id=_required(event, "launch_id"),
            resource_id=_required(event, "resource_id"),
            tunnel_binding_id=tunnel_binding_id,
            transport_state=(
                TransportState.OPENING
                if tunnel_binding_id is not None
                else TransportState.PENDING
            ),
        )
        if tunnel_binding_id is not None:
            effect_kind = EffectKind.OPEN_TUNNEL
    elif event.kind is CoordinatorEventKind.READY:
        if snapshot.tunnel_binding_id is not None:
            if snapshot.transport_state is not TransportState.READY:
                raise LifecycleDenied("ready requires the exact tunnel to be ready")
            updates["transport_state"] = TransportState.IN_USE
    elif event.kind is CoordinatorEventKind.SUPERVISION_COMPLETED:
        if snapshot.tunnel_binding_id is not None:
            if snapshot.transport_state is not TransportState.IN_USE:
                raise LifecycleDenied("supervision completion requires tunnel use")
            updates["transport_state"] = TransportState.CLOSING
            effect_kind = EffectKind.CLOSE_TUNNEL
    elif event.kind is CoordinatorEventKind.EVIDENCE_CAPTURED:
        updates["evidence_id"] = _required(event, "evidence_id")
    elif event.kind is CoordinatorEventKind.ABSENCE_VERIFIED:
        updates.update(
            absence_receipt_id=_required(event, "receipt_id"),
            stop_reason=snapshot.stop_reason or "completed",
        )
    if (
        event.kind is CoordinatorEventKind.FINALIZED
        and snapshot.absence_receipt_id is None
    ):
        raise LifecycleDenied(
            "terminal finalization requires a matching absence receipt"
        )
    next_snapshot = replace(base, **updates)
    if effect_kind is None:
        return next_snapshot, ()
    return next_snapshot, (_effect(next_snapshot, effect_kind),)


@dataclass(frozen=True, slots=True)
class LifecyclePorts:
    select_environment: Callable[[CoordinatorEffect], object]
    reserve_budget: Callable[[CoordinatorEffect], object]
    construct_harbor: Callable[[CoordinatorEffect], object]
    launch_harbor: Callable[[CoordinatorEffect], object]
    await_readiness: Callable[[CoordinatorEffect], object]
    supervise: Callable[[CoordinatorEffect], object]
    capture_evidence: Callable[[CoordinatorEffect], object]
    terminate: Callable[[CoordinatorEffect], object]
    cleanup: Callable[[CoordinatorEffect], object]
    observe_absence: Callable[[CoordinatorEffect], object]
    finalize: Callable[[CoordinatorEffect], object]
    open_tunnel: Callable[[CoordinatorEffect], object] | None = None
    close_tunnel: Callable[[CoordinatorEffect], object] | None = None

    @classmethod
    def from_object(cls, value: object) -> LifecyclePorts:
        names = (
            "select_environment",
            "reserve_budget",
            "construct_harbor",
            "launch_harbor",
            "await_readiness",
            "supervise",
            "capture_evidence",
            "terminate",
            "cleanup",
            "observe_absence",
            "finalize",
        )
        methods: dict[str, Callable[[CoordinatorEffect], object]] = {}
        for name in names:
            method = getattr(value, name, None)
            if not callable(method):
                raise LifecycleDenied(f"missing lifecycle port: {name}")
            methods[name] = method
        for name in ("open_tunnel", "close_tunnel"):
            method = getattr(value, name, None)
            if callable(method):
                methods[name] = method
        return cls(**methods)


def drive_effects(
    effects: Iterable[CoordinatorEffect], ports: LifecyclePorts
) -> tuple[object, ...]:
    """Interpret only reducer-issued effects through explicitly injected capabilities."""

    dispatch = {
        EffectKind.SELECT_ENVIRONMENT: ports.select_environment,
        EffectKind.RESERVE_BUDGET: ports.reserve_budget,
        EffectKind.CONSTRUCT_HARBOR: ports.construct_harbor,
        EffectKind.LAUNCH_HARBOR: ports.launch_harbor,
        EffectKind.OPEN_TUNNEL: ports.open_tunnel,
        EffectKind.CLOSE_TUNNEL: ports.close_tunnel,
        EffectKind.AWAIT_READINESS: ports.await_readiness,
        EffectKind.SUPERVISE: ports.supervise,
        EffectKind.CAPTURE_EVIDENCE: ports.capture_evidence,
        EffectKind.TERMINATE: ports.terminate,
        EffectKind.CLEANUP: ports.cleanup,
        EffectKind.VERIFY_ABSENCE: ports.observe_absence,
        EffectKind.FINALIZE: ports.finalize,
    }
    results = []
    for effect in effects:
        handler = dispatch[effect.kind]
        if handler is None:
            raise LifecycleDenied(f"missing lifecycle port for {effect.kind.value}")
        results.append(handler(effect))
    return tuple(results)


__all__ = [
    "CoordinatorEffect",
    "CoordinatorEvent",
    "CoordinatorEventKind",
    "CoordinatorState",
    "EffectKind",
    "LifecycleConfig",
    "LifecycleDenied",
    "LifecyclePorts",
    "LifecycleSnapshot",
    "TerminalCause",
    "TransportState",
    "drive_effects",
    "initial_lifecycle",
    "reduce_lifecycle",
]


# The original coordinator reducer above is retained for the private-EICE
# compatibility contract.  Public-IP cleanup has a smaller state machine with
# a deliberately closed effect vocabulary.  Keeping it separate prevents a
# private tunnel state from becoming an accidental public cleanup authority.
class PublicLifecycleDenied(ValueError):
    """Raised when a public cleanup transition is missing or ambiguous."""


class PublicLifecycleState(StrEnum):
    ACTIVE = "active"
    TERMINATING = "terminating"
    CLEANING = "cleaning"
    VERIFYING_ABSENCE = "verifying-absence"
    TERMINAL = "terminal"


class PublicLifecycleEventKind(StrEnum):
    RESOURCE_BOUND = "resource-bound"
    SUCCESS = "success"
    FAILURE = "failure"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    COORDINATOR_LOST = "coordinator-lost"
    LEASE_EXPIRED = "lease-expired"
    INSTANCE_TERMINATED = "instance-terminated"
    DEPENDENCIES_CLEANED = "dependencies-cleaned"
    CLEANUP_FAILED = "cleanup-failed"
    ABSENCE_VERIFIED = "absence-verified"


class PublicLifecycleEffectKind(StrEnum):
    TERMINATE_INSTANCE = "terminate-instance"
    CLEANUP_DEPENDENCIES = "cleanup-dependencies"
    OBSERVE_ABSENCE = "observe-absence"
    FINALIZE = "finalize"


_PUBLIC_EXIT_EVENTS = frozenset(
    {
        PublicLifecycleEventKind.SUCCESS,
        PublicLifecycleEventKind.FAILURE,
        PublicLifecycleEventKind.TIMEOUT,
        PublicLifecycleEventKind.CANCELLED,
        PublicLifecycleEventKind.COORDINATOR_LOST,
        PublicLifecycleEventKind.LEASE_EXPIRED,
    }
)
_PUBLIC_RESOURCE_CLASSES = frozenset(
    {"instance", "volume", "network-interface", "ephemeral-key", "security-group"}
)


@dataclass(frozen=True, slots=True)
class PublicLifecycleConfig:
    """Finite immutable timing and binding inputs for one public attempt."""

    lifecycle_id: str
    binding_id: str
    lease_expires_at: datetime
    cleanup_deadline: datetime
    lease_minutes: int = 60

    def __post_init__(self) -> None:
        if not self.lifecycle_id or not self.binding_id:
            raise PublicLifecycleDenied("lifecycle and binding identities are required")
        if self.lease_expires_at.tzinfo is None or self.cleanup_deadline.tzinfo is None:
            raise PublicLifecycleDenied("public lifecycle deadlines must be aware")
        if self.cleanup_deadline < self.lease_expires_at:
            raise PublicLifecycleDenied("cleanup deadline must follow the lease")
        if not 1 <= self.lease_minutes <= 60:
            raise PublicLifecycleDenied(
                "public lifecycle lease cannot exceed 60 minutes"
            )


@dataclass(frozen=True, slots=True)
class PublicLifecycleEvent:
    kind: PublicLifecycleEventKind
    sequence: int
    observed_at: datetime
    data: tuple[tuple[str, object], ...] = ()

    def __post_init__(self) -> None:
        if self.sequence <= 0:
            raise PublicLifecycleDenied("public lifecycle sequence must be positive")
        if self.observed_at.tzinfo is None:
            raise PublicLifecycleDenied("public lifecycle observations must be aware")
        if len({key for key, _ in self.data}) != len(self.data):
            raise PublicLifecycleDenied("public lifecycle event fields must be unique")

    @property
    def identity(self) -> str:
        return make_identity(
            "public-smoke-lifecycle-event",
            {
                "kind": self.kind.value,
                "sequence": self.sequence,
                "observed_at": self.observed_at.isoformat(),
                "data": dict(self.data),
            },
        )

    @property
    def values(self) -> Mapping[str, object]:
        return MappingProxyType(dict(self.data))


@dataclass(frozen=True, slots=True)
class PublicLifecycleEffect:
    kind: PublicLifecycleEffectKind
    lifecycle_id: str
    sequence: int
    data: tuple[tuple[str, object], ...] = ()

    @property
    def identity(self) -> str:
        return make_identity(
            "public-smoke-lifecycle-effect",
            {
                "kind": self.kind.value,
                "lifecycle_id": self.lifecycle_id,
                "sequence": self.sequence,
                "data": dict(self.data),
            },
        )


@dataclass(frozen=True, slots=True)
class PublicLifecycleSnapshot:
    config: PublicLifecycleConfig
    state: PublicLifecycleState
    sequence: int
    processed_event_ids: tuple[str, ...]
    resource_set_id: str | None = None
    instance_id: str | None = None
    resource_ids: tuple[str, ...] = ()
    terminal_cause: tuple[str, str] | None = None
    residual_resource_ids: tuple[str, ...] = ()
    absence_receipt_id: str | None = None
    terminal_status: str | None = None
    termination_requested: bool = False

    @property
    def decision_identity(self) -> str:
        return make_identity(
            "public-smoke-lifecycle-decision",
            {
                "lifecycle_id": self.config.lifecycle_id,
                "binding_id": self.config.binding_id,
                "state": self.state.value,
                "sequence": self.sequence,
                "processed_event_ids": list(self.processed_event_ids),
                "resource_set_id": self.resource_set_id,
                "instance_id": self.instance_id,
                "resource_ids": list(self.resource_ids),
                "terminal_cause": self.terminal_cause,
                "residual_resource_ids": list(self.residual_resource_ids),
                "absence_receipt_id": self.absence_receipt_id,
                "terminal_status": self.terminal_status,
                "termination_requested": self.termination_requested,
            },
        )


def initial_public_lifecycle(
    config: PublicLifecycleConfig,
) -> PublicLifecycleSnapshot:
    if not isinstance(config, PublicLifecycleConfig):
        raise TypeError("config must be an exact PublicLifecycleConfig")
    return PublicLifecycleSnapshot(
        config=config,
        state=PublicLifecycleState.ACTIVE,
        sequence=0,
        processed_event_ids=(),
    )


def _public_effect(
    snapshot: PublicLifecycleSnapshot,
    kind: PublicLifecycleEffectKind,
    **data: object,
) -> PublicLifecycleEffect:
    return PublicLifecycleEffect(
        kind=kind,
        lifecycle_id=snapshot.config.lifecycle_id,
        sequence=snapshot.sequence,
        data=tuple(sorted(data.items())),
    )


def _public_required(event: PublicLifecycleEvent, name: str) -> str:
    value = event.values.get(name)
    if not isinstance(value, str) or not value:
        raise PublicLifecycleDenied(f"event requires exact {name}")
    return value


def _public_resource_ids(event: PublicLifecycleEvent) -> tuple[str, ...]:
    values = event.values.get("resource_ids")
    if not isinstance(values, tuple | list) or not values:
        raise PublicLifecycleDenied("resource_ids must be a non-empty ordered tuple")
    if any(not isinstance(value, str) or not value for value in values):
        raise PublicLifecycleDenied("resource_ids must contain exact identifiers")
    result = tuple(values)
    if len(set(result)) != len(result):
        raise PublicLifecycleDenied("resource_ids must be unique")
    return result


def _public_residual_ids(event: PublicLifecycleEvent) -> tuple[str, ...]:
    values = event.values.get("residual_resource_ids", ())
    if not isinstance(values, tuple | list) or any(
        not isinstance(value, str) or not value for value in values
    ):
        raise PublicLifecycleDenied("residual_resource_ids must be exact identifiers")
    result = tuple(values)
    if len(set(result)) != len(result):
        raise PublicLifecycleDenied("residual_resource_ids must be unique")
    return result


def reduce_public_lifecycle(
    snapshot: PublicLifecycleSnapshot,
    event: PublicLifecycleEvent,
) -> tuple[PublicLifecycleSnapshot, tuple[PublicLifecycleEffect, ...]]:
    """Reduce one public attempt without retry, replacement, or stop effects."""

    if not isinstance(snapshot, PublicLifecycleSnapshot):
        raise TypeError("snapshot must be an exact PublicLifecycleSnapshot")
    if not isinstance(event, PublicLifecycleEvent):
        raise TypeError("event must be an exact PublicLifecycleEvent")
    if event.identity in snapshot.processed_event_ids:
        return snapshot, ()
    if event.sequence != snapshot.sequence + 1:
        raise PublicLifecycleDenied("public lifecycle events must be sequential")
    if event.observed_at > snapshot.config.cleanup_deadline:
        raise PublicLifecycleDenied("public cleanup event occurs after its deadline")
    if event.observed_at > snapshot.config.lease_expires_at and event.kind not in {
        PublicLifecycleEventKind.LEASE_EXPIRED,
        PublicLifecycleEventKind.INSTANCE_TERMINATED,
        PublicLifecycleEventKind.DEPENDENCIES_CLEANED,
        PublicLifecycleEventKind.CLEANUP_FAILED,
        PublicLifecycleEventKind.ABSENCE_VERIFIED,
    }:
        raise PublicLifecycleDenied("public lifecycle event occurs after the lease")

    base = replace(
        snapshot,
        sequence=event.sequence,
        processed_event_ids=(*snapshot.processed_event_ids, event.identity),
    )
    if event.kind is PublicLifecycleEventKind.RESOURCE_BOUND:
        if snapshot.state is not PublicLifecycleState.ACTIVE:
            raise PublicLifecycleDenied("a public resource set can be bound once")
        resource_ids = _public_resource_ids(event)
        instance_id = _public_required(event, "instance_id")
        if instance_id not in resource_ids:
            raise PublicLifecycleDenied("the bound instance must be in resource_ids")
        return (
            replace(
                base,
                resource_set_id=_public_required(event, "resource_set_id"),
                instance_id=instance_id,
                resource_ids=resource_ids,
            ),
            (),
        )

    if event.kind in _PUBLIC_EXIT_EVENTS:
        reason = str(event.values.get("reason", event.kind.value))
        cause = snapshot.terminal_cause or (event.kind.value, reason)
        updates: dict[str, Any] = {"terminal_cause": cause}
        if snapshot.resource_set_id is None:
            return replace(base, state=PublicLifecycleState.TERMINAL, **updates), ()
        if snapshot.termination_requested:
            return replace(base, state=snapshot.state, **updates), ()
        updates.update(
            state=PublicLifecycleState.TERMINATING,
            termination_requested=True,
        )
        return (
            replace(base, **updates),
            (
                _public_effect(
                    base,
                    PublicLifecycleEffectKind.TERMINATE_INSTANCE,
                    binding_id=snapshot.config.binding_id,
                    resource_set_id=snapshot.resource_set_id,
                    instance_id=snapshot.instance_id,
                    resource_ids=snapshot.resource_ids,
                ),
            ),
        )

    if event.kind is PublicLifecycleEventKind.INSTANCE_TERMINATED:
        if (
            snapshot.state is not PublicLifecycleState.TERMINATING
            or not snapshot.termination_requested
        ):
            raise PublicLifecycleDenied("instance termination is not admitted")
        return (
            replace(base, state=PublicLifecycleState.CLEANING),
            (
                _public_effect(
                    base,
                    PublicLifecycleEffectKind.CLEANUP_DEPENDENCIES,
                    binding_id=snapshot.config.binding_id,
                    resource_set_id=snapshot.resource_set_id,
                    resource_ids=snapshot.resource_ids,
                ),
            ),
        )

    if event.kind in {
        PublicLifecycleEventKind.DEPENDENCIES_CLEANED,
        PublicLifecycleEventKind.CLEANUP_FAILED,
    }:
        if snapshot.state is not PublicLifecycleState.CLEANING:
            raise PublicLifecycleDenied("dependency cleanup is not admitted")
        residuals = _public_residual_ids(event)
        return (
            replace(
                base,
                state=PublicLifecycleState.VERIFYING_ABSENCE,
                residual_resource_ids=residuals,
            ),
            (
                _public_effect(
                    base,
                    PublicLifecycleEffectKind.OBSERVE_ABSENCE,
                    binding_id=snapshot.config.binding_id,
                    resource_set_id=snapshot.resource_set_id,
                    resource_ids=snapshot.resource_ids,
                ),
            ),
        )

    if event.kind is PublicLifecycleEventKind.ABSENCE_VERIFIED:
        if snapshot.state is not PublicLifecycleState.VERIFYING_ABSENCE:
            raise PublicLifecycleDenied("absence verification is not admitted")
        status = _public_required(event, "terminal_status")
        if status not in {"zero-resources", "residual-resources", "observation-failed"}:
            raise PublicLifecycleDenied(
                "absence status is outside the closed vocabulary"
            )
        if status == "zero-resources" and snapshot.residual_resource_ids:
            raise PublicLifecycleDenied(
                "residual resources cannot produce zero absence"
            )
        if status == "residual-resources" and not snapshot.residual_resource_ids:
            raise PublicLifecycleDenied(
                "residual status requires residual resource evidence"
            )
        receipt_id = _public_required(event, "receipt_id")
        return (
            replace(
                base,
                state=PublicLifecycleState.TERMINAL,
                absence_receipt_id=receipt_id,
                terminal_status=status,
            ),
            (
                _public_effect(
                    base,
                    PublicLifecycleEffectKind.FINALIZE,
                    binding_id=snapshot.config.binding_id,
                    receipt_id=receipt_id,
                    terminal_status=status,
                ),
            ),
        )

    raise PublicLifecycleDenied(
        f"{event.kind.value} cannot follow {snapshot.state.value}"
    )


# Descriptive aliases keep the public operation names discoverable without
# changing the established private-EICE API.
PublicEC2LifecycleConfig = PublicLifecycleConfig
PublicEC2LifecycleEvent = PublicLifecycleEvent
PublicEC2LifecycleEffect = PublicLifecycleEffect
PublicEC2LifecycleSnapshot = PublicLifecycleSnapshot
PublicEC2LifecycleState = PublicLifecycleState
PublicEC2LifecycleEventKind = PublicLifecycleEventKind
PublicEC2LifecycleEffectKind = PublicLifecycleEffectKind
initial_public_ec2_lifecycle = initial_public_lifecycle
reduce_public_ec2_lifecycle = reduce_public_lifecycle

__all__ += [
    "PublicEC2LifecycleConfig",
    "PublicEC2LifecycleEffect",
    "PublicEC2LifecycleEffectKind",
    "PublicEC2LifecycleEvent",
    "PublicEC2LifecycleEventKind",
    "PublicEC2LifecycleSnapshot",
    "PublicEC2LifecycleState",
    "PublicLifecycleConfig",
    "PublicLifecycleDenied",
    "PublicLifecycleEffect",
    "PublicLifecycleEffectKind",
    "PublicLifecycleEvent",
    "PublicLifecycleEventKind",
    "PublicLifecycleSnapshot",
    "PublicLifecycleState",
    "initial_public_ec2_lifecycle",
    "initial_public_lifecycle",
    "reduce_public_ec2_lifecycle",
    "reduce_public_lifecycle",
]
