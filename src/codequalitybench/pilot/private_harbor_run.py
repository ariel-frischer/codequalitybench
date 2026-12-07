"""Immutable, non-authorizing contracts for one private Harbor run request.

This module validates explicit local selections and derives deterministic identities only.
It does not load policy, retrieve authority, inspect ambient state, or construct any
credential, network, cloud, Harbor, provider, model, agent, or benchmark capability.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, cast

from codequalitybench.identity import canonical_bytes as encode_canonical_bytes
from codequalitybench.identity import make_identity
from codequalitybench.pilot.cloud_artifacts import (
    build_private_harbor_resource_absence_receipt,
)
from codequalitybench.pilot.ec2_smoke_lifecycle import (
    LifecycleDenied,
    evaluate_private_harbor_cleanup,
    validate_private_harbor_lifecycle_contract,
)
from codequalitybench.pilot.private_harbor_authority import (
    PROTECTED_EVENT_NAMES,
    AuthorityDecision,
    ReplayReservation,
    SignatureVerifier,
    evaluate_dual_authority,
)

SCHEMA_VERSION: Final = "1.0.0"
AUTH_MODE: Final = "chatgpt-oauth"
_REQUEST_KIND: Final = "private-harbor-run-request"
_CANDIDATE_KIND: Final = "private-harbor-candidate-cell"
_SELECTION_FIELDS: Final = (
    "task",
    "model",
    "reasoning_effort",
    "auth_mode",
    "runner",
)
_REQUEST_INPUT_FIELDS: Final = frozenset(
    {
        "schema_version",
        "selections",
        "extra_cell_selections",
        "local_authority_sources",
        "unknown_fields",
    }
)
_SELECTION_RECORD_FIELDS: Final = frozenset({"option", "source", "values"})
_DIRECT_REQUEST_FIELDS: Final = frozenset({"schema_version", *_SELECTION_FIELDS})
_EXACT_SELECTION_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+/-]{0,255}$")
_REVISION_RE: Final = re.compile(r"^[0-9a-f]{40}$")
_AMBIGUOUS_SELECTIONS: Final = frozenset(
    {"all", "any", "auto", "default", "latest", "nearest", "none"}
)
_REQUEST_DECISION_CATEGORIES: Final = frozenset(
    {
        "REQUEST_ACCEPTED",
        "REQUEST_SELECTION_INVALID",
        "REQUEST_CARDINALITY_INVALID",
        "AUTH_MODE_DENIED",
        "NON_AUTHORIZING_SOURCE_DENIED",
        "FAIL_CLOSED_DENIAL",
        "SANITIZED_GATE_DENIAL",
        "REQUEST_IDENTITY_INVALID",
    }
)

PolicyLoader = Callable[[], Mapping[str, Any]]
AuthorityBundleLoader = Callable[[str], tuple[Mapping[str, Any], ...]]
BudgetReservation = Callable[[str, Mapping[str, Any]], object]
ProtectedAttemptRunner = Callable[[str, str], Mapping[str, Any]]
EvidencePersistence = Callable[[Mapping[str, Any]], str]

_BOUNDED_BUDGET_FIELDS: Final = frozenset(
    {
        "attempts",
        "provider_requests",
        "agent_steps",
        "total_provider_accounted_tokens",
        "output_plus_reasoning_tokens",
        "per_request_output_tokens",
        "elapsed_seconds",
        "model_cost_equivalent",
        "infrastructure_cost",
    }
)
_TERMINAL_PATHS: Final = frozenset(
    {"success", "failure", "cancellation", "interruption", "timeout", "partial-start"}
)


class RequestContractError(ValueError):
    """Sanitized fail-closed request error with one stable category."""

    def __init__(self, category: str) -> None:
        self.category = category
        super().__init__("private Harbor request contract denied")


def _deny(category: str) -> None:
    raise RequestContractError(category)


def _exact_selection(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(_EXACT_SELECTION_RE.fullmatch(value))
        and value not in _AMBIGUOUS_SELECTIONS
    )


@dataclass(frozen=True, slots=True)
class PrivateRunRequest:
    """Exactly five explicit selections plus their derived immutable identity."""

    schema_version: str
    task: str
    model: str
    reasoning_effort: str
    auth_mode: str
    runner: str
    request_id: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> PrivateRunRequest:
        """Validate a closed record without normalizing, inferring, or substituting."""

        if not isinstance(value, Mapping):
            _deny("FAIL_CLOSED_DENIAL")
        fields = set(value)
        if fields not in (
            _DIRECT_REQUEST_FIELDS,
            _DIRECT_REQUEST_FIELDS | {"request_id"},
        ):
            _deny("FAIL_CLOSED_DENIAL")
        if value.get("schema_version") != SCHEMA_VERSION:
            _deny("REQUEST_SELECTION_INVALID")

        task = value.get("task")
        model = value.get("model")
        reasoning_effort = value.get("reasoning_effort")
        auth_mode = value.get("auth_mode")
        runner = value.get("runner")
        if not all(
            _exact_selection(item) for item in (task, model, reasoning_effort, runner)
        ):
            _deny("REQUEST_SELECTION_INVALID")
        if auth_mode != AUTH_MODE:
            _deny("AUTH_MODE_DENIED")

        assert isinstance(task, str)
        assert isinstance(model, str)
        assert isinstance(reasoning_effort, str)
        assert isinstance(auth_mode, str)
        assert isinstance(runner, str)
        identity_basis = {
            "schema_version": SCHEMA_VERSION,
            "task": task,
            "model": model,
            "reasoning_effort": reasoning_effort,
            "auth_mode": auth_mode,
            "runner": runner,
        }
        request_id = make_identity(_REQUEST_KIND, identity_basis)
        supplied_identity = value.get("request_id")
        if supplied_identity is not None and supplied_identity != request_id:
            _deny("REQUEST_IDENTITY_INVALID")

        return cls(
            schema_version=SCHEMA_VERSION,
            task=task,
            model=model,
            reasoning_effort=reasoning_effort,
            auth_mode=auth_mode,
            runner=runner,
            request_id=request_id,
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "schema_version": self.schema_version,
            "task": self.task,
            "model": self.model,
            "reasoning_effort": self.reasoning_effort,
            "auth_mode": self.auth_mode,
            "runner": self.runner,
            "request_id": self.request_id,
        }

    def canonical_bytes(self) -> bytes:
        return encode_canonical_bytes(self.to_dict())


@dataclass(frozen=True, slots=True)
class CandidateCell:
    """One candidate cell derived from one request, never an authority record."""

    schema_version: str
    task: str
    model: str
    reasoning_effort: str
    auth_mode: str
    runner: str
    request_id: str
    candidate_id: str
    non_authorizing: bool = True

    @classmethod
    def from_request(cls, request: PrivateRunRequest) -> CandidateCell:
        if not isinstance(request, PrivateRunRequest):
            _deny("FAIL_CLOSED_DENIAL")
        identity_basis = request.to_dict()
        candidate_id = make_identity(_CANDIDATE_KIND, identity_basis)
        return cls(
            schema_version=request.schema_version,
            task=request.task,
            model=request.model,
            reasoning_effort=request.reasoning_effort,
            auth_mode=request.auth_mode,
            runner=request.runner,
            request_id=request.request_id,
            candidate_id=candidate_id,
        )

    def to_dict(self) -> dict[str, str | bool]:
        return {
            "schema_version": self.schema_version,
            "task": self.task,
            "model": self.model,
            "reasoning_effort": self.reasoning_effort,
            "auth_mode": self.auth_mode,
            "runner": self.runner,
            "request_id": self.request_id,
            "candidate_id": self.candidate_id,
            "non_authorizing": self.non_authorizing,
        }

    def canonical_bytes(self) -> bytes:
        return encode_canonical_bytes(self.to_dict())


@dataclass(frozen=True, slots=True)
class PrivateRunAdmissionDecision:
    """One normalized allow or deny result from the complete admission boundary."""

    admitted: bool
    categories: tuple[str, ...]
    request_id: str | None
    candidate_id: str | None
    policy_cell_id: str | None
    authority_id: str | None
    replay_consumed: bool
    protected_events: Mapping[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "admitted": self.admitted,
            "authority_id": self.authority_id,
            "candidate_id": self.candidate_id,
            "categories": list(self.categories),
            "policy_cell_id": self.policy_cell_id,
            "protected_events": dict(self.protected_events),
            "replay_consumed": self.replay_consumed,
            "request_id": self.request_id,
        }

    def canonical_bytes(self) -> bytes:
        return encode_canonical_bytes(self.to_dict())


@dataclass(frozen=True, slots=True)
class BoundedAttemptDecision:
    """Normalized result of at most one injected, independently budgeted attempt."""

    started: bool
    categories: tuple[str, ...]
    request_id: str | None
    candidate_id: str | None
    policy_cell_id: str | None
    authority_id: str | None
    attempt_id: str | None
    terminal_path: str | None
    operational_outcome: str | None
    owned_resource_ids: tuple[str, ...]
    protected_events: Mapping[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempt_id": self.attempt_id,
            "authority_id": self.authority_id,
            "candidate_id": self.candidate_id,
            "categories": list(self.categories),
            "operational_outcome": self.operational_outcome,
            "owned_resource_ids": list(self.owned_resource_ids),
            "policy_cell_id": self.policy_cell_id,
            "protected_events": dict(self.protected_events),
            "request_id": self.request_id,
            "started": self.started,
            "terminal_path": self.terminal_path,
        }

    def canonical_bytes(self) -> bytes:
        return encode_canonical_bytes(self.to_dict())


@dataclass(frozen=True, slots=True)
class FinalizedPrivateRunDecision:
    """One immutable operational result plus its independent cleanup disposition."""

    attempt: BoundedAttemptDecision
    cleanup_disposition: str
    absence_receipt: Mapping[str, Any]
    evidence_id: str | None
    safely_complete: bool
    missingness: Mapping[str, str] | None
    new_attempt_count: int = 0
    retry_created: bool = False
    replacement_created: bool = False
    fallback_created: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempt": self.attempt.to_dict(),
            "cleanup_disposition": self.cleanup_disposition,
            "absence_receipt": dict(self.absence_receipt),
            "evidence_id": self.evidence_id,
            "safely_complete": self.safely_complete,
            "missingness": None if self.missingness is None else dict(self.missingness),
            "new_attempt_count": self.new_attempt_count,
            "retry_created": self.retry_created,
            "replacement_created": self.replacement_created,
            "fallback_created": self.fallback_created,
        }

    def canonical_bytes(self) -> bytes:
        return encode_canonical_bytes(self.to_dict())


def _bounded_decision(
    admission: PrivateRunAdmissionDecision,
    categories: tuple[str, ...],
    *,
    attempt_id: str | None = None,
    terminal_path: str | None = None,
    operational_outcome: str | None = None,
    owned_resource_ids: tuple[str, ...] = (),
    started: bool = False,
) -> BoundedAttemptDecision:
    return BoundedAttemptDecision(
        started=started,
        categories=categories,
        request_id=admission.request_id,
        candidate_id=admission.candidate_id,
        policy_cell_id=admission.policy_cell_id,
        authority_id=admission.authority_id,
        attempt_id=attempt_id,
        terminal_path=terminal_path,
        operational_outcome=operational_outcome,
        owned_resource_ids=owned_resource_ids,
        protected_events=dict(admission.protected_events),
    )


def _validate_bounded_budgets(budgets: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(budgets, Mapping) or set(budgets) != _BOUNDED_BUDGET_FIELDS:
        raise RequestContractError("BUDGET_CONTRACT_DENIED")
    normalized: dict[str, Any] = {}
    for name in sorted(_BOUNDED_BUDGET_FIELDS):
        value = budgets[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise RequestContractError("BUDGET_CONTRACT_DENIED")
        if value <= 0 or not math.isfinite(float(value)):
            raise RequestContractError("BUDGET_CONTRACT_DENIED")
        normalized[name] = value
    if normalized["attempts"] != 1:
        raise RequestContractError("BUDGET_CONTRACT_DENIED")
    return normalized


def _owned_resources(value: object) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise RequestContractError("LIFECYCLE_RESULT_DENIED")
    resources = tuple(value)
    if (
        not resources
        or any(not isinstance(resource, str) or not resource for resource in resources)
        or len(set(resources)) != len(resources)
    ):
        raise RequestContractError("LIFECYCLE_RESULT_DENIED")
    return cast(tuple[str, ...], resources)


def execute_bounded_private_run(
    admission: PrivateRunAdmissionDecision,
    *,
    budgets: Mapping[str, Any],
    lifecycle_contract: Mapping[str, object],
    maximum_concurrency: int,
    terminal_path: str,
    reserve_attempt: BudgetReservation,
    run_attempt: ProtectedAttemptRunner,
) -> BoundedAttemptDecision:
    """Run one injected attempt only after complete admission and budget reservation.

    The function makes each external callback at most once. Any ambiguity, exception,
    mismatch, or over-limit result is terminal and never produces a retry, replacement,
    substituted route, refund re-entry, or fallback.
    """

    if not isinstance(admission, PrivateRunAdmissionDecision):
        raise TypeError("private run admission decision required")
    if not admission.admitted or not admission.replay_consumed:
        return _bounded_decision(
            admission, ("DUAL_AUTHORITY_REQUIRED", "BOUNDED_ATTEMPT_DENIED")
        )
    if any(
        identity is None
        for identity in (
            admission.request_id,
            admission.candidate_id,
            admission.policy_cell_id,
            admission.authority_id,
        )
    ):
        return _bounded_decision(
            admission, ("ADMISSION_IDENTITY_DENIED", "BOUNDED_ATTEMPT_DENIED")
        )
    if isinstance(maximum_concurrency, bool) or maximum_concurrency != 1:
        return _bounded_decision(
            admission, ("CONCURRENCY_ONE_DENIED", "BOUNDED_ATTEMPT_DENIED")
        )
    if terminal_path not in _TERMINAL_PATHS:
        return _bounded_decision(
            admission, ("TERMINAL_PATH_DENIED", "BOUNDED_ATTEMPT_DENIED")
        )
    try:
        singular = validate_private_harbor_lifecycle_contract(lifecycle_contract)
    except LifecycleDenied:
        return _bounded_decision(
            admission, ("SINGULAR_LIFECYCLE_DENIED", "BOUNDED_ATTEMPT_DENIED")
        )
    if (
        singular.maximum_concurrency != maximum_concurrency
        or singular.requested_cell_id != admission.candidate_id
    ):
        return _bounded_decision(
            admission, ("SINGULAR_LIFECYCLE_DENIED", "BOUNDED_ATTEMPT_DENIED")
        )
    try:
        exact_budgets = _validate_bounded_budgets(budgets)
    except RequestContractError:
        return _bounded_decision(
            admission, ("BUDGET_CONTRACT_DENIED", "BOUNDED_ATTEMPT_DENIED")
        )

    assert admission.request_id is not None
    assert admission.candidate_id is not None
    assert admission.policy_cell_id is not None
    assert admission.authority_id is not None
    attempt_id = make_identity(
        "private-harbor-attempt",
        {
            "request_id": admission.request_id,
            "candidate_id": admission.candidate_id,
            "policy_cell_id": admission.policy_cell_id,
            "authority_id": admission.authority_id,
            "attempt_ordinal": 1,
            "maximum_concurrency": 1,
        },
    )
    try:
        reservation = reserve_attempt(attempt_id, exact_budgets)
    except Exception:  # noqa: BLE001 - injected ledger failures deny without retry.
        return _bounded_decision(
            admission,
            ("BUDGET_RESERVATION_DENIED", "BOUNDED_ATTEMPT_DENIED"),
            attempt_id=attempt_id,
        )
    if reservation is False or reservation is None:
        return _bounded_decision(
            admission,
            ("BUDGET_RESERVATION_DENIED", "BOUNDED_ATTEMPT_DENIED"),
            attempt_id=attempt_id,
        )

    try:
        result = run_attempt(attempt_id, terminal_path)
    except Exception:  # noqa: BLE001 - one failed attempt is terminal and not retried.
        return _bounded_decision(
            admission,
            ("LIFECYCLE_FAILED", "NO_RETRY_OR_REPLACEMENT"),
            attempt_id=attempt_id,
            terminal_path=terminal_path,
            started=True,
        )
    if not isinstance(result, Mapping) or set(result) != {
        "attempt_id",
        "operational_outcome",
        "owned_resource_ids",
    }:
        return _bounded_decision(
            admission,
            ("LIFECYCLE_RESULT_DENIED", "NO_RETRY_OR_REPLACEMENT"),
            attempt_id=attempt_id,
            terminal_path=terminal_path,
            started=True,
        )
    outcome = result.get("operational_outcome")
    if result.get("attempt_id") != attempt_id or outcome != terminal_path:
        return _bounded_decision(
            admission,
            ("LIFECYCLE_RESULT_DENIED", "NO_RETRY_OR_REPLACEMENT"),
            attempt_id=attempt_id,
            terminal_path=terminal_path,
            started=True,
        )
    try:
        resources = _owned_resources(result.get("owned_resource_ids"))
    except RequestContractError:
        return _bounded_decision(
            admission,
            ("LIFECYCLE_RESULT_DENIED", "NO_RETRY_OR_REPLACEMENT"),
            attempt_id=attempt_id,
            terminal_path=terminal_path,
            started=True,
        )
    assert isinstance(outcome, str)
    return _bounded_decision(
        admission,
        (
            "BOUNDED_ATTEMPT_ADMITTED",
            "ATTEMPT_RESERVED",
            "TERMINAL_PATH_RECORDED",
            "INJECTED_FAKE_PATH_ONLY",
        ),
        attempt_id=attempt_id,
        terminal_path=terminal_path,
        operational_outcome=outcome,
        owned_resource_ids=resources,
        started=True,
    )


orchestrate_bounded_attempt = execute_bounded_private_run


_CLEANUP_OUTCOME_BY_TERMINAL_PATH: Final = {
    "success": "success",
    "failure": "failure",
    "cancellation": "cancelled",
    "interruption": "interrupted",
    "timeout": "timed-out",
    "partial-start": "incomplete",
}


def finalize_bounded_private_run(
    decision: BoundedAttemptDecision,
    *,
    cleanup_contract: Mapping[str, object],
    evaluation_time: str,
    persist_evidence: EvidencePersistence,
) -> FinalizedPrivateRunDecision:
    """Finalize one started synthetic attempt without creating continuation paths."""

    if not isinstance(decision, BoundedAttemptDecision):
        raise TypeError("bounded private run decision required")
    if (
        not decision.started
        or decision.attempt_id is None
        or decision.terminal_path is None
        or decision.operational_outcome is None
    ):
        raise RequestContractError("TERMINAL_FINALIZATION_DENIED")
    if decision.terminal_path not in _CLEANUP_OUTCOME_BY_TERMINAL_PATH:
        raise RequestContractError("TERMINAL_FINALIZATION_DENIED")
    if not callable(persist_evidence):
        raise TypeError("evidence persistence callback required")

    bindings = cleanup_contract.get("bindings")
    owned_resources = cleanup_contract.get("owned_resources")
    if not isinstance(bindings, Mapping) or not isinstance(owned_resources, Sequence):
        raise RequestContractError("TERMINAL_FINALIZATION_DENIED")
    expected_bindings = {
        "request_id": decision.request_id,
        "candidate_id": decision.candidate_id,
        "policy_cell_id": decision.policy_cell_id,
        "authority_id": decision.authority_id,
        "attempt_id": decision.attempt_id,
    }
    if any(bindings.get(field) != value for field, value in expected_bindings.items()):
        raise RequestContractError("TERMINAL_FINALIZATION_DENIED")
    expected_outcome = _CLEANUP_OUTCOME_BY_TERMINAL_PATH[decision.terminal_path]
    if (
        decision.operational_outcome != decision.terminal_path
        or cleanup_contract.get("operational_outcome") != expected_outcome
    ):
        raise RequestContractError("TERMINAL_FINALIZATION_DENIED")

    resource_ids: list[str] = []
    for resource in owned_resources:
        if not isinstance(resource, Mapping):
            raise RequestContractError("TERMINAL_FINALIZATION_DENIED")
        resource_id = resource.get("resource_id")
        if not isinstance(resource_id, str) or not resource_id:
            raise RequestContractError("TERMINAL_FINALIZATION_DENIED")
        resource_ids.append(resource_id)
    if tuple(resource_ids) != decision.owned_resource_ids:
        raise RequestContractError("TERMINAL_FINALIZATION_DENIED")

    try:
        cleanup = evaluate_private_harbor_cleanup(
            cleanup_contract, evaluation_time=evaluation_time
        )
        receipt = build_private_harbor_resource_absence_receipt(
            cleanup_contract, evaluation_time=evaluation_time
        )
    except (LifecycleDenied, ValueError) as error:
        raise RequestContractError("TERMINAL_FINALIZATION_DENIED") from error

    evidence: dict[str, Any] = {
        "record_kind": "private-harbor-terminal-finalization",
        "schema_version": SCHEMA_VERSION,
        "attempt": decision.to_dict(),
        "cleanup": dict(cleanup),
        "absence_receipt": receipt,
    }
    missingness_value = cleanup["missingness"]
    missingness = (
        None
        if missingness_value is None
        else cast(Mapping[str, str], missingness_value)
    )
    cleanup_disposition = cast(str, cleanup["cleanup_disposition"])
    safely_complete = bool(cleanup["safely_complete"])
    evidence_id: str | None
    try:
        persisted = persist_evidence(evidence)
        if not isinstance(persisted, str) or not re.fullmatch(
            r"ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}", persisted
        ):
            raise ValueError("invalid evidence identity")
        evidence_id = persisted
    except Exception:  # noqa: BLE001 - persistence failure is terminal missingness.
        evidence_id = None
        cleanup_disposition = "cleanup-incomplete"
        safely_complete = False
        missingness = {
            "record_kind": "missing",
            "reason": "evidence-incomplete",
            "detail": "private Harbor terminal evidence was not persisted",
        }

    return FinalizedPrivateRunDecision(
        attempt=decision,
        cleanup_disposition=cleanup_disposition,
        absence_receipt=receipt,
        evidence_id=evidence_id,
        safely_complete=safely_complete,
        missingness=missingness,
    )


integrate_terminal_cleanup = finalize_bounded_private_run


def _admission_decision(
    categories: tuple[str, ...],
    *,
    request: PrivateRunRequest | None = None,
    candidate: CandidateCell | None = None,
    authority: AuthorityDecision | None = None,
) -> PrivateRunAdmissionDecision:
    """Build a secret-free decision while preserving explicit zero-event evidence."""

    if candidate is not None and (
        request is None or candidate.request_id != request.request_id
    ):
        raise ValueError("candidate and request identities must agree")
    protected_events = (
        dict(authority.protected_events)
        if authority is not None
        else dict.fromkeys(PROTECTED_EVENT_NAMES, 0)
    )
    return PrivateRunAdmissionDecision(
        admitted=authority.admitted if authority is not None else False,
        categories=categories,
        request_id=request.request_id if request is not None else None,
        candidate_id=candidate.candidate_id if candidate is not None else None,
        policy_cell_id=authority.policy_cell_id if authority is not None else None,
        authority_id=authority.authority_id if authority is not None else None,
        replay_consumed=(authority.replay_consumed if authority is not None else False),
        protected_events=protected_events,
    )


def normalize_request_decision(
    category: str,
    *,
    request: PrivateRunRequest | None = None,
    candidate: CandidateCell | None = None,
) -> bytes:
    """Return a byte-stable, secret-free request-stage decision."""

    if category not in _REQUEST_DECISION_CATEGORIES:
        raise ValueError("unknown private Harbor request decision category")
    if candidate is not None and (
        request is None or candidate.request_id != request.request_id
    ):
        raise ValueError("candidate and request identities must agree")
    return encode_canonical_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "category": category,
            "request_id": request.request_id if request is not None else None,
            "candidate_id": candidate.candidate_id if candidate is not None else None,
            "non_authorizing": True,
        }
    )


def _selection_from_input(name: str, value: object) -> str:
    if not isinstance(value, Mapping) or set(value) != _SELECTION_RECORD_FIELDS:
        _deny("REQUEST_SELECTION_INVALID")
    selection = cast(Mapping[str, object], value)
    if selection.get("option") != f"--{name.replace('_', '-')}":
        _deny("REQUEST_SELECTION_INVALID")
    if selection.get("source") != "explicit-command-line":
        _deny("REQUEST_SELECTION_INVALID")

    values = selection.get("values")
    if not isinstance(values, list):
        _deny("REQUEST_CARDINALITY_INVALID")
    selection_values = cast(list[object], values)
    if len(selection_values) != 1:
        _deny("REQUEST_SELECTION_INVALID")
    selected = selection_values[0]
    if not isinstance(selected, str):
        _deny("REQUEST_CARDINALITY_INVALID")
    assert isinstance(selected, str)
    if not _exact_selection(selected):
        _deny("REQUEST_SELECTION_INVALID")
    return selected


def evaluate_request_input[DecisionT](
    request_input: Mapping[str, Any],
    *,
    authority_evaluator: Callable[[PrivateRunRequest, CandidateCell], DecisionT],
) -> DecisionT:
    """Validate the fixture/parser boundary before its injected authority callback.

    Reaching ``authority_evaluator`` means only that the request is structurally exact.
    The request and candidate remain explicitly non-authorizing.
    """

    if (
        not isinstance(request_input, Mapping)
        or set(request_input) != _REQUEST_INPUT_FIELDS
    ):
        _deny("FAIL_CLOSED_DENIAL")
    unknown_fields = request_input.get("unknown_fields")
    if not isinstance(unknown_fields, Mapping):
        _deny("FAIL_CLOSED_DENIAL")
    if unknown_fields:
        category = (
            "SANITIZED_GATE_DENIAL"
            if set(unknown_fields) == {"unexpected_input"}
            else "FAIL_CLOSED_DENIAL"
        )
        _deny(category)

    local_sources = request_input.get("local_authority_sources")
    if not isinstance(local_sources, list):
        _deny("FAIL_CLOSED_DENIAL")
    if local_sources:
        _deny("NON_AUTHORIZING_SOURCE_DENIED")

    extra_cells = request_input.get("extra_cell_selections")
    if not isinstance(extra_cells, list):
        _deny("FAIL_CLOSED_DENIAL")
    if extra_cells:
        _deny("REQUEST_SELECTION_INVALID")
    if request_input.get("schema_version") != SCHEMA_VERSION:
        _deny("REQUEST_SELECTION_INVALID")

    selections = request_input.get("selections")
    if not isinstance(selections, Mapping) or set(selections) != set(_SELECTION_FIELDS):
        _deny("REQUEST_SELECTION_INVALID")
    selection_records = cast(Mapping[str, object], selections)
    values = {
        name: _selection_from_input(name, selection_records[name])
        for name in _SELECTION_FIELDS
    }
    if values["auth_mode"] != AUTH_MODE:
        _deny("AUTH_MODE_DENIED")

    request = PrivateRunRequest.from_dict({"schema_version": SCHEMA_VERSION, **values})
    candidate = CandidateCell.from_request(request)
    return authority_evaluator(request, candidate)


def evaluate_private_run_admission(
    request_input: Mapping[str, Any],
    *,
    repository_revision: str,
    load_policy: PolicyLoader,
    load_authority_bundles: AuthorityBundleLoader,
    trusted_public_verifiers: tuple[Mapping[str, Any], ...],
    evaluation_time: str,
    replay_state: Mapping[str, Any],
    verify_signature: SignatureVerifier,
    reserve_replay: ReplayReservation,
) -> PrivateRunAdmissionDecision:
    """Evaluate every pure admission gate before exposing protected capabilities.

    The policy is evaluated first with no authority bundle. External authority is
    loaded only when that probe identifies one exact active policy cell. The complete
    dual-authority evaluator then checks pairwise bindings, singular attempt and
    concurrency controls, every budget field, terminate-not-stop cleanup, evidence
    obligations, and no-continuation rules before atomically consuming replay state.

    No budget reservation, lifecycle, credential, network, cloud, Harbor, provider,
    model, agent, benchmark, infrastructure, or paid capability is accepted by this
    function, so those boundaries are structurally unreachable until ``admitted`` is
    true.
    """

    if (
        not isinstance(repository_revision, str)
        or _REVISION_RE.fullmatch(repository_revision) is None
    ):
        return _admission_decision(("REQUEST_BINDING_DENIED", "FAIL_CLOSED_DENIAL"))

    def evaluate_exact_request(
        request: PrivateRunRequest, candidate: CandidateCell
    ) -> PrivateRunAdmissionDecision:
        authority_request = {
            "request_id": request.request_id,
            "candidate_id": candidate.candidate_id,
            "task": request.task,
            "model": request.model,
            "reasoning_effort": request.reasoning_effort,
            "auth_mode": request.auth_mode,
            "runner": request.runner,
            "repository_revision": repository_revision,
        }
        try:
            policy = load_policy()
        except Exception:  # noqa: BLE001 - injected boundary failures deny safely.
            return _admission_decision(
                ("POLICY_LOAD_DENIED", "FAIL_CLOSED_DENIAL"),
                request=request,
                candidate=candidate,
            )

        def reject_early_replay(_authority_id: str, _nonce: str) -> bool:
            raise RuntimeError("replay is unreachable during policy probe")

        policy_probe = evaluate_dual_authority(
            request=authority_request,
            policy=policy,
            authority_bundles=(),
            trusted_public_verifiers=trusted_public_verifiers,
            evaluation_time=evaluation_time,
            replay_state=replay_state,
            verify_signature=verify_signature,
            reserve_replay=reject_early_replay,
        )
        if policy_probe.categories != (
            "AUTHORITY_REQUIRED",
            "EXTERNAL_AUTHORITY_DENIED",
        ):
            return _admission_decision(
                policy_probe.categories,
                request=request,
                candidate=candidate,
                authority=policy_probe,
            )

        try:
            authority_bundles = load_authority_bundles(request.request_id)
        except Exception:  # noqa: BLE001 - injected boundary failures deny safely.
            return _admission_decision(
                ("EXTERNAL_AUTHORITY_LOAD_DENIED", "FAIL_CLOSED_DENIAL"),
                request=request,
                candidate=candidate,
            )

        authority = evaluate_dual_authority(
            request=authority_request,
            policy=policy,
            authority_bundles=authority_bundles,
            trusted_public_verifiers=trusted_public_verifiers,
            evaluation_time=evaluation_time,
            replay_state=replay_state,
            verify_signature=verify_signature,
            reserve_replay=reserve_replay,
        )
        return _admission_decision(
            authority.categories,
            request=request,
            candidate=candidate,
            authority=authority,
        )

    try:
        return evaluate_request_input(
            request_input,
            authority_evaluator=evaluate_exact_request,
        )
    except RequestContractError as error:
        return _admission_decision((error.category, "FAIL_CLOSED_DENIAL"))
