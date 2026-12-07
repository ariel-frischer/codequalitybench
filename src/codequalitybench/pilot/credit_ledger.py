"""Offline, irreversible maximum-debit reservation ledger.

The ledger uses one process-local lock and one POSIX advisory lock per path. A
write-ahead record is fsynced before same-filesystem atomic replacement of the
canonical state. The atomic replacement is the commit point. Recovery discards a
pre-commit write-ahead record and preserves every post-commit reservation.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TypeVar

from codequalitybench.identity import make_credit_identity, make_identity
from codequalitybench.pilot.credit_contracts import MaximumDebitAllowance
from codequalitybench.pilot.credit_evidence import DebitReconciliation
from codequalitybench.pilot.credit_guard import (
    PROTECTED_CREDIT_BOUNDARIES,
    IndependentLimit,
    assess_restrictive_limits,
)

_MAX_INTEGER = 2**63 - 1
_EXACT_IDENTITY_RE = re.compile(r"^ffb:[a-z0-9-]+(?::[a-z0-9-]+)*:sha256:[0-9a-f]{64}$")
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}
_T = TypeVar("_T")
CrashPoint = Literal["after-wal-fsync", "after-state-replace"]


class CreditLedgerDenied(ValueError):
    """Fail-closed reservation denial with a stable, non-secret reason."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.blocked_boundaries = PROTECTED_CREDIT_BOUNDARIES
        super().__init__(message)


class SimulatedCreditLedgerCrash(RuntimeError):
    """Deterministic offline crash injection used only by state-machine tests."""


@dataclass(frozen=True, slots=True)
class CreditLedgerScope:
    """Immutable authority bindings for one synthetic or externally owned ledger."""

    ledger_id: str
    receipt_id: str
    account_fingerprint: str
    study_id: str
    policy_id: str
    authorization_version_id: str
    revision_id: str
    matrix_id: str
    signer_id: str
    canonical_unit: str
    aggregate_ceiling: int

    def __post_init__(self) -> None:
        for field in (
            "ledger_id",
            "receipt_id",
            "study_id",
            "policy_id",
            "authorization_version_id",
            "revision_id",
            "matrix_id",
            "signer_id",
        ):
            value = getattr(self, field)
            if (
                not isinstance(value, str)
                or _EXACT_IDENTITY_RE.fullmatch(value) is None
            ):
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-SCOPE-IDENTITY", f"{field} must be an exact identity"
                )
        if (
            not isinstance(self.account_fingerprint, str)
            or not self.account_fingerprint
        ):
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-SCOPE-ACCOUNT", "account fingerprint is required"
            )
        if not isinstance(self.canonical_unit, str) or not self.canonical_unit:
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-SCOPE-UNIT", "canonical unit is required"
            )
        _checked_amount(self.aggregate_ceiling, "aggregate ceiling", allow_zero=True)

    def to_dict(self) -> dict[str, str | int]:
        return {
            "account_fingerprint": self.account_fingerprint,
            "aggregate_ceiling": self.aggregate_ceiling,
            "authorization_version_id": self.authorization_version_id,
            "canonical_unit": self.canonical_unit,
            "ledger_id": self.ledger_id,
            "matrix_id": self.matrix_id,
            "policy_id": self.policy_id,
            "receipt_id": self.receipt_id,
            "revision_id": self.revision_id,
            "signer_id": self.signer_id,
            "study_id": self.study_id,
        }


@dataclass(frozen=True, slots=True)
class CreditLedgerSnapshot:
    ledger_id: str
    receipt_id: str
    state_id: str
    semantic_state_id: str
    reserved_total: int
    remaining: int
    request_ids: tuple[str, ...]
    cell_ids: tuple[str, ...]
    reservation_ids: tuple[str, ...]
    permanent_blocked: bool
    permanent_block_reason: str | None
    blocking_request_id: str | None
    accounting_statuses: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReservationDecision:
    call_eligible: bool
    code: str
    request_id: str
    allowance_id: str
    reservation_id: str
    before_state_id: str
    after_state_id: str
    maximum_debit: int
    reserved_total: int
    remaining: int
    blocked_boundaries: tuple[str, ...] = ()


class AtomicCreditLedger:
    """One local storage-neutral proof of the reservation transaction invariants."""

    def __init__(self, path: Path, scope: CreditLedgerScope) -> None:
        self.path = Path(path)
        self.scope = scope
        self.lock_path = self.path.with_name(f"{self.path.name}.lock")
        self.wal_path = self.path.with_name(f"{self.path.name}.wal")
        with _PATH_LOCKS_GUARD:
            self._thread_lock = _PATH_LOCKS.setdefault(
                str(self.path.resolve()), threading.Lock()
            )
        self._access(lambda state: None)

    def snapshot(self) -> CreditLedgerSnapshot:
        return self._access(_snapshot)

    def reserve(
        self,
        allowance: MaximumDebitAllowance | Mapping[str, object],
        *,
        expected_before_state_id: str,
        independent_limits: Sequence[IndependentLimit] = (),
        allow_stale_retry: bool = False,
        crash_at: CrashPoint | None = None,
    ) -> ReservationDecision:
        """Durably reserve the full signed maximum before returning eligibility."""

        try:
            typed_allowance = (
                allowance
                if isinstance(allowance, MaximumDebitAllowance)
                else MaximumDebitAllowance.from_dict(allowance)
            )
        except (TypeError, ValueError) as exc:
            raise CreditLedgerDenied(
                "CREDIT-RESERVATION-ALLOWANCE-INVALID",
                "maximum-debit allowance is invalid",
            ) from exc
        if crash_at not in (None, "after-wal-fsync", "after-state-replace"):
            raise ValueError("unknown credit ledger crash point")

        def mutate(state: dict[str, Any]) -> ReservationDecision:
            self._validate_scope(state)
            if state.get("permanent_blocked") is True:
                raise CreditLedgerDenied(
                    "CREDIT-RESERVATION-PRIOR-ACCOUNTING-BLOCKED",
                    "prior request accounting permanently blocks later reservation",
                )
            current_state_id = _required_string(state, "state_id")
            if expected_before_state_id != current_state_id and not allow_stale_retry:
                raise CreditLedgerDenied(
                    "CREDIT-RESERVATION-STALE-STATE",
                    "stale before-state identity cannot reserve capacity",
                )

            value = typed_allowance.to_dict()
            self._validate_allowance_bindings(value)
            request_id = _required_string(value, "request_id")
            cell_id = _required_string(value, "cell_id")
            attempt_id = _required_string(value, "attempt_id")
            maximum_debit = _checked_amount(
                value.get("maximum_debit"), "maximum debit", allow_zero=False
            )
            records = _required_list(state, "reservations")
            if any(item.get("request_id") == request_id for item in records):
                raise CreditLedgerDenied(
                    "CREDIT-RESERVATION-DUPLICATE-REQUEST",
                    "request identity already consumed one reservation",
                )
            if any(
                item.get("allowance_id") == typed_allowance.identity for item in records
            ):
                raise CreditLedgerDenied(
                    "CREDIT-RESERVATION-DUPLICATE-ALLOWANCE",
                    "allowance identity already consumed one reservation",
                )
            if any(item.get("cell_id") == cell_id for item in records):
                raise CreditLedgerDenied(
                    "CREDIT-RESERVATION-DUPLICATE-CELL",
                    "one primary attempt per cell is irreversible",
                )
            if any(item.get("attempt_id") == attempt_id for item in records):
                raise CreditLedgerDenied(
                    "CREDIT-RESERVATION-DUPLICATE-ATTEMPT",
                    "attempt identity already consumed one reservation",
                )

            reserved_total = _checked_amount(
                state.get("reserved_total"), "reserved total", allow_zero=True
            )
            limits = assess_restrictive_limits(
                allocation=self.scope.aggregate_ceiling * 5,
                allocation_unit=self.scope.canonical_unit,
                declared_credit_ceiling=self.scope.aggregate_ceiling,
                credit_ceiling_unit=self.scope.canonical_unit,
                reserved_credit=reserved_total,
                requested_credit=maximum_debit,
                independent_limits=independent_limits,
            )
            if not limits.allowed_for_further_checks:
                if limits.code == "CREDIT-INDEPENDENT-LIMIT-EXHAUSTED":
                    raise CreditLedgerDenied(
                        "CREDIT-RESERVATION-INDEPENDENT-LIMIT",
                        "an independent preserved limit denies reservation",
                    )
                raise CreditLedgerDenied(
                    "CREDIT-RESERVATION-AGGREGATE-CEILING",
                    "reservation would exceed the exact aggregate ceiling",
                )

            reservation_body = {
                "allowance_id": typed_allowance.identity,
                "attempt_id": attempt_id,
                "before_state_id": current_state_id,
                "cell_id": cell_id,
                "maximum_debit": maximum_debit,
                "request_id": request_id,
                "schema_version": "1.0.0",
            }
            reservation_id = make_credit_identity(
                "credit-reservation", reservation_body
            )
            reservation = {
                **reservation_body,
                "reservation_id": reservation_id,
                "sequence": len(records) + 1,
                "accounting_events": [],
                "terminal_outcomes": [],
            }
            proposed = json.loads(json.dumps(state, sort_keys=True))
            proposed["reservations"].append(reservation)
            proposed["reserved_total"] = reserved_total + maximum_debit
            proposed["state_id"] = _state_identity(proposed)
            proposed["reservations"][-1]["after_state_id"] = proposed["state_id"]
            # The after-state reference is evidence about the transaction rather than an
            # input to the state identity, avoiding a cyclic identity definition.

            self._commit(
                before_state_id=current_state_id,
                proposed=proposed,
                crash_at=crash_at,
            )
            return ReservationDecision(
                call_eligible=True,
                code="CREDIT-RESERVATION-COMMITTED",
                request_id=request_id,
                allowance_id=typed_allowance.identity,
                reservation_id=reservation_id,
                before_state_id=current_state_id,
                after_state_id=proposed["state_id"],
                maximum_debit=maximum_debit,
                reserved_total=proposed["reserved_total"],
                remaining=self.scope.aggregate_ceiling - proposed["reserved_total"],
            )

        return self._access(mutate)

    def record_call_observed(
        self, request_id: str, *, crash_at: CrashPoint | None = None
    ) -> CreditLedgerSnapshot:
        """Durably retain that the protected call boundary was attempted."""

        if crash_at not in (None, "after-wal-fsync", "after-state-replace"):
            raise ValueError("unknown credit ledger crash point")

        def mutate(state: dict[str, Any]) -> CreditLedgerSnapshot:
            record = self._reserved_request(state, request_id)
            events = _accounting_events(record)
            if any(item.get("status") == "call-observed" for item in events):
                return _snapshot(state)
            if any(
                item.get("status") in {"complete", "missing", "discrepancy"}
                for item in events
            ):
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-CALL-ORDER-INVALID",
                    "call observation cannot follow a debit outcome",
                )
            before = _required_string(state, "state_id")
            body = {
                "request_id": request_id,
                "reservation_id": _required_string(record, "reservation_id"),
                "sequence": len(events) + 1,
                "status": "call-observed",
            }
            event = {
                **body,
                "before_state_id": before,
                "event_id": make_identity("credit-call-observed", body),
            }
            events.append(event)
            state["state_id"] = _state_identity(state)
            event["after_state_id"] = state["state_id"]
            self._commit(before_state_id=before, proposed=state, crash_at=crash_at)
            return _snapshot(state)

        return self._access(mutate)

    def record_debit_reconciliation(
        self,
        reconciliation: DebitReconciliation,
        *,
        crash_at: CrashPoint | None = None,
    ) -> CreditLedgerSnapshot:
        """Durably retain complete, missing, or discrepant official debit outcome."""

        if not isinstance(reconciliation, DebitReconciliation):
            raise TypeError("reconciliation must be one DebitReconciliation")
        if crash_at not in (None, "after-wal-fsync", "after-state-replace"):
            raise ValueError("unknown credit ledger crash point")

        def mutate(state: dict[str, Any]) -> CreditLedgerSnapshot:
            self._validate_scope(state)
            if reconciliation.ledger_id != self.scope.ledger_id:
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-DEBIT-LEDGER-MISMATCH",
                    "debit reconciliation ledger identity is mismatched",
                )
            if reconciliation.receipt_id != self.scope.receipt_id:
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-DEBIT-RECEIPT-MISMATCH",
                    "debit reconciliation receipt identity is mismatched",
                )
            if reconciliation.account_fingerprint != self.scope.account_fingerprint:
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-DEBIT-ACCOUNT-MISMATCH",
                    "debit reconciliation account fingerprint is mismatched",
                )
            if reconciliation.canonical_unit != self.scope.canonical_unit:
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-DEBIT-UNIT-MISMATCH",
                    "debit reconciliation canonical unit is mismatched",
                )

            record = self._reserved_request(state, reconciliation.request_id)
            if reconciliation.reservation_id != record.get("reservation_id"):
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-DEBIT-RESERVATION-MISMATCH",
                    "debit reconciliation reservation identity is mismatched",
                )
            maximum = _checked_amount(
                record.get("maximum_debit"), "maximum debit", allow_zero=False
            )
            if reconciliation.maximum_reserved_debit != maximum:
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-DEBIT-MAXIMUM-MISMATCH",
                    "debit reconciliation maximum does not match reservation",
                )
            events = _accounting_events(record)
            if not any(item.get("status") == "call-observed" for item in events):
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-DEBIT-BEFORE-CALL",
                    "debit outcome requires one prior call observation",
                )
            terminal = [
                item
                for item in events
                if item.get("status") in {"complete", "missing", "discrepancy"}
            ]
            if terminal:
                if (
                    terminal[0].get("reconciliation_id")
                    == reconciliation.reconciliation_id
                ):
                    return _snapshot(state)
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-DEBIT-DUPLICATE",
                    "reserved request already has one retained debit outcome",
                )

            before = _required_string(state, "state_id")
            body = {
                "actual_debit": reconciliation.actual_debit,
                "code": reconciliation.code,
                "evidence_id": reconciliation.evidence_id,
                "observed_at": reconciliation.observed_at,
                "reconciliation_id": reconciliation.reconciliation_id,
                "request_id": reconciliation.request_id,
                "reservation_id": reconciliation.reservation_id,
                "sequence": len(events) + 1,
                "source_evidence_id": reconciliation.source_evidence_id,
                "status": reconciliation.status,
            }
            event = {
                **body,
                "before_state_id": before,
                "event_id": make_identity("credit-debit-outcome", body),
            }
            events.append(event)
            if reconciliation.permanent_blocked:
                state["permanent_blocked"] = True
                state["permanent_block_reason"] = (
                    "missing-debit"
                    if reconciliation.status == "missing"
                    else "debit-discrepancy"
                )
                state["blocking_request_id"] = reconciliation.request_id
            state["state_id"] = _state_identity(state)
            event["after_state_id"] = state["state_id"]
            self._commit(before_state_id=before, proposed=state, crash_at=crash_at)
            return _snapshot(state)

        return self._access(mutate)

    def record_terminal_outcome(
        self, request_id: str, outcome: str
    ) -> CreditLedgerSnapshot:
        """Retain terminal provenance without changing consumed capacity."""

        if outcome not in {
            "cancelled",
            "timed-out",
            "provider-failed",
            "actual-debit-lower",
            "completed",
            "interrupted",
        }:
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-OUTCOME-INVALID", "terminal outcome is invalid"
            )

        def mutate(state: dict[str, Any]) -> CreditLedgerSnapshot:
            records = _required_list(state, "reservations")
            matching = [
                item for item in records if item.get("request_id") == request_id
            ]
            if len(matching) != 1:
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-REQUEST-UNKNOWN",
                    "terminal outcome requires one exact reserved request",
                )
            outcomes = matching[0].get("terminal_outcomes")
            if not isinstance(outcomes, list):
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-STATE-INVALID", "ledger outcome history is invalid"
                )
            if outcome not in outcomes:
                outcomes.append(outcome)
                before = _required_string(state, "state_id")
                state["state_id"] = _state_identity(state)
                self._commit(before_state_id=before, proposed=state, crash_at=None)
            return _snapshot(state)

        return self._access(mutate)

    def _reserved_request(
        self, state: Mapping[str, object], request_id: str
    ) -> dict[str, Any]:
        records = _required_list(state, "reservations")
        matching = [item for item in records if item.get("request_id") == request_id]
        if len(matching) != 1:
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-REQUEST-UNKNOWN",
                "accounting outcome requires one exact reserved request",
            )
        return matching[0]

    def _validate_allowance_bindings(self, value: Mapping[str, object]) -> None:
        expected = {
            "account_fingerprint": self.scope.account_fingerprint,
            "authorization_version_id": self.scope.authorization_version_id,
            "canonical_unit": self.scope.canonical_unit,
            "ledger_id": self.scope.ledger_id,
            "matrix_id": self.scope.matrix_id,
            "policy_id": self.scope.policy_id,
            "receipt_id": self.scope.receipt_id,
            "revision_id": self.scope.revision_id,
            "signer_id": self.scope.signer_id,
            "study_id": self.scope.study_id,
        }
        for field, exact in expected.items():
            if value.get(field) != exact:
                raise CreditLedgerDenied(
                    "CREDIT-RESERVATION-ALLOWANCE-MISMATCH",
                    f"allowance {field} does not match ledger scope",
                )

    def _validate_scope(self, state: Mapping[str, object]) -> None:
        if state.get("scope") != self.scope.to_dict():
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-SCOPE-MISMATCH",
                "ledger scope does not match the immutable configured scope",
            )
        if state.get("ledger_id") != self.scope.ledger_id:
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-IDENTITY-MISMATCH", "ledger identity is mismatched"
            )
        if state.get("state_id") != _state_identity(state):
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-CHAIN-INVALID", "ledger state identity is invalid"
            )
        reserved = _checked_amount(
            state.get("reserved_total"), "reserved total", allow_zero=True
        )
        records = _required_list(state, "reservations")
        if reserved != sum(
            _checked_amount(
                item.get("maximum_debit"), "maximum debit", allow_zero=False
            )
            for item in records
        ):
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-ARITHMETIC-INVALID", "ledger reserved total is invalid"
            )
        if reserved > self.scope.aggregate_ceiling:
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-CEILING-INVALID", "ledger exceeds aggregate ceiling"
            )
        blocking_request = state.get("blocking_request_id")
        block_reason = state.get("permanent_block_reason")
        if state.get("permanent_blocked") is True:
            if not isinstance(blocking_request, str) or block_reason not in {
                "missing-debit",
                "debit-discrepancy",
            }:
                raise CreditLedgerDenied(
                    "CREDIT-LEDGER-BLOCK-INVALID",
                    "permanent accounting block is incomplete",
                )
        elif blocking_request is not None or block_reason is not None:
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-BLOCK-INVALID",
                "unblocked ledger cannot retain a blocking request or reason",
            )

    def _access(self, operation: Callable[[dict[str, Any]], _T]) -> _T:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._thread_lock, self.lock_path.open("a+b") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                self._recover()
                if not self.path.exists():
                    _write_json_atomic(self.path, _initial_state(self.scope))
                state = _load_json(self.path)
                self._validate_scope(state)
                return operation(state)
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def _recover(self) -> None:
        if not self.wal_path.exists():
            return
        wal = _load_json(self.wal_path)
        before = _required_string(wal, "before_state_id")
        proposed = _required_mapping(wal, "proposed")
        proposed_state_id = _required_string(proposed, "state_id")
        if not self.path.exists():
            self.wal_path.unlink()
            _fsync_directory(self.path.parent)
            return
        current = _load_json(self.path)
        current_id = _required_string(current, "state_id")
        if current_id not in {before, proposed_state_id}:
            raise CreditLedgerDenied(
                "CREDIT-LEDGER-RECOVERY-AMBIGUOUS",
                "write-ahead recovery found an ambiguous ledger state",
            )
        # The state-file atomic replacement is the commit point. If it did not
        # happen, the uncommitted WAL is discarded. If it did, capacity remains.
        self.wal_path.unlink()
        _fsync_directory(self.path.parent)

    def _commit(
        self,
        *,
        before_state_id: str,
        proposed: Mapping[str, object],
        crash_at: CrashPoint | None,
    ) -> None:
        wal = {"before_state_id": before_state_id, "proposed": proposed}
        _write_json_file(self.wal_path, wal)
        _fsync_directory(self.path.parent)
        if crash_at == "after-wal-fsync":
            raise SimulatedCreditLedgerCrash("crash after write-ahead fsync")
        _write_json_atomic(self.path, proposed)
        if crash_at == "after-state-replace":
            raise SimulatedCreditLedgerCrash("crash after committed state replacement")
        self.wal_path.unlink()
        _fsync_directory(self.path.parent)


def _initial_state(scope: CreditLedgerScope) -> dict[str, Any]:
    state: dict[str, Any] = {
        "schema_version": "1.0.0",
        "ledger_id": scope.ledger_id,
        "blocking_request_id": None,
        "permanent_blocked": False,
        "permanent_block_reason": None,
        "reservations": [],
        "reserved_total": 0,
        "scope": scope.to_dict(),
    }
    state["state_id"] = _state_identity(state)
    return state


def _state_identity(state: Mapping[str, object]) -> str:
    value = {key: item for key, item in state.items() if key != "state_id"}
    reservations = value.get("reservations")
    if isinstance(reservations, list):
        normalized_records: list[object] = []
        for record in reservations:
            if not isinstance(record, Mapping):
                normalized_records.append(record)
                continue
            normalized = {
                key: item for key, item in record.items() if key != "after_state_id"
            }
            events = normalized.get("accounting_events")
            if isinstance(events, list):
                normalized["accounting_events"] = [
                    {
                        key: item
                        for key, item in event.items()
                        if key != "after_state_id"
                    }
                    if isinstance(event, Mapping)
                    else event
                    for event in events
                ]
            normalized_records.append(normalized)
        value["reservations"] = normalized_records
    return make_credit_identity("credit-ledger-state", value)


def _semantic_state_identity(state: Mapping[str, object]) -> str:
    records = _required_list(state, "reservations")
    normalized = sorted(
        (
            {
                "allowance_id": item["allowance_id"],
                "attempt_id": item["attempt_id"],
                "cell_id": item["cell_id"],
                "maximum_debit": item["maximum_debit"],
                "request_id": item["request_id"],
                "accounting_events": sorted(
                    (
                        {
                            key: value
                            for key, value in event.items()
                            if key not in {"before_state_id", "after_state_id"}
                        }
                        for event in item.get("accounting_events", [])
                    ),
                    key=lambda event: int(event["sequence"]),
                ),
                "terminal_outcomes": sorted(item.get("terminal_outcomes", [])),
            }
            for item in records
        ),
        key=lambda item: str(item["request_id"]),
    )
    return make_credit_identity(
        "credit-ledger-state",
        {
            "ledger_id": state["ledger_id"],
            "blocking_request_id": state.get("blocking_request_id"),
            "permanent_blocked": state["permanent_blocked"],
            "permanent_block_reason": state.get("permanent_block_reason"),
            "reservations": normalized,
            "reserved_total": state["reserved_total"],
            "schema_version": "1.0.0",
            "scope": state["scope"],
        },
    )


def _snapshot(state: Mapping[str, object]) -> CreditLedgerSnapshot:
    scope = _required_mapping(state, "scope")
    records = _required_list(state, "reservations")
    ceiling = _checked_amount(
        scope.get("aggregate_ceiling"), "ceiling", allow_zero=True
    )
    reserved = _checked_amount(state.get("reserved_total"), "reserved", allow_zero=True)
    raw_block_reason = state.get("permanent_block_reason")
    block_reason = raw_block_reason if isinstance(raw_block_reason, str) else None
    raw_blocking_request = state.get("blocking_request_id")
    blocking_request = (
        raw_blocking_request if isinstance(raw_blocking_request, str) else None
    )
    return CreditLedgerSnapshot(
        ledger_id=_required_string(state, "ledger_id"),
        receipt_id=_required_string(scope, "receipt_id"),
        state_id=_required_string(state, "state_id"),
        semantic_state_id=_semantic_state_identity(state),
        reserved_total=reserved,
        remaining=ceiling - reserved,
        request_ids=tuple(_required_string(item, "request_id") for item in records),
        cell_ids=tuple(_required_string(item, "cell_id") for item in records),
        reservation_ids=tuple(
            _required_string(item, "reservation_id") for item in records
        ),
        permanent_blocked=state.get("permanent_blocked") is True,
        permanent_block_reason=block_reason,
        blocking_request_id=blocking_request,
        accounting_statuses=tuple(
            str(event.get("status"))
            for item in records
            for event in item.get("accounting_events", [])
            if isinstance(event, Mapping)
        ),
    )


def _accounting_events(record: dict[str, Any]) -> list[dict[str, Any]]:
    events = record.get("accounting_events")
    if not isinstance(events, list) or any(
        not isinstance(event, Mapping) for event in events
    ):
        raise CreditLedgerDenied(
            "CREDIT-LEDGER-STATE-INVALID", "ledger accounting event history is invalid"
        )
    return events  # type: ignore[return-value]


def _checked_amount(value: object, field: str, *, allow_zero: bool) -> int:
    minimum = 0 if allow_zero else 1
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < minimum
        or value > _MAX_INTEGER
    ):
        raise CreditLedgerDenied(
            "CREDIT-LEDGER-AMOUNT-INVALID", f"{field} must be an exact bounded integer"
        )
    return value


def _required_string(value: Mapping[str, object], field: str) -> str:
    item = value.get(field)
    if not isinstance(item, str) or not item:
        raise CreditLedgerDenied(
            "CREDIT-LEDGER-STATE-INVALID", f"ledger {field} is invalid"
        )
    return item


def _required_mapping(value: Mapping[str, object], field: str) -> dict[str, Any]:
    item = value.get(field)
    if not isinstance(item, Mapping):
        raise CreditLedgerDenied(
            "CREDIT-LEDGER-STATE-INVALID", f"ledger {field} is invalid"
        )
    return dict(item)


def _required_list(value: Mapping[str, object], field: str) -> list[dict[str, Any]]:
    item = value.get(field)
    if not isinstance(item, list) or any(
        not isinstance(entry, Mapping) for entry in item
    ):
        raise CreditLedgerDenied(
            "CREDIT-LEDGER-STATE-INVALID", f"ledger {field} is invalid"
        )
    return [entry if isinstance(entry, dict) else dict(entry) for entry in item]


def _load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CreditLedgerDenied(
            "CREDIT-LEDGER-STORAGE-INVALID", "credit ledger storage is invalid"
        ) from exc
    if not isinstance(value, dict):
        raise CreditLedgerDenied(
            "CREDIT-LEDGER-STORAGE-INVALID", "credit ledger storage is invalid"
        )
    return value


def _write_json_file(path: Path, value: Mapping[str, object]) -> None:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n"
    with path.open("w", encoding="utf-8") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())


def _write_json_atomic(path: Path, value: Mapping[str, object]) -> None:
    temporary = path.with_name(
        f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    )
    try:
        _write_json_file(temporary, value)
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


__all__ = [
    "AtomicCreditLedger",
    "CreditLedgerDenied",
    "CreditLedgerScope",
    "CreditLedgerSnapshot",
    "ReservationDecision",
    "SimulatedCreditLedgerCrash",
]
