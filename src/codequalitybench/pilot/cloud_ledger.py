"""Deterministic offline accounting for one proposed cloud-runner study.

The ledger is a local JSON contract guarded by both a process-local lock and a
POSIX advisory lock. It performs no live attempt reservation, cloud action, or
provider access. Reservations are monotonic and consume the sole attempt even
when the cell later stops or fails.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import re
import stat
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from typing import Any, TypeVar, cast

from codequalitybench.identity import IDENTITY_RE, content_digest
from codequalitybench.pilot.cloud_contracts import AggregateBudgetLedgerBinding

_INTEGER_FIELDS = (
    "requests",
    "input_tokens",
    "output_tokens",
    "wall_time_seconds",
    "attempts",
)
_DECIMAL_FIELDS = (
    "model_cost_equivalent_usd",
    "infrastructure_cost_usd",
)
_USAGE_FIELDS = _INTEGER_FIELDS + _DECIMAL_FIELDS
_STATE_KEYS = {
    "schema_version",
    "ledger_binding_id",
    "study_id",
    "reserved",
    "committed",
    "active_cells",
    "stop_reasons",
    "terminal_artifacts",
}

_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}
_T = TypeVar("_T")


class CloudLedgerDenied(ValueError):
    """Raised when a ledger operation would violate an exact bound or state."""


@dataclass(frozen=True, slots=True)
class CloudUsage:
    """All independently bounded cloud-runner accounting dimensions."""

    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    wall_time_seconds: int = 0
    attempts: int = 0
    model_cost_equivalent_usd: Decimal = Decimal(0)
    infrastructure_cost_usd: Decimal = Decimal(0)

    def __post_init__(self) -> None:
        for field in _INTEGER_FIELDS:
            value = getattr(self, field)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise CloudLedgerDenied(f"{field} must be a non-negative integer")
        for field in _DECIMAL_FIELDS:
            raw = getattr(self, field)
            try:
                value = raw if isinstance(raw, Decimal) else Decimal(str(raw))
            except (InvalidOperation, ValueError) as exc:
                raise CloudLedgerDenied(
                    f"{field} must be a finite non-negative decimal"
                ) from exc
            if not value.is_finite() or value < 0:
                raise CloudLedgerDenied(
                    f"{field} must be a finite non-negative decimal"
                )
            object.__setattr__(self, field, value)

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> CloudUsage:
        if not isinstance(value, Mapping) or set(value) != set(_USAGE_FIELDS):
            raise CloudLedgerDenied("cloud usage is malformed")
        return cls(
            requests=value["requests"],  # type: ignore[arg-type]
            input_tokens=value["input_tokens"],  # type: ignore[arg-type]
            output_tokens=value["output_tokens"],  # type: ignore[arg-type]
            wall_time_seconds=value["wall_time_seconds"],  # type: ignore[arg-type]
            attempts=value["attempts"],  # type: ignore[arg-type]
            model_cost_equivalent_usd=value[  # type: ignore[arg-type]
                "model_cost_equivalent_usd"
            ],
            infrastructure_cost_usd=value[  # type: ignore[arg-type]
                "infrastructure_cost_usd"
            ],
        )

    def to_dict(self) -> dict[str, int | str]:
        return {
            "requests": self.requests,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "wall_time_seconds": self.wall_time_seconds,
            "attempts": self.attempts,
            "model_cost_equivalent_usd": str(self.model_cost_equivalent_usd),
            "infrastructure_cost_usd": str(self.infrastructure_cost_usd),
        }

    def __add__(self, other: CloudUsage) -> CloudUsage:
        return CloudUsage(
            **{
                field: getattr(self, field) + getattr(other, field)
                for field in _USAGE_FIELDS
            }
        )


@dataclass(frozen=True, slots=True)
class CloudLedgerSnapshot:
    ledger_binding_id: str
    study_id: str
    attempted_cells: tuple[str, ...]
    active_cells: tuple[str, ...]
    reserved_usage: CloudUsage
    committed_usage: CloudUsage
    total_usage: CloudUsage
    stop_reasons: Mapping[str, str]
    terminal_artifacts: Mapping[str, str]


class AtomicCloudLedger:
    """One authoritative local ledger bound to one immutable policy contract."""

    def __init__(self, path: Path, binding: AggregateBudgetLedgerBinding) -> None:
        self.path = path
        self.binding = binding
        value = binding.to_dict()
        self._study_id = _required_string(value, "study_id")
        self._per_cell_limits = CloudUsage.from_dict(
            _required_mapping(value, "per_cell_limits")
        )
        self._study_limits = CloudUsage.from_dict(
            _required_mapping(value, "study_limits")
        )
        with _PATH_LOCKS_GUARD:
            self._thread_lock = _PATH_LOCKS.setdefault(
                str(path.resolve()), threading.Lock()
            )

    def reserve(self, cell_id: str, usage: CloudUsage) -> CloudLedgerSnapshot:
        """Atomically consume the one attempt and reserve every usage dimension."""

        def mutate(state: dict[str, Any]) -> None:
            attempted = set(state["reserved"]) | set(state["committed"])
            if cell_id in attempted or cell_id in state["terminal_artifacts"]:
                raise CloudLedgerDenied(
                    "each cell permits one irreversible attempt with no retry or replacement"
                )
            if usage.attempts != 1:
                raise CloudLedgerDenied("attempts must be exactly one")
            self._assert_within(usage, self._per_cell_limits, "per-cell")
            if len(state["active_cells"]) >= self.binding.max_concurrency:
                raise CloudLedgerDenied("max_concurrency would be exceeded")
            total = _sum_usage(state["reserved"], state["committed"])
            self._assert_within(total + usage, self._study_limits, "study")
            state["reserved"][cell_id] = usage.to_dict()
            state["active_cells"].append(cell_id)
            state["active_cells"].sort()

        return self._mutate(mutate)

    def commit(self, cell_id: str, usage: CloudUsage) -> CloudLedgerSnapshot:
        """Commit an exact reservation without refunding or cross-dimension offsets."""

        def mutate(state: dict[str, Any]) -> None:
            reserved = state["reserved"].get(cell_id)
            if reserved is None:
                raise CloudLedgerDenied("cell has no active reservation to commit")
            if CloudUsage.from_dict(reserved) != usage:
                raise CloudLedgerDenied(
                    "committed usage must equal the exact monotonic reservation"
                )
            state["committed"][cell_id] = state["reserved"].pop(cell_id)
            state["active_cells"].remove(cell_id)

        return self._mutate(mutate)

    def stop(self, cell_id: str, stop_reason: str) -> CloudLedgerSnapshot:
        """Stop an attempted cell while preserving its full reserved accounting."""

        if not isinstance(stop_reason, str) or not stop_reason.strip():
            raise CloudLedgerDenied("stop_reason must be a non-empty sanitized value")

        def mutate(state: dict[str, Any]) -> None:
            if cell_id in state["stop_reasons"]:
                raise CloudLedgerDenied(
                    "cell is already stopped and cannot be reopened"
                )
            if cell_id in state["reserved"]:
                state["committed"][cell_id] = state["reserved"].pop(cell_id)
                state["active_cells"].remove(cell_id)
            elif cell_id not in state["committed"]:
                raise CloudLedgerDenied(
                    "cannot stop a cell without an attempted reservation"
                )
            state["stop_reasons"][cell_id] = stop_reason

        return self._mutate(mutate)

    def terminalize(
        self, cell_id: str, artifact_id: str, stop_reason: str
    ) -> CloudLedgerSnapshot:
        """Bind the irreversible attempt to exactly one retained artifact identity."""

        def mutate(state: dict[str, Any]) -> None:
            if cell_id in state["terminal_artifacts"]:
                raise CloudLedgerDenied("cell already has a terminal artifact")
            if state["stop_reasons"].get(cell_id) != stop_reason:
                raise CloudLedgerDenied(
                    "artifact stop reason does not reconcile with ledger"
                )
            if cell_id not in state["committed"] or cell_id in state["active_cells"]:
                raise CloudLedgerDenied("cell must be stopped before terminalization")
            state["terminal_artifacts"][cell_id] = artifact_id

        return self._mutate(mutate)

    def snapshot(self) -> CloudLedgerSnapshot:
        return self._read(lambda state: self._snapshot(state))

    def _assert_within(
        self, observed: CloudUsage, limit: CloudUsage, scope: str
    ) -> None:
        for field in _USAGE_FIELDS:
            if getattr(observed, field) > getattr(limit, field):
                raise CloudLedgerDenied(f"{scope} {field} limit would be exceeded")

    def _initial_state(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0.0",
            "ledger_binding_id": self.binding.identity,
            "study_id": self._study_id,
            "reserved": {},
            "committed": {},
            "active_cells": [],
            "stop_reasons": {},
            "terminal_artifacts": {},
        }

    def _mutate(
        self, callback: Callable[[dict[str, Any]], None]
    ) -> CloudLedgerSnapshot:
        def operation(state: dict[str, Any]) -> CloudLedgerSnapshot:
            callback(state)
            return self._snapshot(state)

        return self._access(operation, write=True)

    def _read(self, callback: Callable[[dict[str, Any]], _T]) -> _T:
        return self._access(callback, write=False)

    def _access(self, callback: Callable[[dict[str, Any]], _T], *, write: bool) -> _T:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self._thread_lock:
            try:
                descriptor = os.open(
                    self.path,
                    os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                    0o600,
                )
            except OSError as exc:
                raise CloudLedgerDenied("cloud ledger cannot be opened safely") from exc
            try:
                with os.fdopen(descriptor, "r+b", closefd=True) as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        raise CloudLedgerDenied("cloud ledger must be a regular file")
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                    raw = handle.read()
                    if raw:
                        state = self._decode_state(raw)
                    else:
                        state = self._initial_state()
                    result = callback(state)
                    if write or not raw:
                        encoded = _canonical_state_bytes(state)
                        handle.seek(0)
                        handle.write(encoded)
                        handle.truncate()
                        handle.flush()
                        os.fsync(handle.fileno())
                    return result
            except OSError as exc:
                raise CloudLedgerDenied("cloud ledger operation failed closed") from exc

    def _decode_state(self, raw: bytes) -> dict[str, Any]:
        try:
            state = json.loads(raw)
            self._validate_state(state)
        except (UnicodeDecodeError, json.JSONDecodeError, CloudLedgerDenied) as exc:
            raise CloudLedgerDenied("cloud ledger is malformed or mismatched") from exc
        return state

    def _validate_state(self, state: object) -> None:
        if not isinstance(state, dict) or set(state) != _STATE_KEYS:
            raise CloudLedgerDenied("invalid ledger shape")
        if (
            state["schema_version"] != "1.0.0"
            or state["ledger_binding_id"] != self.binding.identity
            or state["study_id"] != self._study_id
        ):
            raise CloudLedgerDenied("ledger binding mismatch")
        for field in ("reserved", "committed", "stop_reasons", "terminal_artifacts"):
            if not isinstance(state[field], dict):
                raise CloudLedgerDenied(f"invalid {field}")
        if not isinstance(state["active_cells"], list) or not all(
            isinstance(cell, str) for cell in state["active_cells"]
        ):
            raise CloudLedgerDenied("invalid active_cells")
        if len(state["active_cells"]) != len(set(state["active_cells"])):
            raise CloudLedgerDenied("duplicate active cell")
        reserved = state["reserved"]
        committed = state["committed"]
        if set(reserved) & set(committed):
            raise CloudLedgerDenied("cell appears in multiple accounting states")
        if set(state["active_cells"]) != set(reserved):
            raise CloudLedgerDenied("reserved and active cells must match exactly")
        for cell_id, usage in (*reserved.items(), *committed.items()):
            if IDENTITY_RE.fullmatch(cell_id) is None:
                raise CloudLedgerDenied("stored cell identity is malformed")
            parsed = CloudUsage.from_dict(usage)
            if parsed.attempts != 1:
                raise CloudLedgerDenied("stored cell must consume exactly one attempt")
            self._assert_within(parsed, self._per_cell_limits, "per-cell")
        if not all(
            isinstance(key, str) and isinstance(value, str)
            for mapping_name in ("stop_reasons", "terminal_artifacts")
            for key, value in state[mapping_name].items()
        ):
            raise CloudLedgerDenied("terminal mappings are malformed")
        if not set(state["stop_reasons"]) <= set(committed):
            raise CloudLedgerDenied("stop reason lacks committed stopped cell")
        if not set(state["terminal_artifacts"]) <= set(state["stop_reasons"]):
            raise CloudLedgerDenied("terminal artifact lacks stop reason")
        total = _sum_usage(reserved, committed)
        self._assert_within(total, self._study_limits, "study")
        if len(state["active_cells"]) > self.binding.max_concurrency:
            raise CloudLedgerDenied("stored concurrency exceeds binding")

    def _snapshot(self, state: dict[str, Any]) -> CloudLedgerSnapshot:
        reserved = _sum_usage(state["reserved"])
        committed = _sum_usage(state["committed"])
        return CloudLedgerSnapshot(
            ledger_binding_id=self.binding.identity,
            study_id=self._study_id,
            attempted_cells=tuple(
                sorted(set(state["reserved"]) | set(state["committed"]))
            ),
            active_cells=tuple(sorted(state["active_cells"])),
            reserved_usage=reserved,
            committed_usage=committed,
            total_usage=reserved + committed,
            stop_reasons=MappingProxyType(dict(state["stop_reasons"])),
            terminal_artifacts=MappingProxyType(dict(state["terminal_artifacts"])),
        )


def _required_mapping(value: Mapping[str, Any], field: str) -> Mapping[str, object]:
    result = value.get(field)
    if not isinstance(result, Mapping):
        raise CloudLedgerDenied(f"ledger binding {field} is malformed")
    return result


def _required_string(value: Mapping[str, Any], field: str) -> str:
    result = value.get(field)
    if not isinstance(result, str) or not result:
        raise CloudLedgerDenied(f"ledger binding {field} is malformed")
    return result


def _sum_usage(*mappings: Mapping[str, object]) -> CloudUsage:
    total = CloudUsage()
    for mapping in mappings:
        for raw in mapping.values():
            if not isinstance(raw, Mapping):
                raise CloudLedgerDenied("stored cloud usage is malformed")
            total = total + CloudUsage.from_dict(raw)
    return total


def _canonical_state_bytes(state: Mapping[str, object]) -> bytes:
    return (
        json.dumps(state, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        + "\n"
    ).encode()


_EC2_LIMIT_FIELDS = (
    "requests",
    "provider_accounted_tokens",
    "output_plus_reasoning_tokens",
    "output_tokens_per_request",
    "elapsed_seconds",
    "model_cost_equivalent_minor_units",
    "steps",
    "attempts",
)


class EC2BudgetDenied(ValueError):
    """Fail-closed denial for the prospective EC2 smoke budget."""


def _ec2_mapping(value: object, fields: set[str], name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise EC2BudgetDenied(f"{name} must contain exact closed fields")
    return value


def _ec2_int(value: object, field: str, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise EC2BudgetDenied(f"{field} must be an exact integer")
    if value < (1 if positive else 0):
        raise EC2BudgetDenied(
            f"{field} must be {'positive' if positive else 'non-negative'}"
        )
    return value


def _ec2_id(value: object, field: str) -> str:
    if not isinstance(value, str) or IDENTITY_RE.fullmatch(value) is None:
        raise EC2BudgetDenied(f"{field} must be an exact immutable identity")
    return value


@dataclass(frozen=True, slots=True)
class SharedCreditPolicy:
    account_fingerprint: str
    receipt_id: str
    effective_ceiling_id: str
    reservation_ledger_id: str
    reservation_state_id: str
    signer_id: str
    canonical_unit: str
    allocation: int
    effective_ceiling: int

    @classmethod
    def from_dict(cls, value: object) -> SharedCreditPolicy:
        fields = {
            "account_fingerprint",
            "receipt_id",
            "effective_ceiling_id",
            "reservation_ledger_id",
            "reservation_state_id",
            "signer_id",
            "canonical_unit",
            "allocation",
            "effective_ceiling",
            "receipt_validated",
            "fresh",
            "official_measurement",
            "account_specific",
            "signature_verified",
            "revocation_checked",
            "replay_protected",
            "secret_free",
        }
        item = _ec2_mapping(value, fields, "shared credit")
        required_true = fields - {
            "account_fingerprint",
            "receipt_id",
            "effective_ceiling_id",
            "reservation_ledger_id",
            "reservation_state_id",
            "signer_id",
            "canonical_unit",
            "allocation",
            "effective_ceiling",
        }
        if any(item[field] is not True for field in required_true):
            raise EC2BudgetDenied(
                "shared credit receipt is not exact, fresh, signed, official, account-specific, unreplayed, unrevoked, and secret-free"
            )
        account = item["account_fingerprint"]
        if not isinstance(account, str) or not account.strip():
            raise EC2BudgetDenied("shared credit account fingerprint is required")
        if item["canonical_unit"] != "provider-credit-unit":
            raise EC2BudgetDenied("shared credit unit conversion is prohibited")
        allocation = _ec2_int(
            item["allocation"], "shared credit allocation", positive=True
        )
        ceiling = _ec2_int(
            item["effective_ceiling"], "shared credit effective ceiling", positive=True
        )
        if allocation % 5 or ceiling != allocation // 5:
            raise EC2BudgetDenied(
                "shared credit ceiling must be the exact unrounded one-fifth allocation"
            )
        return cls(
            account,
            _ec2_id(item["receipt_id"], "credit receipt"),
            _ec2_id(item["effective_ceiling_id"], "credit effective ceiling"),
            _ec2_id(item["reservation_ledger_id"], "credit reservation ledger"),
            _ec2_id(item["reservation_state_id"], "credit reservation state"),
            _ec2_id(item["signer_id"], "credit signer"),
            "provider-credit-unit",
            allocation,
            ceiling,
        )


@dataclass(frozen=True, slots=True)
class InfrastructureBudgetPolicy:
    ledger_id: str
    accounting_source_id: str
    unit: str
    ceiling: int

    @classmethod
    def from_dict(cls, value: object) -> InfrastructureBudgetPolicy:
        fields = {
            "ledger_id",
            "accounting_source_id",
            "unit",
            "ceiling",
            "positive_finite",
            "irreversible",
            "separate_accounting_source",
            "cross_subsidy_allowed",
            "conversion_allowed",
            "refund_reentry_allowed",
        }
        item = _ec2_mapping(value, fields, "infrastructure budget")
        if item["unit"] != "usd-micros":
            raise EC2BudgetDenied("infrastructure budget unit conversion is prohibited")
        if any(
            item[field] is not True
            for field in (
                "positive_finite",
                "irreversible",
                "separate_accounting_source",
            )
        ):
            raise EC2BudgetDenied(
                "infrastructure accounting must be positive, finite, irreversible, and separate"
            )
        if any(
            item[field] is not False
            for field in (
                "cross_subsidy_allowed",
                "conversion_allowed",
                "refund_reentry_allowed",
            )
        ):
            raise EC2BudgetDenied(
                "infrastructure accounting prohibits conversion, refunds, and cross-subsidy"
            )
        return cls(
            _ec2_id(item["ledger_id"], "infrastructure ledger"),
            _ec2_id(item["accounting_source_id"], "infrastructure accounting source"),
            "usd-micros",
            _ec2_int(item["ceiling"], "infrastructure ceiling", positive=True),
        )


@dataclass(frozen=True, slots=True)
class EC2BudgetPolicy:
    source_limits: Mapping[str, int]
    effective_limits: Mapping[str, int]
    shared_credit: SharedCreditPolicy
    infrastructure: InfrastructureBudgetPolicy
    max_concurrency: int
    attempts_per_cell: int
    fallback_allowed: bool
    identity: str

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> EC2BudgetPolicy:
        fields = {
            "schema_version",
            "source_limits",
            "effective_limits",
            "shared_credit",
            "infrastructure",
            "max_concurrency",
            "attempts_per_cell",
            "fallback_allowed",
        }
        if (
            not isinstance(value, Mapping)
            or set(value) != fields
            or value.get("schema_version") != "1.0.0"
        ):
            raise EC2BudgetDenied(
                "EC2 budget policy must contain exact closed fields and version"
            )
        source_raw = _ec2_mapping(
            value["source_limits"], set(_EC2_LIMIT_FIELDS), "source limits"
        )
        effective_raw = _ec2_mapping(
            value["effective_limits"], set(_EC2_LIMIT_FIELDS), "effective limits"
        )
        source = {
            field: _ec2_int(source_raw[field], f"source {field}", positive=True)
            for field in _EC2_LIMIT_FIELDS
        }
        effective = {
            field: _ec2_int(effective_raw[field], f"effective {field}", positive=True)
            for field in _EC2_LIMIT_FIELDS
        }
        for field in _EC2_LIMIT_FIELDS:
            if effective[field] > source[field]:
                raise EC2BudgetDenied(f"effective {field} increases its source limit")
        concurrency = _ec2_int(
            value["max_concurrency"], "max_concurrency", positive=True
        )
        attempts = _ec2_int(
            value["attempts_per_cell"], "attempts_per_cell", positive=True
        )
        if concurrency != 1 or attempts != 1 or value["fallback_allowed"] is not False:
            raise EC2BudgetDenied(
                "EC2 budget permits one attempt, concurrency one, and no fallback only"
            )
        plain = json.loads(json.dumps(value, sort_keys=True))
        return cls(
            MappingProxyType(source),
            MappingProxyType(effective),
            SharedCreditPolicy.from_dict(value["shared_credit"]),
            InfrastructureBudgetPolicy.from_dict(value["infrastructure"]),
            concurrency,
            attempts,
            False,
            content_digest(plain),
        )


@dataclass(frozen=True, slots=True)
class EC2BudgetRequest:
    requests: int
    provider_accounted_tokens: int
    output_plus_reasoning_tokens: int
    output_tokens_per_request: int
    elapsed_seconds: int
    model_cost_equivalent_minor_units: int
    steps: int
    attempts: int
    model_debit: int
    infrastructure_cost: int

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> EC2BudgetRequest:
        fields = set(_EC2_LIMIT_FIELDS) | {"model_debit", "infrastructure_cost"}
        item = _ec2_mapping(value, fields, "EC2 budget request")
        return cls(**{field: _ec2_int(item[field], field) for field in fields})

    def to_dict(self) -> dict[str, int]:
        return {
            field: getattr(self, field)
            for field in (*_EC2_LIMIT_FIELDS, "model_debit", "infrastructure_cost")
        }


@dataclass(frozen=True, slots=True)
class SharedCreditReservation:
    receipt_id: str
    effective_ceiling_id: str
    ledger_id: str
    before_state_id: str
    after_state_id: str
    reservation_id: str
    canonical_unit: str
    maximum_debit: int
    call_eligible: bool
    irreversible: bool

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> SharedCreditReservation:
        fields = {
            "receipt_id",
            "effective_ceiling_id",
            "ledger_id",
            "before_state_id",
            "after_state_id",
            "reservation_id",
            "canonical_unit",
            "maximum_debit",
            "call_eligible",
            "irreversible",
        }
        item = _ec2_mapping(value, fields, "shared credit reservation")
        return cls(
            _ec2_id(item["receipt_id"], "reservation receipt"),
            _ec2_id(item["effective_ceiling_id"], "reservation ceiling"),
            _ec2_id(item["ledger_id"], "reservation ledger"),
            _ec2_id(item["before_state_id"], "reservation before state"),
            _ec2_id(item["after_state_id"], "reservation after state"),
            _ec2_id(item["reservation_id"], "shared credit reservation"),
            str(item["canonical_unit"]),
            _ec2_int(item["maximum_debit"], "shared credit maximum debit"),
            item["call_eligible"] is True,
            item["irreversible"] is True,
        )


@dataclass(frozen=True, slots=True)
class EC2BudgetSnapshot:
    policy_id: str
    attempted_cells: tuple[str, ...]
    active_cells: tuple[str, ...]
    infrastructure_reserved: int
    infrastructure_committed: int
    infrastructure_remaining: int
    shared_credit_reservation_ids: tuple[str, ...]
    stop_reasons: Mapping[str, str]


class AtomicEC2BudgetLedger:
    """EC2 accounting bound to an already durable shared credit reservation."""

    def __init__(self, path: Path, policy: EC2BudgetPolicy) -> None:
        self.path = Path(path)
        self.policy = policy
        self.lock_path = self.path.with_name(f"{self.path.name}.lock")
        with _PATH_LOCKS_GUARD:
            self._thread_lock = _PATH_LOCKS.setdefault(
                str(self.path.resolve()), threading.Lock()
            )
        self._access(lambda state: None)

    def reserve(
        self,
        cell_id: str,
        request: EC2BudgetRequest,
        reservation: SharedCreditReservation,
    ) -> EC2BudgetSnapshot:
        _ec2_id(cell_id, "cell")
        self._validate_request(request, reservation)

        def mutate(state: dict[str, Any]) -> None:
            attempted = set(state["reserved"]) | set(state["committed"])
            if cell_id in attempted or cell_id in state["stop_reasons"]:
                raise EC2BudgetDenied(
                    "each cell permits one irreversible attempt with no retry or replacement"
                )
            if len(state["active_cells"]) >= self.policy.max_concurrency:
                raise EC2BudgetDenied("max_concurrency one would be exceeded")
            if (
                request.infrastructure_cost
                > self.policy.infrastructure.ceiling - self._infrastructure_total(state)
            ):
                raise EC2BudgetDenied("infrastructure ceiling would be exceeded")
            state["reserved"][cell_id] = {
                "request": request.to_dict(),
                "reservation_id": reservation.reservation_id,
            }
            state["active_cells"] = sorted([*state["active_cells"], cell_id])

        return self._mutate(mutate)

    def commit(self, cell_id: str, request: EC2BudgetRequest) -> EC2BudgetSnapshot:
        def mutate(state: dict[str, Any]) -> None:
            reserved = state["reserved"].get(cell_id)
            if (
                not isinstance(reserved, Mapping)
                or reserved.get("request") != request.to_dict()
            ):
                raise EC2BudgetDenied("commit must equal the exact active reservation")
            state["committed"][cell_id] = state["reserved"].pop(cell_id)
            state["active_cells"].remove(cell_id)

        return self._mutate(mutate)

    def stop(self, cell_id: str, reason: str) -> EC2BudgetSnapshot:
        if not isinstance(reason, str) or not reason.strip():
            raise EC2BudgetDenied("stop reason is required")

        def mutate(state: dict[str, Any]) -> None:
            if cell_id in state["stop_reasons"]:
                raise EC2BudgetDenied("cell is already terminal")
            if cell_id in state["reserved"]:
                state["committed"][cell_id] = state["reserved"].pop(cell_id)
                state["active_cells"].remove(cell_id)
            elif cell_id not in state["committed"]:
                raise EC2BudgetDenied("cell has no attempted reservation")
            state["stop_reasons"][cell_id] = reason

        return self._mutate(mutate)

    def refund(self, cell_id: str) -> None:
        del cell_id
        raise EC2BudgetDenied("refund and refund-based re-entry are prohibited")

    def snapshot(self) -> EC2BudgetSnapshot:
        return self._access(self._snapshot)

    def _validate_request(
        self, request: EC2BudgetRequest, reservation: SharedCreditReservation
    ) -> None:
        for field in _EC2_LIMIT_FIELDS:
            if getattr(request, field) > self.policy.effective_limits[field]:
                raise EC2BudgetDenied(f"{field} limit would be exceeded")
        if request.attempts != 1:
            raise EC2BudgetDenied("attempts must be exactly one")
        credit = self.policy.shared_credit
        if (
            (
                reservation.receipt_id,
                reservation.effective_ceiling_id,
                reservation.ledger_id,
                reservation.before_state_id,
                reservation.canonical_unit,
            )
            != (
                credit.receipt_id,
                credit.effective_ceiling_id,
                credit.reservation_ledger_id,
                credit.reservation_state_id,
                credit.canonical_unit,
            )
            or not reservation.call_eligible
            or not reservation.irreversible
        ):
            raise EC2BudgetDenied("shared credit reservation bindings do not match")
        if reservation.maximum_debit != request.model_debit:
            raise EC2BudgetDenied("shared credit maximum debit must match the request")
        if reservation.maximum_debit > credit.effective_ceiling:
            raise EC2BudgetDenied("shared credit ceiling would be exceeded")

    def _initial_state(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0.0",
            "policy_id": self.policy.identity,
            "reserved": {},
            "committed": {},
            "active_cells": [],
            "stop_reasons": {},
        }

    def _mutate(self, callback: Callable[[dict[str, Any]], None]) -> EC2BudgetSnapshot:
        def operation(state: dict[str, Any]) -> EC2BudgetSnapshot:
            callback(state)
            return self._snapshot(state)

        return self._access(operation)

    def _access(self, callback: Callable[[dict[str, Any]], _T]) -> _T:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with (
            self._thread_lock,
            self.lock_path.open("a+", encoding="utf-8") as lock_handle,
        ):
            os.chmod(self.lock_path, 0o600)
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            existed = self.path.exists()
            try:
                state = (
                    json.loads(self.path.read_text(encoding="utf-8"))
                    if existed
                    else self._initial_state()
                )
            except (OSError, json.JSONDecodeError) as exc:
                raise EC2BudgetDenied("EC2 budget ledger is malformed") from exc
            self._validate_state(state)
            before = _canonical_state_bytes(state)
            result = callback(state)
            after = _canonical_state_bytes(state)
            if not existed or after != before:
                temp = self.path.with_name(
                    f".{self.path.name}.{threading.get_ident()}.tmp"
                )
                temp.write_bytes(after)
                os.chmod(temp, 0o600)
                os.replace(temp, self.path)
            return result

    def _validate_state(self, state: object) -> None:
        fields = {
            "schema_version",
            "policy_id",
            "reserved",
            "committed",
            "active_cells",
            "stop_reasons",
        }
        if (
            not isinstance(state, dict)
            or set(state) != fields
            or state["schema_version"] != "1.0.0"
            or state["policy_id"] != self.policy.identity
        ):
            raise EC2BudgetDenied("EC2 budget ledger is malformed or mismatched")
        if not all(
            isinstance(state[field], dict)
            for field in ("reserved", "committed", "stop_reasons")
        ) or not isinstance(state["active_cells"], list):
            raise EC2BudgetDenied("EC2 budget ledger state is malformed")

    @staticmethod
    def _infrastructure_total(state: Mapping[str, Any]) -> int:
        return sum(
            int(entry["request"]["infrastructure_cost"])
            for group in ("reserved", "committed")
            for entry in state[group].values()
        )

    def _snapshot(self, state: Mapping[str, Any]) -> EC2BudgetSnapshot:
        reserved = sum(
            int(entry["request"]["infrastructure_cost"])
            for entry in state["reserved"].values()
        )
        committed = sum(
            int(entry["request"]["infrastructure_cost"])
            for entry in state["committed"].values()
        )
        return EC2BudgetSnapshot(
            self.policy.identity,
            tuple(sorted(set(state["reserved"]) | set(state["committed"]))),
            tuple(state["active_cells"]),
            reserved,
            committed,
            self.policy.infrastructure.ceiling - reserved - committed,
            tuple(
                sorted(
                    entry["reservation_id"]
                    for group in ("reserved", "committed")
                    for entry in state[group].values()
                )
            ),
            MappingProxyType(dict(state["stop_reasons"])),
        )


_PRIVATE_HARBOR_DIMENSIONS = (
    "attempts",
    "provider_requests",
    "agent_steps",
    "total_provider_accounted_tokens",
    "output_plus_reasoning_tokens",
    "per_request_output_tokens",
    "elapsed_seconds",
    "model_cost_equivalent",
    "infrastructure_cost",
)
_PRIVATE_HARBOR_UNITS = {
    "attempts": "attempt",
    "provider_requests": "provider-request",
    "agent_steps": "agent-step",
    "total_provider_accounted_tokens": "token",
    "output_plus_reasoning_tokens": "token",
    "per_request_output_tokens": "token",
    "elapsed_seconds": "second",
    "model_cost_equivalent": "usd-equivalent-cent",
    "infrastructure_cost": "usd-micro",
}
_PRIVATE_HARBOR_DIMENSION_FIELDS = {
    "borrowing_allowed",
    "ceiling",
    "consumed_after",
    "consumed_before",
    "conversion_allowed",
    "cross_subsidy_allowed",
    "positive_finite",
    "refund_reentry_allowed",
    "requested_increment",
    "unit",
}


def _private_harbor_int(value: object, field: str, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CloudLedgerDenied(f"{field} must be a finite integer")
    if value < (1 if positive else 0):
        qualifier = "positive" if positive else "non-negative"
        raise CloudLedgerDenied(f"{field} must be {qualifier}")
    return value


def _private_harbor_time(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise CloudLedgerDenied(f"{field} must be an exact UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise CloudLedgerDenied(f"{field} must be an exact UTC timestamp") from exc
    if parsed.tzinfo != UTC:
        raise CloudLedgerDenied(f"{field} must be an exact UTC timestamp")
    return parsed


@dataclass(frozen=True, slots=True)
class IndependentBudgetDimension:
    """One non-transferable integer budget dimension."""

    name: str
    unit: str
    ceiling: int
    consumed_before: int
    requested_increment: int


@dataclass(frozen=True, slots=True)
class IndependentBudgetSet:
    """Closed, fresh, overflow-safe budgets for one private Harbor attempt."""

    identity: str
    signed_integer_maximum: int
    dimensions: Mapping[str, IndependentBudgetDimension]

    @classmethod
    def from_dict(
        cls, value: Mapping[str, object], *, evaluation_time: str
    ) -> IndependentBudgetSet:
        if not isinstance(value, Mapping) or set(value) != {
            "accounting",
            "dimensions",
            "independent_enforcement",
        }:
            raise CloudLedgerDenied("private Harbor budget contract is malformed")
        if value["independent_enforcement"] is not True:
            raise CloudLedgerDenied("budgets must be independently enforced")

        accounting = value["accounting"]
        accounting_fields = {
            "conflict_count",
            "fresh_until",
            "is_fresh",
            "observed_at",
            "overflow_safe",
            "signed_integer_maximum",
        }
        if not isinstance(accounting, Mapping) or set(accounting) != accounting_fields:
            raise CloudLedgerDenied("private Harbor accounting metadata is malformed")
        maximum = _private_harbor_int(
            accounting["signed_integer_maximum"],
            "signed_integer_maximum",
            positive=True,
        )
        if (
            accounting["is_fresh"] is not True
            or accounting["overflow_safe"] is not True
            or _private_harbor_int(accounting["conflict_count"], "conflict_count") != 0
        ):
            raise CloudLedgerDenied(
                "budget accounting must be fresh, conflict-free, and overflow-safe"
            )
        evaluated = _private_harbor_time(evaluation_time, "evaluation_time")
        observed = _private_harbor_time(accounting["observed_at"], "observed_at")
        fresh_until = _private_harbor_time(accounting["fresh_until"], "fresh_until")
        if observed > evaluated or evaluated > fresh_until:
            raise CloudLedgerDenied("budget accounting is stale")

        raw_dimensions = value["dimensions"]
        if not isinstance(raw_dimensions, Mapping) or set(raw_dimensions) != set(
            _PRIVATE_HARBOR_DIMENSIONS
        ):
            raise CloudLedgerDenied("every independent budget dimension is required")
        dimensions: dict[str, IndependentBudgetDimension] = {}
        normalized_dimensions: dict[str, dict[str, int | str]] = {}
        for name in _PRIVATE_HARBOR_DIMENSIONS:
            raw = raw_dimensions[name]
            if (
                not isinstance(raw, Mapping)
                or set(raw) != _PRIVATE_HARBOR_DIMENSION_FIELDS
            ):
                raise CloudLedgerDenied(f"{name} budget is malformed")
            if (
                raw["positive_finite"] is not True
                or raw["borrowing_allowed"] is not False
                or raw["conversion_allowed"] is not False
                or raw["cross_subsidy_allowed"] is not False
                or raw["refund_reentry_allowed"] is not False
            ):
                raise CloudLedgerDenied(
                    f"{name} must prohibit borrowing, conversion, refund, and cross-subsidy"
                )
            unit = raw["unit"]
            if unit != _PRIVATE_HARBOR_UNITS[name]:
                raise CloudLedgerDenied(f"{name} has an unexpected accounting unit")
            ceiling = _private_harbor_int(
                raw["ceiling"], f"{name}.ceiling", positive=True
            )
            before = _private_harbor_int(
                raw["consumed_before"], f"{name}.consumed_before"
            )
            increment = _private_harbor_int(
                raw["requested_increment"],
                f"{name}.requested_increment",
            )
            after = _private_harbor_int(raw["consumed_after"], f"{name}.consumed_after")
            if ceiling > maximum or before > maximum or increment > maximum:
                raise CloudLedgerDenied(f"{name} exceeds the signed integer maximum")
            if before > ceiling:
                raise CloudLedgerDenied(f"{name} consumed state exceeds its ceiling")
            if before > maximum - increment or after != before + increment:
                raise CloudLedgerDenied(f"{name} accounting would overflow or conflict")
            dimensions[name] = IndependentBudgetDimension(
                name, str(unit), ceiling, before, increment
            )
            normalized_dimensions[name] = {
                "unit": str(unit),
                "ceiling": ceiling,
                "consumed_before": before,
                "requested_increment": increment,
            }
        normalized = {
            "signed_integer_maximum": maximum,
            "dimensions": normalized_dimensions,
        }
        identity = "ffb:private-harbor-budget-set:" + content_digest(normalized)
        return cls(identity, maximum, MappingProxyType(dimensions))


@dataclass(frozen=True, slots=True)
class PrivateHarborBudgetSnapshot:
    """Immutable view of singular-attempt budget consumption."""

    budget_set_id: str
    consumed: Mapping[str, int]
    remaining: Mapping[str, int]
    consumed_authority_ids: tuple[str, ...]
    active_attempt_ids: tuple[str, ...]


class AtomicPrivateHarborBudgetLedger:
    """Atomic, create-once accounting for one synthetic private Harbor attempt."""

    def __init__(
        self,
        path: Path,
        budgets: IndependentBudgetSet,
        *,
        monotonic_seconds: Callable[[], float],
    ) -> None:
        self.path = Path(path)
        self.budgets = budgets
        self._monotonic_seconds = monotonic_seconds
        self.lock_path = self.path.with_name(f"{self.path.name}.lock")
        with _PATH_LOCKS_GUARD:
            self._thread_lock = _PATH_LOCKS.setdefault(
                str(self.path.resolve()), threading.Lock()
            )
        self._access(lambda state: None)

    def reserve_attempt(
        self, authority_id: str, attempt_id: str
    ) -> PrivateHarborBudgetSnapshot:
        _private_harbor_id(authority_id, "authority_id")
        _private_harbor_id(attempt_id, "attempt_id")
        observed = self._observe_monotonic()

        def mutate(state: dict[str, Any]) -> None:
            if authority_id in state["consumed_authority_ids"]:
                raise CloudLedgerDenied("authority replay is prohibited")
            if attempt_id in state["attempt_ids"]:
                raise CloudLedgerDenied("duplicate attempt reservation is prohibited")
            if state["active_attempt_ids"]:
                raise CloudLedgerDenied("concurrency one would be exceeded")
            proposed = dict(state["consumed"])
            for name, dimension in self.budgets.dimensions.items():
                proposed[name] = self._checked_add(
                    name, proposed[name], dimension.requested_increment
                )
            state["consumed"] = proposed
            state["consumed_authority_ids"].append(authority_id)
            state["attempt_ids"].append(attempt_id)
            state["active_attempt_ids"].append(attempt_id)
            state["last_monotonic"][attempt_id] = observed

        return self._mutate(mutate)

    def consume(
        self, attempt_id: str, increments: Mapping[str, object]
    ) -> PrivateHarborBudgetSnapshot:
        _private_harbor_id(attempt_id, "attempt_id")
        if not isinstance(increments, Mapping):
            raise CloudLedgerDenied("budget increments must be a mapping")
        unknown = set(increments) - set(_PRIVATE_HARBOR_DIMENSIONS)
        if unknown:
            raise CloudLedgerDenied("unknown budget dimension")
        if "elapsed_seconds" in increments:
            raise CloudLedgerDenied("elapsed_seconds uses monotonic accounting only")
        parsed = {
            name: _private_harbor_int(value, name) for name, value in increments.items()
        }
        observed = self._observe_monotonic()

        def mutate(state: dict[str, Any]) -> None:
            if attempt_id not in state["active_attempt_ids"]:
                raise CloudLedgerDenied("attempt is not active")
            previous = state["last_monotonic"].get(attempt_id)
            if not isinstance(previous, (int, float)) or observed < previous:
                raise CloudLedgerDenied("monotonic time moved backwards")
            elapsed = math.ceil(observed - previous)
            proposed = dict(state["consumed"])
            for name, increment in parsed.items():
                proposed[name] = self._checked_add(name, proposed[name], increment)
            proposed["elapsed_seconds"] = self._checked_add(
                "elapsed_seconds", proposed["elapsed_seconds"], elapsed
            )
            state["consumed"] = proposed
            state["last_monotonic"][attempt_id] = observed

        return self._mutate(mutate)

    def refund(self, attempt_id: str, increments: Mapping[str, object]) -> None:
        del attempt_id, increments
        raise CloudLedgerDenied("refund and refund-based re-entry are prohibited")

    def snapshot(self) -> PrivateHarborBudgetSnapshot:
        return self._access(self._snapshot)

    def _checked_add(self, name: str, current: int, increment: int) -> int:
        dimension = self.budgets.dimensions[name]
        if current > self.budgets.signed_integer_maximum - increment:
            raise CloudLedgerDenied(f"{name} accounting would overflow")
        result = current + increment
        if result > dimension.ceiling:
            raise CloudLedgerDenied(f"{name} ceiling would be exceeded")
        return result

    def _observe_monotonic(self) -> float:
        observed = self._monotonic_seconds()
        if isinstance(observed, bool) or not isinstance(observed, (int, float)):
            raise CloudLedgerDenied("monotonic observation must be finite")
        result = float(observed)
        if not math.isfinite(result) or result < 0:
            raise CloudLedgerDenied("monotonic observation must be finite")
        return result

    def _initial_state(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0.0",
            "budget_set_id": self.budgets.identity,
            "consumed": {
                name: dimension.consumed_before
                for name, dimension in self.budgets.dimensions.items()
            },
            "consumed_authority_ids": [],
            "attempt_ids": [],
            "active_attempt_ids": [],
            "last_monotonic": {},
        }

    def _mutate(
        self, callback: Callable[[dict[str, Any]], None]
    ) -> PrivateHarborBudgetSnapshot:
        def operation(state: dict[str, Any]) -> PrivateHarborBudgetSnapshot:
            callback(state)
            self._validate_state(state)
            return self._snapshot(state)

        return self._access(operation)

    def _access(self, callback: Callable[[dict[str, Any]], _T]) -> _T:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with (
            self._thread_lock,
            self.lock_path.open("a+", encoding="utf-8") as lock_handle,
        ):
            os.chmod(self.lock_path, 0o600)
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            existed = self.path.exists()
            try:
                state = (
                    json.loads(self.path.read_text(encoding="utf-8"))
                    if existed
                    else self._initial_state()
                )
            except (OSError, json.JSONDecodeError) as exc:
                raise CloudLedgerDenied(
                    "private Harbor budget ledger is malformed"
                ) from exc
            self._validate_state(state)
            before = _canonical_state_bytes(state)
            result = callback(state)
            after = _canonical_state_bytes(state)
            if not existed or after != before:
                temp = self.path.with_name(
                    f".{self.path.name}.{threading.get_ident()}.tmp"
                )
                temp.write_bytes(after)
                os.chmod(temp, 0o600)
                if self.budgets.identity.startswith(
                    "ffb:private-harbor-budget-set-v2:"
                ):
                    with temp.open("rb") as durable:
                        os.fsync(durable.fileno())
                os.replace(temp, self.path)
                if self.budgets.identity.startswith(
                    "ffb:private-harbor-budget-set-v2:"
                ):
                    _sync_budget_directory(self.path.parent)
            return result

    def _validate_state(self, state: object) -> None:
        fields = {
            "schema_version",
            "budget_set_id",
            "consumed",
            "consumed_authority_ids",
            "attempt_ids",
            "active_attempt_ids",
            "last_monotonic",
        }
        if (
            not isinstance(state, dict)
            or set(state) != fields
            or state["schema_version"] != "1.0.0"
            or state["budget_set_id"] != self.budgets.identity
        ):
            raise CloudLedgerDenied("private Harbor budget ledger is mismatched")
        consumed = state["consumed"]
        if not isinstance(consumed, dict) or set(consumed) != set(
            _PRIVATE_HARBOR_DIMENSIONS
        ):
            raise CloudLedgerDenied("private Harbor consumption state is malformed")
        for name, value in consumed.items():
            parsed = _private_harbor_int(value, name)
            dimension = self.budgets.dimensions[name]
            if parsed < dimension.consumed_before:
                raise CloudLedgerDenied(f"stored {name} consumption cannot decrease")
            if parsed > dimension.ceiling:
                raise CloudLedgerDenied(f"stored {name} exceeds its ceiling")
        for field in (
            "consumed_authority_ids",
            "attempt_ids",
            "active_attempt_ids",
        ):
            values = state[field]
            if not isinstance(values, list) or len(values) != len(set(values)):
                raise CloudLedgerDenied(f"{field} is malformed")
            for value in values:
                _private_harbor_id(value, field)
        if (
            len(state["consumed_authority_ids"]) != len(state["attempt_ids"])
            or len(state["attempt_ids"]) > 1
        ):
            raise CloudLedgerDenied("authority and attempt keys must be singular")
        if len(state["active_attempt_ids"]) > 1 or not set(
            state["active_attempt_ids"]
        ) <= set(state["attempt_ids"]):
            raise CloudLedgerDenied("stored private Harbor concurrency is invalid")
        last_monotonic = state["last_monotonic"]
        if not isinstance(last_monotonic, dict) or set(last_monotonic) != set(
            state["active_attempt_ids"]
        ):
            raise CloudLedgerDenied("monotonic state is malformed")
        for value in last_monotonic.values():
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(float(value))
                or value < 0
            ):
                raise CloudLedgerDenied("monotonic state is malformed")

    def _snapshot(self, state: Mapping[str, Any]) -> PrivateHarborBudgetSnapshot:
        consumed = {name: int(value) for name, value in state["consumed"].items()}
        remaining = {
            name: self.budgets.dimensions[name].ceiling - value
            for name, value in consumed.items()
        }
        return PrivateHarborBudgetSnapshot(
            self.budgets.identity,
            MappingProxyType(consumed),
            MappingProxyType(remaining),
            tuple(sorted(state["consumed_authority_ids"])),
            tuple(sorted(state["active_attempt_ids"])),
        )


def _private_harbor_id(value: object, field: str) -> str:
    if not isinstance(value, str) or IDENTITY_RE.fullmatch(value) is None:
        raise CloudLedgerDenied(f"{field} must be an immutable identity")
    return value


def _sync_budget_directory(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


_SINGULAR_LIMITS = {
    "total_provider_accounted_tokens": 100_000,
    "output_plus_reasoning_tokens": 20_000,
    "provider_requests": 10,
    "elapsed_seconds": 900,
    "model_cost_equivalent": 500,
    "infrastructure_cost": 1_000_000,
}
_SINGULAR_CATEGORIES = {"input", "cache_read", "cache_write", "output"}


@dataclass(frozen=True, slots=True)
class SingularCapContract:
    """Closed v2 accounting data, not proof of external enforcement or authority.

    Canonical bytes own all nested data. Receipt identities must additionally be
    verified by the admitted owner before constructing a dispatch guard.
    """

    canonical: bytes

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> SingularCapContract:
        def closed(raw: object, fields: set[str], name: str) -> Mapping[str, Any]:
            if not isinstance(raw, Mapping) or set(raw) != fields:
                raise CloudLedgerDenied(f"v2 {name} must be closed")
            return raw

        value = closed(
            value,
            {
                "schema_version",
                "limits",
                "normalization",
                "prices",
                "exposure",
                "applicable_limits",
                "applicable_budget_receipt_digest",
            },
            "caps",
        )
        if (
            value["schema_version"] != "2.0.0"
            or value["normalization"]
            != "disjoint-input-cache-output-reasoning-subset-v1"
        ):
            raise CloudLedgerDenied("unsupported v2 schema or normalization")
        limits = closed(value["limits"], set(_SINGULAR_LIMITS), "limits")
        for name, maximum in _SINGULAR_LIMITS.items():
            if _private_harbor_int(limits[name], name, positive=True) > maximum:
                raise CloudLedgerDenied(f"v2 {name} exceeds singular maximum")
        applicable = closed(
            value["applicable_limits"], set(_PRIVATE_HARBOR_UNITS), "applicable limits"
        )
        for name, unit in _PRIVATE_HARBOR_UNITS.items():
            dimension = closed(applicable[name], {"unit", "ceiling"}, name)
            if dimension["unit"] != unit:
                raise CloudLedgerDenied("v2 applicable limit unit mismatch")
            if (
                _private_harbor_int(dimension["ceiling"], name, positive=True)
                > 2**63 - 1
            ):
                raise CloudLedgerDenied("v2 applicable limit overflow")
        prices = closed(
            value["prices"], {"receipt_digest", "cents_per_million"}, "prices"
        )
        rates = closed(
            prices["cents_per_million"], _SINGULAR_CATEGORIES, "price categories"
        )
        exposure = closed(
            value["exposure"],
            {
                "receipt_digest",
                "input_tokens",
                "output_tokens",
                "call_seconds",
                "cleanup_seconds",
                "infrastructure_microdollars",
            },
            "exposure",
        )
        for name, raw in rates.items():
            if _private_harbor_int(raw, name, positive=True) > 2**63 - 1:
                raise CloudLedgerDenied("v2 price overflow")
        for name, raw in exposure.items():
            if (
                name != "receipt_digest"
                and _private_harbor_int(raw, name, positive=True) > 2**63 - 1
            ):
                raise CloudLedgerDenied("v2 exposure overflow")
        for receipt in (
            prices["receipt_digest"],
            exposure["receipt_digest"],
            value["applicable_budget_receipt_digest"],
        ):
            if (
                not isinstance(receipt, str)
                or re.fullmatch(r"sha256:[0-9a-f]{64}", receipt) is None
            ):
                raise CloudLedgerDenied("v2 evidence receipt is missing")
        if (
            exposure["infrastructure_microdollars"] > limits["infrastructure_cost"]
            or exposure["call_seconds"] + exposure["cleanup_seconds"]
            > limits["elapsed_seconds"]
        ):
            raise CloudLedgerDenied("v2 cleanup exposure cannot fit")
        return cls(
            json.dumps(
                value, sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode()
        )

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], json.loads(self.canonical))

    @property
    def evidence_digest(self) -> str:
        value = self.to_dict()
        return content_digest(
            {
                name: value[name]
                for name in (
                    "normalization",
                    "prices",
                    "exposure",
                    "applicable_limits",
                    "applicable_budget_receipt_digest",
                )
            }
        )

    def budgets(
        self, *, request_digest: str, existing: IndependentBudgetSet | None = None
    ) -> IndependentBudgetSet:
        value = self.to_dict()
        ceilings = {
            "attempts": 1,
            "agent_steps": 30,
            "per_request_output_tokens": min(8192, value["exposure"]["output_tokens"]),
            **value["limits"],
        }
        dimensions = {}
        for name, ceiling in ceilings.items():
            ceiling = min(ceiling, value["applicable_limits"][name]["ceiling"])
            before = 0
            if existing is not None:
                dimension = existing.dimensions[name]
                if dimension.unit != _PRIVATE_HARBOR_UNITS[name]:
                    raise CloudLedgerDenied("v2 budget unit mismatch")
                ceiling = min(ceiling, dimension.ceiling)
                before = dimension.consumed_before
            increment = 1 if name == "attempts" else 0
            if name == "infrastructure_cost":
                increment = value["exposure"]["infrastructure_microdollars"]
            if before + increment > ceiling:
                raise CloudLedgerDenied("v2 reserved exposure exceeds effective limit")
            dimensions[name] = IndependentBudgetDimension(
                name, _PRIVATE_HARBOR_UNITS[name], ceiling, before, increment
            )
        identity = "ffb:private-harbor-budget-set-v2:" + content_digest(
            {
                "request_digest": request_digest,
                "caps": value,
                "existing": existing.identity if existing else None,
            }
        )
        return IndependentBudgetSet(
            identity,
            min(existing.signed_integer_maximum, 2**63 - 1) if existing else 2**63 - 1,
            MappingProxyType(dimensions),
        )

    def normalize_usage(self, usage: object) -> tuple[int, int, int]:
        if not isinstance(usage, Mapping) or set(usage) != _SINGULAR_CATEGORIES | {
            "reasoning"
        }:
            raise CloudLedgerDenied("v2 authoritative usage categories are incomplete")
        parsed = {key: _private_harbor_int(raw, key) for key, raw in usage.items()}
        if parsed["reasoning"] > parsed["output"]:
            raise CloudLedgerDenied("v2 reasoning is not an output subset")
        rates = self.to_dict()["prices"]["cents_per_million"]
        total = sum(parsed[key] for key in _SINGULAR_CATEGORIES)
        cents = (
            sum(parsed[key] * rates[key] for key in _SINGULAR_CATEGORIES) + 999_999
        ) // 1_000_000
        if max(total, cents) > 2**63 - 1:
            raise CloudLedgerDenied("v2 usage overflow")
        return total, parsed["output"], cents


class SingularDispatchGuard:
    """One non-resumable broker owner, irreversible worst-case pre-debit.

    The caller's evidence verification is separate from this local accounting.
    A receipt digest supplied by an untrusted config is not verification.
    """

    def __init__(
        self,
        contract: SingularCapContract,
        *,
        request_digest: str,
        ledger: AtomicPrivateHarborBudgetLedger,
        attempt_id: str,
        protected_origin: float,
        verified_exposure_digest: str | None,
        monotonic_seconds: Callable[[], float],
    ) -> None:
        if verified_exposure_digest != contract.evidence_digest:
            raise CloudLedgerDenied(
                "v2 enforceability and cleanup exposure are unverified"
            )
        if ledger.budgets != contract.budgets(request_digest=request_digest):
            raise CloudLedgerDenied("v2 ledger request binding mismatch")
        if ledger.snapshot().active_attempt_ids != (attempt_id,):
            raise CloudLedgerDenied("v2 attempt must already be irreversibly admitted")
        if (
            isinstance(protected_origin, bool)
            or not isinstance(protected_origin, (int, float))
            or not math.isfinite(protected_origin)
            or protected_origin < 0
        ):
            raise CloudLedgerDenied("v2 protected origin is invalid")
        if protected_origin > ledger._access(
            lambda state: state["last_monotonic"][attempt_id]
        ):
            raise CloudLedgerDenied("v2 protected origin cannot reset admission time")
        if ledger.snapshot().consumed["provider_requests"] != 0:
            raise CloudLedgerDenied("v2 restart consumption is uncertain")
        self.contract = contract
        self.request_digest = request_digest
        self.ledger = ledger
        self.attempt_id = attempt_id
        self.clock = monotonic_seconds
        self.origin = protected_origin
        self.deadline = (
            protected_origin + ledger.budgets.dimensions["elapsed_seconds"].ceiling
        )
        self._last = protected_origin
        self._lock = threading.Lock()
        self._seen: set[str] = set()
        self._uncertain = False
        # An interrupted or restarted broker cannot adopt this owner, even if no
        # response was retained. The marker is intentionally never removed.
        try:
            with open(
                ledger.path.with_suffix(".dispatch-owner"),
                "x",
                encoding="utf-8",
                opener=lambda path, flags: os.open(path, flags, 0o600),
            ) as handle:
                handle.write(request_digest)
                handle.flush()
                os.fsync(handle.fileno())
            _sync_budget_directory(ledger.path.parent)
        except FileExistsError as exc:
            raise CloudLedgerDenied(
                "v2 restart or concurrent broker ownership is uncertain"
            ) from exc

    def invoke(
        self,
        payload: dict[str, Any],
        provider: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        if not self._lock.acquire(blocking=False):
            raise CloudLedgerDenied("v2 concurrent dispatch is prohibited")
        try:
            now = self.clock()
            exposure = self.contract.to_dict()["exposure"]
            if (
                self._uncertain
                or isinstance(now, bool)
                or not isinstance(now, (int, float))
                or not math.isfinite(now)
                or now < self._last
            ):
                raise CloudLedgerDenied("v2 dispatch state or clock is uncertain")
            self._last = now
            if (
                now + exposure["call_seconds"] + exposure["cleanup_seconds"]
                > self.deadline
            ):
                raise CloudLedgerDenied("v2 next call cannot preserve cleanup deadline")
            request_id = payload["request_id"]
            if request_id in self._seen:
                raise CloudLedgerDenied("v2 request replay")
            if (
                payload["max_output_tokens"]
                > self.ledger.budgets.dimensions["per_request_output_tokens"].ceiling
            ):
                raise CloudLedgerDenied("v2 per-request output limit")
            rates = self.contract.to_dict()["prices"]["cents_per_million"]
            cost = (
                exposure["input_tokens"]
                * max(rates[key] for key in ("input", "cache_read", "cache_write"))
                + exposure["output_tokens"] * rates["output"]
                + 999_999
            ) // 1_000_000
            self._uncertain = True
            self.ledger.consume(
                self.attempt_id,
                {
                    "provider_requests": 1,
                    "total_provider_accounted_tokens": exposure["input_tokens"]
                    + exposure["output_tokens"],
                    "output_plus_reasoning_tokens": exposure["output_tokens"],
                    "model_cost_equivalent": cost,
                },
            )
            self._seen.add(request_id)
            response = provider(
                payload
                | {
                    "request_digest": self.request_digest,
                    "protected_deadline": min(
                        self.deadline, now + exposure["call_seconds"]
                    ),
                }
            )
            total, output, actual_cost = self.contract.normalize_usage(
                response.get("usage")
            )
            finished = self.clock()
            if (
                isinstance(finished, bool)
                or not isinstance(finished, (int, float))
                or not math.isfinite(finished)
                or finished < now
            ):
                raise CloudLedgerDenied("v2 post-provider clock is uncertain")
            if (
                total - output > exposure["input_tokens"]
                or total > exposure["input_tokens"] + exposure["output_tokens"]
                or output > exposure["output_tokens"]
                or actual_cost > cost
                or finished > now + exposure["call_seconds"]
            ):
                raise CloudLedgerDenied("v2 provider exceeded verified exposure")
            self._last = finished
            self._uncertain = False
            return response
        finally:
            self._lock.release()


__all__ = [
    "AtomicCloudLedger",
    "AtomicEC2BudgetLedger",
    "AtomicPrivateHarborBudgetLedger",
    "CloudLedgerDenied",
    "CloudLedgerSnapshot",
    "CloudUsage",
    "EC2BudgetDenied",
    "EC2BudgetPolicy",
    "EC2BudgetRequest",
    "EC2BudgetSnapshot",
    "IndependentBudgetDimension",
    "IndependentBudgetSet",
    "InfrastructureBudgetPolicy",
    "PrivateHarborBudgetSnapshot",
    "SharedCreditPolicy",
    "SharedCreditReservation",
]
