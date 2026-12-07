"""Offline validation and reconciliation of official provider-credit debit evidence.

The validator accepts only an exact, externally supplied measurement for one
already-reserved request. It never queries a provider, derives debit from model
cost, or restores reserved capacity. Missing or discrepant evidence is retained as
a stable, secret-free permanent stop decision.
"""

from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from codequalitybench.identity import make_identity

_MAX_INTEGER = 2**63 - 1
_OFFICIAL_STATUS = "official-measurable"
DebitStatus = Literal["complete", "missing", "discrepancy"]
GraphStatus = Literal["complete", "incomplete", "discrepancy"]

_GRAPH_FIELDS = (
    "receipt_identity",
    "ledger_identity",
    "ledger_state_identity",
    "account_fingerprint",
    "readiness_identity",
    "approval_identity",
    "admission_identity",
    "audit_identity",
    "evidence_identity",
    "cell_report_identity",
    "study_report_identity",
)
_SECRET_TERMS = (
    "authorization:",
    "bearer ",
    "access_token",
    "refresh_token",
    "private_key",
    "oauth_cookie",
    "session_cookie",
    "client_secret",
)


@dataclass(frozen=True, slots=True)
class AccountingGraphExpectation:
    """One exact current accounting state shared by all retained artifacts."""

    receipt_identity: str
    ledger_identity: str
    ledger_state_identity: str
    account_fingerprint: str
    readiness_identity: str
    approval_identity: str
    admission_identity: str
    audit_identity: str
    evidence_identity: str
    cell_report_identity: str
    study_report_identity: str
    available_allocation: int
    aggregate_ceiling: int
    reserved_total: int
    actual_debit: int | None
    canonical_unit: str
    accounting_complete: bool

    def __post_init__(self) -> None:
        for field in _GRAPH_FIELDS:
            if not isinstance(getattr(self, field), str) or not getattr(self, field):
                raise ValueError(f"{field} is required")
        if self.available_allocation < 0 or self.available_allocation % 5:
            raise ValueError("available allocation must be exactly divisible by five")
        if self.aggregate_ceiling != self.available_allocation // 5:
            raise ValueError("aggregate ceiling must equal one fifth of allocation")
        if not 0 <= self.reserved_total <= self.aggregate_ceiling:
            raise ValueError("reserved total is outside aggregate ceiling")
        if self.actual_debit is not None and self.actual_debit < 0:
            raise ValueError("actual debit cannot be negative")


@dataclass(frozen=True, slots=True)
class AccountingGraphDecision:
    valid: bool
    status: GraphStatus
    code: str
    message: str
    graph_identity: str | None
    blocked_boundaries: tuple[str, ...]


def construct_broker_reservation_audit(
    *,
    request_identity: str,
    cell_identity: str,
    account_fingerprint: str,
    receipt_identity: str,
    ledger_identity: str,
    before_state_identity: str,
    after_state_identity: str,
    reservation_identity: str,
    maximum_debit: int,
    reserved_total_before: int,
    aggregate_ceiling: int,
    eligible: bool,
    decision_code: str,
    observed_at: datetime,
) -> dict[str, Any]:
    """Build one reconstructable audit record without credential or sealed content."""

    if maximum_debit <= 0 or reserved_total_before < 0 or aggregate_ceiling < 0:
        raise ValueError("audit arithmetic must use bounded non-negative integers")
    reserved_after = (
        reserved_total_before + maximum_debit if eligible else reserved_total_before
    )
    if reserved_after > aggregate_ceiling:
        raise ValueError("eligible audit would exceed aggregate ceiling")
    body = {
        "schema_version": "1.0.0",
        "record_kind": "credit-broker-audit",
        "request_identity": request_identity,
        "cell_identity": cell_identity,
        "account_fingerprint": account_fingerprint,
        "receipt_identity": receipt_identity,
        "ledger_identity": ledger_identity,
        "before_state_identity": before_state_identity,
        "after_state_identity": after_state_identity,
        "reservation_identity": reservation_identity,
        "maximum_debit": maximum_debit,
        "aggregate_ceiling": aggregate_ceiling,
        "reserved_total_before": reserved_total_before,
        "reserved_total_after": reserved_after,
        "eligible": eligible,
        "decision_code": decision_code,
        "observed_at": _format_time(_utc(observed_at)),
        "non_authorizing": True,
    }
    _assert_secret_free(body)
    return {"id": make_identity("credit-broker-audit", body), **body}


def validate_accounting_identity_graph(
    graph: Mapping[str, object] | None,
    expectation: AccountingGraphExpectation,
    *,
    protected_boundaries: Mapping[str, object] | None = None,
) -> AccountingGraphDecision:
    """Require exact current identities and arithmetic without cross-artifact inference."""

    del protected_boundaries
    blocked = ("broker", "provider", "model", "agent", "benchmark", "network", "paid")
    if graph is None:
        return AccountingGraphDecision(
            False,
            "incomplete",
            "CREDIT-GRAPH-MISSING",
            "accounting identity graph is missing",
            None,
            blocked,
        )
    value = dict(graph)
    required = set(_GRAPH_FIELDS) | {
        "available_allocation",
        "aggregate_ceiling",
        "reserved_total",
        "remaining_capacity",
        "actual_debit",
        "canonical_unit",
        "accounting_complete",
    }
    if set(value) != required:
        missing = sorted(required - set(value))
        unknown = sorted(set(value) - required)
        detail = missing[0] if missing else unknown[0]
        return AccountingGraphDecision(
            False,
            "incomplete",
            "CREDIT-GRAPH-FIELDS",
            f"accounting graph field mismatch: {detail}",
            None,
            blocked,
        )
    for field in _GRAPH_FIELDS:
        if value[field] != getattr(expectation, field):
            return AccountingGraphDecision(
                False,
                "discrepancy",
                f"CREDIT-GRAPH-{field.replace('_identity', '').replace('_', '-').upper()}-MISMATCH",
                f"accounting graph {field} mismatch",
                None,
                blocked,
            )
    arithmetic = {
        "available_allocation": expectation.available_allocation,
        "aggregate_ceiling": expectation.aggregate_ceiling,
        "reserved_total": expectation.reserved_total,
        "remaining_capacity": expectation.aggregate_ceiling
        - expectation.reserved_total,
        "actual_debit": expectation.actual_debit,
        "canonical_unit": expectation.canonical_unit,
        "accounting_complete": expectation.accounting_complete,
    }
    for field, expected in arithmetic.items():
        if value[field] != expected:
            return AccountingGraphDecision(
                False,
                "discrepancy",
                "CREDIT-GRAPH-ARITHMETIC",
                f"accounting graph {field} does not reconcile",
                None,
                blocked,
            )
    try:
        _assert_secret_free(value)
    except ValueError as exc:
        return AccountingGraphDecision(
            False, "discrepancy", "CREDIT-GRAPH-SECRET", str(exc), None, blocked
        )
    graph_identity = make_identity("credit-accounting-graph", value)
    status: GraphStatus = (
        "complete" if expectation.accounting_complete else "incomplete"
    )
    return AccountingGraphDecision(
        expectation.accounting_complete,
        status,
        (
            "CREDIT-GRAPH-VERIFIED"
            if expectation.accounting_complete
            else "CREDIT-GRAPH-ACCOUNTING-INCOMPLETE"
        ),
        (
            "accounting identity graph is complete"
            if expectation.accounting_complete
            else "accounting evidence is explicitly incomplete"
        ),
        graph_identity,
        blocked,
    )


def _assert_secret_free(value: object) -> None:
    text = repr(value).lower()
    for term in _SECRET_TERMS:
        if term in text:
            raise ValueError(
                "accounting evidence contains prohibited secret-shaped data"
            )


@dataclass(frozen=True, slots=True)
class DebitObservationExpectation:
    """Exact immutable bindings required from one debit observation."""

    account_fingerprint: str
    canonical_unit: str
    ledger_id: str
    maximum_debit: int
    receipt_id: str
    request_id: str
    reservation_id: str
    source_evidence_id: str
    maximum_observation_age: timedelta

    def __post_init__(self) -> None:
        for field in (
            "account_fingerprint",
            "canonical_unit",
            "ledger_id",
            "receipt_id",
            "request_id",
            "reservation_id",
            "source_evidence_id",
        ):
            if not isinstance(getattr(self, field), str) or not getattr(self, field):
                raise ValueError(f"{field} is required")
        if (
            isinstance(self.maximum_debit, bool)
            or not isinstance(self.maximum_debit, int)
            or not 0 < self.maximum_debit <= _MAX_INTEGER
        ):
            raise ValueError("maximum_debit must be one positive bounded integer")
        if self.maximum_observation_age <= timedelta(0):
            raise ValueError("maximum_observation_age must be positive")


@dataclass(frozen=True, slots=True)
class DebitReconciliation:
    """Stable, non-authorizing debit outcome retained by ledger and evidence layers."""

    reconciliation_id: str
    status: DebitStatus
    code: str
    message: str
    account_fingerprint: str
    actual_debit: int | None
    canonical_unit: str
    evidence_id: str | None
    ledger_id: str
    maximum_reserved_debit: int
    observed_at: str | None
    receipt_id: str
    request_id: str
    reservation_id: str
    source_evidence_id: str
    accounting_complete: bool
    permanent_blocked: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def reconcile_actual_debit(
    evidence: Mapping[str, object] | None,
    expectation: DebitObservationExpectation,
    *,
    now: datetime,
    seen_evidence_ids: AbstractSet[str] = frozenset(),
    missing_reason: str = "official measurable debit evidence is unavailable",
) -> DebitReconciliation:
    """Validate one observation or return explicit missingness/discrepancy.

    All failures are values rather than passing diagnostics. The caller must durably
    retain the returned decision. A missing or discrepant result permanently blocks
    later provider-call consideration.
    """

    now = _utc(now)
    if evidence is None:
        reason = _safe_missing_reason(missing_reason)
        return _result(
            expectation,
            status="missing",
            code="CREDIT-DEBIT-MISSING",
            message=reason,
        )
    if not isinstance(evidence, Mapping):
        return _discrepancy(
            expectation,
            "CREDIT-DEBIT-EVIDENCE-INVALID",
            "debit evidence must be one closed local record",
        )

    value = dict(evidence)
    evidence_id = _optional_string(value.get("evidence_id"))
    if evidence_id is None:
        return _discrepancy(
            expectation,
            "CREDIT-DEBIT-EVIDENCE-IDENTITY",
            "debit evidence identity is missing or invalid",
        )
    if evidence_id in seen_evidence_ids:
        return _discrepancy(
            expectation,
            "CREDIT-DEBIT-DUPLICATE",
            "debit evidence identity was already consumed",
            evidence_id=evidence_id,
        )

    exact_fields = (
        ("account_fingerprint", expectation.account_fingerprint, "ACCOUNT"),
        ("request_id", expectation.request_id, "REQUEST"),
        ("reservation_id", expectation.reservation_id, "RESERVATION"),
        ("ledger_id", expectation.ledger_id, "LEDGER"),
        ("receipt_id", expectation.receipt_id, "RECEIPT"),
        ("canonical_unit", expectation.canonical_unit, "UNIT"),
        ("source_evidence_id", expectation.source_evidence_id, "SOURCE"),
    )
    for field, expected, label in exact_fields:
        if value.get(field) != expected:
            return _discrepancy(
                expectation,
                f"CREDIT-DEBIT-{label}-MISMATCH",
                f"debit evidence {field} does not match the reserved request",
                evidence_id=evidence_id,
            )

    if value.get("measurement_status") != _OFFICIAL_STATUS:
        return _discrepancy(
            expectation,
            "CREDIT-DEBIT-NOT-OFFICIAL",
            "debit evidence is not official and directly measurable",
            evidence_id=evidence_id,
        )

    observed_at = _parse_time(value.get("observed_at"))
    if observed_at is None:
        return _discrepancy(
            expectation,
            "CREDIT-DEBIT-OBSERVATION-TIME",
            "debit observation time is missing or invalid",
            evidence_id=evidence_id,
        )
    if observed_at > now or now - observed_at > expectation.maximum_observation_age:
        return _discrepancy(
            expectation,
            "CREDIT-DEBIT-STALE",
            "debit observation is early or stale",
            evidence_id=evidence_id,
            observed_at=_format_time(observed_at),
        )

    actual_debit = value.get("actual_debit")
    if (
        isinstance(actual_debit, bool)
        or not isinstance(actual_debit, int)
        or actual_debit < 0
        or actual_debit > _MAX_INTEGER
    ):
        return _discrepancy(
            expectation,
            "CREDIT-DEBIT-AMOUNT-INVALID",
            "actual debit must be one non-negative bounded integer",
            evidence_id=evidence_id,
            observed_at=_format_time(observed_at),
        )
    if actual_debit > expectation.maximum_debit:
        return _discrepancy(
            expectation,
            "CREDIT-DEBIT-OVER-MAXIMUM",
            "actual debit exceeds the signed reserved maximum",
            actual_debit=actual_debit,
            evidence_id=evidence_id,
            observed_at=_format_time(observed_at),
        )

    return _result(
        expectation,
        status="complete",
        code="CREDIT-DEBIT-OBSERVED",
        message="official measurable debit matches the reserved request",
        actual_debit=actual_debit,
        evidence_id=evidence_id,
        observed_at=_format_time(observed_at),
    )


def _discrepancy(
    expectation: DebitObservationExpectation,
    code: str,
    message: str,
    *,
    actual_debit: int | None = None,
    evidence_id: str | None = None,
    observed_at: str | None = None,
) -> DebitReconciliation:
    return _result(
        expectation,
        status="discrepancy",
        code=code,
        message=message,
        actual_debit=actual_debit,
        evidence_id=evidence_id,
        observed_at=observed_at,
    )


def _result(
    expectation: DebitObservationExpectation,
    *,
    status: DebitStatus,
    code: str,
    message: str,
    actual_debit: int | None = None,
    evidence_id: str | None = None,
    observed_at: str | None = None,
) -> DebitReconciliation:
    body: dict[str, object] = {
        "account_fingerprint": expectation.account_fingerprint,
        "accounting_complete": status == "complete",
        "actual_debit": actual_debit,
        "canonical_unit": expectation.canonical_unit,
        "code": code,
        "evidence_id": evidence_id,
        "ledger_id": expectation.ledger_id,
        "maximum_reserved_debit": expectation.maximum_debit,
        "message": message,
        "observed_at": observed_at,
        "permanent_blocked": status != "complete",
        "receipt_id": expectation.receipt_id,
        "request_id": expectation.request_id,
        "reservation_id": expectation.reservation_id,
        "source_evidence_id": expectation.source_evidence_id,
        "status": status,
    }
    return DebitReconciliation(
        reconciliation_id=make_identity("credit-debit-reconciliation", body),
        **body,  # type: ignore[arg-type]
    )


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    return value.astimezone(UTC)


def _format_time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _safe_missing_reason(value: str) -> str:
    reason = value.strip()
    if not reason:
        return "official measurable debit evidence is unavailable"
    lowered = reason.casefold()
    forbidden = (
        "access_token",
        "authorization:",
        "bearer ",
        "cookie",
        "oauth_token",
        "password",
        "private_key",
        "refresh_token",
        "secret",
    )
    if len(reason) > 240 or any(marker in lowered for marker in forbidden):
        return "official measurable debit evidence is unavailable"
    return reason


__all__ = [
    "DebitObservationExpectation",
    "DebitReconciliation",
    "reconcile_actual_debit",
]
