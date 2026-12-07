"""Dependency-injected ports for the inactive Harbor EC2 smoke pilot.

This module declares data and capability boundaries only.  Importing it and
constructing its records cannot discover credentials, create clients, access a
network, or authorize a live transition.  Observation ports are deliberately
separate from protected live capability ports.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from enum import Enum
from ipaddress import IPv4Address
from typing import Protocol, runtime_checkable

from codequalitybench.pilot.ec2_private_ssh import HostTrust, TunnelBinding
from codequalitybench.pilot.ec2_public_smoke import (
    CoordinatorCIDRBinding,
    DefaultNetworkObservation,
    ImmutableSmokeBinding,
    RunOwnedResourceSet,
)

_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_EXACT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")
_REASON_CODE_RE = re.compile(r"PRIVATE-EICE-[A-Z0-9]+(?:-[A-Z0-9]+)*")
_AWS_ACCOUNT_RE = re.compile(r"[0-9]{12}")
_AWS_REGION_RE = re.compile(r"[a-z]{2}(?:-gov)?-[a-z]+-[0-9]")
_EC2_INSTANCE_RE = re.compile(r"i-[0-9a-f]{8,17}")
_METRIC_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,254}")
_ENVIRONMENT_ID = "factoryflowbench-dty"


def _require_binding(binding: TunnelBinding) -> None:
    if not isinstance(binding, TunnelBinding):
        raise TypeError("binding must be an exact TunnelBinding")


def _require_host_trust(host_trust: HostTrust) -> None:
    if not isinstance(host_trust, HostTrust):
        raise TypeError("host_trust must be an exact HostTrust")


def _require_deadline(deadline: datetime) -> None:
    if not isinstance(deadline, datetime):
        raise TypeError("deadline must be a datetime")
    if deadline.tzinfo is None or deadline.utcoffset() != UTC.utcoffset(deadline):
        raise ValueError("deadline must be an aware UTC datetime")
    if deadline == datetime.max.replace(tzinfo=UTC):
        raise ValueError("deadline must be finite and bounded")


def _require_exact_id(value: str, field: str) -> None:
    if not isinstance(value, str) or _EXACT_ID_RE.fullmatch(value) is None:
        raise ValueError(f"{field} must be a non-empty exact identifier")


def _require_exact_environment(environment_id: str) -> None:
    if environment_id != _ENVIRONMENT_ID:
        raise ValueError(f"environment_id must be exactly {_ENVIRONMENT_ID}")


def _require_non_empty_string(value: str, field: str) -> None:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field} must be an exact non-empty string")


class PrivateSSHOutcome(str, Enum):
    """Closed outcomes for one private SSH boundary call.

    No outcome carries retry, replacement, fallback, or alternate-route advice.
    """

    SUCCESS = "success"
    MISSING = "missing"
    TIMEOUT = "timeout"
    INTERRUPTED = "interrupted"
    FAILURE = "failure"


class _PrivateSSHResult:
    outcome: PrivateSSHOutcome

    @property
    def succeeded(self) -> bool:
        return self.outcome is PrivateSSHOutcome.SUCCESS

    @property
    def missing(self) -> bool:
        return self.outcome is PrivateSSHOutcome.MISSING

    @property
    def timed_out(self) -> bool:
        return self.outcome is PrivateSSHOutcome.TIMEOUT

    @property
    def interrupted(self) -> bool:
        return self.outcome is PrivateSSHOutcome.INTERRUPTED

    @property
    def failed(self) -> bool:
        return self.outcome is PrivateSSHOutcome.FAILURE


def _validate_result(
    *,
    binding_id: str,
    outcome: PrivateSSHOutcome,
    reason_code: str | None,
    success_value: str | None,
    success_field: str,
) -> None:
    _require_exact_id(binding_id, "binding_id")
    if not isinstance(outcome, PrivateSSHOutcome):
        raise TypeError("outcome must be a PrivateSSHOutcome")
    if outcome is PrivateSSHOutcome.SUCCESS:
        if reason_code is not None:
            raise ValueError("reason_code must be absent for success")
        if success_value is None:
            raise ValueError(f"{success_field} is required for success")
        _require_exact_id(success_value, success_field)
        return
    if success_value is not None:
        raise ValueError(f"{success_field} must be absent for non-success outcomes")
    if (
        not isinstance(reason_code, str)
        or _REASON_CODE_RE.fullmatch(reason_code) is None
    ):
        raise ValueError("reason_code is required and must be a sanitized stable code")


@dataclass(frozen=True, slots=True)
class EphemeralPublicKeyAdmissionCommand:
    """Admit one reviewed ephemeral public-key digest for the exact binding."""

    binding: TunnelBinding
    ephemeral_public_key_sha256: str
    deadline: datetime

    def __post_init__(self) -> None:
        _require_binding(self.binding)
        if _DIGEST_RE.fullmatch(self.ephemeral_public_key_sha256) is None:
            raise ValueError(
                "ephemeral_public_key_sha256 must be an exact SHA-256 digest"
            )
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class EphemeralPublicKeyAdmissionResult(_PrivateSSHResult):
    binding_id: str
    outcome: PrivateSSHOutcome
    admission_id: str | None = None
    reason_code: str | None = None

    def __post_init__(self) -> None:
        _validate_result(
            binding_id=self.binding_id,
            outcome=self.outcome,
            reason_code=self.reason_code,
            success_value=self.admission_id,
            success_field="admission_id",
        )


@dataclass(frozen=True, slots=True)
class EICETunnelOpenCommand:
    """Open exactly one EICE tunnel for an already validated binding."""

    binding: TunnelBinding
    deadline: datetime

    def __post_init__(self) -> None:
        _require_binding(self.binding)
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class EICETunnelOpenResult(_PrivateSSHResult):
    binding_id: str
    outcome: PrivateSSHOutcome
    tunnel_id: str | None = None
    reason_code: str | None = None

    def __post_init__(self) -> None:
        _validate_result(
            binding_id=self.binding_id,
            outcome=self.outcome,
            reason_code=self.reason_code,
            success_value=self.tunnel_id,
            success_field="tunnel_id",
        )


@dataclass(frozen=True, slots=True)
class EICETunnelReadinessQuery:
    binding: TunnelBinding
    tunnel_id: str
    deadline: datetime

    def __post_init__(self) -> None:
        _require_binding(self.binding)
        _require_exact_id(self.tunnel_id, "tunnel_id")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class EICETunnelReadinessResult(_PrivateSSHResult):
    binding_id: str
    outcome: PrivateSSHOutcome
    tunnel_id: str | None = None
    reason_code: str | None = None

    def __post_init__(self) -> None:
        _validate_result(
            binding_id=self.binding_id,
            outcome=self.outcome,
            reason_code=self.reason_code,
            success_value=self.tunnel_id,
            success_field="tunnel_id",
        )


@dataclass(frozen=True, slots=True)
class StrictSSHUseCommand:
    """Use SSH only through the exact tunnel and immutable host trust."""

    binding: TunnelBinding
    host_trust: HostTrust
    tunnel_id: str
    operation_id: str
    deadline: datetime

    def __post_init__(self) -> None:
        _require_binding(self.binding)
        _require_host_trust(self.host_trust)
        _require_exact_id(self.tunnel_id, "tunnel_id")
        _require_exact_id(self.operation_id, "operation_id")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class StrictSSHUseResult(_PrivateSSHResult):
    binding_id: str
    outcome: PrivateSSHOutcome
    operation_id: str | None = None
    reason_code: str | None = None

    def __post_init__(self) -> None:
        _validate_result(
            binding_id=self.binding_id,
            outcome=self.outcome,
            reason_code=self.reason_code,
            success_value=self.operation_id,
            success_field="operation_id",
        )


@dataclass(frozen=True, slots=True)
class EICETunnelCloseCommand:
    binding: TunnelBinding
    tunnel_id: str
    deadline: datetime

    def __post_init__(self) -> None:
        _require_binding(self.binding)
        _require_exact_id(self.tunnel_id, "tunnel_id")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class EICETunnelCloseResult(_PrivateSSHResult):
    binding_id: str
    outcome: PrivateSSHOutcome
    tunnel_id: str | None = None
    reason_code: str | None = None

    def __post_init__(self) -> None:
        _validate_result(
            binding_id=self.binding_id,
            outcome=self.outcome,
            reason_code=self.reason_code,
            success_value=self.tunnel_id,
            success_field="tunnel_id",
        )


@dataclass(frozen=True, slots=True)
class AuthorizationObservation:
    """Non-authorizing validation of an admission or proposed scope."""

    proposal_id: str
    admitted: bool
    reason_code: str


@dataclass(frozen=True, slots=True)
class CoordinatorIdentityObservation:
    """Credential-free observation of the coordinator principal identity."""

    principal_id: str
    account_fingerprint: str
    region: str


class ObservationStatus(str, Enum):
    """Closed diagnostic observation states.

    These states convey evidence availability only. They do not carry retry,
    spending, reservation, scoring, or eligibility semantics.
    """

    AVAILABLE = "available"
    MISSING = "missing"
    AMBIGUOUS = "ambiguous"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class StandardEC2MetricObservationRequest:
    """One exact coordinator-only read of standard five-minute EC2 metrics."""

    observation_id: str
    environment_id: str
    account_id: str
    region: str
    instance_id: str
    metric_names: tuple[str, ...]
    start_time: datetime
    end_time: datetime
    period_seconds: int = 300
    namespace: str = "AWS/EC2"

    def __post_init__(self) -> None:
        _require_exact_id(self.observation_id, "observation_id")
        _require_exact_environment(self.environment_id)
        if _AWS_ACCOUNT_RE.fullmatch(self.account_id) is None:
            raise ValueError("account_id must be an exact 12-digit AWS account ID")
        if _AWS_REGION_RE.fullmatch(self.region) is None:
            raise ValueError("region must be an exact AWS region")
        if _EC2_INSTANCE_RE.fullmatch(self.instance_id) is None:
            raise ValueError("instance_id must be an exact EC2 instance ID")
        if self.namespace != "AWS/EC2":
            raise ValueError("namespace must be exactly AWS/EC2")
        if (
            not isinstance(self.metric_names, tuple)
            or not self.metric_names
            or len(set(self.metric_names)) != len(self.metric_names)
            or any(
                _METRIC_NAME_RE.fullmatch(name) is None for name in self.metric_names
            )
        ):
            raise ValueError("metric_names must be a non-empty tuple of unique names")
        _require_deadline(self.start_time)
        _require_deadline(self.end_time)
        if self.start_time >= self.end_time:
            raise ValueError("start_time must precede end_time")
        if (
            isinstance(self.period_seconds, bool)
            or not isinstance(self.period_seconds, int)
            or self.period_seconds < 300
            or self.period_seconds % 300 != 0
        ):
            raise ValueError("period_seconds must use basic EC2 monitoring intervals")


@dataclass(frozen=True, slots=True)
class EC2MetricDatum:
    metric_name: str
    timestamp: datetime
    value: Decimal
    unit: str

    def __post_init__(self) -> None:
        if _METRIC_NAME_RE.fullmatch(self.metric_name) is None:
            raise ValueError("metric_name must be exact")
        _require_deadline(self.timestamp)
        if not isinstance(self.value, Decimal) or not self.value.is_finite():
            raise ValueError("value must be a finite Decimal")
        _require_non_empty_string(self.unit, "unit")


def _validate_observation_result(
    *,
    observation_id: str,
    status: ObservationStatus,
    has_value: bool,
    reason_code: str | None,
) -> None:
    _require_exact_id(observation_id, "observation_id")
    if not isinstance(status, ObservationStatus):
        raise TypeError("status must be an ObservationStatus")
    if status is ObservationStatus.AVAILABLE:
        if not has_value:
            raise ValueError("available observations require an exact value")
        if reason_code is not None:
            raise ValueError("available observations cannot carry a reason_code")
        return
    if has_value:
        raise ValueError("non-available observations cannot carry a value")
    if (
        not isinstance(reason_code, str)
        or _REASON_CODE_RE.fullmatch(reason_code) is None
    ):
        raise ValueError("typed missingness requires a sanitized stable reason_code")


@dataclass(frozen=True, slots=True)
class StandardEC2MetricObservationResult:
    """Diagnostic metric evidence with explicit stable missingness."""

    observation_id: str
    status: ObservationStatus
    data: tuple[EC2MetricDatum, ...] = ()
    reason_code: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.data, tuple) or any(
            not isinstance(datum, EC2MetricDatum) for datum in self.data
        ):
            raise TypeError("data must be a tuple of EC2MetricDatum values")
        _validate_observation_result(
            observation_id=self.observation_id,
            status=self.status,
            has_value=bool(self.data),
            reason_code=self.reason_code,
        )


@dataclass(frozen=True, slots=True)
class PublicEC2PriceObservationRequest:
    """Exact public Price List match attributes for one EC2 hourly price."""

    observation_id: str
    environment_id: str
    region: str
    location: str
    instance_type: str
    operating_system: str
    tenancy: str
    preinstalled_software: str
    capacity_status: str
    operation: str
    service_code: str = "AmazonEC2"
    currency: str = "USD"
    unit: str = "Hrs"

    def __post_init__(self) -> None:
        _require_exact_id(self.observation_id, "observation_id")
        _require_exact_environment(self.environment_id)
        if _AWS_REGION_RE.fullmatch(self.region) is None:
            raise ValueError("region must be an exact AWS region")
        for field in (
            "location",
            "instance_type",
            "operating_system",
            "tenancy",
            "preinstalled_software",
            "capacity_status",
            "operation",
        ):
            _require_non_empty_string(getattr(self, field), field)
        if self.service_code != "AmazonEC2":
            raise ValueError("service_code must be exactly AmazonEC2")
        if self.currency != "USD":
            raise ValueError("currency must be exactly USD")
        if self.unit != "Hrs":
            raise ValueError("unit must be exactly Hrs")


@dataclass(frozen=True, slots=True)
class PublicEC2Price:
    product_id: str
    term_code: str
    hourly_rate: Decimal
    currency: str = "USD"
    unit: str = "Hrs"

    def __post_init__(self) -> None:
        _require_exact_id(self.product_id, "product_id")
        _require_exact_id(self.term_code, "term_code")
        if (
            not isinstance(self.hourly_rate, Decimal)
            or not self.hourly_rate.is_finite()
            or self.hourly_rate < 0
        ):
            raise ValueError("hourly_rate must be a finite non-negative Decimal")
        if self.currency != "USD" or self.unit != "Hrs":
            raise ValueError("price must use exact USD per Hrs catalog units")


@dataclass(frozen=True, slots=True)
class PublicEC2PriceObservationResult:
    """One exact public catalog match or typed absent/ambiguous/unavailable evidence."""

    observation_id: str
    status: ObservationStatus
    price: PublicEC2Price | None = None
    reason_code: str | None = None

    def __post_init__(self) -> None:
        if self.price is not None and not isinstance(self.price, PublicEC2Price):
            raise TypeError("price must be an exact PublicEC2Price")
        _validate_observation_result(
            observation_id=self.observation_id,
            status=self.status,
            has_value=self.price is not None,
            reason_code=self.reason_code,
        )


@dataclass(frozen=True, slots=True)
class HarborConstructionCommand:
    """Exact Harbor EC2 construction request. This is a protected command."""

    environment_id: str
    image_id: str
    instance_type: str
    subnet_id: str
    security_group_id: str
    root_volume_gib: int
    availability_zone: str
    tags: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class HarborLaunchCommand:
    """Exact Harbor launch request. This is a protected command."""

    environment_id: str
    construction_id: str


@dataclass(frozen=True, slots=True)
class HarborReadinessQuery:
    environment_id: str
    launch_id: str


@dataclass(frozen=True, slots=True)
class HarborSupervisionQuery:
    environment_id: str
    launch_id: str
    deadline: datetime


@dataclass(frozen=True, slots=True)
class HarborTerminationCommand:
    """Irreversible terminate, never stop, request. This is protected."""

    environment_id: str
    resource_id: str


@dataclass(frozen=True, slots=True)
class BrokerSupervisionQuery:
    broker_id: str
    deadline: datetime


@dataclass(frozen=True, slots=True)
class LedgerReservationCommand:
    model_ledger_id: str
    infrastructure_ledger_id: str
    cell_id: str
    attempt_id: str
    model_ceiling: int
    infrastructure_ceiling: int


@dataclass(frozen=True, slots=True)
class LedgerReservationResult:
    reservation_id: str
    model_reserved: int
    infrastructure_reserved: int
    committed: bool


@dataclass(frozen=True, slots=True)
class EvidenceCaptureCommand:
    evidence_manifest_id: str
    event_kind: str
    subject_id: str
    payload_digest: str


@dataclass(frozen=True, slots=True)
class EvidenceCaptureResult:
    evidence_id: str
    captured: bool


@dataclass(frozen=True, slots=True)
class CleanupCommand:
    lifecycle_id: str
    resource_ids: tuple[str, ...]
    deadline: datetime


@dataclass(frozen=True, slots=True)
class CleanupResult:
    lifecycle_id: str
    attempted: tuple[str, ...]
    absent: tuple[str, ...]
    bounded: bool


@dataclass(frozen=True, slots=True)
class ExpiredResourceReapCommand:
    reaper_id: str
    now: datetime
    resource_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReapResult:
    reaper_id: str
    reaped: tuple[str, ...]
    skipped: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ResourceAbsenceQuery:
    resource_id: str
    observed_at: datetime


@dataclass(frozen=True, slots=True)
class ResourceAbsenceResult:
    resource_id: str
    absent: bool
    receipt_id: str


@runtime_checkable
class EphemeralPublicKeyAdmissionPort(Protocol):
    """Protected future capability for one exact key admission."""

    def admit_ephemeral_public_key(
        self, command: EphemeralPublicKeyAdmissionCommand
    ) -> EphemeralPublicKeyAdmissionResult: ...


@runtime_checkable
class EICETunnelOpenPort(Protocol):
    """Protected future capability for one exact EICE tunnel open."""

    def open_eice_tunnel(
        self, command: EICETunnelOpenCommand
    ) -> EICETunnelOpenResult: ...


@runtime_checkable
class EICETunnelReadinessPort(Protocol):
    """Bounded readiness observation with no reconnect or retry behavior."""

    def await_eice_tunnel_readiness(
        self, query: EICETunnelReadinessQuery
    ) -> EICETunnelReadinessResult: ...


@runtime_checkable
class StrictSSHUsePort(Protocol):
    """Strict host-verified SSH use through the already opened local tunnel."""

    def use_strict_ssh(self, command: StrictSSHUseCommand) -> StrictSSHUseResult: ...


@runtime_checkable
class EICETunnelClosePort(Protocol):
    """Bounded close for the exact tunnel, with no alternate cleanup route."""

    def close_eice_tunnel(
        self, command: EICETunnelCloseCommand
    ) -> EICETunnelCloseResult: ...


@runtime_checkable
class AuthorizationObservationPort(Protocol):
    def observe_authorization(self, proposal_id: str) -> AuthorizationObservation: ...


@runtime_checkable
class CoordinatorIdentityObservationPort(Protocol):
    def observe_coordinator_identity(self) -> CoordinatorIdentityObservation: ...


@runtime_checkable
class StandardEC2MetricObservationPort(Protocol):
    """Coordinator-only diagnostic read with no retry or agent fallback."""

    def observe_standard_ec2_metrics(
        self, request: StandardEC2MetricObservationRequest
    ) -> StandardEC2MetricObservationResult: ...


@runtime_checkable
class PublicEC2PriceObservationPort(Protocol):
    """Coordinator-only public catalog read that never infers a price."""

    def observe_public_ec2_price(
        self, request: PublicEC2PriceObservationRequest
    ) -> PublicEC2PriceObservationResult: ...


@runtime_checkable
class HarborConstructionPort(Protocol):
    """Protected live capability. Implementations must be explicitly injected."""

    def construct_harbor(self, command: HarborConstructionCommand) -> str: ...


@runtime_checkable
class HarborLaunchPort(Protocol):
    """Protected live capability. Launch is never implicit in construction."""

    def launch_harbor(self, command: HarborLaunchCommand) -> str: ...


@runtime_checkable
class HarborReadinessPort(Protocol):
    """Protected capability for the exact readiness check."""

    def await_harbor_readiness(self, query: HarborReadinessQuery) -> bool: ...


@runtime_checkable
class HarborSupervisionPort(Protocol):
    """Protected capability for bounded supervision, not broad retries."""

    def supervise_harbor(self, query: HarborSupervisionQuery) -> bool: ...


@runtime_checkable
class HarborTerminatePort(Protocol):
    """Protected capability. The only permitted lifecycle cleanup is terminate."""

    def terminate_harbor(self, command: HarborTerminationCommand) -> None: ...


@runtime_checkable
class BrokerSupervisionPort(Protocol):
    """Credential-free broker supervision. OAuth material is not a port input."""

    def supervise_broker(self, query: BrokerSupervisionQuery) -> bool: ...


@runtime_checkable
class AtomicLedgerReservationPort(Protocol):
    """Protected accounting capability for one atomic model/infrastructure reserve."""

    def reserve_atomically(
        self, command: LedgerReservationCommand
    ) -> LedgerReservationResult: ...


@runtime_checkable
class DeterministicClockPort(Protocol):
    def now(self) -> datetime: ...


@runtime_checkable
class EvidenceCapturePort(Protocol):
    def capture_evidence(
        self, command: EvidenceCaptureCommand
    ) -> EvidenceCaptureResult: ...


@runtime_checkable
class BoundedCleanupPort(Protocol):
    """Protected capability with an explicit finite deadline."""

    def cleanup_bounded(self, command: CleanupCommand) -> CleanupResult: ...


@runtime_checkable
class ExpiredResourceReapingPort(Protocol):
    """Independent protected reaper, separate from coordinator supervision."""

    def reap_expired(self, command: ExpiredResourceReapCommand) -> ReapResult: ...


@runtime_checkable
class ResourceAbsencePort(Protocol):
    def observe_resource_absence(
        self, query: ResourceAbsenceQuery
    ) -> ResourceAbsenceResult: ...


@dataclass(frozen=True, slots=True)
class FakeStandardEC2MetricObservationPort:
    """Repository-local deterministic metric fake with zero external I/O.

    An unconfigured exact request returns stable unavailable evidence. Each call
    performs one bounded in-memory lookup and offers no retry or fallback path.
    """

    responses: tuple[
        tuple[StandardEC2MetricObservationRequest, StandardEC2MetricObservationResult],
        ...,
    ] = ()

    def __post_init__(self) -> None:
        configured_cases: set[StandardEC2MetricObservationRequest] = set()
        for request, result in self.responses:
            if not isinstance(request, StandardEC2MetricObservationRequest):
                raise TypeError("metric fake keys must be exact metric requests")
            if not isinstance(result, StandardEC2MetricObservationResult):
                raise TypeError("metric fake values must be exact metric results")
            if request.observation_id != result.observation_id:
                raise ValueError("metric fake request and result identities must agree")
            if request in configured_cases:
                raise ValueError("metric fake requests must be unique")
            configured_cases.add(request)

    def observe_standard_ec2_metrics(
        self, request: StandardEC2MetricObservationRequest
    ) -> StandardEC2MetricObservationResult:
        if not isinstance(request, StandardEC2MetricObservationRequest):
            raise TypeError("request must be an exact metric observation request")
        for expected, result in self.responses:
            if request == expected:
                return result
        return StandardEC2MetricObservationResult(
            observation_id=request.observation_id,
            status=ObservationStatus.UNAVAILABLE,
            reason_code="PRIVATE-EICE-METRICS-UNAVAILABLE",
        )


@dataclass(frozen=True, slots=True)
class FakePublicEC2PriceObservationPort:
    """Repository-local deterministic price fake with no inferred match."""

    responses: tuple[
        tuple[PublicEC2PriceObservationRequest, PublicEC2PriceObservationResult], ...
    ] = ()

    def __post_init__(self) -> None:
        configured_cases: set[PublicEC2PriceObservationRequest] = set()
        for request, result in self.responses:
            if not isinstance(request, PublicEC2PriceObservationRequest):
                raise TypeError("price fake keys must be exact price requests")
            if not isinstance(result, PublicEC2PriceObservationResult):
                raise TypeError("price fake values must be exact price results")
            if request.observation_id != result.observation_id:
                raise ValueError("price fake request and result identities must agree")
            if request in configured_cases:
                raise ValueError("price fake requests must be unique")
            configured_cases.add(request)

    def observe_public_ec2_price(
        self, request: PublicEC2PriceObservationRequest
    ) -> PublicEC2PriceObservationResult:
        if not isinstance(request, PublicEC2PriceObservationRequest):
            raise TypeError("request must be an exact price observation request")
        for expected, result in self.responses:
            if request == expected:
                return result
        return PublicEC2PriceObservationResult(
            observation_id=request.observation_id,
            status=ObservationStatus.UNAVAILABLE,
            reason_code="PRIVATE-EICE-PRICE-UNAVAILABLE",
        )


# Public-IP EC2 smoke ports remain declarative and adapter-free.  These request
# and response records intentionally contain only immutable values and facts.
# They neither authorize an operation nor construct an AWS client.


def _require_public_binding(binding: ImmutableSmokeBinding) -> None:
    if not isinstance(binding, ImmutableSmokeBinding):
        raise TypeError("binding must be an exact ImmutableSmokeBinding")


def _require_default_network(observation: DefaultNetworkObservation) -> None:
    if not isinstance(observation, DefaultNetworkObservation):
        raise TypeError("network must be an exact DefaultNetworkObservation")


def _require_coordinator_cidr(binding: CoordinatorCIDRBinding) -> None:
    if not isinstance(binding, CoordinatorCIDRBinding):
        raise TypeError("coordinator_cidr must be an exact CoordinatorCIDRBinding")


def _require_run_resources(resources: RunOwnedResourceSet) -> None:
    if not isinstance(resources, RunOwnedResourceSet):
        raise TypeError("resources must be an exact RunOwnedResourceSet")


def _require_public_binding_id(binding_id: str) -> None:
    prefix = f"{ImmutableSmokeBinding.identity_kind}:sha256:"
    if (
        not isinstance(binding_id, str)
        or not binding_id.startswith(prefix)
        or _DIGEST_RE.fullmatch(
            binding_id.removeprefix(f"{ImmutableSmokeBinding.identity_kind}:")
        )
        is None
    ):
        raise ValueError("binding_id must be an exact immutable public-smoke identity")


def _require_aws_scope(account_id: str, region: str) -> None:
    if _AWS_ACCOUNT_RE.fullmatch(account_id) is None:
        raise ValueError("account_id must be an exact 12-digit AWS account ID")
    if _AWS_REGION_RE.fullmatch(region) is None:
        raise ValueError("region must be an exact AWS region")


def _require_resource_id(resource_id: str, field: str = "resource_id") -> None:
    if (
        not isinstance(resource_id, str)
        or _EXACT_ID_RE.fullmatch(resource_id) is None
        or not resource_id.startswith(("i-", "vol-", "eni-", "key-", "sg-"))
    ):
        raise ValueError(f"{field} must be an exact ephemeral AWS resource ID")


def _require_resource_ids(resource_ids: tuple[str, ...], field: str) -> None:
    if (
        not isinstance(resource_ids, tuple)
        or not resource_ids
        or len(resource_ids) != len(set(resource_ids))
    ):
        raise ValueError(f"{field} must be a non-empty tuple of unique resource IDs")
    for resource_id in resource_ids:
        _require_resource_id(resource_id, field)


@dataclass(frozen=True, slots=True)
class AccountRegionVerificationRequest:
    """Verify the caller-visible AWS scope before any narrower observation."""

    binding: ImmutableSmokeBinding
    deadline: datetime

    def __post_init__(self) -> None:
        _require_public_binding(self.binding)
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class AccountRegionVerificationResult:
    """Factual account and region reported by an injected verifier."""

    binding_id: str
    account_id: str
    region: str
    observed_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        _require_aws_scope(self.account_id, self.region)
        _require_deadline(self.observed_at)


@dataclass(frozen=True, slots=True)
class DefaultNetworkObservationRequest:
    """Read existing default-network facts after exact scope verification."""

    binding: ImmutableSmokeBinding
    verified_scope: AccountRegionVerificationResult
    deadline: datetime

    def __post_init__(self) -> None:
        _require_public_binding(self.binding)
        if not isinstance(self.verified_scope, AccountRegionVerificationResult):
            raise TypeError("verified_scope must be an exact verification result")
        if self.verified_scope.binding_id != self.binding.id:
            raise ValueError("verified_scope must reference the exact binding")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class DefaultNetworkObservationResult:
    """One validated, read-only default VPC and subnet observation."""

    binding_id: str
    network: DefaultNetworkObservation
    observed_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        _require_default_network(self.network)
        if self.network.to_dict()["binding_id"] != self.binding_id:
            raise ValueError("network must reference the exact binding")
        _require_deadline(self.observed_at)


@dataclass(frozen=True, slots=True)
class CoordinatorAddressBindingRequest:
    """Request one fresh coordinator-current IPv4 /32 observation."""

    binding: ImmutableSmokeBinding
    deadline: datetime

    def __post_init__(self) -> None:
        _require_public_binding(self.binding)
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class CoordinatorAddressBindingResult:
    """Factual immutable /32 binding returned by an injected observer."""

    binding_id: str
    coordinator_cidr: CoordinatorCIDRBinding
    observed_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        _require_coordinator_cidr(self.coordinator_cidr)
        if self.coordinator_cidr.to_dict()["binding_id"] != self.binding_id:
            raise ValueError("coordinator_cidr must reference the exact binding")
        _require_deadline(self.observed_at)


@dataclass(frozen=True, slots=True)
class PublicKeyImportRequest:
    """Import one reviewed public key. Private key material is never accepted."""

    binding: ImmutableSmokeBinding
    public_key_openssh: str
    public_key_sha256: str
    deadline: datetime

    def __post_init__(self) -> None:
        _require_public_binding(self.binding)
        _require_non_empty_string(self.public_key_openssh, "public_key_openssh")
        if not self.public_key_openssh.startswith(("ssh-ed25519 ", "ssh-rsa ")):
            raise ValueError(
                "public_key_openssh must be an explicit OpenSSH public key"
            )
        if _DIGEST_RE.fullmatch(self.public_key_sha256) is None:
            raise ValueError("public_key_sha256 must be an exact SHA-256 digest")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class PublicKeyImportResult:
    """Factual identity of the imported ephemeral public key."""

    binding_id: str
    key_pair_id: str
    key_fingerprint: str
    imported_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        _require_resource_id(self.key_pair_id, "key_pair_id")
        if not self.key_pair_id.startswith("key-"):
            raise ValueError("key_pair_id must identify an ephemeral key pair")
        _require_non_empty_string(self.key_fingerprint, "key_fingerprint")
        _require_deadline(self.imported_at)


@dataclass(frozen=True, slots=True)
class PublicEC2LaunchRequest:
    """Launch the exact reviewed public-smoke manifest with no fallback fields."""

    binding: ImmutableSmokeBinding
    network: DefaultNetworkObservation
    coordinator_cidr: CoordinatorCIDRBinding
    key_pair_id: str
    launch_manifest_id: str
    deadline: datetime

    def __post_init__(self) -> None:
        _require_public_binding(self.binding)
        _require_default_network(self.network)
        _require_coordinator_cidr(self.coordinator_cidr)
        if self.network.to_dict()["binding_id"] != self.binding.id:
            raise ValueError("network must reference the exact binding")
        if self.coordinator_cidr.to_dict()["binding_id"] != self.binding.id:
            raise ValueError("coordinator_cidr must reference the exact binding")
        _require_resource_id(self.key_pair_id, "key_pair_id")
        if not self.key_pair_id.startswith("key-"):
            raise ValueError("key_pair_id must identify an ephemeral key pair")
        _require_exact_id(self.launch_manifest_id, "launch_manifest_id")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class PublicEC2LaunchResult:
    """Factual run-owned resource set and public address created by launch."""

    binding_id: str
    resources: RunOwnedResourceSet
    public_ipv4: str
    launched_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        _require_run_resources(self.resources)
        if self.resources.to_dict()["binding_id"] != self.binding_id:
            raise ValueError("resources must reference the exact binding")
        try:
            IPv4Address(self.public_ipv4)
        except ValueError as exc:
            raise ValueError("public_ipv4 must be one explicit IPv4 address") from exc
        _require_deadline(self.launched_at)


@dataclass(frozen=True, slots=True)
class PublicEC2TerminationRequest:
    """Terminate, never stop, the exact run-owned instance."""

    binding: ImmutableSmokeBinding
    resources: RunOwnedResourceSet
    deadline: datetime

    def __post_init__(self) -> None:
        _require_public_binding(self.binding)
        _require_run_resources(self.resources)
        if self.resources.to_dict()["binding_id"] != self.binding.id:
            raise ValueError("resources must reference the exact binding")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class PublicEC2TerminationResult:
    """Factual post-termination instance state."""

    binding_id: str
    instance_id: str
    state: str
    observed_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        _require_resource_id(self.instance_id, "instance_id")
        if not self.instance_id.startswith("i-"):
            raise ValueError("instance_id must identify an EC2 instance")
        if self.state not in {"shutting-down", "terminated", "absent"}:
            raise ValueError("state must be a factual terminal instance state")
        _require_deadline(self.observed_at)


@dataclass(frozen=True, slots=True)
class PublicEC2DependencyCleanupRequest:
    """Delete only exact run-owned dependencies after instance termination."""

    binding: ImmutableSmokeBinding
    resources: RunOwnedResourceSet
    resource_ids: tuple[str, ...]
    deadline: datetime

    def __post_init__(self) -> None:
        _require_public_binding(self.binding)
        _require_run_resources(self.resources)
        if self.resources.to_dict()["binding_id"] != self.binding.id:
            raise ValueError("resources must reference the exact binding")
        _require_resource_ids(self.resource_ids, "resource_ids")
        resource_data = self.resources.to_dict()
        permitted = {
            *resource_data["volume_ids"],
            *resource_data["network_interface_ids"],
            resource_data["ephemeral_key_id"],
            resource_data["security_group_id"],
        }
        if not set(self.resource_ids) <= permitted:
            raise ValueError("resource_ids must be exact run-owned dependencies")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class PublicEC2DependencyCleanupResult:
    """Factual deleted and residual dependency identifiers."""

    binding_id: str
    deleted_resource_ids: tuple[str, ...]
    residual_resource_ids: tuple[str, ...]
    observed_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        for field, values in (
            ("deleted_resource_ids", self.deleted_resource_ids),
            ("residual_resource_ids", self.residual_resource_ids),
        ):
            if not isinstance(values, tuple) or len(values) != len(set(values)):
                raise ValueError(f"{field} must be a tuple of unique resource IDs")
            for resource_id in values:
                _require_resource_id(resource_id, field)
        if set(self.deleted_resource_ids) & set(self.residual_resource_ids):
            raise ValueError(
                "deleted and residual resource identifiers must be disjoint"
            )
        _require_deadline(self.observed_at)


@dataclass(frozen=True, slots=True)
class PublicEC2ResourceObservationRequest:
    """Observe only the exact closed run-owned resource set."""

    binding: ImmutableSmokeBinding
    resources: RunOwnedResourceSet
    resource_ids: tuple[str, ...]
    deadline: datetime

    def __post_init__(self) -> None:
        _require_public_binding(self.binding)
        _require_run_resources(self.resources)
        if self.resources.to_dict()["binding_id"] != self.binding.id:
            raise ValueError("resources must reference the exact binding")
        _require_resource_ids(self.resource_ids, "resource_ids")
        resource_data = self.resources.to_dict()
        permitted = {
            resource_data["instance_id"],
            *resource_data["volume_ids"],
            *resource_data["network_interface_ids"],
            resource_data["ephemeral_key_id"],
            resource_data["security_group_id"],
        }
        if not set(self.resource_ids) <= permitted:
            raise ValueError("resource_ids must belong to the exact run-owned set")
        _require_deadline(self.deadline)


@dataclass(frozen=True, slots=True)
class PublicEC2ResourceFact:
    """One factual existence and attachment observation."""

    resource_id: str
    exists: bool
    attached_resource_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_resource_id(self.resource_id)
        if not isinstance(self.exists, bool):
            raise TypeError("exists must be a boolean")
        if not isinstance(self.attached_resource_ids, tuple) or len(
            self.attached_resource_ids
        ) != len(set(self.attached_resource_ids)):
            raise ValueError("attached_resource_ids must be a tuple of unique IDs")
        for resource_id in self.attached_resource_ids:
            _require_resource_id(resource_id, "attached_resource_ids")
        if not self.exists and self.attached_resource_ids:
            raise ValueError("an absent resource cannot report attachments")


@dataclass(frozen=True, slots=True)
class PublicEC2ResourceObservationResult:
    """Factual observations for each requested run-owned resource."""

    binding_id: str
    facts: tuple[PublicEC2ResourceFact, ...]
    observed_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        if (
            not isinstance(self.facts, tuple)
            or not self.facts
            or any(not isinstance(fact, PublicEC2ResourceFact) for fact in self.facts)
            or len({fact.resource_id for fact in self.facts}) != len(self.facts)
        ):
            raise ValueError("facts must be a non-empty tuple of unique resource facts")
        _require_deadline(self.observed_at)


@dataclass(frozen=True, slots=True)
class PublicEC2AbsenceCheckRequest:
    """Check zero-resource absence for the exact run-owned set."""

    observation_request: PublicEC2ResourceObservationRequest

    def __post_init__(self) -> None:
        if not isinstance(
            self.observation_request, PublicEC2ResourceObservationRequest
        ):
            raise TypeError("observation_request must be an exact resource request")


@dataclass(frozen=True, slots=True)
class PublicEC2AbsenceCheckResult:
    """Factual partition of absent and still-present resource identifiers."""

    binding_id: str
    absent_resource_ids: tuple[str, ...]
    present_resource_ids: tuple[str, ...]
    observed_at: datetime

    def __post_init__(self) -> None:
        _require_public_binding_id(self.binding_id)
        for field, values in (
            ("absent_resource_ids", self.absent_resource_ids),
            ("present_resource_ids", self.present_resource_ids),
        ):
            if not isinstance(values, tuple) or len(values) != len(set(values)):
                raise ValueError(f"{field} must be a tuple of unique resource IDs")
            for resource_id in values:
                _require_resource_id(resource_id, field)
        if set(self.absent_resource_ids) & set(self.present_resource_ids):
            raise ValueError("absent and present resource identifiers must be disjoint")
        _require_deadline(self.observed_at)


@runtime_checkable
class AccountRegionVerificationPort(Protocol):
    def verify_account_region(
        self, request: AccountRegionVerificationRequest
    ) -> AccountRegionVerificationResult: ...


@runtime_checkable
class DefaultNetworkObservationPort(Protocol):
    def observe_default_network(
        self, request: DefaultNetworkObservationRequest
    ) -> DefaultNetworkObservationResult: ...


@runtime_checkable
class CoordinatorAddressBindingPort(Protocol):
    def bind_coordinator_address(
        self, request: CoordinatorAddressBindingRequest
    ) -> CoordinatorAddressBindingResult: ...


@runtime_checkable
class PublicKeyImportPort(Protocol):
    def import_public_key(
        self, request: PublicKeyImportRequest
    ) -> PublicKeyImportResult: ...


@runtime_checkable
class PublicEC2LaunchPort(Protocol):
    def launch_public_ec2(
        self, request: PublicEC2LaunchRequest
    ) -> PublicEC2LaunchResult: ...


@runtime_checkable
class PublicEC2TerminationPort(Protocol):
    def terminate_public_ec2(
        self, request: PublicEC2TerminationRequest
    ) -> PublicEC2TerminationResult: ...


@runtime_checkable
class PublicEC2DependencyCleanupPort(Protocol):
    def cleanup_public_ec2_dependencies(
        self, request: PublicEC2DependencyCleanupRequest
    ) -> PublicEC2DependencyCleanupResult: ...


@runtime_checkable
class PublicEC2ResourceObservationPort(Protocol):
    def observe_public_ec2_resources(
        self, request: PublicEC2ResourceObservationRequest
    ) -> PublicEC2ResourceObservationResult: ...


@runtime_checkable
class PublicEC2AbsenceCheckPort(Protocol):
    def check_public_ec2_absence(
        self, request: PublicEC2AbsenceCheckRequest
    ) -> PublicEC2AbsenceCheckResult: ...


@dataclass(frozen=True, slots=True)
class PublicEC2CleanupPortSet:
    """Dependency-injected public cleanup capabilities only.

    There are intentionally no VPC, subnet, route, internet-gateway, default
    security-group, stop, hibernate, retry, replacement, or broad-delete
    methods in this capability set.  Implementations are supplied by a later
    separately authorized adapter and are never constructed during import.
    """

    terminate_public_ec2: Callable[
        [PublicEC2TerminationRequest], PublicEC2TerminationResult
    ]
    cleanup_public_ec2_dependencies: Callable[
        [PublicEC2DependencyCleanupRequest], PublicEC2DependencyCleanupResult
    ]
    observe_public_ec2_resources: Callable[
        [PublicEC2ResourceObservationRequest], PublicEC2ResourceObservationResult
    ]
    check_public_ec2_absence: Callable[
        [PublicEC2AbsenceCheckRequest], PublicEC2AbsenceCheckResult
    ]

    @classmethod
    def from_object(cls, value: object) -> PublicEC2CleanupPortSet:
        methods: dict[str, object] = {}
        for name in (
            "terminate_public_ec2",
            "cleanup_public_ec2_dependencies",
            "observe_public_ec2_resources",
            "check_public_ec2_absence",
        ):
            method = getattr(value, name, None)
            if not callable(method):
                raise TypeError(f"missing public cleanup port: {name}")
            methods[name] = method
        return cls(
            terminate_public_ec2=methods["terminate_public_ec2"],  # type: ignore[arg-type]
            cleanup_public_ec2_dependencies=methods[  # type: ignore[arg-type]
                "cleanup_public_ec2_dependencies"
            ],
            observe_public_ec2_resources=methods[  # type: ignore[arg-type]
                "observe_public_ec2_resources"
            ],
            check_public_ec2_absence=methods["check_public_ec2_absence"],  # type: ignore[arg-type]
        )


PublicEC2CleanupPorts = PublicEC2CleanupPortSet
