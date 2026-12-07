"""Narrow dependency-injected ports for one private Harbor run.

This module defines capability shapes only. It intentionally contains no concrete
adapters, credential access, network access, cloud clients, runtime construction,
or execution authority. Importing it is deterministic and side-effect free.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class PolicyLoaderPort(Protocol):
    """Load non-authorizing safety-policy data for offline admission checks."""

    def load_policy(self) -> Mapping[str, Any]: ...


@runtime_checkable
class ExternalAuthorityLoaderPort(Protocol):
    """Retrieve the single external authority candidate bound to a request."""

    def retrieve_authority(self, request_id: str) -> Mapping[str, Any] | None: ...


@runtime_checkable
class AuthorityVerifierPort(Protocol):
    """Verify an externally issued authority candidate without deriving authority."""

    def verify_authority(self, authority: Mapping[str, Any]) -> bool: ...


@runtime_checkable
class ClockPort(Protocol):
    """Provide injected wall-clock and monotonic time observations."""

    def now_utc(self) -> str: ...

    def monotonic_seconds(self) -> float: ...


@runtime_checkable
class IdentityPort(Protocol):
    """Derive an immutable identity from canonical, non-secret input data."""

    def derive_identity(self, kind: str, value: Mapping[str, Any]) -> str: ...


@runtime_checkable
class ReplayReservationPort(Protocol):
    """Atomically reserve one authority and attempt pair against replay."""

    def reserve_once(self, authority_id: str, attempt_id: str) -> bool: ...


@runtime_checkable
class BudgetLedgerPort(Protocol):
    """Reserve one attempt only when every independent finite budget permits it."""

    def reserve_attempt(self, attempt_id: str, budgets: Mapping[str, Any]) -> bool: ...


@runtime_checkable
class ProtectedLifecyclePort(Protocol):
    """Run the single protected attempt after all admission gates pass."""

    def run_attempt(self, attempt_id: str, terminal_path: str) -> Mapping[str, Any]: ...


@runtime_checkable
class TerminationPort(Protocol):
    """Terminate all owned resources without exposing stop or hibernate operations."""

    def terminate(self, resource_ids: Sequence[str]) -> Mapping[str, str]: ...


@runtime_checkable
class ResourceObservationPort(Protocol):
    """Observe whether every owned resource is absent after termination."""

    def observe_absence(self, resource_ids: Sequence[str]) -> Mapping[str, str]: ...


@runtime_checkable
class EvidencePort(Protocol):
    """Persist immutable terminal evidence and return its derived identity."""

    def persist_evidence(self, evidence: Mapping[str, Any]) -> str: ...
