"""Immutable capture policy inputs and evidence completeness decisions.

This module is deterministic and side-effect free. It expands policy-owned
obligations without consulting runners, storage, providers, or ambient state.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from codequalitybench.evidence.models import (
    EvidenceObligation,
    EvidenceState,
    ObligationKind,
    ResolutionReference,
)

_CAPTURE_POLICY_ID = re.compile(r"^ffb:capture-policy:sha256:[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class EvidenceLimits:
    """Finite pre-acceptance byte and count limits bound into a policy."""

    per_file_bytes: int
    per_category_bytes: int
    per_cell_bytes: int
    per_study_bytes: int
    per_category_count: int
    per_cell_count: int
    per_study_count: int

    def __post_init__(self) -> None:
        for name in self.__slots__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a finite non-negative integer")
        if not (
            self.per_file_bytes
            <= self.per_category_bytes
            <= self.per_cell_bytes
            <= self.per_study_bytes
        ):
            raise ValueError("byte limits must be monotonic from file through study")
        if not (self.per_category_count <= self.per_cell_count <= self.per_study_count):
            raise ValueError(
                "count limits must be monotonic from category through study"
            )


@dataclass(frozen=True, slots=True)
class CapturePolicy:
    """Identity-bound ordered mandatory obligations and collection limits."""

    id: str
    mandatory_obligations: tuple[ObligationKind, ...]
    limits: EvidenceLimits

    def __post_init__(self) -> None:
        if _CAPTURE_POLICY_ID.fullmatch(self.id) is None:
            raise ValueError("id must be an immutable capture-policy identity")
        normalized = tuple(ObligationKind(item) for item in self.mandatory_obligations)
        if not normalized:
            raise ValueError("capture policy requires at least one obligation")
        if len(normalized) != len(set(normalized)):
            raise ValueError("mandatory obligations must be unique")
        object.__setattr__(self, "mandatory_obligations", normalized)
        if not isinstance(self.limits, EvidenceLimits):
            raise TypeError("limits must be typed EvidenceLimits")


def expand_obligations(
    policy: CapturePolicy,
    resolutions: Mapping[ObligationKind, ResolutionReference],
    *,
    unresolved_states: Mapping[ObligationKind, EvidenceState | str] | None = None,
) -> tuple[EvidenceObligation, ...]:
    """Expand exactly the policy-owned obligation inventory in declared order."""

    normalized_resolutions = {
        ObligationKind(key): value for key, value in resolutions.items()
    }
    expected = set(policy.mandatory_obligations)
    if set(normalized_resolutions) != expected:
        missing = expected - set(normalized_resolutions)
        detail = "missing" if missing else "extra"
        raise ValueError(
            f"obligation resolutions do not match capture policy: {detail}"
        )

    normalized_states = {
        ObligationKind(key): EvidenceState(value)
        for key, value in (unresolved_states or {}).items()
    }
    if not set(normalized_states) <= expected:
        raise ValueError("unresolved state refers to an undeclared obligation")

    obligations: list[EvidenceObligation] = []
    for kind in policy.mandatory_obligations:
        resolution = normalized_resolutions[kind]
        if not isinstance(resolution, ResolutionReference):
            raise TypeError("every obligation requires one typed resolution")
        if resolution.resolution_kind == "missing-evidence":
            state = normalized_states.get(kind, EvidenceState.MISSING)
            if state is EvidenceState.COMPLETE:
                raise ValueError("missing evidence cannot be declared complete")
        else:
            if kind in normalized_states:
                raise ValueError("resolved evidence cannot carry an unresolved state")
            state = EvidenceState.COMPLETE
        obligations.append(
            EvidenceObligation(
                obligation_kind=kind,
                required=True,
                state=state,
                resolution=resolution,
            )
        )
    return tuple(obligations)


_STATE_PRECEDENCE = (
    EvidenceState.INVALID,
    EvidenceState.CLEANUP_PENDING,
    EvidenceState.UNAVAILABLE,
    EvidenceState.REJECTED,
    EvidenceState.PARTIAL,
    EvidenceState.MISSING,
)


def compute_evidence_state(
    obligations: Sequence[EvidenceObligation],
) -> EvidenceState:
    """Compute deterministic aggregate evidence state without reading run status."""

    required = tuple(item for item in obligations if item.required)
    if not required:
        raise ValueError("at least one mandatory obligation is required")
    states = {EvidenceState(item.state) for item in required}
    if states == {EvidenceState.COMPLETE}:
        return EvidenceState.COMPLETE
    for state in _STATE_PRECEDENCE:
        if state in states:
            return state
    raise ValueError("mandatory obligation has an unsupported evidence state")


def require_consistent_evidence_state(
    obligations: Sequence[EvidenceObligation], claimed_state: EvidenceState | str
) -> EvidenceState:
    """Reject producer-selected completeness that disagrees with policy resolution."""

    computed = compute_evidence_state(obligations)
    if computed is not EvidenceState(claimed_state):
        raise ValueError("claimed evidence state does not match mandatory obligations")
    return computed
