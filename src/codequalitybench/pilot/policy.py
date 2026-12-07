from __future__ import annotations

"""Exact selector for the sole current private pilot policy.

Selection is pure and offline. It does not discover providers, inspect
credentials, reserve attempts, or start execution machinery.
"""

from collections.abc import Mapping

from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_ID as PRIVATE_PILOT_ID,
)
from codequalitybench.pilot.live_policy import (
    LIVE_PILOT_POLICY as PRIVATE_PILOT_POLICY,
)
from codequalitybench.validation.private_pilot_contract import (
    PREPARED_TASK_IDS,
    AuthorizedCell,
)


class PilotDenied(ValueError):
    """Raised before side effects when a request is outside the policy."""


CURRENT_POLICY_ID = PRIVATE_PILOT_ID


def select_policy(policy_id: object, policy_digest: object) -> None:
    """Require the one literal policy identity and its exact canonical digest."""

    if policy_id != CURRENT_POLICY_ID:
        raise PilotDenied("policy_id must equal 'private-pilot-v1'")
    if policy_digest != PRIVATE_PILOT_POLICY.digest:
        raise PilotDenied("policy_digest does not match private-pilot-v1")


def select_cell(request: Mapping[str, object]) -> AuthorizedCell:
    """Select an eligible cell for offline validation, never execution authority.

    Preserve the ten-cell projection, but intersect it with constitutional task
    eligibility. This does not create a reduced matrix or refresh any approval.
    """

    fields = set(AuthorizedCell.__dataclass_fields__)
    if set(request) != fields:
        raise PilotDenied("authorized cell must contain the exact closed field set")
    try:
        cell = AuthorizedCell(**request)  # type: ignore[arg-type]
    except TypeError as exc:
        raise PilotDenied("authorized cell is malformed") from exc
    if cell not in PRIVATE_PILOT_POLICY.cells:
        raise PilotDenied("cell is not authorized by the live Luna policy")
    if cell.task_id not in PREPARED_TASK_IDS:
        raise PilotDenied(
            "cell is constitutionally ineligible; no fallback is permitted"
        )
    return cell


def validate_manifest(manifest: Mapping[str, object]) -> None:
    """Compatibility validator for callers that submit a flat cell manifest."""

    policy_id = manifest.get("policy_id", manifest.get("pilot_id"))
    policy_digest = manifest.get("policy_digest")
    select_policy(policy_id, policy_digest)
    cell_fields = set(AuthorizedCell.__dataclass_fields__)
    cell = {key: value for key, value in manifest.items() if key in cell_fields}
    select_cell(cell)


__all__ = [
    "CURRENT_POLICY_ID",
    "PilotDenied",
    "select_cell",
    "select_policy",
    "validate_manifest",
]
