"""Cost-cap guidance shared by offline admission and pre-dispatch budget denials.

The broker reserves every request's worst case (its input bytes plus the whole
per-request output allowance, at the catalog's highest rates) against the
API-equivalent cost cap before it dispatches. A cap below that reservation
refuses the very first request. These helpers compute that minimum with the
broker's own formula so the operator learns the exact flag and amount to set,
before any effect and again in a retained denial.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from decimal import ROUND_CEILING, Decimal
from typing import Any, Final

from codequalitybench.profiles import REPOSITORY_COST_CEILING_USD

PREFLIGHT_PROMPT: Final = "Reply with exactly FFB_PREFLIGHT_OK."
_CENT: Final = Decimal("0.01")
_MILLION: Final = Decimal(1_000_000)


def preflight_input_bytes() -> int:
    """The broker's input bound for the attempt-zero preflight request."""
    messages = [{"role": "user", "content": PREFLIGHT_PROMPT}]
    return len(json.dumps(messages, sort_keys=True, separators=(",", ":")).encode())


def worst_case_request_cost(
    *,
    input_bytes: int,
    output_tokens: int,
    input_per_million: Decimal,
    output_per_million: Decimal,
) -> Decimal:
    """The broker's pre-dispatch cost reservation for one request."""
    return (
        Decimal(input_bytes) * input_per_million
        + Decimal(output_tokens) * output_per_million
    ) / _MILLION


def minimum_cap_usd(worst_case: Decimal) -> Decimal:
    """The smallest whole-cent cap that admits ``worst_case`` as one request."""
    return worst_case.quantize(_CENT, rounding=ROUND_CEILING)


def cap_guidance(worst_case: Decimal) -> str:
    """Name the flag and amount that admit one worst-case request."""
    minimum = minimum_cap_usd(worst_case)
    if minimum > REPOSITORY_COST_CEILING_USD:
        return (
            f"one worst-case request needs an API-equivalent cap of at least "
            f"{format(minimum, 'f')} USD, above the repository ceiling "
            f"{REPOSITORY_COST_CEILING_USD}; lower --max-output-tokens-per-request"
        )
    return (
        f"pass --api-equivalent-usd {format(minimum, 'f')} or more (profile "
        "field limits.api_equivalent_usd) to admit one worst-case request; the "
        "broker reserves each request's worst case on top of the cost already "
        "spent, so leave headroom for a multi-request run"
    )


def preflight_denial_reason(receipt: Mapping[str, Any]) -> str:
    """A truthful one-line reason for a retained pre-dispatch budget denial."""
    reason = receipt["reason"]
    projected = receipt["projected"]["cost_usd"]
    cap = receipt["ceilings"]["cost_usd"]
    text = (
        f"pre-dispatch-budget-denial: {reason}; no provider request was "
        "dispatched, so no source, grade or judge verdict exists"
    )
    if reason == "api-equivalent-cost-limit" and projected is not None:
        text += (
            f"; projected {projected} USD exceeds the {cap} USD cap: "
            + cap_guidance(Decimal(projected))
        )
    return text


def require_cap_admits_one_request(
    request: Mapping[str, Any], pricing: Mapping[str, Any]
) -> None:
    """Refuse a request whose cost cap cannot admit its first worst-case request.

    This is a lower bound (preflight input only), so it never refuses a run the
    broker's preflight would admit.
    """
    limits = request["limits"]
    input_bytes = preflight_input_bytes()
    output_tokens = min(
        int(limits["max_output_tokens_per_request"]),
        max(int(limits["total_reported_tokens"]) - input_bytes, 0),
    )
    worst_case = worst_case_request_cost(
        input_bytes=input_bytes,
        output_tokens=output_tokens,
        input_per_million=Decimal(str(pricing["input_per_million"])),
        output_per_million=Decimal(str(pricing["output_per_million"])),
    )
    cap = Decimal(str(limits["api_equivalent_usd"]))
    if worst_case > cap:
        raise ValueError(
            f"api_equivalent_usd {format(cap, 'f')} cannot admit one request of "
            f"{request['model']}: the broker reserves {format(worst_case, 'f')} USD "
            f"({output_tokens} max output tokens at "
            f"{pricing['output_per_million']} USD per million) before dispatch; "
            + cap_guidance(worst_case)
        )
