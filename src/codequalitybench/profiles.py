from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

PROFILE_EFFORTS = ("low", "medium", "high", "xhigh", "max")
LIMIT_FIELDS = (
    "wall_seconds",
    "provider_requests",
    "total_reported_tokens",
    "output_plus_reasoning_tokens",
    "max_output_tokens_per_request",
    "api_equivalent_usd",
)
_PROFILE_FIELDS = frozenset({"reasoning_effort", "limits"})
_LIMIT_FIELDS = frozenset(LIMIT_FIELDS)
_DECIMAL_STRING = re.compile(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z")
_DEFAULT_LIMITS: dict[str, int | str] = {
    "wall_seconds": 900,
    "provider_requests": 10,
    "total_reported_tokens": 100_000,
    "output_plus_reasoning_tokens": 20_000,
    "max_output_tokens_per_request": 8192,
    "api_equivalent_usd": "5.00",
}
_FUTURE_SESSION_TOTALS = {
    "simple": 2_400_000,
    "medium": 2_400_000,
    # NetworkX is assessed upper-medium but remains in the medium budget tier.
    "upper-medium": 2_400_000,
    "hard": 3_600_000,
}
_FUTURE_REPOSITORY_WALL_SECONDS = 3_600
_FUTURE_REPOSITORY_PROVIDER_REQUESTS = 62
_FUTURE_MODEL_MAX_OUTPUT_TOKENS = {
    "gpt-5.6-luna": 128_000,
    "gpt-5.6-sol": 128_000,
    "gpt-5.6-terra": 128_000,
    "gpt-6-astra": 128_000,
    "gpt-6.2-astra": 128_000,
    "gpt-6.3-astra": 128_000,
    "gpt-6-luna": 128_000,
    "gpt-6-sol": 128_000,
    "gpt-6.1-sol": 128_000,
    # Installed pi-ai Anthropic catalog maxTokens.
    "claude-opus-5-5": 128_000,
    # Smallest max_completion_tokens among the OpenRouter providers the broker
    # pins for each model (GET .../endpoints on 2026-09-28): GLM BaseTen and
    # Z.AI 131,072; DeepSeek Together 943,718 and DeepSeek 393,216. The
    # DeepSeek 1017 snapshot keeps those providers and limits (2026-12-03).
    "z-ai/glm-5.3-flash": 131_072,
    "deepseek/deepseek-v4.1-flash": 393_216,
    "deepseek/deepseek-v4.1-flash-1017": 393_216,
    # OpenCode Go bare ids: installed pi-ai opencode-go catalog maxTokens.
    "glm-5.3": 131_072,
    "glm-5.3-flash": 131_072,
}
# OpenRouter reasoning.supported_efforts from the same catalog query, matching
# the installed pi-ai thinkingLevelMap (medium and xhigh map to null). Other
# efforts are rejected, never remapped.
_MODEL_REASONING_EFFORTS = {
    "z-ai/glm-5.3-flash": ("low", "high", "max"),
    "deepseek/deepseek-v4.1-flash": ("low", "high", "max"),
    "deepseek/deepseek-v4.1-flash-1017": ("low", "high", "max"),
    "glm-5.3": ("low", "high", "max"),
    "glm-5.3-flash": ("low", "high", "max"),
}
# Envelope fields an operator may explicitly override for repository and
# lifecycle tasks. Each value stays finite under a hard per-stage ceiling; the
# per-request output ceiling is the provider/model maximum from the envelope.
REPOSITORY_OVERRIDABLE_LIMITS = (
    "wall_seconds",
    "provider_requests",
    "total_reported_tokens",
    "output_plus_reasoning_tokens",
    "max_output_tokens_per_request",
)
REPOSITORY_LIMIT_CEILINGS = {
    "wall_seconds": 14_400,
    "provider_requests": 500,
    "total_reported_tokens": 50_000_000,
    "output_plus_reasoning_tokens": 50_000_000,
}
# Per-stage API-equivalent cost an operator may set for repository tasks with
# --api-equivalent-usd. It is marked like the envelope overrides, in this order.
REPOSITORY_COST_CEILING_USD = Decimal(100)
REPOSITORY_OVERRIDE_MARKER_FIELDS = (
    *REPOSITORY_OVERRIDABLE_LIMITS,
    "api_equivalent_usd",
)
LIMIT_SOURCE_DEFAULT = "default-envelope"
LIMIT_SOURCE_OVERRIDE = "operator-override"


class ProfileError(ValueError):
    """Raised when a named or file-backed profile is not a safe bounded profile."""


def check_model_reasoning_effort(model: str, effort: str) -> None:
    """Reject an effort a model with a known effort set does not support."""

    supported = _MODEL_REASONING_EFFORTS.get(model)
    if supported is not None and effort not in supported:
        raise ProfileError(
            f"{model} does not support reasoning effort {effort}; "
            f"supported: {', '.join(supported)}"
        )


def bind_future_repository_budget(
    profile: Profile,
    *,
    difficulty: str,
    model: str,
    overrides: Mapping[str, int] | None = None,
) -> Profile:
    """Bind the approved future repository session budget to a profile.

    The existing profile's wall and cost limits remain unchanged. The future
    request envelope supplies the finite request count and session token budget,
    while the per-request value records the provider/model maximum used by the
    broker to derive each request allowance. Explicit operator ``overrides``
    replace envelope fields and are checked against the hard ceilings.
    """

    limits = dict(profile.limits)
    limits.update(future_repository_budget(difficulty=difficulty, model=model))
    limits.update(overrides or {})
    repository_limit_overrides(limits, difficulty=difficulty, model=model)
    return Profile(reasoning_effort=profile.reasoning_effort, limits=limits)


def future_repository_budget(*, difficulty: str, model: str) -> dict[str, int]:
    """Return the exact token ceilings for one approved future task class."""

    try:
        return {
            "wall_seconds": _FUTURE_REPOSITORY_WALL_SECONDS,
            "provider_requests": _FUTURE_REPOSITORY_PROVIDER_REQUESTS,
            "total_reported_tokens": _FUTURE_SESSION_TOTALS[difficulty],
            "output_plus_reasoning_tokens": _FUTURE_SESSION_TOTALS[difficulty],
            "max_output_tokens_per_request": _FUTURE_MODEL_MAX_OUTPUT_TOKENS[model],
        }
    except KeyError as exc:
        raise ProfileError("future repository budget binding is unavailable") from exc


def repository_limit_overrides(
    limits: Mapping[str, object], *, difficulty: str, model: str
) -> tuple[str, ...]:
    """Return the envelope fields ``limits`` overrides, rejecting unsafe values.

    Fields equal to the envelope are not overrides. Every overridden value must
    be a positive integer within its hard ceiling, and the combined limits must
    stay internally consistent.
    """

    envelope = future_repository_budget(difficulty=difficulty, model=model)
    ceilings = {
        **REPOSITORY_LIMIT_CEILINGS,
        "max_output_tokens_per_request": envelope["max_output_tokens_per_request"],
    }
    checked: dict[str, int] = {}
    overridden: list[str] = []
    for field in REPOSITORY_OVERRIDABLE_LIMITS:
        value = checked[field] = _positive_int(limits.get(field), field)
        if value == envelope[field]:
            continue
        if value > ceilings[field]:
            raise ProfileError(
                f"{field} override {value} exceeds the repository ceiling "
                f"{ceilings[field]}"
            )
        overridden.append(field)
    cost = Decimal(_decimal_string(limits.get("api_equivalent_usd")))
    if cost != Decimal(str(_DEFAULT_LIMITS["api_equivalent_usd"])):
        if cost > REPOSITORY_COST_CEILING_USD:
            raise ProfileError(
                f"api_equivalent_usd override {format(cost, 'f')} exceeds the "
                f"repository ceiling {REPOSITORY_COST_CEILING_USD}"
            )
        overridden.append("api_equivalent_usd")
    if checked["output_plus_reasoning_tokens"] > checked["total_reported_tokens"]:
        raise ProfileError("output_plus_reasoning_tokens exceeds total_reported_tokens")
    if (
        checked["max_output_tokens_per_request"]
        > checked["output_plus_reasoning_tokens"]
    ):
        raise ProfileError(
            "max_output_tokens_per_request exceeds output_plus_reasoning_tokens"
        )
    return tuple(overridden)


def limit_override_marker(fields: Sequence[str]) -> dict[str, Any]:
    """Return the explicit request marker for overridden envelope fields."""

    if not fields:
        return {}
    return {"limit_source": LIMIT_SOURCE_OVERRIDE, "limit_overrides": list(fields)}


@dataclass(frozen=True)
class Profile:
    reasoning_effort: str
    limits: dict[str, int | str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "reasoning_effort": self.reasoning_effort,
            "limits": dict(self.limits),
        }


def _duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProfileError(f"duplicate profile key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ProfileError(f"non-finite JSON number is not allowed: {value}")


def _positive_int(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ProfileError(f"{field} must be a positive integer")
    return value


def _decimal_string(value: object) -> str:
    if not isinstance(value, str) or _DECIMAL_STRING.fullmatch(value) is None:
        raise ProfileError("api_equivalent_usd must be a decimal string")
    try:
        amount = Decimal(value)
    except InvalidOperation as exc:
        raise ProfileError(
            "api_equivalent_usd must be a finite decimal string"
        ) from exc
    if not amount.is_finite() or amount <= 0:
        raise ProfileError("api_equivalent_usd must be a positive finite decimal")
    return format(amount, "f")


def _validate_profile_document(document: object) -> Profile:
    if not isinstance(document, dict):
        raise ProfileError("profile must be a JSON object")
    unknown = set(document) - _PROFILE_FIELDS
    if unknown:
        raise ProfileError(f"unknown profile field(s): {', '.join(sorted(unknown))}")
    if set(document) != _PROFILE_FIELDS:
        missing = _PROFILE_FIELDS - set(document)
        raise ProfileError(f"missing profile field(s): {', '.join(sorted(missing))}")

    effort = document["reasoning_effort"]
    if not isinstance(effort, str) or effort not in PROFILE_EFFORTS:
        raise ProfileError(
            "reasoning_effort must be one of: " + ", ".join(PROFILE_EFFORTS)
        )

    limits = document["limits"]
    if not isinstance(limits, dict):
        raise ProfileError("limits must be a JSON object")
    unknown_limits = set(limits) - _LIMIT_FIELDS
    if unknown_limits:
        raise ProfileError(
            f"unknown limit field(s): {', '.join(sorted(unknown_limits))}"
        )
    if set(limits) != _LIMIT_FIELDS:
        missing = _LIMIT_FIELDS - set(limits)
        raise ProfileError(f"missing limit field(s): {', '.join(sorted(missing))}")

    checked: dict[str, int | str] = {
        field: _positive_int(limits[field], field)
        for field in LIMIT_FIELDS
        if field != "api_equivalent_usd"
    }
    checked["api_equivalent_usd"] = _decimal_string(limits["api_equivalent_usd"])
    return Profile(reasoning_effort=effort, limits=checked)


def _builtin(effort: str) -> Profile:
    if effort not in PROFILE_EFFORTS:
        raise ProfileError(
            f"unknown profile '{effort}'; choose one of: {', '.join(PROFILE_EFFORTS)}"
        )
    return Profile(reasoning_effort=effort, limits=dict(_DEFAULT_LIMITS))


def resolve_profile(name: str | Path) -> Profile:
    """Resolve a builtin profile name or a credential-free JSON profile path."""
    profile_name = str(name)
    if profile_name in PROFILE_EFFORTS:
        return _builtin(profile_name)
    return load_profile(Path(name))


def load_profile(path: Path) -> Profile:
    try:
        text = path.read_text(encoding="utf-8")
        document = json.loads(
            text,
            object_pairs_hook=_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except ProfileError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise ProfileError(f"cannot read profile {path}: {exc}") from exc
    return _validate_profile_document(document)
