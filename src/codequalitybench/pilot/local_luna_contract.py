"""Exact bounded-operator adapter for the singular private local Luna run.

Legacy signed-cell policy is unchanged. Validation binds trusted operator input,
not a signature service or a claim that a conversation reference authenticates
itself. The private coordinator owns verifying the actual user's request.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any, NoReturn

from codequalitybench.pilot.broker import (
    DEFAULT_STAGE_WALL_SECONDS,
    ProviderAccountingIncomplete,
    ProviderDiagnosticFailure,
)

SCOPE = "private-pilot-v1/local-luna-low-0001"
SIMPLE001_TASK = "simple-001-diagnostic-bag"
SIMPLE002_TASK = "simple-002-canonical-header-map"
SIMPLE001_RUN_NAME = "local-luna-low-0001"
SIMPLE002_RUN_NAME = "local-luna-low-simple002-0001"
SIMPLE002_THREE_EFFORTS = ("low", "xhigh", "max")
SIMPLE002_THREE_EFFORTS_CONTRACT_ID = "simple002-three-efforts-0001"
SIMPLE002_THREE_EFFORTS_SCOPE = (
    "private-pilot-v1/" + SIMPLE002_THREE_EFFORTS_CONTRACT_ID
)
SIMPLE002_THREE_EFFORTS_RUN_NAMES = {
    effort: f"local-luna-{effort}-simple002-three-efforts-0001"
    for effort in SIMPLE002_THREE_EFFORTS
}
MEDIUM_TASK = "medium-002-idempotent-event-projection"
HISTORICAL_MEDIUM_NAME = "local-medium002-pair-0001"
HISTORICAL_MEDIUM_SCOPE = "private-pilot-v1/" + HISTORICAL_MEDIUM_NAME
MEDIUM_CONTRACT_ID = "medium002-disclosed-v2"
MEDIUM_NAME = "local-medium002-pair-0002"
MEDIUM_SCOPE = "private-pilot-v1/" + MEDIUM_NAME
MEDIUM_V3_CONTRACT_ID = "medium002-disclosed-v3"
MEDIUM_V3_NAME = "local-medium002-pair-0003"
MEDIUM_V3_SCOPE = "private-pilot-v1/" + MEDIUM_V3_NAME
MEDIUM_V3_MAX_ATTEMPTS = 3
MEDIUM_V3_MAX_OUTPUT_TOKENS_PER_REQUEST = 128_000
MEDIUM_V3_PRICING = {
    "source": "https://developers.openai.com/api/docs/models/gpt-5.6-luna.md",
    "prompt_caching_source": "https://developers.openai.com/api/docs/guides/prompt-caching.md",
    "retrieved": "2026-09-09",
    "short_context": {
        "input_per_million": "0.20",
        "cache_read_per_million": "0.02",
        "cache_write_per_million": "0.25",
        "output_per_million": "1.20",
    },
    "long_context_threshold": 272_000,
    "long_context": {
        "input_per_million": "0.40",
        "cache_read_per_million": "0.04",
        "cache_write_per_million": "0.50",
        "output_per_million": "1.80",
    },
}
MEDIUM_COMMAND_TIMEOUT_SECONDS = 300
MEDIUM_VERIFIER_TIMEOUT_SECONDS = 45
MEDIUM_CLEANUP_TIMEOUT_SECONDS = 5
DAG_TASK = "medium-001-deterministic-dag-scheduler"
DAG_CONTRACT_ID = "medium001-dag-local-v1"
DAG_NAME = "local-medium001-dag-0001"
DAG_SCOPE = "private-pilot-v1/" + DAG_NAME
DAG_COMMAND_TIMEOUT_SECONDS = 300
DAG_VERIFIER_TIMEOUT_SECONDS = 45
DAG_CLEANUP_TIMEOUT_SECONDS = 5


def is_medium(value: Mapping[str, Any]) -> bool:
    limits = value.get("limits", {})
    return limits.get("task_id") == MEDIUM_TASK and limits.get(
        "contract_id", MEDIUM_CONTRACT_ID
    ) in {MEDIUM_CONTRACT_ID, MEDIUM_V3_CONTRACT_ID, None}


def is_dag(value: Mapping[str, Any]) -> bool:
    limits = value.get("limits", value)
    return (
        limits.get("task_id") == DAG_TASK
        and limits.get("contract_id") == DAG_CONTRACT_ID
    )


def is_renewed_medium(value: Mapping[str, Any]) -> bool:
    return value.get("limits", {}).get("contract_id") == MEDIUM_CONTRACT_ID


def is_v3_medium(value: Mapping[str, Any]) -> bool:
    limits = value.get("limits", value)
    return limits.get("contract_id") == MEDIUM_V3_CONTRACT_ID


def contract() -> dict[str, Any]:
    """Return a fresh copy of the fixed candidate, never execution permission."""
    return {
        "task_id": SIMPLE001_TASK,
        "model": "gpt-5.6-luna",
        "reasoning_effort": "low",
        "provider": "openai-codex",
        "authentication": "chatgpt-oauth",
        "attempts": 1,
        "concurrency": 1,
        "retries": 0,
        "fallback": False,
        "ec2": False,
        "provider_requests": 10,
        "wall_seconds": 900,
        "total_reported_tokens": 100_000,
        "output_plus_reasoning_tokens": 20_000,
        "api_equivalent_usd": "5.00",
        "max_output_tokens_per_request": 8192,
    }


def contract_for_task(task_id: str, reasoning_effort: str = "low") -> dict[str, Any]:
    """Return the exact local Luna contract for one supported task."""
    if task_id == SIMPLE001_TASK:
        return contract()
    if task_id == SIMPLE002_TASK:
        return contract() | {"task_id": SIMPLE002_TASK}
    if task_id == DAG_TASK:
        return dag_contract(reasoning_effort)
    raise ValueError("unsupported local Luna task")


def simple002_effort_contract(reasoning_effort: str) -> dict[str, Any]:
    """Return one exact, finite cell contract for the approved simple002 cohort."""
    if reasoning_effort not in SIMPLE002_THREE_EFFORTS:
        raise ValueError("unsupported simple002 effort")
    return contract() | {
        "task_id": SIMPLE002_TASK,
        "reasoning_effort": reasoning_effort,
        "contract_id": SIMPLE002_THREE_EFFORTS_CONTRACT_ID,
    }


def is_simple002_three_effort(value: Mapping[str, Any]) -> bool:
    """Identify only the fixed three-effort simple002 contract."""
    limits = value.get("limits", value)
    return (
        limits.get("task_id") == SIMPLE002_TASK
        and limits.get("contract_id") == SIMPLE002_THREE_EFFORTS_CONTRACT_ID
    )


def simple002_effort_run_name(reasoning_effort: str) -> str:
    if reasoning_effort not in SIMPLE002_THREE_EFFORTS:
        raise ValueError("unsupported simple002 effort")
    return SIMPLE002_THREE_EFFORTS_RUN_NAMES[reasoning_effort]


def simple002_effort_scope(reasoning_effort: str) -> str:
    if reasoning_effort not in SIMPLE002_THREE_EFFORTS:
        raise ValueError("unsupported simple002 effort")
    return f"{SIMPLE002_THREE_EFFORTS_SCOPE}/{reasoning_effort}"


def run_name_for_task(task_id: str) -> str:
    if task_id == SIMPLE001_TASK:
        return SIMPLE001_RUN_NAME
    if task_id == SIMPLE002_TASK:
        return SIMPLE002_RUN_NAME
    if task_id == DAG_TASK:
        return DAG_NAME
    raise ValueError("unsupported local Luna task")


def dag_contract(
    reasoning_effort: str,
    *,
    wall_seconds: int = DEFAULT_STAGE_WALL_SECONDS,
    command_timeout_seconds: int = DAG_COMMAND_TIMEOUT_SECONDS,
    verifier_timeout_seconds: int = DAG_VERIFIER_TIMEOUT_SECONDS,
    cleanup_timeout_seconds: int = DAG_CLEANUP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Return the finite, task-specific contract for medium001."""
    return contract() | {
        "task_id": DAG_TASK,
        "reasoning_effort": reasoning_effort,
        "contract_id": DAG_CONTRACT_ID,
        "wall_seconds": wall_seconds,
        "command_timeout_seconds": command_timeout_seconds,
        "verifier_timeout_seconds": verifier_timeout_seconds,
        "cleanup_timeout_seconds": cleanup_timeout_seconds,
    }


def medium_contract(
    reasoning_effort: str,
    *,
    wall_seconds: int = DEFAULT_STAGE_WALL_SECONDS,
    command_timeout_seconds: int = MEDIUM_COMMAND_TIMEOUT_SECONDS,
    verifier_timeout_seconds: int = MEDIUM_VERIFIER_TIMEOUT_SECONDS,
    cleanup_timeout_seconds: int = MEDIUM_CLEANUP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Return the separate, versioned contract for the renewed medium pair."""
    return contract() | {
        "task_id": MEDIUM_TASK,
        "reasoning_effort": reasoning_effort,
        "contract_id": MEDIUM_CONTRACT_ID,
        "wall_seconds": wall_seconds,
        "command_timeout_seconds": command_timeout_seconds,
        "verifier_timeout_seconds": verifier_timeout_seconds,
        "cleanup_timeout_seconds": cleanup_timeout_seconds,
    }


def medium_v3_contract(
    reasoning_effort: str,
    *,
    wall_seconds: int = DEFAULT_STAGE_WALL_SECONDS,
    command_timeout_seconds: int = MEDIUM_COMMAND_TIMEOUT_SECONDS,
    verifier_timeout_seconds: int = MEDIUM_VERIFIER_TIMEOUT_SECONDS,
    cleanup_timeout_seconds: int = MEDIUM_CLEANUP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Return the immutable, finite third disclosed renewal contract."""
    return contract() | {
        "task_id": MEDIUM_TASK,
        "model": "gpt-5.6-luna",
        "reasoning_effort": reasoning_effort,
        "contract_id": MEDIUM_V3_CONTRACT_ID,
        "attempts": MEDIUM_V3_MAX_ATTEMPTS,
        "concurrency": 1,
        "retries": 0,
        "provider_requests": 100,
        "wall_seconds": wall_seconds,
        "total_reported_tokens": 5_000_000,
        "output_plus_reasoning_tokens": 500_000,
        "api_equivalent_usd": "20.00",
        "max_output_tokens_per_request": MEDIUM_V3_MAX_OUTPUT_TOKENS_PER_REQUEST,
        "command_timeout_seconds": command_timeout_seconds,
        "verifier_timeout_seconds": verifier_timeout_seconds,
        "cleanup_timeout_seconds": cleanup_timeout_seconds,
        "pricing": json.loads(json.dumps(MEDIUM_V3_PRICING, sort_keys=True)),
        "current_model_pricing_verified": True,
    }


def pricing_for_limits(limits: Mapping[str, Any]) -> dict[str, Any]:
    """Return the provider-facing pricing metadata for one exact contract."""
    if limits.get("contract_id") != MEDIUM_V3_CONTRACT_ID:
        return {"input_per_million": "0.20", "output_per_million": "1.20"}
    pricing = limits["pricing"]
    short = pricing["short_context"]
    long = pricing["long_context"]
    return {
        "input_per_million": short["input_per_million"],
        "cache_read_per_million": short["cache_read_per_million"],
        "cache_write_per_million": short["cache_write_per_million"],
        "output_per_million": short["output_per_million"],
        "long_context_threshold": pricing["long_context_threshold"],
        "long_input_per_million": long["input_per_million"],
        "long_cache_read_per_million": long["cache_read_per_million"],
        "long_cache_write_per_million": long["cache_write_per_million"],
        "long_output_per_million": long["output_per_million"],
    }


def _validate_medium_timer_fields(candidate: Mapping[str, Any]) -> None:
    fields = (
        "wall_seconds",
        "command_timeout_seconds",
        "verifier_timeout_seconds",
        "cleanup_timeout_seconds",
    )
    if any(type(candidate.get(field)) is not int for field in fields):
        raise ValueError("medium timer fields must be integers")
    if not 1 <= candidate["wall_seconds"] <= DEFAULT_STAGE_WALL_SECONDS:
        raise ValueError("medium stage wall time exceeds shared default")
    if not 1 <= candidate["command_timeout_seconds"] <= candidate["wall_seconds"]:
        raise ValueError("medium command timer is outside stage bound")
    if not 1 <= candidate["verifier_timeout_seconds"] <= 300:
        raise ValueError("medium verifier timer is outside finite bound")
    if not 1 <= candidate["cleanup_timeout_seconds"] <= 60:
        raise ValueError("medium cleanup timer is outside finite bound")


def validate_contract(
    candidate: Mapping[str, Any], *, task_id: str | None = None
) -> None:
    """Check exact candidate meaning, including JSON number/boolean distinctions."""
    selected_task = candidate.get("task_id") if task_id is None else task_id
    expected = contract()
    if selected_task == DAG_TASK:
        if candidate.get("reasoning_effort") not in {"low", "xhigh", "max"}:
            raise ValueError("medium001 comparison effort mismatch")
        if candidate.get("contract_id") != DAG_CONTRACT_ID:
            raise ValueError("medium001 contract identity mismatch")
        _validate_medium_timer_fields(candidate)
        expected = dag_contract(
            candidate["reasoning_effort"],
            wall_seconds=candidate["wall_seconds"],
            command_timeout_seconds=candidate["command_timeout_seconds"],
            verifier_timeout_seconds=candidate["verifier_timeout_seconds"],
            cleanup_timeout_seconds=candidate["cleanup_timeout_seconds"],
        )
    elif selected_task == MEDIUM_TASK:
        if candidate.get("reasoning_effort") not in {"low", "xhigh"}:
            raise ValueError("medium comparison effort mismatch")
        if candidate.get("contract_id") == MEDIUM_V3_CONTRACT_ID:
            _validate_medium_timer_fields(candidate)
            expected = medium_v3_contract(
                candidate["reasoning_effort"],
                wall_seconds=candidate["wall_seconds"],
                command_timeout_seconds=candidate["command_timeout_seconds"],
                verifier_timeout_seconds=candidate["verifier_timeout_seconds"],
                cleanup_timeout_seconds=candidate["cleanup_timeout_seconds"],
            )
        elif candidate.get("contract_id") == MEDIUM_CONTRACT_ID:
            _validate_medium_timer_fields(candidate)
            expected = medium_contract(
                candidate["reasoning_effort"],
                wall_seconds=candidate["wall_seconds"],
                command_timeout_seconds=candidate["command_timeout_seconds"],
                verifier_timeout_seconds=candidate["verifier_timeout_seconds"],
                cleanup_timeout_seconds=candidate["cleanup_timeout_seconds"],
            )
        else:
            expected.update(
                task_id=MEDIUM_TASK, reasoning_effort=candidate["reasoning_effort"]
            )
    elif (
        selected_task == SIMPLE002_TASK
        and candidate.get("contract_id") == SIMPLE002_THREE_EFFORTS_CONTRACT_ID
    ):
        expected = simple002_effort_contract(candidate.get("reasoning_effort", ""))
    elif task_id is not None:
        expected = contract_for_task(task_id)
    if json.dumps(dict(candidate), sort_keys=True, allow_nan=False) != json.dumps(
        expected, sort_keys=True, allow_nan=False
    ):
        raise ValueError("local Luna candidate contract mismatch")


class LocalLunaStop(RuntimeError):
    """Stable, non-secret terminal accounting reason. This grants no authority."""


class LocalLunaAccounting:
    """Small broker accounting component, not a provider or runtime framework.

    The caller must already own an admitted, durably consumed attempt before
    protected work. That boundary is deliberately not implemented here while
    genuine acceptance/isolation evidence remains unresolved. before_dispatch
    charges *every* request, including preflight, before its transport call.
    observe_response records usage before checking post-response limits. No
    pre-dispatch token bound, subscription quota, billing cap, or remote
    cancellation guarantee is asserted.
    """

    def __init__(
        self,
        *,
        started: float,
        limits: Mapping[str, Any] | None = None,
        cumulative_usage_path: Path | None = None,
    ) -> None:
        self.limits = dict(limits) if limits is not None else contract()
        validate_contract(self.limits, task_id=self.limits.get("task_id"))
        if not self._valid_time(started) or started < 0:
            raise ValueError("invalid local accounting origin")
        self.started = started
        self._last_time = started
        self._requests = 0
        self._total = 0
        self._output = 0
        self._cost = Decimal(0)
        self._cost_lower = Decimal(0)
        self._cost_upper = Decimal(0)
        self._inflight: str | None = None
        self._preflight_passed = False
        self._stop_reason: str | None = None
        self._missingness: set[str] = set()
        self._provider_diagnostic: dict[str, Any] | None = None
        self._partial_provider_accounting: dict[str, Any] | None = None
        self._provider_usage: list[dict[str, Any]] = []
        self._provider_raw_usage: list[dict[str, Any]] = []
        self._cumulative_usage_path = cumulative_usage_path
        self._cumulative_cost_lower = Decimal(0)
        self._cumulative_cost_upper = Decimal(0)
        self._cumulative_missingness: set[str] = set()
        if self._is_v3() and cumulative_usage_path is not None:
            self._load_cumulative_usage(cumulative_usage_path)

    def _is_v3(self) -> bool:
        return self.limits.get("contract_id") == MEDIUM_V3_CONTRACT_ID

    def _load_cumulative_usage(self, path: Path) -> None:
        if not path.is_absolute():
            raise ValueError("cumulative usage path must be absolute")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                rows = handle.read().splitlines()
            for line in rows:
                value = json.loads(line)
                if not isinstance(value, dict) or set(value) != {
                    "cache_read",
                    "cache_write",
                    "cache_write_status",
                    "cost_lower_usd",
                    "cost_upper_usd",
                    "input",
                    "output",
                    "reasoning",
                }:
                    raise ValueError
                if value["cache_write_status"] not in {"reported", "unreported"}:
                    raise ValueError
                if (value["cache_write"] is None) != (
                    value["cache_write_status"] == "unreported"
                ):
                    raise ValueError
                if value["cache_write"] is not None and (
                    type(value["cache_write"]) is not int or value["cache_write"] < 0
                ):
                    raise ValueError
                for field in ("input", "cache_read", "output", "reasoning"):
                    if type(value[field]) is not int or value[field] < 0:
                        raise ValueError
                lower = Decimal(value["cost_lower_usd"])
                upper = Decimal(value["cost_upper_usd"])
                if not lower.is_finite() or not upper.is_finite() or lower > upper:
                    raise ValueError
                self._cumulative_cost_lower += lower
                self._cumulative_cost_upper += upper
                if value["cache_write_status"] == "unreported":
                    self._cumulative_missingness.add("cache-write-tokens")
        except (OSError, ValueError, TypeError, json.JSONDecodeError) as error:
            raise ValueError("cumulative usage evidence is malformed") from error

    def _append_cumulative_usage(self, usage: dict[str, Any]) -> None:
        if self._cumulative_usage_path is None:
            return
        path = self._cumulative_usage_path
        fd = os.open(
            path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
        )
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(usage, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def _v3_rates(self, input_tokens: int) -> dict[str, Decimal]:
        pricing = self.limits["pricing"]
        key = (
            "long_context"
            if input_tokens > pricing["long_context_threshold"]
            else "short_context"
        )
        selected = pricing[key]
        return {
            name: Decimal(selected[f"{name}_per_million"])
            for name in ("input", "cache_read", "cache_write", "output")
        }

    def _v3_cost(
        self,
        *,
        input_tokens: int,
        cache_read: int,
        cache_write: int,
        output: int,
    ) -> Decimal:
        rates = self._v3_rates(input_tokens + cache_read + cache_write)
        return (
            Decimal(input_tokens) * rates["input"]
            + Decimal(cache_read) * rates["cache_read"]
            + Decimal(cache_write) * rates["cache_write"]
            + Decimal(output) * rates["output"]
        ) / Decimal(1_000_000)

    def _v3_incomplete_costs(
        self, *, input_total: int, cached: int, output: int
    ) -> tuple[Decimal, Decimal]:
        rates = self._v3_rates(input_total)
        lower = (
            Decimal(input_total) * rates["cache_read"]
            + Decimal(output) * rates["output"]
        ) / Decimal(1_000_000)
        upper = (
            Decimal(cached) * rates["cache_read"]
            + Decimal(input_total - cached) * rates["cache_write"]
            + Decimal(output) * rates["output"]
        ) / Decimal(1_000_000)
        return lower, upper

    def _record_v3_usage(
        self,
        *,
        input_tokens: int,
        cache_read: int,
        cache_write: int | None,
        output: int,
        reasoning: int,
        cost_lower: Decimal,
        cost_upper: Decimal,
        raw_provider_usage: Mapping[str, Any] | None = None,
    ) -> None:
        row = {
            "input": input_tokens,
            "cache_read": cache_read,
            "cache_write": cache_write,
            "cache_write_status": "reported"
            if cache_write is not None
            else "unreported",
            "output": output,
            "reasoning": reasoning,
            "cost_lower_usd": str(cost_lower),
            "cost_upper_usd": str(cost_upper),
        }
        self._append_cumulative_usage(row)
        self._provider_usage.append(dict(row))
        if raw_provider_usage is not None:
            self._provider_raw_usage.append(dict(raw_provider_usage))
        if cache_write is None:
            self._cumulative_missingness.add("cache-write-tokens")
        self._cost_lower += cost_lower
        self._cost_upper += cost_upper
        self._cost = self._cost_upper
        self._cumulative_cost_lower += cost_lower
        self._cumulative_cost_upper += cost_upper

    def _check_v3_cumulative_budget(self) -> None:
        if self._cumulative_cost_upper > Decimal(self.limits["api_equivalent_usd"]):
            self._deny("cumulative-api-equivalent-limit")

    @staticmethod
    def _validated_v3_raw_usage(value: object) -> dict[str, Any]:
        fields = {
            "input_tokens",
            "output_tokens",
            "total_tokens",
            "cached_tokens",
            "cache_write_tokens",
            "reasoning_tokens",
            "cache_write_status",
        }
        if not isinstance(value, Mapping) or set(value) != fields:
            raise ValueError("v3 raw provider usage fields mismatch")
        if value["cache_write_status"] not in {"reported", "unreported"}:
            raise ValueError("v3 raw cache-write status mismatch")
        counters = (
            "input_tokens",
            "output_tokens",
            "total_tokens",
            "cached_tokens",
            "reasoning_tokens",
        )
        if any(type(value[field]) is not int or value[field] < 0 for field in counters):
            raise ValueError("v3 raw provider usage counters are invalid")
        cache_write = value["cache_write_tokens"]
        if value["cache_write_status"] == "unreported":
            if cache_write is not None:
                raise ValueError("unreported cache-write must remain unknown")
        elif type(cache_write) is not int or cache_write < 0:
            raise ValueError("reported cache-write usage is invalid")
        if value["total_tokens"] != value["input_tokens"] + value["output_tokens"]:
            raise ValueError("v3 raw provider total mismatch")
        if value["cached_tokens"] > value["input_tokens"]:
            raise ValueError("v3 raw cached usage exceeds input")
        if cache_write is not None and (
            value["cached_tokens"] + cache_write > value["input_tokens"]
        ):
            raise ValueError("v3 raw cache usage exceeds input")
        if value["reasoning_tokens"] > value["output_tokens"]:
            raise ValueError("v3 raw reasoning usage exceeds output")
        return dict(value)

    @staticmethod
    def _valid_time(value: object) -> bool:
        return (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(value)
        )

    def _deny(self, reason: str) -> NoReturn:
        self._stop_reason = self._stop_reason or reason
        raise LocalLunaStop(self._stop_reason) from None

    def _check_time(self, now: float) -> None:
        if not self._valid_time(now) or now < self._last_time:
            self._deny("invalid-local-clock")
        self._last_time = now
        if now - self.started >= self.limits["wall_seconds"]:
            self._deny("local-deadline")

    def before_dispatch(self, method: str, *, now: float) -> None:
        """Charge once before transport. Serial calls only, no retry or fallback."""
        if self._stop_reason:
            self._deny(self._stop_reason)
        self._check_time(now)
        expected = "complete" if self._preflight_passed else "preflight"
        if self._inflight is not None or method != expected:
            self._deny("invalid-dispatch-sequence")
        limits = self.limits
        if self._requests >= limits["provider_requests"]:
            self._deny("request-limit")
        if (
            self._total >= limits["total_reported_tokens"]
            or self._output >= limits["output_plus_reasoning_tokens"]
            or (
                self._cumulative_cost_upper >= Decimal(limits["api_equivalent_usd"])
                if self._is_v3()
                else self._cost >= Decimal(limits["api_equivalent_usd"])
            )
        ):
            self._deny(
                "cumulative-api-equivalent-limit"
                if self._is_v3()
                else "reported-budget-exhausted"
            )
        self._requests += 1
        self._inflight = method

    def _observe_v3_response(
        self, response: Mapping[str, Any], *, method: str, now: float
    ) -> None:
        usage = response.get("usage")
        fields = ("input", "cache_read", "cache_write", "output", "reasoning")
        unknown_cache_write = (
            isinstance(usage, Mapping)
            and set(usage) == set(fields) | {"cache_write_status"}
            and usage.get("cache_write") is None
            and usage.get("cache_write_status") == "unreported"
        )
        exact_usage = isinstance(usage, Mapping) and set(usage) == set(fields)
        if not unknown_cache_write and not exact_usage:
            self._missingness.add("provider-usage")
            self._deny("accounting-incomplete")
        if not isinstance(usage, Mapping):
            self._missingness.add("provider-usage")
            self._deny("accounting-incomplete")
        if (
            any(
                type(usage.get(key)) is not int or usage[key] < 0
                for key in ("input", "cache_read", "output", "reasoning")
            )
            or usage["reasoning"] > usage["output"]
        ):
            self._missingness.add("provider-usage")
            self._deny("accounting-incomplete")
        raw_provider_usage: dict[str, Any] | None = None
        if unknown_cache_write:
            self._missingness.add("cache-write-tokens")
            try:
                raw_provider_usage = self._validated_v3_raw_usage(
                    response.get("provider_raw_usage")
                )
            except (TypeError, ValueError):
                self._missingness.add("provider-usage")
                self._deny("accounting-incomplete")
            if (
                raw_provider_usage["cache_write_status"] != "unreported"
                or usage["input"]
                != raw_provider_usage["input_tokens"]
                - raw_provider_usage["cached_tokens"]
                or usage["cache_read"] != raw_provider_usage["cached_tokens"]
                or usage["output"] != raw_provider_usage["output_tokens"]
                or usage["reasoning"] != raw_provider_usage["reasoning_tokens"]
            ):
                self._missingness.add("provider-usage")
                self._deny("accounting-incomplete")
            input_tokens = usage["input"]
            cache_read = usage["cache_read"]
            cache_write = None
            output_tokens = usage["output"]
            cost_lower, cost_upper = self._v3_incomplete_costs(
                input_total=raw_provider_usage["input_tokens"],
                cached=cache_read,
                output=output_tokens,
            )
            total_tokens = raw_provider_usage["total_tokens"]
        else:
            if any(type(usage.get(key)) is not int or usage[key] < 0 for key in fields):
                self._missingness.add("provider-usage")
                self._deny("accounting-incomplete")
            input_tokens = usage["input"]
            cache_read = usage["cache_read"]
            cache_write = usage["cache_write"]
            output_tokens = usage["output"]
            cost = self._v3_cost(
                input_tokens=input_tokens,
                cache_read=cache_read,
                cache_write=cache_write,
                output=output_tokens,
            )
            cost_lower = cost_upper = cost
            total_tokens = input_tokens + cache_read + cache_write + output_tokens
            raw_value = response.get("provider_raw_usage")
            if raw_value is not None:
                try:
                    raw_provider_usage = self._validated_v3_raw_usage(raw_value)
                except (TypeError, ValueError):
                    self._missingness.add("provider-usage")
                    self._deny("accounting-incomplete")
                if (
                    raw_provider_usage["cache_write_status"] != "reported"
                    or raw_provider_usage["input_tokens"]
                    != input_tokens + cache_read + cache_write
                    or raw_provider_usage["cached_tokens"] != cache_read
                    or raw_provider_usage["cache_write_tokens"] != cache_write
                    or raw_provider_usage["output_tokens"] != output_tokens
                    or raw_provider_usage["reasoning_tokens"] != usage["reasoning"]
                ):
                    self._missingness.add("provider-usage")
                    self._deny("accounting-incomplete")
        self._total += total_tokens
        self._output += output_tokens
        self._record_v3_usage(
            input_tokens=input_tokens,
            cache_read=cache_read,
            cache_write=cache_write,
            output=output_tokens,
            reasoning=usage["reasoning"],
            cost_lower=cost_lower,
            cost_upper=cost_upper,
            raw_provider_usage=raw_provider_usage,
        )
        if self._stop_reason:
            self._deny(self._stop_reason)
        self._check_time(now)
        if (
            response.get("model") != "gpt-5.6-luna"
            or response.get("provider") != "openai-codex"
            or response.get("reasoning_configured") != self.limits["reasoning_effort"]
            or type(response.get("provider_retry_count")) is not int
            or response["provider_retry_count"] != 0
            or response.get("provider_retry_status") != "disabled_by_max_retries_zero"
        ):
            self._deny("route-or-retry-mismatch")
        limits = self.limits
        if (
            self._total > limits["total_reported_tokens"]
            or self._output > limits["output_plus_reasoning_tokens"]
        ):
            self._deny("reported-token-limit")
        if output_tokens > limits["max_output_tokens_per_request"]:
            self._deny("reported-per-request-output-limit")
        self._check_v3_cumulative_budget()
        if method == "preflight":
            if response.get("content") != "FFB_PREFLIGHT_OK":
                self._deny("preflight-marker-mismatch")
            self._preflight_passed = True

    def observe_response(self, response: Mapping[str, Any], *, now: float) -> None:
        """Retain measured usage, including overshoot, then stop on mismatch."""
        if self._inflight is None:
            self._deny("response-without-dispatch")
        method, self._inflight = self._inflight, None
        if self._is_v3():
            self._observe_v3_response(response, method=method, now=now)
            return
        usage = response.get("usage")
        fields = ("input", "cache_read", "cache_write", "output", "reasoning")
        if (
            not isinstance(usage, Mapping)
            or any(type(usage.get(key)) is not int or usage[key] < 0 for key in fields)
            or usage["reasoning"] > usage["output"]
        ):
            self._missingness.add("provider-usage")
            self._deny("accounting-incomplete")
        input_tokens = sum(usage[key] for key in fields[:3])
        output_tokens = usage["output"]
        # Existing private-pilot estimator, not a verified current model price.
        # Responses output usage includes reasoning. Never count its subset twice.
        self._total += input_tokens + output_tokens
        self._output += output_tokens
        self._cost += (
            Decimal(input_tokens) * Decimal("0.20")
            + Decimal(output_tokens) * Decimal("1.20")
        ) / Decimal(1_000_000)
        if self._stop_reason:
            self._deny(self._stop_reason)
        self._check_time(now)
        if (
            response.get("model") != "gpt-5.6-luna"
            or response.get("provider") != "openai-codex"
            or response.get("reasoning_configured") != self.limits["reasoning_effort"]
            or type(response.get("provider_retry_count")) is not int
            or response["provider_retry_count"] != 0
            or response.get("provider_retry_status") != "disabled_by_max_retries_zero"
        ):
            self._deny("route-or-retry-mismatch")
        limits = self.limits
        if (
            self._total > limits["total_reported_tokens"]
            or self._output > limits["output_plus_reasoning_tokens"]
        ):
            self._deny("reported-token-limit")
        if output_tokens > limits["max_output_tokens_per_request"]:
            self._deny("reported-per-request-output-limit")
        if self._cost > Decimal(limits["api_equivalent_usd"]):
            self._deny("api-equivalent-estimate-limit")
        if method == "preflight":
            if response.get("content") != "FFB_PREFLIGHT_OK":
                self._deny("preflight-marker-mismatch")
            # Local route consistency only, not backend identity attestation.
            self._preflight_passed = True

    def observe_incomplete(self, accounting: object) -> NoReturn:
        """Retain only the existing safe receipt, never admit incomplete preflight."""
        if self._inflight is None:
            self._deny("response-without-dispatch")
        self._inflight = None
        try:
            receipt = ProviderAccountingIncomplete(
                dict(accounting) if isinstance(accounting, Mapping) else accounting
            ).accounting
        except (TypeError, ValueError):
            self._missingness.add("provider-usage")
            self._deny("accounting-incomplete")
        self._partial_provider_accounting = dict(receipt)
        self._missingness.add("cache-write-tokens")
        if self._is_v3():
            lower, upper = self._v3_incomplete_costs(
                input_total=receipt["input_tokens"],
                cached=receipt["cached_tokens"],
                output=receipt["output_tokens"],
            )
            self._total += receipt["total_tokens"]
            self._output += receipt["output_tokens"]
            self._record_v3_usage(
                input_tokens=receipt["input_tokens"],
                cache_read=receipt["cached_tokens"],
                cache_write=None,
                output=receipt["output_tokens"],
                reasoning=receipt["reasoning_tokens"],
                cost_lower=lower,
                cost_upper=upper,
            )
            self._deny("accounting-incomplete")
        # Reported input already includes cached tokens, and output includes
        # reasoning. Keep these supported totals without inventing cache-write zero.
        self._total += receipt["total_tokens"]
        self._output += receipt["output_tokens"]
        self._cost += (
            Decimal(receipt["input_tokens"]) * Decimal("0.20")
            + Decimal(receipt["output_tokens"]) * Decimal("1.20")
        ) / Decimal(1_000_000)
        self._deny("accounting-incomplete")

    def halt(self, reason: str) -> None:
        """Retain a caller-supplied stable, sanitized terminal reason."""
        self._stop_reason = self._stop_reason or reason

    def transport_failed(self, diagnostic: object = None) -> None:
        """Uncertain provider usage is terminal. Never refund the charged request."""
        self._inflight = None
        self._missingness.add("provider-usage")
        self._stop_reason = self._stop_reason or "transport-failed"
        if diagnostic is not None:
            try:
                self._provider_diagnostic = dict(
                    ProviderDiagnosticFailure(diagnostic).diagnostic
                )
            except ValueError:
                pass

    def snapshot(self) -> dict[str, Any]:
        """Return non-authorizing observations with explicit unsupported guarantees."""
        if self._is_v3():
            pricing = self.limits["pricing"]
            return {
                **(
                    {"provider_diagnostic": dict(self._provider_diagnostic)}
                    if self._provider_diagnostic is not None
                    else {}
                ),
                "scope": MEDIUM_V3_SCOPE,
                "provider_requests": self._requests,
                "total_reported_tokens": self._total,
                "output_plus_reasoning_tokens": self._output,
                "api_equivalent_usd": str(self._cumulative_cost_upper),
                "api_equivalent_usd_lower": str(self._cumulative_cost_lower),
                "api_equivalent_usd_upper": str(self._cumulative_cost_upper),
                "cost_status": "interval"
                if self._cumulative_cost_lower != self._cumulative_cost_upper
                else "exact",
                "stage_api_equivalent_usd_lower": str(self._cost_lower),
                "stage_api_equivalent_usd_upper": str(self._cost_upper),
                "cumulative_api_equivalent_usd_lower": str(self._cumulative_cost_lower),
                "cumulative_api_equivalent_usd_upper": str(self._cumulative_cost_upper),
                "estimate_basis": "gpt-5.6-luna-pricing-by-input-bucket-and-context",
                "pricing_source": pricing["source"],
                "pricing_sources": [
                    pricing["source"],
                    pricing["prompt_caching_source"],
                ],
                "pricing_retrieved": pricing["retrieved"],
                "current_model_pricing_verified": True,
                "accounting_status": "interval"
                if self._missingness == {"cache-write-tokens"}
                and self._stop_reason is None
                and self._inflight is None
                else "incomplete"
                if self._missingness or self._inflight is not None
                else "reported",
                "missingness": sorted(self._missingness),
                "cumulative_missingness": sorted(self._cumulative_missingness),
                "stop_reason": self._stop_reason,
                "pre_dispatch_token_guarantee": False,
                "subscription_quota_guarantee": False,
                "billing_cap_guarantee": False,
                "remote_cancellation_guarantee": False,
                "durable_attempt_reserved": False,
                "provider_usage": [dict(item) for item in self._provider_usage],
                "provider_raw_usage": [dict(item) for item in self._provider_raw_usage],
                **(
                    {
                        "partial_provider_accounting": dict(
                            self._partial_provider_accounting
                        )
                    }
                    if self._partial_provider_accounting is not None
                    else {}
                ),
            }
        return {
            **(
                {"provider_diagnostic": dict(self._provider_diagnostic)}
                if self._provider_diagnostic is not None
                else {}
            ),
            "scope": (
                MEDIUM_SCOPE
                if self.limits.get("contract_id") == MEDIUM_CONTRACT_ID
                else DAG_SCOPE
                if self.limits.get("task_id") == DAG_TASK
                else HISTORICAL_MEDIUM_SCOPE
                if self.limits.get("task_id") == MEDIUM_TASK
                else simple002_effort_scope(self.limits["reasoning_effort"])
                if is_simple002_three_effort(self.limits)
                else SCOPE
            ),
            "provider_requests": self._requests,
            "total_reported_tokens": self._total,
            "output_plus_reasoning_tokens": self._output,
            "api_equivalent_usd": str(self._cost),
            "estimate_basis": "existing-pilot-0.20-input-1.20-output-per-million",
            "current_model_pricing_verified": False,
            "accounting_status": "incomplete"
            if self._missingness or self._inflight is not None
            else "reported",
            "missingness": sorted(self._missingness),
            "stop_reason": self._stop_reason,
            "pre_dispatch_token_guarantee": False,
            "subscription_quota_guarantee": False,
            "billing_cap_guarantee": False,
            "remote_cancellation_guarantee": False,
            "durable_attempt_reserved": False,
            **(
                {"partial_provider_accounting": dict(self._partial_provider_accounting)}
                if self._partial_provider_accounting is not None
                else {}
            ),
        }


OPERATOR_VERSION = "bounded-operator-v1"


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def validate_operator_input(value: Mapping[str, Any], *, policy: bytes) -> None:
    """Validate the narrow current-policy input, never legacy activation flags.

    The input is a private operator-owned record of real approval. It must not be
    supplied by a task/model, and a reference is not cryptographic authentication.
    Current policy bytes are read independently by each trusted boundary.
    """
    expected = {
        "policy_id",
        "operator_policy_version",
        "policy_digest",
        "revision",
        "conversation_reference",
        "requested_by",
        "intent",
        "limits",
        "task_manifest_digest",
        "evidence_root",
        "owner_uid",
        "cleanup",
    }
    if (
        isinstance(value.get("limits"), Mapping)
        and value["limits"].get("contract_id") == MEDIUM_V3_CONTRACT_ID
    ):
        expected.add("attempt_id")
    if set(value) != expected:
        raise ValueError("operator input fields mismatch")
    header = policy.decode().split("## One approval covers the lifecycle", 1)[0]
    required = (
        "**Current policy identity:** `private-pilot-v1`",
        "**Current operator policy version:** `bounded-operator-v1`",
        "**Status:** active policy for explicitly user-approved bounded private runs",
        "**Governance:** constitution 6.0.0",
    )
    if any(marker not in header for marker in required):
        raise ValueError("current bounded operator policy is not installed")
    if (
        value["policy_id"] != "private-pilot-v1"
        or value["operator_policy_version"] != OPERATOR_VERSION
        or value["policy_digest"] != digest(policy)
        or value["requested_by"] != "Ariel"
        or value["intent"] != "execute"
        or value["cleanup"] != "owned-local-resources-only-retain-evidence"
        or type(value["owner_uid"]) is not int
        or value["owner_uid"] < 0
    ):
        raise ValueError("operator policy, approval, or ownership mismatch")
    for field, pattern in (
        ("revision", r"[0-9a-f]{40}"),
        ("task_manifest_digest", r"sha256:[0-9a-f]{64}"),
    ):
        if not isinstance(value[field], str) or not re.fullmatch(pattern, value[field]):
            raise ValueError("operator revision or fixture identity missing")
    reference = value["conversation_reference"]
    if (
        not isinstance(reference, str)
        or not 8 <= len(reference) <= 2048
        or any(character in reference for character in "\n\r\x00")
        or reference.lower() in {"placeholder", "synthetic", "unknown", "example"}
    ):
        raise ValueError("actual user conversation reference is required")
    evidence = value["evidence_root"]
    if not isinstance(evidence, str) or not Path(evidence).is_absolute():
        raise ValueError("private absolute evidence root required")
    if not isinstance(value["limits"], Mapping):
        raise TypeError("operator limits missing")
    validate_contract(value["limits"], task_id=value["limits"].get("task_id"))
    if is_v3_medium(value["limits"]):
        attempt_id = value.get("attempt_id")
        if (
            not isinstance(attempt_id, str)
            or re.fullmatch(
                rf"{re.escape(MEDIUM_V3_SCOPE)}/(?:low|xhigh)/attempt-000[1-3]",
                attempt_id,
            )
            is None
            or attempt_id.split("/")[-2] != value["limits"]["reasoning_effort"]
        ):
            raise ValueError("v3 immutable attempt identity is required")


def validate_local_runtime(runtime: Mapping[str, Any]) -> None:
    """Coordinator, broker, and agent share one exact local runtime boundary."""
    if {
        "cap_request",
        "cap_request_digest",
        "request_schema_version",
        "protected_deadline",
    }.intersection(runtime):
        raise ValueError("local runtime cannot carry legacy or v2 authority")
    if runtime.get("operator_policy_version") != OPERATOR_VERSION:
        raise ValueError("not the bounded local runtime")
    validate_operator_input(
        runtime["operator_input"], policy=Path(runtime["policy_path"]).read_bytes()
    )
    if is_medium(runtime["operator_input"]):
        from codequalitybench.pilot.local_medium import validate_runtime

        validate_runtime(runtime)
        return
    if is_dag(runtime["operator_input"]):
        from codequalitybench.pilot.local_dag import validate_runtime

        validate_runtime(runtime)
        return
    limits = runtime["operator_input"]["limits"]
    cohort_cell = is_simple002_three_effort(runtime["operator_input"])
    expected_effort = limits["reasoning_effort"] if cohort_cell else "low"
    expected_scope = simple002_effort_scope(expected_effort) if cohort_cell else SCOPE
    expected = {
        "model": "gpt-5.6-luna",
        "reasoning": expected_effort,
        "requested_effort": expected_effort,
        "effective_effort": "unknown",
        "operator_scope": expected_scope,
        "attempt": 1,
        "step_limit": 9,
        "max_wall_seconds": 900,
        "max_cost_usd": 5.0,
        "max_output_tokens_per_request": 8192,
        "provider_mode": "oauth",
        "stage_id": "initial",
        "lifecycle_complete": False,
        "verification_disabled": True,
    }
    if runtime.get("stage_id") == "future":
        from codequalitybench.pilot.local_future import validate_future_binding

        permanent = runtime.get("permanent_state")
        if not isinstance(permanent, str) or not Path(permanent).is_absolute():
            raise ValueError("bound future permanent state required")
        validate_future_binding(runtime, Path(permanent))
        expected["stage_id"] = "future"
    elif (
        "future_stage" in runtime
        or "future_marker_digest" in runtime
        or any(
            key in runtime
            for key in (
                "prior_source_digest",
                "prior_run_dir",
                "previous_marker_digest",
            )
        )
    ):
        raise ValueError("future metadata on initial runtime denied")
    for field, wanted in expected.items():
        if type(runtime.get(field)) is not type(wanted) or runtime[field] != wanted:
            raise ValueError("local runtime scope mismatch")
    task_id = limits["task_id"]
    expected_run_name = (
        simple002_effort_run_name(expected_effort)
        if cohort_cell
        else run_name_for_task(task_id)
    )
    root = Path(runtime["operator_input"]["evidence_root"]) / expected_run_name
    if runtime.get("run_id") != expected_run_name or runtime.get("run_dir") != str(
        root
    ):
        raise ValueError("local runtime evidence binding mismatch")
    if not isinstance(runtime.get("container_owner"), str) or not re.fullmatch(
        r"[0-9a-f]{32}", runtime["container_owner"]
    ):
        raise ValueError("local container ownership identity missing")
    supplied = digest(json.dumps(runtime["operator_input"], sort_keys=True).encode())
    if (
        runtime.get("manifest_digest") != supplied
        or runtime.get("readiness_digest") != supplied
    ):
        raise ValueError("local runtime input binding mismatch")
