from __future__ import annotations

import json
import math
import os
import random
import socket
import stat
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, cast

from codequalitybench.pilot.broker_protocol import peer_credentials
from codequalitybench.pilot.budget_admission import PREFLIGHT_PROMPT
from codequalitybench.pilot.cloud_ledger import (
    AtomicPrivateHarborBudgetLedger,
    SingularCapContract,
    SingularDispatchGuard,
)
from codequalitybench.pilot.ledger import CANONICAL_LEDGER_PATH, SharedBudgetLedger
from codequalitybench.pilot.live_policy import LIVE_PILOT_POLICY as PRIVATE_PILOT_POLICY
from codequalitybench.pilot.model_prices import ModelPrices
from codequalitybench.pilot.private_harbor_workflow import (
    WorkflowContractError,
    _verified_request,
    v2_runtime_fields,
)

Provider = Callable[[dict[str, Any]], dict[str, Any]]


class BrokerDenied(RuntimeError):
    """Raised when the broker boundary rejects a request or response."""


PREFLIGHT_MARKER_MISMATCH: Final = "preflight: exact response marker was not returned"
# A model can garble the echo phrase; a bounded-cli-v1 run may ask again this
# many times. Each ask is a counted, fully accounted provider request.
PREFLIGHT_MARKER_RETRIES: Final = 2


class PreflightMarkerMismatch(RuntimeError):
    """The provider answered the preflight but did not echo the exact marker."""


PRIVATE_PILOT_LEDGER_PATH = CANONICAL_LEDGER_PATH
PRIVATE_PILOT_MAX_OUTPUT_TOKENS_PER_REQUEST = 8_192
DEFAULT_STAGE_WALL_SECONDS = 3_600
UNIX_SOCKET_PATH_MAX_BYTES = 108
ACCOUNTING_SUMMARY_SCHEMA_VERSION = 1
_BUDGET_DIMENSIONS = frozenset(
    {
        "request-count",
        "wall-time",
        "total-tokens",
        "output-tokens",
        "api-equivalent-cost",
    }
)
_BUDGET_PHASES = frozenset({"pre_dispatch", "post_response"})
_BUDGET_REASONS = frozenset(
    {
        "request-count-limit",
        "wall-time-limit",
        "total-token-limit",
        "output-token-limit",
        "api-equivalent-cost-limit",
    }
)
_ACCOUNTING_STATUSES = frozenset({"complete", "incomplete"})
_RETRY_STATUSES = frozenset({"disabled", "enabled", "reported", "unknown"})
# bounded-cli-v1 request retries: at most two extra dispatches per logical
# request, only for transient provider failures: before any response body, or a
# response body that stalled, was cut off, or carried a provider error or an
# unusable event stream. Everything else, including an unknown category, is
# never retried.
PUBLIC_MAX_REQUEST_RETRIES = 2
PUBLIC_RETRY_BACKOFF_SECONDS = (2.0, 8.0)
PUBLIC_RETRY_JITTER_FRACTION = 0.25
PUBLIC_MAX_RETRY_AFTER_SECONDS = 3_600
REQUEST_RETRY_REASONS = frozenset(
    {
        "http-429",
        "http-5xx",
        "connection-reset",
        "connection-refused",
        "connection-timeout",
        "sse-provider-error-before-output",
        "sse-provider-error",
        "sse-invalid-stream",
        "stream-stalled",
        "stream-interrupted",
    }
)
_FETCH_RETRY_CATEGORIES = frozenset(
    {"connection-reset", "connection-refused", "connection-timeout"}
)
_ESTIMATE_BASIS = "serialized-message-json-bytes-v1"


def _safe_text(value: object, *, field: str) -> str:
    if (
        type(value) is not str
        or not value
        or len(value) > 256
        or any(ord(character) < 0x20 for character in value)
    ):
        raise ValueError(f"invalid {field}")
    return value


def _nonnegative_int(value: object, *, field: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid {field}")
    return value


def _finite_nonnegative(value: object, *, field: str) -> int | float:
    if type(value) is bool or not isinstance(value, (int, float)):
        raise ValueError(f"invalid {field}")
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"invalid {field}")
    return value


def _decimal_text(value: object, *, field: str) -> str:
    if type(value) is not str or not value or len(value) > 32:
        raise ValueError(f"invalid {field}")
    try:
        parsed = Decimal(value)
    except (InvalidOperation, ValueError):
        raise ValueError(f"invalid {field}") from None
    if not parsed.is_finite() or parsed < 0:
        raise ValueError(f"invalid {field}")
    return value


def _exact_mapping(value: object, *, fields: set[str], field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError(f"invalid {field}")
    return dict(value)


@dataclass(frozen=True, slots=True)
class BrokerBudgetReceipt:
    """Authenticated, secret-free evidence for one broker budget stop."""

    schema_version: int
    run_id: str
    attempt: int
    request_id: str
    dimension: str
    phase: str
    reason: str
    provider_dispatched: bool
    request_count: int
    dispatch_count: int
    response_count: int
    observed: Mapping[str, int | str]
    projected: Mapping[str, int | str | None]
    ceilings: Mapping[str, int | float | str]
    elapsed_seconds: int | float
    estimate_basis: str | None
    accounting_status: str

    @classmethod
    def from_mapping(cls, value: object) -> BrokerBudgetReceipt:
        fields = {
            "schema_version",
            "run_id",
            "attempt",
            "request_id",
            "dimension",
            "phase",
            "reason",
            "provider_dispatched",
            "request_count",
            "dispatch_count",
            "response_count",
            "observed",
            "projected",
            "ceilings",
            "elapsed_seconds",
            "estimate_basis",
            "accounting_status",
        }
        mapping = _exact_mapping(value, fields=fields, field="budget receipt")
        if mapping["schema_version"] != 1:
            raise ValueError("invalid budget receipt schema")
        run_id = _safe_text(mapping["run_id"], field="budget receipt run id")
        request_id = _safe_text(
            mapping["request_id"], field="budget receipt request id"
        )
        attempt = _nonnegative_int(mapping["attempt"], field="budget receipt attempt")
        dimension = mapping["dimension"]
        phase = mapping["phase"]
        reason = mapping["reason"]
        if type(dimension) is not str or dimension not in _BUDGET_DIMENSIONS:
            raise ValueError("invalid budget receipt dimension")
        if type(phase) is not str or phase not in _BUDGET_PHASES:
            raise ValueError("invalid budget receipt phase")
        if type(reason) is not str or reason not in _BUDGET_REASONS:
            raise ValueError("invalid budget receipt reason")
        if type(mapping["provider_dispatched"]) is not bool:
            raise ValueError("invalid budget receipt dispatch flag")
        if phase == "pre_dispatch" and mapping["provider_dispatched"]:
            raise ValueError("pre-dispatch budget receipt claims provider dispatch")
        if phase == "post_response" and not mapping["provider_dispatched"]:
            raise ValueError("post-response budget receipt lacks provider dispatch")
        request_count = _nonnegative_int(
            mapping["request_count"], field="budget receipt request count"
        )
        dispatch_count = _nonnegative_int(
            mapping["dispatch_count"], field="budget receipt dispatch count"
        )
        response_count = _nonnegative_int(
            mapping["response_count"], field="budget receipt response count"
        )
        observed = _exact_mapping(
            mapping["observed"],
            fields={"total_tokens", "output_tokens", "cost_usd"},
            field="budget receipt observed usage",
        )
        observed_values: dict[str, int | str] = {
            "total_tokens": _nonnegative_int(
                observed["total_tokens"], field="observed total tokens"
            ),
            "output_tokens": _nonnegative_int(
                observed["output_tokens"], field="observed output tokens"
            ),
            "cost_usd": _decimal_text(observed["cost_usd"], field="observed cost"),
        }
        projected = _exact_mapping(
            mapping["projected"],
            fields={"total_tokens", "output_tokens", "cost_usd"},
            field="budget receipt projection",
        )
        projected_values: dict[str, int | str | None] = {}
        for key in ("total_tokens", "output_tokens"):
            projected_values[key] = (
                None
                if projected[key] is None
                else _nonnegative_int(projected[key], field=f"projected {key}")
            )
        projected_values["cost_usd"] = (
            None
            if projected["cost_usd"] is None
            else _decimal_text(projected["cost_usd"], field="projected cost")
        )
        ceilings = _exact_mapping(
            mapping["ceilings"],
            fields={
                "request_count",
                "wall_seconds",
                "total_tokens",
                "output_tokens",
                "provider_max_output_tokens",
                "cost_usd",
            },
            field="budget receipt ceilings",
        )
        ceiling_values: dict[str, int | float | str] = {
            "request_count": _nonnegative_int(
                ceilings["request_count"], field="request ceiling"
            ),
            "wall_seconds": _finite_nonnegative(
                ceilings["wall_seconds"], field="wall ceiling"
            ),
            "total_tokens": _nonnegative_int(
                ceilings["total_tokens"], field="total token ceiling"
            ),
            "output_tokens": _nonnegative_int(
                ceilings["output_tokens"], field="output token ceiling"
            ),
            "provider_max_output_tokens": _nonnegative_int(
                ceilings["provider_max_output_tokens"],
                field="provider maximum output ceiling",
            ),
            "cost_usd": _decimal_text(ceilings["cost_usd"], field="cost ceiling"),
        }
        estimate_basis = mapping["estimate_basis"]
        if type(estimate_basis) not in (str, type(None)):
            raise ValueError("invalid budget receipt estimate basis")
        if estimate_basis is not None and estimate_basis != _ESTIMATE_BASIS:
            raise ValueError("invalid budget receipt estimate basis")
        accounting_status = mapping["accounting_status"]
        if (
            type(accounting_status) is not str
            or accounting_status not in _ACCOUNTING_STATUSES
        ):
            raise ValueError("invalid budget receipt accounting status")
        return cls(
            schema_version=1,
            run_id=run_id,
            attempt=attempt,
            request_id=request_id,
            dimension=dimension,
            phase=phase,
            reason=reason,
            provider_dispatched=mapping["provider_dispatched"],
            request_count=request_count,
            dispatch_count=dispatch_count,
            response_count=response_count,
            observed=MappingProxyType(observed_values),
            projected=MappingProxyType(projected_values),
            ceilings=MappingProxyType(ceiling_values),
            elapsed_seconds=_finite_nonnegative(
                mapping["elapsed_seconds"], field="budget receipt elapsed time"
            ),
            estimate_basis=estimate_basis,
            accounting_status=accounting_status,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "attempt": self.attempt,
            "request_id": self.request_id,
            "dimension": self.dimension,
            "phase": self.phase,
            "reason": self.reason,
            "provider_dispatched": self.provider_dispatched,
            "request_count": self.request_count,
            "dispatch_count": self.dispatch_count,
            "response_count": self.response_count,
            "observed": dict(self.observed),
            "projected": dict(self.projected),
            "ceilings": dict(self.ceilings),
            "elapsed_seconds": self.elapsed_seconds,
            "estimate_basis": self.estimate_basis,
            "accounting_status": self.accounting_status,
        }

    @property
    def preflight_denial(self) -> bool:
        """True for a stop of the attempt-zero preflight before any dispatch."""
        return (
            self.attempt == 0
            and self.phase == "pre_dispatch"
            and not self.provider_dispatched
            and self.dispatch_count == 0
            and self.response_count == 0
        )

    def binds_attempt(self, attempt: int) -> bool:
        """Whether this receipt belongs to the primary ``attempt``.

        The preflight runs as attempt zero before the primary attempt's first
        request, so its pre-dispatch denial is the primary attempt's terminal
        budget evidence when nothing was dispatched.
        """
        return self.attempt == attempt or (attempt == 1 and self.preflight_denial)


class BrokerBudgetExceeded(BrokerDenied):
    """A broker budget stop whose safe receipt passed the trust boundary."""

    def __init__(self, receipt: BrokerBudgetReceipt) -> None:
        if not isinstance(receipt, BrokerBudgetReceipt):
            raise TypeError("receipt must be a BrokerBudgetReceipt")
        self.receipt = receipt
        message = {
            "request-count-limit": "request limit exceeded",
            "wall-time-limit": "wall-time limit exceeded",
            "total-token-limit": "total token limit exceeded",
            "output-token-limit": "output token limit exceeded",
            "api-equivalent-cost-limit": "API-equivalent cost limit exceeded",
        }[receipt.reason]
        super().__init__(f"budget: {message}")


def _validate_usage_summary(value: object) -> dict[str, int] | None:
    if value is None:
        return None
    usage = _exact_mapping(
        value,
        fields={
            "input_tokens",
            "cached_input_tokens",
            "cache_write_tokens",
            "output_tokens",
            "reasoning_tokens",
            "total_tokens",
        },
        field="accounting summary usage",
    )
    return {
        key: _nonnegative_int(usage[key], field=f"accounting summary {key}")
        for key in usage
    }


def validate_retry_reasons(value: object) -> dict[str, int]:
    """Validate a per-reason request-retry count map (reasons from the fixed enum)."""
    if not isinstance(value, Mapping) or set(value) - REQUEST_RETRY_REASONS:
        raise ValueError("invalid accounting summary retry reasons")
    return {
        key: _nonnegative_int(value[key], field="accounting summary retry reason")
        for key in sorted(value)
    }


def validate_accounting_summary(
    value: object, *, run_id: str | None = None, attempt: int | None = None
) -> dict[str, Any]:
    """Validate broker-owned accounting evidence without accepting unknown fields."""

    # ``retry_reasons`` is optional so summaries written before request retries
    # existed still validate unchanged.
    retry_reasons = None
    if isinstance(value, Mapping) and "retry_reasons" in value:
        retry_reasons = validate_retry_reasons(value["retry_reasons"])
        value = {key: item for key, item in value.items() if key != "retry_reasons"}
    mapping = _exact_mapping(
        value,
        fields={
            "schema_version",
            "run_id",
            "attempt",
            "request_count",
            "dispatch_count",
            "response_count",
            "event_count",
            "accounting_status",
            "usage",
            "cost_usd",
            "retry_count",
            "retry_status",
            "terminal_receipt",
            "overshoot",
        },
        field="accounting summary",
    )
    if mapping["schema_version"] != ACCOUNTING_SUMMARY_SCHEMA_VERSION:
        raise ValueError("invalid accounting summary schema")
    summary_run_id = _safe_text(mapping["run_id"], field="accounting summary run id")
    summary_attempt = _nonnegative_int(
        mapping["attempt"], field="accounting summary attempt"
    )
    if run_id is not None and summary_run_id != run_id:
        raise ValueError("accounting summary run binding mismatch")
    attempt_mismatch = attempt is not None and summary_attempt != attempt
    counts = {
        key: _nonnegative_int(mapping[key], field=f"accounting summary {key}")
        for key in (
            "request_count",
            "dispatch_count",
            "response_count",
            "event_count",
        )
    }
    accounting_status = mapping["accounting_status"]
    if accounting_status not in _ACCOUNTING_STATUSES:
        raise ValueError("invalid accounting summary status")
    if type(mapping["overshoot"]) is not bool:
        raise ValueError("invalid accounting summary overshoot")
    usage = _validate_usage_summary(mapping["usage"])
    cost_usd = (
        None
        if mapping["cost_usd"] is None
        else _decimal_text(mapping["cost_usd"], field="accounting summary cost")
    )
    retry_count = (
        None
        if mapping["retry_count"] is None
        else _nonnegative_int(
            mapping["retry_count"], field="accounting summary retry count"
        )
    )
    retry_status = mapping["retry_status"]
    if retry_status not in _RETRY_STATUSES:
        raise ValueError("invalid accounting summary retry status")
    if (
        retry_reasons is not None
        and retry_count is not None
        and sum(retry_reasons.values()) > retry_count
    ):
        raise ValueError("accounting summary retry reasons exceed retry count")
    if accounting_status == "complete" and (
        usage is None
        or cost_usd is None
        or retry_count is None
        or retry_status == "unknown"
    ):
        raise ValueError("complete accounting summary lacks bounded usage evidence")
    receipt_value = mapping["terminal_receipt"]
    receipt = (
        None
        if receipt_value is None
        else BrokerBudgetReceipt.from_mapping(receipt_value)
    )
    if attempt_mismatch and not (
        attempt == 1
        and summary_attempt == 0
        and receipt is not None
        and receipt.preflight_denial
        and counts["dispatch_count"] == 0
        and counts["response_count"] == 0
    ):
        raise ValueError("accounting summary attempt binding mismatch")
    if receipt is not None and (
        receipt.run_id != summary_run_id or receipt.attempt != summary_attempt
    ):
        raise ValueError("accounting summary terminal binding mismatch")
    return {
        "schema_version": ACCOUNTING_SUMMARY_SCHEMA_VERSION,
        "run_id": summary_run_id,
        "attempt": summary_attempt,
        **counts,
        "accounting_status": accounting_status,
        "usage": usage,
        "cost_usd": cost_usd,
        "retry_count": retry_count,
        "retry_status": retry_status,
        "terminal_receipt": None if receipt is None else receipt.to_dict(),
        "overshoot": mapping["overshoot"],
        **({} if retry_reasons is None else {"retry_reasons": retry_reasons}),
    }


def project_legacy_budget_terminal(
    audit_path: Path,
    *,
    run_id: str,
    attempt: int,
    source_digest: str,
) -> dict[str, Any]:
    """Project one exact legacy pre-dispatch stop without rewriting its source.

    This is deliberately narrower than the live summary path. A historical audit
    row that contains only ``RuntimeError`` or lacks identity remains unresolved.
    """

    bound_run_id = _safe_text(run_id, field="legacy projection run id")
    bound_attempt = _nonnegative_int(attempt, field="legacy projection attempt")
    bound_source_digest = _safe_text(
        source_digest, field="legacy projection source digest"
    )
    if len(bound_source_digest) != len("sha256:") + 64 or any(
        character not in "0123456789abcdef" for character in bound_source_digest[7:]
    ):
        raise ValueError("invalid legacy projection source digest")
    try:
        info = audit_path.lstat()
    except OSError:
        raise ValueError("legacy audit is unavailable") from None
    if not stat.S_ISREG(info.st_mode) or audit_path.is_symlink():
        raise ValueError("legacy audit is not a regular file")
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError("legacy audit ownership is unsafe")
    try:
        raw_lines = audit_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        raise ValueError("legacy audit is unreadable") from None
    if not raw_lines or len(raw_lines) > 10_000:
        raise ValueError("legacy audit is missing or oversized")
    matches: list[BrokerBudgetReceipt] = []
    for line in raw_lines:
        try:
            event = json.loads(line)
        except (ValueError, TypeError):
            raise ValueError("legacy audit contains malformed JSON") from None
        if not isinstance(event, Mapping):
            raise TypeError("legacy audit contains a non-object event")
        if "error_code" in event and event.get("error_code") != "BrokerBudgetExceeded":
            raise ValueError("legacy audit contains an unknown error event")
        if event.get("error_code") != "BrokerBudgetExceeded":
            continue
        receipt = BrokerBudgetReceipt.from_mapping(event.get("budget_receipt"))
        if receipt.run_id != bound_run_id or receipt.attempt != bound_attempt:
            continue
        if (
            receipt.phase != "pre_dispatch"
            or receipt.provider_dispatched
            or receipt.accounting_status != "complete"
            or all(value is None for value in receipt.projected.values())
        ):
            raise ValueError("legacy audit budget receipt is not pre-dispatch")
        matches.append(receipt)
    if len(matches) != 1:
        raise ValueError("legacy audit lacks one unambiguous typed budget stop")
    receipt = matches[0]
    safe_receipt = receipt.to_dict()
    safe_receipt.pop("request_id")
    return {
        "schema_version": "legacy-budget-terminal-v1",
        "run_id": bound_run_id,
        "attempt": bound_attempt,
        "execution_status": "failed",
        "terminal_reason": "LimitsExceeded",
        "phase": receipt.phase,
        "dimension": receipt.dimension,
        "provider_dispatched": False,
        "accounting_status": receipt.accounting_status,
        "budget_receipt": safe_receipt,
        "source_digest": bound_source_digest,
    }


def validate_unix_socket_path(path: Path) -> None:
    """Reject pathname sockets the kernel will refuse, using encoded bytes."""
    if len(os.fsencode(path)) >= UNIX_SOCKET_PATH_MAX_BYTES:
        raise ValueError("Unix socket path is too long")


class ProviderDiagnosticFailure(RuntimeError):
    """Allowlisted observations only, never upstream exception text."""

    def __init__(self, diagnostic: object) -> None:
        pairs = {
            ("worker", "unknown"),
            ("worker", "spawn-failed"),
            ("worker", "import-failed"),
            ("worker", "timeout"),
            ("worker", "invalid-response"),
            ("request", "invalid"),
            ("auth", "unavailable"),
            ("fetch", "fetch-failed"),
            ("fetch", "connection-reset"),
            ("fetch", "connection-refused"),
            ("fetch", "connection-timeout"),
            ("http", "http-status"),
            ("http", "unsupported-output-cap"),
            ("http", "model-unavailable"),
            ("http", "invalid-reasoning"),
            ("http", "instructions-required"),
            ("sse", "invalid-stream"),
            ("sse", "provider-error"),
            ("sse", "provider-error-before-output"),
            ("stream", "stalled"),
            ("stream", "interrupted"),
            ("adapter", "missing-raw"),
            ("adapter", "unknown"),
            ("accounting", "invalid-usage"),
            ("accounting", "billed-outside-subscription"),
        }
        if (
            not isinstance(diagnostic, dict)
            or not {"stage", "category"} <= diagnostic.keys()
            or diagnostic.keys()
            - {"stage", "category", "http_status", "exit_code", "retry_after_seconds"}
            or type(diagnostic["stage"]) is not str
            or type(diagnostic["category"]) is not str
            or (diagnostic["stage"], diagnostic["category"]) not in pairs
            or (("http_status" in diagnostic) != (diagnostic["stage"] == "http"))
            or (
                "http_status" in diagnostic
                and (
                    type(diagnostic["http_status"]) is not int
                    or not 300 <= diagnostic["http_status"] <= 599
                )
            )
            or (
                "retry_after_seconds" in diagnostic
                and (
                    diagnostic["stage"] != "http"
                    or type(diagnostic["retry_after_seconds"]) is not int
                    or not 0
                    <= diagnostic["retry_after_seconds"]
                    <= PUBLIC_MAX_RETRY_AFTER_SECONDS
                )
            )
            or (
                "exit_code" in diagnostic
                and (
                    type(diagnostic["exit_code"]) is not int
                    or not -255 <= diagnostic["exit_code"] <= 255
                )
            )
        ):
            raise ValueError("invalid safe provider diagnostic")
        self.diagnostic = MappingProxyType(dict(diagnostic))
        super().__init__("provider worker failed; safe categorical diagnostic retained")


def request_retry_reason(diagnostic: Mapping[str, Any]) -> str | None:
    """Map one safe provider diagnostic to a transient retry reason, else ``None``.

    Only HTTP 429, HTTP 5xx, connection reset/refused/timeout observed before
    any response body, a streamed provider error, an unusable event stream, and
    a response body that stalled or was cut off mid-stream are transient. A
    stream that failed after output began may have produced billed output the
    broker never observes; its retry reason keeps that dispatch visible. Other
    4xx, content, redaction, accounting, worker and unknown failures fail
    closed (never retried).
    """
    stage = diagnostic.get("stage")
    category = diagnostic.get("category")
    if stage == "http" and category == "http-status":
        status = diagnostic.get("http_status")
        if status == 429:
            return "http-429"
        if type(status) is int and 500 <= status <= 599:
            return "http-5xx"
        return None
    if stage == "fetch" and category in _FETCH_RETRY_CATEGORIES:
        return str(category)
    if stage == "sse" and category == "provider-error-before-output":
        return "sse-provider-error-before-output"
    if stage == "sse" and category in {"provider-error", "invalid-stream"}:
        return f"sse-{category}"
    if stage == "stream" and category in {"stalled", "interrupted"}:
        return f"stream-{category}"
    return None


class ProviderAccountingIncomplete(RuntimeError):
    """Safe observed totals that cannot satisfy disjoint usage accounting."""

    def __init__(self, accounting: object) -> None:
        counters = {
            "input_tokens",
            "output_tokens",
            "total_tokens",
            "cached_tokens",
            "reasoning_tokens",
        }
        if (
            not isinstance(accounting, dict)
            or set(accounting) != counters | {"cache_write_status"}
            or accounting["cache_write_status"] != "unreported"
            or any(
                type(accounting[key]) is not int
                or not 0 <= accounting[key] <= 2**53 - 1
                for key in counters
            )
            or accounting["total_tokens"]
            != accounting["input_tokens"] + accounting["output_tokens"]
            or accounting["cached_tokens"] > accounting["input_tokens"]
            or accounting["reasoning_tokens"] > accounting["output_tokens"]
        ):
            raise ValueError("invalid safe provider accounting receipt")
        self.accounting = MappingProxyType(dict(accounting))
        super().__init__("provider accounting incomplete: cache-write is unreported")


class ProductionBrokerIO:
    """One non-resumable Linux IPC endpoint and broker-private output leaves.

    All directories are provisioned externally. No existing leaf is adopted,
    chmodded or removed. Directory and file descriptors pin actual I/O targets.
    """

    def __init__(
        self,
        *,
        socket_path: Path,
        audit_path: Path,
        accounting_summary_path: Path | None = None,
        ready_path: Path | None,
        broker_uid: int,
        task_uid: int,
        ipc_gid: int,
    ) -> None:
        self.paths = {
            "ipc": socket_path,
            "audit": audit_path,
            "summary": accounting_summary_path
            or audit_path.with_name("accounting-summary.json"),
        }
        if ready_path is not None:
            self.paths["ready"] = ready_path
        self.broker_uid = broker_uid
        self.task_uid = task_uid
        self.ipc_gid = ipc_gid
        self.directories: dict[str, int] = {}
        self.files: dict[str, int] = {}
        self._closed = False
        try:
            if ipc_gid not in {os.getgid(), *os.getgroups()}:
                raise BrokerDenied("broker cannot assign the deployment IPC group")
            if len(set(self.paths.values())) != len(self.paths):
                raise BrokerDenied("production output leaves must be distinct")
            for role, path in self.paths.items():
                self.directories[role] = self._open_parent(
                    path.parent, ipc=role == "ipc"
                )
                if path.name in {"", ".", ".."}:
                    raise BrokerDenied("invalid production output leaf")
                self._require_absent(role)
            ipc_identity = self._identity(os.fstat(self.directories["ipc"]))
            if any(
                self._identity(os.fstat(fd)) == ipc_identity
                for role, fd in self.directories.items()
                if role != "ipc"
            ):
                raise BrokerDenied(
                    "production IPC and private outputs must be separate"
                )
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _identity(info: os.stat_result) -> tuple[int, int]:
        return info.st_dev, info.st_ino

    def _open_parent(self, path: Path, *, ipc: bool) -> int:
        if not path.is_absolute() or ".." in path.parts:
            raise BrokerDenied("production output parent must be exact and absolute")
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in path.parts[1:]:
                child = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                )
                os.close(fd)
                fd = child
                info = os.fstat(fd)
                sticky_root = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
                if info.st_uid not in {0, self.broker_uid} or (
                    info.st_mode & 0o022 and not sticky_root
                ):
                    raise BrokerDenied("untrusted production output ancestor")
                if ipc:
                    access = (
                        0o100
                        if info.st_uid == self.task_uid
                        else (0o010 if info.st_gid == self.ipc_gid else 0o001)
                    )
                    if not info.st_mode & access:
                        raise BrokerDenied(
                            "intended task cannot traverse IPC ancestors"
                        )
            info = os.fstat(fd)
            if info.st_uid != self.broker_uid or stat.S_IMODE(info.st_mode) != (
                0o710 if ipc else 0o700
            ):
                raise BrokerDenied(
                    "production output directory permissions are not exact"
                )
            if ipc and info.st_gid != self.ipc_gid:
                raise BrokerDenied("production IPC directory group mismatch")
            return fd
        except BaseException:
            os.close(fd)
            raise

    def _require_absent(self, role: str) -> None:
        try:
            os.stat(
                self.paths[role].name,
                dir_fd=self.directories[role],
                follow_symlinks=False,
            )
        except FileNotFoundError:
            return
        raise BrokerDenied("production output/socket target already exists")

    def check(self) -> None:
        if self._closed:
            raise BrokerDenied("production output descriptors are closed")
        for role, path in self.paths.items():
            probe = self._open_parent(path.parent, ipc=role == "ipc")
            try:
                if self._identity(os.fstat(probe)) != self._identity(
                    os.fstat(self.directories[role])
                ):
                    raise BrokerDenied("production output parent was replaced")
            finally:
                os.close(probe)
            if role not in self.files:
                self._require_absent(role)
                continue
            actual = os.stat(
                path.name, dir_fd=self.directories[role], follow_symlinks=False
            )
            pinned = os.fstat(self.files[role])
            expected_mode = 0o660 if role == "ipc" else 0o600
            if (
                self._identity(actual) != self._identity(pinned)
                or actual.st_uid != self.broker_uid
                or actual.st_nlink != 1
                or stat.S_IMODE(actual.st_mode) != expected_mode
                or (
                    role == "ipc"
                    and (
                        not stat.S_ISSOCK(actual.st_mode)
                        or actual.st_gid != self.ipc_gid
                    )
                )
                or (role != "ipc" and not stat.S_ISREG(actual.st_mode))
            ):
                raise BrokerDenied("production output leaf was replaced or made unsafe")

    def create_outputs(self) -> None:
        self.check()
        for role in ("audit", "summary"):
            if role in self.paths:
                fd = os.open(
                    self.paths[role].name,
                    os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=self.directories[role],
                )
                self.files[role] = fd
                os.fchmod(fd, 0o600)
                os.fsync(fd)
                os.fsync(self.directories[role])
        self.check()

    def bind(self, listener: socket.socket) -> None:
        self.check()
        parent = self.directories["ipc"]
        # AF_UNIX has no bindat. Linux's fd magic link pins the actual directory,
        # unlike chdir or resolving the mutable configured pathname again.
        listener.bind(f"/proc/self/fd/{parent}/{self.paths['ipc'].name}")
        fd = os.open(self.paths["ipc"].name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        self.files["ipc"] = fd
        if not stat.S_ISSOCK(os.fstat(fd).st_mode):
            raise BrokerDenied("production socket leaf was replaced")
        os.chown(f"/proc/self/fd/{fd}", -1, self.ipc_gid)
        os.chmod(f"/proc/self/fd/{fd}", 0o660)
        self.check()

    def write_audit(self, event: dict[str, Any]) -> None:
        self.check()
        self._write(
            self.files["audit"], (json.dumps(event, sort_keys=True) + "\n").encode()
        )

    def write_accounting_summary(self, payload: bytes) -> None:
        self.check()
        self._write(self.files["summary"], payload)

    def write_ready(self, data: bytes) -> None:
        self.check()
        if "ready" in self.paths and "ready" not in self.files and data == b"ready\n":
            # Publish only after listen(), never during provider assembly. The
            # exclusive dirfd-relative create still rejects a substituted leaf.
            fd = os.open(
                self.paths["ready"].name,
                os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=self.directories["ready"],
            )
            self.files["ready"] = fd
            os.fchmod(fd, 0o600)
            os.fsync(self.directories["ready"])
        if "ready" in self.files:
            fd = self.files["ready"]
            os.ftruncate(fd, 0)
            self._write(fd, data)

    @staticmethod
    def _write(fd: int, data: bytes) -> None:
        while data:
            count = os.write(fd, data)
            if count == 0:
                raise BrokerDenied("production output write made no progress")
            data = data[count:]
        os.fsync(fd)

    def close(self) -> None:
        self._closed = True
        for owned in (self.files, self.directories):
            while owned:
                _, fd = owned.popitem()
                os.close(fd)

    def __del__(self) -> None:
        self.close()


class BrokerServer:
    def __init__(
        self,
        *,
        socket_path: Path,
        audit_path: Path,
        accounting_summary_path: Path | None = None,
        ready_path: Path | None = None,
        capability: str,
        manifest_digest: str,
        readiness_digest: str,
        allowed_uid: int,
        allowed_gid: int,
        provider: Provider,
        max_requests: int,
        max_total_tokens: int,
        max_output_tokens: int,
        allowed_model: str = "gpt-5.6-luna",
        allowed_reasoning: str = "max",
        max_output_tokens_per_request: int = 8_192,
        derive_output_allowance: bool = False,
        max_wall_seconds: int = DEFAULT_STAGE_WALL_SECONDS,
        max_cost_usd: Decimal = Decimal("20.00"),
        input_cost_per_million: Decimal = Decimal("0.20"),
        output_cost_per_million: Decimal = Decimal("1.20"),
        list_prices: ModelPrices | None = None,
        shared_ledger_path: Path | None = None,
        cell_digest: str | None = None,
        allow_offline_attempt: bool = False,
        allow_preflight: bool = False,
        production_io: ProductionBrokerIO | None = None,
        expected_run_id: str | None = None,
        cap_request: Mapping[str, Any] | None = None,
        cap_ledger: AtomicPrivateHarborBudgetLedger | None = None,
        cap_attempt_id: str = "",
        protected_origin: float = 0.0,
        verified_exposure_digest: str | None = None,
        monotonic_seconds: Callable[[], float] = time.monotonic,
        enforce_response_identity: bool = False,
        operator_scope: str | None = None,
        allowed_provider: str = "openai-codex",
        retry_sleep: Callable[[float], None] = time.sleep,
        retry_random: Callable[[], float] = random.random,
    ) -> None:
        validate_unix_socket_path(socket_path)
        self.production_io = production_io
        self._cap_guard = None
        if cap_request is not None:
            request = _verified_request(cap_request)
            if (
                request["schema_version"] != "2.0.0"
                or request["request_digest"] != manifest_digest
                or cap_ledger is None
            ):
                raise BrokerDenied("v2 request or ledger binding mismatch")
            if shared_ledger_path is not None:
                raise BrokerDenied("no active v2 broker authorization")
            limits = v2_runtime_fields(request, protected_origin=protected_origin)
            supplied = {
                "max_requests": max_requests,
                "max_total_tokens": max_total_tokens,
                "max_output_tokens": max_output_tokens,
                "max_output_tokens_per_request": max_output_tokens_per_request,
                "max_wall_seconds": max_wall_seconds,
            }
            if (
                any(
                    type(value) is not int or value != limits[name]
                    for name, value in supplied.items()
                )
                or max_cost_usd != Decimal(str(limits["max_cost_usd"]))
                or allowed_model != request["selections"]["model"]
                or allowed_reasoning != request["selections"]["reasoning_effort"]
            ):
                raise WorkflowContractError("v2 broker limits or selection mismatch")
            self._cap_guard = SingularDispatchGuard(
                SingularCapContract.from_mapping(request["caps"]),
                request_digest=manifest_digest,
                ledger=cap_ledger,
                attempt_id=cap_attempt_id,
                protected_origin=protected_origin,
                verified_exposure_digest=verified_exposure_digest,
                monotonic_seconds=monotonic_seconds,
            )
        elif cap_ledger is not None or verified_exposure_digest is not None:
            raise BrokerDenied("v2 downgrade is prohibited")
        self.socket_path = socket_path
        self.audit_path = audit_path
        self.accounting_summary_path = accounting_summary_path or audit_path.with_name(
            "accounting-summary.json"
        )
        self.ready_path = ready_path
        self.expected_run_id = expected_run_id
        self.capability = capability
        self.manifest_digest = manifest_digest
        self.readiness_digest = readiness_digest
        self.allowed_uid = allowed_uid
        self.allowed_gid = allowed_gid
        self.provider = provider
        self.max_requests = max_requests
        self.max_total_tokens = max_total_tokens
        self.max_output_tokens = max_output_tokens
        self.allowed_model = allowed_model
        self.allowed_reasoning = allowed_reasoning
        self.max_output_tokens_per_request = max_output_tokens_per_request
        if type(derive_output_allowance) is not bool:
            raise ValueError("derived output allowance must be boolean")
        self.derive_output_allowance = derive_output_allowance
        self.max_wall_seconds = max_wall_seconds
        self.max_cost_usd = max_cost_usd
        self.input_cost_per_million = input_cost_per_million
        self.output_cost_per_million = output_cost_per_million
        # Catalog list rates for recorded cost; the flat rates above stay the
        # conservative pre-dispatch reservation.
        self.list_prices = list_prices
        self.shared_ledger_path = shared_ledger_path
        self.cell_digest = cell_digest
        self.allow_offline_attempt = allow_offline_attempt
        self.allow_preflight = allow_preflight
        self.enforce_response_identity = enforce_response_identity
        self.operator_scope = operator_scope
        self.allowed_provider = allowed_provider
        self._retry_sleep = retry_sleep
        self._retry_random = retry_random
        if self.shared_ledger_path is not None:
            self._assert_live_policy_binding()
        self._ready = threading.Event()
        self._seen_request_ids: set[str] = set()
        self._request_count = 0
        self._preflight_marker_mismatches = 0
        self._dispatch_count = 0
        self._response_count = 0
        self._event_count = 0
        self._input_tokens = 0
        self._cached_input_tokens = 0
        self._cache_write_tokens = 0
        self._reasoning_tokens = 0
        self._total_tokens = 0
        # Tokens counted against max_total_tokens. Bounded CLI runs exclude
        # cache-read input: the cost ceiling already prices it, and re-sent
        # cached history otherwise ends cheap runs far below their cost cap.
        self._ceiling_tokens = 0
        self._output_tokens = 0
        self._cost_usd = Decimal(0)
        self._retry_count: int | None = 0
        self._retry_status = "unknown"
        self._retry_reasons: dict[str, int] = {}
        self._current_dispatch: dict[str, Any] = {}
        self._accounting_status = "complete"
        self._terminal_receipt: BrokerBudgetReceipt | None = None
        self._summary_run_id: str | None = self.expected_run_id
        self._summary_attempt: int | None = None
        self._overshoot = False
        self._cell_reserved = False
        self._started = time.monotonic()
        self._last_sequences: dict[tuple[str, int], int] = {}

    def wait_until_ready(self, timeout: float = 5) -> None:
        if not self._ready.wait(timeout):
            raise TimeoutError("broker did not create its Unix socket")

    def _observe_identity(self, payload: Mapping[str, Any]) -> None:
        run_id = payload.get("run_id")
        attempt = payload.get("attempt")
        if self._summary_run_id is None and isinstance(run_id, str):
            self._summary_run_id = run_id
        if type(attempt) is int and (self._summary_attempt is None or attempt == 1):
            self._summary_attempt = attempt

    def _usage_summary(self) -> dict[str, int]:
        return {
            "input_tokens": self._input_tokens,
            "cached_input_tokens": self._cached_input_tokens,
            "cache_write_tokens": self._cache_write_tokens,
            "output_tokens": self._output_tokens,
            "reasoning_tokens": self._reasoning_tokens,
            "total_tokens": self._total_tokens,
        }

    def _accounting_summary(self) -> dict[str, Any]:
        accounting_status = (
            "incomplete" if self._retry_status == "unknown" else self._accounting_status
        )
        return {
            "schema_version": ACCOUNTING_SUMMARY_SCHEMA_VERSION,
            "run_id": self._summary_run_id or "unbound",
            "attempt": self._summary_attempt
            if self._summary_attempt is not None
            else 0,
            "request_count": self._request_count,
            "dispatch_count": self._dispatch_count,
            "response_count": self._response_count,
            "event_count": self._event_count,
            "accounting_status": accounting_status,
            "usage": self._usage_summary(),
            "cost_usd": format(self._cost_usd, "f"),
            "retry_count": self._retry_count,
            "retry_status": self._retry_status,
            "terminal_receipt": (
                None
                if self._terminal_receipt is None
                else self._terminal_receipt.to_dict()
            ),
            "overshoot": self._overshoot
            or self._ceiling_tokens > self.max_total_tokens
            or self._output_tokens > self.max_output_tokens
            or self._cost_usd > self.max_cost_usd,
            **(
                {"retry_reasons": dict(sorted(self._retry_reasons.items()))}
                if self.operator_scope == "bounded-cli-v1"
                else {}
            ),
        }

    def _write_accounting_summary(self) -> None:
        payload = (
            json.dumps(self._accounting_summary(), sort_keys=True).encode() + b"\n"
        )
        if self.production_io is not None:
            self.production_io.write_accounting_summary(payload)
            return
        path = self.accounting_summary_path
        fd = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        try:
            with os.fdopen(fd, "wb") as summary:
                summary.write(payload)
                summary.flush()
                os.fsync(summary.fileno())
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def _finalize_accounting_summary(self) -> None:
        try:
            self._write_accounting_summary()
        except (BrokerDenied, OSError, ValueError, TypeError):
            self._accounting_status = "incomplete"
            try:
                self._write_audit(
                    {
                        "status": "failed",
                        "error_code": "AccountingSummaryWriteFailed",
                        "accounting_status": "incomplete",
                        "redaction_status": "passed",
                    }
                )
            except (BrokerDenied, OSError):
                pass

    def _budget_exception(
        self,
        payload: Mapping[str, Any],
        *,
        dimension: str,
        phase: str,
        provider_dispatched: bool,
        projected_total: int | None = None,
        projected_output: int | None = None,
        projected_cost: Decimal | None = None,
    ) -> BrokerBudgetExceeded:
        reason = {
            "request-count": "request-count-limit",
            "wall-time": "wall-time-limit",
            "total-tokens": "total-token-limit",
            "output-tokens": "output-token-limit",
            "api-equivalent-cost": "api-equivalent-cost-limit",
        }[dimension]
        receipt = BrokerBudgetReceipt.from_mapping(
            {
                "schema_version": 1,
                "run_id": payload["run_id"],
                "attempt": payload["attempt"],
                "request_id": payload["request_id"],
                "dimension": dimension,
                "phase": phase,
                "reason": reason,
                "provider_dispatched": provider_dispatched,
                "request_count": self._request_count,
                "dispatch_count": self._dispatch_count,
                "response_count": self._response_count,
                "observed": {
                    "total_tokens": self._ceiling_tokens,
                    "output_tokens": self._output_tokens,
                    "cost_usd": format(self._cost_usd, "f"),
                },
                "projected": {
                    "total_tokens": projected_total,
                    "output_tokens": projected_output,
                    "cost_usd": (
                        None if projected_cost is None else format(projected_cost, "f")
                    ),
                },
                "ceilings": {
                    "request_count": self.max_requests,
                    "wall_seconds": self.max_wall_seconds,
                    "total_tokens": self.max_total_tokens,
                    "output_tokens": self.max_output_tokens,
                    "provider_max_output_tokens": self.max_output_tokens_per_request,
                    "cost_usd": format(self.max_cost_usd, "f"),
                },
                "elapsed_seconds": time.monotonic() - self._started,
                "estimate_basis": (
                    _ESTIMATE_BASIS
                    if any(
                        value is not None
                        for value in (projected_total, projected_output, projected_cost)
                    )
                    else None
                ),
                "accounting_status": (
                    "incomplete"
                    if self._retry_status == "unknown"
                    else self._accounting_status
                ),
            }
        )
        return BrokerBudgetExceeded(receipt)

    def serve(self, *, max_connections: int) -> None:
        if self.production_io is not None:
            self._serve_production(max_connections=max_connections)
            return
        if self.shared_ledger_path is not None:
            maximum_connections = self.max_requests + int(self.allow_preflight) + 1
            if not 1 <= max_connections <= maximum_connections:
                raise BrokerDenied(
                    "live broker connection limit exceeds private-pilot-v1"
                )
            if self.cell_digest is None:
                raise BrokerDenied(
                    "live broker requires an exact authorized cell digest"
                )
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.socket_path.parent, 0o700)
        if self.ready_path is not None:
            self.ready_path.unlink(missing_ok=True)
        if self.socket_path.exists() or self.socket_path.is_symlink():
            mode = self.socket_path.lstat().st_mode
            if not stat.S_ISSOCK(mode):
                raise BrokerDenied("broker path exists and is not a Unix socket")
            self.socket_path.unlink()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(str(self.socket_path))
                os.chmod(self.socket_path, 0o600)
                listener.listen(1)
                try:
                    if self.ready_path is not None:
                        self.ready_path.write_text("ready\n", encoding="utf-8")
                        os.chmod(self.ready_path, 0o600)
                    self._ready.set()
                    for _ in range(max_connections):
                        connection, _ = listener.accept()
                        with connection:
                            if self._handle(connection):
                                break
                finally:
                    if self.ready_path is not None:
                        self.ready_path.unlink(missing_ok=True)
                    self.socket_path.unlink(missing_ok=True)
        finally:
            self._finalize_accounting_summary()
            if (
                self._cell_reserved
                and self.shared_ledger_path is not None
                and self.cell_digest
            ):
                SharedBudgetLedger(
                    self.shared_ledger_path, require_historical_reservation=True
                ).finish_cell(cell_digest=self.cell_digest)

    def _assert_live_policy_binding(self) -> None:
        per_cell = dict(PRIVATE_PILOT_POLICY.per_cell_budget)
        expected = {
            "max_requests": cast(int, per_cell["provider_requests"]),
            "max_total_tokens": cast(int, per_cell["total_reported_tokens"]),
            "max_output_tokens": cast(int, per_cell["output_plus_reasoning_tokens"]),
            "max_wall_seconds": cast(int, per_cell["wall_time_seconds"]),
            "max_cost_usd": Decimal(str(per_cell["api_equivalent_cost_usd"])),
        }
        actual = {
            "max_requests": self.max_requests,
            "max_total_tokens": self.max_total_tokens,
            "max_output_tokens": self.max_output_tokens,
            "max_wall_seconds": self.max_wall_seconds,
            "max_cost_usd": self.max_cost_usd,
        }
        if actual != expected:
            raise BrokerDenied("live broker limits must exactly match private-pilot-v1")
        if not 1 <= self.max_output_tokens_per_request <= self.max_output_tokens:
            raise BrokerDenied("live broker per-request output limit is invalid")
        if (
            self.max_output_tokens_per_request
            != PRIVATE_PILOT_MAX_OUTPUT_TOKENS_PER_REQUEST
        ):
            raise BrokerDenied(
                "live broker per-request output limit must match private-pilot-v1"
            )
        if self.shared_ledger_path != PRIVATE_PILOT_LEDGER_PATH:
            raise BrokerDenied("live broker ledger path must match private-pilot-v1")
        if self.input_cost_per_million != Decimal(
            "0.20"
        ) or self.output_cost_per_million != Decimal("1.20"):
            raise BrokerDenied(
                "live broker pricing must exactly match private-pilot-v1 accounting"
            )
        policy_cells = {cell.digest: cell for cell in PRIVATE_PILOT_POLICY.cells}
        cell = policy_cells.get(self.cell_digest or "")
        if (
            cell is None
            or cell.model != self.allowed_model
            or cell.reasoning_effort != self.allowed_reasoning
        ):
            raise BrokerDenied("live broker cell is not authorized by private-pilot-v1")
        if self.allow_offline_attempt:
            raise BrokerDenied("live broker cannot admit offline attempts")

    def _serve_production(self, *, max_connections: int) -> None:
        io = self.production_io
        assert io is not None
        try:
            if (
                type(max_connections) is not int
                or not 1 <= max_connections <= self.max_requests + 1
            ):
                raise BrokerDenied("invalid production connection limit")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                io.bind(listener)
                listener.listen(1)
                io.write_ready(b"ready\n")
                self._ready.set()
                for _ in range(max_connections):
                    connection, _ = listener.accept()
                    with connection:
                        if self._handle(connection):
                            break
        finally:
            try:
                self._finalize_accounting_summary()
            finally:
                try:
                    # Non-resumable production leaves are retained, never unlinked.
                    # A replaced leaf is not cleared, written or deleted on shutdown.
                    io.write_ready(b"stopped\n")
                except (BrokerDenied, OSError):
                    pass
                finally:
                    io.close()

    def _handle(self, connection: socket.socket) -> bool:
        request_id = "unparsed"
        started = time.monotonic()
        provider_called = False
        self._current_dispatch = {}
        try:
            if self.production_io is not None:
                self.production_io.check()
            peer = peer_credentials(connection)
            if peer.uid != self.allowed_uid or peer.gid != self.allowed_gid:
                raise PermissionError("denied peer credentials")
            payload = self._receive(connection)
            request_id = str(payload.get("request_id", "missing"))
            self._validate(payload)
            self._observe_identity(payload)
            if payload["method"] == "finish":
                self._write_audit(
                    {
                        "request_id": request_id,
                        "method": "finish",
                        "status": "completed",
                        "redaction_status": "passed",
                    }
                )
                self._send(connection, {"ok": True, "response": {"status": "finished"}})
                return True
            is_preflight = payload["method"] == "preflight"
            projected_total, projected_output, projected_cost = self._project(payload)
            self._assert_budget(
                total_tokens=projected_total,
                output_tokens=projected_output,
                cost_usd=projected_cost,
                payload=payload,
                phase="pre_dispatch",
                projected_total=projected_total,
                projected_output=projected_output,
                projected_cost=projected_cost,
            )
            if (
                not is_preflight
                and self.shared_ledger_path is not None
                and not self._cell_reserved
            ):
                if self.cell_digest is None:
                    raise RuntimeError("live broker reservation binding is absent")
                SharedBudgetLedger(
                    self.shared_ledger_path, require_historical_reservation=True
                ).reserve_cell(
                    cell_digest=self.cell_digest,
                    model=self.allowed_model,
                )
                self._cell_reserved = True

            def invoke_provider(value: dict[str, Any]) -> dict[str, Any]:
                nonlocal provider_called
                provider_called = True
                self._dispatch_count += 1
                return self.provider(value)

            invoke = invoke_provider
            if self._cap_guard is not None:
                guard = self._cap_guard

                def invoke(value: dict[str, Any]) -> dict[str, Any]:
                    return guard.invoke(value, invoke_provider)

            provider_payload = payload | {
                "pricing": {
                    "input_per_million": str(self.input_cost_per_million),
                    "output_per_million": str(self.output_cost_per_million),
                }
            }
            if self.operator_scope is not None:
                provider_payload["operator_scope"] = self.operator_scope
            if self.operator_scope == "bounded-cli-v1":
                provider_payload["provider"] = self.allowed_provider
                provider_payload["protected_deadline"] = (
                    self._started + self.max_wall_seconds
                )
                self._request_count += 1
            if self.derive_output_allowance and projected_output == 0:
                raise self._budget_exception(
                    payload,
                    dimension="total-tokens",
                    phase="pre_dispatch",
                    provider_dispatched=False,
                    projected_total=projected_total + 1,
                    projected_output=0,
                    projected_cost=projected_cost,
                )
            if self.derive_output_allowance:
                provider_payload["max_output_tokens"] = projected_output
            if self.operator_scope == "bounded-cli-v1":
                response = self._dispatch_with_retries(
                    invoke,
                    provider_payload,
                    payload,
                    request_id=request_id,
                    started=started,
                    projected=(projected_total, projected_output, projected_cost),
                )
            else:
                response = invoke(provider_payload)
            self._response_count += 1
            provider_retry_count = response.get("provider_retry_count")
            if type(provider_retry_count) is int and provider_retry_count >= 0:
                if self._retry_count is not None:
                    self._retry_count += provider_retry_count
                self._retry_status = (
                    "enabled"
                    if self.operator_scope == "bounded-cli-v1"
                    else "disabled"
                    if provider_retry_count == 0
                    and response.get("provider_retry_status")
                    == "disabled_by_max_retries_zero"
                    else "reported"
                )
            else:
                self._retry_count = None
                self._retry_status = "unknown"
                self._accounting_status = "incomplete"
            if self.enforce_response_identity and (
                response.get("model") != self.allowed_model
                or response.get("provider") != self.allowed_provider
                or response.get("reasoning_configured") != self.allowed_reasoning
            ):
                raise RuntimeError("provider returned an unexpected public identity")
            if not is_preflight and self.operator_scope != "bounded-cli-v1":
                self._request_count += 1
            usage = response.get("usage")
            if not isinstance(usage, Mapping) or any(
                key not in usage
                for key in ("input", "cache_read", "cache_write", "output")
            ):
                self._accounting_status = "incomplete"
                raise RuntimeError("provider usage accounting is incomplete")
            if "reasoning" not in usage:
                self._accounting_status = "incomplete"
            reasoning = int(usage.get("reasoning", 0))
            if self.shared_ledger_path is not None:
                if response.get("provider_retry_count") != 0:
                    raise RuntimeError("provider retries must be disabled")
                if (
                    response.get("provider_retry_status")
                    != "disabled_by_max_retries_zero"
                ):
                    raise RuntimeError("provider retry-disable status is unverified")
                if (
                    "reasoning" not in usage
                    or isinstance(usage.get("reasoning"), bool)
                    or reasoning < 0
                ):
                    raise RuntimeError(
                        "provider reasoning-token usage must be reported"
                    )
            total = sum(
                int(usage.get(key, 0))
                for key in ("input", "cache_read", "cache_write", "output")
            )
            # OpenAI Responses output_tokens already includes reasoning tokens.
            # The separate reasoning field is evidence-only and must be a subset.
            output = int(usage.get("output", 0))
            if reasoning > output:
                raise RuntimeError(
                    "provider reasoning-token usage exceeds output usage"
                )
            actual_cost = self._actual_cost(dict(usage))
            input_tokens = int(usage.get("input", 0))
            cached_input_tokens = int(usage.get("cache_read", 0))
            cache_write_tokens = int(usage.get("cache_write", 0))
            self._input_tokens += input_tokens
            self._cached_input_tokens += cached_input_tokens
            self._cache_write_tokens += cache_write_tokens
            self._output_tokens += output
            self._reasoning_tokens += reasoning
            self._total_tokens += total
            self._ceiling_tokens += (
                total - cached_input_tokens
                if self.operator_scope == "bounded-cli-v1"
                else total
            )
            self._cost_usd += actual_cost
            self._assert_budget(
                total_tokens=0,
                output_tokens=0,
                cost_usd=Decimal(0),
                payload=payload,
                phase="post_response",
                provider_dispatched=True,
            )
            if self.shared_ledger_path is not None and (
                response.get("model") != self.allowed_model
            ):
                raise RuntimeError("provider returned an unexpected model identity")
            if self.shared_ledger_path is not None and (
                response.get("reasoning_configured") != self.allowed_reasoning
            ):
                raise RuntimeError(
                    "provider adapter used an unexpected reasoning effort"
                )
            # Provider-billed spend, routed model id and reporting status, only
            # for routes that report them; other audit records stay unchanged.
            billed = {
                field: response[field]
                for field in (
                    "provider_cost_usd",
                    "provider_model",
                    "cache_write_status",
                    "reasoning_token_status",
                )
                if field in response
            }
            self._write_audit(
                billed
                | {
                    "request_id": request_id,
                    "method": payload["method"],
                    "status": "completed",
                    "response_id": response.get("response_id"),
                    "input_tokens": input_tokens,
                    "cached_input_tokens": cached_input_tokens,
                    "cache_write_tokens": cache_write_tokens,
                    "output_tokens": output,
                    "reasoning_tokens": reasoning,
                    "output_plus_reasoning_tokens": output,
                    "latency_ms": response.get("latency_ms"),
                    "provider_retry_count": response.get("provider_retry_count"),
                    "response_model": response.get("model"),
                    "response_provider": response.get("provider"),
                    "response_stop_reason": response.get("stop_reason"),
                    "response_content_length": len(str(response.get("content", ""))),
                    "response_tool_call_count": len(response.get("tool_calls") or []),
                    "reasoning_configured": response.get("reasoning_configured"),
                    "broker_elapsed_ms": (time.monotonic() - started) * 1000,
                    **self._current_dispatch,
                    "redaction_status": "passed",
                }
            )
            if is_preflight:
                if str(response.get("content", "")).strip() != "FFB_PREFLIGHT_OK":
                    raise PreflightMarkerMismatch(PREFLIGHT_MARKER_MISMATCH)
                if response.get("model") != self.allowed_model:
                    raise RuntimeError("preflight: exact model was not acknowledged")
                if response.get("provider") != self.allowed_provider:
                    raise RuntimeError("preflight: exact provider was not acknowledged")
                if response.get("reasoning_configured") != self.allowed_reasoning:
                    raise RuntimeError("preflight: exact reasoning was not configured")
                response = {
                    "model": self.allowed_model,
                    "provider": self.allowed_provider,
                    "reasoning": self.allowed_reasoning,
                    "status": "available",
                }
            self._send(connection, {"ok": True, "response": response})
            return False
        except BrokerBudgetExceeded as error:
            self._terminal_receipt = error.receipt
            self._write_audit(
                {
                    "request_id": request_id,
                    "status": "failed",
                    "error_code": "BrokerBudgetExceeded",
                    "budget_receipt": error.receipt.to_dict(),
                    "budget_phase": error.receipt.phase,
                    "budget_dimension": error.receipt.dimension,
                    "provider_dispatched": error.receipt.provider_dispatched,
                    "request_count": error.receipt.request_count,
                    "known_cumulative_usage": dict(error.receipt.observed),
                    "projected_incremental_usage": dict(error.receipt.projected),
                    "ceilings": dict(error.receipt.ceilings),
                    "accounting_status": self._accounting_status,
                    "broker_elapsed_ms": (time.monotonic() - started) * 1000,
                    **self._current_dispatch,
                    "redaction_status": "passed",
                }
            )
            self._send(
                connection,
                {
                    "ok": False,
                    "error": str(error),
                    "error_code": "budget-exceeded",
                    "detail": error.receipt.to_dict(),
                },
            )
            return self.operator_scope == "bounded-cli-v1" or provider_called
        except Exception as error:  # noqa: BLE001 - RPC boundary must return a receipt
            # A garbled preflight echo was answered and accounted in full, so a
            # bounded run keeps serving for a limited number of repeat asks.
            marker_retry_allowed = False
            if isinstance(error, PreflightMarkerMismatch):
                self._preflight_marker_mismatches += 1
                marker_retry_allowed = (
                    self.operator_scope == "bounded-cli-v1"
                    and self._preflight_marker_mismatches <= PREFLIGHT_MARKER_RETRIES
                )
            if (
                provider_called
                and not isinstance(error, BrokerBudgetExceeded)
                and not marker_retry_allowed
            ):
                self._accounting_status = "incomplete"
            self._write_audit(
                {
                    "request_id": request_id,
                    "status": "denied"
                    if isinstance(error, PermissionError)
                    else "failed",
                    "error_code": type(error).__name__,
                    **(
                        {
                            "accounting_status": "incomplete",
                            "accounting": dict(error.accounting),
                        }
                        if isinstance(error, ProviderAccountingIncomplete)
                        else {}
                    ),
                    **(
                        {"provider_diagnostic": dict(error.diagnostic)}
                        if isinstance(error, ProviderDiagnosticFailure)
                        else {}
                    ),
                    "broker_elapsed_ms": (time.monotonic() - started) * 1000,
                    **self._current_dispatch,
                    "redaction_status": "passed",
                }
            )
            self._send(connection, {"ok": False, "error": str(error)})
            return provider_called and not marker_retry_allowed

    def _retry_fits(
        self,
        dispatches: int,
        delay: float,
        projected: tuple[int, int, Decimal],
    ) -> bool:
        """Whether one more dispatch of the same logical request fits every limit.

        A transient failure reports no usage, so each unanswered dispatch of this
        request is budgeted at its pre-dispatch upper bound: the retry is sent
        only if ``dispatches`` such bounds fit on top of the observed usage.
        """
        total, output, cost = projected
        return (
            self._request_count < self.max_requests
            and time.monotonic() - self._started + delay < self.max_wall_seconds
            and self._ceiling_tokens + total * dispatches <= self.max_total_tokens
            and self._output_tokens + output * dispatches <= self.max_output_tokens
            and self._cost_usd + cost * dispatches <= self.max_cost_usd
        )

    def _retry_delay(self, retry_index: int, retry_after: object) -> float:
        base = PUBLIC_RETRY_BACKOFF_SECONDS[retry_index]
        delay = base * (1 + PUBLIC_RETRY_JITTER_FRACTION * self._retry_random())
        if type(retry_after) is int:
            delay = max(delay, float(retry_after))
        return delay

    def _dispatch_with_retries(
        self,
        invoke: Provider,
        provider_payload: dict[str, Any],
        payload: Mapping[str, Any],
        *,
        request_id: str,
        started: float,
        projected: tuple[int, int, Decimal],
    ) -> dict[str, Any]:
        """Dispatch one bounded-cli-v1 request, retrying only transient failures.

        Each retry is a separately counted and audited dispatch linked to the one
        it replaces. A retry that cannot fit the request, wall, token or cost
        limits is never sent: the original failure is raised instead.
        """
        failed = 0
        while True:
            index = failed + 1
            self._current_dispatch = {
                "dispatch_id": f"{request_id}#{index}",
                "dispatch_index": index,
                "retry_of": None if index == 1 else f"{request_id}#{index - 1}",
            }
            try:
                return invoke(provider_payload)
            except ProviderDiagnosticFailure as error:
                reason = request_retry_reason(error.diagnostic)
                if reason is None:
                    self._current_dispatch["retry_disposition"] = "not-retryable"
                    raise
                self._current_dispatch["retry_reason"] = reason
                if failed >= PUBLIC_MAX_REQUEST_RETRIES:
                    self._current_dispatch["retry_disposition"] = "retries-exhausted"
                    raise
                delay = self._retry_delay(
                    failed, error.diagnostic.get("retry_after_seconds")
                )
                failed += 1
                if not self._retry_fits(failed + 1, delay, projected):
                    self._current_dispatch["retry_disposition"] = "budget-exhausted"
                    raise
                self._current_dispatch["retry_disposition"] = "retrying"
                self._write_audit(
                    {
                        "request_id": request_id,
                        "method": payload["method"],
                        "status": "retrying",
                        "error_code": type(error).__name__,
                        "provider_diagnostic": dict(error.diagnostic),
                        "retry_delay_seconds": round(delay, 3),
                        "request_count": self._request_count,
                        "broker_elapsed_ms": (time.monotonic() - started) * 1000,
                        **self._current_dispatch,
                        "redaction_status": "passed",
                    }
                )
                self._retry_sleep(delay)
                if not self._retry_fits(failed + 1, 0.0, projected):
                    self._current_dispatch["retry_disposition"] = "budget-exhausted"
                    raise
                self._request_count += 1
                if self._retry_count is not None:
                    self._retry_count += 1
                self._retry_reasons[reason] = self._retry_reasons.get(reason, 0) + 1

    def _validate(self, payload: dict[str, Any]) -> None:
        allowed_fields = {
            "version",
            "method",
            "request_id",
            "sequence",
            "run_id",
            "attempt",
            "capability",
            "manifest_digest",
            "readiness_digest",
            "model",
            "reasoning",
            "messages",
            "max_output_tokens",
        }
        unexpected = set(payload) - allowed_fields
        if unexpected:
            raise PermissionError(f"denied field: {min(unexpected)}")
        missing = allowed_fields - set(payload)
        if missing:
            raise PermissionError(f"denied missing field: {min(missing)}")
        if payload.get("version") != 1:
            raise PermissionError("denied protocol version")
        if payload.get("capability") != self.capability:
            raise PermissionError("denied capability")
        if payload.get("manifest_digest") != self.manifest_digest:
            raise PermissionError("denied manifest")
        if payload.get("readiness_digest") != self.readiness_digest:
            raise PermissionError("denied readiness")
        method = payload.get("method")
        if method not in {"complete", "preflight", "finish"}:
            raise PermissionError("denied method")
        if payload.get("model") != self.allowed_model:
            raise PermissionError("denied model")
        if payload.get("reasoning") != self.allowed_reasoning:
            raise PermissionError("denied reasoning")
        request_id = payload.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            raise PermissionError("denied request id")
        if request_id in self._seen_request_ids:
            raise PermissionError("denied replay")
        run_id = payload.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            raise PermissionError("denied run id")
        if (
            self.expected_run_id is not None
            and run_id != self.expected_run_id
            and not (method == "finish" and run_id == self.expected_run_id + "-finish")
        ):
            raise PermissionError("denied run id")
        attempt = payload.get("attempt")
        allowed_attempts = {0, 1} if self.allow_offline_attempt else {1}
        if method == "preflight":
            allowed_attempts = {0} if self.allow_preflight else set()
        if type(attempt) is not int or attempt not in allowed_attempts:
            raise PermissionError("denied attempt")
        sequence = payload.get("sequence")
        sequence_key = (run_id, attempt)
        if (
            not isinstance(sequence, int)
            or sequence != self._last_sequences.get(sequence_key, 0) + 1
        ):
            raise PermissionError("denied sequence replay or gap")
        self._seen_request_ids.add(request_id)
        self._last_sequences[sequence_key] = sequence
        counted_request = method == "complete" or (
            self.operator_scope == "bounded-cli-v1" and method == "preflight"
        )
        self._observe_identity(payload)
        if counted_request and self._request_count >= self.max_requests:
            raise self._budget_exception(
                payload,
                dimension="request-count",
                phase="pre_dispatch",
                provider_dispatched=False,
            )
        if (
            type(payload.get("max_output_tokens")) is not int
            or payload["max_output_tokens"] != self.max_output_tokens_per_request
        ):
            raise PermissionError("denied output limit")
        messages = payload.get("messages")
        if method == "finish" and messages != []:
            raise PermissionError("denied finish payload")
        if method != "finish" and (not isinstance(messages, list) or not messages):
            raise PermissionError("denied messages")
        if method == "preflight" and messages != [
            {"role": "user", "content": PREFLIGHT_PROMPT}
        ]:
            raise PermissionError("denied preflight prompt")

    def _project(self, payload: dict[str, Any]) -> tuple[int, int, Decimal]:
        input_upper_bound = len(
            json.dumps(
                payload["messages"], sort_keys=True, separators=(",", ":")
            ).encode()
        )
        output_upper_bound = int(payload["max_output_tokens"])
        if self.derive_output_allowance:
            remaining = self.max_total_tokens - self._ceiling_tokens - input_upper_bound
            output_upper_bound = min(
                self.max_output_tokens_per_request, max(remaining, 0)
            )
        cost = (
            Decimal(input_upper_bound) * self.input_cost_per_million
            + Decimal(output_upper_bound) * self.output_cost_per_million
        ) / Decimal(1_000_000)
        return input_upper_bound + output_upper_bound, output_upper_bound, cost

    def _actual_cost(self, usage: dict[str, Any]) -> Decimal:
        if self.list_prices is not None:
            # Output already includes reasoning tokens; never bill them twice.
            return self.list_prices.request_cost(
                input_tokens=int(usage.get("input", 0)),
                cached_input_tokens=int(usage.get("cache_read", 0)),
                cache_write_tokens=int(usage.get("cache_write", 0)),
                output_tokens=int(usage.get("output", 0)),
            )
        input_tokens = sum(
            int(usage.get(key, 0)) for key in ("input", "cache_read", "cache_write")
        )
        output_tokens = int(usage.get("output", 0))
        return (
            Decimal(input_tokens) * self.input_cost_per_million
            + Decimal(output_tokens) * self.output_cost_per_million
        ) / Decimal(1_000_000)

    def _assert_budget(
        self,
        *,
        total_tokens: int,
        output_tokens: int,
        cost_usd: Decimal,
        payload: Mapping[str, Any] | None = None,
        phase: str = "pre_dispatch",
        provider_dispatched: bool = False,
        projected_total: int | None = None,
        projected_output: int | None = None,
        projected_cost: Decimal | None = None,
    ) -> None:
        elapsed = time.monotonic() - self._started
        violation: tuple[str, str] | None = None
        if elapsed >= self.max_wall_seconds:
            violation = ("wall-time", "budget: wall-time limit exceeded")
        elif self._ceiling_tokens + total_tokens > self.max_total_tokens:
            violation = ("total-tokens", "budget: total token limit exceeded")
        elif self._output_tokens + output_tokens > self.max_output_tokens:
            violation = ("output-tokens", "budget: output token limit exceeded")
        elif self._cost_usd + cost_usd > self.max_cost_usd:
            violation = (
                "api-equivalent-cost",
                "budget: API-equivalent cost limit exceeded",
            )
        if violation is None:
            return
        dimension, message = violation
        if phase == "post_response":
            self._overshoot = True
        if payload is not None:
            raise self._budget_exception(
                payload,
                dimension=dimension,
                phase=phase,
                provider_dispatched=provider_dispatched,
                projected_total=projected_total,
                projected_output=projected_output,
                projected_cost=projected_cost,
            )
        raise RuntimeError(message)

    @staticmethod
    def _receive(
        connection: socket.socket, *, max_bytes: int = 2_000_000
    ) -> dict[str, Any]:
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = connection.recv(65_536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > max_bytes:
                raise ValueError("request too large")
            if b"\n" in chunk:
                break
        raw = b"".join(chunks).split(b"\n", 1)[0]
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise TypeError("request must be an object")
        return value

    @staticmethod
    def _send(connection: socket.socket, payload: dict[str, Any]) -> None:
        connection.sendall(json.dumps(payload, sort_keys=True).encode() + b"\n")

    def _write_audit(self, event: dict[str, Any]) -> None:
        if self._cap_guard is not None:
            event = event | {
                "request_digest": self._cap_guard.request_digest,
                "protected_deadline": self._cap_guard.deadline,
            }
        if self.production_io is not None:
            self.production_io.write_audit(event)
            self._event_count += 1
            return
        with self.audit_path.open("a", encoding="utf-8") as audit:
            audit.write(json.dumps(event, sort_keys=True) + "\n")
            audit.flush()
            os.fsync(audit.fileno())
        self._event_count += 1


class BrokerClient:
    def __init__(
        self,
        *,
        socket_path: Path,
        capability: str,
        manifest_digest: str,
        readiness_digest: str,
        run_id: str,
        attempt: int,
        model: str = "gpt-5.6-luna",
        reasoning: str = "max",
        max_output_tokens: int = 8_192,
        timeout_seconds: float = 120,
        protected_deadline: float | None = None,
        max_response_bytes: int = 4_000_000,
    ) -> None:
        validate_unix_socket_path(socket_path)
        self.socket_path = socket_path
        self.capability = capability
        self.manifest_digest = manifest_digest
        self.readiness_digest = readiness_digest
        self.run_id = run_id
        self.attempt = attempt
        self.model = model
        self.reasoning = reasoning
        self.max_output_tokens = max_output_tokens
        self.timeout_seconds = timeout_seconds
        self.protected_deadline = protected_deadline
        self.max_response_bytes = max_response_bytes
        self.sequence = 0

    def complete(self, messages: list[dict[str, Any]]) -> dict[str, Any]:
        return self._request(method="complete", messages=messages)

    def preflight(self, *, marker_retries: int = 0) -> dict[str, Any]:
        """Run the preflight, asking again when only the echo was garbled."""
        if self.attempt != 0:
            raise BrokerDenied("preflight requires attempt zero")
        for remaining in range(marker_retries, -1, -1):
            try:
                return self._request(
                    method="preflight",
                    messages=[{"role": "user", "content": PREFLIGHT_PROMPT}],
                )
            except BrokerBudgetExceeded:
                raise
            except BrokerDenied as error:
                if remaining == 0 or str(error) != PREFLIGHT_MARKER_MISMATCH:
                    raise
        raise AssertionError("unreachable")

    def finish(self) -> dict[str, Any]:
        if self.attempt != 1:
            raise BrokerDenied("finish requires the primary attempt")
        return self._request(method="finish", messages=[])

    def _request(
        self, *, method: str, messages: list[dict[str, Any]]
    ) -> dict[str, Any]:
        self.sequence += 1
        payload = {
            "version": 1,
            "method": method,
            "request_id": f"{self.run_id}-attempt-{self.attempt}-request-{self.sequence}",
            "sequence": self.sequence,
            "run_id": self.run_id,
            "attempt": self.attempt,
            "capability": self.capability,
            "manifest_digest": self.manifest_digest,
            "readiness_digest": self.readiness_digest,
            "model": self.model,
            "reasoning": self.reasoning,
            "messages": messages,
            "max_output_tokens": self.max_output_tokens,
        }
        try:
            mode = self.socket_path.stat().st_mode
        except FileNotFoundError as error:
            raise BrokerDenied("broker Unix socket is absent") from error
        if not stat.S_ISSOCK(mode):
            raise BrokerDenied("broker path is not a Unix socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            timeout = self.timeout_seconds
            if self.protected_deadline is not None:
                timeout = self.protected_deadline - time.monotonic()
                if timeout <= 0:
                    raise BrokerDenied("protected stage deadline elapsed")
            connection.settimeout(timeout)
            connection.connect(str(self.socket_path))
            connection.sendall(json.dumps(payload, sort_keys=True).encode() + b"\n")
            response = BrokerServer._receive(
                connection, max_bytes=self.max_response_bytes
            )
        if not response.get("ok"):
            if response.get("error_code") == "budget-exceeded":
                try:
                    receipt = BrokerBudgetReceipt.from_mapping(response.get("detail"))
                except (TypeError, ValueError):
                    raise BrokerDenied(
                        "broker returned an invalid budget receipt"
                    ) from None
                if (
                    receipt.run_id != self.run_id
                    or receipt.attempt != self.attempt
                    or receipt.request_id != payload["request_id"]
                ):
                    raise BrokerDenied("broker budget receipt identity mismatch")
                raise BrokerBudgetExceeded(receipt)
            raise BrokerDenied(str(response.get("error", "broker denied request")))
        result = response.get("response")
        if not isinstance(result, dict):
            raise TypeError("broker returned an invalid response")
        return result
