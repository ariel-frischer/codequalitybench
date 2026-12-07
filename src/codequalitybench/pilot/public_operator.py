"""Versioned public local execution adapter for ``bounded-cli-v1``.

This module is the only public execution admission path. It validates the
request and current policy before reserving an immutable output/evidence pair,
then composes the existing contained LocalRuntime. It never falls back to a
host task runner or fabricates a successful result.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import time
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from types import MappingProxyType
from typing import Any

from codequalitybench.harnesses import (
    CLAUDE_CODE,
    MINI_SWE_AGENT,
    HarnessError,
    harness_for,
    harness_selection,
    harness_treatment,
    instruction_delivery,
    resolve_claude_code_binary,
    validate_runtime_harness,
)
from codequalitybench.instruction_sets import InstructionSet
from codequalitybench.pilot import local_operator
from codequalitybench.pilot.broker import (
    BrokerBudgetExceeded,
    BrokerBudgetReceipt,
    BrokerDenied,
    validate_accounting_summary,
)
from codequalitybench.pilot.budget_admission import (
    preflight_denial_reason,
    require_cap_admits_one_request,
)
from codequalitybench.pilot.local_operator import LocalRuntime
from codequalitybench.pilot.modal_prerequisites import TASK_BACKENDS
from codequalitybench.pilot.model_prices import ModelPrices, PriceUnavailable
from codequalitybench.pilot.run_grading import execution_outcome
from codequalitybench.pilot.stage_redo import (
    HOST_SUSPEND_GAP_SECONDS,
    INFRA_REASONS,
    detect_infra_failure,
    host_suspend_gap,
)
from codequalitybench.profiles import (
    LIMIT_FIELDS,
    LIMIT_SOURCE_DEFAULT,
    LIMIT_SOURCE_OVERRIDE,
    PROFILE_EFFORTS,
    REPOSITORY_OVERRIDE_MARKER_FIELDS,
    ProfileError,
    future_repository_budget,
    limit_override_marker,
    repository_limit_overrides,
)
from codequalitybench.provider_routes import provider_routes
from codequalitybench.repository_task_drafts import (
    BUILD_TASK_ID,
    BUILD_TEST_TOOLCHAIN_BINDING_ID,
    DRAFT_TASK_IDS,
    DRAFT_TASKS,
    LIFECYCLE_DRAFTS,
    LIFECYCLE_TASK_IDS,
    NETWORKX_SOURCE_ADMITTED_TASK_ID,
    STATIC_NO_NETWORK_TASK_IDS,
    is_lifecycle_stage_name,
    lifecycle_stages,
    load_draft_task,
    networkx_runtime_identity,
)
from codequalitybench.repository_tasks import (
    REPOSITORY_TASK_IDS,
    REPOSITORY_TASKS,
    load_task,
)
from codequalitybench.task_identity import (
    PUBLIC_TASK_SLUGS,
    canonical_task_slug,
    validate_task_pair,
)

PUBLIC_POLICY_VERSION = "bounded-cli-v1"
PUBLIC_OPERATOR_SCOPE = "bounded-cli-v1"
PUBLIC_PROVIDER = "openai-codex"
PUBLIC_AUTHENTICATION = "chatgpt-oauth"
# Each explicitly selectable provider has exactly one authentication route.
PUBLIC_ROUTES = provider_routes()
PUBLIC_TASKS = PUBLIC_TASK_SLUGS
_PUBLIC_LIMIT_FIELDS = frozenset(LIMIT_FIELDS)
# Optional explicit marker; present only when an operator overrides the envelope.
_LIMIT_MARKER_FIELDS = frozenset({"limit_source", "limit_overrides"})
_PUBLIC_RUNTIME_REQUEST_FIELDS = frozenset(
    {
        "policy_version",
        "task_id",
        "task_slug",
        "model",
        "provider",
        "authentication",
        "reasoning_effort",
        "limits",
        "approved",
    }
)
_PUBLIC_BROKER_FIELDS = frozenset(
    {
        "public_policy_version",
        "operator_scope",
        "policy_path",
        "policy_digest",
        "public_request",
        "model",
        "reasoning",
        "provider_mode",
        "authentication",
        "allowed_uid",
        "allowed_gid",
        "run_dir",
        "capability_file",
        "repository_revision",
        "fixture_manifest_digest",
        "manifest_digest",
        "readiness_digest",
        "task_id",
        "task_slug",
        "run_id",
        "expected_run_id",
        "socket_path",
        "audit_path",
        "ready_path",
        "max_cost_usd",
        "input_cost_per_million",
        "output_cost_per_million",
        "list_pricing",
        "max_requests",
        "max_total_tokens",
        "max_output_tokens",
        "max_output_tokens_per_request",
        "derive_output_allowance",
        "max_wall_seconds",
        "max_connections",
        "allow_preflight",
    }
)
_POLICY_MARKERS = (
    "## Public benchmark commands",
    "bounded-cli-v1",
    "explicit user approval",
    "credential isolation",
    "finite workload timeout",
    "request limit",
    "no fallback",
    "owned resources",
    "ungraded",
    "unsupported",
    "not a hard billing cap",
)
_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_REVISION40 = re.compile(r"[0-9a-f]{40}\Z")
_HEX64 = re.compile(r"sha256:[0-9a-f]{64}\Z")
# One optional vendor segment: OpenRouter's non-OpenAI catalog ids such as
# ``z-ai/glm-5.3-flash``. OpenAI models keep their bare id on every route.
_MODEL_SYNTAX = re.compile(
    r"(?=.{1,128}\Z)[A-Za-z0-9][A-Za-z0-9._:-]*(?:/[A-Za-z0-9][A-Za-z0-9._:-]*)?\Z"
)
_ATTEMPT_DIRECTORY = re.compile(r"attempt-001-([0-9a-f]{32})\Z")
_LEGACY_PUBLIC_STEP_LIMIT = 9
_FUTURE_PREFLIGHT_REQUESTS = 1
_PUBLIC_HEADER = re.compile(
    r"^\s*##\s+public\s+benchmark\s+commands\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_HISTORICAL_HEADER = re.compile(
    r"^\s*##\s+historical\s+compatibility\s+policy\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_REPOSITORY_TASK_DIFFICULTIES = {
    **{str(task["id"]): str(task["difficulty"]) for task in REPOSITORY_TASKS},
    **{str(task["id"]): str(task["difficulty"]) for task in DRAFT_TASKS},
    **{
        task_id: str(entry["difficulty"]) for task_id, entry in LIFECYCLE_DRAFTS.items()
    },
}
# Two-stage drafts executed through the lifecycle materializer. The TinyDB v2
# lifecycle keeps its historical initial-only draft path; v3 supersedes it here.
LIFECYCLE_RUN_TASK_IDS = LIFECYCLE_TASK_IDS - DRAFT_TASK_IDS
# Lifecycle runs only: their task containers are static no-network and use
# the Python image, which the in-sandbox loopback forwarder needs.
CLAUDE_CODE_TASK_IDS = LIFECYCLE_RUN_TASK_IDS & STATIC_NO_NETWORK_TASK_IDS
PUBLIC_TERMINAL_SCHEMA_VERSION = "1.0.0"
_PUBLIC_TERMINAL_RECORD_KIND = "public-terminal-receipt"
_TERMINAL_OUTCOMES = frozenset({"completed", "failed"})
_TERMINAL_OPERATIONAL_STATUSES = frozenset({"not_started", "passed", "failed"})
_TERMINAL_DISPATCH_STATES = frozenset(
    {"not-dispatched", "dispatched", "unanswered", "unknown"}
)
_TERMINAL_USAGE_STATES = frozenset({"complete", "incomplete", "unknown"})
_TERMINAL_ACCOUNTING_STATES = frozenset({"complete", "incomplete", "missing"})
_TERMINAL_CLEANUP_STATES = frozenset({"verified", "unverified", "unknown"})
_SAFE_TERMINAL_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}\Z")
_SAFE_TERMINAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:-]{0,255}\Z")
_SAFE_ERROR_NAMES = frozenset(
    {
        "BrokerDenied",
        "BrokerBudgetExceeded",
        "LimitsExceeded",
        "ControllerFailed",
        "ValueError",
        "TypeError",
        "OSError",
        "RuntimeError",
        "TimeoutError",
        "KeyboardInterrupt",
        "Exception",
    }
)
_SAFE_TERMINAL_REASONS = _SAFE_ERROR_NAMES | frozenset(
    {
        "AgentError",
        "TimeExceeded",
        "RepeatedFormatError",
        "harbor-trial-error",
        "missing-or-invalid-agent-outcome",
        "user-revoked",
        "public-deadline",
        "transport-failed",
        "UnknownError",
    }
)
_PUBLIC_AGENT_STATUSES = frozenset(
    {
        "Submitted",
        "LimitsExceeded",
        "TimeExceeded",
        "RepeatedFormatError",
        "AgentError",
        "Unknown",
    }
)
_SAFE_FAILURE_PHASES = frozenset(
    {
        "broker-start",
        "broker-ready",
        "provider-preflight",
        "harbor-run",
        "broker-finish",
        "unclassified",
    }
)
_SAFE_CLEANUP_OBSERVATIONS = frozenset(
    {
        "owned-container-absence-verified",
        "owned-containers-remain",
        "unverified-controller-not-reaped",
        "unverified-no-project-binding",
        "owned-networks-remain",
        "absence-verified",
        "unverified",
        "missing-or-invalid",
        "invalid",
    }
)


@dataclass(frozen=True)
class LifecycleStageRequest:
    """One stage of a lifecycle run.

    Every stage after ``initial`` carries the retained previous-stage archive
    bytes and their digest; the runtime starts the fresh session from exactly
    those bytes. ``instruction_set`` is the optional treatment placed before
    the task prompt; every stage of one run carries the same set.
    """

    stage: str
    prior_source: bytes | None = None
    prior_source_digest: str | None = None
    instruction_set: InstructionSet | None = None

    def __post_init__(self) -> None:
        if not is_lifecycle_stage_name(self.stage):
            raise ValueError("unknown lifecycle stage")
        later = self.stage != "initial"
        if later != (self.prior_source is not None) or later != (
            self.prior_source_digest is not None
        ):
            raise ValueError("lifecycle prior source binding mismatch")
        if (
            self.prior_source is not None
            and _digest(self.prior_source) != self.prior_source_digest
        ):
            raise ValueError("lifecycle prior source digest mismatch")


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def _terminal_token(value: object, *, field: str) -> str:
    if not isinstance(value, str) or _SAFE_TERMINAL_TOKEN.fullmatch(value) is None:
        raise ValueError(f"invalid public terminal {field}")
    return value


def _terminal_id(value: object, *, field: str) -> str:
    if not isinstance(value, str) or _SAFE_TERMINAL_ID.fullmatch(value) is None:
        raise ValueError(f"invalid public terminal {field}")
    return value


def _terminal_count(value: object, *, field: str) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid public terminal {field}")
    return value


def _terminal_required_count(value: object, *, field: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid public terminal {field}")
    return value


def _terminal_mapping(value: object, *, fields: set[str], field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError(f"invalid public terminal {field}")
    return dict(value)


@dataclass(frozen=True, slots=True)
class PublicTerminalReceipt:
    """Typed, host-owned terminal evidence for one admitted public attempt."""

    record_kind: str
    schema_version: str
    receipt_id: str
    run_id: str
    task_id: str
    attempt: int
    stage_id: str
    lifecycle_complete: bool
    outcome: str
    terminal_reason: str | None
    operational: Mapping[str, Any]
    dispatch: Mapping[str, Any]
    usage: Mapping[str, Any]
    accounting: Mapping[str, Any]
    cleanup: Mapping[str, Any]

    @classmethod
    def create(
        cls,
        *,
        run_id: str,
        task_id: str,
        attempt: int,
        stage_id: str,
        outcome: str,
        terminal_reason: str | None,
        operational: Mapping[str, Any],
        dispatch: Mapping[str, Any],
        usage: Mapping[str, Any],
        accounting: Mapping[str, Any],
        cleanup: Mapping[str, Any],
    ) -> PublicTerminalReceipt:
        body = {
            "record_kind": _PUBLIC_TERMINAL_RECORD_KIND,
            "schema_version": PUBLIC_TERMINAL_SCHEMA_VERSION,
            "run_id": run_id,
            "task_id": task_id,
            "attempt": attempt,
            "stage_id": stage_id,
            "lifecycle_complete": False,
            "outcome": outcome,
            "terminal_reason": terminal_reason,
            "operational": dict(operational),
            "dispatch": dict(dispatch),
            "usage": dict(usage),
            "accounting": dict(accounting),
            "cleanup": dict(cleanup),
        }
        return cls.from_mapping(body | {"receipt_id": _digest(_canonical(body))})

    @classmethod
    def from_mapping(cls, value: object) -> PublicTerminalReceipt:
        fields = {
            "record_kind",
            "schema_version",
            "receipt_id",
            "run_id",
            "task_id",
            "attempt",
            "stage_id",
            "lifecycle_complete",
            "outcome",
            "terminal_reason",
            "operational",
            "dispatch",
            "usage",
            "accounting",
            "cleanup",
        }
        mapping = _terminal_mapping(value, fields=fields, field="receipt")
        if mapping["record_kind"] != _PUBLIC_TERMINAL_RECORD_KIND:
            raise ValueError("invalid public terminal record kind")
        if mapping["schema_version"] != PUBLIC_TERMINAL_SCHEMA_VERSION:
            raise ValueError("invalid public terminal schema")
        run_id = _terminal_id(mapping["run_id"], field="run id")
        task_id = _terminal_token(mapping["task_id"], field="task id")
        stage_id = _terminal_token(mapping["stage_id"], field="stage id")
        if type(mapping["attempt"]) is not int or mapping["attempt"] != 1:
            raise ValueError("invalid public terminal attempt")
        if mapping["lifecycle_complete"] is not False:
            raise ValueError("public initial terminal cannot complete lifecycle")
        outcome = mapping["outcome"]
        if not isinstance(outcome, str) or outcome not in _TERMINAL_OUTCOMES:
            raise ValueError("invalid public terminal outcome")
        terminal_reason = mapping["terminal_reason"]
        if terminal_reason is not None:
            terminal_reason = _terminal_token(terminal_reason, field="terminal reason")
            if terminal_reason not in _SAFE_TERMINAL_REASONS:
                raise ValueError("invalid public terminal reason")

        operational = _terminal_mapping(
            mapping["operational"],
            fields={"status", "error_class"},
            field="operational state",
        )
        if (
            not isinstance(operational["status"], str)
            or operational["status"] not in _TERMINAL_OPERATIONAL_STATUSES
        ):
            raise ValueError("invalid public terminal operational status")
        error_class = operational["error_class"]
        if error_class is not None:
            error_class = _terminal_token(error_class, field="error class")
            if error_class not in _SAFE_TERMINAL_REASONS:
                raise ValueError("invalid public terminal error class")
        operational = {
            "status": operational["status"],
            "error_class": error_class,
        }

        dispatch = _terminal_mapping(
            mapping["dispatch"],
            fields={"state", "request_count", "dispatch_count", "response_count"},
            field="dispatch state",
        )
        dispatch_state = dispatch["state"]
        if (
            not isinstance(dispatch_state, str)
            or dispatch_state not in _TERMINAL_DISPATCH_STATES
        ):
            raise ValueError("invalid public terminal dispatch state")
        dispatch = {
            "state": dispatch_state,
            "request_count": _terminal_count(
                dispatch["request_count"], field="request count"
            ),
            "dispatch_count": _terminal_count(
                dispatch["dispatch_count"], field="dispatch count"
            ),
            "response_count": _terminal_count(
                dispatch["response_count"], field="response count"
            ),
        }
        if (
            dispatch["dispatch_count"] is not None
            and dispatch["response_count"] is not None
            and dispatch["response_count"] > dispatch["dispatch_count"]
        ):
            raise ValueError("public terminal response count exceeds dispatch count")

        usage = _terminal_mapping(
            mapping["usage"],
            fields={"status", "usage", "cost_usd", "retry_count", "retry_status"},
            field="usage state",
        )
        usage_status = usage["status"]
        if (
            not isinstance(usage_status, str)
            or usage_status not in _TERMINAL_USAGE_STATES
        ):
            raise ValueError("invalid public terminal usage status")
        usage_value = usage["usage"]
        if usage_status != "complete" and usage_value is not None:
            raise ValueError("incomplete public terminal usage must remain absent")
        if usage_status == "complete" and not isinstance(usage_value, Mapping):
            raise ValueError("complete public terminal usage is missing")
        if usage_value is not None:
            usage_value = _terminal_mapping(
                usage_value,
                fields={
                    "input_tokens",
                    "cached_input_tokens",
                    "cache_write_tokens",
                    "output_tokens",
                    "reasoning_tokens",
                    "total_tokens",
                },
                field="usage values",
            )
            usage_value = {
                key: _terminal_required_count(usage_value[key], field=key)
                for key in usage_value
            }
        cost_usd = usage["cost_usd"]
        if cost_usd is not None:
            if not isinstance(cost_usd, str) or not cost_usd or len(cost_usd) > 32:
                raise ValueError("invalid public terminal cost")
            try:
                parsed_cost = Decimal(cost_usd)
            except (InvalidOperation, ValueError):
                raise ValueError("invalid public terminal cost") from None
            if not parsed_cost.is_finite() or parsed_cost < 0:
                raise ValueError("invalid public terminal cost")
        retry_count = _terminal_count(usage["retry_count"], field="retry count")
        retry_status = usage["retry_status"]
        if not isinstance(retry_status, str) or retry_status not in {
            "disabled",
            "enabled",
            "reported",
            "unknown",
        }:
            raise ValueError("invalid public terminal retry status")
        if usage_status == "complete" and (
            cost_usd is None or retry_count is None or retry_status == "unknown"
        ):
            raise ValueError("complete public terminal usage lacks accounting")
        if usage_status != "complete" and (
            cost_usd is not None or retry_count is not None or retry_status != "unknown"
        ):
            raise ValueError("incomplete public terminal accounting must remain absent")
        usage = {
            "status": usage_status,
            "usage": usage_value,
            "cost_usd": cost_usd,
            "retry_count": retry_count,
            "retry_status": retry_status,
        }

        accounting = _terminal_mapping(
            mapping["accounting"],
            fields={"status", "budget_receipt"},
            field="accounting state",
        )
        accounting_status = accounting["status"]
        if (
            not isinstance(accounting_status, str)
            or accounting_status not in _TERMINAL_ACCOUNTING_STATES
        ):
            raise ValueError("invalid public terminal accounting status")
        budget_receipt = accounting["budget_receipt"]
        if budget_receipt is not None:
            parsed_receipt = BrokerBudgetReceipt.from_mapping(budget_receipt)
            budget_receipt = dict(parsed_receipt.to_dict())
            if parsed_receipt.run_id != run_id or not parsed_receipt.binds_attempt(
                mapping["attempt"]
            ):
                raise ValueError("public terminal budget receipt binding mismatch")
        accounting = {
            "status": accounting_status,
            "budget_receipt": budget_receipt,
        }

        cleanup = _terminal_mapping(
            mapping["cleanup"],
            fields={"status", "owner_bound", "evidence_status"},
            field="cleanup state",
        )
        cleanup_status = cleanup["status"]
        if (
            not isinstance(cleanup_status, str)
            or cleanup_status not in _TERMINAL_CLEANUP_STATES
        ):
            raise ValueError("invalid public terminal cleanup status")
        if type(cleanup["owner_bound"]) is not bool:
            raise ValueError("invalid public terminal cleanup ownership")
        evidence_status = _terminal_token(
            cleanup["evidence_status"], field="cleanup evidence status"
        )
        if evidence_status not in _SAFE_CLEANUP_OBSERVATIONS:
            raise ValueError("invalid public terminal cleanup evidence")
        cleanup = {
            "status": cleanup_status,
            "owner_bound": cleanup["owner_bound"],
            "evidence_status": evidence_status,
        }

        receipt_id = mapping["receipt_id"]
        if not isinstance(receipt_id, str) or _HEX64.fullmatch(receipt_id) is None:
            raise ValueError("invalid public terminal receipt identity")
        body = {key: mapping[key] for key in fields if key != "receipt_id"}
        body.update(
            operational=operational,
            dispatch=dispatch,
            usage=usage,
            accounting=accounting,
            cleanup=cleanup,
        )
        if receipt_id != _digest(_canonical(body)):
            raise ValueError("public terminal receipt identity mismatch")
        return cls(
            record_kind=_PUBLIC_TERMINAL_RECORD_KIND,
            schema_version=PUBLIC_TERMINAL_SCHEMA_VERSION,
            receipt_id=receipt_id,
            run_id=run_id,
            task_id=task_id,
            attempt=1,
            stage_id=stage_id,
            lifecycle_complete=False,
            outcome=outcome,
            terminal_reason=terminal_reason,
            operational=MappingProxyType(operational),
            dispatch=MappingProxyType(dispatch),
            usage=MappingProxyType(usage),
            accounting=MappingProxyType(accounting),
            cleanup=MappingProxyType(cleanup),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_kind": self.record_kind,
            "schema_version": self.schema_version,
            "receipt_id": self.receipt_id,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "attempt": self.attempt,
            "stage_id": self.stage_id,
            "lifecycle_complete": self.lifecycle_complete,
            "outcome": self.outcome,
            "terminal_reason": self.terminal_reason,
            "operational": dict(self.operational),
            "dispatch": dict(self.dispatch),
            "usage": dict(self.usage),
            "accounting": dict(self.accounting),
            "cleanup": dict(self.cleanup),
        }


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate public request field")
        result[key] = value
    return result


def _validated_public_request(request: object, *, boundary: str) -> dict[str, Any]:
    """Validate the closed public request and its canonical task selection."""
    if not isinstance(request, Mapping):
        raise TypeError(f"public {boundary} request is missing")
    if set(request) not in (
        _PUBLIC_RUNTIME_REQUEST_FIELDS,
        _PUBLIC_RUNTIME_REQUEST_FIELDS | _LIMIT_MARKER_FIELDS,
    ):
        raise ValueError(f"public {boundary} request fields mismatch")
    request_without_slug = {
        key: value for key, value in request.items() if key != "task_slug"
    }
    validate_request(request_without_slug)
    validate_task_pair(request["task_id"], request["task_slug"], boundary=boundary)
    return dict(request)


def _public_manifest_binding(
    request_digest: str,
    repository_revision: object,
    fixture_digest: object,
    *,
    boundary: str,
) -> str:
    """Return the exact public manifest binding after validating its identities."""
    if (
        not isinstance(repository_revision, str)
        or _REVISION40.fullmatch(repository_revision) is None
    ):
        raise ValueError(f"public {boundary} repository revision binding is invalid")
    if not isinstance(fixture_digest, str) or _HEX64.fullmatch(fixture_digest) is None:
        raise ValueError(
            f"public {boundary} fixture manifest digest binding is invalid"
        )
    return _digest(
        _canonical(
            {
                "request_digest": request_digest,
                "repository_revision": repository_revision,
                "fixture_manifest_digest": fixture_digest,
            }
        )
    )


def _required_policy_digest(value: object, *, boundary: str) -> str:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError(f"public {boundary} policy digest is missing or malformed")
    return value


def _validate_public_run_identity(
    run_id: object,
    expected_run_id: object,
    task_id: str,
    *,
    boundary: str,
) -> None:
    if not isinstance(run_id, str) or not isinstance(expected_run_id, str):
        raise ValueError(  # noqa: TRY004
            f"public {boundary} run identity is missing"
        )
    if run_id != expected_run_id:
        raise ValueError(f"public {boundary} run identity mismatch")
    prefix = f"{PUBLIC_POLICY_VERSION}/{task_id}/"
    if not run_id.startswith(prefix) or _HEX32.fullmatch(run_id[len(prefix) :]) is None:
        raise ValueError(f"public {boundary} run identity is not canonical")


def _stage_redo_binding(stage_redo: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate the single infrastructure redo marker for one stage attempt."""
    if stage_redo is None:
        return {}
    redo_of = stage_redo.get("redo_of") if isinstance(stage_redo, Mapping) else None
    if (
        not isinstance(stage_redo, Mapping)
        or set(stage_redo) != {"attempt", "redo_of", "reason"}
        or stage_redo["attempt"] != 2
        or stage_redo["reason"] not in INFRA_REASONS
        or not isinstance(redo_of, str)
        or not redo_of.startswith(f"{PUBLIC_POLICY_VERSION}/")
        or _HEX32.fullmatch(redo_of.rsplit("/", 1)[-1]) is None
    ):
        raise ValueError("public stage redo binding is malformed")
    return {
        "stage_attempt": 2,
        "stage_redo_of": redo_of,
        "stage_redo_reason": stage_redo["reason"],
    }


def _queue_output_binding(task_id: str, output: Path) -> dict[str, str] | None:
    """Validate the queue identity encoded by a task's output directory.

    The public operator remains usable for generic bounded local requests. The
    ordered Towncrier slot has an additional queue contract: its output path is
    the immutable attempt identity, while the adapter's ``run_id`` remains a
    separate identity generated by the operator.
    """
    if task_id != "towncrier-collision-lifecycle-v1":
        return None
    candidate = output.absolute()
    match = _ATTEMPT_DIRECTORY.fullmatch(candidate.name)
    if (
        match is None
        or candidate.parent.name != f"03-{task_id}"
        or candidate.parent.parent.name != "simple"
    ):
        raise ValueError("public queue output/task binding mismatch")
    return {
        "tier": "simple",
        "slot": "03",
        "task_id": task_id,
        "stage_id": "initial",
        "directory_nonce": match.group(1),
    }


def _private_directory(path: Path) -> None:
    local_operator._private(path, directory=True)


def _ensure_private_directory(path: Path) -> None:
    if path.exists() or path.is_symlink():
        _private_directory(path)
        return
    path.mkdir(parents=True, mode=0o700)
    _private_directory(path)


def _safe_output_parent(path: Path) -> None:
    """Check parent ownership without requiring the parent itself to be private."""
    current = path
    while True:
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or current.is_symlink():
            raise ValueError("public output parent must be a real directory")
        sticky_root = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
        if info.st_uid not in {0, os.getuid()} or (
            info.st_mode & 0o022 and not sticky_root
        ):
            raise ValueError("public output parent ownership denied")
        if current.parent == current:
            return
        current = current.parent


def _decimal_string(value: object, *, field: str) -> Decimal:
    if not isinstance(value, str) or not re.fullmatch(
        r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?", value
    ):
        raise ValueError(f"{field} must be a decimal string")
    try:
        parsed = Decimal(value)
    except InvalidOperation:
        raise ValueError(f"{field} must be a decimal string") from None
    if not parsed.is_finite() or parsed <= 0:
        raise ValueError(f"{field} must be a finite positive decimal string")
    runtime_value = float(parsed)
    if (
        not math.isfinite(runtime_value)
        or runtime_value <= 0
        or Decimal(str(runtime_value)) != parsed
    ):
        raise ValueError(
            f"{field} is not representable by the runtime numeric transport"
        )
    return parsed


def _positive_int(value: object, *, field: str) -> None:
    if type(value) is not int or value <= 0:
        raise ValueError(f"{field} must be a finite positive integer")


def validate_request(request: Mapping[str, Any]) -> None:
    """Validate the public request without reading credentials or starting effects."""
    if not isinstance(request, Mapping):
        raise TypeError("public request must be an object")
    expected = {
        "policy_version",
        "task_id",
        "model",
        "provider",
        "authentication",
        "reasoning_effort",
        "limits",
        "approved",
    }
    if set(request) not in (expected, expected | _LIMIT_MARKER_FIELDS):
        raise ValueError("public request fields mismatch")
    if request["policy_version"] != PUBLIC_POLICY_VERSION:
        raise ValueError("unsupported public policy version")
    canonical_task_slug(request["task_id"], boundary="request")
    model = request["model"]
    if not isinstance(model, str) or _MODEL_SYNTAX.fullmatch(model) is None:
        raise ValueError("model must be a syntactically valid provider model id")
    if "/" in model and (
        request["provider"] != "openrouter" or model.startswith("openai/")
    ):
        raise ValueError(
            "vendor-prefixed model ids are OpenRouter non-OpenAI catalog ids; "
            "OpenAI models use the bare id"
        )
    effort = request["reasoning_effort"]
    if not isinstance(effort, str) or effort not in PROFILE_EFFORTS:
        raise ValueError("unsupported reasoning effort profile")
    if request["provider"] not in PUBLIC_ROUTES:
        raise ValueError("unsupported provider")
    if request["authentication"] != PUBLIC_ROUTES[request["provider"]]:
        raise ValueError("unsupported authentication route")
    if request["approved"] is not True:
        raise ValueError("explicit user approval is required")
    limits = request["limits"]
    if not isinstance(limits, Mapping) or set(limits) != _PUBLIC_LIMIT_FIELDS:
        raise ValueError("public limit fields mismatch")
    for field in LIMIT_FIELDS:
        if field == "api_equivalent_usd":
            _decimal_string(limits[field], field=field)
        else:
            _positive_int(limits[field], field=field)
    if limits["output_plus_reasoning_tokens"] > limits["total_reported_tokens"]:
        raise ValueError("output_plus_reasoning_tokens exceeds total_reported_tokens")
    if limits["max_output_tokens_per_request"] > limits["output_plus_reasoning_tokens"]:
        raise ValueError(
            "max_output_tokens_per_request exceeds output_plus_reasoning_tokens"
        )
    _validate_limit_marker(request)


def _validate_limit_marker(request: Mapping[str, Any]) -> None:
    """Check the explicit operator-override marker's own shape.

    Whether the marked fields really differ from the task's envelope, and stay
    within its ceilings, is checked where the envelope is bound.
    """
    if "limit_source" not in request:
        return
    if request["task_id"] not in _REPOSITORY_TASK_DIFFICULTIES:
        raise ValueError("limit overrides apply only to repository-envelope tasks")
    fields = request["limit_overrides"]
    if (
        request["limit_source"] != LIMIT_SOURCE_OVERRIDE
        or not isinstance(fields, list)
        or not fields
        or any(field not in REPOSITORY_OVERRIDE_MARKER_FIELDS for field in fields)
        or fields
        != [field for field in REPOSITORY_OVERRIDE_MARKER_FIELDS if field in fields]
    ):
        raise ValueError("public limit override marker is malformed")


def _validate_policy_bytes(policy: bytes, expected_digest: str | None = None) -> str:
    digest = _digest(policy)
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("public policy digest mismatch")
    text = policy.decode("utf-8")
    public_match = _PUBLIC_HEADER.search(text)
    if public_match is None:
        raise ValueError("active bounded-cli-v1 policy marker is missing")
    historical_before = _HISTORICAL_HEADER.search(text)
    if (
        historical_before is not None
        and public_match.start() > historical_before.start()
    ):
        raise ValueError("active bounded-cli-v1 policy marker is missing")
    historical_match = _HISTORICAL_HEADER.search(text, public_match.end())
    public_section = text[
        public_match.start() : historical_match.start()
        if historical_match is not None
        else len(text)
    ]
    normalized = re.sub(r"\s+", " ", public_section).casefold()
    if any(marker.casefold() not in normalized for marker in _POLICY_MARKERS):
        raise ValueError("active bounded-cli-v1 policy marker is missing")
    return digest


def _provider_script_path(preferred: Path | None = None) -> Path:
    candidates = (
        preferred,
        Path(__file__).resolve().parents[3] / "pilot" / "broker" / "provider.mjs",
        Path("/opt/broker/provider.mjs"),
    )
    for candidate in candidates:
        if candidate is not None and candidate.is_file() and not candidate.is_symlink():
            return candidate
    raise ValueError("installed provider registry metadata is unavailable")


def _provider_metadata(
    request: Mapping[str, Any], *, provider_script: Path | None = None
) -> dict[str, Any]:
    script = _provider_script_path(provider_script)
    node = shutil.which("node") or "/opt/node/bin/node"
    payload = dict(request)
    payload["operator_scope"] = PUBLIC_OPERATOR_SCOPE
    payload["reasoning"] = request["reasoning_effort"]
    try:
        completed = subprocess.run(
            [node, str(script), "--public-capability"],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            env={
                "PATH": os.environ.get("PATH", "/opt/node/bin:/usr/bin"),
                "HOME": "/nonexistent",
            },
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError(
            "installed provider registry metadata is unavailable"
        ) from None
    if completed.returncode != 0:
        category = "metadata-unavailable"
        try:
            envelope = json.loads(completed.stderr)
            if isinstance(envelope, Mapping):
                category = str(envelope.get("category", category))
        except (ValueError, TypeError, RecursionError):
            pass
        messages = {
            "unsupported-model": "provider catalog does not support the requested model",
            "unsupported-reasoning": (
                "provider catalog does not support the exact reasoning effort"
            ),
            "invalid-scope": "provider catalog scope is invalid",
        }
        raise ValueError(
            messages.get(
                category, "installed provider registry metadata is unavailable"
            )
        )
    try:
        value = json.loads(completed.stdout)
    except (ValueError, TypeError, RecursionError):
        raise ValueError("installed provider registry metadata is invalid") from None
    if not isinstance(value, dict):
        raise TypeError("installed provider registry metadata is invalid")
    if (
        value.get("model") != request["model"]
        or value.get("provider") != request["provider"]
        or value.get("reasoning") != request["reasoning_effort"]
    ):
        raise ValueError("provider catalog returned an unexpected identity")
    pricing = value.get("pricing")
    if not isinstance(pricing, Mapping):
        raise TypeError("provider catalog pricing is unavailable")
    for field in ("input_per_million", "output_per_million"):
        _decimal_string(pricing.get(field), field=field)
    if (
        type(value.get("max_output_tokens")) is not int
        or value["max_output_tokens"] <= 0
    ):
        raise ValueError("provider catalog output maximum is unavailable")
    if value.get("pricing_basis") != "conservative-max-tier":
        raise ValueError("provider catalog pricing basis is unavailable")
    return value


def validate_provider_capability(
    request: Mapping[str, Any], *, provider_script: Path | None = None
) -> dict[str, Any]:
    """Validate exact installed pi-ai support and return its pricing.

    ``input_per_million``/``output_per_million`` are the conservative maximum
    tier used for pre-dispatch budget reservation; ``list_pricing`` is the
    catalog's own tiered list price, used for the recorded actual cost.
    """
    validate_request(request)
    metadata = _provider_metadata(request, provider_script=provider_script)
    pricing = metadata["pricing"]
    try:
        list_pricing = ModelPrices.from_catalog_cost(metadata.get("list_pricing"))
    except PriceUnavailable:
        raise ValueError("provider catalog list pricing is unavailable") from None
    return {
        "input_per_million": str(pricing["input_per_million"]),
        "output_per_million": str(pricing["output_per_million"]),
        "max_output_tokens": str(metadata["max_output_tokens"]),
        "pricing_basis": metadata["pricing_basis"],
        "list_pricing": list_pricing.to_config(),
    }


def _draft_identity(repository: Path, task_id: str) -> dict[str, str]:
    draft = load_draft_task(repository, task_id)
    identity = {
        "draft_metadata_digest": draft.metadata_digest,
        "source_archive_digest": draft.archive_digest,
        "source_inventory_digest": draft.source_inventory_digest,
        "task_prompt_digest": draft.prompt_digest,
        "license_digest": draft.license_digest,
    }
    if task_id == BUILD_TASK_ID:
        identity["test_toolchain_binding_id"] = draft.test_toolchain_binding_id
    if task_id == NETWORKX_SOURCE_ADMITTED_TASK_ID:
        expected = dict(networkx_runtime_identity(task_id))
        if identity != expected:
            raise ValueError("public NetworkX draft identity mismatch")
    return identity


def _expected_networkx_fixture_digest(task_id: str) -> str:
    """Hash the trusted NetworkX declaration, never caller-provided fixture data."""
    identity = networkx_runtime_identity(task_id)
    return _digest(_canonical({"task_id": task_id, **identity}))


def _validate_networkx_runtime_identity(runtime: Mapping[str, Any]) -> None:
    """Require the exact five-component NetworkX fixture and aggregate binding."""
    task_id = runtime.get("task_id")
    if task_id != NETWORKX_SOURCE_ADMITTED_TASK_ID:
        raise ValueError("public NetworkX runtime task binding mismatch")
    identity = networkx_runtime_identity(task_id)
    for field, expected in identity.items():
        actual = runtime.get(field)
        if type(actual) is not str or actual != expected:
            raise ValueError("public NetworkX runtime fixture identity mismatch")
    if runtime.get("fixture_manifest_digest") != _expected_networkx_fixture_digest(
        task_id
    ):
        raise ValueError("public NetworkX runtime fixture digest mismatch")


def _validate_fixture(repository: Path, task_id: str) -> str:
    if task_id in DRAFT_TASK_IDS:
        identity = _draft_identity(repository, task_id)
        if task_id == NETWORKX_SOURCE_ADMITTED_TASK_ID:
            expected_digest = _expected_networkx_fixture_digest(task_id)
            actual_digest = _digest(
                _canonical(
                    {
                        "task_id": task_id,
                        **identity,
                    }
                )
            )
            if actual_digest != expected_digest:
                raise ValueError("public NetworkX fixture declaration mismatch")
            return actual_digest
        return _digest(
            _canonical(
                {
                    "task_id": task_id,
                    **identity,
                }
            )
        )
    if task_id in REPOSITORY_TASK_IDS:
        load_task(repository, task_id)
        return _digest(
            (
                repository / "benchmarks/repository-tasks" / task_id / "task.json"
            ).read_bytes()
        )
    slug = canonical_task_slug(task_id, boundary="fixture")
    source = repository / "benchmarks" / "tasks" / slug
    manifest_path = source / "manifest.json"
    if (
        not source.is_dir()
        or source.is_symlink()
        or manifest_path.is_symlink()
        or not manifest_path.is_file()
    ):
        raise ValueError("public fixture manifest is unavailable")
    raw = manifest_path.read_bytes()
    manifest_digest = _digest(raw)
    manifest = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(manifest, dict) or manifest.get("task_slug") != slug:
        raise ValueError("public fixture identity mismatch")
    expected = (
        {
            "visible/TASK.md",
            "visible/repository/diagnostic_bag.py",
            "visible/tests/test_diagnostic_bag.py",
        }
        if slug == "simple-001-diagnostic-bag"
        else {
            "visible/TASK.md",
            "visible/repository/go.mod",
            "visible/repository/headermap.go",
            "visible/repository/headermap_test.go",
        }
    )
    if set(manifest.get("visible_paths", ())) != expected:
        raise ValueError("public fixture file set mismatch")
    digests = manifest.get("file_digests")
    if not isinstance(digests, Mapping):
        raise TypeError("public fixture file digests are missing")
    for relative in expected:
        path = source / relative
        if (
            path.is_symlink()
            or not path.is_file()
            or _digest(path.read_bytes()) != digests.get(relative)
        ):
            raise ValueError("public fixture source mismatch")
    actual = {
        str(path.relative_to(source))
        for path in (source / "visible").rglob("*")
        if path.is_file()
    }
    if actual != expected:
        raise ValueError("unexpected public fixture source files")
    return manifest_digest


def _validate_paths(
    repository: Path, auth_file: Path, output: Path
) -> tuple[Path, Path]:
    repository = repository.resolve()
    if not repository.is_dir() or repository.is_symlink():
        raise ValueError("repository checkout is unavailable")
    auth_file = auth_file.absolute()
    output = output.absolute()
    output_parent = output.parent.resolve()
    if output_parent == repository or output_parent.is_relative_to(repository):
        raise ValueError("public output must be outside repository")
    if output.exists() or output.is_symlink():
        raise FileExistsError("output already exists")
    if auth_file.is_relative_to(
        repository
    ) or auth_file.parent.resolve().is_relative_to(repository):
        raise ValueError("authentication material must be outside repository")
    local_operator._private(auth_file)
    if output_parent.exists() or output_parent.is_symlink():
        _safe_output_parent(output_parent)
    else:
        _ensure_private_directory(output_parent)
    return auth_file, output


def _reserve_output(path: Path) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    local_operator._private(path)


def _write_capability(path: Path) -> None:
    """Create the one private capability leaf consumed by the isolated broker."""
    token = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(token)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    local_operator._private(path)
    local_operator._sync_directory(path.parent)


def _validate_capability_binding(
    value: object, *, expected: Path, boundary: str
) -> Path:
    if not isinstance(value, str) or Path(value) != expected:
        raise ValueError(f"public {boundary} capability path binding mismatch")
    capability = Path(value)
    try:
        local_operator._private(capability)
    except (OSError, ValueError) as error:
        raise ValueError(f"public {boundary} capability is unavailable") from error
    return capability


def _read_capability(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        value = os.read(fd, 4096)
    finally:
        os.close(fd)
    try:
        capability = value.decode("ascii").strip()
    except UnicodeDecodeError as error:
        raise ValueError("public broker capability encoding is invalid") from error
    if not capability or any(character.isspace() for character in capability):
        raise ValueError("public broker capability is empty or malformed")
    return capability


def _reserve_output_directory(path: Path) -> None:
    path.mkdir(mode=0o700)
    _private_directory(path)


def _write_reserved(path: Path, value: Mapping[str, Any]) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value, handle, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    local_operator._private(path)
    local_operator._sync_directory(path.parent)


def _public_runtime_request(
    request: Mapping[str, Any], slug: str | None = None
) -> dict[str, Any]:
    validate_request(request)
    expected_slug = canonical_task_slug(request["task_id"], boundary="runtime")
    if slug is not None and slug != expected_slug:
        raise ValueError("public runtime task selection mismatch")
    return {
        "policy_version": request["policy_version"],
        "task_id": request["task_id"],
        "task_slug": expected_slug,
        "model": request["model"],
        "provider": request["provider"],
        "authentication": request["authentication"],
        "reasoning_effort": request["reasoning_effort"],
        "limits": dict(request["limits"]),
        "approved": True,
        **_limit_marker(request),
    }


def _limit_source_record(request: Mapping[str, Any]) -> dict[str, Any]:
    """Return the result.json limit provenance of a repository-envelope request."""
    if request["task_id"] not in _REPOSITORY_TASK_DIFFICULTIES:
        return {}
    return {"limit_source": LIMIT_SOURCE_DEFAULT, **_limit_marker(request)}


def _limit_marker(request: Mapping[str, Any]) -> dict[str, Any]:
    """Copy the validated override marker, if any, into a derived request."""
    return limit_override_marker(request.get("limit_overrides", ()))


def _future_repository_budget_for(
    request: Mapping[str, Any], pricing: Mapping[str, Any] | None
) -> dict[str, int] | None:
    """Return the effective per-stage envelope of a repository-task request.

    Without the explicit override marker the limits must equal the default
    envelope exactly. With it, exactly the marked fields may differ, each within
    its hard ceiling; unmarked fields still equal the envelope.
    """
    difficulty = _REPOSITORY_TASK_DIFFICULTIES.get(str(request.get("task_id")))
    if difficulty is None:
        return None
    model = str(request["model"])
    budget = future_repository_budget(difficulty=difficulty, model=model)
    limits = request["limits"]
    if not isinstance(limits, Mapping):
        raise TypeError("public repository task limits must be an object")
    declared = tuple(request.get("limit_overrides", ()))
    try:
        overridden = repository_limit_overrides(
            limits, difficulty=difficulty, model=model
        )
    except ProfileError as exc:
        if not declared:
            raise ValueError(
                "public repository task requires its exact future budget"
            ) from exc
        raise ValueError(f"public repository limit override rejected: {exc}") from exc
    if overridden != declared:
        if not declared:
            raise ValueError("public repository task requires its exact future budget")
        raise ValueError("public repository limit override marker mismatch")
    provider_max = None if pricing is None else pricing.get("max_output_tokens")
    if provider_max is not None and str(provider_max) != str(
        budget["max_output_tokens_per_request"]
    ):
        raise ValueError("public repository task provider maximum is unsupported")
    return {field: limits[field] for field in budget}


def _step_limit_from_future_request_envelope(
    future_budget: Mapping[str, int] | None, *, boundary: str
) -> int:
    """Derive effective agent steps from the bound request envelope."""
    if future_budget is None:
        return _LEGACY_PUBLIC_STEP_LIMIT
    provider_requests = future_budget.get("provider_requests")
    if type(provider_requests) is not int:
        raise ValueError(f"public {boundary} future request envelope is incomplete")
    step_limit = provider_requests - _FUTURE_PREFLIGHT_REQUESTS
    if step_limit <= 0:
        raise ValueError(f"public {boundary} future request envelope is invalid")
    return step_limit


def public_runtime_step_limit(runtime: Mapping[str, Any]) -> int:
    """Return the exact step limit bound to a validated public runtime."""
    request = runtime.get("public_request")
    if not isinstance(request, Mapping):
        raise TypeError("public runtime request is missing")
    future_budget = _future_repository_budget_for(request, None)
    per_request = runtime.get("max_output_tokens_per_request")
    if (
        future_budget is not None
        and per_request is not None
        and per_request != future_budget["max_output_tokens_per_request"]
    ):
        raise ValueError("public repository task provider maximum is unsupported")
    return _step_limit_from_future_request_envelope(future_budget, boundary="runtime")


def _build_runtime(
    *,
    repository: Path,
    request: Mapping[str, Any],
    normalized_request: dict[str, Any],
    policy: Path,
    policy_digest: str,
    revision: str,
    fixture_digest: str,
    fixture_identity: Mapping[str, str] | None = None,
    run_dir: Path,
    run_id: str,
    origin: float,
    queue_binding: Mapping[str, str] | None = None,
    socket_dir: Path | None = None,
    stage_id: str = "initial",
    task_backend: str = "local",
    harness: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    normalized_request = _validated_public_request(
        normalized_request, boundary="runtime"
    )
    if normalized_request["task_id"] != request.get("task_id"):
        raise ValueError("public runtime task selection mismatch")
    if request.get("task_id") == BUILD_TASK_ID and (
        fixture_identity is None
        or fixture_identity.get("test_toolchain_binding_id")
        != BUILD_TEST_TOOLCHAIN_BINDING_ID
    ):
        raise ValueError("public runtime draft dependency binding mismatch")
    if request.get("task_id") == NETWORKX_SOURCE_ADMITTED_TASK_ID:
        if not isinstance(fixture_identity, Mapping):
            raise ValueError("public NetworkX runtime fixture identity is missing")
        fixture_identity = dict(fixture_identity)
        expected_identity = networkx_runtime_identity(NETWORKX_SOURCE_ADMITTED_TASK_ID)
        if set(fixture_identity) != set(expected_identity) or any(
            type(fixture_identity.get(field)) is not str
            or fixture_identity.get(field) != expected
            for field, expected in expected_identity.items()
        ):
            raise ValueError("public NetworkX runtime fixture identity mismatch")
        if fixture_digest != _expected_networkx_fixture_digest(
            NETWORKX_SOURCE_ADMITTED_TASK_ID
        ):
            raise ValueError("public NetworkX runtime fixture digest mismatch")
    limits = dict(request["limits"])
    pricing = validate_provider_capability(request)
    future_budget = _future_repository_budget_for(request, pricing)
    request_digest = _digest(_canonical(normalized_request))
    binding = {
        "request_digest": request_digest,
        "repository_revision": revision,
        "fixture_manifest_digest": fixture_digest,
    }
    manifest_digest = _digest(_canonical(binding))
    private = run_dir / "broker-private"
    ipc = socket_dir if socket_dir is not None else run_dir / "ipc"
    capability = private / "capability"
    runtime = {
        "public_policy_version": PUBLIC_POLICY_VERSION,
        "policy_version": PUBLIC_POLICY_VERSION,
        "policy_digest": policy_digest,
        "policy_path": str(policy),
        "public_request": normalized_request,
        "public_request_digest": request_digest,
        "task_id": request["task_id"],
        "task_slug": normalized_request["task_slug"],
        "repository_revision": revision,
        "fixture_manifest_digest": fixture_digest,
        "operator_input": {
            "limits": {
                **limits,
                "task_id": request["task_id"],
            }
        },
        "manifest_digest": manifest_digest,
        "readiness_digest": manifest_digest,
        "run_id": run_id,
        "expected_run_id": run_id,
        "operator_scope": PUBLIC_OPERATOR_SCOPE,
        "profile_id": f"{request['model']}-{request['reasoning_effort']}",
        "attempt": 1,
        "attempts": 1,
        "concurrency": 1,
        "retries": 0,
        "fallback": False,
        "model": request["model"],
        "reasoning": request["reasoning_effort"],
        "provider": request["provider"],
        "authentication": request["authentication"],
        "step_limit": _step_limit_from_future_request_envelope(
            future_budget, boundary="runtime"
        ),
        "max_wall_seconds": limits["wall_seconds"],
        "max_cost_usd": float(Decimal(limits["api_equivalent_usd"])),
        "max_output_tokens_per_request": limits["max_output_tokens_per_request"],
        "derive_output_allowance": future_budget is not None,
        "max_requests": limits["provider_requests"],
        "max_total_tokens": limits["total_reported_tokens"],
        "max_output_tokens": limits["output_plus_reasoning_tokens"],
        "input_cost_per_million": float(pricing["input_per_million"]),
        "output_cost_per_million": float(pricing["output_per_million"]),
        "pricing_basis": pricing["pricing_basis"],
        "list_pricing": pricing["list_pricing"],
        "provider_mode": "oauth",
        "allowed_uid": os.getuid(),
        "allowed_gid": os.getgid(),
        "allow_preflight": True,
        "max_connections": limits["provider_requests"] + 1,
        "stage_id": stage_id,
        "lifecycle_complete": False,
        "verification_disabled": True,
        "socket_path": str(ipc / "broker.sock"),
        "capability_file": str(capability),
        "audit_path": str(private / "broker.audit.jsonl"),
        "ready_path": str(private / "broker.ready"),
        "protected_origin": origin,
        "container_owner": secrets.token_hex(16),
        "run_dir": str(run_dir),
        "repository": str(repository),
        **(dict(fixture_identity) if fixture_identity is not None else {}),
        **({"queue": dict(queue_binding)} if queue_binding is not None else {}),
        **(
            {"directory_nonce": queue_binding["directory_nonce"]}
            if queue_binding is not None
            else {}
        ),
        # Absent means the local Docker backend (unchanged runtime identity).
        **({"task_backend": "modal"} if task_backend == "modal" else {}),
        # Only a non-default harness names its exact program.
        **({"harness": dict(harness)} if harness is not None else {}),
    }
    return runtime


def project_public_broker_config(runtime: Mapping[str, Any]) -> dict[str, Any]:
    """Project only the public broker contract into the credential namespace."""
    request = _validated_public_request(
        runtime.get("public_request"), boundary="broker"
    )
    limits = request.get("limits")
    if not isinstance(limits, Mapping) or set(limits) != _PUBLIC_LIMIT_FIELDS:
        raise ValueError("public broker request limits mismatch")
    if runtime.get("task_id") != request.get("task_id") or request.get(
        "task_slug"
    ) != runtime.get("task_slug"):
        raise ValueError("public broker task binding mismatch")
    if request["task_id"] == NETWORKX_SOURCE_ADMITTED_TASK_ID:
        _validate_networkx_runtime_identity(runtime)
    request_digest = _digest(_canonical(request))
    expected_manifest = _public_manifest_binding(
        request_digest,
        runtime.get("repository_revision"),
        runtime.get("fixture_manifest_digest"),
        boundary="broker",
    )
    if (
        runtime.get("manifest_digest") != expected_manifest
        or runtime.get("readiness_digest") != expected_manifest
    ):
        raise ValueError("public broker manifest/readiness digest binding mismatch")
    projected_request = {
        "policy_version": request["policy_version"],
        "task_id": request["task_id"],
        "task_slug": request["task_slug"],
        "model": request["model"],
        "provider": request["provider"],
        "authentication": request["authentication"],
        "reasoning_effort": request["reasoning_effort"],
        "limits": dict(limits),
        "approved": request["approved"],
        **_limit_marker(request),
    }
    return {
        "public_policy_version": runtime["public_policy_version"],
        "operator_scope": runtime["operator_scope"],
        "policy_path": "/run/current-docs/safety.md",
        "policy_digest": runtime["policy_digest"],
        "public_request": projected_request,
        "model": runtime["model"],
        "reasoning": runtime["reasoning"],
        "provider_mode": runtime["provider_mode"],
        "authentication": runtime["authentication"],
        "allowed_uid": runtime["allowed_uid"],
        "allowed_gid": runtime["allowed_gid"],
        "run_dir": "/run/ffb",
        "capability_file": "/run/ffb/capability",
        "repository_revision": runtime["repository_revision"],
        "fixture_manifest_digest": runtime["fixture_manifest_digest"],
        "manifest_digest": runtime["manifest_digest"],
        "readiness_digest": runtime["readiness_digest"],
        "task_id": runtime["task_id"],
        "task_slug": runtime["task_slug"],
        "run_id": runtime["run_id"],
        "expected_run_id": runtime["expected_run_id"],
        "socket_path": "/run/ffb-socket/broker.sock",
        "audit_path": "/run/ffb/broker.audit.jsonl",
        "ready_path": "/run/ffb/broker.ready",
        "max_cost_usd": runtime["max_cost_usd"],
        "input_cost_per_million": runtime["input_cost_per_million"],
        "output_cost_per_million": runtime["output_cost_per_million"],
        "list_pricing": runtime["list_pricing"],
        "max_requests": runtime["max_requests"],
        "max_total_tokens": runtime["max_total_tokens"],
        "max_output_tokens": runtime["max_output_tokens"],
        "max_output_tokens_per_request": runtime["max_output_tokens_per_request"],
        "derive_output_allowance": runtime["derive_output_allowance"],
        "max_wall_seconds": runtime["max_wall_seconds"],
        "max_connections": runtime["max_connections"],
        "allow_preflight": runtime["allow_preflight"],
    }


def _materialize_task(
    repository: Path,
    task_id: str,
    task: Path,
    owner: str,
    *,
    wall_seconds: int,
    lifecycle_stage: LifecycleStageRequest | None = None,
    task_backend: str = "local",
    harness: str = MINI_SWE_AGENT,
) -> None:
    from codequalitybench.pilot.live_runner import materialize_harbor_task

    if type(wall_seconds) is not int or wall_seconds <= 0:
        raise ValueError("public task wall limit must be a positive integer")

    slug = canonical_task_slug(task_id, boundary="materialization")
    if (lifecycle_stage is not None) != (task_id in LIFECYCLE_RUN_TASK_IDS):
        raise ValueError("public lifecycle stage binding mismatch")
    if lifecycle_stage is not None:
        from codequalitybench.pilot.repository_runtime import (
            materialize_harbor_lifecycle_stage,
        )

        materialize_harbor_lifecycle_stage(
            repository,
            task_id,
            task,
            stage=lifecycle_stage.stage,
            prior_source=lifecycle_stage.prior_source,
            prior_source_digest=lifecycle_stage.prior_source_digest,
            instruction_set=lifecycle_stage.instruction_set,
            instruction_delivery=instruction_delivery(harness),
        )
    elif task_id in DRAFT_TASK_IDS:
        from codequalitybench.pilot.repository_runtime import materialize_harbor_draft

        materialize_harbor_draft(repository, task_id, task)
    elif task_id in REPOSITORY_TASK_IDS:
        from codequalitybench.pilot.repository_runtime import (
            materialize_harbor_repository,
        )

        materialize_harbor_repository(repository, task_id, task)
    else:
        materialize_harbor_task(repository, slug, task, mode="initial_simple")
    task_text = (task / "task.toml").read_text()
    task_text = task_text.replace(
        'description = "Private-pilot-v1 accepted fixture."',
        'description = "Public experimental initial-stage fixture, not corpus acceptance."',
    )
    timeout_line = f"timeout_sec = {float(wall_seconds):.1f}"
    timeout_markers = ("timeout_sec = 3600.0", "timeout_sec = 900.0")
    if sum(task_text.count(marker) for marker in timeout_markers) != 1:
        raise ValueError("public task agent timeout binding is unavailable")
    for marker in timeout_markers:
        task_text = task_text.replace(marker, timeout_line)
    task_text = task_text.split("[[verifier.collect]]", 1)[0]
    if task_id in STATIC_NO_NETWORK_TASK_IDS:
        task_text = task_text.replace(
            "[environment]\n", '[environment]\nnetwork_mode = "no-network"\n', 1
        )
    (task / "task.toml").write_text(task_text)
    compose = local_operator.COMPOSE + (
        f'    labels:\n      io.factoryflowbench.owner: "{owner}"\n'
    )
    if task_id in STATIC_NO_NETWORK_TASK_IDS:
        for directory in (task / "environment", task / "tests"):
            dockerfile = directory / "Dockerfile"
            dockerfile.write_text(
                "# factoryflowbench: offline-build-v1\n" + dockerfile.read_text()
            )
    else:
        compose += (
            "  harbor-docker-egress-control-sidecar:\n    labels:\n"
            f'      io.factoryflowbench.owner: "{owner}"\n'
        )
    if task_backend == "modal":
        # Modal runs one Dockerfile sandbox; Compose files are never staged.
        return
    for directory in (task / "environment", task / "tests"):
        (directory / "docker-compose.yaml").write_text(compose)


def validate_public_runtime(runtime: Mapping[str, Any]) -> None:
    """Validate a host or agent runtime boundary independently of admission."""
    if runtime.get("public_policy_version") != PUBLIC_POLICY_VERSION:
        raise ValueError("public runtime marker mismatch")
    if runtime.get("operator_scope") != PUBLIC_OPERATOR_SCOPE:
        raise ValueError("public runtime scope mismatch")
    policy_path = runtime.get("policy_path")
    if not isinstance(policy_path, str) or not Path(policy_path).is_file():
        raise ValueError("public runtime policy is unavailable")
    policy_digest = _required_policy_digest(
        runtime.get("policy_digest"), boundary="runtime"
    )
    _validate_policy_bytes(Path(policy_path).read_bytes(), policy_digest)
    request = _validated_public_request(
        runtime.get("public_request"), boundary="runtime"
    )
    if request["task_id"] == NETWORKX_SOURCE_ADMITTED_TASK_ID:
        _validate_networkx_runtime_identity(runtime)
        if (
            runtime.get("stage_id") != "initial"
            or runtime.get("lifecycle_complete") is not False
            or runtime.get("verification_disabled") is not True
        ):
            raise ValueError(
                "public NetworkX runtime stage or verification state mismatch"
            )
    pricing = validate_provider_capability(
        {key: value for key, value in request.items() if key != "task_slug"}
    )
    future_budget = _future_repository_budget_for(request, pricing)
    if runtime.get("task_id") != request["task_id"] or request[
        "task_slug"
    ] != runtime.get("task_slug"):
        raise ValueError("public runtime task binding mismatch")
    if runtime.get("model") != request.get("model") or runtime.get(
        "reasoning"
    ) != request.get("reasoning_effort"):
        raise ValueError("public runtime model or reasoning binding mismatch")
    if runtime.get("profile_id") != (
        f"{request['model']}-{request['reasoning_effort']}"
    ):
        raise ValueError("public runtime profile binding mismatch")
    if (
        runtime.get("provider") != request["provider"]
        or runtime.get("authentication") != request["authentication"]
    ):
        raise ValueError("public runtime provider binding mismatch")
    normalized = dict(request)
    request_digest = _digest(_canonical(normalized))
    if runtime.get("public_request_digest") != request_digest:
        raise ValueError("public runtime request digest mismatch")
    expected_manifest = _public_manifest_binding(
        request_digest,
        runtime.get("repository_revision"),
        runtime.get("fixture_manifest_digest"),
        boundary="runtime",
    )
    if (
        runtime.get("manifest_digest") != expected_manifest
        or runtime.get("readiness_digest") != expected_manifest
    ):
        raise ValueError("public runtime manifest/readiness digest binding mismatch")
    _validate_public_run_identity(
        runtime.get("run_id"),
        runtime.get("expected_run_id"),
        request["task_id"],
        boundary="runtime",
    )
    queue = runtime.get("queue")
    if request["task_id"] == "towncrier-collision-lifecycle-v1" and queue is None:
        raise ValueError("public runtime queue binding is missing")
    if queue is not None:
        if not isinstance(queue, Mapping):
            raise ValueError("public runtime queue binding mismatch")
        run_dir = runtime.get("run_dir")
        if not isinstance(run_dir, str):
            raise ValueError("public runtime run directory is missing")
        expected_queue = _queue_output_binding(request["task_id"], Path(run_dir).parent)
        if expected_queue is None or dict(queue) != expected_queue:
            raise ValueError("public runtime queue binding mismatch")
        if runtime.get("directory_nonce") != expected_queue["directory_nonce"]:
            raise ValueError("public runtime directory identity mismatch")
    if type(runtime.get("attempt")) is not int or runtime["attempt"] != 1:
        raise ValueError("public runtime attempt mismatch")
    if (
        runtime.get("attempts") != 1
        or runtime.get("concurrency") != 1
        or runtime.get("retries") != 0
        or runtime.get("fallback") is not False
    ):
        raise ValueError("public runtime fixed controls mismatch")
    limits = request["limits"]
    operator_input = runtime.get("operator_input")
    if not isinstance(operator_input, Mapping) or operator_input.get("limits") != {
        **limits,
        "task_id": request["task_id"],
    }:
        raise ValueError("public runtime operator input binding mismatch")
    expected = {
        "step_limit": _step_limit_from_future_request_envelope(
            future_budget, boundary="runtime"
        ),
        "max_wall_seconds": limits["wall_seconds"],
        "max_requests": limits["provider_requests"],
        "max_total_tokens": limits["total_reported_tokens"],
        "max_output_tokens": limits["output_plus_reasoning_tokens"],
        "max_output_tokens_per_request": limits["max_output_tokens_per_request"],
        "derive_output_allowance": future_budget is not None,
        "max_cost_usd": float(Decimal(limits["api_equivalent_usd"])),
        "input_cost_per_million": float(pricing["input_per_million"]),
        "output_cost_per_million": float(pricing["output_per_million"]),
        "pricing_basis": pricing["pricing_basis"],
        "list_pricing": pricing["list_pricing"],
        "max_connections": limits["provider_requests"] + 1,
        "allow_preflight": True,
    }
    for key, value in expected.items():
        if type(runtime.get(key)) is not type(value) or runtime.get(key) != value:
            raise ValueError("public runtime limit binding mismatch")
    owner = runtime.get("container_owner")
    if not isinstance(owner, str) or _HEX32.fullmatch(owner) is None:
        raise ValueError("public runtime container ownership identity missing")
    if (
        type(runtime.get("allowed_uid")) is not int
        or runtime["allowed_uid"] != os.getuid()
        or type(runtime.get("allowed_gid")) is not int
        or runtime["allowed_gid"] != os.getgid()
    ):
        raise ValueError("public runtime broker peer binding mismatch")
    run_dir = runtime.get("run_dir")
    if not isinstance(run_dir, str):
        raise TypeError("public runtime run directory is missing")
    _validate_capability_binding(
        runtime.get("capability_file"),
        expected=Path(run_dir) / "broker-private" / "capability",
        boundary="runtime",
    )
    if runtime["task_id"] in DRAFT_TASK_IDS and any(
        not isinstance(runtime.get(field), str)
        or _HEX64.fullmatch(str(runtime[field])) is None
        for field in (
            "draft_metadata_digest",
            "source_archive_digest",
            "source_inventory_digest",
            "task_prompt_digest",
            "license_digest",
        )
    ):
        raise ValueError("public runtime draft identity is incomplete")
    if runtime["task_id"] in LIFECYCLE_RUN_TASK_IDS:
        stage = runtime.get("lifecycle_stage")
        if (
            stage not in lifecycle_stages(runtime["task_id"])
            or runtime.get("stage_id") != stage
            or any(
                not isinstance(runtime.get(field), str)
                or _HEX64.fullmatch(str(runtime[field])) is None
                for field in (
                    "lifecycle_manifest_digest",
                    "lifecycle_task_digest",
                    "task_prompt_digest",
                    *(("prior_source_digest",) if stage != "initial" else ()),
                )
            )
            or (stage == "initial" and "prior_source_digest" in runtime)
        ):
            raise ValueError("public runtime lifecycle stage identity mismatch")
    elif runtime.get("stage_id") != "initial":
        raise ValueError("public runtime stage mismatch")
    if (
        runtime["task_id"] == BUILD_TASK_ID
        and runtime.get("test_toolchain_binding_id") != BUILD_TEST_TOOLCHAIN_BINDING_ID
    ):
        raise ValueError("public runtime draft dependency binding mismatch")
    try:
        validate_runtime_harness(runtime)
    except HarnessError as error:
        raise ValueError(str(error)) from None
    if (
        harness_for(str(runtime["provider"])) == CLAUDE_CODE
        and runtime["task_id"] not in CLAUDE_CODE_TASK_IDS
    ):
        raise ValueError("public runtime harness binding mismatch")
    if "task_backend" in runtime and (
        runtime["task_backend"] != "modal"
        or runtime["task_id"] not in STATIC_NO_NETWORK_TASK_IDS
    ):
        raise ValueError("public runtime task backend binding mismatch")


def validate_public_broker_config(config: Mapping[str, Any]) -> None:
    """Validate the reduced broker config inside the credential sandbox."""
    if not isinstance(config, Mapping):
        raise TypeError("public broker config must be an object")
    if set(config) != _PUBLIC_BROKER_FIELDS:
        raise ValueError("public broker fields mismatch")
    if config.get("public_policy_version") != PUBLIC_POLICY_VERSION:
        raise ValueError("public broker marker mismatch")
    if config.get("operator_scope") != PUBLIC_OPERATOR_SCOPE:
        raise ValueError("public broker scope mismatch")
    policy_path = config.get("policy_path")
    if not isinstance(policy_path, str) or not Path(policy_path).is_file():
        raise ValueError("public broker policy is unavailable")
    policy_digest = _required_policy_digest(
        config.get("policy_digest"), boundary="broker"
    )
    _validate_policy_bytes(Path(policy_path).read_bytes(), policy_digest)
    request = _validated_public_request(config.get("public_request"), boundary="broker")
    if request["task_id"] == NETWORKX_SOURCE_ADMITTED_TASK_ID and (
        config.get("fixture_manifest_digest")
        != _expected_networkx_fixture_digest(request["task_id"])
    ):
        raise ValueError("public NetworkX broker fixture digest mismatch")
    pricing = validate_provider_capability(
        {key: value for key, value in request.items() if key != "task_slug"}
    )
    future_budget = _future_repository_budget_for(request, pricing)
    if config.get("model") != request.get("model") or config.get(
        "reasoning"
    ) != request.get("reasoning_effort"):
        raise ValueError("public broker model or reasoning binding mismatch")
    if (
        config.get("task_id") != request["task_id"]
        or config.get("task_slug") != request["task_slug"]
    ):
        raise ValueError("public broker task binding mismatch")
    if config.get("provider_mode") != "oauth":
        raise ValueError("public broker requires the OAuth transport")
    if config.get("authentication") != request["authentication"]:
        raise ValueError("public broker authentication mismatch")
    expected_limits = {
        "max_requests": request["limits"]["provider_requests"],
        "max_total_tokens": request["limits"]["total_reported_tokens"],
        "max_output_tokens": request["limits"]["output_plus_reasoning_tokens"],
        "max_output_tokens_per_request": request["limits"][
            "max_output_tokens_per_request"
        ],
        "derive_output_allowance": future_budget is not None,
        "max_wall_seconds": request["limits"]["wall_seconds"],
        "max_connections": request["limits"]["provider_requests"] + 1,
        "allow_preflight": True,
        "max_cost_usd": float(Decimal(request["limits"]["api_equivalent_usd"])),
    }
    for key, value in expected_limits.items():
        if type(config.get(key)) is not type(value) or config.get(key) != value:
            raise ValueError("public broker limit/control binding mismatch")
    if config.get("input_cost_per_million") != float(pricing["input_per_million"]):
        raise ValueError("public broker input pricing mismatch")
    if config.get("output_cost_per_million") != float(pricing["output_per_million"]):
        raise ValueError("public broker output pricing mismatch")
    if config.get("list_pricing") != pricing["list_pricing"]:
        raise ValueError("public broker list pricing mismatch")
    request_digest = _digest(_canonical(request))
    expected_manifest = _public_manifest_binding(
        request_digest,
        config.get("repository_revision"),
        config.get("fixture_manifest_digest"),
        boundary="broker",
    )
    if (
        config.get("manifest_digest") != expected_manifest
        or config.get("readiness_digest") != expected_manifest
    ):
        raise ValueError("public broker manifest/readiness digest binding mismatch")
    _validate_public_run_identity(
        config.get("run_id"),
        config.get("expected_run_id"),
        request["task_id"],
        boundary="broker",
    )
    if (
        type(config.get("allowed_uid")) is not int
        or config["allowed_uid"] != os.getuid()
        or type(config.get("allowed_gid")) is not int
        or config["allowed_gid"] != os.getgid()
    ):
        raise ValueError("public broker peer binding mismatch")
    run_dir = config.get("run_dir")
    if not isinstance(run_dir, str):
        raise TypeError("public broker run directory is missing")
    _validate_capability_binding(
        config.get("capability_file"),
        expected=Path(run_dir) / "capability",
        boundary="broker",
    )


def broker_main(config: Mapping[str, Any]) -> None:
    """Run the public broker only inside the trusted bubblewrap namespace."""
    validate_public_broker_config(config)
    auth_file = Path("/run/secrets/openai-auth.json")
    capability_file = Path(str(config["capability_file"]))
    capability = _read_capability(capability_file)
    if config["public_request"]["provider"] == "claude-code":
        from codequalitybench.pilot.claude_gateway import gateway_main

        gateway_main(config, auth_file=auth_file, capability=capability)
        return
    from codequalitybench.pilot.broker_service import (
        NodeOAuthProvider,
        build_broker_server,
    )

    broker_config = dict(config)
    # ``protected_origin`` is a public wall-clock guard field. The remaining
    # v2 markers belong to an inactive legacy authorization path and must not
    # accidentally turn this bounded public broker into a v2 consumer.
    for field in (
        "cap_request",
        "cap_request_digest",
        "request_schema_version",
        "protected_deadline",
    ):
        if field in broker_config:
            raise ValueError("public broker v2 binding is not supported")
    broker_config.pop("protected_origin", None)
    server = build_broker_server(
        broker_config,
        provider=NodeOAuthProvider(
            node_script=Path("/opt/broker/provider.mjs"), auth_file=auth_file
        ),
        capability=capability,
    )
    server.serve(max_connections=int(config["max_connections"]))


def public_guard(
    runtime: Mapping[str, Any], *, private_dir: Path | None = None
) -> None:
    """Check public marker, revocation, and finite wall time at each runtime boundary."""
    private = private_dir or Path(str(runtime["run_dir"])) / "broker-private"
    terminal = private / "terminal.json"
    if terminal.exists():
        raise RuntimeError("public-attempt-terminal")
    if (private / "REVOKED").exists():
        try:
            local_operator._exclusive_json(terminal, {"reason": "user-revoked"})
        except FileExistsError:
            pass
        raise RuntimeError("user-revoked")
    validate_public_runtime(runtime)
    origin = runtime.get("protected_origin")
    maximum = runtime.get("max_wall_seconds")
    if (
        isinstance(origin, bool)
        or not isinstance(origin, (int, float))
        or not math.isfinite(origin)
        or type(maximum) is not int
        or time.monotonic() - origin >= maximum
    ):
        try:
            local_operator._exclusive_json(terminal, {"reason": "public-deadline"})
        except FileExistsError:
            pass
        raise RuntimeError("public-deadline")


def _safe_runtime_result(
    result: dict[str, Any], runtime_result: Mapping[str, Any] | None
) -> PublicTerminalReceipt | None:
    """Promote only typed, non-secret controller fields and an optional receipt."""
    if runtime_result is None:
        return None
    returncode = runtime_result.get("controller_returncode")
    if type(returncode) is int:
        result["controller_returncode"] = returncode
    broker_returncode = runtime_result.get("broker_returncode")
    if type(broker_returncode) is int:
        # The broker exited before host shutdown; stage_redo classifies it.
        result["broker_returncode"] = broker_returncode
    for field in ("error_type", "failure_phase"):
        value = runtime_result.get(field)
        if field == "error_type":
            if isinstance(value, str) and value in _SAFE_ERROR_NAMES:
                result[field] = value
        elif isinstance(value, str) and value in _SAFE_FAILURE_PHASES:
            result[field] = value

    budget_value = runtime_result.get("budget_terminal")
    if budget_value is not None:
        try:
            budget = BrokerBudgetReceipt.from_mapping(budget_value)
            if budget.run_id == str(result.get("run_id")) and budget.binds_attempt(
                int(result.get("attempt", 1))
            ):
                result["budget_terminal"] = budget.to_dict()
        except (TypeError, ValueError):
            pass

    receipt_value = runtime_result.get("terminal_receipt")
    if isinstance(receipt_value, PublicTerminalReceipt):
        receipt = receipt_value
    else:
        try:
            receipt = PublicTerminalReceipt.from_mapping(receipt_value)
        except (TypeError, ValueError):
            receipt = None
    if receipt is not None and (
        receipt.run_id == str(result.get("run_id"))
        and receipt.task_id == str(result.get("task_id"))
        and receipt.attempt == int(result.get("attempt", 1))
    ):
        return receipt
    return None


def _runtime_owner(run_dir: Path, expected_owner: str | None) -> str | None:
    if isinstance(expected_owner, str) and _HEX32.fullmatch(expected_owner):
        return expected_owner
    runtime_path = run_dir / "runtime.json"
    try:
        value = json.loads(runtime_path.read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return None
    owner = value.get("container_owner") if isinstance(value, Mapping) else None
    return owner if isinstance(owner, str) and _HEX32.fullmatch(owner) else None


def _cleanup_evidence(
    result: dict[str, Any], run_dir: Path, *, expected_owner: str | None
) -> None:
    cleanup_path = run_dir / "cleanup.json"
    cleanup: Mapping[str, Any] | None = None
    if cleanup_path.is_file() and not cleanup_path.is_symlink():
        try:
            value = json.loads(cleanup_path.read_text(encoding="utf-8"))
            if isinstance(value, Mapping):
                cleanup = value
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            cleanup = None
    if cleanup is None:
        result["cleanup_status"] = (
            "not-started" if expected_owner is None else "unverified"
        )
        result["cleanup_verified"] = False
        result["cleanup_owner_bound"] = False
        result["cleanup_observation_status"] = "missing-or-invalid"
        return

    owner = cleanup.get("owner")
    owner_bound = expected_owner is not None and owner == expected_owner
    observed_status = cleanup.get("status")
    network_status = cleanup.get("owned_network_status")
    absence_verified = (
        observed_status == "owned-container-absence-verified"
        and network_status == "absence-verified"
    )
    result["cleanup_owner_bound"] = owner_bound
    result["cleanup_observation_status"] = (
        observed_status
        if isinstance(observed_status, str)
        and observed_status in _SAFE_CLEANUP_OBSERVATIONS
        else "invalid"
    )
    result["cleanup_status"] = (
        "verified" if owner_bound and absence_verified else "unverified"
    )
    result["cleanup_verified"] = result["cleanup_status"] == "verified"
    safe_cleanup: dict[str, Any] = {}
    for field in (
        "owner",
        "status",
        "owned_network_status",
        "containers",
        "shared_images_volumes",
        "error_type",
    ):
        value = cleanup.get(field)
        if field in {"owner", "status", "owned_network_status", "error_type"}:
            if field == "error_type":
                if isinstance(value, str) and value in _SAFE_ERROR_NAMES:
                    safe_cleanup[field] = value
            elif isinstance(value, str) and value in _SAFE_CLEANUP_OBSERVATIONS:
                safe_cleanup[field] = value
        elif (
            field == "containers" and isinstance(value, list) and len(value) <= 256
        ) or (field == "shared_images_volumes" and isinstance(value, str)):
            safe_cleanup[field] = value
    safe_cleanup["owner_bound"] = owner_bound
    result["cleanup_evidence"] = safe_cleanup


def _retain_runtime_evidence(
    result: dict[str, Any],
    run_dir: Path,
    runtime_result: Mapping[str, Any] | None,
    *,
    expected_owner: str | None = None,
) -> PublicTerminalReceipt | None:
    """Promote only typed controller, accounting, source, and owned cleanup evidence."""
    runtime_receipt = _safe_runtime_result(result, runtime_result)
    _cleanup_evidence(
        result, run_dir, expected_owner=_runtime_owner(run_dir, expected_owner)
    )

    agent_path = run_dir / "broker-private/agent-outcome.json"
    agent_evidence = local_operator.read_agent_outcome(run_dir)
    agent_status = agent_evidence.get("agent_exit_status")
    if not isinstance(agent_status, str) or agent_status not in _PUBLIC_AGENT_STATUSES:
        agent_status = "Unknown"
    result["agent_exit_status"] = agent_status
    agent_reason = agent_evidence.get("agent_terminal_reason")
    if agent_status in {
        "LimitsExceeded",
        "TimeExceeded",
        "RepeatedFormatError",
        "AgentError",
    }:
        agent_reason = f"agent-{agent_status}"
    if isinstance(agent_reason, str) and agent_reason in {
        "agent-LimitsExceeded",
        "agent-TimeExceeded",
        "agent-RepeatedFormatError",
        "agent-AgentError",
        "harbor-trial-error",
        "missing-or-invalid-agent-outcome",
    }:
        result["agent_terminal_reason"] = agent_reason
    result["agent_evidence_status"] = (
        "retained"
        if agent_path.is_file() and not agent_path.is_symlink()
        else "missing"
    )

    accounting_path = run_dir / "broker-private/accounting-summary.json"
    try:
        local_operator._private(accounting_path)
        accounting_value = json.loads(accounting_path.read_text(encoding="utf-8"))
        accounting = validate_accounting_summary(
            accounting_value,
            run_id=str(result.get("run_id")),
            attempt=int(result.get("attempt", 1)),
        )
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError):
        result["accounting_status"] = "missing-or-invalid"
    else:
        result["accounting_status"] = accounting["accounting_status"]
        if accounting["accounting_status"] != "complete":
            accounting = {
                **accounting,
                "usage": None,
                "cost_usd": None,
                "retry_count": None,
                "retry_status": "unknown",
            }
        result["accounting"] = accounting
        reasons = accounting.get("retry_reasons")
        if reasons is not None:
            # Broker request retries (each a separately counted dispatch), by reason.
            result["request_retries"] = {
                "count": sum(reasons.values()),
                "by_reason": dict(reasons),
            }
        if accounting["terminal_receipt"] is not None:
            result["budget_terminal"] = accounting["terminal_receipt"]

    retention_path = run_dir / "artifacts/retention.json"
    retention: Mapping[str, Any] | None = None
    if retention_path.is_file() and not retention_path.is_symlink():
        try:
            value = json.loads(retention_path.read_text(encoding="utf-8"))
            if isinstance(value, Mapping):
                retention = value
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            retention = None
    source_path = run_dir / "artifacts/final-source"
    source_retained = False
    if source_path.is_file() and not source_path.is_symlink():
        try:
            local_operator._private(source_path)
        except (OSError, ValueError):
            pass
        else:
            source_retained = True
            result["source_digest"] = _digest(source_path.read_bytes())
    source_status = retention.get("source_status") if retention is not None else None
    if source_retained and source_status == "retained-not-executed":
        result["source_status"] = source_status
        result["source_evidence_status"] = "retained"
        result["source_retention"] = {"source_status": source_status}
    else:
        result["source_status"] = "missing"
        result["source_evidence_status"] = "missing"
    return runtime_receipt


def _safe_error_class(error: BaseException | None) -> str | None:
    if error is None:
        return None
    if isinstance(error, BrokerBudgetExceeded):
        return "LimitsExceeded"
    if isinstance(error, BrokerDenied):
        return "BrokerDenied"
    name = type(error).__name__
    return name if name in _SAFE_ERROR_NAMES else "Exception"


def _terminal_reason(
    result: Mapping[str, Any],
    error: BaseException | None,
    runtime_receipt: PublicTerminalReceipt | None,
    run_dir: Path,
) -> str | None:
    error_class = _safe_error_class(error)
    marker_path = run_dir / "broker-private/terminal.json"
    if error_class is not None:
        # The host kills a controller that outlives the wall deadline grace and
        # re-raises the guard's stop; the retained marker is the wall limit.
        if (
            isinstance(error, RuntimeError)
            and marker_path.is_file()
            and not marker_path.is_symlink()
            and local_operator._terminal_marker_reason(marker_path.parent)
            == "public-deadline"
        ):
            return "public-deadline"
        return error_class
    if result.get("budget_terminal") is not None:
        return (
            "LimitsExceeded"
            if _validated_budget_receipt(result, None) is not None
            else "UnknownError"
        )
    if marker_path.is_file() and not marker_path.is_symlink():
        try:
            marker = json.loads(marker_path.read_text(encoding="utf-8"))
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return "UnknownError"
        if not isinstance(marker, Mapping) or "reason" not in marker:
            return "UnknownError"
        marker_reason = marker["reason"]
        return (
            marker_reason
            if isinstance(marker_reason, str)
            and marker_reason in _SAFE_TERMINAL_REASONS
            else "UnknownError"
        )
    agent_reason = result.get("agent_terminal_reason")
    if isinstance(agent_reason, str):
        if agent_reason in {"agent-LimitsExceeded", "LimitsExceeded"}:
            return "LimitsExceeded"
        if agent_reason in {"agent-BrokerDenied", "BrokerDenied"}:
            return "BrokerDenied"
        if agent_reason in {"harbor-trial-error", "missing-or-invalid-agent-outcome"}:
            return agent_reason
        if agent_reason.startswith("agent-"):
            candidate = agent_reason[6:]
            if candidate in _SAFE_TERMINAL_REASONS:
                return candidate
        if agent_reason:
            return "UnknownError"
    if runtime_receipt is not None and runtime_receipt.terminal_reason is not None:
        return (
            runtime_receipt.terminal_reason
            if runtime_receipt.terminal_reason in _SAFE_TERMINAL_REASONS
            else "UnknownError"
        )
    error_type = result.get("error_type")
    if isinstance(error_type, str):
        return error_type if error_type in _SAFE_TERMINAL_REASONS else "UnknownError"
    controller_returncode = result.get("controller_returncode")
    if controller_returncode is not None and controller_returncode != 0:
        return "ControllerFailed"
    return None


def _validated_budget_receipt(
    result: Mapping[str, Any], error: BaseException | None
) -> dict[str, Any] | None:
    candidate: object = (
        error.receipt.to_dict()
        if isinstance(error, BrokerBudgetExceeded)
        else result.get("budget_terminal")
    )
    if candidate is None:
        return None
    try:
        receipt = BrokerBudgetReceipt.from_mapping(candidate)
    except (TypeError, ValueError):
        return None
    try:
        attempt = int(result.get("attempt", 1))
    except (TypeError, ValueError):
        return None
    if receipt.run_id != str(result.get("run_id")) or not receipt.binds_attempt(
        attempt
    ):
        return None
    return receipt.to_dict()


def _dispatch_state(result: Mapping[str, Any]) -> dict[str, Any]:
    accounting = result.get("accounting")
    if not isinstance(accounting, Mapping):
        return {
            "state": "unknown",
            "request_count": None,
            "dispatch_count": None,
            "response_count": None,
        }
    counts: dict[str, int | None] = {}
    for field in ("request_count", "dispatch_count", "response_count"):
        value = accounting.get(field)
        counts[field] = value if type(value) is int and value >= 0 else None
    dispatch_count = counts["dispatch_count"]
    response_count = counts["response_count"]
    # Each broker request retry replaced one dispatch that ended in a transient
    # failure; that dispatch is resolved (retried), not left unanswered.
    reasons = accounting.get("retry_reasons")
    superseded = (
        sum(reasons.values())
        if isinstance(reasons, Mapping)
        and all(type(value) is int and value >= 0 for value in reasons.values())
        else 0
    )
    if (
        dispatch_count is None
        or response_count is None
        or response_count > dispatch_count
    ):
        state = "unknown"
    elif dispatch_count == 0:
        state = "not-dispatched"
    elif response_count + superseded < dispatch_count:
        state = "unanswered"
    else:
        state = "dispatched"
    return {"state": state, **counts}


def _usage_state(result: Mapping[str, Any]) -> dict[str, Any]:
    accounting = result.get("accounting")
    if not isinstance(accounting, Mapping):
        return {
            "status": "unknown",
            "usage": None,
            "cost_usd": None,
            "retry_count": None,
            "retry_status": "unknown",
        }
    if (
        result.get("accounting_status") != "complete"
        or accounting.get("accounting_status") != "complete"
    ):
        return {
            "status": "incomplete",
            "usage": None,
            "cost_usd": None,
            "retry_count": None,
            "retry_status": "unknown",
        }
    usage = accounting.get("usage")
    cost_usd = accounting.get("cost_usd")
    retry_count = accounting.get("retry_count")
    retry_status = accounting.get("retry_status")
    if (
        not isinstance(usage, Mapping)
        or not isinstance(cost_usd, str)
        or type(retry_count) is not int
        or retry_count < 0
        or not isinstance(retry_status, str)
        or retry_status not in {"disabled", "enabled", "reported"}
    ):
        return {
            "status": "incomplete",
            "usage": None,
            "cost_usd": None,
            "retry_count": None,
            "retry_status": "unknown",
        }
    return {
        "status": "complete",
        "usage": dict(usage),
        "cost_usd": cost_usd,
        "retry_count": retry_count,
        "retry_status": retry_status,
    }


def _operational_state(
    result: Mapping[str, Any], error: BaseException | None
) -> dict[str, Any]:
    error_class = _safe_error_class(error)
    if error_class is None:
        result_error = result.get("error_type")
        if isinstance(result_error, str):
            error_class = (
                result_error if result_error in _SAFE_ERROR_NAMES else "Exception"
            )
        else:
            agent_reason = result.get("agent_terminal_reason")
        if error_class is None and isinstance(agent_reason, str) and agent_reason:
            error_class = _terminal_reason(result, None, None, Path("/"))
        elif error_class is None and (
            result.get("controller_returncode") is not None
            and result.get("controller_returncode") != 0
        ):
            error_class = "ControllerFailed"
    return {
        "status": (
            "failed"
            if error_class is not None
            or (
                result.get("controller_returncode") is not None
                and result.get("controller_returncode") != 0
            )
            else "passed"
            if result.get("controller_returncode") == 0
            else "not_started"
        ),
        "error_class": error_class,
    }


def _write_terminal_receipt(
    run_dir: Path, receipt: PublicTerminalReceipt
) -> PublicTerminalReceipt | None:
    if not run_dir.is_dir() or run_dir.is_symlink():
        return None
    path = run_dir / "terminal-receipt.json"
    try:
        if path.exists() or path.is_symlink():
            if path.is_symlink():
                return None
            existing = PublicTerminalReceipt.from_mapping(_load_json(path))
            if existing.receipt_id != receipt.receipt_id:
                return None
            return existing
        local_operator._exclusive_json(path, receipt.to_dict())
    except (OSError, TypeError, ValueError, KeyError, json.JSONDecodeError):
        return None
    return receipt


def _load_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def finalize_admitted_run(
    result: dict[str, Any],
    run_dir: Path,
    runtime_result: Mapping[str, Any] | None,
    *,
    error: BaseException | None = None,
    expected_owner: str | None = None,
) -> PublicTerminalReceipt | None:
    """Finalize an admitted attempt without turning uncertain evidence into success."""
    runtime_receipt: PublicTerminalReceipt | None = None
    try:
        runtime_receipt = _retain_runtime_evidence(
            result,
            run_dir,
            runtime_result,
            expected_owner=expected_owner,
        )
    except (OSError, TypeError, ValueError, KeyError, json.JSONDecodeError):
        result.setdefault("cleanup_status", "unverified")
        result["cleanup_verified"] = False
        result["accounting_status"] = "missing-or-invalid"

    stage_id = result.get("stage_id")
    if not is_lifecycle_stage_name(stage_id):
        stage_id = "initial"
    result["stage_id"] = stage_id
    result["lifecycle_complete"] = False
    existing_error = result.get("error_type")
    if existing_error is not None:
        result["error_type"] = (
            existing_error
            if isinstance(existing_error, str) and existing_error in _SAFE_ERROR_NAMES
            else "Exception"
        )
    reason = _terminal_reason(result, error, runtime_receipt, run_dir)
    budget: dict[str, Any] | None
    if isinstance(error, BrokerBudgetExceeded):
        budget = error.receipt.to_dict()
        result["budget_terminal"] = budget
    else:
        budget = _validated_budget_receipt(result, None)
        if budget is not None:
            result["budget_terminal"] = budget

    accounting_status = result.get("accounting_status")
    accounting_state = (
        "complete"
        if accounting_status == "complete"
        and isinstance(result.get("accounting"), Mapping)
        else "incomplete"
        if accounting_status == "incomplete"
        else "missing"
    )
    usage = _usage_state(result)
    dispatch = _dispatch_state(result)
    cleanup_status = result.get("cleanup_status")
    cleanup_state = (
        cleanup_status
        if isinstance(cleanup_status, str)
        and cleanup_status in _TERMINAL_CLEANUP_STATES
        else "unknown"
    )
    cleanup = {
        "status": cleanup_state,
        "owner_bound": result.get("cleanup_owner_bound") is True,
        "evidence_status": (
            result.get("cleanup_observation_status")
            if isinstance(result.get("cleanup_observation_status"), str)
            and result["cleanup_observation_status"] in _SAFE_CLEANUP_OBSERVATIONS
            else "missing-or-invalid"
        ),
    }
    operational = _operational_state(result, error)
    controller_ok = result.get("controller_returncode") == 0 and error is None
    agent_ok = (
        result.get("agent_evidence_status") == "retained"
        and result.get("agent_exit_status") == "Submitted"
        and not result.get("agent_terminal_reason")
    )
    source_ok = result.get("source_status") == "retained-not-executed"
    cleanup_ok = cleanup_status == "verified" and cleanup["owner_bound"]
    accounting_ok = accounting_state == "complete" and usage["status"] == "complete"
    receipt_outcome = (
        "completed"
        if (
            controller_ok
            and agent_ok
            and source_ok
            and cleanup_ok
            and accounting_ok
            and reason is None
            and dispatch["state"] == "dispatched"
        )
        else "failed"
    )
    try:
        receipt = PublicTerminalReceipt.create(
            run_id=str(result.get("run_id")),
            task_id=str(result.get("task_id")),
            attempt=int(result.get("attempt", 1)),
            stage_id=stage_id,
            outcome=receipt_outcome,
            terminal_reason=reason,
            operational=operational,
            dispatch=dispatch,
            usage=usage,
            accounting={"status": accounting_state, "budget_receipt": budget},
            cleanup=cleanup,
        )
    except (TypeError, ValueError, KeyError, json.JSONDecodeError):
        receipt = None
    persisted = (
        _write_terminal_receipt(run_dir, receipt) if receipt is not None else None
    )
    if persisted is None:
        result.pop("terminal_receipt", None)
        result["terminal_receipt_status"] = "missing"
    else:
        result["terminal_receipt"] = persisted.to_dict()
        result["terminal_receipt_status"] = "present"

    success = (
        persisted is not None
        and receipt_outcome == "completed"
        and receipt is not None
        and persisted.outcome == "completed"
    )
    result["dispatch_status"] = dispatch["state"]
    result["usage_status"] = usage["status"]
    result["terminal_reason"] = reason
    result["outcome"] = "completed-experimental-ungraded" if success else "failed"
    result["status"] = "completed" if success else "failed"
    result["execution_outcome"] = execution_outcome(
        completed=success, terminal_reason=reason
    )
    if (
        not success
        and "failure_reason" not in result
        and budget is not None
        and BrokerBudgetReceipt.from_mapping(budget).preflight_denial
    ):
        # The broker refused the preflight before any dispatch: say so (with the
        # projected and capped amounts) instead of a generic missing-evidence code.
        result["failure_reason"] = preflight_denial_reason(budget)
    if not success and "failure_reason" not in result:
        missing: list[str] = []
        if not controller_ok:
            missing.append("controller")
        if not agent_ok:
            missing.append("agent-terminal")
        if not source_ok:
            missing.append("source")
        if not cleanup_ok:
            missing.append("cleanup")
        if not accounting_ok:
            missing.append("accounting")
        if persisted is None:
            missing.append("terminal-receipt")
        result["failure_reason"] = "missing-or-invalid-" + "-".join(missing)
    return persisted


def _run_treatment(
    lifecycle_stage: LifecycleStageRequest | None,
    harness: Mapping[str, Any],
) -> dict[str, Any]:
    """The ``treatment`` result field, absent for a default-harness baseline."""
    treatment = harness_treatment(harness)
    if lifecycle_stage is not None and lifecycle_stage.instruction_set is not None:
        treatment.update(
            lifecycle_stage.instruction_set.treatment(
                instruction_delivery(harness["id"])
            )
        )
    return {"treatment": treatment} if treatment else {}


def _lifecycle_identity(
    repository: Path, task_id: str, lifecycle_stage: LifecycleStageRequest
) -> dict[str, str]:
    from codequalitybench.pilot.repository_runtime import lifecycle_stage_identity
    from codequalitybench.repository_task_drafts import load_lifecycle_draft

    return lifecycle_stage_identity(
        load_lifecycle_draft(repository, task_id),
        lifecycle_stage.stage,
        prior_source_digest=lifecycle_stage.prior_source_digest,
        instruction_set=lifecycle_stage.instruction_set,
    )


def execute_request(
    repository: Path,
    request: dict,
    auth_file: Path,
    output: Path,
    *,
    lifecycle_stage: LifecycleStageRequest | None = None,
    backend: str = "local",
    stage_redo: Mapping[str, Any] | None = None,
) -> dict:
    """Admit and execute one bounded-cli-v1 public task stage.

    Non-lifecycle tasks run their initial stage only. Lifecycle drafts require an
    explicit ``lifecycle_stage``; ``public_lifecycle`` sequences every stage.
    ``backend="modal"`` runs the static no-network task sandbox on Modal while
    the broker, controller and grading stay on this host. ``stage_redo`` marks
    the single infrastructure redo of a stage (see ``stage_redo``); it binds the
    failed attempt's run ID and reason and gets its own fresh limits.
    """
    validate_request(request)
    # Reject envelope or override-marker tampering before any output effect.
    _future_repository_budget_for(request, None)
    redo_binding = _stage_redo_binding(stage_redo)
    if backend not in TASK_BACKENDS or (
        backend == "modal" and request["task_id"] not in STATIC_NO_NETWORK_TASK_IDS
    ):
        raise ValueError("task backend is unavailable for this task")
    harness = harness_for(request["provider"])
    claude_code = None
    if harness == CLAUDE_CODE:
        if request["task_id"] not in CLAUDE_CODE_TASK_IDS:
            raise ValueError("the claude-code route runs lifecycle tasks only")
        try:
            claude_code = resolve_claude_code_binary()
        except HarnessError as error:
            raise ValueError(str(error)) from None
    selection = harness_selection(
        request["provider"], None if claude_code is None else claude_code.version
    )
    if (lifecycle_stage is not None) != (request["task_id"] in LIFECYCLE_RUN_TASK_IDS):
        raise ValueError("public lifecycle stage binding mismatch")
    if lifecycle_stage is not None and lifecycle_stage.stage not in lifecycle_stages(
        request["task_id"]
    ):
        raise ValueError("public lifecycle stage binding mismatch")
    stage_id = lifecycle_stage.stage if lifecycle_stage is not None else "initial"
    queue_binding = _queue_output_binding(request["task_id"], Path(output))
    require_cap_admits_one_request(request, validate_provider_capability(request))
    normalized = _public_runtime_request(request)
    if request["task_id"] == BUILD_TASK_ID:
        from codequalitybench.pilot.repository_runtime import validate_test_toolchain

        validate_test_toolchain()
    repository = repository.resolve()
    policy = repository / "docs" / "safety.md"
    if not policy.is_file() or policy.is_symlink():
        raise ValueError("current safety policy is unavailable")
    policy_digest = _validate_policy_bytes(policy.read_bytes())
    auth_file, output = _validate_paths(repository, auth_file, output)
    revision = local_operator._revision(repository)
    fixture_identity = (
        _lifecycle_identity(repository, request["task_id"], lifecycle_stage)
        if lifecycle_stage is not None
        else _draft_identity(repository, request["task_id"])
        if request["task_id"] in DRAFT_TASK_IDS
        else None
    )
    fixture_digest = (
        _expected_networkx_fixture_digest(request["task_id"])
        if request["task_id"] == NETWORKX_SOURCE_ADMITTED_TASK_ID
        else _digest(
            _canonical(
                {
                    "task_id": request["task_id"],
                    **fixture_identity,
                }
            )
        )
        if fixture_identity is not None
        else _validate_fixture(repository, request["task_id"])
    )
    request_digest = _digest(_canonical(normalized))
    manifest_digest = _digest(
        _canonical(
            {
                "request_digest": request_digest,
                "repository_revision": revision,
                "fixture_manifest_digest": fixture_digest,
            }
        )
    )
    identity = secrets.token_hex(16)
    run_id = f"{PUBLIC_POLICY_VERSION}/{request['task_id']}/{identity}"
    _reserve_output_directory(output)
    run_dir = output / "evidence"
    origin = time.monotonic()
    wall_origin = time.time()
    result: dict[str, Any] = {
        "scope": f"{PUBLIC_POLICY_VERSION}/{request['task_id']}",
        "run_id": run_id,
        "request_digest": request_digest,
        "manifest_digest": manifest_digest,
        "policy_digest": policy_digest,
        "revision": revision,
        "repository_revision": revision,
        "fixture_manifest_digest": fixture_digest,
        "task_id": request["task_id"],
        "model": request["model"],
        "provider": request["provider"],
        "authentication": request["authentication"],
        "reasoning_effort": request["reasoning_effort"],
        "limits": dict(request["limits"]),
        **_limit_source_record(request),
        # Every run names its harness and why its route uses it; harnesses
        # differ by model family, so cross-family results are not harness-matched.
        "harness": selection,
        **_run_treatment(lifecycle_stage, selection),
        "evidence_root": str(run_dir),
        "result_path": str(output / "result.json"),
        "experimental": True,
        "grade_status": "ungraded",
        "verification_status": "disabled-deferred",
        "attempt_reserved": True,
        "attempt": 1,
        "attempts": 1,
        "concurrency": 1,
        "retries": 0,
        "fallback": False,
        "stage_id": stage_id,
        "lifecycle_complete": False,
        "provider_requests": "unknown-until-journal-read",
        "unsupported_hard_bounds": [
            "subscription-quota",
            "billing-cap",
            "pre-dispatch-tokens",
            "remote-cancellation",
        ],
        "cleanup_status": "not-started",
        **({"queue": dict(queue_binding)} if queue_binding is not None else {}),
        **(
            {"directory_nonce": queue_binding["directory_nonce"]}
            if queue_binding is not None
            else {}
        ),
        **(fixture_identity if fixture_identity is not None else {}),
        **redo_binding,
    }
    result_reserved = False
    runtime_result: Mapping[str, Any] | None = None
    runtime: dict[str, Any] | None = None
    runtime_started = False
    terminal_error: BaseException | None = None
    socket_dir: Path | None = None
    try:
        run_dir.mkdir(mode=0o700)
        _private_directory(run_dir)
        private = run_dir / "broker-private"
        private.mkdir(mode=0o700)
        _private_directory(private)
        _write_capability(private / "capability")
        _reserve_output(output / "result.json")
        result_reserved = True
        from codequalitybench.pilot.live_runner import _short_socket_directory

        socket_dir = _short_socket_directory()
        runtime = _build_runtime(
            repository=repository,
            request=request,
            normalized_request=normalized,
            policy=policy,
            policy_digest=policy_digest,
            revision=revision,
            fixture_digest=fixture_digest,
            fixture_identity=fixture_identity,
            run_dir=run_dir,
            run_id=run_id,
            origin=origin,
            queue_binding=queue_binding,
            socket_dir=socket_dir,
            stage_id=stage_id,
            task_backend=backend,
            harness=None if claude_code is None else claude_code.runtime_record(),
        )
        validate_public_runtime(runtime)
        result["pricing_basis"] = runtime["pricing_basis"]
        reservation = {
            "policy_version": PUBLIC_POLICY_VERSION,
            "run_id": run_id,
            "request_digest": request_digest,
            "manifest_digest": manifest_digest,
            "repository_revision": revision,
            "fixture_manifest_digest": fixture_digest,
            "output": str(output),
            "non_resumable": True,
            **({"queue": dict(queue_binding)} if queue_binding is not None else {}),
            **(
                {
                    "directory_nonce": queue_binding["directory_nonce"],
                    "attempt": 1,
                }
                if queue_binding is not None
                else {}
            ),
        }
        local_operator._exclusive_json(run_dir / "reservation.json", reservation)
        local_operator._exclusive_json(run_dir / "runtime.json", runtime)
        _materialize_task(
            repository,
            request["task_id"],
            run_dir / "task",
            runtime["container_owner"],
            wall_seconds=runtime["max_wall_seconds"],
            lifecycle_stage=lifecycle_stage,
            task_backend=backend,
            harness=harness,
        )
        runtime_started = True
        runtime_result = LocalRuntime().run(
            repository=repository,
            run_dir=run_dir,
            task_dir=run_dir / "task",
            runtime=runtime,
            auth_file=auth_file,
        )
        if not isinstance(runtime_result, Mapping):
            raise TypeError("public runtime returned a non-object result")
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001
        terminal_error = error
        result["error_type"] = _safe_error_class(error) or "Exception"
    finally:
        try:
            result["elapsed_seconds"] = time.monotonic() - origin
            suspend_gap = host_suspend_gap(
                wall_start=wall_origin,
                wall_end=time.time(),
                mono_start=origin,
                mono_end=time.monotonic(),
            )
            if suspend_gap > HOST_SUSPEND_GAP_SECONDS:
                result["host_suspend_seconds"] = round(suspend_gap, 3)
            owner = (
                runtime.get("container_owner")
                if runtime_started and isinstance(runtime, Mapping)
                else None
            )
            finalize_admitted_run(
                result,
                run_dir,
                runtime_result if isinstance(runtime_result, Mapping) else None,
                error=terminal_error,
                expected_owner=owner,
            )
            infra = detect_infra_failure(
                result, run_dir, owner=owner, suspend_gap_seconds=suspend_gap
            )
            if infra is not None:
                result["infra_failure"] = infra
            if run_dir.is_dir() and not run_dir.is_symlink():
                try:
                    local_operator._exclusive_json(run_dir / "outcome.json", result)
                except OSError as error:
                    result["outcome"] = result["status"] = "failed"
                    result["evidence_write_error"] = type(error).__name__
                    result["execution_outcome"] = execution_outcome(
                        completed=False, terminal_reason=result.get("terminal_reason")
                    )
            if result_reserved:
                _write_reserved(output / "result.json", result)
            else:
                local_operator._exclusive_json(output / "result.json", result)
        finally:
            if socket_dir is not None:
                shutil.rmtree(socket_dir, ignore_errors=True)
    return result
