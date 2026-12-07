from __future__ import annotations

from collections.abc import Callable, Mapping, MutableSet
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from codequalitybench.pilot.cloud_admission import (
        AdmissionExpectation,
        AdmissionTrust,
        CloudAdmissionDecision,
    )

FORBIDDEN_COMMANDS = frozenset(
    {
        "agent",
        "agent-run",
        "aws-credential-discovery",
        "aws-preflight",
        "approval",
        "approval-request",
        "benchmark-execute",
        "broker-control",
        "collect",
        "cloud-cleanup",
        "cloud-preflight",
        "cloud-provision",
        "cloud-reaper",
        "cloud-run",
        "container",
        "container-start",
        "credential",
        "benchmark",
        "deploy",
        "ec2-launch",
        "ec2-smoke",
        "eval",
        "evaluate",
        "execute",
        "grade-live",
        "harbor-launch",
        "harbor-run",
        "judge",
        "live-infrastructure",
        "model",
        "model-invoke",
        "network",
        "provider",
        "provider-call",
        "invoke-agent",
        "invoke-model",
        "login",
        "publish",
        "push",
        "request-approval",
        "release",
        "reserve",
        "run",
        "run-agent",
        "run-model",
        "sandbox-start",
        "sign",
        "sign-approval",
        "submit",
        "untrusted-code",
    }
)
ALLOWED_COMMANDS = frozenset({"validate"})

# These names are deliberately separate from the historical public denylist so the
# installed CLI allowlist remains byte-for-byte stable while credit-specific requests
# receive a typed, non-secret denial.  None of these commands is registered with the
# parser or backed by an implementation.
CREDIT_UNAVAILABLE_DATA_COMMANDS = frozenset(
    {
        "account-inspection",
        "credit-reconciliation",
        "provider-balance",
        "reconcile-credit",
    }
)
CREDIT_EXECUTION_SHAPED_COMMANDS = frozenset(
    {
        *CREDIT_UNAVAILABLE_DATA_COMMANDS,
        "credit-accounting",
        "credit-reservation",
        "credit-run",
        "fallback",
        "oauth-login",
        "replacement",
        "reserve-credit",
        "retry",
    }
)


class ExecutionRequestRejected(ValueError):
    """Raised before any side effect when execution is requested."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def guard_public_request(argv: list[str]) -> None:
    if not argv or argv[0] in {"-h", "--help"}:
        return
    command = argv[0].lower()
    if command in CREDIT_UNAVAILABLE_DATA_COMMANDS:
        raise ExecutionRequestRejected(
            "PUBLIC-CREDIT-OFFICIAL-DATA-UNAVAILABLE",
            f"'{command}' is prohibited: official measurable signed credit evidence "
            "is unavailable to the public CLI",
        )
    if command in CREDIT_EXECUTION_SHAPED_COMMANDS:
        raise ExecutionRequestRejected(
            "PUBLIC-CREDIT-EXECUTION-PROHIBITED",
            f"'{command}' is prohibited: signed-credit accounting is offline-validation-only",
        )
    if command in FORBIDDEN_COMMANDS:
        raise ExecutionRequestRejected(
            "PUBLIC-EXECUTION-PROHIBITED",
            f"'{command}' is prohibited: FactoryFlowBench is offline-validation-only",
        )
    if command not in ALLOWED_COMMANDS:
        raise ExecutionRequestRejected(
            "PUBLIC-COMMAND-UNKNOWN",
            f"unknown command '{command}': only 'validate' is authorized",
        )


def validate_cloud_admission(
    proposal: Mapping[str, Any],
    *,
    expectation: AdmissionExpectation,
    admission: Mapping[str, Any] | None,
    approval: Mapping[str, Any] | None,
    trust: AdmissionTrust,
    repository_revision: str,
    now: datetime,
    replay_nonces: MutableSet[str],
    protected_boundaries: Mapping[str, Callable[[], object]] | None = None,
) -> CloudAdmissionDecision:
    """Route cloud-shaped input only through non-executing local validation."""

    from codequalitybench.pilot.cloud_admission import assess_cloud_admission

    return assess_cloud_admission(
        proposal,
        expectation=expectation,
        admission=admission,
        approval=approval,
        trust=trust,
        repository_revision=repository_revision,
        now=now,
        replay_nonces=replay_nonces,
        protected_boundaries=protected_boundaries,
    )
