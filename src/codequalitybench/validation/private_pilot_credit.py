"""Offline signed-credit policy compatibility and accounting-artifact checks."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass

from codequalitybench.validation.private_pilot_contract import canonical_digest


@dataclass(frozen=True, slots=True)
class SignedCreditArtifactValidation:
    valid: bool
    code: str
    message: str
    artifact_identity: str | None
    non_authorizing: bool = True


@dataclass(frozen=True, slots=True)
class SignedCreditPolicyCompatibility:
    """Stable fail-closed comparison of pre-credit and post-credit policy state."""

    compatible: bool
    code: str
    message: str
    changed_obligation: str | None
    baseline_identity: str | None
    candidate_identity: str
    blocked_boundaries: tuple[str, ...]
    non_authorizing: bool = True

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            {
                "baseline_identity": self.baseline_identity,
                "blocked_boundaries": list(self.blocked_boundaries),
                "candidate_identity": self.candidate_identity,
                "changed_obligation": self.changed_obligation,
                "code": self.code,
                "compatible": self.compatible,
                "message": self.message,
                "non_authorizing": self.non_authorizing,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()


_CREDIT_COMPATIBILITY_ADDITIONS = frozenset(
    {"credit_bindings", "credit_denial_reasons"}
)


_CREDIT_BINDING_FIELDS = frozenset(
    {
        "allocation_receipt_id",
        "ledger_id",
        "account_fingerprint",
        "plan",
        "signed_available_allocation",
        "aggregate_credit_ceiling",
        "canonical_unit",
        "signer_id",
    }
)


_CREDIT_DENIAL_CODE_RE = re.compile(r"^CREDIT-[A-Z0-9]+(?:-[A-Z0-9]+)*$")


_CREDIT_BINDING_ID_RE = re.compile(
    r"^ffb:[a-z0-9-]+(?::[a-z0-9-]+)*:sha256:[0-9a-f]{64}$"
)


def _first_compatibility_difference(
    expected: object,
    actual: object,
    path: str,
) -> str | None:
    """Return the first deterministic closed-contract difference."""

    if isinstance(expected, Mapping):
        if not isinstance(actual, Mapping):
            return path
        for key, expected_value in expected.items():
            child_path = f"{path}.{key}" if path else str(key)
            if key not in actual:
                return child_path
            difference = _first_compatibility_difference(
                expected_value, actual[key], child_path
            )
            if difference is not None:
                return difference
        for key in actual:
            if key not in expected:
                return f"{path}.{key}" if path else str(key)
        return None
    if isinstance(expected, list):
        if not isinstance(actual, list):
            return path
        for index, expected_value in enumerate(expected):
            child_path = f"{path}[{index}]"
            if index >= len(actual):
                return child_path
            difference = _first_compatibility_difference(
                expected_value, actual[index], child_path
            )
            if difference is not None:
                return difference
        if len(actual) > len(expected):
            return f"{path}[{len(expected)}]"
        return None
    return None if expected == actual else path


def _credit_addition_difference(candidate: Mapping[str, object]) -> str | None:
    bindings = candidate.get("credit_bindings")
    if bindings is not None:
        if not isinstance(bindings, Mapping) or set(bindings) != _CREDIT_BINDING_FIELDS:
            return "credit_bindings"
        identity_fields = ("allocation_receipt_id", "ledger_id", "signer_id")
        if any(
            not isinstance(bindings.get(field), str)
            or not _CREDIT_BINDING_ID_RE.fullmatch(str(bindings[field]))
            for field in identity_fields
        ):
            return "credit_bindings"
        account = bindings.get("account_fingerprint")
        if (
            not isinstance(account, str)
            or not account.startswith("acct-fp:")
            or "@" in account
            or any(secret in account.lower() for secret in ("token", "cookie", "oauth"))
        ):
            return "credit_bindings"
        allocation = bindings.get("signed_available_allocation")
        ceiling = bindings.get("aggregate_credit_ceiling")
        if (
            isinstance(allocation, bool)
            or not isinstance(allocation, int)
            or allocation < 0
            or isinstance(ceiling, bool)
            or not isinstance(ceiling, int)
            or ceiling < 0
            or allocation % 5
            or ceiling != allocation // 5
        ):
            return "credit_bindings"
        if bindings.get("plan") != "ChatGPT 20x":
            return "credit_bindings"
        unit = bindings.get("canonical_unit")
        if not isinstance(unit, str) or not unit.strip():
            return "credit_bindings"

    denial_reasons = candidate.get("credit_denial_reasons")
    if denial_reasons is not None and (
        not isinstance(denial_reasons, list)
        or not denial_reasons
        or any(
            not isinstance(reason, str) or not _CREDIT_DENIAL_CODE_RE.fullmatch(reason)
            for reason in denial_reasons
        )
        or len(set(denial_reasons)) != len(denial_reasons)
    ):
        return "credit_denial_reasons"
    return None


def assess_signed_credit_policy_compatibility(
    baseline: Mapping[str, object],
    candidate: Mapping[str, object],
) -> SignedCreditPolicyCompatibility:
    """Compare the additive credit policy against one immutable exact baseline.

    Every baseline field is a closed protected obligation. The only permitted
    candidate additions are one exact signed-credit binding object and typed
    credit denial codes. This function performs no external or protected action.
    """

    from codequalitybench.pilot.credit_guard import PROTECTED_CREDIT_BOUNDARIES

    baseline_without_identity = {
        key: value for key, value in baseline.items() if key != "snapshot_identity"
    }
    declared_identity = baseline.get("snapshot_identity")
    baseline_identity = (
        declared_identity if isinstance(declared_identity, str) else None
    )
    calculated_identity = canonical_digest(baseline_without_identity)
    candidate_identity = canonical_digest(candidate)
    baseline_valid = (
        isinstance(declared_identity, str)
        and declared_identity == calculated_identity
        and baseline.get("policy_identity") == "private-pilot-v1"
        and baseline.get("authorization_version") == "ten-cell-replicate-0004"
        and baseline.get("execution_authorized") is False
    )
    if not baseline_valid:
        return SignedCreditPolicyCompatibility(
            compatible=False,
            code="CREDIT-POLICY-BASELINE-INVALID",
            message="immutable compatibility baseline identity or scope is invalid",
            changed_obligation="snapshot_identity",
            baseline_identity=baseline_identity,
            candidate_identity=candidate_identity,
            blocked_boundaries=PROTECTED_CREDIT_BOUNDARIES,
        )

    protected_candidate = {
        key: value
        for key, value in candidate.items()
        if key not in _CREDIT_COMPATIBILITY_ADDITIONS
    }
    difference = _first_compatibility_difference(baseline, protected_candidate, "")
    if difference is None:
        unknown_additions = (
            set(candidate) - set(baseline) - _CREDIT_COMPATIBILITY_ADDITIONS
        )
        if unknown_additions:
            difference = min(unknown_additions)
    if difference is None:
        difference = _credit_addition_difference(candidate)
    if difference is not None:
        return SignedCreditPolicyCompatibility(
            compatible=False,
            code="CREDIT-POLICY-INCOMPATIBLE",
            message=f"protected policy obligation changed: {difference}",
            changed_obligation=difference,
            baseline_identity=baseline_identity,
            candidate_identity=candidate_identity,
            blocked_boundaries=PROTECTED_CREDIT_BOUNDARIES,
        )

    return SignedCreditPolicyCompatibility(
        compatible=True,
        code="CREDIT-POLICY-COMPATIBLE",
        message="all existing obligations are unchanged; credit additions only restrict",
        changed_obligation=None,
        baseline_identity=baseline_identity,
        candidate_identity=candidate_identity,
        blocked_boundaries=(),
    )


def validate_signed_credit_accounting_artifact(
    value: Mapping[str, object] | None,
) -> SignedCreditArtifactValidation:
    """Validate one local closed accounting graph with stable first failure."""

    if value is None:
        return SignedCreditArtifactValidation(
            False,
            "CREDIT-ACCOUNTING-ARTIFACT-MISSING",
            "signed credit accounting artifact is required",
            None,
        )
    try:
        from codequalitybench.pilot.credit_contracts import AccountingIdentityGraph

        graph = AccountingIdentityGraph.from_dict(value)
    except (TypeError, ValueError, OSError) as exc:
        return SignedCreditArtifactValidation(
            False,
            "CREDIT-ACCOUNTING-ARTIFACT-INVALID",
            f"signed credit accounting artifact is invalid: {type(exc).__name__}",
            None,
        )
    completeness = graph.to_dict()["accounting_completeness"]["status"]
    if completeness != "complete":
        return SignedCreditArtifactValidation(
            False,
            "CREDIT-ACCOUNTING-INCOMPLETE",
            "signed credit accounting evidence is explicitly incomplete",
            graph.identity,
        )
    return SignedCreditArtifactValidation(
        True,
        "CREDIT-ACCOUNTING-VERIFIED",
        "signed credit accounting artifact validates offline",
        graph.identity,
    )
