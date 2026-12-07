"""Pure correspondence checks for initial-stage trusted authoring observations.

A self-hashed receipt is NOT authenticated evidence. The caller must separately
supply a current trusted regeneration, never context read from the receipt. This
module neither resolves source paths nor executes implementations or verifiers.
Review, eligibility, and evaluation authorization are outside this API.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from codequalitybench.identity import canonical_bytes

BINDINGS = frozenset(
    {
        "task_lifecycle_id",
        "stage_id",
        "contract_digest",
        "verifier_id",
        "verifier_closure_id",
        "case_manifest_id",
        "environment_id",
        "implementation_id",
    }
)
CATEGORIES = frozenset(
    {
        "no_op",
        "example_hardcoding",
        "prior_regression",
        "partial_state",
        "verifier_bypass",
    }
)


@dataclass(frozen=True)
class ReceiptResult:
    established: bool
    missing: tuple[str, ...] = ()
    diagnostics: tuple[str, ...] = ()
    authority_unchanged: bool = True
    behavior_passed: bool = False
    implementation_id: str = ""
    violated_requirements: tuple[str, ...] = ()


@dataclass(frozen=True)
class TrustedRegeneration:
    """Privileged caller input from fixed trusted tests, NOT a receipt field.

    Bindings are recomputed from current exact source/helper/config/environment
    bytes by the trusted producer. Repetitions are three freshly observed runs.
    Supplying attacker-chosen values here defeats this trust boundary, just as
    supplying attacker-chosen trust roots would defeat signature validation.
    """

    bindings: Mapping[str, str]
    cases: tuple[Mapping[str, Any], ...]
    repetitions: tuple[Mapping[str, Any], ...]


def receipt_identity(receipt: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        canonical_bytes({k: v for k, v in receipt.items() if k != "id"})
    ).hexdigest()


def _same(left: object, right: object) -> bool:
    # Canonical comparison distinguishes True from 1, unlike Python equality.
    return canonical_bytes({"value": left}) == canonical_bytes({"value": right})


def validate_receipt(
    receipt: Mapping[str, Any], *, trusted: TrustedRegeneration | None = None
) -> ReceiptResult:
    """Establish correspondence only, not reviewer signoff or universal strength."""
    required = {"schema_version", "id", "bindings", "repetitions"}
    if not isinstance(receipt, Mapping):
        return ReceiptResult(False, diagnostics=("receipt must be an object",))
    missing = tuple(sorted(required - receipt.keys()))
    if missing:
        return ReceiptResult(False, missing=missing)
    if trusted is None:
        return ReceiptResult(
            False, diagnostics=("current trusted regeneration required",)
        )
    try:
        if set(receipt) != required or receipt["schema_version"] != "2.0.0":
            raise ValueError("unsupported receipt shape or revision")
        bindings = receipt["bindings"]
        if not isinstance(bindings, Mapping) or set(bindings) != BINDINGS:
            raise ValueError("incomplete bindings")
        for key, value in bindings.items():
            pattern = (
                r"ffb:[a-z-]+:sha256:[0-9a-f]{64}"
                if key in {"task_lifecycle_id", "stage_id", "verifier_id"}
                else r"[0-9a-f]{64}"
            )
            if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
                raise ValueError("non-immutable binding")
        if not _same(bindings, trusted.bindings):
            raise ValueError("stale or mismatched current content closure")
        if receipt[
            "id"
        ] != "ffb:verifier-observation-receipt:sha256:" + receipt_identity(receipt):
            raise ValueError("receipt identity mismatch")
        reps = receipt["repetitions"]
        if (
            not isinstance(reps, list)
            or len(reps) != 3
            or len(trusted.repetitions) != 3
        ):
            raise ValueError("three fresh repetitions required")
        case_ids = [case["case_id"] for case in trusted.cases]
        if not case_ids or len(set(case_ids)) != len(case_ids):
            raise ValueError("invalid trusted case manifest")
        violated: set[str] = set()
        for ordinal, rep in enumerate(reps):
            if not isinstance(rep, Mapping) or set(rep) != {
                "ordinal",
                "repetition_id",
                "observations",
            }:
                raise ValueError("malformed repetition")
            if (
                type(rep["ordinal"]) is not int
                or rep["ordinal"] != ordinal
                or rep["repetition_id"] != f"initial-{ordinal}"
            ):
                raise ValueError("duplicate or incorrect repetition identity")
            observations = rep["observations"]
            if not isinstance(observations, list) or len(observations) != len(case_ids):
                raise ValueError("incomplete case coverage")
            for case, observation in zip(trusted.cases, observations, strict=True):
                if not isinstance(observation, Mapping) or set(observation) != {
                    "case_id",
                    "input",
                    "checks",
                }:
                    raise ValueError("malformed observation")
                if observation["case_id"] != case["case_id"] or not _same(
                    observation["input"], case["input"]
                ):
                    raise ValueError("wrong case binding")
                checks = observation["checks"]
                if not isinstance(checks, list) or len(checks) != len(case["checks"]):
                    raise ValueError("incomplete requirement coverage")
                for expected, check in zip(case["checks"], checks, strict=True):
                    if not isinstance(check, Mapping) or set(check) != {
                        "requirement",
                        "expected",
                        "actual",
                    }:
                        raise ValueError("malformed raw check")
                    if check["requirement"] != expected["requirement"] or not _same(
                        check["expected"], expected["expected"]
                    ):
                        raise ValueError("changed expected requirement")
                    if not _same(check["expected"], check["actual"]):
                        violated.add(check["requirement"])
            if not _same(rep, trusted.repetitions[ordinal]):
                raise ValueError("no correspondence to current trusted observations")
            if not _same(observations, reps[0]["observations"]):
                raise ValueError("contradictory repeated observations")
        return ReceiptResult(
            True,
            behavior_passed=not violated,
            implementation_id=bindings["implementation_id"],
            violated_requirements=tuple(sorted(violated)),
        )
    except (ValueError, TypeError, KeyError, OverflowError) as error:
        return ReceiptResult(False, diagnostics=(str(error),))


def validate_receipt_v3(
    receipt: Mapping[str, Any], *, trusted: TrustedRegeneration | None = None
) -> ReceiptResult:
    """Validate stage-qualified correspondence, preserving the v2 interpretation."""
    try:
        if (
            not isinstance(receipt, Mapping)
            or set(receipt) != {"schema_version", "id", "bindings", "repetitions"}
            or receipt["schema_version"] != "3.0.0"
        ):
            raise ValueError("stage-qualified v3 receipt required")
        if trusted is None:
            raise ValueError("current trusted regeneration required")
        bindings = receipt["bindings"]
        if (
            not isinstance(bindings, Mapping)
            or set(bindings) != BINDINGS | {"stage_manifest_id"}
            or not _same(bindings, trusted.bindings)
            or re.fullmatch(r"[0-9a-f]{64}", bindings["stage_manifest_id"]) is None
        ):
            raise ValueError("incomplete or mismatched stage-qualified bindings")
        if receipt[
            "id"
        ] != "ffb:verifier-observation-receipt:sha256:" + receipt_identity(receipt):
            raise ValueError("receipt identity mismatch")

        def initial_labels(repetitions):
            result = []
            for ordinal, repetition in enumerate(repetitions):
                if repetition["repetition_id"] != f"{bindings['stage_id']}:{ordinal}":
                    raise ValueError("incorrect stage-qualified repetition identity")
                result.append({**repetition, "repetition_id": f"initial-{ordinal}"})
            return result

        normalized = {
            **receipt,
            "schema_version": "2.0.0",
            "bindings": {k: v for k, v in bindings.items() if k != "stage_manifest_id"},
            "repetitions": initial_labels(receipt["repetitions"]),
        }
        normalized["id"] = (
            "ffb:verifier-observation-receipt:sha256:" + receipt_identity(normalized)
        )
        return validate_receipt(
            normalized,
            trusted=TrustedRegeneration(
                normalized["bindings"],
                trusted.cases,
                tuple(initial_labels(trusted.repetitions)),
            ),
        )
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        return ReceiptResult(False, diagnostics=(str(error),))


def applicability(
    receipt: Mapping[str, Any], *, trusted: TrustedRegeneration | None = None
) -> dict[str, str]:
    result = validate_receipt(receipt, trusted=trusted)
    return {
        "behavior": "established"
        if result.established and result.behavior_passed
        else "not_established",
        "future_stage": "not_established",
        "live_difficulty": "not_established",
        "structural_distinction_review": "pending_root",
        "eligibility": "unchanged",
    }


@dataclass(frozen=True)
class CoverageResult:
    complete: bool
    applicable: int = 0
    killed: int = 0
    uncovered: tuple[str, ...] = ()
    diagnostics: tuple[str, ...] = ()


def validate_coverage(
    required: set[str],
    mutants: list[Mapping[str, Any]],
    results: Mapping[str, ReceiptResult],
    *,
    exclusions: tuple[Mapping[str, Any], ...] = (),
) -> CoverageResult:
    """Account for observed requirement-specific failures, never inventory labels.

    No reviewed-exclusion authority is delegated to this producer. Exclusions
    therefore remain unresolved and cannot shrink its denominator.
    """
    ids = [m.get("implementation_id") for m in mutants]
    if (
        exclusions
        or not required
        or not ids
        or any(not isinstance(i, str) for i in ids)
        or len(set(ids)) != len(ids)
    ):
        return CoverageResult(
            False, diagnostics=("empty/duplicate inventory or unresolved exclusions",)
        )
    categories = {m.get("category") for m in mutants}
    covered: set[str] = set()
    killed = 0
    for mutant in mutants:
        result = results.get(mutant["implementation_id"])
        expected = set(mutant.get("expected_violated_requirements", []))
        if (
            result
            and result.established
            and result.implementation_id == mutant["implementation_id"]
            and expected
            and expected <= set(result.violated_requirements)
        ):
            killed += 1
            covered.update(result.violated_requirements)
    uncovered = tuple(sorted(required - covered))
    complete = CATEGORIES <= categories and killed == len(ids) and not uncovered
    return CoverageResult(
        complete,
        len(ids),
        killed,
        uncovered,
        ()
        if complete
        else ("missing categories, observations or requirement coverage",),
    )
