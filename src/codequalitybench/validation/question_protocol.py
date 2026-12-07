from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from codequalitybench.identity import verify_identity
from codequalitybench.validation.diagnostics import Diagnostic
from codequalitybench.validation.verifier_receipts import (
    BINDINGS,
    ReceiptResult,
    TrustedRegeneration,
    validate_coverage,
    validate_receipt,
)

PROMOTABLE_CANDIDATES = frozenset(
    {
        "medium-001-deterministic-dag-scheduler",
        "medium-002-idempotent-event-projection",
    }
)
REJECTION_CATEGORIES = frozenset(
    {
        "ambiguity",
        "brittleness",
        "leakage",
        "nondeterminism",
        "reference_solution_defect",
        "triviality",
        "unsafe_behavior",
        "weak_maintenance_pressure",
    }
)
REQUIRED_MUTATIONS = frozenset(
    {
        "hard_coding",
        "no_op",
        "overfitting",
        "prior_behavior_regression",
        "verifier_removal",
    }
)


def _diagnostic(path: str, message: str) -> Diagnostic:
    return Diagnostic("FFB-PROMOTION", path, message)


def _mapping(
    package: Mapping[str, Any], key: str, diagnostics: list[Diagnostic]
) -> Mapping[str, Any] | None:
    value = package.get(key)
    if not isinstance(value, Mapping):
        diagnostics.append(_diagnostic(key, f"{key} record is required"))
        return None
    return value


def _sequence_of_mappings(
    package: Mapping[str, Any], key: str, diagnostics: list[Diagnostic]
) -> list[Mapping[str, Any]]:
    value = package.get(key)
    if not isinstance(value, Sequence) or isinstance(value, str | bytes):
        diagnostics.append(_diagnostic(key, f"{key} records are required"))
        return []
    records = [item for item in value if isinstance(item, Mapping)]
    if len(records) != len(value) or not records:
        diagnostics.append(_diagnostic(key, f"{key} must contain nonempty records"))
    return records


def _validate_identity(
    path: str, kind: str, record: Mapping[str, Any], diagnostics: list[Diagnostic]
) -> None:
    if not verify_identity(record, expected_kind=kind):
        diagnostics.append(
            _diagnostic(path, f"{path} identity is not content-bound as {kind}")
        )


def _record_id(record: Mapping[str, Any] | None) -> object:
    return None if record is None else record.get("id")


def validate_current_evidence(
    receipt: Mapping[str, Any], *, trusted: TrustedRegeneration | None = None
) -> ReceiptResult:
    """Require fresh trusted correspondence, never upgrade legacy status claims."""
    return validate_receipt(receipt, trusted=trusted)


@dataclass(frozen=True)
class TrustedAuthoringContext:
    """Caller-owned current inventory and regenerations, never package claims.

    The trusted producer resolves the initial successor/stage and all current
    source closures before constructing this context. It must include every
    declared applicable mutant. Review approval is not represented here.
    """

    candidate_id: str
    bindings: Mapping[str, str]
    valid_implementation_ids: tuple[str, ...]
    mutants: tuple[Mapping[str, Any], ...]
    requirements: frozenset[str]
    regenerations: Mapping[str, TrustedRegeneration]


@dataclass(frozen=True)
class CurrentAuthoringResult:
    current_evidence: str
    diagnostics: tuple[str, ...]
    governance_diagnostics: tuple[Diagnostic, ...]
    eligibility: str = "unchanged"
    authority_unchanged: bool = True
    future_stage: str = "not_established"


def validate_current_authoring_package(
    package: Mapping[str, Any],
    receipts: Mapping[str, Mapping[str, Any]],
    *,
    trusted: TrustedAuthoringContext | None = None,
) -> CurrentAuthoringResult:
    """Require complete current task evidence, independently of legacy labels.

    A clean historical governance result never substitutes for this transaction.
    Even established current initial evidence grants no promotion, reviewer
    approval, eligibility, future-stage strength, or execution authority.
    """
    try:
        if not isinstance(package, Mapping):
            raise TypeError("package must be an object")
        governance = tuple(validate_promotion_package(package))
    except (ValueError, TypeError, KeyError, AttributeError):
        return CurrentAuthoringResult(
            "not_established",
            ("malformed current authoring package",),
            (_diagnostic("package", "malformed historical governance payload"),),
        )
    try:
        if trusted is None:
            raise ValueError("current caller-owned authoring context required")
        if not isinstance(receipts, Mapping):
            raise TypeError("receipt set must be an object")
        common = BINDINGS - {"implementation_id"}
        if set(trusted.bindings) != common or (
            package.get("candidate_id") != trusted.candidate_id
            or package.get("initial_stage_bindings") != trusted.bindings
        ):
            raise ValueError("current candidate/successor/stage bindings required")
        valid = trusted.valid_implementation_ids
        mutant_ids = [m["implementation_id"] for m in trusted.mutants]
        expected = set(valid) | set(mutant_ids)
        if (
            len(valid) < 2
            or len(set(valid)) != len(valid)
            or len(set(mutant_ids)) != len(mutant_ids)
            or set(valid) & set(mutant_ids)
            or set(receipts) != expected
            or set(trusted.regenerations) != expected
        ):
            raise ValueError(
                "complete distinct valid and applicable mutant set required"
            )
        results = {}
        for identifier in sorted(expected):
            regeneration = trusted.regenerations[identifier]
            if {
                key: regeneration.bindings.get(key) for key in common
            } != trusted.bindings or regeneration.bindings.get(
                "implementation_id"
            ) != identifier:
                raise ValueError("cross-task or stale trusted regeneration")
            requirements = {
                check["requirement"]
                for case in regeneration.cases
                for check in case["checks"]
            }
            if requirements != trusted.requirements:
                raise ValueError("incomplete current requirement inventory")
            result = validate_current_evidence(
                receipts[identifier], trusted=regeneration
            )
            if not result.established:
                raise ValueError("unestablished current receipt: " + identifier)
            results[identifier] = result
        if not all(results[identifier].behavior_passed for identifier in valid):
            raise ValueError("all declared valid implementations must pass behavior")
        coverage = validate_coverage(
            set(trusted.requirements), list(trusted.mutants), results
        )
        if not coverage.complete:
            raise ValueError("incomplete observed mutant/category/requirement coverage")
        return CurrentAuthoringResult("established", (), governance)
    except (ValueError, TypeError, KeyError) as error:
        return CurrentAuthoringResult("not_established", (str(error),), governance)


def validate_promotion_package(package: Mapping[str, Any]) -> list[Diagnostic]:
    """Read historical governance consistency, NEVER current evidence sufficiency.

    Current claims must use validate_current_authoring_package. This legacy
    reader remains byte-compatible with historical status-based packages.
    """

    diagnostics: list[Diagnostic] = []
    candidate_id = package.get("candidate_id")
    revision = package.get("candidate_revision")
    if candidate_id not in PROMOTABLE_CANDIDATES:
        diagnostics.append(
            _diagnostic(
                "candidate_id", "candidate is not one of the two promotable tasks"
            )
        )
    if (
        not isinstance(revision, str)
        or not revision.startswith("sha256:")
        or len(revision) != 71
    ):
        diagnostics.append(
            _diagnostic(
                "candidate_revision",
                "candidate revision must be an exact sha256 digest",
            )
        )

    task = _mapping(package, "task", diagnostics)
    snapshot = _mapping(package, "snapshot", diagnostics)
    lifecycle = _mapping(package, "lifecycle", diagnostics)
    reference = _mapping(package, "reference_solution", diagnostics)
    provenance = _mapping(package, "provenance", diagnostics)
    calibration = _mapping(package, "calibration", diagnostics)
    governance = _mapping(package, "governance", diagnostics)
    promotion = _mapping(package, "promotion", diagnostics)
    stages = _sequence_of_mappings(package, "stages", diagnostics)
    verifier_sets = _sequence_of_mappings(package, "verifier_sets", diagnostics)

    identity_records = (
        ("task", "task", task),
        ("snapshot", "repository-snapshot", snapshot),
        ("lifecycle", "task-lifecycle", lifecycle),
        ("provenance", "corpus-provenance", provenance),
        ("governance", "governance-review", governance),
    )
    for path, kind, record in identity_records:
        if record is not None:
            _validate_identity(path, kind, record, diagnostics)
    for index, stage in enumerate(stages):
        _validate_identity(f"stages[{index}]", "lifecycle-stage", stage, diagnostics)
    for index, verifier in enumerate(verifier_sets):
        _validate_identity(
            f"verifier_sets[{index}]", "verifier-set", verifier, diagnostics
        )
    for path, kind, record in (
        ("reference_solution", "reference-solution", reference),
        ("calibration", "calibration", calibration),
        ("promotion", "promotion-decision", promotion),
    ):
        if record is not None:
            _validate_identity(path, kind, record, diagnostics)

    for path, record in (
        ("snapshot", snapshot),
        ("provenance", provenance),
        ("calibration", calibration),
        ("governance", governance),
        ("promotion", promotion),
    ):
        if record is not None and record.get("candidate_revision") != revision:
            diagnostics.append(
                _diagnostic(path, f"{path} revision does not match candidate revision")
            )

    stage_ids = [_record_id(stage) for stage in stages]
    verifier_ids = [_record_id(item) for item in verifier_sets]
    if lifecycle is not None:
        if lifecycle.get("stage_ids") != stage_ids:
            diagnostics.append(
                _diagnostic(
                    "lifecycle",
                    "lifecycle stage identities or order do not match stages",
                )
            )
        sequences = [stage.get("sequence") for stage in stages]
        if sequences != list(range(1, len(stages) + 1)):
            diagnostics.append(
                _diagnostic("stages", "stage sequence must be contiguous and ordered")
            )
        if stages and stages[0].get("visibility") != "visible":
            diagnostics.append(
                _diagnostic("stages", "lifecycle must begin with a visible stage")
            )
        if len(stages) > 1 and not any(
            stage.get("visibility") == "sealed" for stage in stages[1:]
        ):
            diagnostics.append(
                _diagnostic("stages", "lifecycle requires at least one sealed stage")
            )
    for index, stage in enumerate(stages):
        if stage.get("verifier_set_id") not in verifier_ids:
            diagnostics.append(
                _diagnostic(
                    f"stages[{index}]", "stage references an unknown verifier set"
                )
            )

    if task is not None:
        expected = {
            "provisional_candidate_id": candidate_id,
            "snapshot_id": _record_id(snapshot),
            "task_lifecycle_id": _record_id(lifecycle),
            "verifier_set_ids": verifier_ids,
            "reference_solution_id": _record_id(reference),
            "provenance_id": _record_id(provenance),
            "calibration_id": _record_id(calibration),
            "governance_id": _record_id(governance),
            "promotion_id": _record_id(promotion),
        }
        for field, value in expected.items():
            if task.get(field) != value:
                diagnostics.append(
                    _diagnostic(
                        "task", f"task {field} does not match promotion package"
                    )
                )

    if (
        snapshot is not None
        and lifecycle is not None
        and lifecycle.get("repository_snapshot_id") != snapshot.get("id")
    ):
        diagnostics.append(
            _diagnostic(
                "lifecycle", "lifecycle snapshot does not match snapshot identity"
            )
        )
    if provenance is not None and provenance.get("source_snapshot_id") != _record_id(
        snapshot
    ):
        diagnostics.append(
            _diagnostic(
                "provenance", "provenance snapshot does not match snapshot identity"
            )
        )
    if reference is not None:
        if reference.get("snapshot_id") != _record_id(snapshot) or reference.get(
            "lifecycle_id"
        ) != _record_id(lifecycle):
            diagnostics.append(
                _diagnostic(
                    "reference_solution",
                    "reference solution does not match snapshot and lifecycle identities",
                )
            )
        if reference.get("verifier_set_ids") != verifier_ids:
            diagnostics.append(
                _diagnostic(
                    "reference_solution",
                    "reference solution verifier sets do not match",
                )
            )

    if calibration is not None:
        criteria = calibration.get("rejection_criteria")
        if not isinstance(criteria, Mapping) or set(criteria) != REJECTION_CATEGORIES:
            diagnostics.append(
                _diagnostic("calibration", "rejection criteria coverage is incomplete")
            )
        elif any(
            not isinstance(value, Mapping)
            or value.get("status") != "pass"
            or not value.get("evidence")
            for value in criteria.values()
        ):
            diagnostics.append(
                _diagnostic(
                    "calibration", "every rejection criterion must pass with evidence"
                )
            )
        mutations = calibration.get("mutation_results")
        if (
            not isinstance(mutations, Mapping)
            or set(mutations) != REQUIRED_MUTATIONS
            or any(value != "rejected" for value in mutations.values())
        ):
            diagnostics.append(
                _diagnostic(
                    "calibration", "required mutation resistance evidence is incomplete"
                )
            )

    if governance is not None:
        authors = governance.get("authors")
        reviewers = governance.get("reviewers")
        authors_set = set(authors) if isinstance(authors, list) else set()
        final_reviewers = (
            [
                reviewer
                for reviewer in reviewers or []
                if isinstance(reviewer, Mapping)
                and reviewer.get("role") == "final_acceptor"
                and reviewer.get("decision") == "accepted"
            ]
            if isinstance(reviewers, list)
            else []
        )
        if len(final_reviewers) != 1:
            diagnostics.append(
                _diagnostic(
                    "governance", "exactly one final accepting reviewer is required"
                )
            )
        else:
            reviewer = final_reviewers[0]
            if reviewer.get("id") in authors_set:
                diagnostics.append(
                    _diagnostic(
                        "governance",
                        "final acceptance must be independent of task authors",
                    )
                )
            if reviewer.get("reviewed_revision") != revision:
                diagnostics.append(
                    _diagnostic(
                        "governance", "reviewed revision is stale or mismatched"
                    )
                )
            if reviewer.get("conflict_declared") is not False:
                diagnostics.append(
                    _diagnostic(
                        "governance",
                        "final reviewer conflict declaration must be explicit and false",
                    )
                )

    if promotion is not None:
        if (
            promotion.get("candidate_id") != candidate_id
            or promotion.get("decision") != "accepted"
        ):
            diagnostics.append(
                _diagnostic(
                    "promotion", "promotion decision must accept the exact candidate"
                )
            )
        expected_gates = {
            "calibration": _record_id(calibration),
            "governance": _record_id(governance),
            "provenance": _record_id(provenance),
            "reference_solution": _record_id(reference),
            "task_lifecycle": _record_id(lifecycle),
            "verifier_sets": verifier_ids,
        }
        if promotion.get("gate_results") != expected_gates:
            diagnostics.append(
                _diagnostic(
                    "promotion",
                    "promotion gate identities are incomplete or inconsistent",
                )
            )

    return sorted(set(diagnostics))
