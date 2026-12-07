"""Normalization of trusted retained checks and lifecycle evidence."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any

from codequalitybench.identity import canonical_bytes, make_identity
from codequalitybench.quality.patches import parse_patch
from codequalitybench.validation.stage_delivery import (
    TransitionContext,
    observed_sequence_stages,
)


@dataclass(frozen=True, slots=True)
class NativeCheck:
    name: str
    status: str
    provenance: str
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TestStrength:
    test_changed_lines: int
    exercised_checks: tuple[str, ...]
    failure_sensitivity: bool | None
    mutation_evidence: Any = None
    coverage_evidence: Any = None
    blind_spots: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class LifecycleStage:
    id: str
    new_change_success: bool | None
    prior_behavior_preserved: bool | None
    cumulative_survival: bool | None
    safety: bool | None
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CheckAnalysis:
    native_checks: tuple[NativeCheck, ...]
    test_strength: TestStrength
    lifecycle: tuple[LifecycleStage, ...]
    limitations: tuple[str, ...]


def _reduce_observed_stages(stages):
    survival = True
    result = []
    for source in stages:
        stage = dict(source)
        stage["cumulative_survival"] = None
        stage["scoring_eligible"] = False
        if stage["disposition"] == "observed":
            prior = (
                True
                if stage["prior_applicability"] == "not_applicable"
                else stage["prior_behavior_preserved"]
            )
            gates = (
                survival,
                stage["new_change_success"],
                prior,
                stage["safety"],
                stage["verification_passed"],
                True if stage["checks_classified"] is True else None,
            )
            if any(gate is False for gate in gates):
                stage.update(disposition="failed", cumulative_survival=False)
            elif all(gate is True for gate in gates):
                stage.update(
                    disposition="passed",
                    cumulative_survival=True,
                    scoring_eligible=True,
                )
            else:
                stage.update(
                    disposition="missing_evidence",
                    missing_reason="required gate observation missing",
                )
            survival = stage["cumulative_survival"]
        elif stage["disposition"] != "not_applicable":
            survival = False if survival is False else None
        effort = stage.get("effort")
        if effort is not None:
            geometry = parse_patch(
                (
                    b""
                    if stage.get("tree_evidence") is not None
                    else b"diff --git a/source b/source\n"
                )
                + effort["raw_patch"].encode()
            )
            stage["effort"] = {
                **effort,
                "added_lines": geometry.additions,
                "removed_lines": geometry.deletions,
                "missing_reason": "model and human effort were not observed",
            }
        result.append(stage)
    return result


def make_sequential_receipt(
    context: TransitionContext, *, mode: str = "sequential_observed"
) -> dict[str, Any]:
    """Build evidence only from independently supplied, immutable observations."""
    stages = _reduce_observed_stages(observed_sequence_stages(context, mode=mode))
    if context.authoring_inputs is None:
        raise ValueError("complete current authoring evidence required")
    authoring = json.loads(context.authoring_inputs)
    whole_tree = context.artifact_scope == "whole_tree_v1"
    receipt = {
        "schema_version": "2.0.0" if whole_tree else "1.0.0",
        "mode": mode,
        "task_lifecycle_id": context.lifecycle_id,
        "authoring_evidence_refs": sorted(
            item["id"] for item in authoring["receipts"].values()
        ),
        "events": json.loads(context.observed_history)
        if mode == "sequential_observed"
        else [],
        "stages": stages,
    }
    if whole_tree:
        receipt["artifact_scope"] = "whole_tree_v1"
        receipt["whole_tree_inputs"] = [
            hashlib.sha256(canonical_bytes(asdict(value.evidence))).hexdigest()
            for value in context.whole_tree_inputs
        ]
    receipt["id"] = make_identity("sequential-maintenance-receipt", receipt)
    return receipt


def normalize_sequential_evidence(
    lifecycle: dict[str, Any] | None,
    *,
    trusted: TransitionContext | None = None,
) -> tuple[dict[str, Any], ...]:
    """Shared receipt/JSON/HTML reduction. Receipt-owned trust is never accepted."""
    if not isinstance(lifecycle, dict) or lifecycle.get("mode") not in {
        "sequential_observed",
        "one_shot_final_artifact",
    }:
        if trusted is not None:
            return normalize_sequential_evidence(
                {
                    "mode": "sequential_observed",
                    "stages": [
                        {
                            "stage_id": identifier,
                            "sequence": ordinal + 1,
                            "disposition": "missing_evidence",
                        }
                        for ordinal, identifier in enumerate(trusted.stage_ids)
                    ],
                }
            )
        return ()
    if trusted is not None:
        try:
            expected = make_sequential_receipt(trusted, mode=lifecycle["mode"])
            if (
                set(lifecycle) != set(expected)
                or lifecycle.get("schema_version") != expected["schema_version"]
                or lifecycle.get("id") != expected["id"]
                or canonical_bytes(lifecycle) != canonical_bytes(expected)
            ):
                raise ValueError(
                    "receipt does not correspond to independently observed sequence"
                )
            return tuple(expected["stages"])
        except (ValueError, TypeError, KeyError, AttributeError):
            # Display declared identities even when an input envelope is truncated.
            lifecycle = {
                "mode": lifecycle["mode"],
                "stages": [
                    {
                        "stage_id": identifier,
                        "sequence": ordinal + 1,
                        "disposition": "missing_evidence",
                    }
                    for ordinal, identifier in enumerate(trusted.stage_ids)
                ],
            }
    stages = lifecycle.get("stages")
    if not isinstance(stages, list) or any(
        not isinstance(stage, dict)
        or type(stage.get("sequence")) is not int
        or stage["sequence"] < 1
        or not isinstance(stage.get("stage_id"), str)
        for stage in stages
    ):
        return ()
    result = []
    survival = True
    for stage in sorted(stages, key=lambda item: item["sequence"]):
        new, prior, safety, verification = (
            False if stage.get(key) is False else None
            for key in (
                "new_change_success",
                "prior_behavior_preserved",
                "safety",
                "verification_passed",
            )
        )
        disposition = stage.get("disposition")
        if lifecycle["mode"] == "one_shot_final_artifact":
            new = prior = safety = verification = None
            disposition = "not_applicable"
        cumulative = (
            False
            if survival is False
            or any(gate is False for gate in (new, prior, safety, verification))
            else None
        )
        if disposition in {"unreached", "not_applicable"}:
            cumulative = None
        elif cumulative is False:
            disposition = "failed"
        else:
            disposition = "missing_evidence"
        if cumulative is False:
            survival = False
        result.append(
            {
                **{
                    key: value
                    for key, value in stage.items()
                    if key
                    in {
                        "stage_id",
                        "sequence",
                        "baseline_id",
                        "artifact_id",
                        "checkpoint_id",
                        "disclosure_id",
                        "evidence_refs",
                        "prior_applicability",
                    }
                },
                "disposition": disposition,
                "new_change_success": new,
                "prior_behavior_preserved": prior,
                "safety": safety,
                "verification_passed": verification,
                "cumulative_survival": cumulative,
                "scoring_eligible": False,
                "effort": None,
                "missing_reason": "independent sequential provenance is not established",
            }
        )
    return tuple(result)


def analyze_checks(
    verifier: dict[str, Any] | None,
    lifecycle: dict[str, Any] | None,
    *,
    test_changed_lines: int,
    sequential_context: TransitionContext | None = None,
) -> CheckAnalysis:
    limitations: list[str] = []
    checks: list[NativeCheck] = []
    if isinstance(verifier, dict) and isinstance(verifier.get("checks"), list):
        for item in verifier["checks"]:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            status = str(item.get("status", "invalid"))
            if status not in {
                "pass",
                "fail",
                "skipped",
                "unavailable",
                "invalid",
                "not_applicable",
            }:
                status = "invalid"
            checks.append(
                NativeCheck(
                    item["name"],
                    status,
                    str(item.get("command", "retained verifier evidence")),
                )
            )
    else:
        limitations.append("native check evidence unavailable")
    checks.sort(key=lambda item: item.name)
    exercised = tuple(item.name for item in checks if item.status in {"pass", "fail"})
    sensitivity = (
        verifier.get("failure_sensitivity") if isinstance(verifier, dict) else None
    )
    blind_spots: list[str] = []
    if sensitivity is None:
        blind_spots.append("failure-sensitivity evidence unavailable")
    elif not isinstance(sensitivity, bool):
        blind_spots.append("failure-sensitivity evidence malformed")
    if not isinstance(verifier, dict) or "mutation" not in verifier:
        blind_spots.append("mutation evidence unavailable")
    if not isinstance(verifier, dict) or "coverage" not in verifier:
        blind_spots.append("coverage evidence unavailable")
    strength = TestStrength(
        test_changed_lines,
        exercised,
        sensitivity,
        verifier.get("mutation") if isinstance(verifier, dict) else None,
        verifier.get("coverage") if isinstance(verifier, dict) else None,
        tuple(sorted(blind_spots)),
    )
    stages: list[LifecycleStage] = []
    sequential = normalize_sequential_evidence(lifecycle, trusted=sequential_context)
    if (
        not sequential
        and isinstance(lifecycle, dict)
        and any(
            key in lifecycle for key in ("mode", "events", "authoring_evidence_refs")
        )
    ):
        return CheckAnalysis(
            tuple(checks), strength, (), ("invalid sequential evidence envelope",)
        )
    if sequential:
        for item in sequential:
            stages.append(
                LifecycleStage(
                    str(item.get("stage_id")),
                    item.get("new_change_success"),
                    item.get("prior_behavior_preserved"),
                    item.get("cumulative_survival"),
                    item.get("safety"),
                    (item["missing_reason"],) if item.get("missing_reason") else (),
                )
            )
        return CheckAnalysis(
            tuple(checks), strength, tuple(stages), tuple(sorted(limitations))
        )
    cumulative = True
    if isinstance(lifecycle, dict) and isinstance(lifecycle.get("stages"), list):
        for item in lifecycle["stages"]:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                continue
            correctness = (
                item.get("correctness")
                if isinstance(item.get("correctness"), bool)
                else None
            )
            safety = (
                item.get("safety") if isinstance(item.get("safety"), bool) else None
            )
            previous = item.get("prior_behavior_preserved")
            if not isinstance(previous, bool):
                previous = correctness
            stage_ok = correctness is True and safety is True and previous is True
            cumulative = cumulative and stage_ok
            stages.append(
                LifecycleStage(item["id"], correctness, previous, cumulative, safety)
            )
    else:
        limitations.append("lifecycle evidence unavailable")
    return CheckAnalysis(
        tuple(checks), strength, tuple(stages), tuple(sorted(limitations))
    )
