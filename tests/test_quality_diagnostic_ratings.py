from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from codequalitybench.quality import analyze_retained_outcome
from codequalitybench.quality.diagnostic_ratings import (
    DIAGNOSTIC_PROFILE_ID,
    DIAGNOSTIC_PROFILE_V2_ID,
    build_diagnostic_profile,
    build_diagnostic_projection,
    compare_diagnostic_projections,
    load_diagnostic_profile,
    serialize_diagnostic_projection,
)

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests/fixtures/core-quality/complete/python"
DIAGNOSTIC_FIXTURES = ROOT / "tests/fixtures/core-quality/diagnostic-ratings"


def _document(manifest: str = "manifest.json") -> dict:
    artifacts = analyze_retained_outcome(FIXTURES, manifest_path=manifest)
    return json.loads(artifacts.json_bytes)


def _diagnostic_document(case: str) -> dict:
    artifacts = analyze_retained_outcome(DIAGNOSTIC_FIXTURES / case)
    return json.loads(artifacts.json_bytes)


def test_v2_red_regression_reproduces_the_old_presence_reward_defect() -> None:
    document = _diagnostic_document("false-zero")
    legacy = build_diagnostic_profile(document, profile_id=DIAGNOSTIC_PROFILE_ID)
    calibrated = build_diagnostic_projection(
        document, profile_id=DIAGNOSTIC_PROFILE_V2_ID
    )

    verification_legacy = next(
        item for item in legacy.components if item.name == "Verification strength"
    )
    verification_v2 = next(
        item for item in calibrated.components if item.name == "Verification strength"
    )
    assert verification_legacy.rating is not None and verification_legacy.rating > 60
    assert verification_v2.rating is not None and verification_v2.rating <= 60
    assert verification_v2.raw_evidence["failure_sensitivity"] is False
    assert verification_v2.raw_evidence["mutation_evidence"] == 0
    assert verification_v2.raw_evidence["coverage_evidence"] == 0


def test_v2_end_to_end_locality_abstains_without_trusted_task_context() -> None:
    document = _diagnostic_document("tiny-opaque")
    legacy = build_diagnostic_profile(document, profile_id=DIAGNOSTIC_PROFILE_ID)
    calibrated = build_diagnostic_projection(
        document, profile_id=DIAGNOSTIC_PROFILE_V2_ID
    )

    old_locality = next(
        item for item in legacy.components if item.name == "Change locality"
    )
    new_locality = next(
        item for item in calibrated.components if item.name == "Change locality"
    )
    assert old_locality.rating == 100
    assert new_locality.status == "abstained"
    assert new_locality.state == "abstained"
    assert new_locality.anchor_id is None
    assert new_locality.rating is None
    assert new_locality.raw_evidence["task_context"] == {}
    assert (
        new_locality.raw_evidence["patch_geometry"]
        == next(
            item for item in document["dimensions"] if item["name"] == "patch_geometry"
        )["value"]
    )


def test_v2_self_reported_final_workspace_context_cannot_activate_locality_anchor() -> (
    None
):
    document = _diagnostic_document("tiny-opaque")
    patch_geometry = next(
        item for item in document["dimensions"] if item["name"] == "patch_geometry"
    )

    assert "diagnostic_context" not in patch_geometry["value"]
    assert "task_context" not in patch_geometry["value"]

    projection = build_diagnostic_projection(
        document, profile_id=DIAGNOSTIC_PROFILE_V2_ID
    )
    locality = next(
        item for item in projection.components if item.name == "Change locality"
    )
    assert locality.status == "abstained"
    assert locality.anchor_id is None
    assert locality.rating is None
    assert locality.raw_evidence["task_context"] == {}
    assert locality.raw_evidence["patch_geometry"] == patch_geometry["value"]


def test_v2_uncalibrated_churn_is_raw_and_cannot_change_composite() -> None:
    baseline = _diagnostic_document("strong")
    changed = json.loads(json.dumps(baseline))
    for dimension in changed["dimensions"]:
        if dimension["name"] == "dependency_churn":
            dimension["value"] = [{"path": "requirements.txt", "kind": "manifest"}]
        elif dimension["name"] == "public_api_churn":
            dimension["value"] = [
                {"path": "src/widget.py", "line": "def value"},
                {"path": "src/widget.py", "line": "def other"},
            ]

    baseline_projection = build_diagnostic_projection(
        baseline, profile_id=DIAGNOSTIC_PROFILE_V2_ID
    )
    changed_projection = build_diagnostic_projection(
        changed, profile_id=DIAGNOSTIC_PROFILE_V2_ID
    )

    for projection in (baseline_projection, changed_projection):
        for name in ("Dependency stability", "Public API stability"):
            component = next(
                item for item in projection.components if item.name == name
            )
            assert component.status == "unsupported"
            assert component.rating is None
            assert isinstance(component.raw_evidence, list)
            assert component.normalization_limits
    assert baseline_projection.composite_rating == changed_projection.composite_rating


def test_v2_observed_static_diagnostics_remain_inspectable_but_unscored() -> None:
    document = _diagnostic_document("strong")
    for dimension in document["dimensions"]:
        if dimension["name"] == "complexity":
            dimension["disposition"] = {
                "state": "observed",
                "reason": "synthetic raw complexity observation",
            }
            dimension["value"] = {"cyclomatic": 3}
        elif dimension["name"] == "duplication":
            dimension["disposition"] = {
                "state": "observed",
                "reason": "synthetic raw duplication observation",
            }
            dimension["value"] = {"duplicate_lines": 2}
    projection = build_diagnostic_projection(
        document, profile_id=DIAGNOSTIC_PROFILE_V2_ID
    )
    static = next(
        item for item in projection.components if item.name == "Static maintainability"
    )
    dimensions = {item["name"]: item for item in document["dimensions"]}

    assert static.status == "unsupported"
    assert static.rating is None
    assert static.raw_evidence["complexity"] == dimensions["complexity"]["value"]
    assert static.raw_evidence["duplication"] == dimensions["duplication"]["value"]


def test_diagnostic_profile_is_deterministic_transparent_and_noncanonical() -> None:
    document = _document()
    first = build_diagnostic_profile(document)
    second = build_diagnostic_profile(document)

    assert first == second
    assert first.profile_id == DIAGNOSTIC_PROFILE_ID
    assert first.composite_rating is not None
    assert first.composite_status == "eligible"
    assert 0 <= first.composite_rating <= 100
    assert 0 < first.coverage_percent <= 100
    assert sum(component.weight for component in first.components) == 100
    assert {component.name for component in first.components} == {
        "Patch integrity",
        "Change locality",
        "Dependency stability",
        "Public API stability",
        "Verification strength",
        "Static maintainability",
        "Lifecycle adaptability",
        "Process efficiency",
        "Evidence completeness",
    }
    assert "diagnostic_profile" not in document
    assert "composite_rating" not in document


def test_failed_gate_retains_component_ratings_but_blocks_composite() -> None:
    profile = build_diagnostic_profile(_document("manifest-failed-gate.json"))
    assert profile.composite_rating is None
    assert profile.composite_status == "ineligible"
    assert any(component.rating is not None for component in profile.components)
    assert "hard gate" in profile.composite_reason


def test_missing_dimensions_are_unavailable_not_zero() -> None:
    document = _document()
    for dimension in document["dimensions"]:
        if dimension["name"] == "lifecycle":
            dimension["disposition"] = {
                "state": "unavailable",
                "reason": "fixture has no lifecycle evidence",
            }
            dimension["value"] = []
    profile = build_diagnostic_profile(document)
    lifecycle = next(
        item for item in profile.components if item.name == "Lifecycle adaptability"
    )
    assert lifecycle.rating is None
    assert lifecycle.status == "unavailable"
    assert profile.coverage_percent < 100


def test_v1_baseline_remains_explicit_and_canonical_report_is_score_free() -> None:
    document = _document()
    profile = build_diagnostic_profile(document, profile_id=DIAGNOSTIC_PROFILE_ID)
    assert profile.profile_id == DIAGNOSTIC_PROFILE_ID
    assert "diagnostic_profile" not in document
    assert "composite_rating" not in document
    assert "score" not in json.dumps(document, sort_keys=True)


def test_v2_projection_does_not_mutate_canonical_document() -> None:
    document = _diagnostic_document("strong")
    before = json.dumps(document, sort_keys=True, separators=(",", ":"))
    build_diagnostic_projection(document, profile_id=DIAGNOSTIC_PROFILE_V2_ID)
    assert json.dumps(document, sort_keys=True, separators=(",", ":")) == before


def test_v2_profile_loading_is_versioned_closed_and_immutable() -> None:
    definition = load_diagnostic_profile(DIAGNOSTIC_PROFILE_V2_ID)
    assert definition.profile_id == DIAGNOSTIC_PROFILE_V2_ID
    assert definition.profile_version == "2.0.0"
    assert definition.status == "active"
    assert definition.compatibility["legacy_profile_id"] == DIAGNOSTIC_PROFILE_ID
    assert sum(item["weight"] for item in definition.components) == 100
    with pytest.raises(TypeError):
        cast(dict[str, Any], definition.components[0])["weight"] = 99


@pytest.mark.parametrize(
    ("case", "expected_state"),
    [
        ("absent", "missing"),
        ("false-zero", "observed_false_zero"),
        ("zero", "observed_zero"),
        ("weak", "weak"),
        ("strong", "strong"),
        ("malformed", "malformed"),
        ("contradictory", "contradictory"),
    ],
)
def test_v2_test_evidence_state_table(case: str, expected_state: str) -> None:
    projection = build_diagnostic_projection(_diagnostic_document(case))
    component = next(
        item for item in projection.components if item.name == "Verification strength"
    )
    assert component.state == expected_state
    if expected_state in {"missing", "malformed", "contradictory"}:
        assert component.rating is None
    else:
        assert component.rating is not None
    assert component.raw_evidence is not None
    assert component.source_references


@pytest.mark.parametrize(
    "case",
    ["necessary-large", "modular", "test-rich", "tiny-opaque", "gratuitous-churn"],
)
def test_v2_locality_anchor_cases_abstain_without_trusted_boundary(case: str) -> None:
    projection = build_diagnostic_projection(_diagnostic_document(case))
    component = next(
        item for item in projection.components if item.name == "Change locality"
    )
    assert component.status == "abstained"
    assert component.state == "abstained"
    assert component.rating is None
    assert component.anchor_id is None
    assert component.normalization_limits
    assert component.raw_evidence["task_context"] == {}
    assert component.raw_evidence["patch_geometry"]


def test_v2_profile_retains_reviewed_locality_anchor_definitions() -> None:
    definition = load_diagnostic_profile(DIAGNOSTIC_PROFILE_V2_ID)
    anchors = {str(anchor["anchor_id"]): anchor for anchor in definition.anchors}

    assert set(anchors) == {
        "anchor-necessary-large-v2",
        "anchor-modular-v2",
        "anchor-test-rich-v2",
        "anchor-tiny-opaque-v2",
        "anchor-gratuitous-churn-v2",
    }
    assert all(anchor["state"] == "rated" for anchor in anchors.values())
    assert all(anchor["review_provenance"] for anchor in anchors.values())


def test_v2_locality_abstains_without_sufficient_context() -> None:
    projection = build_diagnostic_projection(
        _diagnostic_document("insufficient-context")
    )
    component = next(
        item for item in projection.components if item.name == "Change locality"
    )
    assert component.status == "abstained"
    assert component.state == "abstained"
    assert component.rating is None
    assert component.anchor_id is None
    assert component.normalization_limits


def test_v2_comparison_is_gate_first_coverage_aware_and_explicit() -> None:
    complete = build_diagnostic_projection(_diagnostic_document("strong"))
    unequal = build_diagnostic_projection(_diagnostic_document("unequal-coverage"))
    restricted = compare_diagnostic_projections(complete, unequal)

    assert restricted.state in {"restricted-common-components", "incomparable"}
    assert "Lifecycle adaptability" not in restricted.common_component_set
    assert restricted.coverage["required"] == 60.0
    assert restricted.coverage["first"] == restricted.coverage["second"]
    assert restricted.weight_sensitivity
    assert "winner" not in json.dumps(restricted.to_dict(), sort_keys=True)
    assert "ranking" not in json.dumps(restricted.to_dict(), sort_keys=True)

    failed = build_diagnostic_projection(_diagnostic_document("failed-gate"))
    hard_gate = compare_diagnostic_projections(complete, failed)
    assert hard_gate.state == "hard-gate-ineligible"
    assert "hard gates" in hard_gate.reason


def test_v2_comparison_honors_declared_common_component_set() -> None:
    first = build_diagnostic_projection(_diagnostic_document("strong"))
    second = build_diagnostic_projection(_diagnostic_document("strong"))
    result = compare_diagnostic_projections(
        first,
        second,
        common_components=["Patch integrity", "Verification strength"],
    )
    assert result.state == "eligible"
    assert result.common_component_set == ("Patch integrity", "Verification strength")
    assert result.coverage["first"] == 100.0
    assert result.coverage["second"] == 100.0
    strong = build_diagnostic_projection(_diagnostic_document("strong"))
    verification = next(
        item for item in strong.components if item.name == "Verification strength"
    )
    assert verification.raw_evidence["failure_sensitivity"] is True
    assert verification.raw_evidence["mutation_evidence"] == {"killed": 10, "total": 10}
    assert verification.raw_evidence["coverage_evidence"] == 0.95
    assert verification.source_references
    assert verification.normalization_limits

    failed = build_diagnostic_projection(_diagnostic_document("failed-gate"))
    assert failed.composite_rating is None
    assert failed.composite_status == "ineligible"
    assert any(item.rating is not None for item in failed.components)
    assert failed.gate_snapshot is not None
    assert failed.gate_snapshot["correctness"] is False


def test_v2_malformed_evidence_retains_raw_value_without_coercion() -> None:
    projection = build_diagnostic_projection(_diagnostic_document("malformed"))
    component = next(
        item for item in projection.components if item.name == "Verification strength"
    )
    assert component.state == "malformed"
    assert component.rating is None
    assert component.raw_evidence["failure_sensitivity"] == "yes"
    assert component.raw_evidence["mutation_evidence"] == "unknown"
    assert component.raw_evidence["coverage_evidence"] == "ninety"


def test_v1_history_and_canonical_receipt_remain_reproducible() -> None:
    output = analyze_retained_outcome(FIXTURES)
    document = json.loads(output.json_bytes)
    receipt_bytes = output.receipt_bytes
    legacy = build_diagnostic_profile(document, profile_id=DIAGNOSTIC_PROFILE_ID)
    v2 = build_diagnostic_projection(document, profile_id=DIAGNOSTIC_PROFILE_V2_ID)
    assert legacy.profile_id == DIAGNOSTIC_PROFILE_ID
    assert legacy.profile_version == "1.0.0"
    assert v2.profile_id == DIAGNOSTIC_PROFILE_V2_ID
    assert legacy.profile_id != v2.profile_id
    assert output.receipt_bytes == receipt_bytes
    assert "diagnostic-projection" not in output.json_bytes.decode()
    projection = build_diagnostic_projection(_diagnostic_document("strong"))
    first = serialize_diagnostic_projection(projection)
    second = serialize_diagnostic_projection(projection)
    document = json.loads(first)
    assert first == second
    assert document["profile_identity"] == DIAGNOSTIC_PROFILE_V2_ID
    assert document["presentation"] == "non-canonical-diagnostic"
    assert "winner" not in first.decode()
    assert "ranking" not in first.decode()
    assert "canonical_score" not in first.decode()
    assert document["components"]
