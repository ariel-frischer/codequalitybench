from __future__ import annotations

import json
from pathlib import Path

import pytest

from codequalitybench.identity import verify_identity
from codequalitybench.observability.models import ProfileLevel
from codequalitybench.observability.profiles import (
    PROFILE_DIAGNOSTIC_UNKNOWN_REQUIRED,
    PROFILE_DIAGNOSTIC_UNSUPPORTED_VERSION,
    compare_profiles,
    evaluate_profile,
    load_builtin_profiles,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"
PROFILE_DIR = ROOT / "schemas" / "observability-profiles"


def _available(level: ProfileLevel) -> frozenset[str]:
    profiles = load_builtin_profiles(PROFILE_DIR)
    return frozenset(profiles[level].required_evidence_classes)


def test_builtin_profile_manifests_are_canonical_monotonic_and_non_authorizing() -> (
    None
):
    profiles = load_builtin_profiles(PROFILE_DIR)

    assert tuple(profiles) == (
        ProfileLevel.SMOKE,
        ProfileLevel.CORE,
        ProfileLevel.FULL,
    )
    smoke_required = frozenset(profiles[ProfileLevel.SMOKE].required_evidence_classes)
    core_required = frozenset(profiles[ProfileLevel.CORE].required_evidence_classes)
    full_required = frozenset(profiles[ProfileLevel.FULL].required_evidence_classes)
    assert smoke_required < core_required
    assert core_required < full_required

    for level, profile in profiles.items():
        document = json.loads((PROFILE_DIR / f"{level.value}.json").read_text())
        validate_schema_instance(SCHEMAS, "observability-profile.schema.json", document)
        assert verify_identity(document, expected_kind="observability-profile")
        assert profile.grants_execution_authority is False
        assert "diagnostic_llm_judgment_receipts" in profile.optional_evidence_classes
        assert "diagnostic_llm_judgment_receipts" not in (
            profile.required_evidence_classes
        )


def test_profile_schema_rejects_authority_and_false_level_semantics() -> None:
    full = json.loads((PROFILE_DIR / "full.json").read_text())

    authority_claim = dict(full, grants_execution_authority=True)
    with pytest.raises(SchemaContractError, match="False was expected"):
        validate_schema_instance(
            SCHEMAS, "observability-profile.schema.json", authority_claim
        )

    false_level = dict(full, level="smoke")
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS, "observability-profile.schema.json", false_level
        )


def test_complete_and_incomplete_claims_report_exact_missing_classes() -> None:
    core_classes = _available(ProfileLevel.CORE)
    complete = evaluate_profile(
        ProfileLevel.CORE,
        available_evidence_classes=core_classes,
        profile_dir=PROFILE_DIR,
    )
    assert complete.satisfied is True
    assert complete.highest_satisfied_level is ProfileLevel.CORE
    assert complete.missing_required_classes == ()
    assert complete.grants_execution_authority is False

    missing = {"aggregate_report", "stage_survival"}
    incomplete = evaluate_profile(
        ProfileLevel.CORE,
        available_evidence_classes=core_classes - missing,
        profile_dir=PROFILE_DIR,
    )
    assert incomplete.satisfied is False
    assert incomplete.highest_satisfied_level is ProfileLevel.SMOKE
    assert incomplete.missing_required_classes == tuple(sorted(missing))
    assert incomplete.diagnostic_code == "FFB-OBS-PROFILE-INCOMPLETE"


def test_false_upgrade_and_lower_profile_omissions_fail_closed() -> None:
    smoke_classes = _available(ProfileLevel.SMOKE)
    false_upgrade = evaluate_profile(
        ProfileLevel.CORE,
        available_evidence_classes=smoke_classes,
        profile_dir=PROFILE_DIR,
    )
    assert false_upgrade.satisfied is False
    assert false_upgrade.highest_satisfied_level is ProfileLevel.SMOKE
    assert set(false_upgrade.missing_required_classes) == (
        _available(ProfileLevel.CORE) - smoke_classes
    )

    below_smoke = evaluate_profile(
        ProfileLevel.SMOKE,
        available_evidence_classes=smoke_classes - {"hard_gate_disposition"},
        profile_dir=PROFILE_DIR,
    )
    assert below_smoke.satisfied is False
    assert below_smoke.highest_satisfied_level is None
    assert below_smoke.missing_required_classes == ("hard_gate_disposition",)


def test_full_profile_allows_absent_optional_llm_diagnostics() -> None:
    result = evaluate_profile(
        ProfileLevel.FULL,
        available_evidence_classes=_available(ProfileLevel.FULL),
        profile_dir=PROFILE_DIR,
    )
    assert result.satisfied is True
    assert result.highest_satisfied_level is ProfileLevel.FULL
    assert "diagnostic_llm_judgment_receipts" in result.absent_optional_classes


def test_same_and_mixed_profile_comparisons_use_only_common_support() -> None:
    same = compare_profiles(
        ProfileLevel.CORE,
        ProfileLevel.CORE,
        profile_dir=PROFILE_DIR,
    )
    assert same.compatible is True
    assert same.comparison_level is ProfileLevel.CORE
    assert same.common_supported_classes == _available(ProfileLevel.CORE)
    assert same.warnings == ()

    mixed = compare_profiles(
        ProfileLevel.FULL,
        ProfileLevel.SMOKE,
        profile_dir=PROFILE_DIR,
    )
    assert mixed.compatible is True
    assert mixed.comparison_level is ProfileLevel.SMOKE
    assert mixed.common_supported_classes == _available(ProfileLevel.SMOKE)
    assert mixed.omitted_by_degradation == tuple(
        sorted(_available(ProfileLevel.FULL) - _available(ProfileLevel.SMOKE))
    )


def test_unknown_versions_and_required_semantics_are_rejected() -> None:
    unsupported = evaluate_profile(
        ProfileLevel.SMOKE,
        profile_version="2.0.0",
        available_evidence_classes=_available(ProfileLevel.SMOKE),
        profile_dir=PROFILE_DIR,
    )
    assert unsupported.satisfied is False
    assert unsupported.diagnostic_code == PROFILE_DIAGNOSTIC_UNSUPPORTED_VERSION
    assert unsupported.highest_satisfied_level is None

    incompatible = compare_profiles(
        ProfileLevel.CORE,
        ProfileLevel.FULL,
        unknown_required_semantics={"future_required_review_authority"},
        profile_dir=PROFILE_DIR,
    )
    assert incompatible.compatible is False
    assert incompatible.diagnostic_code == PROFILE_DIAGNOSTIC_UNKNOWN_REQUIRED
    assert incompatible.common_supported_classes == frozenset()


def test_unknown_optional_diagnostics_are_explicitly_unconsumed() -> None:
    compatibility = compare_profiles(
        ProfileLevel.CORE,
        ProfileLevel.FULL,
        unknown_optional_diagnostics={"future_optional_diagnostic"},
        profile_dir=PROFILE_DIR,
    )
    assert compatibility.compatible is True
    assert compatibility.comparison_level is ProfileLevel.CORE
    assert compatibility.unconsumed_optional_diagnostics == (
        "future_optional_diagnostic",
    )
