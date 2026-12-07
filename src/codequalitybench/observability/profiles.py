"""Deterministic Smoke, Core, and Full observability profile handling.

Profiles describe evidence completeness only. They are local, versioned data
contracts and never authorize a benchmark workload or any other side effect.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codequalitybench.identity import verify_identity
from codequalitybench.observability.models import ObservabilityProfile, ProfileLevel
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

PROFILE_SCHEMA_NAME = "observability-profile.schema.json"
PROFILE_SCHEMA_VERSION = "1.0.0"
PROFILE_DIAGNOSTIC_INCOMPLETE = "FFB-OBS-PROFILE-INCOMPLETE"
PROFILE_DIAGNOSTIC_UNSUPPORTED_VERSION = "FFB-OBS-PROFILE-UNSUPPORTED-VERSION"
PROFILE_DIAGNOSTIC_UNKNOWN_REQUIRED = "FFB-OBS-PROFILE-UNKNOWN-REQUIRED"
PROFILE_DIAGNOSTIC_INVALID = "FFB-OBS-PROFILE-INVALID"

_PROFILE_ORDER: tuple[ProfileLevel, ...] = (
    ProfileLevel.SMOKE,
    ProfileLevel.CORE,
    ProfileLevel.FULL,
)
_PROFILE_FILENAMES = {level: f"{level.value}.json" for level in _PROFILE_ORDER}


class ProfileContractError(ValueError):
    """Raised when a local profile manifest is malformed or inconsistent."""


@dataclass(frozen=True, slots=True)
class ProfileEvaluation:
    """The fail-closed result of checking evidence against one profile claim."""

    requested_level: ProfileLevel
    profile_version: str
    satisfied: bool
    highest_satisfied_level: ProfileLevel | None
    missing_required_classes: tuple[str, ...]
    absent_optional_classes: tuple[str, ...]
    diagnostic_code: str | None = None
    grants_execution_authority: bool = False

    @property
    def missing_classes(self) -> tuple[str, ...]:
        """Backward-friendly shorthand for the exact missing required classes."""

        return self.missing_required_classes


@dataclass(frozen=True, slots=True)
class ProfileCompatibility:
    """Compatibility of two profile claims without inferring absent evidence."""

    compatible: bool
    comparison_level: ProfileLevel | None
    common_supported_classes: frozenset[str]
    omitted_by_degradation: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    unconsumed_optional_diagnostics: tuple[str, ...] = ()
    diagnostic_code: str | None = None

    @property
    def highest_common_satisfied_level(self) -> ProfileLevel | None:
        """Expose the comparison level under the terminology used in the plan."""

        return self.comparison_level

    @property
    def degraded(self) -> bool:
        return bool(self.omitted_by_degradation)


# Explicit aliases make the result names convenient to discover without
# introducing a second mutable representation.
ProfileEvaluationResult = ProfileEvaluation
ProfileCompatibilityResult = ProfileCompatibility


def _default_profile_dir() -> Path:
    # profiles.py lives at src/codequalitybench/observability. The repository
    # root is four parents above this file in an editable checkout.
    return Path(__file__).resolve().parents[3] / "schemas" / "observability-profiles"


def _default_schema_root() -> Path:
    return Path(__file__).resolve().parents[3] / "schemas"


def _level(value: ProfileLevel | str) -> ProfileLevel:
    try:
        return ProfileLevel(value)
    except ValueError as exc:
        raise ProfileContractError(
            f"unknown observability profile level: {value}"
        ) from exc


def _manifest_classes(value: object, field_name: str) -> frozenset[str]:
    if not isinstance(value, list):
        raise ProfileContractError(f"{field_name} must be an array of strings")
    result: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item:
            raise ProfileContractError(
                f"{field_name} must contain only non-empty strings"
            )
        result.add(item)
    return frozenset(result)


def _read_manifest(
    path: Path, schema_root: Path
) -> tuple[dict[str, Any], ObservabilityProfile]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProfileContractError(f"cannot read profile {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise ProfileContractError(f"profile {path.name} must be a JSON object")

    try:
        validate_schema_instance(schema_root, PROFILE_SCHEMA_NAME, document)
    except SchemaContractError as exc:
        raise ProfileContractError(str(exc)) from exc
    if not verify_identity(document, expected_kind="observability-profile"):
        raise ProfileContractError(
            f"{path.name}: immutable profile identity is invalid"
        )

    try:
        level = _level(document["level"])
        version = document["profile_version"]
        profile = ObservabilityProfile(
            level=level,
            version=version,
            required_evidence_classes=_manifest_classes(
                document["required_evidence_classes"], "required_evidence_classes"
            ),
            allowed_omissions=_manifest_classes(
                document["allowed_omissions"], "allowed_omissions"
            ),
            profile_id=document["profile_id"],
            profile_version=version,
            completeness_only=document["completeness_only"],
            grants_execution_authority=document["grants_execution_authority"],
            optional_evidence_classes=_manifest_classes(
                document["optional_evidence_classes"], "optional_evidence_classes"
            ),
            required_controls=_manifest_classes(
                document["required_controls"], "required_controls"
            ),
            report_requirements=document["report_requirements"],
            compatibility_and_degradation=document["compatibility_and_degradation"],
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ProfileContractError(
            f"{path.name}: invalid typed profile: {exc}"
        ) from exc
    return document, profile


def _validate_profile_set(
    profiles: Mapping[ProfileLevel, ObservabilityProfile],
) -> None:
    if tuple(profiles) != _PROFILE_ORDER:
        raise ProfileContractError(
            "built-in profiles must contain Smoke, Core, and Full"
        )
    previous: frozenset[str] = frozenset()
    for level in _PROFILE_ORDER:
        profile = profiles[level]
        required = frozenset(profile.required_evidence_classes)
        if not previous < required:
            raise ProfileContractError(
                f"{level.value}: required evidence must grow monotonically"
            )
        if required.intersection(profile.allowed_omissions):
            raise ProfileContractError(
                f"{level.value}: required evidence cannot be listed as an omission"
            )
        if set(profile.optional_evidence_classes).intersection(required):
            raise ProfileContractError(
                f"{level.value}: optional evidence cannot also be required"
            )
        previous = required


def load_builtin_profiles(
    profile_dir: Path | str | None = None,
) -> dict[ProfileLevel, ObservabilityProfile]:
    """Load and validate the canonical local Smoke/Core/Full manifests."""

    root = Path(profile_dir) if profile_dir is not None else _default_profile_dir()
    schema_root = _default_schema_root()
    profiles: dict[ProfileLevel, ObservabilityProfile] = {}
    for level in _PROFILE_ORDER:
        path = root / _PROFILE_FILENAMES[level]
        if not path.is_file():
            raise ProfileContractError(f"missing built-in profile manifest: {path}")
        document, profile = _read_manifest(path, schema_root)
        if profile.level is not level:
            raise ProfileContractError(
                f"{path.name}: manifest level does not match its expected filename"
            )
        profiles[level] = profile
        # Check the immutable representation after typed normalization as well.
        if profile.profile_id != document["profile_id"]:
            raise ProfileContractError(
                f"{path.name}: profile identity metadata changed"
            )
    _validate_profile_set(profiles)
    return profiles


def _normalise_classes(classes: Collection[str]) -> frozenset[str]:
    if any(not isinstance(item, str) or not item for item in classes):
        raise ProfileContractError("evidence classes must be non-empty strings")
    return frozenset(classes)


def _unsupported_evaluation(level: ProfileLevel, version: str) -> ProfileEvaluation:
    return ProfileEvaluation(
        requested_level=level,
        profile_version=version,
        satisfied=False,
        highest_satisfied_level=None,
        missing_required_classes=(),
        absent_optional_classes=(),
        diagnostic_code=PROFILE_DIAGNOSTIC_UNSUPPORTED_VERSION,
    )


def evaluate_profile(
    requested_level: ProfileLevel | str,
    *,
    available_evidence_classes: Collection[str],
    profile_version: str = PROFILE_SCHEMA_VERSION,
    profile_dir: Path | str | None = None,
    unknown_required_semantics: Collection[str] = (),
) -> ProfileEvaluation:
    """Evaluate one declared profile against trusted local evidence classes.

    Only declared evidence classes are consumed. Unknown required semantics and
    unsupported versions fail closed before any completeness claim is returned.
    """

    level = _level(requested_level)
    available = _normalise_classes(available_evidence_classes)
    unknown_required = _normalise_classes(unknown_required_semantics)
    if profile_version != PROFILE_SCHEMA_VERSION:
        return _unsupported_evaluation(level, profile_version)
    profiles = load_builtin_profiles(profile_dir)
    profile = profiles[level]
    if unknown_required:
        return ProfileEvaluation(
            requested_level=level,
            profile_version=profile_version,
            satisfied=False,
            highest_satisfied_level=None,
            missing_required_classes=tuple(sorted(unknown_required)),
            absent_optional_classes=tuple(
                sorted(set(profile.optional_evidence_classes) - available)
            ),
            diagnostic_code=PROFILE_DIAGNOSTIC_UNKNOWN_REQUIRED,
        )

    missing = frozenset(profile.required_evidence_classes) - available
    highest: ProfileLevel | None = None
    for candidate in _PROFILE_ORDER:
        if frozenset(profiles[candidate].required_evidence_classes) <= available:
            highest = candidate
    return ProfileEvaluation(
        requested_level=level,
        profile_version=profile_version,
        satisfied=not missing,
        highest_satisfied_level=highest,
        missing_required_classes=tuple(sorted(missing)),
        absent_optional_classes=tuple(
            sorted(set(profile.optional_evidence_classes) - available)
        ),
        diagnostic_code=None if not missing else PROFILE_DIAGNOSTIC_INCOMPLETE,
    )


def _unsupported_compatibility() -> ProfileCompatibility:
    return ProfileCompatibility(
        compatible=False,
        comparison_level=None,
        common_supported_classes=frozenset(),
        diagnostic_code=PROFILE_DIAGNOSTIC_UNSUPPORTED_VERSION,
    )


def compare_profiles(
    left_level: ProfileLevel | str,
    right_level: ProfileLevel | str,
    *,
    profile_dir: Path | str | None = None,
    left_version: str = PROFILE_SCHEMA_VERSION,
    right_version: str = PROFILE_SCHEMA_VERSION,
    unknown_required_semantics: Collection[str] = (),
    unknown_optional_diagnostics: Collection[str] = (),
) -> ProfileCompatibility:
    """Compare profiles using their highest common declared evidence level."""

    left = _level(left_level)
    right = _level(right_level)
    if (
        left_version != PROFILE_SCHEMA_VERSION
        or right_version != PROFILE_SCHEMA_VERSION
    ):
        return _unsupported_compatibility()
    unknown_required = _normalise_classes(unknown_required_semantics)
    if unknown_required:
        return ProfileCompatibility(
            compatible=False,
            comparison_level=None,
            common_supported_classes=frozenset(),
            diagnostic_code=PROFILE_DIAGNOSTIC_UNKNOWN_REQUIRED,
        )

    profiles = load_builtin_profiles(profile_dir)
    left_classes = frozenset(profiles[left].required_evidence_classes)
    right_classes = frozenset(profiles[right].required_evidence_classes)
    common = left_classes & right_classes
    comparison_level = next(
        (
            candidate
            for candidate in reversed(_PROFILE_ORDER)
            if frozenset(profiles[candidate].required_evidence_classes) <= common
        ),
        None,
    )
    if comparison_level is None:
        return ProfileCompatibility(
            compatible=False,
            comparison_level=None,
            common_supported_classes=frozenset(),
            diagnostic_code=PROFILE_DIAGNOSTIC_INVALID,
        )

    omitted = tuple(sorted((left_classes | right_classes) - common))
    warnings: list[str] = []
    if left is not right:
        warnings.append(
            "comparison degraded to the common "
            f"{comparison_level.value} profile; absent higher-profile evidence was not inferred"
        )

    known_optional = set(profiles[left].optional_evidence_classes) | set(
        profiles[right].optional_evidence_classes
    )
    unconsumed = tuple(
        sorted(_normalise_classes(unknown_optional_diagnostics) - known_optional)
    )
    warnings.extend(
        f"unknown optional diagnostics were left unconsumed: {item}"
        for item in unconsumed
    )
    return ProfileCompatibility(
        compatible=True,
        comparison_level=comparison_level,
        common_supported_classes=common,
        omitted_by_degradation=omitted,
        warnings=tuple(warnings),
        unconsumed_optional_diagnostics=unconsumed,
    )


__all__ = (
    "PROFILE_DIAGNOSTIC_INCOMPLETE",
    "PROFILE_DIAGNOSTIC_INVALID",
    "PROFILE_DIAGNOSTIC_UNKNOWN_REQUIRED",
    "PROFILE_DIAGNOSTIC_UNSUPPORTED_VERSION",
    "PROFILE_SCHEMA_NAME",
    "PROFILE_SCHEMA_VERSION",
    "ProfileCompatibility",
    "ProfileCompatibilityResult",
    "ProfileContractError",
    "ProfileEvaluation",
    "ProfileEvaluationResult",
    "compare_profiles",
    "evaluate_profile",
    "load_builtin_profiles",
)
