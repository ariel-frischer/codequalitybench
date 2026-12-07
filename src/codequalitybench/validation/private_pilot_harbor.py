"""Offline private Harbor run contract checks over registries and fixtures."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from codequalitybench.validation.diagnostics import Diagnostic
from codequalitybench.validation.private_pilot_contract import HISTORICAL_POLICY_PATH
from codequalitybench.validation.study_packages import load_study_package

PRIVATE_HARBOR_FEATURE_PATH = Path("specs/020-private-harbor-run")


PRIVATE_HARBOR_CHECK_REGISTRY_PATH = (
    PRIVATE_HARBOR_FEATURE_PATH / "evidence/check-registry.yaml"
)


PRIVATE_HARBOR_FIXTURES_PATH = Path("tests/fixtures/private_harbor_run")


PRIVATE_HARBOR_SCHEMA_REGISTRATIONS = {
    "private-harbor-run-request": (
        Path("schemas/private-harbor-run-request.schema.json"),
        "1.0.0",
    ),
    "private-harbor-run-artifact": (
        Path("schemas/private-harbor-run-artifact.schema.json"),
        "1.0.0",
    ),
}


PRIVATE_HARBOR_FIXTURE_NAMESPACES = frozenset(
    {
        Path("tests/fixtures/private_harbor_run/request"),
        Path("tests/fixtures/private_harbor_run/authority"),
        Path("tests/fixtures/private_harbor_run/bounded_attempt"),
        Path("tests/fixtures/private_harbor_run/cleanup"),
        Path("tests/fixtures/private_harbor_run/public_boundary"),
    }
)


PRIVATE_HARBOR_REGISTRY_KEYS = frozenset(
    {
        "classification",
        "format_version",
        "feature",
        "active_policy_identity",
        "proposal_status",
        "purpose",
        "safety",
        "coverage_contract",
        "fixture_conventions",
        "protected_event_contracts",
        "gate_ownership",
        "planned_tests",
        "planned_fixtures",
        "checks",
        "bidirectional_index",
    }
)


PRIVATE_HARBOR_REQUIREMENTS = frozenset(
    {
        *(f"FR-{number:03d}" for number in range(1, 23)),
        *(f"NFR-{number:03d}" for number in range(1, 8)),
        *(f"SC-{number:03d}" for number in range(1, 8)),
    }
)


PRIVATE_HARBOR_PROTECTED_EVENTS = frozenset(
    {
        "credential_discovery_or_access",
        "oauth_access",
        "socket_or_network_egress",
        "subprocess_execution",
        "aws_api",
        "harbor_import_construction_or_launch",
        "provider_or_model_api",
        "model_invocation",
        "coding_agent_invocation",
        "benchmark_execution",
        "infrastructure_plan_or_mutation",
        "live_attempt_reservation",
        "paid_activity",
    }
)


def _private_harbor_diagnostic(code: str, path: Path, message: str) -> Diagnostic:
    return Diagnostic(code, path.as_posix(), message)


def _private_harbor_load_mapping(
    root: Path, relative_path: Path
) -> tuple[dict[str, Any] | None, list[Diagnostic]]:
    path = root / relative_path
    if path.is_symlink() or not path.is_file():
        return None, [
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-MISSING",
                relative_path,
                "required private Harbor validation artifact is missing or symlinked",
            )
        ]
    try:
        value = load_study_package(path)
    except (OSError, ValueError) as exc:
        return None, [
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-INVALID",
                relative_path,
                f"private Harbor validation artifact is invalid: {type(exc).__name__}",
            )
        ]
    if not isinstance(value, dict):
        return None, [
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-INVALID",
                relative_path,
                "private Harbor validation artifact must be a mapping",
            )
        ]
    return value, []


def _validate_private_harbor_schema(root: Path, schema_name: str) -> list[Diagnostic]:
    relative_path, expected_version = PRIVATE_HARBOR_SCHEMA_REGISTRATIONS[schema_name]
    schema, diagnostics = _private_harbor_load_mapping(root, relative_path)
    if schema is None:
        return diagnostics
    if (
        schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema"
        or schema.get("type") not in {"object", None}
        and "oneOf" not in schema
    ):
        diagnostics.append(
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-SCHEMA",
                relative_path,
                "private Harbor schema is not a closed Draft 2020-12 contract",
            )
        )

    registry_path = Path("schemas/registry.json")
    registry, registry_diagnostics = _private_harbor_load_mapping(root, registry_path)
    diagnostics.extend(registry_diagnostics)
    if registry is None:
        return diagnostics
    registrations = registry.get("schemas")
    matches = (
        [
            item
            for item in registrations
            if isinstance(item, Mapping) and item.get("name") == schema_name
        ]
        if isinstance(registrations, list)
        else []
    )
    if len(matches) != 1 or (matches[0].get("path"), matches[0].get("version")) != (
        relative_path.name,
        expected_version,
    ):
        diagnostics.append(
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-SCHEMA-REGISTRATION",
                registry_path,
                f"{schema_name} must have one exact non-authorizing schema registration",
            )
        )
    return diagnostics


def validate_private_harbor_request_schema(root: Path) -> list[Diagnostic]:
    """Validate the closed, singular request schema without constructing a run."""

    return _validate_private_harbor_schema(root, "private-harbor-run-request")


def validate_private_harbor_artifact_schema(root: Path) -> list[Diagnostic]:
    """Validate the closed artifact union used by offline fixture checks."""

    return _validate_private_harbor_schema(root, "private-harbor-run-artifact")


def current_private_harbor_policy_decision(root: Path) -> dict[str, object]:
    """Return the normalized, non-authorizing decision for the tracked policy.

    This parser intentionally recognizes only the exact fail-closed statements in
    the verbatim historical compatibility record. Any missing or changed statement
    remains a denial and never becomes an inferred authorization.
    """

    policy_path = root / HISTORICAL_POLICY_PATH
    try:
        policy = policy_path.read_text(encoding="utf-8")
    except OSError:
        return {
            "authorizes_execution": False,
            "category": "POLICY_STATUS_UNVERIFIABLE",
            "policy_identity": "unknown",
            "runner": "harbor-ec2",
        }
    exact_inactive_markers = (
        "**Policy identity:** `private-pilot-v1`",
        "**Execution authorized by tracked repository artifacts:** false",
        "OAuth-only EC2 Harbor preparation does not expand authorization",
        "does not add Amazon EC2, Harbor cloud runners",
        "maximum concurrency `2`",
    )
    if not all(marker in policy for marker in exact_inactive_markers):
        return {
            "authorizes_execution": False,
            "category": "POLICY_STATUS_UNVERIFIABLE",
            "policy_identity": "private-pilot-v1"
            if "private-pilot-v1" in policy
            else "unknown",
            "runner": "harbor-ec2",
        }
    return {
        "authorizes_execution": False,
        "category": "POLICY_CELL_INACTIVE",
        "policy_identity": "private-pilot-v1",
        "runner": "harbor-ec2",
    }


def validate_private_harbor_policy_status(root: Path) -> list[Diagnostic]:
    decision = current_private_harbor_policy_decision(root)
    if decision["category"] == "POLICY_CELL_INACTIVE":
        return []
    return [
        _private_harbor_diagnostic(
            "FFB-PRIVATE-HARBOR-POLICY",
            HISTORICAL_POLICY_PATH,
            "current Harbor EC2 policy status is not exactly verifiable; execution is denied",
        )
    ]


def _private_harbor_registry(
    root: Path,
) -> tuple[dict[str, Any] | None, list[Diagnostic]]:
    registry, diagnostics = _private_harbor_load_mapping(
        root, PRIVATE_HARBOR_CHECK_REGISTRY_PATH
    )
    if registry is not None and set(registry) != PRIVATE_HARBOR_REGISTRY_KEYS:
        diagnostics.append(
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-UNKNOWN-STRUCTURE",
                PRIVATE_HARBOR_CHECK_REGISTRY_PATH,
                "private Harbor check registry must use the exact closed top-level structure",
            )
        )
    return registry, diagnostics


def _private_harbor_safe_relative_path(value: object) -> Path | None:
    if not isinstance(value, str) or not value or "\\" in value:
        return None
    path = Path(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        return None
    return path


def validate_private_harbor_repository_boundary(root: Path) -> list[Diagnostic]:
    """Reject path escape, symlinks, unregistered files, and secret-like material."""

    diagnostics: list[Diagnostic] = []
    registry, registry_diagnostics = _private_harbor_registry(root)
    diagnostics.extend(registry_diagnostics)
    if registry is not None:
        fixtures = registry.get("planned_fixtures")
        if not isinstance(fixtures, list):
            diagnostics.append(
                _private_harbor_diagnostic(
                    "FFB-PRIVATE-HARBOR-UNKNOWN-STRUCTURE",
                    PRIVATE_HARBOR_CHECK_REGISTRY_PATH,
                    "planned_fixtures must be a closed list",
                )
            )
        else:
            declared_paths: set[Path] = set()
            for fixture in fixtures:
                relative = _private_harbor_safe_relative_path(
                    fixture.get("path") if isinstance(fixture, Mapping) else None
                )
                if (
                    relative is None
                    or relative not in PRIVATE_HARBOR_FIXTURE_NAMESPACES
                ):
                    diagnostics.append(
                        _private_harbor_diagnostic(
                            "FFB-PRIVATE-HARBOR-UNSAFE-PATH",
                            PRIVATE_HARBOR_CHECK_REGISTRY_PATH,
                            "fixture path is outside the closed private Harbor namespace",
                        )
                    )
                    continue
                declared_paths.add(relative)
            if declared_paths != PRIVATE_HARBOR_FIXTURE_NAMESPACES:
                diagnostics.append(
                    _private_harbor_diagnostic(
                        "FFB-PRIVATE-HARBOR-UNKNOWN-STRUCTURE",
                        PRIVATE_HARBOR_CHECK_REGISTRY_PATH,
                        "planned fixture paths must equal the closed namespace inventory",
                    )
                )

    fixture_root = root / PRIVATE_HARBOR_FIXTURES_PATH
    if fixture_root.is_symlink() or not fixture_root.is_dir():
        diagnostics.append(
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-MISSING",
                PRIVATE_HARBOR_FIXTURES_PATH,
                "private Harbor synthetic fixture root is missing or symlinked",
            )
        )
        return diagnostics

    private_key_label = "private key"
    secret_markers = (
        f"-----begin {private_key_label}-----",
        "aws_secret_access_key",
        "private_key",
        "client_secret",
        "access_token",
        "refresh_token",
    )
    for path in sorted(fixture_root.rglob("*")):
        relative = path.relative_to(root)
        if path.is_symlink():
            diagnostics.append(
                _private_harbor_diagnostic(
                    "FFB-PRIVATE-HARBOR-UNSAFE-PATH",
                    relative,
                    "symlinks are forbidden in the private Harbor fixture namespace",
                )
            )
            continue
        if path.is_dir():
            continue
        if relative == PRIVATE_HARBOR_FIXTURES_PATH / "README.md":
            continue
        if path.name == ".gitkeep":
            continue
        if (
            path.suffix != ".yaml"
            or path.parent.relative_to(root) not in PRIVATE_HARBOR_FIXTURE_NAMESPACES
        ):
            diagnostics.append(
                _private_harbor_diagnostic(
                    "FFB-PRIVATE-HARBOR-LIVE-MATERIAL",
                    relative,
                    "unregistered or live-shaped material is forbidden in synthetic fixtures",
                )
            )
            continue
        try:
            if path.stat().st_size > 1_000_000:
                raise OSError("fixture exceeds the offline validation size bound")
            text = path.read_text(encoding="utf-8")
        except OSError:
            diagnostics.append(
                _private_harbor_diagnostic(
                    "FFB-PRIVATE-HARBOR-INVALID",
                    relative,
                    "synthetic fixture could not be read within the offline bound",
                )
            )
            continue
        lowered = text.lower()
        if any(marker in lowered for marker in secret_markers):
            diagnostics.append(
                _private_harbor_diagnostic(
                    "FFB-PRIVATE-HARBOR-LIVE-MATERIAL",
                    relative,
                    "secret-bearing fields or key material are forbidden in synthetic fixtures",
                )
            )
    return diagnostics


def _validate_private_harbor_case_family(
    root: Path, namespace: str
) -> list[Diagnostic]:
    """Validate common non-authorizing fixture invariants for one bounded category."""

    diagnostics: list[Diagnostic] = []
    relative_root = PRIVATE_HARBOR_FIXTURES_PATH / namespace
    fixture_root = root / relative_root
    if not fixture_root.is_dir() or fixture_root.is_symlink():
        return [
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-MISSING",
                relative_root,
                "registered private Harbor fixture namespace is missing or symlinked",
            )
        ]
    required = {
        "case_id",
        "fixture_id",
        "case_family_id",
        "registry_case_ids",
        "baseline_case_id",
        "mutation",
        "expected_decisions",
        "expected_protected_events",
        "synthetic_only",
        "non_authorizing",
        "authorizes_live_or_paid_activity",
    }
    for path in sorted(fixture_root.glob("*.yaml")):
        relative = path.relative_to(root)
        fixture, load_diagnostics = _private_harbor_load_mapping(root, relative)
        diagnostics.extend(load_diagnostics)
        if fixture is None:
            continue
        if not required <= set(fixture):
            diagnostics.append(
                _private_harbor_diagnostic(
                    "FFB-PRIVATE-HARBOR-INVALID",
                    relative,
                    "synthetic case is missing required immutable case fields",
                )
            )
            continue
        events = fixture.get("expected_protected_events")
        if (
            fixture.get("synthetic_only") is not True
            or fixture.get("non_authorizing") is not True
            or fixture.get("authorizes_live_or_paid_activity") is not False
            or not isinstance(events, Mapping)
            or set(events) != PRIVATE_HARBOR_PROTECTED_EVENTS
            or set(events.values()) != {0}
        ):
            diagnostics.append(
                _private_harbor_diagnostic(
                    "FFB-PRIVATE-HARBOR-LIVE-MATERIAL",
                    relative,
                    "fixture must remain synthetic, non-authorizing, and zero-side-effect",
                )
            )
    return diagnostics


def validate_private_harbor_external_authority(root: Path) -> list[Diagnostic]:
    return _validate_private_harbor_case_family(root, "authority")


def validate_private_harbor_replay(root: Path) -> list[Diagnostic]:
    return _validate_private_harbor_case_family(root, "authority")


def validate_private_harbor_budget(root: Path) -> list[Diagnostic]:
    return _validate_private_harbor_case_family(root, "bounded_attempt")


def validate_private_harbor_lifecycle(root: Path) -> list[Diagnostic]:
    return _validate_private_harbor_case_family(root, "bounded_attempt")


def validate_private_harbor_absence_receipt(root: Path) -> list[Diagnostic]:
    return _validate_private_harbor_case_family(root, "cleanup")


def validate_private_harbor_traceability(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    registry, registry_diagnostics = _private_harbor_registry(root)
    diagnostics.extend(registry_diagnostics)
    if registry is None:
        return diagnostics
    coverage = registry.get("coverage_contract")
    reverse = registry.get("bidirectional_index")
    checks = registry.get("checks")
    zero_events = registry.get("protected_event_contracts")
    observed_requirements = (
        {
            requirement
            for check in checks
            if isinstance(check, Mapping)
            for requirement in check.get("requirement_ids", [])
            if isinstance(requirement, str)
        }
        if isinstance(checks, list)
        else set()
    )
    coverage_requirements: set[str] = set()
    if isinstance(coverage, Mapping):
        for key in (
            "required_functional_requirements",
            "required_non_functional_requirements",
            "required_success_criteria",
        ):
            values = coverage.get(key)
            if isinstance(values, list):
                coverage_requirements.update(
                    value for value in values if isinstance(value, str)
                )
    event_contract = (
        zero_events.get("PROTECTED-EVENTS-ZERO")
        if isinstance(zero_events, Mapping)
        else None
    )
    if (
        coverage_requirements != PRIVATE_HARBOR_REQUIREMENTS
        or observed_requirements != PRIVATE_HARBOR_REQUIREMENTS
        or not isinstance(reverse, Mapping)
        or set(reverse) != PRIVATE_HARBOR_REQUIREMENTS
        or not isinstance(event_contract, Mapping)
        or set(event_contract) != PRIVATE_HARBOR_PROTECTED_EVENTS
        or set(event_contract.values()) != {0}
    ):
        diagnostics.append(
            _private_harbor_diagnostic(
                "FFB-PRIVATE-HARBOR-TRACEABILITY",
                PRIVATE_HARBOR_CHECK_REGISTRY_PATH,
                "private Harbor requirements, reverse mappings, and zero-event contracts must be complete",
            )
        )
    return diagnostics


def validate_private_harbor_current_policy_denial(root: Path) -> list[Diagnostic]:
    return validate_private_harbor_policy_status(root)


PRIVATE_HARBOR_RUN_VALIDATORS = {
    "request_schema": validate_private_harbor_request_schema,
    "artifact_schema": validate_private_harbor_artifact_schema,
    "policy_status": validate_private_harbor_policy_status,
    "external_authority": validate_private_harbor_external_authority,
    "replay": validate_private_harbor_replay,
    "budget": validate_private_harbor_budget,
    "lifecycle": validate_private_harbor_lifecycle,
    "absence_receipt": validate_private_harbor_absence_receipt,
    "traceability": validate_private_harbor_traceability,
    "repository_boundary": validate_private_harbor_repository_boundary,
    "current_policy_denial": validate_private_harbor_current_policy_denial,
}


def validate_private_harbor_run_repository(root: Path) -> list[Diagnostic]:
    """Run every deterministic private Harbor validator without external I/O."""

    diagnostics: list[Diagnostic] = []
    for validator in PRIVATE_HARBOR_RUN_VALIDATORS.values():
        diagnostics.extend(validator(root))
    return sorted(set(diagnostics))


__all__ = [
    "PRIVATE_HARBOR_RUN_VALIDATORS",
    "current_private_harbor_policy_decision",
    "validate_private_harbor_run_repository",
]
