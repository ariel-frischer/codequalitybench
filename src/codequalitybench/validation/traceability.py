from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from codequalitybench.validation.diagnostics import Diagnostic

ACTIVE_SPEC = Path("specs/003-refocus-workflow-benchmark/spec.yaml")
FEATURE_004_SPEC = Path("specs/004-offline-observability/spec.yaml")
MATRIX_PATH = Path("docs/compliance-matrix.md")
ACTIVE_START = "<!-- ACTIVE-FEATURE-003-TRACEABILITY:START -->"
ACTIVE_END = "<!-- ACTIVE-FEATURE-003-TRACEABILITY:END -->"
FEATURE_004_START = "<!-- ACTIVE-FEATURE-004-TRACEABILITY:START -->"
FEATURE_004_END = "<!-- ACTIVE-FEATURE-004-TRACEABILITY:END -->"
INVENTORY_START = "<!-- ACTIVE-FEATURE-004-INVENTORY:START -->"
INVENTORY_END = "<!-- ACTIVE-FEATURE-004-INVENTORY:END -->"
REGISTRY_PATH = Path("schemas/registry.json")
REPORT_SCHEMA_PATH = Path("schemas/aggregate-report.schema.json")

REQUIREMENT_RE = re.compile(r'(?m)^\s+- id: "((?:FR|NFR)-\d{3})"')
REQUIREMENT_BLOCK_RE = re.compile(
    r'(?ms)^\s+- id: "(?P<id>(?:FR|NFR)-\d{3})"(?P<body>.*?)'
    r'(?=^\s+- id: "(?:FR|NFR)-\d{3}"|\Z)'
)
CHECK_RE = re.compile(r"CHECK-[A-Z0-9-]+")
MAPPING_ROW_RE = re.compile(
    r"(?m)^\| `(?P<requirement>(?:FR|NFR)-\d{3})` "
    r"\| (?P<checks>.*?) \| (?P<evidence>.*?) \|$"
)
CATALOG_ROW_RE = re.compile(
    r"(?m)^\| `(?P<check>CHECK-[A-Z0-9-]+)` "
    r"\| (?P<evidence>.*?) \| (?P<meaning>.*?) \|$"
)
TEST_PATH_RE = re.compile(r"`(tests/[A-Za-z0-9_./-]+\.py)`")


def _diagnostic(code: str, message: str) -> Diagnostic:
    return Diagnostic(code, str(MATRIX_PATH), message)


def _active_matrix(matrix: str) -> str | None:
    if matrix.count(ACTIVE_START) != 1 or matrix.count(ACTIVE_END) != 1:
        return None
    active = matrix.split(ACTIVE_START, 1)[1].split(ACTIVE_END, 1)[0]
    return active if active.strip() else None


def _required_checks(spec: str) -> dict[str, set[str]]:
    return {
        match.group("id"): set(CHECK_RE.findall(match.group("body")))
        for match in REQUIREMENT_BLOCK_RE.finditer(spec)
    }


def _section(matrix: str, start: str, end: str) -> str | None:
    if matrix.count(start) != 1 or matrix.count(end) != 1:
        return None
    section = matrix.split(start, 1)[1].split(end, 1)[0]
    return section if section.strip() else None


def _feature_spec_path(root: Path) -> Path:
    configured = os.environ.get("FACTORYFLOWBENCH_FEATURE_004_SPEC_PATH")
    if configured:
        configured_path = Path(configured)
        return (
            configured_path if configured_path.is_absolute() else root / configured_path
        )
    return root / FEATURE_004_SPEC


def _load_inventory(section: str) -> dict[str, Any] | None:
    match = re.search(r"```json\s*(?P<body>.*?)\s*```", section, re.DOTALL)
    if match is None:
        return None
    try:
        value = json.loads(match.group("body"))
    except json.JSONDecodeError:
        return None
    return value if isinstance(value, dict) else None


def _validate_feature_004_inventory(
    root: Path, section: str, mapped_checks: set[str]
) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    inventory = _load_inventory(section)
    if inventory is None:
        return [
            _diagnostic(
                "FFB-TRACE-INVENTORY",
                "feature 004 inventory is missing or invalid JSON",
            )
        ]

    registry_path = root / REGISTRY_PATH
    report_path = root / REPORT_SCHEMA_PATH
    if not registry_path.is_file() or not report_path.is_file():
        return [
            _diagnostic(
                "FFB-TRACE-INVENTORY", "feature 004 inventory sources are missing"
            )
        ]
    try:
        registry = json.loads(registry_path.read_text())
        report_schema = json.loads(report_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return [
            _diagnostic(
                "FFB-TRACE-INVENTORY",
                f"cannot load feature 004 inventory sources: {exc}",
            )
        ]

    registered_observability = sorted(
        entry["path"]
        for entry in registry.get("schemas", [])
        if entry.get("name") in set(registry.get("observability_kinds", []))
    )
    listed_schemas = inventory.get("canonical_schema_filenames")
    if sorted(listed_schemas or []) != registered_observability:
        diagnostics.append(
            _diagnostic(
                "FFB-TRACE-ORPHAN-SCHEMA",
                "feature 004 canonical schema filename inventory does not exactly match registry observability schemas",
            )
        )

    listed_claims = inventory.get("aggregate_report_claim_sections")
    report_properties = sorted(report_schema.get("properties", {}))
    if sorted(listed_claims or []) != report_properties:
        diagnostics.append(
            _diagnostic(
                "FFB-TRACE-ORPHAN-REPORT",
                "feature 004 aggregate report claim-section inventory does not exactly match report schema properties",
            )
        )

    observability_matrix = registry.get("observability_compatibility_matrix", {})
    compatibility = inventory.get("observability_compatibility", {})
    if compatibility.get("required_components") != observability_matrix.get(
        "required_components"
    ):
        diagnostics.append(
            _diagnostic(
                "FFB-TRACE-ORPHAN-COMPATIBILITY",
                "feature 004 compatibility component inventory does not match registry required_components",
            )
        )
    rules = compatibility.get("rules")
    expected_rules = {
        "mixed_version_default": observability_matrix.get("mixed_version_default"),
        "deterministic_failure_code": observability_matrix.get(
            "deterministic_failure_code"
        ),
        "adapter_receipt_kind": observability_matrix.get("adapter_receipt_kind"),
        "version": observability_matrix.get("version"),
        "supported_versions": observability_matrix.get("supported_versions"),
    }
    if rules != expected_rules:
        diagnostics.append(
            _diagnostic(
                "FFB-TRACE-ORPHAN-COMPATIBILITY",
                "feature 004 compatibility rule inventory does not exactly match registry compatibility metadata",
            )
        )

    catalog = inventory.get("catalog")
    if not isinstance(catalog, list):
        return diagnostics + [
            _diagnostic("FFB-TRACE-CATALOG", "feature 004 catalog must be a list")
        ]
    seen: set[str] = set()
    for entry in catalog:
        if not isinstance(entry, dict):
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-CATALOG", "feature 004 catalog entries must be objects"
                )
            )
            continue
        check = entry.get("check")
        if not isinstance(check, str) or check in seen:
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-CATALOG",
                    f"invalid or duplicate feature 004 catalog check: {check}",
                )
            )
            continue
        seen.add(check)
        test_file = entry.get("test_file")
        negative_fixture = entry.get("negative_fixture")
        if not isinstance(test_file, str) or not (root / test_file).is_file():
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-EVIDENCE",
                    f"{check} references missing direct test file: {test_file}",
                )
            )
        if entry.get("rejection_specified", True) and (
            not isinstance(negative_fixture, str)
            or not (root / negative_fixture).exists()
        ):
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-EVIDENCE",
                    f"{check} references missing negative fixture: {negative_fixture}",
                )
            )
    for check in sorted(mapped_checks - seen):
        diagnostics.append(
            _diagnostic(
                "FFB-TRACE-CATALOG",
                f"mapped feature 004 check has no catalog entry: {check}",
            )
        )
    for check in sorted(seen - mapped_checks):
        diagnostics.append(
            _diagnostic(
                "FFB-TRACE-CATALOG", f"feature 004 catalog check is not mapped: {check}"
            )
        )
    return diagnostics


def validate_traceability(root: Path) -> list[Diagnostic]:
    spec_path = root / ACTIVE_SPEC
    matrix_path = root / MATRIX_PATH
    if not spec_path.is_file() or not matrix_path.is_file():
        return [
            _diagnostic(
                "FFB-TRACE-FILES",
                f"{ACTIVE_SPEC} or {MATRIX_PATH} is missing",
            )
        ]

    spec = spec_path.read_text()
    matrix = matrix_path.read_text()
    active = _section(matrix, ACTIVE_START, ACTIVE_END)
    if active is None:
        return [
            _diagnostic(
                "FFB-TRACE-SECTION",
                "active feature 003 traceability markers are missing, duplicated, or empty",
            )
        ]

    required_checks = _required_checks(spec)
    requirements = set(REQUIREMENT_RE.findall(spec))
    mappings: dict[str, list[set[str]]] = {}
    for row in MAPPING_ROW_RE.finditer(active):
        mappings.setdefault(row.group("requirement"), []).append(
            set(CHECK_RE.findall(row.group("checks")))
        )

    diagnostics: list[Diagnostic] = []
    for requirement in sorted(requirements):
        rows = mappings.get(requirement, [])
        if not rows:
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-MISSING",
                    f"missing active requirement mapping: {requirement}",
                )
            )
            continue
        if len(rows) != 1:
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-DUPLICATE",
                    f"active requirement has {len(rows)} mappings: {requirement}",
                )
            )
            continue
        mapped_checks = rows[0]
        if not mapped_checks:
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-CHECK",
                    f"active requirement has no named direct check: {requirement}",
                )
            )
        missing_named_checks = required_checks.get(requirement, set()) - mapped_checks
        for check in sorted(missing_named_checks):
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-CHECK",
                    f"{requirement} does not map its specification check {check}",
                )
            )

    for requirement in sorted(set(mappings) - requirements):
        diagnostics.append(
            _diagnostic(
                "FFB-TRACE-UNKNOWN",
                f"active mapping references unknown requirement: {requirement}",
            )
        )

    catalog: dict[str, list[tuple[str, str]]] = {}
    for row in CATALOG_ROW_RE.finditer(active):
        catalog.setdefault(row.group("check"), []).append(
            (row.group("evidence"), row.group("meaning"))
        )

    mapped_catalog_checks = {
        check for rows in mappings.values() for checks in rows for check in checks
    }
    for check in sorted(mapped_catalog_checks):
        entries = catalog.get(check, [])
        if len(entries) != 1:
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-CATALOG",
                    f"{check} has {len(entries)} active catalog entries; expected exactly one",
                )
            )
            continue
        evidence, meaning = entries[0]
        test_paths = TEST_PATH_RE.findall(evidence)
        if "future" in evidence.lower() or not test_paths:
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-EVIDENCE",
                    f"{check} must name current deterministic test evidence",
                )
            )
        for test_path in test_paths:
            if not (root / test_path).is_file():
                diagnostics.append(
                    _diagnostic(
                        "FFB-TRACE-EVIDENCE",
                        f"{check} references missing test evidence: {test_path}",
                    )
                )
        if not meaning.strip():
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-CATALOG",
                    f"{check} has no observable pass meaning",
                )
            )

    feature_004_spec = _feature_spec_path(root)
    feature_004_active = _section(matrix, FEATURE_004_START, FEATURE_004_END)
    if feature_004_spec.is_file() or feature_004_active is not None:
        if not feature_004_spec.is_file() or feature_004_active is None:
            diagnostics.append(
                _diagnostic(
                    "FFB-TRACE-FEATURE-004",
                    "feature 004 spec and traceability section must be configured together",
                )
            )
        else:
            required_004 = _required_checks(feature_004_spec.read_text())
            mappings_004: dict[str, list[set[str]]] = {}
            for row in MAPPING_ROW_RE.finditer(feature_004_active):
                mappings_004.setdefault(row.group("requirement"), []).append(
                    set(CHECK_RE.findall(row.group("checks")))
                )
            requirements_004 = set(required_004)
            for requirement in sorted(requirements_004):
                rows = mappings_004.get(requirement, [])
                if len(rows) != 1:
                    diagnostics.append(
                        _diagnostic(
                            "FFB-TRACE-FEATURE-004",
                            f"feature 004 requirement has {len(rows)} mappings: {requirement}",
                        )
                    )
                    continue
                for check in sorted(required_004[requirement] - rows[0]):
                    diagnostics.append(
                        _diagnostic(
                            "FFB-TRACE-FEATURE-004",
                            f"{requirement} does not map its specification check {check}",
                        )
                    )
            for requirement in sorted(set(mappings_004) - requirements_004):
                diagnostics.append(
                    _diagnostic(
                        "FFB-TRACE-FEATURE-004",
                        f"feature 004 mapping references unknown requirement: {requirement}",
                    )
                )
            inventory = _section(matrix, INVENTORY_START, INVENTORY_END)
            if inventory is None:
                diagnostics.append(
                    _diagnostic(
                        "FFB-TRACE-INVENTORY",
                        "feature 004 inventory markers are missing, duplicated, or empty",
                    )
                )
            else:
                mapped_checks_004 = {
                    check
                    for rows in mappings_004.values()
                    for checks in rows
                    for check in checks
                }
                diagnostics.extend(
                    _validate_feature_004_inventory(root, inventory, mapped_checks_004)
                )
    return diagnostics
