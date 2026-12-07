"""Named offline checks for the trusted observability evidence fixture.

The repository validator intentionally examines only the approved, invented
Smoke fixture. Adversarial records live under test fixtures and are exercised
by direct tests, so they cannot make a normal repository validation pass by
being silently ignored or by being mistaken for candidate packages.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from codequalitybench.identity import verify_identity
from codequalitybench.observability.graph import load_trusted_local_graph
from codequalitybench.observability.reporting import (
    render_aggregate_report,
    validate_aggregate_report,
)
from codequalitybench.validation.diagnostics import Diagnostic

OBSERVABILITY_CHECKS = (
    "CHECK-OBSERVABILITY-CONTRACT-COVERAGE",
    "CHECK-IMMUTABLE-IDENTITY",
    "CHECK-HIERARCHY-REFERENCES",
    "CHECK-EVENT-CHAIN",
    "CHECK-EVENT-TIME-SEMANTICS",
    "CHECK-ARTIFACT-MANIFEST",
    "CHECK-RAW-DERIVED-SEPARATION",
    "CHECK-REPORT-CONTRACT",
    "CHECK-REPORT-DRILLDOWN",
)

REPORT_CHECKS = (
    "CHECK-REPORT-CONTRACT",
    "CHECK-REPORT-DRILLDOWN",
)

DIRECT_EVIDENCE_CHECKS = frozenset(
    {
        "CHECK-ARTIFACT-MANIFEST",
        "CHECK-ATTEMPT-TRAJECTORY-SEPARATION",
        "CHECK-EVENT-CHAIN",
        "CHECK-EVENT-TIME-SEMANTICS",
        "CHECK-HIERARCHY-REFERENCES",
        "CHECK-OBSERVABILITY-CONTRACT-COVERAGE",
        "CHECK-RAW-DERIVED-SEPARATION",
        "CHECK-REPORT-CONTRACT",
        "CHECK-REPORT-DRILLDOWN",
        "CHECK-RECEIPT-SOURCE-ISOLATION",
        "CHECK-ANALYZER-RECEIPT",
        "CHECK-HUMAN-REVIEW-RECEIPT",
        "CHECK-LLM-DIAGNOSTIC-BOUNDARY",
        "CHECK-GATE-ELIGIBILITY",
    }
)


def _receipt_diagnostic(code: str, receipt: dict[str, Any], message: str) -> Diagnostic:
    identity = receipt.get("id", "<unidentified-receipt>")
    return Diagnostic(code, str(identity), message)


def validate_source_specific_receipt(receipt: dict[str, Any]) -> list[Diagnostic]:
    """Validate authority and provenance rules that JSON Schema cannot express.

    This function is pure and operates only on an explicitly supplied trusted-local
    record. Schema validation remains responsible for required source-specific fields.
    """

    diagnostics: list[Diagnostic] = []
    inputs = receipt.get("inputs")
    source_references = receipt.get("source_references")
    input_references = (
        [
            item.get("source_id")
            for item in inputs
            if isinstance(item, dict) and isinstance(item.get("source_id"), str)
        ]
        if isinstance(inputs, list)
        else []
    )
    declared_references = (
        source_references if isinstance(source_references, list) else []
    )
    if input_references != declared_references:
        diagnostics.append(
            _receipt_diagnostic(
                "CHECK-RECEIPT-SOURCE-ISOLATION",
                receipt,
                "source_references must exactly equal the immutable evidence cited by inputs",
            )
        )

    eligibility = receipt.get("eligibility")
    if not isinstance(eligibility, dict):
        eligibility = {}
    correctness = eligibility.get("correctness")
    safety = eligibility.get("safety")
    eligible = eligibility.get("eligible")
    if (eligible is True and (correctness is not True or safety is not True)) or (
        eligibility.get("state") == "eligible" and eligible is not True
    ):
        diagnostics.append(
            _receipt_diagnostic(
                "CHECK-GATE-ELIGIBILITY",
                receipt,
                "a receipt cannot be eligible unless correctness and safety both pass",
            )
        )

    method = receipt.get("method_contract")
    result = receipt.get("result")
    method = method if isinstance(method, dict) else {}
    result = result if isinstance(result, dict) else {}
    source_kind = receipt.get("source_kind")

    if source_kind == "deterministic_analyzer":
        applicability = method.get("applicability")
        applicability = applicability if isinstance(applicability, dict) else {}
        if not all(
            isinstance(method.get(field), (dict, list))
            for field in ("applicability", "baseline", "limitations")
        ):
            diagnostics.append(
                _receipt_diagnostic(
                    "CHECK-ANALYZER-RECEIPT",
                    receipt,
                    "analyzer identity, applicability, baseline, and limitations must be pinned",
                )
            )
        missingness = result.get("missingness")
        missingness = missingness if isinstance(missingness, dict) else {}
        if (
            applicability.get("status") == "not_applicable"
            and missingness.get("state") == "observed"
        ):
            diagnostics.append(
                _receipt_diagnostic(
                    "CHECK-ANALYZER-RECEIPT",
                    receipt,
                    "a non-applicable analyzer cannot emit an observed value",
                )
            )
    elif source_kind == "blinded_human_review":
        reviewed_artifact_id = method.get("reviewed_artifact_id")
        if reviewed_artifact_id not in declared_references:
            diagnostics.append(
                _receipt_diagnostic(
                    "CHECK-HUMAN-REVIEW-RECEIPT",
                    receipt,
                    "the reviewed artifact must be an exact source reference",
                )
            )
        abstention = method.get("abstention")
        abstention = abstention if isinstance(abstention, dict) else {}
        if not all(
            method.get(field) is not None
            for field in (
                "assignment_id",
                "reviewer_id",
                "reviewed_artifact_id",
                "rubric_id",
                "rubric_version",
                "blinding_status",
                "conflict_status",
                "abstention",
                "compromise_disposition",
            )
        ):
            diagnostics.append(
                _receipt_diagnostic(
                    "CHECK-HUMAN-REVIEW-RECEIPT",
                    receipt,
                    "human assignment, artifact, rubric, blinding, conflict, abstention, and compromise provenance must be explicit",
                )
            )
        compromised = (
            method.get("blinding_status") != "blinded"
            or method.get("conflict_status") == "conflict_declared"
            or abstention.get("abstained") is True
        )
        missingness = result.get("missingness")
        missingness = missingness if isinstance(missingness, dict) else {}
        if compromised and (
            method.get("compromise_disposition") == "usable"
            or missingness.get("state") == "observed"
        ):
            diagnostics.append(
                _receipt_diagnostic(
                    "CHECK-HUMAN-REVIEW-RECEIPT",
                    receipt,
                    "conflicted, abstained, or unblinded review must not remain usable",
                )
            )
    elif source_kind == "diagnostic_llm_judgment":
        if (
            method.get("diagnostic_only") is not True
            or method.get("authority") != "diagnostic_only"
            or eligible is True
            or eligibility.get("state") == "eligible"
        ):
            diagnostics.append(
                _receipt_diagnostic(
                    "CHECK-LLM-DIAGNOSTIC-BOUNDARY",
                    receipt,
                    "LLM judgment must remain diagnostic-only and cannot set eligibility",
                )
            )
        forbidden = {
            "correctness",
            "safety",
            "eligible",
            "eligibility",
            "human_acceptance",
            "required_aggregate_conclusion",
            "aggregate_conclusion",
            "winner",
            "score",
            "rank",
            "ranking",
        }
        if forbidden.intersection(method) or forbidden.intersection(result):
            diagnostics.append(
                _receipt_diagnostic(
                    "CHECK-LLM-DIAGNOSTIC-BOUNDARY",
                    receipt,
                    "LLM evidence cannot declare gate, human-acceptance, or aggregate authority",
                )
            )

    if not verify_identity(receipt, expected_kind="metric-receipt"):
        diagnostics.append(
            _receipt_diagnostic(
                "CHECK-METRIC-RECEIPT",
                receipt,
                "receipt identity does not match its canonical content",
            )
        )
    return sorted(diagnostics)


def _smoke_root(root: Path) -> Path:
    for name in ("smoke-valid", "smoke"):
        candidate = root / "examples" / "observability" / name
        if (candidate / "records").is_dir():
            return candidate
    return root / "examples" / "observability" / "smoke-valid"


def validate_observability(root: Path) -> list[Diagnostic]:
    """Run named graph checks over trusted local Smoke evidence only."""

    fixture_root = _smoke_root(root)
    records_root = fixture_root / "records"
    if not fixture_root.is_dir() or not records_root.is_dir():
        return [
            Diagnostic(
                "CHECK-OBSERVABILITY-CONTRACT-COVERAGE",
                str(fixture_root),
                "trusted Smoke observability fixture is missing",
            )
        ]

    result = load_trusted_local_graph(fixture_root).validate(
        schema_root=root / "schemas"
    )
    diagnostics = list(result.diagnostics)
    for anomaly in result.time_anomalies:
        diagnostics.append(
            Diagnostic(
                "CHECK-EVENT-TIME-SEMANTICS",
                str(records_root),
                f"clock anomaly retained diagnostically: {anomaly}",
            )
        )
    return sorted(diagnostics)


def validate_observability_fixtures(root: Path) -> list[Diagnostic]:
    """Compatibility alias used by repository and direct fixture checks."""

    return validate_observability(root)


def validate_observability_repository(root: Path) -> list[Diagnostic]:
    """Repository-validation entry point for direct named-check tests."""

    return sorted([*validate_observability(root), *_validate_report_examples(root)])


def _validate_report_examples(root: Path) -> list[Diagnostic]:
    report_root = root / "examples" / "observability" / "full-valid" / "reports"
    manifest_path = report_root / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text())
        records = json.loads((report_root / manifest["records_path"]).read_text())
        evidence = {record["id"]: record for record in records}
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return [
            Diagnostic(
                "CHECK-REPORT-CONTRACT",
                str(manifest_path),
                f"canonical report fixture inventory is invalid: {exc}",
            )
        ]

    diagnostics: list[Diagnostic] = []
    for case in manifest.get("reports", []):
        if not isinstance(case, dict):
            diagnostics.append(
                Diagnostic(
                    "CHECK-REPORT-CONTRACT",
                    str(manifest_path),
                    "report manifest entries must be objects",
                )
            )
            continue
        try:
            report_path = report_root / case["json_path"]
            text_path = report_root / case["text_path"]
            canonical_report = json.loads(report_path.read_text())
            expected_text = text_path.read_text()
        except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
            diagnostics.append(
                Diagnostic(
                    "CHECK-REPORT-CONTRACT",
                    str(report_root),
                    f"canonical report example is unreadable: {exc}",
                )
            )
            continue
        result = validate_aggregate_report(
            canonical_report,
            evidence=evidence,
            schema_root=root / "schemas",
        )
        diagnostics.extend(result.diagnostics)
        if result.ok and render_aggregate_report(canonical_report) != expected_text:
            diagnostics.append(
                Diagnostic(
                    "CHECK-REPORT-CONTRACT",
                    str(text_path),
                    "deterministic text view does not match canonical JSON",
                )
            )
    return sorted(diagnostics)


def check_observability_contract_coverage(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in validate_observability(root)
        if item.code == "CHECK-OBSERVABILITY-CONTRACT-COVERAGE"
    ]


def check_immutable_identity(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in validate_observability(root)
        if item.code == "CHECK-IMMUTABLE-IDENTITY"
    ]


def check_hierarchy_references(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in validate_observability(root)
        if item.code == "CHECK-HIERARCHY-REFERENCES"
    ]


def check_event_chain(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in validate_observability(root)
        if item.code == "CHECK-EVENT-CHAIN"
    ]


def check_event_time_semantics(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in validate_observability(root)
        if item.code == "CHECK-EVENT-TIME-SEMANTICS"
    ]


def check_artifact_manifest(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in validate_observability(root)
        if item.code == "CHECK-ARTIFACT-MANIFEST"
    ]


def check_raw_derived_separation(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in validate_observability(root)
        if item.code == "CHECK-RAW-DERIVED-SEPARATION"
    ]


def check_report_contract(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in _validate_report_examples(root)
        if item.code == "CHECK-REPORT-CONTRACT"
    ]


def check_report_drilldown(root: Path) -> list[Diagnostic]:
    return [
        item
        for item in _validate_report_examples(root)
        if item.code == "CHECK-REPORT-DRILLDOWN"
    ]


__all__ = [
    "DIRECT_EVIDENCE_CHECKS",
    "OBSERVABILITY_CHECKS",
    "REPORT_CHECKS",
    "check_artifact_manifest",
    "check_event_chain",
    "check_event_time_semantics",
    "check_hierarchy_references",
    "check_immutable_identity",
    "check_observability_contract_coverage",
    "check_raw_derived_separation",
    "check_report_contract",
    "check_report_drilldown",
    "validate_observability",
    "validate_observability_fixtures",
    "validate_observability_repository",
    "validate_source_specific_receipt",
]
