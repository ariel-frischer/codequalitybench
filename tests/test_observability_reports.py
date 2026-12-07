from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from codequalitybench.identity import make_identity, make_observability_identity
from codequalitybench.observability.reporting import (
    ReportValidationResult,
    render_aggregate_report,
    validate_aggregate_report,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"


def _id(kind: str, token: str) -> str:
    return f"ffb:{kind}:sha256:{token * 64}"


def _record(
    kind: str, token: str, *, study_id: str, references: list[str] | None = None
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "record_kind": kind,
        "schema_version": "1.0.0",
        "study_id": study_id,
        "references": list(references or []),
    }
    value["id"] = make_identity(kind, value)
    return value


def _evidence() -> tuple[dict[str, Any], dict[str, Any]]:
    study: dict[str, Any] = {
        "record_kind": "study",
        "schema_version": "1.0.0",
        "experiment_id": _id("experiment", "e"),
        "analysis_plan_id": _id("analysis-plan", "f"),
        "profile": {"level": "full", "version": "1.0.0"},
    }
    study["id"] = make_observability_identity("study", study)
    event = _record("raw-event", "1", study_id=study["id"])
    artifact = _record(
        "evidence-artifact", "2", study_id=study["id"], references=[event["id"]]
    )
    receipt = _record(
        "metric-receipt",
        "3",
        study_id=study["id"],
        references=[event["id"], artifact["id"]],
    )
    receipt["source_references"] = [event["id"], artifact["id"]]
    receipt["inputs"] = [{"source_id": event["id"]}]
    evidence = (study, event, artifact, receipt)
    return study, {str(item["id"]): item for item in evidence}


def _report(evidence: dict[str, Any]) -> dict[str, Any]:
    study = next(item for item in evidence.values() if item["record_kind"] == "study")
    receipt_id = next(
        item["id"]
        for item in evidence.values()
        if item["record_kind"] == "metric-receipt"
    )
    sections = {
        "scope": {"expected_replicates": 1, "expected_arms": 2},
        "evidence_completeness": {"required": 4, "present": 4, "missing": 0},
        "hard_gates": {"eligible": 1, "ineligible": 1, "receipt_ids": [receipt_id]},
        "matched_population": {
            "expected": 2,
            "observed": 1,
            "receipt_ids": [receipt_id],
        },
        "stage_survival": [
            {"stage_order": 0, "entered": 1, "survived": 1, "receipt_ids": [receipt_id]}
        ],
        "distributions": [
            {
                "metric_id": "latency",
                "units": "seconds",
                "population": "eligible",
                "expected_count": 1,
                "observed_count": 1,
                "values": ["0"],
                "receipt_ids": [receipt_id],
            }
        ],
        "uncertainty": [
            {
                "metric_id": "latency",
                "method": "paired_exact",
                "assumptions": ["predeclared matched pairs"],
                "effective_sample_size": 1,
                "interval": ["0", "0"],
                "receipt_ids": [receipt_id],
            }
        ],
        "missingness": {"structurally_missing": 1, "receipt_ids": [receipt_id]},
        "reviewer_agreement": [
            {
                "rubric_id": _id("rubric", "4"),
                "effective_reviewer_count": 1,
                "agreement": "1",
                "receipt_ids": [receipt_id],
            }
        ],
        "pareto_views": [
            {
                "axis_ids": ["latency", "survival"],
                "population": "matched",
                "dominance": [],
                "receipt_ids": [receipt_id],
            }
        ],
        "compatibility": {"disposition": "supported", "warnings": []},
    }
    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "aggregate-report",
        "study_id": study["id"],
        "analysis_plan_id": study["analysis_plan_id"],
        "profile": {"level": "full", "version": "1.0.0"},
        **sections,
        "drill_down": [
            {
                "claim_id": _id("aggregate-claim", "a"),
                "source_ids": [receipt_id],
            }
        ],
    }
    report["id"] = make_observability_identity("aggregate-report", report)
    return report


def test_valid_report_has_schema_identity_and_complete_drill_down() -> None:
    study, evidence = _evidence()
    report = _report(evidence)

    result = validate_aggregate_report(report, evidence=evidence, schema_root=SCHEMAS)

    assert isinstance(result, ReportValidationResult)
    assert result.ok
    assert result.diagnostics == ()
    assert render_aggregate_report(report) == render_aggregate_report(deepcopy(report))
    assert study["id"] == report["study_id"]


def test_report_rejects_broken_circular_and_cross_study_claim_links() -> None:
    _, evidence = _evidence()
    report = _report(evidence)

    broken = deepcopy(report)
    broken["drill_down"][0]["source_ids"] = [_id("metric-receipt", "9")]
    result = validate_aggregate_report(broken, evidence=evidence, schema_root=SCHEMAS)
    assert not result.ok
    assert any(item.code == "CHECK-REPORT-DRILLDOWN" for item in result.diagnostics)
    assert all(
        _id("metric-receipt", "9") not in item.message for item in result.diagnostics
    )

    cross_study = deepcopy(report)
    foreign = _record("metric-receipt", "8", study_id=_id("study", "z"))
    cross_study["drill_down"][0]["source_ids"] = [foreign["id"]]
    result = validate_aggregate_report(
        cross_study,
        evidence={**evidence, foreign["id"]: foreign},
        schema_root=SCHEMAS,
    )
    assert not result.ok
    assert any("different study" in item.message for item in result.diagnostics)

    circular = deepcopy(report)
    receipt_id = next(
        item["id"]
        for item in evidence.values()
        if item["record_kind"] == "metric-receipt"
    )
    evidence[receipt_id]["references"] = [receipt_id]
    result = validate_aggregate_report(circular, evidence=evidence, schema_root=SCHEMAS)
    assert not result.ok
    assert any("circular" in item.message for item in result.diagnostics)


def test_report_renderer_exposes_required_sections_without_universal_score() -> None:
    _, evidence = _evidence()
    report = _report(evidence)
    rendered = render_aggregate_report(report)
    nonblank = [line for line in rendered.splitlines() if line.strip()]

    assert len(nonblank) <= 200
    assert not any(
        term in rendered.lower()
        for term in ("overall score", "universal winner", "ranking", "weights")
    )


def test_report_identity_and_depth_are_fail_closed() -> None:
    _, evidence = _evidence()
    report = _report(evidence)

    wrong_identity = deepcopy(report)
    wrong_identity["scope"]["expected_arms"] = 3
    result = validate_aggregate_report(
        wrong_identity, evidence=evidence, schema_root=SCHEMAS
    )
    assert not result.ok
    assert any(item.code == "CHECK-REPORT-CONTRACT" for item in result.diagnostics)

    deep = deepcopy(report)
    current = next(
        item for item in evidence.values() if item["record_kind"] == "metric-receipt"
    )
    previous = current
    for index in range(7):
        node = _record(
            "stage-observation",
            str(index + 5),
            study_id=report["study_id"],
            references=[previous["id"]],
        )
        evidence[node["id"]] = node
        previous = node
    current["references"] = [previous["id"]]
    result = validate_aggregate_report(deep, evidence=evidence, schema_root=SCHEMAS)
    assert not result.ok
    assert any("six conceptual levels" in item.message for item in result.diagnostics)


def test_report_schema_rejects_universal_scoring_fields() -> None:
    prohibited = "overall_score"
    _, evidence = _evidence()
    report = _report(evidence)
    report[prohibited] = "forbidden"
    result = validate_aggregate_report(report, evidence=evidence, schema_root=SCHEMAS)
    assert not result.ok
    assert any(item.code == "CHECK-REPORT-CONTRACT" for item in result.diagnostics)


def test_canonical_core_and_full_report_examples_reproduce_exactly() -> None:
    report_root = ROOT / "examples" / "observability" / "full-valid" / "reports"
    manifest = json.loads((report_root / "manifest.json").read_text())
    records = json.loads((report_root / manifest["records_path"]).read_text())
    evidence = {record["id"]: record for record in records}

    assert {case["profile"] for case in manifest["reports"]} == {"core", "full"}
    for case in manifest["reports"]:
        report = json.loads((report_root / case["json_path"]).read_text())
        result = validate_aggregate_report(
            report, evidence=evidence, schema_root=SCHEMAS
        )
        assert result.ok
        assert (
            render_aggregate_report(report)
            == (report_root / case["text_path"]).read_text()
        )
