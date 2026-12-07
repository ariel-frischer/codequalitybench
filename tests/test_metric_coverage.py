from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import jsonschema
import pytest

from codequalitybench.quality import analyze_retained_outcome
from codequalitybench.quality.coverage import project_metric_coverage
from codequalitybench.quality.diagnostic_ratings import build_diagnostic_projection
from codequalitybench.quality.diagnostics import analyze_static_diagnostics
from codequalitybench.quality.reporting import render_json

FIXTURES = Path(__file__).parent / "fixtures/core-quality/complete"


def _document(language: str = "python", manifest: str = "manifest.json") -> dict:
    return json.loads(
        analyze_retained_outcome(FIXTURES / language, manifest_path=manifest).json_bytes
    )


def _rows(document: dict) -> dict:
    return {row["dimension"]: row for row in project_metric_coverage(document)["rows"]}


@pytest.mark.parametrize("language", ["python", "go"])
def test_canonical_semantics_sources_and_calibration(language: str) -> None:
    document = _document(language)
    dimensions = {item["name"]: item for item in document["dimensions"]}
    rows = _rows(document)
    for name, dimension in dimensions.items():
        assert rows[name]["raw_value"] == dimension["value"]
        assert rows[name]["references"] == dimension["evidence_references"]
        assert rows[name]["limitations"] == dimension["limitations"]
        assert rows[name]["field_state"] == dimension["disposition"]["state"]
        assert rows[name]["baseline"] is None
        assert rows[name]["baseline_reason"]
    assert {name: rows[name]["class"] for name in dimensions} == {
        "patch_geometry": "measured",
        "raw_loc": "measured",
        "native_checks": "measured",
        "lifecycle": "measured",
        "resources": "measured",
        "evidence_quality": "measured",
        "classification": "proxy",
        "dependency_churn": "proxy",
        "public_api_churn": "proxy",
        "scope_observations": "proxy",
        "complexity": "proxy",
        "duplication": "proxy",
        "test_strength": "proxy",
        "process_rework": "proxy",
        "limitations": "deferred",
    }
    assert rows["raw_loc"]["class"] == "measured"
    assert rows["raw_loc"]["unit"] == "physical lines"
    assert rows["classification"]["class"] == "proxy"
    assert rows["public_api_churn"]["class"] == "proxy"
    assert rows["complexity"]["class"] == "proxy"
    assert rows["complexity"]["calibration"]["state"] == "unsupported"
    assert rows["complexity"]["calibration"]["identity"] is None
    assert rows["complexity"]["calibration"]["quality_score_state"] == "unavailable"
    assert rows["patch_geometry"]["required_sources"] == [
        "model_patch",
        "pristine_baseline",
        "final_workspace",
    ]
    assert rows["patch_geometry"]["available_coverage"] == 3
    assert rows["patch_geometry"]["required_coverage"] == 3
    evidence = dimensions["evidence_quality"]["value"]
    assert (
        rows["evidence_quality"]["available_coverage"] == evidence["available_sources"]
    )
    assert rows["evidence_quality"]["required_coverage"] == evidence["required_sources"]
    for name in (
        "readability",
        "simplicity",
        "boundaries",
        "abstraction_fit",
        "test_clarity",
    ):
        assert rows[name]["class"] == "deferred"
        assert rows[name]["required_coverage"] is None
        assert rows[name]["raw_value"] is None


@pytest.mark.parametrize(
    "state",
    [
        "observed",
        "pass",
        "fail",
        "unsupported",
        "unavailable",
        "invalid",
        "not_applicable",
        "not_observed",
        "redacted",
        "censored",
        "structurally_missing",
    ],
)
def test_method_class_is_independent_of_missingness(state: str) -> None:
    document = _document()
    dimension = next(
        item for item in document["dimensions"] if item["name"] == "raw_loc"
    )
    dimension["disposition"] = {"state": state, "reason": "retained state < unchanged"}
    dimension["value"] = None
    row = _rows(document)["raw_loc"]
    assert row["class"] == "measured"
    assert row["raw_value"] is None
    assert row["availability"] is False
    assert row["field_state"] == state
    assert row["reason"] == dimension["disposition"]["reason"]


def test_zero_missing_and_unknown_capability_are_distinct() -> None:
    document = _document()
    dimension = next(
        item for item in document["dimensions"] if item["name"] == "raw_loc"
    )
    dimension["value"] = {"total": 0, "by_file": {}, "unavailable_files": []}
    row = _rows(document)["raw_loc"]
    assert row["raw_value"]["total"] == 0
    assert row["availability"] is True
    document["dimensions"] = [dimension, {**dimension, "name": "unknown_capability"}]
    rows = _rows(document)
    assert rows["raw_loc"]["available_coverage"] is None
    assert rows["raw_loc"]["required_coverage"] is None
    assert rows["raw_loc"]["coverage_reason"]
    assert rows["unknown_capability"]["class"] == "deferred"
    assert rows["unknown_capability"]["availability"] is False


def test_partial_inventory_counts_actual_available_sources() -> None:
    document = _document(manifest="manifest-partial.json")
    inventory = next(
        item["value"]["source_inventory"]
        for item in document["dimensions"]
        if item["name"] == "evidence_quality"
    )
    for row in _rows(document).values():
        if row["required_coverage"] is not None:
            sources = [
                item
                for item in inventory
                if item["source_class"] in row["required_sources"]
            ]
            assert row["required_coverage"] == len(sources)
            assert row["available_coverage"] == sum(
                item["available_for_derivation"] for item in sources
            )


@pytest.mark.parametrize(
    "manifest", ["manifest.json", "manifest-partial.json", "manifest-failed-gate.json"]
)
def test_historical_canonical_bytes_and_identities_unchanged(manifest: str) -> None:
    artifacts = analyze_retained_outcome(FIXTURES / "python", manifest_path=manifest)
    document = artifacts.report.to_dict()
    before = deepcopy(document)
    projection = build_diagnostic_projection(document)
    altered = deepcopy(document)
    altered["workspace"] = {"task": "perfect readability", "rating": 100}
    assert project_metric_coverage(altered) == project_metric_coverage(document)
    assert document == before
    assert render_json(artifacts.report) == artifacts.json_bytes
    assert "metric_coverage" not in json.loads(artifacts.receipt_bytes)
    assert projection.to_dict()["metric_coverage"] == project_metric_coverage(document)
    again = analyze_retained_outcome(FIXTURES / "python", manifest_path=manifest)
    assert again.receipt_bytes == artifacts.receipt_bytes
    assert again.json_bytes == artifacts.json_bytes


@pytest.mark.parametrize("applicable", [True, False])
def test_actual_static_diagnostic_disposition_never_implies_quality_calibration(
    applicable: bool,
) -> None:
    diagnostics = analyze_static_diagnostics(
        {},
        language="python",
        retained_diagnostics={
            "complexity": {
                "applicable": applicable,
                "language": "python",
                "value": {"cyclomatic": 0},
                "calibration_id": "retained-test-calibration",
                "analyzer_identity": "retained-test-analyzer",
            },
        },
    )
    document = _document()
    dimensions = {item["name"]: item for item in document["dimensions"]}
    diagnostic = diagnostics.complexity
    dimensions["complexity"]["value"] = diagnostic.value
    dimensions["complexity"]["disposition"] = diagnostic.disposition.to_dict()
    dimensions["evidence_quality"]["value"]["calibration_applicability"][
        "complexity"
    ] = diagnostic.disposition.state.value
    row = _rows(document)["complexity"]
    assert row["class"] == "proxy"
    assert row["raw_value"] == diagnostic.value
    assert row["availability"] is applicable
    assert row["calibration"]["state"] == diagnostic.disposition.state.value
    assert (
        row["calibration"]["identity"] is None
    )  # Identity is not carried into canonical dimensions.
    assert "does not retain calibration identity" in row["calibration"]["reason"]
    profile = build_diagnostic_projection(document)
    static = next(
        item for item in profile.components if item.name == "Static maintainability"
    )
    assert static.rating is None
    assert row["calibration"]["quality_score_state"] == "unavailable"
    del dimensions["evidence_quality"]["value"]["calibration_applicability"]
    assert _rows(document)["complexity"]["calibration"]["state"] == "unavailable"


def test_coverage_schema_requires_full_fields_and_rejects_scores() -> None:
    schema = json.loads(
        (Path(__file__).parents[1] / "schemas/metric-coverage.schema.json").read_text()
    )
    projection = project_metric_coverage(_document())
    jsonschema.validate(projection, schema)
    for field in projection["rows"][0]:
        invalid = deepcopy(projection)
        del invalid["rows"][0][field]
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(invalid, schema)
    for field in ("score", "winner", "quality_percent"):
        invalid = deepcopy(projection)
        invalid["rows"][0][field] = 100
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(invalid, schema)
