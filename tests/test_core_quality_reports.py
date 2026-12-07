from __future__ import annotations

import html
import json
from pathlib import Path

import pytest

from codequalitybench.pilot.evidence import finalize_terminal_evidence
from codequalitybench.pilot.report import render_study_reports
from codequalitybench.quality.diagnostic_ratings import DIAGNOSTIC_PROFILE_V2_ID
from codequalitybench.quality.postprocess import attach_terminal_core_quality

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests/fixtures/private-study/evidence"
pytestmark = pytest.mark.maintainer_full


def _retained_matrix(tmp_path: Path) -> list[Path]:
    matrix = json.loads((FIXTURES / "matrix.json").read_text())
    roots: list[Path] = []
    for index, cell in enumerate(matrix["cells"], 1):
        source = FIXTURES / Path(cell["path"]).parent
        package = json.loads((source / "package.json").read_text())
        retained = tmp_path / f"cell-{index:02d}"
        finalize_terminal_evidence(
            source_root=source, retained_root=retained, package=package
        )
        roots.append(retained)
    return roots


def _assert_no_prohibited_aggregate(value: object) -> None:
    prohibited = {"score", "quality_score", "ranking", "winner", "llm_judge"}
    if isinstance(value, dict):
        assert not prohibited.intersection(value)
        for child in value.values():
            _assert_no_prohibited_aggregate(child)
    elif isinstance(value, list):
        for child in value:
            _assert_no_prohibited_aggregate(child)


def test_terminal_core_attachment_is_gate_first_deterministic_and_non_authorizing(
    tmp_path: Path,
) -> None:
    roots = _retained_matrix(tmp_path)
    for retained in roots:
        manifest_before = (retained / "manifest.json").read_bytes()
        first = attach_terminal_core_quality(retained_root=retained)
        second = attach_terminal_core_quality(retained_root=retained)
        document = json.loads(first.json_path.read_text())
        manifest = json.loads(manifest_before)

        assert second == first
        assert (retained / "manifest.json").read_bytes() == manifest_before
        assert document["gate_snapshot"] == manifest["gate_results"]
        assert document["scoring_eligible"] == manifest["scoring_eligible"]
        assert len(document["dimensions"]) >= 9
        assert document["authorization_effect"] == "none"
        assert document["retry_effect"] == "none"
        assert document["judge"] == "not-run"
        assert first.json_path.read_bytes() == second.json_path.read_bytes()
        assert first.html_path.read_bytes() == second.html_path.read_bytes()
        _assert_no_prohibited_aggregate(document)


def test_pilot_report_embeds_shared_v2_projection_and_preserves_gates(
    tmp_path: Path,
) -> None:
    retained_roots = _retained_matrix(tmp_path / "retained")
    for retained in retained_roots:
        attach_terminal_core_quality(retained_root=retained)
    report_json, report_html = render_study_reports(
        retained_roots, tmp_path / "report", matrix_digest="sha256:" + "b" * 64
    )
    model = json.loads(report_json.read_bytes())
    html_text = report_html.read_text()
    embedded = html.unescape(
        html_text.split('<pre id="report-model">', 1)[1].split("</pre>", 1)[0]
    )
    assert model["cells"][0]["core_quality"]["status"] == "attached"
    assert DIAGNOSTIC_PROFILE_V2_ID in html_text
    assert json.loads(embedded) == model
    assert "winner" not in json.dumps(model, sort_keys=True)
    assert "ranking" not in json.dumps(model, sort_keys=True)


def test_ten_cell_json_and_html_reports_are_repeatable_and_semantically_equal(
    tmp_path: Path,
) -> None:
    roots = _retained_matrix(tmp_path / "retained")
    for retained in roots:
        attach_terminal_core_quality(retained_root=retained)

    first_json, first_html = render_study_reports(
        roots, tmp_path / "report-a", matrix_digest="sha256:" + "a" * 64
    )
    second_json, second_html = render_study_reports(
        roots, tmp_path / "report-b", matrix_digest="sha256:" + "a" * 64
    )
    document = json.loads(first_json.read_bytes())
    html_text = first_html.read_text()
    embedded = html.unescape(
        html_text.split('<pre id="report-model">', 1)[1].split("</pre>", 1)[0]
    )

    assert first_json.read_bytes() == second_json.read_bytes()
    assert first_html.read_bytes() == second_html.read_bytes()
    assert json.loads(embedded) == document
    assert len(document["cells"]) == 10
    assert {cell["terminal_state"] for cell in document["cells"]} == {
        "retained",
        "denied",
        "interrupted",
        "failed",
        "completed",
    }
    assert all(
        cell["execution_disposition"] == "prospective" for cell in document["cells"]
    )
    assert all(
        "gate_results" in cell and "artifact_availability" in cell
        for cell in document["cells"]
    )
    assert "No LLM judge was used" in html_text
    assert "Correctness and safety are hard gates" in html_text
    assert "<script" not in html_text
    assert "http://" not in html_text and "https://" not in html_text
    _assert_no_prohibited_aggregate(document)
