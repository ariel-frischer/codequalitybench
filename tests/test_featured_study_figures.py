from __future__ import annotations

from typing import Any

import pytest

from codequalitybench.pilot.featured_study import StudyError, parse_study
from codequalitybench.pilot.study_view import section_view

BASE: dict[str, Any] = {
    "schema_version": "private-featured-study-v1",
    "title": "Study",
    "date": "2026-12-03",
    "lead": "Lead.",
    "answer": "Answer.",
    "caveat": "Caveat.",
    "highlights": [{"label": "Ranked first", "value": "Rules only"}],
    "sections": [
        {
            "id": "scores",
            "heading": "Scores",
            "columns": ["Stage", "Plain", "Rules"],
            "rows": [["a", 68, 100], ["b", 12.5, 0]],
        }
    ],
    "limits": ["One judge."],
}


def test_study_without_optional_figures_parses_with_no_models() -> None:
    study = parse_study(BASE)
    assert study["models"] == []
    assert "strips" not in study["highlights"][0]


def test_strips_must_match_item_count_and_alphabet() -> None:
    bad_count = {
        **BASE,
        "highlights": [{"label": "x", "value": "a · b", "strips": ["pf"]}],
    }
    with pytest.raises(StudyError, match="2 strips"):
        parse_study(bad_count)
    bad_cell = {**BASE, "highlights": [{"label": "x", "value": "a", "strips": ["px"]}]}
    with pytest.raises(StudyError, match="pass"):
        parse_study(bad_cell)
    ok = {
        **BASE,
        "highlights": [{"label": "x", "value": "a · b", "strips": ["pf", "pp"]}],
    }
    assert parse_study(ok)["highlights"][0]["strips"] == ["pf", "pp"]


def test_more_than_two_models_rejected() -> None:
    model = {"role": "Fable", "name": "Fable 5.1", "rows": []}
    with pytest.raises(StudyError, match="more than"):
        parse_study({**BASE, "models": [model, model, model]})


def test_score_bars_come_from_numeric_cells() -> None:
    section = parse_study(BASE)["sections"][0]
    html = str(section_view(section))
    assert "68" in html
    assert "<script" not in html
