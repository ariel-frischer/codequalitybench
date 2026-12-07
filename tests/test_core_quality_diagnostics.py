from __future__ import annotations

from codequalitybench.quality.diagnostics import analyze_static_diagnostics


def test_raw_loc_is_independent_and_calibrated_metrics_abstain() -> None:
    result = analyze_static_diagnostics(
        {"src/a.py": "x = 1\n\n", "tests/test_a.py": "def test_a(): pass\n"},
        language="python",
    )
    assert result.raw_loc.total == 3
    assert result.raw_loc.by_file == {"src/a.py": 2, "tests/test_a.py": 1}
    assert result.complexity.disposition.state.value == "unsupported"
    assert result.complexity.value is None
    assert result.duplication.disposition.state.value == "unsupported"


def test_binary_or_invalid_text_is_not_zero_imputed() -> None:
    result = analyze_static_diagnostics({"src/a.py": b"\xff"}, language="python")
    assert result.raw_loc.by_file == {}
    assert result.raw_loc.unavailable_files == ("src/a.py",)
