from __future__ import annotations

from codequalitybench.quality.process import analyze_process
from codequalitybench.quality.resources import analyze_resources


def test_process_counts_link_to_stable_events_and_disclose_truncation() -> None:
    result = analyze_process(
        {
            "complete": False,
            "events": [
                {"id": "e1", "sequence": 0, "kind": "edit", "path": "a.py"},
                {"id": "e2", "sequence": 1, "kind": "edit", "path": "a.py"},
                {"id": "e3", "sequence": 2, "kind": "revert", "path": "a.py"},
                {"id": "e4", "sequence": 3, "kind": "correction", "path": "a.py"},
            ],
        }
    )
    assert result.edit_attempts == 2
    assert result.repeated_edits == 1
    assert result.reversals == 1
    assert result.corrections == 1
    assert result.event_references == ("e1", "e2", "e3", "e4")
    assert result.coverage == "truncated"


def test_resource_sources_remain_separate_and_disagreements_are_explicit() -> None:
    result = analyze_resources(
        model={"tokens": 10},
        controller={"requests": 2, "elapsed_seconds": 1.0},
        broker={"provider_requests_observed": 1},
        runtime={"cpu_seconds": 0.5, "peak_memory_bytes": 100},
    )
    assert {item.source for item in result.observations} == {
        "broker",
        "controller",
        "model",
        "runtime",
    }
    assert result.disagreements
    missing = analyze_resources(model=None, controller=None, broker=None, runtime=None)
    assert all(item.value is None for item in missing.observations)
