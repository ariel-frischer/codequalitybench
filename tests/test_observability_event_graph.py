from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from test_observability_schemas import IDENTITIES, hierarchy_records

from codequalitybench.identity import artifact_content_digest, event_content_digest
from codequalitybench.observability.graph import validate_evidence_graph
from codequalitybench.validation.observability import validate_observability_repository

ROOT = Path(__file__).parents[1]


def valid_graph() -> tuple[dict[str, dict[str, Any]], dict[str, bytes]]:
    records = deepcopy(hierarchy_records())
    event = records["raw-event.schema.json"]
    artifact_bytes = {"evidence/output.json": b"12345678901234"}
    event["content_checksum"] = event_content_digest(event)
    artifact = records["evidence-artifact-manifest.schema.json"]
    artifact["artifact_checksum"] = artifact_content_digest(
        artifact_bytes[artifact["logical_path"]]
    )
    records["evidence-artifact-manifest.schema.json"]["byte_size"] = len(
        artifact_bytes[artifact["logical_path"]]
    )
    return records, artifact_bytes


def test_valid_trusted_local_graph_is_deterministic_and_closed() -> None:
    records, artifact_bytes = valid_graph()

    first = validate_evidence_graph(records, artifact_bytes=artifact_bytes)
    second = validate_evidence_graph(records, artifact_bytes=artifact_bytes)

    assert first.ok
    assert first.diagnostics == second.diagnostics
    assert first.time_anomalies == second.time_anomalies


def test_event_chain_rejects_mutation_omission_duplication_and_reordering() -> None:
    records, artifact_bytes = valid_graph()
    event = records["raw-event.schema.json"]

    mutated = deepcopy(records)
    mutated["raw-event.schema.json"]["payload"] = {"status": "mutated"}
    result = validate_evidence_graph(mutated, artifact_bytes=artifact_bytes)
    assert any(item.code == "CHECK-EVENT-CHAIN" for item in result.diagnostics)

    missing_predecessor = deepcopy(records)
    missing_predecessor["raw-event.schema.json"]["sequence"] = 1
    result = validate_evidence_graph(missing_predecessor, artifact_bytes=artifact_bytes)
    assert any(item.code == "CHECK-EVENT-CHAIN" for item in result.diagnostics)

    duplicated = deepcopy(records)
    duplicated["execution-trajectory.schema.json"]["event_ids"] = [
        IDENTITIES["raw-event"],
        IDENTITIES["raw-event"],
    ]
    result = validate_evidence_graph(duplicated, artifact_bytes=artifact_bytes)
    assert any(item.code == "CHECK-EVENT-CHAIN" for item in result.diagnostics)

    reordered = deepcopy(records)
    reordered["raw-event.schema.json"]["sequence"] = 1
    reordered["raw-event.schema.json"]["predecessor_event_id"] = IDENTITIES["raw-event"]
    result = validate_evidence_graph(reordered, artifact_bytes=artifact_bytes)
    assert any(item.code == "CHECK-EVENT-CHAIN" for item in result.diagnostics)

    assert event["sequence"] == 0


def test_graph_rejects_orphans_cross_boundaries_and_raw_derived_conclusions() -> None:
    records, artifact_bytes = valid_graph()

    orphan = deepcopy(records)
    orphan["matched-replicate.schema.json"]["study_id"] = IDENTITIES["attempt"]
    result = validate_evidence_graph(orphan, artifact_bytes=artifact_bytes)
    assert any(item.code == "CHECK-HIERARCHY-REFERENCES" for item in result.diagnostics)

    derived = deepcopy(records)
    derived["raw-event.schema.json"]["payload"] = {
        "status": "started",
        "metric": {"latency_ms": 2},
    }
    derived["raw-event.schema.json"]["content_checksum"] = event_content_digest(
        derived["raw-event.schema.json"]
    )
    result = validate_evidence_graph(derived, artifact_bytes=artifact_bytes)
    assert any(
        item.code == "CHECK-RAW-DERIVED-SEPARATION" for item in result.diagnostics
    )


def test_equal_and_skewed_event_times_do_not_override_stream_order() -> None:
    records, artifact_bytes = valid_graph()
    event = records["raw-event.schema.json"]
    event["declared_time"] = {
        "value": "2026-08-27T00:00:00Z",
        "semantics": "producer_declared",
    }
    event["observed_time"] = {
        "value": "2026-08-27T00:00:01Z",
        "semantics": "observer_recorded",
    }
    event["content_checksum"] = event_content_digest(event)

    result = validate_evidence_graph(records, artifact_bytes=artifact_bytes)

    assert result.ok


def _fixture_records(root: Path) -> dict[str, dict[str, Any]]:
    return {
        path.name.replace(".json", ".schema.json"): json.loads(path.read_text())
        for path in sorted((root / "records").glob("*.json"))
    }


def test_static_smoke_and_adversarial_fixtures_are_repeatable() -> None:
    valid_root = ROOT / "examples" / "observability" / "smoke"
    artifact_bytes = {
        "evidence/output.json": (valid_root / "evidence/output.json").read_bytes()
    }
    first = validate_evidence_graph(
        _fixture_records(valid_root), artifact_bytes=artifact_bytes
    )
    second = validate_evidence_graph(
        _fixture_records(valid_root), artifact_bytes=artifact_bytes
    )
    assert first.ok
    assert first == second

    invalid_root = ROOT / "tests" / "fixtures" / "observability" / "invalid"
    cases = sorted(
        path
        for path in invalid_root.iterdir()
        if path.is_dir() and (path / "expected.json").is_file()
    )
    assert {case.name for case in cases} >= {
        "artifact-checksum",
        "event-duplication",
        "event-mutation",
        "event-omission",
        "event-reordering",
        "orphan-study",
        "raw-derived",
        "wrong-kind-reference",
    }
    for case in cases:
        expected = json.loads((case / "expected.json").read_text())["expected_check"]
        result = validate_evidence_graph(
            _fixture_records(case), artifact_bytes=artifact_bytes
        )
        assert expected in {item.code for item in result.diagnostics}, case.name


def test_repository_observability_evidence_validates_cleanly() -> None:
    assert validate_observability_repository(ROOT) == []
