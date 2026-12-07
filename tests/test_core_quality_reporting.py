from __future__ import annotations

import json
import shutil
import time
import tracemalloc
from pathlib import Path

import pytest

from codequalitybench.identity import artifact_content_digest, make_identity
from codequalitybench.quality import analyze_retained_outcome
from codequalitybench.quality.diagnostic_ratings import (
    DIAGNOSTIC_PROFILE_ID,
    build_diagnostic_projection,
)
from codequalitybench.quality.reporting import (
    extract_diagnostic_html_semantics,
    extract_html_semantics,
)

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests/fixtures/core-quality/complete"
DEGRADED_CASES = json.loads(
    (ROOT / "tests/fixtures/core-quality/degraded/matrix.json").read_text()
)["cases"]


def _write_manifest(root: Path, manifest: dict) -> None:
    (root / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )


def _rebind_source(root: Path, manifest: dict, source_class: str) -> None:
    source = manifest["sources"][source_class]
    content = (root / source["logical_path"]).read_bytes()
    digest = artifact_content_digest(content)
    source["content_digest"] = digest
    source["artifact_id"] = make_identity(
        "evidence-artifact",
        {"source_class": source_class, "content_digest": digest},
    )


def _degraded_fixture(tmp_path: Path, case: dict) -> tuple[Path, str]:
    root = tmp_path / case["id"]
    shutil.copytree(FIXTURES / "python", root)
    mutation = case["mutation"]
    if mutation == "failed_gate_manifest":
        return root, "manifest-failed-gate.json"
    if mutation == "partial_manifest":
        return root, "manifest-partial.json"

    manifest = json.loads((root / "manifest.json").read_text())
    source_class = case["source_class"]
    source = manifest["sources"][source_class]
    if mutation == "declare_disposition":
        source["disposition"] = {
            "state": case["disposition"],
            "reason": f"fixed degraded fixture: {case['id']}",
        }
        source["validation_status"] = (
            "not_applicable"
            if case["disposition"] == "not_applicable"
            else "not_validated"
        )
        source["limitations"] = [f"{source_class} evidence is {case['disposition']}"]
        for key in ("artifact_id", "content_digest", "logical_path"):
            source.pop(key, None)
    elif mutation == "declare_observed_state":
        source["disposition"] = {
            "state": case["disposition"],
            "reason": f"fixed degraded fixture: {case['id']}",
        }
    elif mutation == "digest_mismatch":
        path = root / source["logical_path"]
        path.write_bytes(path.read_bytes() + b"\n")
    elif mutation == "malformed_json":
        (root / source["logical_path"]).write_bytes(b"{not-json\n")
        _rebind_source(root, manifest, source_class)
    elif mutation == "identity_mismatch":
        source["artifact_id"] = "ffb:evidence-artifact:sha256:" + "9" * 64
    elif mutation == "observed_zero":
        path = root / source["logical_path"]
        document = json.loads(path.read_text())
        document.update(cpu_seconds=0, peak_memory_bytes=0)
        path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
        _rebind_source(root, manifest, source_class)
    elif mutation == "patch_tree_mismatch":
        path = root / source["logical_path"]
        document = json.loads(path.read_text())
        document["submitted_patch_digest"] = "sha256:" + "0" * 64
        path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
        _rebind_source(root, manifest, source_class)
    else:
        raise AssertionError(f"unexpected bounded degraded mutation: {mutation}")
    _write_manifest(root, manifest)
    return root, "manifest.json"


def _assert_no_prohibited_aggregate_keys(value: object) -> None:
    prohibited = {
        "score",
        "quality_score",
        "maintainability_score",
        "correctness_score",
        "safety_score",
        "ranking",
        "winner",
    }
    if isinstance(value, dict):
        assert not prohibited.intersection(value)
        for item in value.values():
            _assert_no_prohibited_aggregate_keys(item)
    elif isinstance(value, list):
        for item in value:
            _assert_no_prohibited_aggregate_keys(item)


def test_complete_fixture_is_repeatable_and_json_html_are_semantically_equal() -> None:
    outputs = [analyze_retained_outcome(FIXTURES / "python") for _ in range(10)]
    first = outputs[0]
    assert all(item.receipt_bytes == first.receipt_bytes for item in outputs)
    assert all(item.json_bytes == first.json_bytes for item in outputs)
    assert all(item.html_bytes == first.html_bytes for item in outputs)
    document = json.loads(first.json_bytes)
    assert extract_html_semantics(first.html_bytes) == document
    assert len(document["dimensions"]) >= 10
    assert "score" not in first.json_bytes.decode()


def test_small_fixture_performance_stays_within_local_bounds() -> None:
    tracemalloc.start()
    tracemalloc.reset_peak()
    started = time.monotonic()
    try:
        output = analyze_retained_outcome(FIXTURES / "python")
        elapsed = time.monotonic() - started
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert output.receipt_bytes
    assert elapsed < 60
    assert peak_bytes < 1_073_741_824


def test_diagnostic_projection_is_shared_and_ignores_final_workspace_context() -> None:
    fixture = ROOT / "tests/fixtures/core-quality/diagnostic-ratings/unsafe-text"
    output = analyze_retained_outcome(fixture)
    canonical = json.loads(output.json_bytes)
    expected = build_diagnostic_projection(canonical).to_dict()
    extracted = extract_diagnostic_html_semantics(output.html_bytes)

    assert extracted == expected
    assert "unsafe &amp; retained" not in output.html_bytes.decode()
    assert "<unsafe & retained>" not in output.html_bytes.decode()
    assert output.html_bytes.count(b"diagnostic-projection-semantics") == 1


def test_diagnostic_projection_does_not_change_canonical_receipt() -> None:
    fixture = ROOT / "tests/fixtures/core-quality/diagnostic-ratings/strong"
    output = analyze_retained_outcome(fixture)
    receipt_before = output.receipt_bytes
    build_diagnostic_projection(json.loads(output.json_bytes))
    assert output.receipt_bytes == receipt_before
    assert extract_html_semantics(output.html_bytes) == json.loads(output.json_bytes)


def test_legacy_report_baseline_is_score_free_and_escaped() -> None:
    output = analyze_retained_outcome(FIXTURES / "python")
    document = json.loads(output.json_bytes)
    html_text = output.html_bytes.decode()

    assert DIAGNOSTIC_PROFILE_ID in html_text
    assert "composite_rating" not in document
    assert "score" not in output.receipt_bytes.decode()
    assert extract_html_semantics(output.html_bytes) == document
    assert "&lt;" not in html_text or "<script" not in html_text


def test_failed_gate_is_preserved_in_report() -> None:
    output = analyze_retained_outcome(
        FIXTURES / "python", manifest_path="manifest-failed-gate.json"
    )
    assert json.loads(output.json_bytes)["gate_snapshot"]["correctness"] is False


@pytest.mark.parametrize(
    "case",
    [case for case in DEGRADED_CASES if case["expected_behavior"] == "bounded_report"],
    ids=lambda case: case["id"],
)
def test_every_bounded_degraded_fixture_has_repeatable_cross_format_parity(
    tmp_path: Path, case: dict
) -> None:
    root, manifest_path = _degraded_fixture(tmp_path, case)
    first = analyze_retained_outcome(root, manifest_path=manifest_path)
    second = analyze_retained_outcome(root, manifest_path=manifest_path)

    assert first.receipt_bytes == second.receipt_bytes
    assert first.json_bytes == second.json_bytes
    assert first.html_bytes == second.html_bytes
    document = json.loads(first.json_bytes)
    assert extract_html_semantics(first.html_bytes) == document
    _assert_no_prohibited_aggregate_keys(document)

    dimensions = {dimension["name"]: dimension for dimension in document["dimensions"]}
    complete_dimensions = {
        dimension["name"]
        for dimension in json.loads(
            analyze_retained_outcome(FIXTURES / "python").json_bytes
        )["dimensions"]
    }
    assert set(dimensions) == complete_dimensions
    for affected in case["affected_dimensions"]:
        assert dimensions[affected]["disposition"]["state"] == case["disposition"] or (
            case["mutation"]
            in {
                "patch_tree_mismatch",
                "failed_gate_manifest",
                "declare_observed_state",
            }
            and dimensions[affected]["disposition"]["state"] == "observed"
        )
        assert dimensions[affected]["derivation"]
        assert dimensions[affected]["evidence_references"]

    unaffected = case["unaffected_dimension"]
    if unaffected is not None:
        assert dimensions[unaffected]["disposition"]["state"] == "observed"


def test_degraded_manifest_text_is_escaped_without_semantic_loss(
    tmp_path: Path,
) -> None:
    root = tmp_path / "escaping"
    shutil.copytree(FIXTURES / "python", root)
    manifest = json.loads((root / "manifest.json").read_text())
    source = manifest["sources"]["controller_summary"]
    unsafe = "</script><img src=x onerror=alert(1)>"
    source["disposition"] = {"state": "redacted", "reason": unsafe}
    source["validation_status"] = "not_validated"
    source["limitations"] = [unsafe]
    for key in ("artifact_id", "content_digest", "logical_path"):
        source.pop(key)
    _write_manifest(root, manifest)

    output = analyze_retained_outcome(root)
    html_text = output.html_bytes.decode()
    document = json.loads(output.json_bytes)
    assert unsafe not in html_text
    assert "<\\/script>" in html_text
    assert extract_html_semantics(output.html_bytes) == document
    resources = next(
        dimension
        for dimension in document["dimensions"]
        if dimension["name"] == "resources"
    )
    assert unsafe in resources["disposition"]["reason"]
