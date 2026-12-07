from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from codequalitybench.identity import artifact_content_digest, make_identity
from codequalitybench.quality.inputs import InputValidationError, load_retained_input
from codequalitybench.quality.models import REQUIRED_SOURCE_CLASSES, DispositionState

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "core-quality" / "complete"
DEGRADED_MATRIX = json.loads(
    (ROOT / "tests/fixtures/core-quality/degraded/matrix.json").read_text()
)["cases"]


def copy_fixture(tmp_path: Path, language: str = "python") -> Path:
    target = tmp_path / language
    shutil.copytree(FIXTURES / language, target)
    return target


def read_manifest(root: Path, name: str = "manifest.json") -> dict:
    return json.loads((root / name).read_text())


def write_manifest(root: Path, document: dict, name: str = "manifest.json") -> None:
    (root / name).write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")


def _rebind_source(root: Path, manifest: dict, source_class: str) -> None:
    source = manifest["sources"][source_class]
    content = (root / source["logical_path"]).read_bytes()
    digest = artifact_content_digest(content)
    source["content_digest"] = digest
    source["artifact_id"] = make_identity(
        "evidence-artifact",
        {"source_class": source_class, "content_digest": digest},
    )


def materialize_degraded_case(tmp_path: Path, case: dict) -> tuple[Path, str]:
    root = tmp_path / f"case-{case['id']}"
    shutil.copytree(FIXTURES / "python", root)
    manifest_name = "manifest.json"
    mutation = case["mutation"]
    if mutation == "failed_gate_manifest":
        return root, "manifest-failed-gate.json"
    if mutation == "partial_manifest":
        return root, "manifest-partial.json"

    manifest = read_manifest(root)
    source_class = case["source_class"]
    if mutation == "declare_disposition":
        source = manifest["sources"][source_class]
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
        manifest["sources"][source_class]["disposition"] = {
            "state": case["disposition"],
            "reason": f"fixed degraded fixture: {case['id']}",
        }
    elif mutation == "digest_mismatch":
        path = root / manifest["sources"][source_class]["logical_path"]
        path.write_bytes(path.read_bytes() + b"\n")
    elif mutation == "malformed_json":
        path = root / manifest["sources"][source_class]["logical_path"]
        path.write_bytes(b"{not-json\n")
        _rebind_source(root, manifest, source_class)
    elif mutation == "identity_mismatch":
        manifest["sources"][source_class]["artifact_id"] = (
            "ffb:evidence-artifact:sha256:" + "9" * 64
        )
    elif mutation == "observed_zero":
        path = root / manifest["sources"][source_class]["logical_path"]
        document = json.loads(path.read_text())
        document["cpu_seconds"] = 0
        document["peak_memory_bytes"] = 0
        path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
        _rebind_source(root, manifest, source_class)
    elif mutation == "patch_tree_mismatch":
        path = root / manifest["sources"][source_class]["logical_path"]
        document = json.loads(path.read_text())
        document["submitted_patch_digest"] = "sha256:" + "0" * 64
        path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
        _rebind_source(root, manifest, source_class)
    elif mutation == "remove_source_declaration":
        manifest["sources"].pop(source_class)
    else:
        raise AssertionError(f"unknown degraded mutation: {mutation}")
    write_manifest(root, manifest)
    return root, manifest_name


@pytest.mark.parametrize("language", ["python", "go"])
def test_complete_retained_fixture_loads_every_required_source(language: str) -> None:
    result = load_retained_input(FIXTURES / language)

    assert result.outcome.retention_status == "retained"
    assert {source.source_class for source in result.input_set.sources} == set(
        REQUIRED_SOURCE_CLASSES
    )
    assert all(
        source.disposition.state is DispositionState.OBSERVED
        for source in result.input_set.sources
    )
    assert (
        result.input_set.id
        == read_manifest(FIXTURES / language)["expected"]["input_set_id"]
    )
    assert set(result.source_bytes) == set(REQUIRED_SOURCE_CLASSES)


def test_failed_gate_is_preserved_without_repair() -> None:
    result = load_retained_input(
        FIXTURES / "python", manifest_path="manifest-failed-gate.json"
    )

    assert result.outcome.gate_snapshot.correctness is False
    assert result.outcome.gate_snapshot.safety is True
    assert result.outcome.gate_snapshot.eligibility == "ineligible"


def test_partial_manifest_preserves_unavailable_source_without_zero_imputation() -> (
    None
):
    result = load_retained_input(
        FIXTURES / "python", manifest_path="manifest-partial.json"
    )
    runtime = next(
        source
        for source in result.input_set.sources
        if source.source_class == "runtime_metadata"
    )

    assert runtime.disposition.state is DispositionState.UNAVAILABLE
    assert runtime.content_digest is None
    assert "runtime_metadata" not in result.source_bytes


def test_unretained_or_undeclared_configuration_fails_closed(tmp_path: Path) -> None:
    root = copy_fixture(tmp_path)
    manifest = read_manifest(root)
    manifest["outcome"]["retention_status"] = "temporary"
    write_manifest(root, manifest)
    with pytest.raises(InputValidationError, match="retained"):
        load_retained_input(root)

    manifest = read_manifest(FIXTURES / "python")
    manifest.pop("configuration")
    write_manifest(root, manifest)
    with pytest.raises(InputValidationError, match="configuration"):
        load_retained_input(root)


def test_unsafe_traversal_and_symlink_paths_fail_before_reading(tmp_path: Path) -> None:
    root = copy_fixture(tmp_path)
    manifest = read_manifest(root)
    manifest["sources"]["model_patch"]["logical_path"] = "../outside.patch"
    write_manifest(root, manifest)
    with pytest.raises(InputValidationError, match="safe root-relative"):
        load_retained_input(root)

    root = copy_fixture(tmp_path / "symlink")
    patch = root / "artifacts" / "model.patch"
    outside = tmp_path / "outside.patch"
    outside.write_bytes(patch.read_bytes())
    patch.unlink()
    patch.symlink_to(outside)
    with pytest.raises(InputValidationError, match="regular file|symlink"):
        load_retained_input(root)


def test_digest_mismatch_is_invalid_and_disclosed(tmp_path: Path) -> None:
    root = copy_fixture(tmp_path)
    patch = root / "artifacts" / "model.patch"
    patch.write_bytes(patch.read_bytes() + b"\n# changed after retention\n")

    result = load_retained_input(root)
    descriptor = next(
        source
        for source in result.input_set.sources
        if source.source_class == "model_patch"
    )
    assert descriptor.disposition.state is DispositionState.INVALID
    assert descriptor.content_digest == artifact_content_digest(patch.read_bytes())
    assert any(
        item.code == "source-digest-mismatch"
        for item in result.input_set.inconsistencies
    )


def test_source_outcome_relationship_mismatch_is_disclosed(tmp_path: Path) -> None:
    root = copy_fixture(tmp_path)
    verifier = root / "artifacts" / "verifier-results.json"
    document = json.loads(verifier.read_text())
    document["outcome_id"] = "ffb:treatment-outcome:sha256:" + "9" * 64
    verifier.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    manifest = read_manifest(root)
    manifest["sources"]["verifier_results"]["content_digest"] = artifact_content_digest(
        verifier.read_bytes()
    )
    write_manifest(root, manifest)

    result = load_retained_input(root)
    assert any(
        item.code == "source-outcome-mismatch"
        and "native_checks" in item.affected_dimensions
        for item in result.input_set.inconsistencies
    )


def test_patch_and_final_tree_disagreement_is_preserved(tmp_path: Path) -> None:
    root = copy_fixture(tmp_path)
    final_tree = root / "artifacts" / "final-workspace.json"
    document = json.loads(final_tree.read_text())
    document["submitted_patch_digest"] = "sha256:" + "0" * 64
    final_tree.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    manifest = read_manifest(root)
    manifest["sources"]["final_workspace"]["content_digest"] = artifact_content_digest(
        final_tree.read_bytes()
    )
    write_manifest(root, manifest)

    result = load_retained_input(root)
    assert any(
        item.code == "patch-tree-mismatch"
        and "patch_geometry" in item.affected_dimensions
        for item in result.input_set.inconsistencies
    )


def test_loading_unchanged_fixture_is_byte_repeatable() -> None:
    first = load_retained_input(FIXTURES / "python")
    second = load_retained_input(FIXTURES / "python")

    assert first.input_set.to_dict() == second.input_set.to_dict()
    assert first.source_bytes == second.source_bytes


@pytest.mark.parametrize(
    "case",
    [case for case in DEGRADED_MATRIX if case["expected_behavior"] == "bounded_report"],
    ids=lambda case: case["id"],
)
def test_degraded_matrix_preserves_source_local_dispositions(
    tmp_path: Path, case: dict
) -> None:
    root, manifest_name = materialize_degraded_case(tmp_path, case)
    result = load_retained_input(root, manifest_path=manifest_name)

    source_class = case["source_class"]
    if source_class is not None:
        descriptor = next(
            source
            for source in result.input_set.sources
            if source.source_class == source_class
        )
        assert descriptor.disposition.state.value == case["disposition"]
        if case["disposition"] not in {"observed", "pass", "fail"}:
            assert source_class not in result.source_bytes

    if case["mutation"] in {
        "digest_mismatch",
        "malformed_json",
        "identity_mismatch",
        "patch_tree_mismatch",
    }:
        affected = {
            dimension
            for inconsistency in result.input_set.inconsistencies
            for dimension in inconsistency.affected_dimensions
        }
        assert set(case["affected_dimensions"]) <= affected

    unaffected = case["unaffected_dimension"]
    if unaffected is not None:
        assert not any(
            unaffected in inconsistency.affected_dimensions
            for inconsistency in result.input_set.inconsistencies
        )


@pytest.mark.parametrize(
    "case",
    [case for case in DEGRADED_MATRIX if case["expected_behavior"] == "fail_closed"],
    ids=lambda case: case["id"],
)
def test_degraded_matrix_fail_closed_cases_are_denied(
    tmp_path: Path, case: dict
) -> None:
    root, manifest_name = materialize_degraded_case(tmp_path, case)
    with pytest.raises(InputValidationError, match="required source class"):
        load_retained_input(root, manifest_path=manifest_name)
