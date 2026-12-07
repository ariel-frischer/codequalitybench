from copy import deepcopy

import pytest

pytestmark = pytest.mark.maintainer_full

from codequalitybench.quality import language_metrics as metrics

FILES = {"sample.py": "def choose(x):\n    if x:\n        return 1\n    return 0\n"}
CONTEXT = {
    "task_id": "invented",
    "lifecycle_id": "lifecycle",
    "stage_id": "initial",
    "stage_identity": "initial-v1",
}


def collection():
    return {
        "tools": {
            "fixture": {
                "version": "1.0.0",
                "configuration": {"rules": ["known-answer"]},
                "output": {"lines": 4},
            }
        },
        "metrics": {
            "physical_loc": {
                "state": "observed",
                "value": 4,
                "unit": "lines",
                "tool": "fixture",
                "reason": "unit fixture, not real analyzer evidence",
                "ranges": [{"path": "sample.py", "start_line": 1, "end_line": 4}],
            }
        },
        "raw_outputs": {
            "fixture": {"stdout": '{"lines":4}', "stderr": "", "returncode": 0}
        },
    }


def receipt(**kwargs):
    return metrics.build_receipt(
        files=FILES,
        language="python",
        context=CONTEXT,
        collection=collection(),
        **kwargs,
    )


def repository_receipt(**kwargs):
    return metrics.build_repository_receipt(
        files=FILES,
        language="python",
        context=CONTEXT,
        collection=collection(),
        repository_paths={"sample.py": "package/sample.py"},
        **kwargs,
    )


def test_native_go_version_and_unknown_error_version_are_representable():
    value = collection()
    value["tools"]["fixture"]["version"] = "go1.25.10"
    metrics.build_receipt(
        files=FILES, language="python", context=CONTEXT, collection=value
    )
    value["tools"]["fixture"]["version"] = "unknown"
    with pytest.raises(ValueError, match="version"):
        metrics.build_receipt(
            files=FILES, language="python", context=CONTEXT, collection=value
        )
    value["tools"]["fixture"]["output"] = {"state": "error", "reason": "unavailable"}
    value["metrics"]["physical_loc"] = metrics.missing("error", "unavailable", "lines")
    value["raw_outputs"]["fixture"] = {"stdout": "", "stderr": "", "returncode": None}
    result = metrics.build_receipt(
        files=FILES, language="python", context=CONTEXT, collection=value
    )
    metrics.collection_artifact(result, value)


def test_report_shape_bound_accepts_metric_records_but_remains_finite():
    from codequalitybench.pilot.benchmark_report_inputs import (
        MAX_JSON_ITEMS,
        ReportInputError,
        _validate_json_shape,
    )

    _validate_json_shape({"findings": [0] * 5000})
    with pytest.raises(ReportInputError, match="item count"):
        _validate_json_shape({"findings": [0] * MAX_JSON_ITEMS})


def test_receipt_is_repeatable_and_binds_exact_source_and_tool_configuration():
    value = receipt()
    assert metrics.canonical(value) == metrics.canonical(receipt())
    metrics.validate_receipt(value, files=FILES, context=CONTEXT)
    changed = deepcopy(collection())
    changed["tools"]["fixture"]["configuration"]["rules"] = ["different"]
    assert (
        metrics.build_receipt(
            files=FILES, language="python", context=CONTEXT, collection=changed
        )["id"]
        != value["id"]
    )
    with pytest.raises(ValueError, match="source"):
        metrics.validate_receipt(
            value, files={"sample.py": FILES["sample.py"] + "# changed\n"}
        )
    changed = deepcopy(value)
    changed["metrics"]["physical_loc"]["value"] = 0
    with pytest.raises(ValueError, match="identity"):
        metrics.validate_receipt(changed)


def test_missing_baseline_is_not_empty_baseline_and_churn_is_exact():
    assert receipt()["churn"]["state"] == "not_requested"
    fresh = receipt(baseline={})
    assert fresh["churn"]["value"]["added_lines"] == 4
    assert fresh["baseline_digest"] != receipt()["baseline_digest"]
    same = receipt(baseline=FILES, baseline_collection=collection())
    assert same["churn"]["value"]["added_lines"] == 0
    assert same["deltas"]["physical_loc"]["value"] == 0


def test_missingness_and_nonfinite_values_are_not_zero():
    value = receipt()
    assert value["metrics"]["cognitive_complexity"]["state"] == "unsupported"
    assert value["metrics"]["cognitive_complexity"]["value"] is None
    for invalid in (float("nan"), float("inf")):
        data = collection()
        data["metrics"]["physical_loc"]["value"] = invalid
        with pytest.raises(ValueError):
            metrics.build_receipt(
                files=FILES, language="python", context=CONTEXT, collection=data
            )
    data = collection()
    data["metrics"]["physical_loc"].update(state="error", value=0)
    with pytest.raises(ValueError, match="missing"):
        metrics.build_receipt(
            files=FILES, language="python", context=CONTEXT, collection=data
        )


def test_selection_is_language_keyed_excludes_vendor_and_rejects_unsafe_paths():
    selected, excluded = metrics.select_sources(
        {
            "main.ts": "export const x = 1;",
            "vendor/a.ts": "bad",
            "build/a.ts": "bad",
            "src/build/a.ts": "export const nested = 1;",
            "config.json": "{}",
        },
        "typescript",
    )
    assert list(selected) == ["main.ts", "src/build/a.ts"]
    assert set(excluded) == {"vendor/a.ts", "build/a.ts", "config.json"}
    for path in ("../outside.py", "/absolute.py", "a\\b.py", "-option.py"):
        with pytest.raises(ValueError, match="path"):
            metrics.select_sources({path: "pass"}, "python")


def test_ranges_and_tool_links_are_validated():
    data = collection()
    data["metrics"]["physical_loc"]["ranges"][0]["end_line"] = 900
    with pytest.raises(ValueError, match="range"):
        metrics.build_receipt(
            files=FILES, language="python", context=CONTEXT, collection=data
        )
    data = collection()
    data["metrics"]["physical_loc"]["tool"] = "absent"
    with pytest.raises(ValueError, match="tool"):
        metrics.build_receipt(
            files=FILES, language="python", context=CONTEXT, collection=data
        )


def test_collection_artifact_retains_raw_digests_without_volatile_receipt_identity():
    data = collection()
    first = metrics.build_receipt(
        files=FILES, language="python", context=CONTEXT, collection=data
    )
    original = metrics.collection_artifact(first, data)
    data["raw_outputs"]["fixture"]["stderr"] = "elapsed=0.1s"
    second = metrics.build_receipt(
        files=FILES, language="python", context=CONTEXT, collection=data
    )
    assert first == second
    assert original != metrics.collection_artifact(second, data)
    assert original["receipt_id"] == first["id"]


def test_typescript_source_and_dependency_classification():
    from codequalitybench.quality.classification import _classify

    assert _classify("src/scheduler.ts", "typescript")[0] == "source"
    assert _classify("package-lock.json", "typescript")[0] == "dependency"
    assert _classify("node_modules/pkg/index.ts", "typescript")[0] == "vendored"
    assert _classify("src/scheduler.test.ts", "typescript")[0] == "test"


def test_core_consumes_source_bound_analyzer_receipt_without_changing_failed_gate(
    tmp_path,
):
    import json
    import shutil
    from pathlib import Path

    from codequalitybench.identity import artifact_content_digest, make_identity
    from codequalitybench.quality import analyze_retained_outcome
    from codequalitybench.quality.models import AnalysisConfiguration

    root = Path(__file__).parents[1] / "tests/fixtures/core-quality/complete/python"
    shutil.copytree(root, tmp_path / "core")
    target = tmp_path / "core"
    manifest = json.loads((target / "manifest.json").read_text())
    manifest["outcome"]["gate_snapshot"].update(
        correctness=False, eligibility="ineligible"
    )
    manifest.pop("expected", None)
    document_path = target / manifest["sources"]["final_workspace"]["logical_path"]
    document = json.loads(document_path.read_text())
    document["files"] = FILES
    document["language_metrics"] = receipt()
    document["language_metrics_context"] = CONTEXT
    document_path.write_bytes(metrics.canonical(document))
    descriptor = manifest["sources"]["final_workspace"]
    descriptor["content_digest"] = artifact_content_digest(document_path.read_bytes())
    descriptor["artifact_id"] = make_identity(
        "evidence-artifact",
        {
            "source_class": "final_workspace",
            "content_digest": descriptor["content_digest"],
        },
    )
    old = manifest["configuration"]
    config = AnalysisConfiguration(
        schema_version="1.0.0",
        analyzer_name=old["analyzer_name"],
        analyzer_version="1.1.0",
        classification_profile_id=old["classification_profile_id"],
        rules=("language-analyzer-receipt:" + receipt()["id"],),
    )
    manifest["configuration"] = config.to_dict()
    (target / "manifest.json").write_bytes(metrics.canonical(manifest))
    result = analyze_retained_outcome(target)
    dimensions = {item.name: item for item in result.receipt.dimensions}
    assert dimensions["language_metrics"].value["id"] == receipt()["id"]
    assert result.receipt.gate_snapshot.correctness is False
    assert b"language_metrics" in result.json_bytes


def test_benchmark_renders_metrics_and_rejects_wrong_source():
    from codequalitybench.pilot.benchmark_report import render_benchmark_report

    record = receipt()
    bundle = {
        "manifest": {"task_id": "invented", "scope": {"stages": 1}},
        "outcome": {
            "stages": [
                {
                    "stage_id": "initial",
                    "source_digest": metrics.digest(FILES["sample.py"].encode()),
                    "language_metrics": record,
                }
            ]
        },
        "grade": {
            "status": "failed",
            "stages": [{"stage_id": "initial", "status": "failed"}],
        },
        "cleanup": {"status": "completed"},
    }
    html = render_benchmark_report(bundle).decode()
    assert "physical_loc" in html
    assert record["id"] in html
    assert "unsupported" in html
    assert "not_requested" in html
    assert "failed" in html
    bundle["outcome"]["stages"][0]["source_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ValueError, match="source"):
        render_benchmark_report(bundle)


def test_judge_packet_gets_blinded_source_bound_metric_citations():
    from test_reference_judging import _file, _input, _producer

    from codequalitybench.pilot import reference_judging as judging

    data = _input()
    files = [_file("sample.py", "source", FILES["sample.py"])]
    data["candidate"]["files"] = files
    data["candidate"]["producer"] = _producer(files)
    context = {
        "task_id": data["task"]["task_id"],
        "lifecycle_id": data["task"]["lifecycle_id"],
        "stage_id": data["stage"]["stage_id"],
        "stage_identity": data["stage"]["stage_identity"],
    }
    data["language_metrics"] = metrics.build_receipt(
        files=FILES, language="python", context=context, collection=collection()
    )
    packet = judging.prepare_packet(data)
    text = packet["masked_payload"]["files"]["analyzer-metrics.txt"]
    assert "physical_loc" in text
    assert "sample.py" not in text
    assert "candidate-001-source" in text
    assert "gpt-9.9-private" not in str(packet["masked_payload"])
    assert (
        "analyzer-metrics.txt"
        in packet["masked_payload"]["response_contract"]["citation_files"]
    )
    assert packet == judging.prepare_packet(data)
    data["candidate"]["files"][0] = _file("sample.py", "source", "pass\n")
    with pytest.raises(ValueError):
        judging.prepare_packet(data)


def test_unknown_gates_use_new_core_version_without_fabricating_failure():
    from dataclasses import replace
    from pathlib import Path

    from codequalitybench.quality.analyzer import analyze_loaded_input
    from codequalitybench.quality.inputs import load_retained_input
    from codequalitybench.quality.models import GateSnapshot, RetainedOutcome

    root = Path(__file__).parents[1] / "tests/fixtures/core-quality/complete/python"
    loaded = load_retained_input(root)
    gate = GateSnapshot(
        correctness=True,
        safety=None,
        eligibility="indeterminate",
        retention="retained",
        maintainability_acceptance="not_evaluated",
    )
    loaded = replace(
        loaded, outcome=RetainedOutcome(loaded.outcome.id, "retained", gate)
    )
    result = analyze_loaded_input(loaded)
    assert result.receipt.schema_version == "1.1.0"
    assert result.report.schema_version == "1.1.0"
    assert result.receipt.gate_snapshot.safety is None
    with pytest.raises(ValueError):
        GateSnapshot(
            correctness=True,
            safety=None,
            eligibility="eligible",
            retention="retained",
            maintainability_acceptance="not_evaluated",
        )


def test_language_receipt_and_unknown_core_gate_have_explicit_schemas():
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator

    root = Path(__file__).parents[1] / "schemas"
    schema = json.loads((root / "language-analyzer-receipt.schema.json").read_text())
    Draft202012Validator(schema).validate(receipt())
    bad = deepcopy(receipt())
    bad["metrics"]["physical_loc"]["state"] = "imagined"
    assert list(Draft202012Validator(schema).iter_errors(bad))


def test_v1_and_v2_language_receipt_schemas_are_closed_and_registered():
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator

    root = Path(__file__).parents[1] / "schemas"
    v1 = json.loads((root / "language-analyzer-receipt.schema.json").read_text())
    v2 = json.loads((root / "language-analyzer-receipt-v2.schema.json").read_text())
    Draft202012Validator.check_schema(v1)
    Draft202012Validator.check_schema(v2)
    Draft202012Validator(v1).validate(receipt())
    Draft202012Validator(v2).validate(repository_receipt())

    v1_extra = deepcopy(receipt())
    v1_extra["analysis_profile"] = {}
    assert list(Draft202012Validator(v1).iter_errors(v1_extra))
    v1_wrong_version = deepcopy(receipt())
    v1_wrong_version["schema_version"] = "language-analyzer-receipt-v2"
    assert list(Draft202012Validator(v1).iter_errors(v1_wrong_version))


def test_repository_receipt_binds_upstream_collection_to_receipt():
    upstream_collection = collection()
    upstream_receipt = metrics.build_receipt(
        files=FILES,
        language="python",
        context=CONTEXT,
        collection=upstream_collection,
    )
    upstream_collection = deepcopy(upstream_collection)
    upstream_collection["metrics"]["physical_loc"]["value"] = 999

    with pytest.raises(ValueError, match="upstream.*observation|metric"):
        repository_receipt(
            upstream_files=FILES,
            upstream_collection=upstream_collection,
            upstream_receipt=upstream_receipt,
            upstream_repository_paths={"sample.py": "package/sample.py"},
        )


def test_repository_receipt_requires_matching_upstream_language():
    upstream_collection = collection()
    upstream_collection["metrics"]["physical_loc"]["ranges"] = []
    upstream_receipt = metrics.build_receipt(
        files=FILES,
        language="go",
        context=CONTEXT,
        collection=upstream_collection,
    )

    with pytest.raises(ValueError, match="language"):
        repository_receipt(
            upstream_files=FILES,
            upstream_collection=upstream_collection,
            upstream_receipt=upstream_receipt,
            upstream_repository_paths={"sample.py": "package/sample.py"},
        )


@pytest.mark.parametrize(
    "upstream_repository_paths",
    [None, {"sample.py": "other/sample.py"}],
)
def test_repository_receipt_requires_exact_upstream_path_scope(
    upstream_repository_paths,
):
    upstream_collection = collection()
    upstream_receipt = metrics.build_receipt(
        files=FILES,
        language="python",
        context=CONTEXT,
        collection=upstream_collection,
    )

    with pytest.raises(ValueError, match="upstream.*path|path.*scope"):
        repository_receipt(
            upstream_files=FILES,
            upstream_collection=upstream_collection,
            upstream_receipt=upstream_receipt,
            upstream_repository_paths=upstream_repository_paths,
        )


def test_repository_profile_language_is_bound_to_receipt_language():
    value = repository_receipt()
    value["analysis_profile"]["language"] = "go"
    value["analysis_profile"]["id"] = metrics.digest(
        metrics.canonical(
            {
                key: item
                for key, item in value["analysis_profile"].items()
                if key != "id"
            }
        )
    )
    value["id"] = metrics.digest(
        metrics.canonical({key: item for key, item in value.items() if key != "id"})
    )

    with pytest.raises(ValueError, match="language"):
        metrics.validate_receipt(value)


def test_a_file_the_submission_added_still_compares_against_upstream():
    def collected(paths: list[str], findings: list[dict]) -> dict:
        configuration = {"flags": ["check"], "source_files": paths}
        return {
            "tools": {"ruff": {"version": "1", "configuration": configuration}},
            "metrics": {
                "lint_findings": {"state": "observed", "value": {"findings": findings}}
            },
        }

    old = {"path": "a.py", "line": 1, "rule": "F401", "message": "unused"}
    new = {"path": "new.py", "line": 3, "rule": "F821", "message": "undefined"}
    upstream = collected(["a.py"], [old])
    scope = metrics.compare_finding_scopes(
        collected(["a.py", "new.py"], [old, new]), upstream
    )["scopes"]["lint_findings"]
    assert scope["state"] == "comparable"
    assert scope["introduced"] == [new] and scope["unchanged"] == [old]
    # A submission that dropped a file upstream had is a different scope.
    dropped = metrics.compare_finding_scopes(collected(["new.py"], [new]), upstream)
    assert dropped["scopes"]["lint_findings"]["state"] == "withheld"


def test_upstream_comparison_state_matches_scope_states():
    value = repository_receipt()
    value["upstream_comparison"]["state"] = "comparable"
    value["id"] = metrics.digest(
        metrics.canonical({key: item for key, item in value.items() if key != "id"})
    )

    with pytest.raises(ValueError, match="comparison state"):
        metrics.validate_receipt(value)


def test_previous_receipt_binds_delta_observations():
    prior = receipt()
    current = receipt(
        baseline=FILES, baseline_collection=collection(), baseline_receipt=prior
    )
    assert current["baseline_receipt_id"] == prior["id"]
    changed = collection()
    changed["metrics"]["physical_loc"]["value"] = 900
    with pytest.raises(ValueError, match="baseline"):
        receipt(baseline=FILES, baseline_collection=changed, baseline_receipt=prior)


def test_typescript_materialization_infers_ts_and_tsx_without_guessing_mixed_languages():
    from codequalitybench.quality.classification import infer_source_language

    assert (
        infer_source_language(["src/a.ts", "src/b.tsx", "package.json"]) == "typescript"
    )
    assert infer_source_language(["a.py", "b.go"]) == "unknown"
    assert infer_source_language(["go.mod"]) == "unknown"


def test_metric_display_is_invariant_to_json_key_order():
    from codequalitybench.quality.language_reporting import _value

    assert _value(
        {"state": "observed", "value": {"count": 5, "total": 84, "max": 40}}
    ) == _value({"state": "observed", "value": {"count": 5, "max": 40, "total": 84}})
