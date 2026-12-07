from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from codequalitybench.identity import (
    CREDIT_IDENTITY_KINDS,
    IdentityError,
    is_immutable_revision,
    make_comparison_run_identity,
    make_identity,
    make_treatment_outcome_identity,
    verify_identity,
)
from codequalitybench.validation.compatibility import (
    CompatibilityContractError,
    evaluate_compatibility,
    validate_compatibility_matrix,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"
FORBIDDEN_REQUIRED_FIELDS = {
    "harbor",
    "pier",
    "swebench",
    "locus",
    "python",
    "provider",
}
T014_NON_CANONICAL_REQUIRED_FIELDS = {
    "aws",
    "harbor",
    "oauth",
    "principal",
    "lease",
    "budget",
    "cleanup",
    "reaper",
    "resource_absence",
}
ADAPTER_SCHEMA_NAMES = {
    "cloud-runner-admission",
    "cloud-runner-artifact",
    "cloud-runner-policy",
}
PRIVATE_HARBOR_SCHEMA_NAMES = {
    "private-harbor-authority",
    "private-harbor-run-artifact",
    "private-harbor-run-request",
}
CANONICAL_SCHEMA_BYTE_DIGESTS = {
    "experiment.schema.json": "b9a78d528216831bbeec20f1e79ed8475352d1e86b368a6c8b4ef17a0114a460",
    "result.schema.json": "135ee14f698e6290d17d45222a65bc1ef24091bc97ed797ebf5475fab64b98e3",
    "scoring.schema.json": "a044a90149ebe9042c2a7fdfff52480fe22deb751ee185540d5a631ec3d582cc",
    "task-lifecycle.schema.json": "574e5aada92836ddb18dd2c9396b13ed0a738ced89bb263bbb66ce6799bced0b",
    "task.schema.json": "c1f01dadda59fdf4d8bc8b8f5c69c77983b359a90cba5c50a01708fadaccc430",
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text())


def _walk_json(value: object):
    yield value
    if isinstance(value, dict):
        for item in value.values():
            yield from _walk_json(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_json(item)


def _required_field_names(value: object):
    if isinstance(value, dict):
        required = value.get("required")
        if isinstance(required, list):
            yield from (item for item in required if isinstance(item, str))
        for item in value.values():
            yield from _required_field_names(item)
    elif isinstance(value, list):
        for item in value:
            yield from _required_field_names(item)


def test_schema_registry_is_complete_and_language_neutral() -> None:
    registry = load_json(SCHEMAS / "registry.json")
    registered_paths = {entry["path"] for entry in registry["schemas"]}
    schema_paths = {path.name for path in SCHEMAS.glob("*.schema.json")}

    assert registry["canonical"] is True
    assert registry["runtime_neutral"] is True
    assert registry["language_neutral"] is True
    assert registered_paths == schema_paths
    adapter_entries = {
        entry["name"]: entry for entry in registry["schemas"] if entry["adapter_only"]
    }
    assert {
        name: entry["contract_scope"] for name, entry in adapter_entries.items()
    } == {
        "cloud-runner-admission": "non-canonical-runtime-policy",
        "cloud-runner-artifact": "non-canonical-runtime-policy",
        "cloud-runner-policy": "non-canonical-runtime-policy",
        "diagnostic-rating-profile": "non-canonical-diagnostic-presentation",
        "harbor-ec2-activation-approval": "non-canonical-runtime-policy",
        "harbor-ec2-activation-manifest": "non-canonical-runtime-policy",
        "harbor-ec2-activation-policy": "non-canonical-runtime-policy",
        "harbor-ec2-activation-policy-v2": "non-canonical-runtime-policy",
        "practical-oauth-chain": "non-canonical-runtime-policy",
        "private-harbor-authority": "non-canonical-private-operator-authority",
        "private-harbor-run-artifact": "non-canonical-private-operator-artifact",
        "private-harbor-run-request": "non-canonical-private-operator-request",
        "repository-task-package": "non-canonical-repository-task-package",
    }
    assert all(
        entry["adapter_only"] is False
        for entry in registry["schemas"]
        if entry["name"] not in adapter_entries
    )


def test_pilot_package_is_the_only_new_schema() -> None:
    registry = load_json(SCHEMAS / "registry.json")
    entries = {entry["name"]: entry for entry in registry["schemas"]}
    package = load_json(SCHEMAS / "study-package.schema.json")

    assert entries["pilot-study-package"] == {
        "adapter_only": False,
        "name": "pilot-study-package",
        "path": "study-package.schema.json",
        "version": "1.0.0",
    }
    assert package["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert package["additionalProperties"] is False
    assert package["properties"]["non_executable"] == {"const": True}
    assert package["properties"]["governance"]["$ref"] == "#/$defs/governance"
    assert not {
        "authorization",
        "baseline-profile",
        "repository-revision",
        "result",
        "schedule",
    } & set(package["properties"])


def test_every_registered_schema_is_draft_2020_12_and_runner_neutral() -> None:
    registry = load_json(SCHEMAS / "registry.json")

    for entry in registry["schemas"]:
        document = load_json(SCHEMAS / entry["path"])
        assert document["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert not set(document.get("required", [])) & FORBIDDEN_REQUIRED_FIELDS


def test_t014_noncanonical_runtime_concepts_never_become_canonical_required_meaning() -> (
    None
):
    registry = load_json(SCHEMAS / "registry.json")
    required = {
        field
        for entry in registry["schemas"]
        if not entry["adapter_only"]
        for field in _required_field_names(load_json(SCHEMAS / entry["path"]))
    }
    assert not {
        field
        for field in required
        if field.lower() in T014_NON_CANONICAL_REQUIRED_FIELDS
    }

    assert load_json(SCHEMAS / "task-lifecycle.schema.json")["required"] == [
        "id",
        "schema_version",
        "repository_snapshot_id",
        "seal_policy",
        "stage_ids",
        "non_executable",
    ]
    assert load_json(SCHEMAS / "lifecycle-stage.schema.json")["required"] == [
        "id",
        "schema_version",
        "sequence",
        "stage_kind",
        "visibility",
        "instruction",
        "verifier_id",
        "cumulative",
        "non_executable",
    ]


def test_t014_cloud_runner_schemas_are_v2_adapter_only_and_retain_v1_contracts() -> (
    None
):
    registry = load_json(SCHEMAS / "registry.json")
    entries = {entry["name"]: entry for entry in registry["schemas"]}
    assert set(ADAPTER_SCHEMA_NAMES) <= set(entries)
    for name in ADAPTER_SCHEMA_NAMES:
        entry = entries[name]
        document = load_json(SCHEMAS / entry["path"])
        assert entry["adapter_only"] is True
        assert entry["version"] == "2.0.0"
        assert document["x-contract-version"] == "2.0.0"
        assert document["x-local-references-only"] is True
        assert any(
            node.get("const") == "1.0.0"
            for node in _walk_json(document)
            if isinstance(node, dict)
        )


def test_private_harbor_run_is_absent_from_public_and_canonical_contract_surfaces() -> (
    None
):
    registry = load_json(SCHEMAS / "registry.json")
    entries = {entry["name"]: entry for entry in registry["schemas"]}
    private_documents = {
        name: load_json(SCHEMAS / entries[name]["path"])
        for name in PRIVATE_HARBOR_SCHEMA_NAMES
    }

    assert all(entries[name]["adapter_only"] is True for name in private_documents)
    assert {entries[name]["contract_scope"] for name in private_documents} == {
        "non-canonical-private-operator-authority",
        "non-canonical-private-operator-artifact",
        "non-canonical-private-operator-request",
    }

    private_text = json.dumps(private_documents, sort_keys=True).lower()
    for runtime_concept in (
        "private-harbor",
        "ec2-instance",
        "chatgpt-oauth",
        "externally_issued",
        "infrastructure_cost",
        "termination",
        "resource-absence",
    ):
        assert runtime_concept in private_text

    canonical_text = json.dumps(
        {path: load_json(SCHEMAS / path) for path in CANONICAL_SCHEMA_BYTE_DIGESTS},
        sort_keys=True,
    ).lower()
    for runtime_concept in (
        "private-harbor",
        "ec2-instance",
        "chatgpt-oauth",
        "externally_issued",
        "resource-absence",
    ):
        assert runtime_concept not in canonical_text


def test_t041_private_contracts_cannot_redefine_canonical_benchmark_meaning() -> None:
    registry = load_json(SCHEMAS / "registry.json")
    entries = {entry["name"]: entry for entry in registry["schemas"]}

    for name in PRIVATE_HARBOR_SCHEMA_NAMES:
        document = load_json(SCHEMAS / entries[name]["path"])
        assert document.get("additionalProperties", False) is False
        assert not {
            "tasks",
            "lifecycles",
            "treatments",
            "controls",
            "scores",
            "results",
        } & set(document.get("properties", {}))
        assert not {
            "task",
            "taskLifecycle",
            "treatment",
            "control",
            "score",
            "result",
        } & set(document.get("$defs", {}))
        for node in _walk_json(document):
            if isinstance(node, dict) and "$ref" in node:
                assert str(node["$ref"]).startswith("#/")

    request = load_json(SCHEMAS / "private-harbor-run-request.schema.json")
    assert request["properties"]["task"]["$ref"] == "#/$defs/exactSelection"


def test_t041_selected_canonical_schema_bytes_remain_unchanged() -> None:
    assert {
        path: hashlib.sha256((SCHEMAS / path).read_bytes()).hexdigest()
        for path in CANONICAL_SCHEMA_BYTE_DIGESTS
    } == CANONICAL_SCHEMA_BYTE_DIGESTS


def test_signed_credit_contracts_are_local_canonical_and_runtime_neutral() -> None:
    registry = load_json(SCHEMAS / "registry.json")
    entries = {entry["path"]: entry for entry in registry["schemas"]}
    credit_paths = {
        "credit-accounting-evidence.schema.json",
        "credit-allocation-receipt.schema.json",
        "credit-ledger.schema.json",
        "credit-maximum-debit-allowance.schema.json",
    }

    assert set(registry["signed_credit_identity_kinds"]) == CREDIT_IDENTITY_KINDS
    for path in credit_paths:
        entry = entries[path]
        assert entry["adapter_only"] is False
        assert entry["version"] == "1.0.0"
        document = load_json(SCHEMAS / path)
        assert document["x-local-references-only"] is True
        assert document["x-neutrality"] == {
            "runner": False,
            "cloud": False,
            "provider_client": False,
            "storage_engine": False,
        }
        serialized = json.dumps(document, sort_keys=True).lower()
        for forbidden in (
            "boto3",
            "cloud sdk",
            "harbor client",
            "oauth client",
            "postgresql",
            "python object",
            "runner handle",
            "sqlite",
        ):
            assert forbidden not in serialized

        for node in _walk_json(document):
            if isinstance(node, dict) and "$ref" in node:
                assert str(node["$ref"]).startswith("#/")


def test_registry_versions_and_legacy_dispositions_are_explicit() -> None:
    """CHECK-SEMANTIC-COMPATIBILITY."""
    registry = load_json(SCHEMAS / "registry.json")
    entries = {entry["name"]: entry for entry in registry["schemas"]}

    assert entries["experiment"]["version"] == "2.0.0"
    assert entries["task"]["version"] == "2.0.0"
    assert entries["task-lifecycle"]["version"] == "1.0.0"
    assert entries["lifecycle-stage"]["version"] == "1.0.0"
    assert entries["agent-execution-trajectory"]["version"] == "1.0.0"

    compatibility = registry["compatibility"]
    identity_contract = registry["identity_contract"]
    assert identity_contract == {
        "canonicalization": "utf8-json-sorted-keys-no-whitespace-no-nonfinite",
        "digest": "sha256",
        "domain_separation": "ffb:<kind>:sha256:<digest>",
        "identity_field_excluded": "id",
        "collision_disposition": "fail_closed_manual_investigation",
        "version": "1.0.0",
    }
    matrix = registry["compatibility_matrix"]
    assert matrix["mixed_version_default"] == "reject_unless_explicitly_listed"
    assert matrix["deterministic_failure_code"] == "FFB-SCHEMA-COMPATIBILITY"
    assert matrix["supported"]
    assert matrix["rejected"]
    assert compatibility["legacy_task_trajectory_field"]["disposition"] == (
        "governed_translation"
    )
    assert compatibility["legacy_task_trajectory_field"]["replacement"] == (
        "task_lifecycle_id"
    )
    assert compatibility["legacy_trajectory_schema"]["disposition"] == "frozen"
    assert compatibility["legacy_trajectory_schema"]["replacement"] == (
        "task-lifecycle.schema.json"
    )
    assert compatibility["legacy_trajectory_stage_schema"]["replacement"] == (
        "lifecycle-stage.schema.json"
    )
    assert (
        compatibility["legacy_trajectory_as_execution_provenance"]["disposition"]
        == "rejected"
    )


def test_every_listed_compatibility_pair_has_executable_conformance() -> None:
    registry = load_json(SCHEMAS / "registry.json")
    matrix = registry["compatibility_matrix"]
    validate_compatibility_matrix(matrix)

    for pair in matrix["supported"]:
        provenance = None
        if translation := pair.get("translation"):
            provenance = {
                "source_id": "ffb:legacy-record:sha256:" + "1" * 64,
                "target_id": "ffb:canonical-record:sha256:" + "2" * 64,
                "translation": translation,
            }
            provenance["id"] = make_identity("schema-translation", provenance)
        decision = evaluate_compatibility(
            matrix,
            producer=pair["producer"],
            consumer=pair["consumer"],
            translation_provenance=provenance,
        )
        assert decision.accepted
        assert decision.translation == pair.get("translation")
        assert decision.diagnostic_code is None

    for pair in matrix["rejected"]:
        decision = evaluate_compatibility(
            matrix,
            producer=pair["producer"],
            consumer=pair["consumer"],
        )
        assert not decision.accepted
        assert decision.diagnostic_code == matrix["deterministic_failure_code"]
        assert decision.reason == pair["reason"]


def test_unlisted_mixed_version_pair_is_rejected_deterministically() -> None:
    matrix = load_json(SCHEMAS / "registry.json")["compatibility_matrix"]

    decision = evaluate_compatibility(
        matrix,
        producer="task.schema.json 1.x",
        consumer="task.schema.json 2.0.0",
    )

    assert not decision.accepted
    assert decision.diagnostic_code == "FFB-SCHEMA-COMPATIBILITY"
    assert decision.reason == "reject_unless_explicitly_listed"


def test_governed_translation_requires_immutable_identity_provenance() -> None:
    matrix = load_json(SCHEMAS / "registry.json")["compatibility_matrix"]

    with pytest.raises(CompatibilityContractError, match="translation provenance"):
        evaluate_compatibility(
            matrix,
            producer="trajectory.schema.json 1.x",
            consumer="task-lifecycle.schema.json 1.0.0",
        )


def test_future_tier_counts_are_exact_and_non_runnable() -> None:
    tiers = load_json(SCHEMAS / "tier-manifest.schema.json")

    assert tiers["properties"]["status"]["const"] == "future_only"
    assert tiers["properties"]["tiers"]["const"] == [
        {"name": "Smoke", "trajectories": 4},
        {"name": "Core", "trajectories": 12},
        {"name": "Full", "trajectories": 24},
    ]


def test_example_snapshot_identity_is_stable_and_immutable() -> None:
    snapshot = {
        "schema_version": "1.0.0",
        "source_type": "invented",
        "repository": None,
        "revision": "invented:contract-vector:v1",
        "content_digest": "sha256:" + "0" * 64,
        "license_disposition": "not_applicable",
        "mutable": False,
    }
    snapshot["id"] = make_identity("repository-snapshot", snapshot)
    revision = snapshot["revision"]

    assert isinstance(revision, str)
    assert snapshot["id"] == (
        "ffb:repository-snapshot:sha256:"
        "5591d182cb295e9734ffbcabf6a56fedc587bdd5aed8737ced6db9e83a5f45d0"
    )
    assert is_immutable_revision(revision)
    assert verify_identity(snapshot, expected_kind="repository-snapshot")


def test_comparison_run_identity_is_deterministic_and_treatment_independent() -> None:
    lifecycle_id = "ffb:task-lifecycle:sha256:" + "1" * 64

    first = make_comparison_run_identity(lifecycle_id, "replicate-0001")
    second = make_comparison_run_identity(lifecycle_id, "replicate-0001")

    assert first == second
    assert first == (
        "ffb:comparison-run:sha256:"
        "1bee10b6b18c73b39e6f6befb9706608eda8b0667b9fb081360bbdefc5885d34"
    )
    assert first.startswith("ffb:comparison-run:sha256:")
    assert first != make_comparison_run_identity(lifecycle_id, "replicate-0002")
    with pytest.raises(IdentityError, match="task-lifecycle"):
        make_comparison_run_identity(
            "ffb:agent-execution-trajectory:sha256:" + "1" * 64,
            "replicate-0001",
        )
    with pytest.raises(IdentityError, match="task-lifecycle"):
        make_comparison_run_identity(None, "replicate-0001")  # type: ignore[arg-type]


def test_treatment_outcome_identity_is_deterministic_and_run_preserving() -> None:
    run_id = make_comparison_run_identity(
        "ffb:task-lifecycle:sha256:" + "2" * 64,
        "replicate-0001",
    )
    treatment_id = "ffb:outer-workflow:sha256:" + "3" * 64

    first = make_treatment_outcome_identity(
        run_id,
        study_kind="workflow_comparison",
        treatment_kind="outer_workflow",
        treatment_id=treatment_id,
        technical_seed=0,
    )
    second = make_treatment_outcome_identity(
        run_id,
        study_kind="workflow_comparison",
        treatment_kind="outer_workflow",
        treatment_id=treatment_id,
        technical_seed=0,
    )

    assert first == second
    assert first == (
        "ffb:treatment-outcome:sha256:"
        "c2d5ddcb06b8b0be9138df22a52adb3a7cf5956f52798eb72fd8d35804b04d2c"
    )
    assert first.startswith("ffb:treatment-outcome:sha256:")
    assert run_id == make_comparison_run_identity(
        "ffb:task-lifecycle:sha256:" + "2" * 64,
        "replicate-0001",
    )
    assert first != make_treatment_outcome_identity(
        run_id,
        study_kind="workflow_comparison",
        treatment_kind="outer_workflow",
        treatment_id="ffb:outer-workflow:sha256:" + "4" * 64,
        technical_seed=0,
    )
    assert first != make_treatment_outcome_identity(
        run_id,
        study_kind="workflow_comparison",
        treatment_kind="outer_workflow",
        treatment_id=treatment_id,
        technical_seed=1,
    )
    with pytest.raises(IdentityError, match="comparison-run"):
        make_treatment_outcome_identity(
            "ffb:agent-execution-trajectory:sha256:" + "5" * 64,
            study_kind="workflow_comparison",
            treatment_kind="outer_workflow",
            treatment_id=treatment_id,
            technical_seed=0,
        )
    with pytest.raises(IdentityError, match="technical_seed"):
        make_treatment_outcome_identity(
            run_id,
            study_kind="workflow_comparison",
            treatment_kind="outer_workflow",
            treatment_id=treatment_id,
            technical_seed=-1,
        )
