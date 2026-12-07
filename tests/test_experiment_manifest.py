from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from codequalitybench.validation.study_contracts import (
    StudyContractError,
    validate_submission_comparison,
    validate_workflow_neutral_submission,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"

CONTROLLED_PHASE_TREATMENTS = {
    "workflow_comparison": "outer_workflow",
    "model_comparison": "model",
    "harness_comparison": "inner_harness",
}
SHARED_CONTROLS = {
    "task_lifecycle_id",
    "repository_snapshot",
    "environment",
    "tools",
    "permissions",
    "budgets",
}
PHASE_FACTOR_CONTROLS = {
    "workflow_comparison": {"model", "inner_harness"},
    "model_comparison": {"outer_workflow", "inner_harness"},
    "harness_comparison": {"outer_workflow", "model"},
}


def load(name: str) -> dict:
    return json.loads((SCHEMAS / name).read_text())


def phase_rules(experiment: dict) -> dict[str, dict]:
    rules: dict[str, dict] = {}
    for rule in experiment["allOf"]:
        study_kind = rule["if"]["properties"]["study_kind"].get("const")
        if study_kind is not None:
            rules[study_kind] = rule["then"]
    return rules


def test_controlled_phases_bind_exactly_one_phase_specific_treatment() -> None:
    """CHECK-PHASE-TREATMENT and CHECK-STUDY-PHASE."""
    experiment = load("experiment.schema.json")
    rules = phase_rules(experiment)

    assert experiment["properties"]["study_kind"]["enum"] == [
        "workflow_comparison",
        "model_comparison",
        "harness_comparison",
        "interaction_generalization",
    ]
    assert experiment["properties"]["treatment_kind"]["enum"] == [
        "outer_workflow",
        "model",
        "inner_harness",
        "multiple",
    ]
    assert set(CONTROLLED_PHASE_TREATMENTS) <= set(rules)
    for study_kind, treatment_kind in CONTROLLED_PHASE_TREATMENTS.items():
        assert rules[study_kind]["properties"]["treatment_kind"] == {
            "const": treatment_kind
        }

    interaction = rules["interaction_generalization"]
    assert interaction["properties"]["treatment_kind"] == {"const": "multiple"}
    assert {"varied_factors", "interpretation_limit"} <= set(interaction["required"])
    assert experiment["properties"]["varied_factors"]["minItems"] == 2


def test_each_controlled_phase_requires_every_non_treatment_control() -> None:
    """CHECK-FIXED-CONTROLS."""
    experiment = load("experiment.schema.json")
    controls = experiment["properties"]["controls"]
    rules = phase_rules(experiment)

    expected_properties = SHARED_CONTROLS | {
        "outer_workflow",
        "model",
        "inner_harness",
    }
    assert expected_properties <= set(controls["properties"])
    for study_kind, treatment_kind in CONTROLLED_PHASE_TREATMENTS.items():
        required_controls = set(rules[study_kind]["properties"]["controls"]["required"])
        assert required_controls == SHARED_CONTROLS | PHASE_FACTOR_CONTROLS[study_kind]
        assert treatment_kind not in required_controls


def test_run_identity_is_task_lifecycle_plus_replicate_not_execution_history() -> None:
    """CHECK-RUN-IDENTITY."""
    experiment = load("experiment.schema.json")
    required = set(experiment["required"])

    assert {"run_id", "task_lifecycle_id", "replicate_id"} <= required
    assert experiment["properties"]["run_id"]["x-identity-components"] == [
        "task_lifecycle_id",
        "replicate_id",
    ]
    assert "agent_execution_trajectory_id" not in required
    assert "task_trajectory_id" not in experiment["properties"]


def test_seed_is_explicit_technical_repetition_not_run_identity() -> None:
    experiment = load("experiment.schema.json")
    seed = experiment["properties"]["technical_seed"]
    run_components = experiment["properties"]["run_id"]["x-identity-components"]

    assert "technical_seed" in experiment["required"]
    assert seed["type"] == "integer"
    assert seed["minimum"] == 0
    assert "technical_seed" not in run_components
    assert experiment["properties"]["id"] == {
        "pattern": "^ffb:experiment:sha256:[0-9a-f]{64}$",
        "type": "string",
    }


def test_treatment_outcome_identity_extends_but_does_not_mutate_run_identity() -> None:
    """CHECK-OUTCOME-IDENTITY."""
    experiment = load("experiment.schema.json")
    required = set(experiment["required"])

    assert {"treatment_id", "treatment_outcome_id"} <= required
    assert experiment["properties"]["treatment_outcome_id"][
        "x-identity-components"
    ] == [
        "run_id",
        "study_kind",
        "treatment_kind",
        "treatment_id",
        "technical_seed",
    ]
    assert experiment["properties"]["run_id"]["x-identity-components"] == [
        "task_lifecycle_id",
        "replicate_id",
    ]


def submission(kind: str = "artifact_adaptability") -> dict[str, Any]:
    controls = {
        "model": "fixed-extender",
        "harness": "fixed-harness",
        "environment": "sha256:" + "a" * 64,
        "tools": ["bash"],
        "permissions": ["workspace-write"],
        "budgets": {"turns": 20},
        "context": "fresh_stage",
        "human_steering": "none",
    }
    document: dict[str, Any] = {
        "version": "workflow-neutral-submission-v1",
        "repository_snapshot": "ffb:repository-snapshot:sha256:" + "1" * 64,
        "stage_id": "ffb:lifecycle-stage:sha256:" + "2" * 64,
        "stage_prompt_digest": "sha256:" + "3" * 64,
        "final_repository_digest": "sha256:" + "4" * 64,
        "stage_2_disclosure": "sealed_until_authorized_transition",
        "verifier_id": "ffb:verifier:sha256:" + "5" * 64,
        "scoring_id": "ffb:scoring:sha256:" + "6" * 64,
        "comparison": {
            "kind": kind,
            "arms": [
                {"id": "external", "controls": controls},
                {"id": "builtin", "controls": deepcopy(controls)},
            ],
            "unequal_controls": [],
            "matched": True,
            "handoff": "requirements_and_stage_prompt_only"
            if kind == "artifact_adaptability"
            else "declared_workflow_context",
        },
    }
    if kind == "workflow":
        document["comparison"]["treatment_dimensions"] = []
    return document


def test_submission_contract_is_schema_valid_and_rejects_missing_boundaries() -> None:
    schema = load("workflow-neutral-submission.schema.json")
    validator = Draft202012Validator(schema)
    document = submission()
    assert not list(validator.iter_errors(document))
    validate_workflow_neutral_submission(document, schema_root=SCHEMAS)
    for field in (
        "repository_snapshot",
        "stage_prompt_digest",
        "final_repository_digest",
        "verifier_id",
        "scoring_id",
        "stage_2_disclosure",
    ):
        invalid = dict(document)
        del invalid[field]
        assert list(validator.iter_errors(invalid)), field
        with pytest.raises(StudyContractError):
            validate_workflow_neutral_submission(invalid, schema_root=SCHEMAS)
    validate_submission_comparison(document)


@pytest.mark.parametrize(
    "field,value",
    [
        ("model", "other-model"),
        ("budgets", {"turns": 10}),
    ],
)
def test_unequal_controls_cannot_be_called_matched(field: str, value: object) -> None:
    document = submission("workflow")
    document["comparison"]["arms"][1]["controls"][field] = value
    with pytest.raises(StudyContractError, match="unequal_controls"):
        validate_submission_comparison(document)
    document["comparison"]["unequal_controls"] = [field]
    with pytest.raises(StudyContractError, match="matched"):
        validate_submission_comparison(document)
    document["comparison"]["matched"] = False
    validate_submission_comparison(document)


def test_artifact_handoff_requires_fresh_fixed_extender_and_workflow_declares_context() -> (
    None
):
    document = submission()
    document["comparison"]["arms"][0]["controls"]["context"] = "producer_trace"
    with pytest.raises(StudyContractError, match="fresh"):
        validate_submission_comparison(document)
    workflow = submission("workflow")
    validate_submission_comparison(workflow)
    workflow["comparison"]["handoff"] = "requirements_and_stage_prompt_only"
    with pytest.raises(StudyContractError, match="handoff"):
        validate_submission_comparison(workflow)


@pytest.mark.parametrize(
    "field",
    [
        "model",
        "harness",
        "environment",
        "tools",
        "permissions",
        "budgets",
        "context",
        "human_steering",
    ],
)
def test_submission_requires_each_arm_control(field: str) -> None:
    document = submission()
    del document["comparison"]["arms"][1]["controls"][field]
    with pytest.raises(StudyContractError):
        validate_workflow_neutral_submission(document, schema_root=SCHEMAS)


def test_submission_rejects_duplicate_arm_identity() -> None:
    document = submission()
    document["comparison"]["arms"][1]["id"] = "external"
    with pytest.raises(StudyContractError, match="arm IDs"):
        validate_workflow_neutral_submission(document, schema_root=SCHEMAS)


def test_standalone_portable_submission_needs_no_comparison() -> None:
    document = submission()
    del document["comparison"]
    validate_workflow_neutral_submission(document, schema_root=SCHEMAS)


def test_declared_workflow_context_treatment_can_be_matched() -> None:
    document = submission("workflow")
    comparison = document["comparison"]
    comparison["arms"][1]["controls"]["context"] = "compacted"
    comparison["treatment_dimensions"] = ["context"]
    comparison["unequal_controls"] = []
    comparison["matched"] = True
    validate_workflow_neutral_submission(document, schema_root=SCHEMAS)
    comparison["arms"][1]["controls"]["budgets"] = {"turns": 10}
    with pytest.raises(StudyContractError, match="unequal_controls"):
        validate_workflow_neutral_submission(document, schema_root=SCHEMAS)
    comparison["unequal_controls"] = ["budgets"]
    comparison["matched"] = False
    validate_workflow_neutral_submission(document, schema_root=SCHEMAS)


def test_declared_harness_and_context_workflow_treatment_can_be_matched() -> None:
    document = submission("workflow")
    comparison = document["comparison"]
    comparison["treatment_dimensions"] = ["harness", "context"]
    comparison["arms"][1]["controls"]["harness"] = "alternate-harness"
    comparison["arms"][1]["controls"]["context"] = "compacted"
    validate_workflow_neutral_submission(document, schema_root=SCHEMAS)
    comparison["arms"][1]["controls"]["model"] = "different-model"
    with pytest.raises(StudyContractError, match="unequal_controls"):
        validate_workflow_neutral_submission(document, schema_root=SCHEMAS)


def test_artifact_extender_cannot_change_between_arms() -> None:
    document = submission()
    document["comparison"]["arms"][1]["controls"]["model"] = "different"
    document["comparison"]["unequal_controls"] = ["model"]
    document["comparison"]["matched"] = False
    with pytest.raises(StudyContractError, match="fixed"):
        validate_workflow_neutral_submission(document, schema_root=SCHEMAS)
