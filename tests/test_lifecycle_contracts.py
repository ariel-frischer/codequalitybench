from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"


def load(name: str) -> dict:
    return json.loads((SCHEMAS / name).read_text())


def test_task_lifecycle_owns_ordered_sealed_software_change_semantics() -> None:
    """CHECK-LIFECYCLE-SEMANTICS."""
    lifecycle = load("task-lifecycle.schema.json")
    stage = load("lifecycle-stage.schema.json")

    assert {
        "id",
        "schema_version",
        "repository_snapshot_id",
        "seal_policy",
        "stage_ids",
        "non_executable",
    } <= set(lifecycle["required"])
    assert lifecycle["properties"]["stage_ids"]["minItems"] == 1
    assert lifecycle["properties"]["stage_ids"]["uniqueItems"] is True
    assert lifecycle["properties"]["seal_policy"]["const"] == (
        "withhold_sealed_stages_until_declared_disclosure"
    )

    assert {"sequence", "stage_kind", "visibility", "verifier_id"} <= set(
        stage["required"]
    )
    assert stage["properties"]["visibility"]["enum"] == [
        "visible",
        "sealed",
        "disclosed",
        "recovery",
    ]
    assert stage["properties"]["stage_kind"]["enum"] == [
        "initial",
        "future_change",
        "recovery",
    ]
    result_stage_kind = load("result.schema.json")["properties"][
        "maintainer_acceptance"
    ]["properties"]["assessments"]["items"]["properties"]["stage_kind"]["enum"]
    assert result_stage_kind == stage["properties"]["stage_kind"]["enum"]
    result_stage_id = load("result.schema.json")["properties"]["stage_outcomes"][
        "items"
    ]["properties"]["lifecycle_stage_id"]
    assert result_stage_id == {
        "pattern": "^ffb:lifecycle-stage:sha256:[0-9a-f]{64}$",
        "type": "string",
    }
    sealed_rule = stage["allOf"][0]
    assert sealed_rule["if"]["properties"]["visibility"] == {"const": "sealed"}
    assert "disclosure_checkpoint" in sealed_rule["then"]["required"]


def test_agent_execution_trajectory_is_outcome_provenance_not_run_identity() -> None:
    """CHECK-EXECUTION-TRAJECTORY."""
    trajectory = load("agent-execution-trajectory.schema.json")

    assert {
        "id",
        "schema_version",
        "treatment_outcome_id",
        "identity_role",
        "events",
    } <= set(trajectory["required"])
    assert trajectory["properties"]["identity_role"] == {"const": "provenance_only"}
    assert trajectory["properties"]["events"]["minItems"] == 1
    assert trajectory["x-excluded-identity-roles"] == [
        "task_lifecycle",
        "comparison_run",
        "replicate",
        "treatment",
        "treatment_outcome",
    ]
    assert "task_lifecycle_id" not in trajectory["properties"]
    assert "run_id" not in trajectory["properties"]
