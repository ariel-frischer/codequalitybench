from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from codequalitybench.adapters.harbor.contract import CONTRACT
from codequalitybench.pilot.cloud_policy import validate_cloud_runner_policy


class ExportError(ValueError):
    pass


def export_static(
    task: dict[str, Any],
    trajectory: dict[str, Any],
    verifier: dict[str, Any],
    *,
    result_dimensions: list[str],
    cloud_proposal: Mapping[str, Any],
) -> dict[str, Any]:
    """Translate canonical metadata without invoking Harbor or any runtime."""
    if task.get("kind") != "benchmark_task":
        raise ExportError("illustrative mocks are not exportable")
    if (
        task.get("evaluation_eligible") is not True
        or task.get("non_executable") is not False
    ):
        raise ExportError(
            "only a future explicitly eligible canonical task may be exported"
        )
    stage_ids = trajectory.get("stages")
    visibility = trajectory.get("stage_visibility")
    if not isinstance(stage_ids, list) or not isinstance(visibility, list):
        raise ExportError("trajectory preservation metadata is incomplete")
    canonical = {
        "canonical_task_id": task.get("id"),
        "repository_snapshot_id": task.get("snapshot_id"),
        "stage_ids": stage_ids,
        "stage_visibility": visibility,
        "verifier_id": verifier.get("id"),
        "result_dimensions": result_dimensions,
    }
    if any(canonical.get(name) is None for name in CONTRACT.preserved_fields):
        raise ExportError("canonical preservation field is missing")
    decision = validate_cloud_runner_policy(cloud_proposal)
    if not decision.eligible:
        raise ExportError(f"cloud proposal denied: {decision.code}")
    environment = cloud_proposal["environment"]
    controller = cloud_proposal["controller"]
    topology = cloud_proposal["topology"]
    policy = cloud_proposal["policy"]
    assert isinstance(environment, Mapping)
    assert isinstance(controller, Mapping)
    assert isinstance(topology, Mapping)
    assert isinstance(policy, Mapping)
    return {
        "canonical": canonical,
        "adapter_only": {
            "adapter_owner": CONTRACT.adapter_owner,
            "target_format": CONTRACT.target_format,
            "adapter_version": CONTRACT.adapter_version,
            "package_layout": "task.toml + instruction.md + environment/ + tests/",
            "runtime_status": CONTRACT.runtime_status,
            "harbor_version": CONTRACT.harbor_version,
            "ec2_environment_class": CONTRACT.ec2_environment_class,
            "mini_swe_agent_version": CONTRACT.mini_swe_agent_version,
            "controller_role": CONTRACT.controller_role,
            "broker_topology_id": topology["id"],
            "base_environment_provider": CONTRACT.base_environment_provider,
            "base_environment_id": environment["id"],
            "sandbox_credential_posture": CONTRACT.sandbox_credential_posture,
            "credential_owner": CONTRACT.credential_owner,
            "cloud_runner_policy_id": policy["id"],
            "auth_mode": CONTRACT.auth_mode,
            "api_billing_allowed": CONTRACT.api_billing_allowed,
            "controller_declaration": deepcopy(dict(controller)),
            "base_environment_declaration": deepcopy(dict(environment)),
            "safe_constructor_fields": CONTRACT.safe_constructor_fields,
            "forbidden_constructor_defaults": CONTRACT.forbidden_constructor_defaults,
            "reviewed_lifecycle_surface": CONTRACT.reviewed_lifecycle_surface,
            "lifecycle_termination_semantics": (
                CONTRACT.lifecycle_termination_semantics
            ),
        },
    }
