"""Static Harbor adapter ownership declarations.

This module contains metadata only. It does not import or invoke Harbor, AWS,
mini-SWE-agent, containers, model providers, credentials, or benchmark runners.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class HarborExportContract:
    adapter_version: str = "2.0.0"
    target_format: str = "harbor-shaped-static-package"
    runtime_status: str = "declarations-and-validation-only"
    harbor_version: str = "0.22.0"
    ec2_environment_class: str = "harbor.environments.ec2.EC2Environment"
    mini_swe_agent_version: str = "2.4.6"
    controller_role: str = "external-mini-swe-agent-controller"
    base_environment_provider: str = "amazon-ec2"
    sandbox_credential_posture: str = "credential-free"
    adapter_owner: str = "factoryflowbench-harbor-adapter"
    credential_owner: str = "trusted-coordinator-broker"
    safe_constructor_fields: tuple[str, ...] = (
        "environment_dir",
        "environment_name",
        "session_id",
        "trial_paths",
        "task_env_config",
        "region",
        "ami_id",
        "instance_type",
        "subnet_id",
        "security_group_ids",
        "key_name",
        "ssh_key_path",
        "ssh_user",
        "aws_profile",
        "launch_mode",
        "instance_id",
        "use_public_ip",
        "root_volume_size_gb",
        "root_volume_type",
        "root_device_name",
        "iam_instance_profile",
        "tags",
        "bootstrap_docker",
        "ssh_port",
        "ssh_connect_timeout_sec",
        "docker_ready_timeout_sec",
        "instance_ready_timeout_sec",
        "compose_up_timeout_sec",
        "strict_host_key_checking",
        "ssh_known_hosts_path",
    )
    forbidden_constructor_defaults: tuple[str, ...] = (
        "aws_profile",
        "iam_instance_profile",
        "use_public_ip",
        "launch_mode",
        "instance_id",
        "bootstrap_docker",
        "root_device_name",
    )
    reviewed_lifecycle_surface: tuple[str, ...] = (
        "type",
        "resource_capabilities",
        "capabilities",
        "preflight",
        "start",
        "exec",
        "upload_file",
        "upload_dir",
        "download_file",
        "download_dir",
        "terminate",
    )
    lifecycle_termination_semantics: str = "terminate-not-stop"
    auth_mode: str = "chatgpt-oauth"
    api_billing_allowed: bool = False
    canonical_ownership: str = "runner-neutral-contracts-remain-authoritative"
    non_canonical_fields: tuple[str, ...] = (
        "target_format",
        "adapter_version",
        "package_layout",
        "runtime_status",
        "harbor_version",
        "mini_swe_agent_version",
        "controller_role",
        "broker_topology_id",
        "base_environment_provider",
        "base_environment_id",
        "sandbox_credential_posture",
        "cloud_runner_policy_id",
        "auth_mode",
        "api_billing_allowed",
        "controller_declaration",
        "base_environment_declaration",
        "ec2_environment_class",
        "adapter_owner",
        "credential_owner",
        "safe_constructor_fields",
        "forbidden_constructor_defaults",
        "reviewed_lifecycle_surface",
        "lifecycle_termination_semantics",
    )
    preserved_fields: tuple[str, ...] = (
        "canonical_task_id",
        "repository_snapshot_id",
        "stage_ids",
        "stage_visibility",
        "verifier_id",
        "result_dimensions",
    )


CONTRACT = HarborExportContract()
