"""Exact immutable ten-cell private-pilot-v1 authorization overlay.

This module contains only deterministic, non-secret policy data. It does not
read credentials, contact a provider, reserve attempts, start a runtime, or
execute a benchmark workload. Runtime state is deliberately excluded from cell
identity so matrix membership remains stable across auditable transitions.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

from codequalitybench.identity import make_identity
from codequalitybench.validation.private_pilot import (
    AuthorizedCell,
    PrivatePilotError,
    canonical_digest,
)

LIVE_AUTHORIZATION_PATH = "specs/012-promote-medium-study/evidence/policy-matrix.yaml"
LIVE_PILOT_ID = "private-pilot-v1"
LIVE_AUTHORIZATION_VERSION = "ten-cell-replicate-0004"
PREDECESSOR_AUTHORIZATION_VERSION = "luna-replicate-0003"
PREDECESSOR_POLICY_SHA256 = (
    "sha256:216cbc4f70e91f353d70dadb17e0bf259cf64ab80aafa2c03f80806a96732308"
)
DAG_RUNTIME_IMAGE = (
    "node:22-slim@sha256:"
    "dd9d21971ec4395903fa6143c2b9267d048ae01ca6d3ea96f16cb30df6187d94"
)

TASK_IDENTITIES: tuple[tuple[str, str, str], ...] = (
    (
        "simple-001-diagnostic-bag",
        "ffb:task:sha256:5afcb2531171c1457cf1fb453c05af16e8fc8a42a8e3c2164636b93b813e9c94",
        "ffb:task-lifecycle:sha256:b8eff044a49b535a7c5c2817314c99ad85ba4408c54b5655227432dfa681c492",
    ),
    (
        "simple-002-canonical-header-map",
        "ffb:task:sha256:7ffbe3c9056324ebb6b4dfcef5907dd55fbb04b378a41e54c5c84a8b0238f776",
        "ffb:task-lifecycle:sha256:a4acbdfde2214a95f79d7694922d56903a8641828736107bd0f8a3fc2b3b65fb",
    ),
    (
        "medium-001-deterministic-dag-scheduler",
        "ffb:task:sha256:f1dd423bcef9b88b1e9b22e94d376269d9f22a6418fcc108d9cf7d4b4ac3d8d7",
        "ffb:task-lifecycle:sha256:66896ab9601620b63a9e58fc09d911bc7f30b62f335dca4bb7aa85dad7901aba",
    ),
    (
        "medium-002-idempotent-event-projection",
        "ffb:task:sha256:3731fc15c373ed87a587c9af6798a78e57fd11a5e594d647cd028a71f464745d",
        "ffb:task-lifecycle:sha256:cc2bf2fd6a7d62af7c29e62cb480ec3530ea37d9afccb8b8d9a53e601ac74e45",
    ),
)

PROFILES: tuple[tuple[str, str, str], ...] = (
    ("gpt-5.6-terra-xhigh", "gpt-5.6-terra", "xhigh"),
    ("gpt-5.6-sol-medium", "gpt-5.6-sol", "medium"),
    ("gpt-5.6-luna-max", "gpt-5.6-luna", "max"),
)

PER_CELL_BUDGET: tuple[tuple[str, object], ...] = (
    ("provider_requests", 30),
    ("mini_swe_steps", 30),
    ("total_reported_tokens", 500_000),
    ("output_plus_reasoning_tokens", 150_000),
    ("max_output_tokens_per_request", 8_192),
    ("wall_time_seconds", 3_600),
    ("api_equivalent_cost_usd", "20.00"),
    ("attempts", 1),
)
PROFILE_COST_CAPS: tuple[tuple[str, str], ...] = (
    ("gpt-5.6-terra-xhigh", "80.00"),
    ("gpt-5.6-sol-medium", "80.00"),
    ("gpt-5.6-luna-max", "40.00"),
)
STUDY_BUDGET: tuple[tuple[str, object], ...] = (
    ("provider_requests", 300),
    ("total_reported_tokens", 5_000_000),
    ("output_plus_reasoning_tokens", 1_500_000),
    ("cumulative_wall_time_seconds", 36_000),
    ("api_equivalent_cost_usd", "200.00"),
    ("attempts", 10),
    ("max_concurrency", 2),
)


@dataclass(frozen=True, slots=True)
class RetainedResultReference:
    task_id: str
    task_identity: str
    lifecycle_identity: str
    profile_id: str
    model: str
    reasoning_effort: str
    replicate_id: str
    original_policy_digest: str
    result_identity: str
    attempt_identity: str
    usage_identity: str
    cost_identity: str
    evidence_identity: str
    retained_report_sha256: str
    execution_disposition: Literal["historical_non_executable"] = (
        "historical_non_executable"
    )
    attempts_consumed_by_current_policy: Literal[0] = 0
    rerun_allowed: Literal[False] = False
    replacement_allowed: Literal[False] = False
    refund_inference_allowed: Literal[False] = False

    @property
    def digest(self) -> str:
        return canonical_digest(asdict(self))


@dataclass(frozen=True, slots=True)
class LivePilotPolicy:
    policy_id: str
    authorization_version: str
    authorization_status: str
    predecessor_version: str
    predecessor_digest: str
    predecessor_status: str
    cells: tuple[AuthorizedCell, ...]
    retained_results: tuple[RetainedResultReference, ...]
    per_cell_budget: tuple[tuple[str, object], ...]
    profile_cost_caps: tuple[tuple[str, str], ...]
    study_budget: tuple[tuple[str, object], ...]
    max_concurrency: int = 2
    fallback: str = "prohibited"
    attempts_per_cell: int = 1
    retries_allowed: bool = False
    replacements_allowed: bool = False
    package_installation_allowed: bool = False
    registry_access_allowed: bool = False
    external_ed25519_approval_required: bool = True
    execution_authorized_by_this_artifact: bool = False

    @property
    def tuple_digest(self) -> str:
        return canonical_digest(
            {
                "cells": [
                    {k: v for k, v in asdict(cell).items() if k != "state"}
                    for cell in self.cells
                ]
            }
        )

    @property
    def matrix_digest(self) -> str:
        return self.tuple_digest

    @property
    def profile_distribution(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for cell in self.cells:
            result[cell.profile_id] = result.get(cell.profile_id, 0) + 1
        return result

    @property
    def digest(self) -> str:
        return canonical_digest(
            {
                "policy_id": self.policy_id,
                "authorization_version": self.authorization_version,
                "authorization_status": self.authorization_status,
                "predecessor_version": self.predecessor_version,
                "predecessor_digest": self.predecessor_digest,
                "predecessor_status": self.predecessor_status,
                "matrix_digest": self.matrix_digest,
                "cells": [
                    {k: v for k, v in asdict(cell).items() if k != "state"}
                    for cell in self.cells
                ],
                "retained_results": [asdict(item) for item in self.retained_results],
                "per_cell_budget": dict(self.per_cell_budget),
                "profile_cost_caps": dict(self.profile_cost_caps),
                "study_budget": dict(self.study_budget),
                "max_concurrency": self.max_concurrency,
                "fallback": self.fallback,
                "attempts_per_cell": self.attempts_per_cell,
                "retries_allowed": self.retries_allowed,
                "replacements_allowed": self.replacements_allowed,
                "package_installation_allowed": self.package_installation_allowed,
                "registry_access_allowed": self.registry_access_allowed,
                "external_ed25519_approval_required": self.external_ed25519_approval_required,
                "execution_authorized_by_this_artifact": self.execution_authorized_by_this_artifact,
            }
        )

    def validate(self) -> None:
        if (
            self.policy_id != LIVE_PILOT_ID
            or self.authorization_version != LIVE_AUTHORIZATION_VERSION
            or self.authorization_status != "active"
        ):
            raise PrivatePilotError(
                "exactly one active private-pilot-v1 policy is required"
            )
        if (
            self.predecessor_version != PREDECESSOR_AUTHORIZATION_VERSION
            or self.predecessor_digest != PREDECESSOR_POLICY_SHA256
            or self.predecessor_status != "historical_non_authorizing"
        ):
            raise PrivatePilotError(
                "predecessor policy must be exact and non-authorizing"
            )
        if len(self.cells) != 10 or len({cell.digest for cell in self.cells}) != 10:
            raise PrivatePilotError("policy requires exactly ten cells")
        if self.cells != _expected_cells():
            raise PrivatePilotError(
                "policy matrix does not match the exact ordered allowlist"
            )
        if self.profile_distribution != {
            "gpt-5.6-terra-xhigh": 4,
            "gpt-5.6-sol-medium": 4,
            "gpt-5.6-luna-max": 2,
        }:
            raise PrivatePilotError("policy matrix profile distribution is not 4/4/2")
        if self.max_concurrency != 2:
            raise PrivatePilotError("policy concurrency must equal two")
        if self.attempts_per_cell != 1:
            raise PrivatePilotError("policy attempt count must equal one")
        if (
            self.fallback != "prohibited"
            or self.retries_allowed
            or self.replacements_allowed
        ):
            raise PrivatePilotError("retry, replacement, and fallback are prohibited")
        if dict(self.per_cell_budget) != dict(PER_CELL_BUDGET):
            raise PrivatePilotError("per-cell budget does not match the exact policy")
        if dict(self.profile_cost_caps) != dict(PROFILE_COST_CAPS):
            raise PrivatePilotError("profile cost caps do not match the exact policy")
        if dict(self.study_budget) != dict(STUDY_BUDGET):
            raise PrivatePilotError("study budget does not match the exact policy")
        if self.retained_results != _retained_results():
            raise PrivatePilotError("retained result references are missing or changed")
        if self.package_installation_allowed or self.registry_access_allowed:
            raise PrivatePilotError(
                "DAG runtime package installation and registry access are denied"
            )
        if not self.external_ed25519_approval_required:
            raise PrivatePilotError("external Ed25519 approval is required")
        if self.execution_authorized_by_this_artifact:
            raise PrivatePilotError("tracked policy data remains non-authorizing")


def _cell(task_id: str, profile_id: str, model: str, effort: str) -> AuthorizedCell:
    return AuthorizedCell(
        policy_id=LIVE_PILOT_ID,
        task_id=task_id,
        profile_id=profile_id,
        model=model,
        reasoning_effort=effort,
        replicate_id="replicate-0004",
        execution_disposition="prospective",
        state="pending",
    )


def _expected_cells() -> tuple[AuthorizedCell, ...]:
    all_tasks = tuple(item[0] for item in TASK_IDENTITIES)
    medium_tasks = all_tasks[2:]
    terra = PROFILES[0]
    sol = PROFILES[1]
    luna = PROFILES[2]
    return (
        tuple(_cell(task, *terra) for task in all_tasks)
        + tuple(_cell(task, *sol) for task in all_tasks)
        + tuple(_cell(task, *luna) for task in medium_tasks)
    )


def _retained_identity(kind: str, run_id: str, source: str) -> str:
    return canonical_digest({"kind": kind, "run_id": run_id, "source": source})


def _retained_results() -> tuple[RetainedResultReference, ...]:
    task_map = {
        slug: (task_id, lifecycle_id) for slug, task_id, lifecycle_id in TASK_IDENTITIES
    }
    rows = (
        (
            "simple-001-diagnostic-bag",
            "simple-001-diagnostic-bag-luna-max-replicate-0003",
            "sha256:b07de7460b6244fcedc3c6560b9757ce5ca4802cd21f031311d888a19ee56702",
            "ffb:core-quality-receipt:sha256:1c4057e1d180e65cd2a18081b5daf8403711589e10f2b09e28998464b05f1d6b",
            "sha256:96cf02329351f959574bcf254187a3b6157c474bccaa026b6865c14ad317b809",
        ),
        (
            "simple-002-canonical-header-map",
            "simple-002-canonical-header-map-luna-max-replicate-0003",
            "sha256:13c342111cc063dec321acaa2336aa13e512da8d3d539e459c77c4802c76ceda",
            "ffb:core-quality-receipt:sha256:8efb77ce89c140ab645ff1f1ee84c064469987f999ead1030cad0a84b469ffd4",
            "sha256:0f8fa47c0223331c93f04fe6fc93c919798d6ed1da6f05df88fdc1cf55f3466a",
        ),
    )
    return tuple(
        RetainedResultReference(
            task_id=task_id,
            task_identity=task_map[task_id][0],
            lifecycle_identity=task_map[task_id][1],
            profile_id="gpt-5.6-luna-max",
            model="gpt-5.6-luna",
            reasoning_effort="max",
            replicate_id="replicate-0003",
            original_policy_digest=PREDECESSOR_POLICY_SHA256,
            result_identity=result_identity,
            attempt_identity=_retained_identity("attempt", run_id, result_identity),
            usage_identity=_retained_identity("usage", run_id, evidence_identity),
            cost_identity=_retained_identity("cost", run_id, evidence_identity),
            evidence_identity=evidence_identity,
            retained_report_sha256=report_digest,
        )
        for task_id, run_id, result_identity, evidence_identity, report_digest in rows
    )


LIVE_PILOT_POLICY = LivePilotPolicy(
    policy_id=LIVE_PILOT_ID,
    authorization_version=LIVE_AUTHORIZATION_VERSION,
    authorization_status="active",
    predecessor_version=PREDECESSOR_AUTHORIZATION_VERSION,
    predecessor_digest=PREDECESSOR_POLICY_SHA256,
    predecessor_status="historical_non_authorizing",
    cells=_expected_cells(),
    retained_results=_retained_results(),
    per_cell_budget=PER_CELL_BUDGET,
    profile_cost_caps=PROFILE_COST_CAPS,
    study_budget=STUDY_BUDGET,
)
LIVE_PILOT_POLICY.validate()

LIVE_AUTHORIZATION_MAPPING: dict[str, object] = {
    "policy_id": LIVE_PILOT_ID,
    "authorization_version": LIVE_AUTHORIZATION_VERSION,
    "status": "active",
    "predecessor": {
        "authorization_version": PREDECESSOR_AUTHORIZATION_VERSION,
        "policy_digest": PREDECESSOR_POLICY_SHA256,
        "status": "historical_non_authorizing",
    },
    "matrix_digest": LIVE_PILOT_POLICY.matrix_digest,
    "cells": [asdict(cell) for cell in LIVE_PILOT_POLICY.cells],
    "retained_results": [asdict(item) for item in LIVE_PILOT_POLICY.retained_results],
    "per_cell_budget": dict(PER_CELL_BUDGET),
    "profile_cost_caps": dict(PROFILE_COST_CAPS),
    "study_budget": dict(STUDY_BUDGET),
    "controls": {
        "outer_workflow": "direct_single_agent",
        "session_topology": "single_session",
        "inner_harness": "mini-swe-agent-v2",
        "inner_harness_version": "2.4.6",
        "technical_seed": 0,
        "authentication": "chatgpt-oauth",
        "attempt_policy": "one_primary_attempt_per_cell_no_retry_or_replacement",
        "fallback": "prohibited",
    },
    "dag_runtime": {
        "image": DAG_RUNTIME_IMAGE,
        "package_installation": "prohibited",
        "registry_access": "prohibited",
    },
    "external_ed25519_approval_required": True,
    "execution_authorized_by_this_artifact": False,
}
LIVE_PACKAGE_IDENTITY = make_identity("study-package", LIVE_AUTHORIZATION_MAPPING)
