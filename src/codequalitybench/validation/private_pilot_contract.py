"""Exact private-pilot preparation contract: identities, policy cells and matrix checks.

Offline validator and digest helpers only. It does not contact providers, read
credentials, reserve attempts, start runtimes, or execute task code.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from codequalitybench.identity import (
    artifact_content_digest,
    make_comparison_run_identity,
    make_treatment_outcome_identity,
)
from codequalitybench.validation.study_packages import load_study_package

PRIVATE_PACKAGE_PATH = Path(
    "examples/pilot-study-packages/proposed-multi-model-pilot/package.yaml"
)


POLICY_PATH = Path("docs/safety.md")


# Verbatim non-current record that legacy receipts and validators still bind.
HISTORICAL_POLICY_PATH = Path("docs/safety-history.md")


PREPARATION_POLICY_PATH = Path(
    "archive/private-pilot-history/private-pilot-v1-luna-replicate-0003/docs/safety.md"
)


POLICY_REVIEW_PATH = Path("specs/006-prepare-oauth-pilot/evidence/policy-review.yaml")


MATRIX_PATH = Path("specs/006-prepare-oauth-pilot/evidence/matrix.yaml")


REQUIREMENTS_PATH = Path("specs/006-prepare-oauth-pilot/evidence/requirements.yaml")


EXPECTED_TASK_SLUGS = (
    "simple-001-diagnostic-bag",
    "simple-002-canonical-header-map",
)


EXPECTED_PROFILES: tuple[dict[str, str], ...] = (
    {
        "profile_id": "gpt-5.6-luna-max",
        "model": "gpt-5.6-luna",
        "reasoning_effort": "max",
    },
    {
        "profile_id": "gpt-5.6-terra-xhigh",
        "model": "gpt-5.6-terra",
        "reasoning_effort": "xhigh",
    },
)


PRIVATE_PILOT_ID = "private-pilot-v1"


PRIVATE_PACKAGE_IDENTITY = "ffb:study-package:sha256:532aba9aa42c8cfdb554c39748754747a82153f6f1dd73cc03e4776e2c003db2"


# Compatibility names retained for callers of the preparation validator. They
# now identify the sole policy rather than a proposed policy generation.
PREPARED_POLICY_VERSION = PRIVATE_PILOT_ID


PREPARED_POLICY_STATUS = "current"


PREPARED_TASK_IDS = frozenset(EXPECTED_TASK_SLUGS)


PREPARED_PROFILES = {
    item["profile_id"]: {
        "model": item["model"],
        "reasoning_effort": item["reasoning_effort"],
    }
    for item in EXPECTED_PROFILES
}


EXPECTED_REPLICATE_ID = "replicate-0001"


EXPECTED_CONTROLS = {
    "outer_workflow": "direct_single_agent",
    "session_topology": "single_session",
    "inner_harness": "mini-swe-agent-v2",
    "inner_harness_version": "2.4.6",
    "technical_seed": 0,
    "authentication": "chatgpt-oauth",
    "fallback": "prohibited",
    "attempt_policy": "one_primary_attempt_per_outcome_no_retry_or_replacement",
}


EXPECTED_PER_OUTCOME_BUDGET = {
    "provider_requests": 30,
    "mini_swe_steps": 30,
    "total_reported_tokens": 500_000,
    "output_plus_reasoning_tokens": 150_000,
    "wall_time_seconds": 3_600,
    "api_equivalent_cost_usd": "20.00",
    "attempts": 1,
}


EXPECTED_STUDY_BUDGET = {
    "provider_requests": 120,
    "total_reported_tokens": 2_000_000,
    "output_plus_reasoning_tokens": 600_000,
    "cumulative_wall_time_seconds": 14_400,
    "api_equivalent_cost_usd": "80.00",
    "per_model_api_equivalent_cost_usd": "40.00",
    "attempts": 4,
    "max_concurrency": 2,
    "warning_thresholds_percent": [50, 75, 90],
}


EXPECTED_MISSINGNESS = (
    "observed",
    "subscription_covered",
    "unsupported",
    "unavailable",
    "unknown",
)


_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


_ID_RE = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")


class PrivatePilotError(ValueError):
    """Raised for deterministic preparation-contract violations."""


@dataclass(frozen=True, slots=True)
class ModelProfile:
    profile_id: str
    model: str
    reasoning_effort: str


@dataclass(frozen=True, slots=True)
class AuthorizedCell:
    policy_id: str
    task_id: str
    profile_id: str
    model: str
    reasoning_effort: str
    replicate_id: str = EXPECTED_REPLICATE_ID
    outer_workflow: str = "direct_single_agent"
    session_topology: str = "single_session"
    inner_harness: str = "mini-swe-agent-v2"
    inner_harness_version: str = "2.4.6"
    seed: int = 0
    authentication: str = "chatgpt-oauth"
    fallback: str = "prohibited"
    attempts: int = 1
    execution_disposition: str = "prospective"
    state: str = "pending"

    @property
    def digest(self) -> str:
        value = asdict(self)
        value.pop("state")
        return canonical_digest(value)


@dataclass(frozen=True, slots=True)
class PrivatePilotPolicy:
    policy_id: str
    tasks: tuple[str, ...]
    profiles: tuple[ModelProfile, ...]
    per_cell_budget: tuple[tuple[str, object], ...]
    study_budget: tuple[tuple[str, object], ...]
    max_concurrency: int = 2
    fallback: str = "prohibited"
    attempts_per_cell: int = 1

    @property
    def cells(self) -> tuple[AuthorizedCell, ...]:
        return tuple(
            AuthorizedCell(
                policy_id=self.policy_id,
                task_id=task,
                profile_id=profile.profile_id,
                model=profile.model,
                reasoning_effort=profile.reasoning_effort,
            )
            for task in self.tasks
            for profile in self.profiles
        )

    @property
    def tuple_digest(self) -> str:
        return canonical_digest({"cells": [asdict(cell) for cell in self.cells]})

    @property
    def digest(self) -> str:
        return canonical_digest(
            {
                "policy_id": self.policy_id,
                "tasks": self.tasks,
                "profiles": [asdict(profile) for profile in self.profiles],
                "per_cell_budget": dict(self.per_cell_budget),
                "study_budget": dict(self.study_budget),
                "max_concurrency": self.max_concurrency,
                "fallback": self.fallback,
                "attempts_per_cell": self.attempts_per_cell,
            }
        )


PRIVATE_PILOT_POLICY = PrivatePilotPolicy(
    policy_id=PRIVATE_PILOT_ID,
    tasks=EXPECTED_TASK_SLUGS,
    profiles=tuple(ModelProfile(**profile) for profile in EXPECTED_PROFILES),
    per_cell_budget=tuple(EXPECTED_PER_OUTCOME_BUDGET.items()),
    study_budget=tuple(EXPECTED_STUDY_BUDGET.items()),
)


def validate_authorized_cell(value: Mapping[str, object]) -> AuthorizedCell:
    """Return one exact authorized cell. No aliases or defaults are inferred."""

    fields = {field.name for field in AuthorizedCell.__dataclass_fields__.values()}
    if set(value) != fields:
        raise PrivatePilotError(
            "authorized cell must contain the exact closed field set"
        )
    try:
        cell = AuthorizedCell(**value)  # type: ignore[arg-type]
    except TypeError as exc:
        raise PrivatePilotError("authorized cell is malformed") from exc
    if cell not in PRIVATE_PILOT_POLICY.cells:
        raise PrivatePilotError("cell is not authorized by private-pilot-v1")
    return cell


def validate_live_authorized_cell(value: Mapping[str, object]) -> AuthorizedCell:
    """Return one exact prospective cell from the active ten-cell matrix."""

    from codequalitybench.pilot.live_policy import LIVE_PILOT_POLICY

    fields = {field.name for field in AuthorizedCell.__dataclass_fields__.values()}
    if set(value) != fields:
        raise PrivatePilotError(
            "live authorized cell must contain the exact closed field set"
        )
    try:
        cell = AuthorizedCell(**value)  # type: ignore[arg-type]
    except TypeError as exc:
        raise PrivatePilotError("live authorized cell is malformed") from exc
    if cell not in LIVE_PILOT_POLICY.cells:
        raise PrivatePilotError("cell is not in the exact active ten-cell matrix")
    if cell.execution_disposition != "prospective":
        raise PrivatePilotError("historical cells are not executable")
    return cell


def _canonical(value: object) -> object:
    if isinstance(value, Mapping):
        return {
            str(key): _canonical(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_canonical(item) for item in value]
    return value


def canonical_digest(value: Mapping[str, Any]) -> str:
    """Return a deterministic digest for non-canonical coordination evidence."""

    encoded = json.dumps(
        _canonical(value),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def policy_digest(path: Path) -> str:
    """Digest exact policy bytes, never normalized text."""

    return artifact_content_digest(path.read_bytes())


def validate_prepared_policy(policy: Mapping[str, object]) -> None:
    """Validate the exact current private-pilot-v1 declaration."""

    if policy.get("policy_version") != PREPARED_POLICY_VERSION:
        raise PrivatePilotError("policy identity must equal private-pilot-v1")
    if policy.get("status") != PREPARED_POLICY_STATUS:
        raise PrivatePilotError("policy status must identify the sole current policy")
    if policy.get("authorization_owner") != "docs/safety.md":
        raise PrivatePilotError("docs/safety.md must own exact policy authorization")
    if policy.get("task_ids") != sorted(PREPARED_TASK_IDS):
        raise PrivatePilotError(
            "policy task allowlist must contain exactly the two named tasks"
        )
    if policy.get("profiles") != PREPARED_PROFILES:
        raise PrivatePilotError(
            "policy profile allowlist must contain exact Luna-max and Terra-xhigh"
        )
    if policy.get("replicate_ids") != [EXPECTED_REPLICATE_ID]:
        raise PrivatePilotError("policy must declare exactly one replicate")
    if policy.get("fallback") != "prohibited":
        raise PrivatePilotError("policy fallback must be prohibited")
    if policy.get("activation_requirement") != "separate-reviewed-activation-record":
        raise PrivatePilotError("policy activation lifecycle is incomplete")


def validate_policy_transition(*, active_version: str, proposed_version: str) -> None:
    """Compatibility helper that permits only the sole current identity."""

    if active_version != PRIVATE_PILOT_ID or proposed_version != PRIVATE_PILOT_ID:
        raise PrivatePilotError("policy selection supports only private-pilot-v1")


def outcome_identity(
    *,
    task_lifecycle_id: str,
    treatment_id: str,
    replicate_id: str = EXPECTED_REPLICATE_ID,
) -> str:
    """Use the canonical outcome identity function, not a package-local identity."""

    run_id = make_comparison_run_identity(task_lifecycle_id, replicate_id)
    return make_treatment_outcome_identity(
        run_id,
        study_kind="model_comparison",
        treatment_kind="model",
        treatment_id=treatment_id,
        technical_seed=0,
    )


def expand_expected_outcomes(
    task_lifecycles: Sequence[Mapping[str, Any]],
    treatment_profiles: Sequence[Mapping[str, Any]],
    *,
    replicate_id: str = EXPECTED_REPLICATE_ID,
) -> tuple[dict[str, Any], ...]:
    """Expand two lifecycle records x one replicate x two profiles to four cells."""

    if len(task_lifecycles) != 2 or len(treatment_profiles) != 2:
        raise PrivatePilotError(
            "expected matrix is exactly two lifecycles by two profiles"
        )
    outcomes: list[dict[str, Any]] = []
    for lifecycle in sorted(task_lifecycles, key=lambda item: str(item["slug"])):
        lifecycle_id = lifecycle.get("id")
        slug = lifecycle.get("slug")
        if not isinstance(lifecycle_id, str) or not isinstance(slug, str):
            raise PrivatePilotError("lifecycle entries require id and slug")
        for profile in sorted(
            treatment_profiles, key=lambda item: str(item["profile_id"])
        ):
            profile_id = profile.get("profile_id")
            treatment_id = profile.get("treatment_id")
            if not isinstance(profile_id, str) or not isinstance(treatment_id, str):
                raise PrivatePilotError(
                    "profile entries require profile_id and treatment_id"
                )
            outcomes.append(
                {
                    "task_lifecycle_id": lifecycle_id,
                    "task_slug": slug,
                    "replicate_id": replicate_id,
                    "treatment_id": treatment_id,
                    "profile_id": profile_id,
                    "outcome_id": outcome_identity(
                        task_lifecycle_id=lifecycle_id,
                        treatment_id=treatment_id,
                        replicate_id=replicate_id,
                    ),
                }
            )
    if len({item["outcome_id"] for item in outcomes}) != 4:
        raise PrivatePilotError("expected outcome identities must be unique")
    return tuple(outcomes)


def validate_matrix(document: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    """Validate exact tuple declarations without inferring omitted defaults."""

    if tuple(document.get("task_slugs", ())) != EXPECTED_TASK_SLUGS:
        raise PrivatePilotError(
            "task inventory must contain exactly the two named simple tasks"
        )
    profiles = document.get("treatment_profiles")
    if not isinstance(profiles, list) or len(profiles) != 2:
        raise PrivatePilotError(
            "treatment profile inventory must contain exactly two profiles"
        )
    normalized_profiles = tuple(
        {
            "profile_id": str(item.get("profile_id")),
            "model": str(item.get("model")),
            "reasoning_effort": str(item.get("reasoning_effort")),
            "treatment_id": str(item.get("treatment_id")),
        }
        for item in profiles
        if isinstance(item, Mapping)
    )
    treatment_ids = {
        item.get("profile_id"): item.get("treatment_id")
        for item in profiles
        if isinstance(item, Mapping)
    }
    if set(treatment_ids) != {item["profile_id"] for item in EXPECTED_PROFILES}:
        raise PrivatePilotError(
            "profiles must be exact Luna-max and Terra-xhigh values"
        )
    expected_profiles = tuple(
        {**item, "treatment_id": str(treatment_ids[item["profile_id"]])}
        for item in EXPECTED_PROFILES
    )
    if normalized_profiles != expected_profiles:
        raise PrivatePilotError(
            "profiles must be exact Luna-max and Terra-xhigh values"
        )
    lifecycles = document.get("task_lifecycles")
    if not isinstance(lifecycles, list) or len(lifecycles) != 2:
        raise PrivatePilotError("task_lifecycles must contain exactly two records")
    if {item.get("slug") for item in lifecycles if isinstance(item, Mapping)} != set(
        EXPECTED_TASK_SLUGS
    ):
        raise PrivatePilotError(
            "task lifecycle slugs must match the exact task inventory"
        )
    if document.get("replicate_ids") != [EXPECTED_REPLICATE_ID]:
        raise PrivatePilotError("exactly one predeclared replicate is required")
    if document.get("controls") != EXPECTED_CONTROLS:
        raise PrivatePilotError("fixed controls drifted or were omitted")
    budgets = document.get("budgets")
    if not isinstance(budgets, Mapping):
        raise PrivatePilotError("finite per-outcome and study budgets are required")
    if budgets.get("per_outcome") != EXPECTED_PER_OUTCOME_BUDGET:
        raise PrivatePilotError(
            "per-outcome budgets are not the reviewed finite values"
        )
    if budgets.get("study") != EXPECTED_STUDY_BUDGET:
        raise PrivatePilotError("study-wide budgets are not the reviewed finite values")
    expected = expand_expected_outcomes(lifecycles, expected_profiles)
    declared = document.get("expected_outcomes")
    if not isinstance(declared, list):
        raise PrivatePilotError("expected_outcomes must be explicitly declared")
    declared_ids = tuple(
        item.get("outcome_id") for item in declared if isinstance(item, Mapping)
    )
    if declared_ids != tuple(item["outcome_id"] for item in expected):
        raise PrivatePilotError(
            "expected outcomes must be the exact ordered Cartesian product"
        )
    if any(
        item.get("status") != "expected"
        for item in declared
        if isinstance(item, Mapping)
    ):
        raise PrivatePilotError(
            "expected outcome status cannot imply observation or execution"
        )
    return expected


CostDisposition = Literal[
    "observed", "subscription_covered", "unsupported", "unavailable", "unknown"
]


@dataclass(frozen=True)
class CostObservation:
    """Typed cost evidence. Amounts are absent, never zero-imputed, when unsupported."""

    status: CostDisposition
    amount_usd: str | None
    source: str
    reason: str

    def validate(self) -> None:
        if self.status not in EXPECTED_MISSINGNESS:
            raise PrivatePilotError("unknown cost disposition")
        if not self.source.strip() or not self.reason.strip():
            raise PrivatePilotError("cost status requires source and reason provenance")
        if self.status == "observed":
            if self.amount_usd is None or not re.fullmatch(
                r"^[0-9]+\.[0-9]{2}$", self.amount_usd
            ):
                raise PrivatePilotError(
                    "observed cost requires a two-decimal USD amount"
                )
        elif self.amount_usd is not None:
            raise PrivatePilotError(
                "non-observed cost must not contain a zero-imputed amount"
            )


def validate_cost_evidence(document: Mapping[str, Any]) -> None:
    """Validate actual OAuth and API-equivalent cost fields independently."""

    for key in ("actual_oauth_billing", "api_equivalent"):
        value = document.get(key)
        if not isinstance(value, Mapping):
            raise PrivatePilotError(f"{key} must be a typed cost observation")
        observation = CostObservation(
            status=value.get("status"),  # type: ignore[arg-type]
            amount_usd=value.get("amount_usd"),  # type: ignore[arg-type]
            source=str(value.get("source", "")),
            reason=str(value.get("reason", "")),
        )
        observation.validate()


def validate_isolation(paths: Sequence[Mapping[str, str]]) -> None:
    """Reject shared, nested, escaping, or symlinked outcome directories offline."""

    if len(paths) != 4:
        raise PrivatePilotError("exactly four outcome path triples are required")
    seen: list[Path] = []
    for item in paths:
        for key in ("controller", "container", "trial"):
            raw = item.get(key)
            if (
                not isinstance(raw, str)
                or not raw
                or raw.startswith("/")
                or ".." in Path(raw).parts
            ):
                raise PrivatePilotError(
                    "outcome paths must be normalized local relative paths"
                )
            path = Path(raw)
            if path.is_symlink():
                raise PrivatePilotError("outcome paths must not be symlinks")
            if any(
                path == old or path in old.parents or old in path.parents
                for old in seen
            ):
                raise PrivatePilotError("outcome paths must not overlap or nest")
            seen.append(path)


def validate_policy_review(
    document: Mapping[str, Any], *, expected_digest: str
) -> None:
    required = {
        "record_kind",
        "policy_version",
        "policy_status",
        "reviewer_id",
        "reviewer_role",
        "independent",
        "decision",
        "reviewed_policy_digest",
        "reviewed_at",
        "scope",
        "compatibility_impact",
        "safety_impact",
        "approval_disposition",
    }
    if set(document) != required:
        raise PrivatePilotError(
            "policy review record has an incomplete or duplicated shape"
        )
    if document["record_kind"] != "independent-governance-review":
        raise PrivatePilotError(
            "policy review record kind is not independent governance review"
        )
    if (
        document["policy_version"] != PRIVATE_PILOT_ID
        or document["policy_status"] != "current"
    ):
        raise PrivatePilotError("policy review must cover private-pilot-v1")
    if (
        document["independent"] is not True
        or document["decision"] != "approved-for-offline-preparation"
    ):
        raise PrivatePilotError("independent governance review is not affirmative")
    if document["reviewed_policy_digest"] != expected_digest:
        raise PrivatePilotError(
            "reviewed policy digest does not match exact policy bytes"
        )
    if document["approval_disposition"] != "not-live-authorization":
        raise PrivatePilotError(
            "policy review must remain distinct from explicit live approval"
        )
    if not all(
        isinstance(document[key], str) and document[key].strip()
        for key in required - {"independent"}
    ):
        raise PrivatePilotError("policy review fields require non-empty provenance")


def reduce_synthetic_outcome(
    *,
    correctness: bool,
    safety: bool,
    failure: str | None = None,
    missing: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Apply hard gates before eligibility and retain failure or missingness diagnostics."""

    missing_values = dict(missing or {})
    for key, value in missing_values.items():
        if key not in {
            "actual_oauth_billing",
            "api_equivalent",
            "latency",
            "tokens",
            "steering",
        }:
            raise PrivatePilotError(f"unsupported missingness field: {key}")
        if not value.strip():
            raise PrivatePilotError("missingness requires a reason")
    eligible = bool(correctness and safety and not failure)
    return {
        "correctness": correctness,
        "safety": safety,
        "eligible": eligible,
        "state": "eligible" if eligible else "ineligible",
        "failure": failure,
        "missingness": missing_values,
        "evidence_policy": "hard_gate_before_multidimensional_scoring",
    }


def _load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PrivatePilotError(str(exc)) from exc
    if not isinstance(value, dict):
        raise PrivatePilotError(f"{path} must contain a JSON object")
    return value


def load_yaml_mapping(path: Path) -> dict[str, Any]:
    """Use the strict package loader for all committed YAML coordination records."""

    value = load_study_package(path)
    if not isinstance(value, dict):
        raise PrivatePilotError(f"{path} must contain a mapping")
    return value


def validate_requirement_mapping(document: Mapping[str, Any]) -> None:
    """Require every feature requirement and constitution gate to name a direct check."""

    requirements = document.get("requirements")
    if not isinstance(requirements, list):
        raise PrivatePilotError("requirements evidence must contain a list")
    ids = [
        item.get("requirement_id") for item in requirements if isinstance(item, Mapping)
    ]
    expected = {
        *(f"FR-{number:03d}" for number in range(1, 31)),
        *(f"NFR-{number:03d}" for number in range(1, 7)),
    }
    if set(ids) != expected or len(ids) != len(expected):
        raise PrivatePilotError(
            "requirements evidence must map every FR and NFR exactly once"
        )
    for item in requirements:
        if (
            not isinstance(item, Mapping)
            or not isinstance(item.get("check"), str)
            or not item.get("check")
        ):
            raise PrivatePilotError(
                "every requirement must name one direct offline check"
            )
        if not isinstance(item.get("task_ids"), list) or not item["task_ids"]:
            raise PrivatePilotError(
                "every requirement must identify implementation tasks"
            )


__all__ = [
    "EXPECTED_CONTROLS",
    "EXPECTED_PER_OUTCOME_BUDGET",
    "EXPECTED_PROFILES",
    "EXPECTED_STUDY_BUDGET",
    "EXPECTED_TASK_SLUGS",
    "CostObservation",
    "PrivatePilotError",
    "canonical_digest",
    "expand_expected_outcomes",
    "load_yaml_mapping",
    "outcome_identity",
    "policy_digest",
    "reduce_synthetic_outcome",
    "validate_cost_evidence",
    "validate_isolation",
    "validate_matrix",
    "validate_policy_review",
    "validate_policy_transition",
    "validate_prepared_policy",
    "validate_requirement_mapping",
]
