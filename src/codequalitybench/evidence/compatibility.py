"""Explicit, read-only mappings from frozen historical evidence records.

Compatibility is deliberately one-way and version-gated. It constructs new
CodeQualityBench evidence identities without rewriting, deleting, or relabeling
historical bytes. Unsupported versions fail closed. Represented-but-incomplete
semantics become typed missing-evidence records rather than guessed defaults.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from codequalitybench.identity import (
    make_evidence_identity,
    make_observability_identity,
)

_HISTORICAL_ARTIFACT_VERSION = "1.0.0"
_PILOT_RESULT_VERSION = "1"
_REQUIRED_BOUND_IDENTITIES = frozenset(
    {
        "study_id",
        "cell_id",
        "task_id",
        "task_lifecycle_id",
        "treatment_outcome_id",
        "execution_trajectory_id",
        "runner_result_id",
        "capture_policy_id",
        "schema_id",
    }
)
_ARTIFACT_CATEGORIES = frozenset(
    {
        "git",
        "trajectory",
        "verifier",
        "budget",
        "coverage",
        "binary",
        "media",
        "log",
        "archive",
        "other",
    }
)


class EvidenceCompatibilityError(ValueError):
    """A stable fail-closed historical mapping error."""


@dataclass(frozen=True, slots=True)
class HistoricalArtifactMapping:
    """Exactly one new descriptor or typed missingness record."""

    descriptor: dict[str, Any] | None
    missing_evidence: dict[str, Any] | None

    def __post_init__(self) -> None:
        if (self.descriptor is None) == (self.missing_evidence is None):
            raise ValueError("historical mapping requires exactly one resolution")


def _missing_historical_field(
    source: Mapping[str, Any],
    *,
    field: str,
    observed_at: str,
    policy_id: str,
) -> HistoricalArtifactMapping:
    source_id = source.get("id")
    provenance: dict[str, Any] = {
        "producer_kind": "adaptation",
        "producer_id": "evidence-artifact-manifest-1.0.0",
    }
    observed_ids: list[str] = []
    if isinstance(source_id, str) and source_id.startswith("ffb:evidence-artifact:"):
        provenance["source_ids"] = [source_id]
        observed_ids.append(source_id)
    body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "missing-evidence",
        "kind": "not_produced",
        "obligation_kind": "artifact",
        "reason_code": f"historical-{field.replace('_', '-')}-missing",
        "capture_stage": "validation",
        "observed_at": observed_at,
        "policy_id": policy_id,
        "provenance": provenance,
        "observed_partial_evidence_ids": observed_ids,
        "recoverability": "operator_review",
        "completeness_impact": "blocks_complete",
    }
    body["id"] = make_evidence_identity("missing-evidence", body)
    return HistoricalArtifactMapping(descriptor=None, missing_evidence=body)


def map_historical_artifact(
    source: Mapping[str, Any],
    *,
    category: str,
    content_reference: str,
    retention_receipt_id: str,
    limit_accounting: Mapping[str, Any],
    observed_at: str = "1970-01-01T00:00:00Z",
    policy_id: str = "ffb:capture-policy:sha256:" + "0" * 64,
) -> HistoricalArtifactMapping:
    """Map evidence-artifact schema 1.0.0 without mutating historical data."""

    if source.get("schema_version") != _HISTORICAL_ARTIFACT_VERSION:
        raise EvidenceCompatibilityError("unsupported historical schema version")
    if source.get("record_kind") != "evidence-artifact":
        raise EvidenceCompatibilityError("unsupported historical record kind")
    if category not in _ARTIFACT_CATEGORIES:
        raise EvidenceCompatibilityError("unsupported artifact category")

    required_source_fields = (
        "id",
        "artifact_checksum",
        "byte_size",
        "media_type",
        "logical_path",
    )
    for field in required_source_fields:
        if field not in source:
            return _missing_historical_field(
                source,
                field=field,
                observed_at=observed_at,
                policy_id=policy_id,
            )

    source_copy = deepcopy(dict(source))
    expected_source_id = make_observability_identity("evidence-artifact", source_copy)
    if source_copy.get("id") != expected_source_id:
        raise EvidenceCompatibilityError("historical artifact identity is invalid")

    source_id = str(source_copy["id"])
    body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "artifact-descriptor",
        "logical_identity": source_copy["logical_path"],
        "content": {
            "sha256": source_copy["artifact_checksum"],
            "byte_size": source_copy["byte_size"],
            "media_type": source_copy["media_type"],
            "compression": "none",
        },
        "category": category,
        "provenance": {
            "producer_kind": "adaptation",
            "producer_id": source_id,
            "source_ids": [source_id],
        },
        "content_reference": content_reference,
        "upload_state": "descriptor_only",
        "availability_state": "descriptor_only",
        "retention_receipt_id": retention_receipt_id,
        "limit_accounting": deepcopy(dict(limit_accounting)),
    }
    body["id"] = make_evidence_identity("artifact-descriptor", body)
    return HistoricalArtifactMapping(descriptor=body, missing_evidence=None)


def map_pilot_result(
    source: Mapping[str, Any],
    *,
    bound_identities: Mapping[str, str],
    obligations: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Project frozen private-pilot result meaning into an unfinalized manifest body."""

    if source.get("schema_version") != _PILOT_RESULT_VERSION:
        raise EvidenceCompatibilityError("unsupported pilot result schema version")
    missing_identities = sorted(_REQUIRED_BOUND_IDENTITIES - bound_identities.keys())
    if missing_identities:
        raise EvidenceCompatibilityError("required bound identity is missing")
    if not obligations:
        raise EvidenceCompatibilityError("at least one evidence obligation is required")

    status = source.get("status")
    if status not in {"passed", "failed"}:
        raise EvidenceCompatibilityError("unsupported pilot terminal status")
    verifier_status = "passed" if source.get("correctness_gate") is True else "failed"
    scoring_eligibility = (
        "eligible" if source.get("scoring_eligible") is True else "ineligible"
    )
    states = [str(item.get("state", "invalid")) for item in obligations]
    evidence_state = (
        "complete" if all(state == "complete" for state in states) else states[0]
    )
    if evidence_state == "complete" and source.get("missingness"):
        raise EvidenceCompatibilityError(
            "pilot missingness cannot map to complete evidence"
        )

    return {
        "schema_version": "1.0.0",
        "record_kind": "evidence-manifest",
        "bound_identities": deepcopy(dict(bound_identities)),
        "obligations": [deepcopy(dict(item)) for item in obligations],
        "operational_status": "completed",
        "verifier_status": verifier_status,
        "scoring_eligibility": scoring_eligibility,
        "evidence_state": evidence_state,
    }
