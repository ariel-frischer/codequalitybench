from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from typing import Any

IDENTITY_RE = re.compile(r"^ffb:(?P<kind>[a-z0-9-]+):sha256:(?P<digest>[0-9a-f]{64})$")
_MUTABLE_REVISIONS = {"head", "latest", "main", "master", "trunk"}
_EXACT_GIT_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
OBSERVABILITY_IDENTITY_KINDS = frozenset(
    {
        "aggregate-report",
        "attempt",
        "distributable-bundle",
        "evidence-artifact",
        "execution-trajectory",
        "matched-replicate",
        "metric-receipt",
        "observability-profile",
        "pilot-adapter-receipt",
        "raw-event",
        "stage-observation",
        "study",
        "treatment-outcome",
    }
)
CORE_IDENTITY_KINDS = frozenset(
    {
        "core-analysis",
        "core-analysis-configuration",
        "core-analysis-input",
        "core-calibration-profile",
        "core-quality-attachment",
        "core-quality-receipt",
        "core-quality-report",
    }
)
PROMOTION_IDENTITY_KINDS = frozenset(
    {
        "calibration",
        "corpus-provenance",
        "governance-review",
        "lifecycle-stage",
        "promotion-decision",
        "reference-solution",
        "repository-snapshot",
        "task",
        "task-lifecycle",
        "verifier-set",
    }
)
EVIDENCE_IDENTITY_KINDS = frozenset(
    {
        "artifact-descriptor",
        "capture-policy",
        "cleanup-receipt",
        "evidence-manifest",
        "git-evidence-bundle",
        "missing-evidence",
        "reconstruction-receipt",
        "redaction-receipt",
        "regrade-receipt",
        "retention-receipt",
    }
)
CREDIT_IDENTITY_KINDS = frozenset(
    {
        "credit-accounting-graph",
        "credit-accounting-discrepancy",
        "credit-accounting-report",
        "credit-allocation-receipt",
        "credit-broker-audit",
        "credit-debit-observation",
        "credit-ledger",
        "credit-ledger-state",
        "credit-maximum-debit-allowance",
        "credit-missingness",
        "credit-reservation",
    }
)
_NON_IDENTITY_OBSERVATION_FIELDS = frozenset(
    {"observed_at", "observation_time", "last_observed_at"}
)


class IdentityError(ValueError):
    """Raised when canonical identity input is invalid."""


def _reject_non_finite(value: Any) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise IdentityError("canonical records cannot contain NaN or infinity")
    if isinstance(value, Mapping):
        for item in value.values():
            _reject_non_finite(item)
    elif isinstance(value, list | tuple):
        for item in value:
            _reject_non_finite(item)


def canonical_bytes(record: Mapping[str, Any]) -> bytes:
    """Serialize a record deterministically, excluding its top-level identity."""
    payload = {key: value for key, value in record.items() if key != "id"}
    _reject_non_finite(payload)
    try:
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as exc:
        raise IdentityError(f"record is not canonical JSON: {exc}") from exc
    return encoded.encode("utf-8")


def content_digest(record: Mapping[str, Any]) -> str:
    return f"sha256:{hashlib.sha256(canonical_bytes(record)).hexdigest()}"


def _canonical_bytes_excluding(
    record: Mapping[str, Any], excluded_fields: frozenset[str]
) -> bytes:
    payload = {
        key: value for key, value in record.items() if key not in excluded_fields
    }
    _reject_non_finite(payload)
    try:
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (TypeError, ValueError) as exc:
        raise IdentityError(f"record is not canonical JSON: {exc}") from exc
    return encoded.encode("utf-8")


def canonical_event_bytes(record: Mapping[str, Any]) -> bytes:
    """Serialize event content without cyclic identity or checksum fields."""

    return _canonical_bytes_excluding(record, frozenset({"id", "content_checksum"}))


def event_content_digest(record: Mapping[str, Any]) -> str:
    return f"sha256:{hashlib.sha256(canonical_event_bytes(record)).hexdigest()}"


def content_checksum(record: Mapping[str, Any]) -> str:
    """Backward-compatible name for the canonical event content digest."""

    return event_content_digest(record)


def verify_content_checksum(record: Mapping[str, Any]) -> bool:
    checksum = record.get("content_checksum")
    return isinstance(checksum, str) and checksum == content_checksum(record)


def artifact_content_digest(content: bytes) -> str:
    """Digest exact artifact bytes without normalization or decoding."""

    if not isinstance(content, bytes):
        raise IdentityError("artifact content must be exact bytes")
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


def artifact_digest(content: bytes) -> str:
    """Backward-compatible alias for exact-byte artifact content digests."""

    return artifact_content_digest(content)


def make_identity(kind: str, record: Mapping[str, Any]) -> str:
    if not re.fullmatch(r"[a-z0-9-]+", kind):
        raise IdentityError(
            "identity kind must use lowercase letters, digits, and hyphens"
        )
    return f"ffb:{kind}:{content_digest(record)}"


def make_observability_identity(kind: str, record: Mapping[str, Any]) -> str:
    """Create an identity only for a declared canonical observability record kind."""

    if kind not in OBSERVABILITY_IDENTITY_KINDS:
        raise IdentityError(f"unknown observability identity kind: {kind}")
    schema_version = record.get("schema_version")
    if not isinstance(schema_version, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+", schema_version
    ):
        raise IdentityError(
            "observability identity input requires a semantic schema_version"
        )
    return make_identity(kind, record)


def make_core_identity(kind: str, record: Mapping[str, Any]) -> str:
    """Create a content identity for one declared static Core artifact kind."""

    if kind not in CORE_IDENTITY_KINDS:
        raise IdentityError(f"unknown Core identity kind: {kind}")
    schema_version = record.get("schema_version")
    if not isinstance(schema_version, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+", schema_version
    ):
        raise IdentityError("Core identity input requires a semantic schema_version")
    return make_identity(kind, record)


def make_promotion_identity(kind: str, record: Mapping[str, Any]) -> str:
    """Create an identity for one immutable private-task promotion artifact."""

    if kind not in PROMOTION_IDENTITY_KINDS:
        raise IdentityError(f"unknown promotion identity kind: {kind}")
    schema_version = record.get("schema_version")
    if not isinstance(schema_version, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+", schema_version
    ):
        raise IdentityError(
            "promotion identity input requires a semantic schema_version"
        )
    return make_identity(kind, record)


def _without_observation_timestamps(value: Any) -> Any:
    """Remove explicitly non-identity observation timestamps recursively."""

    if isinstance(value, Mapping):
        return {
            key: _without_observation_timestamps(item)
            for key, item in value.items()
            if key not in _NON_IDENTITY_OBSERVATION_FIELDS
        }
    if isinstance(value, list | tuple):
        return [_without_observation_timestamps(item) for item in value]
    return value


def canonical_evidence_bytes(record: Mapping[str, Any]) -> bytes:
    """Serialize evidence identity fields without observation-only timestamps."""

    normalized = _without_observation_timestamps(record)
    if not isinstance(normalized, Mapping):  # pragma: no cover - defensive typing guard
        raise IdentityError("evidence identity input must be a mapping")
    return canonical_bytes(normalized)


def make_evidence_identity(kind: str, record: Mapping[str, Any]) -> str:
    """Create an identity for one declared canonical evidence record kind."""

    if kind not in EVIDENCE_IDENTITY_KINDS:
        raise IdentityError(f"unknown evidence identity kind: {kind}")
    schema_version = record.get("schema_version")
    if not isinstance(schema_version, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+", schema_version
    ):
        raise IdentityError(
            "evidence identity input requires a semantic schema_version"
        )
    digest = hashlib.sha256(canonical_evidence_bytes(record)).hexdigest()
    return f"ffb:{kind}:sha256:{digest}"


def make_credit_identity(kind: str, record: Mapping[str, Any]) -> str:
    """Create a domain-separated identity for a canonical credit record."""

    if kind not in CREDIT_IDENTITY_KINDS:
        raise IdentityError(f"unknown credit identity kind: {kind}")
    schema_version = record.get("schema_version")
    if not isinstance(schema_version, str) or not re.fullmatch(
        r"[0-9]+\.[0-9]+\.[0-9]+", schema_version
    ):
        raise IdentityError("credit identity input requires a semantic schema_version")
    return make_identity(kind, record)


def verify_credit_identity(
    record: Mapping[str, Any], *, expected_kind: str | None = None
) -> bool:
    """Verify one signed-credit identity without changing legacy identity rules."""

    identity = record.get("id")
    if not isinstance(identity, str):
        return False
    match = IDENTITY_RE.fullmatch(identity)
    if match is None:
        return False
    kind = match.group("kind")
    if kind not in CREDIT_IDENTITY_KINDS:
        return False
    if expected_kind is not None and kind != expected_kind:
        return False
    return identity == make_credit_identity(kind, record)


def verify_evidence_identity(
    record: Mapping[str, Any], *, expected_kind: str | None = None
) -> bool:
    """Verify an evidence identity using its declared observation-time exclusions."""

    identity = record.get("id")
    if not isinstance(identity, str):
        return False
    match = IDENTITY_RE.fullmatch(identity)
    if match is None:
        return False
    kind = match.group("kind")
    if kind not in EVIDENCE_IDENTITY_KINDS:
        return False
    if expected_kind is not None and kind != expected_kind:
        return False
    return identity == make_evidence_identity(kind, record)


def _require_identity_kind(identity: object, expected_kind: str, field: str) -> None:
    if not isinstance(identity, str):
        raise IdentityError(f"{field} must be an immutable {expected_kind} identity")
    match = IDENTITY_RE.fullmatch(identity)
    if match is None or match.group("kind") != expected_kind:
        raise IdentityError(f"{field} must be an immutable {expected_kind} identity")


def make_comparison_run_identity(task_lifecycle_id: str, replicate_id: str) -> str:
    """Derive the matched run identity from lifecycle and replicate only."""
    _require_identity_kind(task_lifecycle_id, "task-lifecycle", "task_lifecycle_id")
    if not replicate_id:
        raise IdentityError("replicate_id must not be empty")
    return make_identity(
        "comparison-run",
        {
            "task_lifecycle_id": task_lifecycle_id,
            "replicate_id": replicate_id,
        },
    )


def make_treatment_outcome_identity(
    run_id: str,
    *,
    study_kind: str,
    treatment_kind: str,
    treatment_id: str,
    technical_seed: int,
) -> str:
    """Derive one treatment outcome without changing its shared run identity."""
    _require_identity_kind(run_id, "comparison-run", "run_id")
    if not IDENTITY_RE.fullmatch(treatment_id):
        raise IdentityError("treatment_id must be an immutable FFB identity")
    if not study_kind:
        raise IdentityError("study_kind must not be empty")
    if not treatment_kind:
        raise IdentityError("treatment_kind must not be empty")
    if (
        not isinstance(technical_seed, int)
        or isinstance(technical_seed, bool)
        or technical_seed < 0
    ):
        raise IdentityError("technical_seed must be a non-negative integer")
    return make_identity(
        "treatment-outcome",
        {
            "run_id": run_id,
            "study_kind": study_kind,
            "treatment_kind": treatment_kind,
            "treatment_id": treatment_id,
            "technical_seed": technical_seed,
        },
    )


def verify_identity(
    record: Mapping[str, Any], *, expected_kind: str | None = None
) -> bool:
    identity = record.get("id")
    if not isinstance(identity, str):
        return False
    match = IDENTITY_RE.fullmatch(identity)
    if match is None:
        return False
    kind = match.group("kind")
    if expected_kind is not None and kind != expected_kind:
        return False
    return identity == make_identity(kind, record)


def is_immutable_revision(revision: str) -> bool:
    normalized = revision.strip().lower()
    if not normalized or normalized in _MUTABLE_REVISIONS:
        return False
    return not normalized.startswith(("refs/heads/", "refs/tags/", "branch:", "tag:"))


def is_exact_git_commit(revision: object) -> bool:
    """Return whether *revision* is a full lowercase SHA-1 Git object id.

    This predicate is deliberately syntactic.  Validation must not resolve a
    symbolic reference, invoke Git, or fetch a repository to decide whether a
    package binding is immutable.
    """

    return (
        isinstance(revision, str)
        and _EXACT_GIT_COMMIT_RE.fullmatch(revision) is not None
    )
