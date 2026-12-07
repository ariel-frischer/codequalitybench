"""Deterministic pre-acceptance screening for first-party evidence bytes.

The scanner operates only on caller-supplied logical paths and exact bytes. It never
reads host configuration, credentials, files, environment variables, or network state.
Receipts contain stable categories, normalized logical paths, and digests only. They
never include matched values, offsets, excerpts, usernames, or host identifiers.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from codequalitybench.evidence.artifacts import ArtifactAcceptance, ArtifactLedger
from codequalitybench.identity import artifact_content_digest, make_evidence_identity

_IDENTITY = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
_SAFE_PATH = re.compile(r"^[A-Za-z0-9._/-]+$")
_REDACTION_MARKER = b"[REDACTED]"


class ScreeningAction(StrEnum):
    """Closed action selected by an immutable screening policy."""

    REDACT = "redact"
    REJECT = "reject"


@dataclass(frozen=True, slots=True)
class ScreeningPolicy:
    """Pinned detector and policy identities with deterministic dispositions."""

    detector_id: str
    policy_id: str
    default_action: ScreeningAction | str = ScreeningAction.REJECT
    false_positive_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if _IDENTITY.fullmatch(self.detector_id) is None:
            raise ValueError("detector_id must be a kind-qualified SHA-256 identity")
        if _IDENTITY.fullmatch(self.policy_id) is None:
            raise ValueError("policy_id must be a kind-qualified SHA-256 identity")
        object.__setattr__(self, "default_action", ScreeningAction(self.default_action))
        paths = tuple(sorted(set(self.false_positive_paths)))
        for path in paths:
            _validate_candidate_path(path, allow_git_metadata=False)
        object.__setattr__(self, "false_positive_paths", paths)


@dataclass(frozen=True, order=True, slots=True)
class ScreeningFinding:
    """Safe finding metadata that excludes matched bytes and positions."""

    category: str
    logical_path: str
    rule_id: str


@dataclass(frozen=True, slots=True)
class ScreeningResult:
    """A safe accepted form or a rejected decision plus non-echoing receipt."""

    accepted_content: bytes | None
    findings: tuple[ScreeningFinding, ...]
    receipt: Mapping[str, Any]

    @property
    def accepted(self) -> bool:
        return self.accepted_content is not None


@dataclass(frozen=True, slots=True)
class SecuredArtifactAcceptance:
    """Screening result and optional artifact decision from the safe bytes only."""

    screening: ScreeningResult
    artifact_acceptance: ArtifactAcceptance | None


@dataclass(frozen=True, slots=True)
class _Rule:
    id: str
    category: str
    pattern: re.Pattern[bytes]


_RULES: tuple[_Rule, ...] = (
    _Rule(
        "authorization-bearer-v1",
        "authorization_header",
        re.compile(rb"(?i)\bauthorization\s*:\s*bearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    ),
    _Rule(
        "private-key-v1",
        "private_key",
        re.compile(
            rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?"
            rb"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    _Rule(
        "credential-assignment-v1",
        "credential",
        re.compile(
            rb"(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*"
            rb"[^\s\x00]{12,}"
        ),
    ),
    _Rule(
        "credential-remote-url-v1",
        "remote_url",
        re.compile(rb"(?i)https?://[^\s/@:]+:[^\s/@]+@[^\s]+"),
    ),
    _Rule(
        "git-user-name-v1",
        "username",
        re.compile(rb"(?im)^\s*user\.name\s*=\s*[^\r\n]+"),
    ),
    _Rule(
        "home-path-v1",
        "home_path",
        re.compile(rb"(?i)(?:/home/|/Users/)[A-Za-z0-9._-]+(?:/[^\s\x00]*)?"),
    ),
    _Rule(
        "sensitive-environment-v1",
        "environment_data",
        re.compile(
            rb"(?im)^\s*(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|HOME|USER|USERNAME)\s*=\s*[^\r\n]+"
        ),
    ),
    _Rule(
        "host-identifier-v1",
        "host_metadata",
        re.compile(rb"(?im)^\s*(?:hostname|host_id|machine_id)\s*=\s*[^\r\n]+"),
    ),
)


def _validate_candidate_path(logical_path: str, *, allow_git_metadata: bool) -> str:
    if not isinstance(logical_path, str) or not logical_path or "\x00" in logical_path:
        raise ValueError("logical path must be non-empty safe text")
    if logical_path.startswith(("/", "~", "\\")) or "\\" in logical_path:
        raise ValueError("logical path must be normalized and relative")
    parts = logical_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError("logical path must not contain traversal")
    if _SAFE_PATH.fullmatch(logical_path) is None:
        raise ValueError("logical path contains prohibited characters")
    if not allow_git_metadata and ".git" in parts:
        raise ValueError("raw Git metadata is prohibited")
    return logical_path


def _receipt_path(logical_path: str, *, git_metadata: bool) -> str:
    if not git_metadata:
        return logical_path
    leaf = logical_path.rsplit("/", 1)[-1]
    safe_leaf = re.sub(r"[^A-Za-z0-9._-]", "-", leaf) or "entry"
    return f"prohibited-git-metadata/{safe_leaf}"


def _git_metadata_finding(logical_path: str) -> ScreeningFinding | None:
    parts = logical_path.split("/")
    if ".git" not in parts:
        return None
    return ScreeningFinding(
        category="git_metadata",
        logical_path=_receipt_path(logical_path, git_metadata=True),
        rule_id="raw-git-metadata-v1",
    )


def _content_findings(
    logical_path: str, content: bytes
) -> tuple[ScreeningFinding, ...]:
    return tuple(
        sorted(
            {
                ScreeningFinding(
                    category=rule.category,
                    logical_path=logical_path,
                    rule_id=rule.id,
                )
                for rule in _RULES
                if rule.pattern.search(content) is not None
            }
        )
    )


def _redact(content: bytes, categories: frozenset[str]) -> bytes:
    result = content
    for rule in _RULES:
        if rule.category in categories:
            result = rule.pattern.sub(_REDACTION_MARKER, result)
    return result


def _build_receipt(
    *,
    policy: ScreeningPolicy,
    source_digest: str,
    output_digest: str | Mapping[str, str],
    findings: tuple[ScreeningFinding, ...],
    actions: list[str],
    disposition: str,
    review_required: bool,
) -> Mapping[str, Any]:
    body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "redaction-receipt",
        "detector_id": policy.detector_id,
        "policy_id": policy.policy_id,
        "source_digest": source_digest,
        "output_digest": output_digest,
        "finding_categories": sorted({finding.category for finding in findings}),
        "affected_paths": sorted({finding.logical_path for finding in findings}),
        "actions": actions,
        "review_required": review_required,
        "disposition": disposition,
    }
    body["id"] = make_evidence_identity("redaction-receipt", body)
    return MappingProxyType(body)


def screen_candidate_bytes(
    logical_path: str,
    content: bytes,
    *,
    policy: ScreeningPolicy,
) -> ScreeningResult:
    """Screen exact caller-supplied bytes before they cross the artifact boundary."""

    if not isinstance(content, bytes):
        raise TypeError("candidate content must be exact bytes")
    safe_path = _validate_candidate_path(logical_path, allow_git_metadata=True)
    git_finding = _git_metadata_finding(safe_path)
    receipt_path = _receipt_path(safe_path, git_metadata=git_finding is not None)
    findings = list(_content_findings(receipt_path, content))
    if git_finding is not None:
        findings.append(git_finding)
    normalized_findings = tuple(sorted(set(findings)))
    source_digest = artifact_content_digest(content)

    if not normalized_findings:
        receipt = _build_receipt(
            policy=policy,
            source_digest=source_digest,
            output_digest=source_digest,
            findings=(),
            actions=["none"],
            disposition="not_required",
            review_required=False,
        )
        return ScreeningResult(content, (), receipt)

    if safe_path in policy.false_positive_paths and git_finding is None:
        false_positive = (
            ScreeningFinding(
                category="false_positive",
                logical_path=safe_path,
                rule_id="declared-false-positive-v1",
            ),
        )
        receipt = _build_receipt(
            policy=policy,
            source_digest=source_digest,
            output_digest=source_digest,
            findings=false_positive,
            actions=["review"],
            disposition="accepted",
            review_required=True,
        )
        return ScreeningResult(content, false_positive, receipt)

    if policy.default_action is ScreeningAction.REJECT or git_finding is not None:
        receipt = _build_receipt(
            policy=policy,
            source_digest=source_digest,
            output_digest={"kind": "not_applicable", "reason_code": "rejected"},
            findings=normalized_findings,
            actions=["reject"],
            disposition="rejected",
            review_required=False,
        )
        return ScreeningResult(None, normalized_findings, receipt)

    categories = frozenset(finding.category for finding in normalized_findings)
    redacted = _redact(content, categories)
    if redacted == content:
        raise ValueError("redaction policy could not produce a distinct safe output")
    receipt = _build_receipt(
        policy=policy,
        source_digest=source_digest,
        output_digest=artifact_content_digest(redacted),
        findings=normalized_findings,
        actions=["redact"],
        disposition="accepted",
        review_required=False,
    )
    return ScreeningResult(redacted, normalized_findings, receipt)


def secure_accept_artifact(
    ledger: ArtifactLedger,
    *,
    payload: bytes,
    logical_identity: str,
    category: str,
    media_type: str,
    compression: str,
    content_reference: str,
    provenance: Mapping[str, Any],
    retention_receipt_id: str,
    screening_policy: ScreeningPolicy,
    upload_state: str = "complete_verified",
    availability_state: str = "available",
    observed_at: str = "1970-01-01T00:00:00Z",
) -> SecuredArtifactAcceptance:
    """Screen first, then charge and accept only the resulting safe exact bytes."""

    if not isinstance(ledger, ArtifactLedger):
        raise TypeError("ledger must be an ArtifactLedger")
    screening = screen_candidate_bytes(
        logical_identity,
        payload,
        policy=screening_policy,
    )
    if not screening.accepted or screening.accepted_content is None:
        return SecuredArtifactAcceptance(screening, None)
    redaction_receipt_id = (
        screening.receipt["id"]
        if screening.receipt["disposition"] != "not_required"
        else None
    )
    acceptance = ledger.accept(
        payload=screening.accepted_content,
        logical_identity=logical_identity,
        category=category,
        media_type=media_type,
        compression=compression,
        content_reference=content_reference,
        provenance=provenance,
        retention_receipt_id=retention_receipt_id,
        redaction_receipt_id=redaction_receipt_id,
        upload_state=upload_state,
        availability_state=availability_state,
        observed_at=observed_at,
    )
    return SecuredArtifactAcceptance(screening, acceptance)
