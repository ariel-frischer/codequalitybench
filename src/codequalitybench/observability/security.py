"""Deterministic offline controls for evidence prepared for distribution.

The helpers in this module operate only on explicitly supplied values and bytes. They do
not inspect the host filesystem, read credentials, access a network, or create archives.
Diagnostics intentionally contain rule identifiers and logical paths only, never matched
secret material or unsafe host paths.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from codequalitybench.identity import artifact_content_digest

_REDACTION_MARKER = b"[REDACTED]"
_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9._-]+$")
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")
_SECRET_RULES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("private-key", re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("github-token", re.compile(rb"\bghp_[A-Za-z0-9]{30,}\b")),
    ("aws-access-key", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    (
        "authorization-bearer",
        re.compile(rb"(?i)\bauthorization\s*:\s*bearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    ),
    (
        "assigned-secret",
        re.compile(
            rb"(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*"
            rb"[A-Za-z0-9._~+/=-]{12,}"
        ),
    ),
)


class DistributionSecurityError(ValueError):
    """Fail-closed security error with a non-secret-bearing stable code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class RedactionResult:
    """Exact distributed bytes and a safe transformation attestation."""

    content: bytes
    source_checksum: str
    distributed_checksum: str
    replacement_count: int
    transform_id: str = "literal-byte-redaction-v1"


@dataclass(frozen=True, order=True)
class SecretFinding:
    """A safe finding that deliberately excludes offsets and matching bytes."""

    rule_id: str
    logical_path: str


@dataclass(frozen=True)
class PolicyDecision:
    """Independent local-retention, deletion, and distribution decisions."""

    retain: bool
    deletion_eligible: bool
    distributable: bool
    reason_codes: tuple[str, ...]


def redact_bytes(content: bytes, prohibited_values: Iterable[bytes]) -> RedactionResult:
    """Replace each explicitly supplied prohibited byte string deterministically.

    Values are processed longest-first and then lexicographically so overlapping input is
    independent of caller iteration order. Missing values fail closed because an attested
    redaction must prove that every declared prohibited value was actually removed.
    """

    if not isinstance(content, bytes):
        raise DistributionSecurityError(
            "CHECK-REDACTION-VALUE", "redaction input must be exact bytes"
        )
    values = tuple(prohibited_values)
    if any(not isinstance(value, bytes) or not value for value in values):
        raise DistributionSecurityError(
            "CHECK-REDACTION-VALUE", "redaction values must be non-empty exact bytes"
        )

    result = content
    count = 0
    for value in sorted(set(values), key=lambda item: (-len(item), item)):
        occurrences = result.count(value)
        if occurrences == 0:
            raise DistributionSecurityError(
                "CHECK-REDACTION-MISSING",
                "a declared redaction value was absent from the source bytes",
            )
        result = result.replace(value, _REDACTION_MARKER)
        count += occurrences

    return RedactionResult(
        content=result,
        source_checksum=artifact_content_digest(content),
        distributed_checksum=artifact_content_digest(result),
        replacement_count=count,
    )


def _unsafe_path(message: str) -> DistributionSecurityError:
    return DistributionSecurityError("CHECK-SAFE-PATHS", message)


def validate_logical_path(logical_path: str) -> str:
    """Return a safe normalized POSIX bundle-relative path or fail closed."""

    if not isinstance(logical_path, str) or not logical_path:
        raise _unsafe_path("logical path is empty or not text")
    if "\x00" in logical_path:
        raise _unsafe_path("logical path contains a prohibited NUL character")
    if logical_path.startswith(("/", "~", "\\")):
        raise _unsafe_path("absolute, home, UNC, or device paths are prohibited")
    if _WINDOWS_DRIVE.match(logical_path) or "\\" in logical_path:
        raise _unsafe_path("drive-qualified and backslash paths are prohibited")

    parts = logical_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise _unsafe_path("logical path must be normalized without traversal")
    if any(_SAFE_COMPONENT.fullmatch(part) is None for part in parts):
        raise _unsafe_path("logical path contains a prohibited component")
    if posixpath.normpath(logical_path) != logical_path:
        raise _unsafe_path("logical path is not normalized")
    return logical_path


def _validate_link_target_syntax(target: str) -> None:
    if not isinstance(target, str) or not target or "\x00" in target:
        raise _unsafe_path("link target is empty, non-text, or contains NUL")
    if target.startswith(("/", "~", "\\")):
        raise _unsafe_path("absolute, home, UNC, or device link targets are prohibited")
    if _WINDOWS_DRIVE.match(target) or "\\" in target:
        raise _unsafe_path("drive-qualified and backslash link targets are prohibited")
    if "//" in target or any(part in {"", "."} for part in target.split("/")):
        raise _unsafe_path("link target must use normalized POSIX syntax")


def validate_safe_link(logical_path: str, target: str) -> str:
    """Resolve a logical link without touching the filesystem and reject root escape."""

    link_path = validate_logical_path(logical_path)
    _validate_link_target_syntax(target)
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(link_path), target))
    if resolved == ".." or resolved.startswith(("../", "/")):
        raise _unsafe_path("link target escapes the declared bundle root")
    return validate_logical_path(resolved)


def scan_candidate_bytes(
    logical_path: str, content: bytes
) -> tuple[SecretFinding, ...]:
    """Scan explicitly supplied candidate bytes with pinned deterministic offline rules."""

    safe_path = validate_logical_path(logical_path)
    if not isinstance(content, bytes):
        raise DistributionSecurityError(
            "CHECK-SECRET-SCANNING", "candidate content must be exact bytes"
        )
    findings = {
        SecretFinding(rule_id=rule_id, logical_path=safe_path)
        for rule_id, pattern in _SECRET_RULES
        if pattern.search(content) is not None
    }
    return tuple(sorted(findings))


def _parse_expiry(value: object) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def evaluate_distribution_policy(
    policy: Mapping[str, Any], *, as_of: datetime
) -> PolicyDecision:
    """Evaluate retention and distribution independently at a declared instant."""

    if as_of.tzinfo is None:
        raise DistributionSecurityError(
            "CHECK-RETENTION-DISTRIBUTION", "as_of must be timezone-aware"
        )
    now = as_of.astimezone(UTC)
    retention = policy.get("retention")
    distribution = policy.get("distribution")
    redaction = policy.get("redaction")
    legal_hold = policy.get("legal_hold") is True
    review_status = policy.get("review_status")
    expiry_value = policy.get("expires_at")
    expiry = _parse_expiry(expiry_value)

    reasons: set[str] = set()
    expired = retention == "expired" or (expiry is not None and expiry <= now)
    if expiry_value is not None and expiry is None:
        reasons.add("invalid-expiry")
    if expired:
        reasons.add("expired")
    if distribution != "distributable":
        reasons.add("distribution-not-authorized")
    if redaction not in {"not_required", "redacted", "tokenized"}:
        reasons.add("redaction-incomplete")
    if review_status != "approved":
        reasons.add("review-incomplete")
    if legal_hold:
        reasons.add("legal-hold")

    deletion_eligible = policy.get("deletion_eligible") is True and not legal_hold
    retain = retention not in {"deletion_eligible", "expired"} or legal_hold
    distributable = not any(
        reason
        in {
            "distribution-not-authorized",
            "expired",
            "invalid-expiry",
            "redaction-incomplete",
            "review-incomplete",
        }
        for reason in reasons
    )
    return PolicyDecision(
        retain=retain,
        deletion_eligible=deletion_eligible,
        distributable=distributable,
        reason_codes=tuple(sorted(reasons)),
    )
