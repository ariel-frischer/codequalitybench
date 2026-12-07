"""Closed deterministic validation for distributable observability inventories.

This module validates only explicitly supplied trusted-local bytes. It does not walk a
filesystem, follow links, create archives, publish data, or access live infrastructure.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from codequalitybench.identity import (
    artifact_content_digest,
    canonical_bytes,
    verify_identity,
)
from codequalitybench.observability.security import (
    DistributionSecurityError,
    evaluate_distribution_policy,
    scan_candidate_bytes,
    validate_logical_path,
)
from codequalitybench.validation.diagnostics import Diagnostic, ValidationReport, report
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

_SUPPORTED_VERSION = "1.0.0"
_REQUIRED_CONTENT_KINDS = frozenset(
    {"artifact", "receipt", "report", "schema", "policy", "compatibility-metadata"}
)


def canonical_inventory_checksum(entries: Sequence[Mapping[str, Any]]) -> str:
    """Checksum canonical ordered inventory entries without introducing an identity."""

    encoded = canonical_bytes({"entries": list(entries)})
    return artifact_content_digest(encoded)


def _diagnostic(code: str, path: str, message: str) -> Diagnostic:
    return Diagnostic(code=code, path=path, message=message)


def _parse_as_of(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _safe_schema_validation(
    bundle: Mapping[str, Any], schema_root: Path
) -> list[Diagnostic]:
    try:
        validate_schema_instance(
            schema_root, "distributable-bundle.schema.json", bundle
        )
    except SchemaContractError:
        return [
            _diagnostic(
                "CHECK-DISTRIBUTABLE-BUNDLE-SCHEMA",
                "bundle",
                "bundle does not conform to the closed distributable schema",
            )
        ]
    return []


def _entry_record_ids(entries: Sequence[object], content_kind: str) -> set[str]:
    return {
        record_id
        for entry in entries
        if isinstance(entry, dict)
        and entry.get("content_kind") == content_kind
        and isinstance((record_id := entry.get("record_id")), str)
    }


def _validate_redaction_attestations(
    bundle: Mapping[str, Any], entries: Sequence[object]
) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    raw_attestations = bundle.get("redaction_attestations")
    attestations = raw_attestations if isinstance(raw_attestations, list) else []
    by_id = {
        item.get("id"): item
        for item in attestations
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    if len(by_id) != len(attestations):
        diagnostics.append(
            _diagnostic(
                "CHECK-REDACTION",
                "redaction_attestations",
                "redaction attestation identities must be unique and complete",
            )
        )

    for item in attestations:
        if not isinstance(item, dict):
            continue
        if item.get("source_artifact_id") == item.get(
            "distributed_artifact_id"
        ) or item.get("source_checksum") == item.get("distributed_checksum"):
            diagnostics.append(
                _diagnostic(
                    "CHECK-REDACTION",
                    "redaction_attestations",
                    "changed distributed bytes require distinct source and distributed identities and checksums",
                )
            )

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        policy = entry.get("policy")
        policy = policy if isinstance(policy, dict) else {}
        attestation_id = entry.get("redaction_attestation_id")
        redaction_required = policy.get("redaction") in {"redacted", "tokenized"}
        if redaction_required and not isinstance(attestation_id, str):
            diagnostics.append(
                _diagnostic(
                    "CHECK-REDACTION",
                    str(entry.get("logical_path", "inventory")),
                    "redacted distributed content requires a frozen attestation",
                )
            )
            continue
        if isinstance(attestation_id, str):
            attestation = by_id.get(attestation_id)
            if not isinstance(attestation, dict):
                diagnostics.append(
                    _diagnostic(
                        "CHECK-REDACTION",
                        str(entry.get("logical_path", "inventory")),
                        "referenced redaction attestation is absent",
                    )
                )
            elif entry.get("record_id") != attestation.get(
                "distributed_artifact_id"
            ) or entry.get("checksum") != attestation.get("distributed_checksum"):
                diagnostics.append(
                    _diagnostic(
                        "CHECK-REDACTION",
                        str(entry.get("logical_path", "inventory")),
                        "entry does not match the attested distributed artifact form",
                    )
                )
    return diagnostics


def validate_distributable_bundle(
    bundle: Mapping[str, Any],
    content: Mapping[str, bytes],
    *,
    schema_root: Path,
) -> ValidationReport:
    """Validate exact closed inventory bytes and return sanitized deterministic findings."""

    diagnostics = _safe_schema_validation(bundle, schema_root)
    raw_entries = bundle.get("entries")
    entries = raw_entries if isinstance(raw_entries, list) else []
    entry_paths: list[str] = [
        str(entry["logical_path"])
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("logical_path"), str)
    ]

    safe_content: dict[str, bytes] = {}
    unsafe_content_count = 0
    for path, value in content.items():
        try:
            safe_path = validate_logical_path(path)
        except DistributionSecurityError:
            unsafe_content_count += 1
            continue
        if not isinstance(value, bytes):
            diagnostics.append(
                _diagnostic(
                    "CHECK-DISTRIBUTABLE-BUNDLE",
                    safe_path,
                    "inventory content must be supplied as exact bytes",
                )
            )
            continue
        safe_content[safe_path] = value
    if unsafe_content_count:
        diagnostics.append(
            _diagnostic(
                "CHECK-SAFE-PATHS",
                "inventory",
                "one or more candidate paths are unsafe",
            )
        )

    if entry_paths != sorted(entry_paths) or len(entry_paths) != len(set(entry_paths)):
        diagnostics.append(
            _diagnostic(
                "CHECK-DISTRIBUTABLE-BUNDLE",
                "entries",
                "inventory paths must be unique and ordered lexicographically",
            )
        )
    if set(entry_paths) != set(safe_content) or len(entry_paths) != len(entries):
        diagnostics.append(
            _diagnostic(
                "CHECK-DISTRIBUTABLE-BUNDLE",
                "entries",
                "inventory must account for every supplied byte and contain no missing entry",
            )
        )

    declared_checksum = bundle.get("inventory_checksum")
    if declared_checksum != canonical_inventory_checksum(
        [entry for entry in entries if isinstance(entry, dict)]
    ):
        diagnostics.append(
            _diagnostic(
                "CHECK-DISTRIBUTABLE-BUNDLE",
                "inventory_checksum",
                "ordered inventory checksum does not match canonical entries",
            )
        )
    if not verify_identity(bundle, expected_kind="distributable-bundle"):
        diagnostics.append(
            _diagnostic(
                "CHECK-DISTRIBUTABLE-BUNDLE",
                "id",
                "bundle immutable identity does not match canonical content",
            )
        )

    as_of = _parse_as_of(bundle.get("as_of"))
    if as_of is None:
        diagnostics.append(
            _diagnostic(
                "CHECK-RETENTION-DISTRIBUTION",
                "as_of",
                "bundle policy instant must be an explicit timezone-aware timestamp",
            )
        )

    present_kinds: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_path = entry.get("logical_path")
        if not isinstance(entry_path, str):
            continue
        try:
            safe_path = validate_logical_path(entry_path)
        except DistributionSecurityError:
            diagnostics.append(
                _diagnostic(
                    "CHECK-SAFE-PATHS",
                    "entries",
                    "one or more inventory logical paths are unsafe",
                )
            )
            continue
        content_kind = entry.get("content_kind")
        if isinstance(content_kind, str):
            present_kinds.add(content_kind)
        entry_bytes = safe_content.get(safe_path)
        if entry_bytes is None:
            continue
        if entry.get("checksum") != artifact_content_digest(entry_bytes):
            diagnostics.append(
                _diagnostic(
                    "CHECK-DISTRIBUTABLE-BUNDLE",
                    safe_path,
                    "entry checksum does not match supplied exact bytes",
                )
            )
        if entry.get("byte_size") != len(entry_bytes):
            diagnostics.append(
                _diagnostic(
                    "CHECK-DISTRIBUTABLE-BUNDLE",
                    safe_path,
                    "entry byte size does not match supplied exact bytes",
                )
            )
        findings = scan_candidate_bytes(safe_path, entry_bytes)
        if findings:
            rule_ids = ",".join(item.rule_id for item in findings)
            diagnostics.append(
                _diagnostic(
                    "CHECK-SECRET-SCANNING",
                    safe_path,
                    f"candidate bytes matched pinned secret rule identifiers: {rule_ids}",
                )
            )
        scan = entry.get("secret_scan")
        if not isinstance(scan, dict) or scan != {
            "rule_set": "factoryflowbench-offline-secrets-v1",
            "status": "clean",
            "finding_count": 0,
        }:
            diagnostics.append(
                _diagnostic(
                    "CHECK-SECRET-SCANNING",
                    safe_path,
                    "entry lacks the exact clean pinned-rule scan attestation",
                )
            )
        policy = entry.get("policy")
        if not isinstance(policy, dict) or as_of is None:
            diagnostics.append(
                _diagnostic(
                    "CHECK-RETENTION-DISTRIBUTION",
                    safe_path,
                    "entry distribution policy is missing or cannot be evaluated",
                )
            )
        else:
            decision = evaluate_distribution_policy(policy, as_of=as_of)
            if not decision.distributable:
                diagnostics.append(
                    _diagnostic(
                        "CHECK-RETENTION-DISTRIBUTION",
                        safe_path,
                        "entry policy does not independently authorize distribution: "
                        + ",".join(decision.reason_codes),
                    )
                )

    missing_kinds = sorted(_REQUIRED_CONTENT_KINDS - present_kinds)
    if missing_kinds:
        diagnostics.append(
            _diagnostic(
                "CHECK-DISTRIBUTABLE-BUNDLE",
                "entries",
                "required allowlisted content classes are absent: "
                + ",".join(missing_kinds),
            )
        )

    compatibility = bundle.get("compatibility_metadata")
    if not isinstance(compatibility, dict) or any(
        value != _SUPPORTED_VERSION for value in compatibility.values()
    ):
        diagnostics.append(
            _diagnostic(
                "CHECK-DISTRIBUTABLE-BUNDLE",
                "compatibility_metadata",
                "unknown or unsupported compatibility versions fail closed",
            )
        )

    drill_down = bundle.get("drill_down")
    drill_down = drill_down if isinstance(drill_down, dict) else {}
    expected_by_kind = {
        "report_ids": _entry_record_ids(entries, "report"),
        "receipt_ids": _entry_record_ids(entries, "receipt"),
        "artifact_ids": _entry_record_ids(entries, "artifact"),
    }
    for field, expected_ids in expected_by_kind.items():
        declared = drill_down.get(field)
        if not isinstance(declared, list) or set(declared) != expected_ids:
            diagnostics.append(
                _diagnostic(
                    "CHECK-DISTRIBUTABLE-BUNDLE",
                    f"drill_down.{field}",
                    "drill-down identities must close exactly over inventoried records",
                )
            )

    diagnostics.extend(_validate_redaction_attestations(bundle, entries))
    return report(diagnostics)


def inventory_as_json(entries: Sequence[Mapping[str, Any]]) -> bytes:
    """Render deterministic inventory JSON for offline inspection, not archive creation."""

    return (
        json.dumps(
            list(entries), ensure_ascii=False, separators=(",", ":"), sort_keys=True
        )
        + "\n"
    ).encode()
