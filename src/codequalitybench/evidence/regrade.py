"""Deterministic read-only projection of retained evidence for offline regrade.

This module never executes a verifier. It validates caller-supplied immutable
evidence, derives a closed input identity set, and records separately identified
outputs or typed missingness supplied by an offline caller.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from codequalitybench.evidence.integrity import validate_evidence_graph
from codequalitybench.identity import IDENTITY_RE, make_evidence_identity


@dataclass(frozen=True, slots=True)
class RegradeProjection:
    """Verified immutable identity projection from one original manifest."""

    original_manifest_id: str
    original_integrity_root: str
    input_descriptor_ids: tuple[str, ...]
    input_content_digests: tuple[str, ...]


def _reachable_descriptor_ids(
    manifest: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]]
) -> tuple[str, ...]:
    pending = [
        str(item.get("resolution", {}).get("record_id", ""))
        for item in manifest.get("obligations", [])
        if isinstance(item, Mapping) and isinstance(item.get("resolution"), Mapping)
    ]
    visited: set[str] = set()
    descriptors: set[str] = set()
    while pending:
        record_id = pending.pop()
        if not record_id or record_id in visited:
            continue
        visited.add(record_id)
        record = records.get(record_id)
        if not isinstance(record, Mapping):
            continue
        kind = record.get("record_kind")
        if kind == "artifact-descriptor":
            descriptors.add(record_id)
            pending.append(str(record.get("retention_receipt_id", "")))
            pending.append(str(record.get("redaction_receipt_id", "")))
            pending.extend(
                str(item) for item in record.get("deduplicates_content_of", [])
            )
        elif kind == "git-evidence-bundle":
            for component in record.get("components", []):
                if isinstance(component, Mapping):
                    pending.append(str(component.get("descriptor_id", "")))
            pending.append(str(record.get("reconstruction_receipt_id", "")))
        elif kind == "reconstruction-receipt":
            pending.extend(str(item) for item in record.get("input_descriptor_ids", []))
        elif kind == "cleanup-receipt":
            pending.append(str(record.get("target_id", "")))
    return tuple(sorted(descriptors))


def project_regrade_inputs(
    manifest: Mapping[str, Any],
    records: Mapping[str, Mapping[str, Any]],
    *,
    payloads: Mapping[str, bytes] | None = None,
) -> RegradeProjection:
    """Validate original evidence and return only immutable input identities."""

    validate_evidence_graph(manifest, records, payloads=payloads)
    descriptor_ids = _reachable_descriptor_ids(manifest, records)
    digests: list[str] = []
    for descriptor_id in descriptor_ids:
        content = records[descriptor_id].get("content")
        if not isinstance(content, Mapping) or not isinstance(
            content.get("sha256"), str
        ):
            raise TypeError(
                "regrade input descriptor lacks an immutable content digest"
            )
        digests.append(str(content["sha256"]))
    return RegradeProjection(
        original_manifest_id=str(manifest["id"]),
        original_integrity_root=str(manifest["integrity_root"]),
        input_descriptor_ids=descriptor_ids,
        input_content_digests=tuple(digests),
    )


def _validated_ids(values: Sequence[str], *, kind: str) -> tuple[str, ...]:
    result = tuple(values)
    if len(result) != len(set(result)):
        raise ValueError(f"{kind} identities must be unique")
    expected_prefix = f"ffb:{kind}:sha256:"
    if any(
        IDENTITY_RE.fullmatch(value) is None or not value.startswith(expected_prefix)
        for value in result
    ):
        raise ValueError(f"invalid {kind} identity")
    return result


def build_regrade_receipt(
    projection: RegradeProjection,
    *,
    verifier_id: str,
    output_descriptor_ids: Sequence[str],
    missing_evidence_ids: Sequence[str],
) -> dict[str, Any]:
    """Build a separate derived receipt from supplied static verifier evidence."""

    if not isinstance(projection, RegradeProjection):
        raise TypeError("projection must be a verified RegradeProjection")
    if IDENTITY_RE.fullmatch(verifier_id) is None:
        raise ValueError("verifier_id must be an immutable canonical identity")
    outputs = _validated_ids(output_descriptor_ids, kind="artifact-descriptor")
    missing = _validated_ids(missing_evidence_ids, kind="missing-evidence")
    if not outputs and not missing:
        raise ValueError(
            "regrade requires an output descriptor or typed missing evidence"
        )
    if set(outputs) & set(projection.input_descriptor_ids):
        raise ValueError("regrade outputs must have identities distinct from inputs")

    derivation = {
        "operation": "offline-read-only-regrade-projection-v1",
        "original_manifest_id": projection.original_manifest_id,
        "original_integrity_root": projection.original_integrity_root,
        "verifier_id": verifier_id,
        "input_descriptor_ids": list(projection.input_descriptor_ids),
        "input_content_digests": list(projection.input_content_digests),
        "output_descriptor_ids": list(outputs),
        "missing_evidence_ids": list(missing),
    }
    encoded = json.dumps(
        derivation,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    body: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "regrade-receipt",
        "original_manifest_id": projection.original_manifest_id,
        "verifier_id": verifier_id,
        "input_descriptor_ids": list(projection.input_descriptor_ids),
        "output_descriptor_ids": list(outputs),
        "missing_evidence_ids": list(missing),
        "derivation_digest": f"sha256:{hashlib.sha256(encoded).hexdigest()}",
    }
    body["id"] = make_evidence_identity("regrade-receipt", body)
    return body
