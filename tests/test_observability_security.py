from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from codequalitybench.identity import (
    artifact_content_digest,
    make_observability_identity,
)
from codequalitybench.observability.bundles import (
    canonical_inventory_checksum,
    validate_distributable_bundle,
)
from codequalitybench.observability.security import (
    DistributionSecurityError,
    evaluate_distribution_policy,
    redact_bytes,
    scan_candidate_bytes,
    validate_logical_path,
    validate_safe_link,
)


def test_redaction_is_deterministic_traceable_and_changes_exact_byte_identity() -> None:
    source = b'{"authorization":"Bearer invented-secret-value"}\n'

    first = redact_bytes(source, [b"invented-secret-value"])
    second = redact_bytes(source, [b"invented-secret-value"])

    assert first == second
    assert first.content == b'{"authorization":"Bearer [REDACTED]"}\n'
    assert first.source_checksum == artifact_content_digest(source)
    assert first.distributed_checksum == artifact_content_digest(first.content)
    assert first.source_checksum != first.distributed_checksum
    assert first.replacement_count == 1
    assert b"invented-secret-value" not in first.content
    assert "invented-secret-value" not in repr(first)


def test_redaction_rejects_empty_or_missing_values() -> None:
    with pytest.raises(DistributionSecurityError, match="REDACTION-VALUE"):
        redact_bytes(b"safe", [b""])
    with pytest.raises(DistributionSecurityError, match="REDACTION-MISSING"):
        redact_bytes(b"safe", [b"invented-secret"])


@pytest.mark.parametrize(
    ("rule_id", "content"),
    [
        ("github-token", b"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
        ("aws-access-key", b"AKIAIOSFODNN7EXAMPLE"),
        ("authorization-bearer", b"Authorization: Bearer invented-token-1234567890"),
        ("private-key", b"-----BEGIN PRIVATE KEY-----\ninvented\n"),
        ("assigned-secret", b"api_key=invented-secret-value-123456"),
    ],
)
def test_pinned_secret_rules_find_fake_credentials_without_echo(
    rule_id: str, content: bytes
) -> None:
    findings = scan_candidate_bytes("artifacts/output.txt", content)

    assert [finding.rule_id for finding in findings] == [rule_id]
    assert all(finding.logical_path == "artifacts/output.txt" for finding in findings)
    rendered = repr(findings)
    assert content.decode(errors="ignore") not in rendered
    assert "invented-secret-value-123456" not in rendered
    assert "invented-token-1234567890" not in rendered


def test_secret_scanner_is_deterministic_and_accepts_safe_bytes() -> None:
    content = b"ordinary invented fixture output\n"
    assert scan_candidate_bytes("artifacts/output.txt", content) == ()
    assert scan_candidate_bytes("artifacts/output.txt", content) == ()


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "/etc/passwd",
        "~/private/file",
        "C:/Users/alice/secret.txt",
        "\\\\server\\share\\secret.txt",
        "../escape.txt",
        "safe//file.txt",
        "safe\\file.txt",
        "safe/secret\x00.txt",
        "",
    ],
)
def test_logical_paths_reject_cross_platform_host_and_escape_forms(
    unsafe_path: str,
) -> None:
    with pytest.raises(DistributionSecurityError) as caught:
        validate_logical_path(unsafe_path)
    assert caught.value.code == "CHECK-SAFE-PATHS"
    if unsafe_path:
        assert unsafe_path not in str(caught.value)


def test_logical_paths_accept_only_normalized_posix_bundle_relative_paths() -> None:
    assert validate_logical_path("artifacts/output.json") == "artifacts/output.json"


@pytest.mark.parametrize(
    ("link_path", "target"),
    [
        ("artifacts/latest.json", "../../restricted/source.json"),
        ("artifacts/latest.json", "/restricted/source.json"),
        ("artifacts/latest.json", "C:/restricted/source.json"),
    ],
)
def test_links_must_resolve_inside_the_declared_logical_root(
    link_path: str, target: str
) -> None:
    with pytest.raises(DistributionSecurityError, match="CHECK-SAFE-PATHS"):
        validate_safe_link(link_path, target)


def test_safe_relative_link_is_normalized_without_filesystem_access() -> None:
    assert (
        validate_safe_link("artifacts/latest.json", "versions/output-v2.json")
        == "artifacts/versions/output-v2.json"
    )


def test_retention_does_not_grant_distribution_and_expiry_fails_closed() -> None:
    as_of = datetime(2026, 8, 27, tzinfo=UTC)
    retained = evaluate_distribution_policy(
        {
            "retention": "restricted",
            "distribution": "restricted",
            "redaction": "redacted",
            "legal_hold": True,
            "deletion_eligible": True,
            "review_status": "approved",
        },
        as_of=as_of,
    )
    assert retained.retain
    assert not retained.distributable
    assert not retained.deletion_eligible
    assert "distribution-not-authorized" in retained.reason_codes
    assert "legal-hold" in retained.reason_codes

    expired = evaluate_distribution_policy(
        {
            "retention": "expired",
            "distribution": "distributable",
            "redaction": "redacted",
            "legal_hold": False,
            "deletion_eligible": True,
            "review_status": "approved",
            "expires_at": "2026-08-26T00:00:00Z",
        },
        as_of=as_of,
    )
    assert not expired.distributable
    assert expired.deletion_eligible
    assert "expired" in expired.reason_codes


def test_distribution_requires_approved_review_and_safe_redaction_state() -> None:
    as_of = datetime(2026, 8, 27, tzinfo=UTC)
    pending = evaluate_distribution_policy(
        {
            "retention": "standard",
            "distribution": "distributable",
            "redaction": "pending_review",
            "legal_hold": False,
            "deletion_eligible": False,
            "review_status": "pending",
        },
        as_of=as_of,
    )
    assert not pending.distributable
    assert pending.reason_codes == ("redaction-incomplete", "review-incomplete")

    approved = evaluate_distribution_policy(
        {
            "retention": "standard",
            "distribution": "distributable",
            "redaction": "not_required",
            "legal_hold": False,
            "deletion_eligible": False,
            "review_status": "approved",
        },
        as_of=as_of,
    )
    assert approved.distributable
    assert approved.reason_codes == ()


_ID = {
    "study": "ffb:study:sha256:" + "1" * 64,
    "artifact": "ffb:evidence-artifact:sha256:" + "2" * 64,
    "receipt": "ffb:metric-receipt:sha256:" + "3" * 64,
    "report": "ffb:aggregate-report:sha256:" + "4" * 64,
}


def _approved_policy() -> dict[str, Any]:
    return {
        "retention": "standard",
        "distribution": "distributable",
        "redaction": "not_required",
        "legal_hold": False,
        "deletion_eligible": False,
        "review_status": "approved",
        "expires_at": None,
    }


def _valid_bundle() -> tuple[dict[str, Any], dict[str, bytes]]:
    content = {
        "artifacts/result.txt": b"safe invented artifact\n",
        "compatibility/versions.json": b'{"version":"1.0.0"}\n',
        "policies/distribution.json": b'{"distribution":"distributable"}\n',
        "receipts/metric.json": b'{"kind":"metric-receipt"}\n',
        "reports/aggregate.json": b'{"kind":"aggregate-report"}\n',
        "schemas/report.schema.json": b'{"type":"object"}\n',
    }
    kinds_and_ids = {
        "artifacts/result.txt": ("artifact", _ID["artifact"]),
        "compatibility/versions.json": ("compatibility-metadata", None),
        "policies/distribution.json": ("policy", None),
        "receipts/metric.json": ("receipt", _ID["receipt"]),
        "reports/aggregate.json": ("report", _ID["report"]),
        "schemas/report.schema.json": ("schema", None),
    }
    entries = [
        {
            "logical_path": path,
            "content_kind": kinds_and_ids[path][0],
            "record_id": kinds_and_ids[path][1],
            "checksum": artifact_content_digest(value),
            "byte_size": len(value),
            "media_type": "application/json"
            if path.endswith(".json")
            else "text/plain",
            "policy": _approved_policy(),
            "secret_scan": {
                "rule_set": "factoryflowbench-offline-secrets-v1",
                "status": "clean",
                "finding_count": 0,
            },
            "redaction_attestation_id": None,
        }
        for path, value in sorted(content.items())
    ]
    bundle: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "distributable-bundle",
        "study_id": _ID["study"],
        "profile": {"level": "core", "version": "1.0.0"},
        "as_of": "2026-08-27T00:00:00Z",
        "entries": entries,
        "inventory_checksum": canonical_inventory_checksum(entries),
        "redaction_attestations": [],
        "compatibility_metadata": {
            name: "1.0.0"
            for name in (
                "producer",
                "consumer",
                "schema",
                "reducer",
                "receipt",
                "report",
                "profile",
                "bundle",
                "adapter",
            )
        },
        "drill_down": {
            "report_ids": [_ID["report"]],
            "receipt_ids": [_ID["receipt"]],
            "artifact_ids": [_ID["artifact"]],
        },
    }
    bundle["id"] = make_observability_identity("distributable-bundle", bundle)
    return bundle, content


def _bundle_codes(bundle: dict[str, Any], content: dict[str, bytes]) -> set[str]:
    report = validate_distributable_bundle(
        bundle,
        content,
        schema_root=Path(__file__).parents[1] / "schemas",
    )
    return {item.code for item in report.diagnostics}


def test_closed_bundle_validation_is_deterministic_and_accepts_approved_bytes() -> None:
    bundle, content = _valid_bundle()
    first = validate_distributable_bundle(
        bundle, content, schema_root=Path(__file__).parents[1] / "schemas"
    )
    second = validate_distributable_bundle(
        bundle,
        dict(reversed(tuple(content.items()))),
        schema_root=Path(__file__).parents[1] / "schemas",
    )
    assert first.ok
    assert first == second
    assert (
        canonical_inventory_checksum(bundle["entries"]) == bundle["inventory_checksum"]
    )


@pytest.mark.parametrize(
    ("mutation", "expected_code"),
    [
        ("extra", "CHECK-DISTRIBUTABLE-BUNDLE"),
        ("missing", "CHECK-DISTRIBUTABLE-BUNDLE"),
        ("checksum", "CHECK-DISTRIBUTABLE-BUNDLE"),
        ("size", "CHECK-DISTRIBUTABLE-BUNDLE"),
        ("secret", "CHECK-SECRET-SCANNING"),
        ("expired", "CHECK-RETENTION-DISTRIBUTION"),
        ("order", "CHECK-DISTRIBUTABLE-BUNDLE"),
        ("compatibility", "CHECK-DISTRIBUTABLE-BUNDLE"),
        ("drill-down", "CHECK-DISTRIBUTABLE-BUNDLE"),
    ],
)
def test_closed_bundle_rejects_unapproved_or_contract_incomplete_content(
    mutation: str, expected_code: str
) -> None:
    bundle, content = _valid_bundle()
    if mutation == "extra":
        content["unknown/extra.txt"] = b"untracked"
    elif mutation == "missing":
        content.pop("artifacts/result.txt")
    elif mutation == "checksum":
        bundle["entries"][0]["checksum"] = "sha256:" + "0" * 64
    elif mutation == "size":
        bundle["entries"][0]["byte_size"] += 1
    elif mutation == "secret":
        content["artifacts/result.txt"] = b"api_key=invented-secret-value-123456"
    elif mutation == "expired":
        bundle["entries"][0]["policy"]["retention"] = "expired"
    elif mutation == "order":
        bundle["entries"] = list(reversed(bundle["entries"]))
    elif mutation == "compatibility":
        bundle["compatibility_metadata"]["consumer"] = "2.0.0"
    elif mutation == "drill-down":
        bundle["drill_down"]["artifact_ids"] = [
            "ffb:evidence-artifact:sha256:" + "f" * 64
        ]
    assert expected_code in _bundle_codes(bundle, content)


def test_schema_rejects_unknown_inventory_fields() -> None:
    bundle, content = _valid_bundle()
    bundle["entries"][0]["host_path"] = "/home/alice/private"
    codes = _bundle_codes(bundle, content)
    assert "CHECK-DISTRIBUTABLE-BUNDLE-SCHEMA" in codes


def test_approved_distribution_fixture_passes_closed_validation() -> None:
    fixture_path = (
        Path(__file__).parent
        / "fixtures"
        / "observability"
        / "valid"
        / "distribution"
        / "approved.json"
    )
    fixture = json.loads(fixture_path.read_text())
    content = {path: value.encode() for path, value in fixture["content_utf8"].items()}
    report = validate_distributable_bundle(
        fixture["bundle"],
        content,
        schema_root=Path(__file__).parents[1] / "schemas",
    )
    assert report.ok


def test_every_adversarial_distribution_fixture_fails_with_targeted_safe_code() -> None:
    fixture_dir = (
        Path(__file__).parent
        / "fixtures"
        / "observability"
        / "invalid"
        / "distribution"
    )
    fixtures = sorted(fixture_dir.glob("*.json"))
    for fixture_path in fixtures:
        fixture = json.loads(fixture_path.read_text())
        if "link" in fixture:
            with pytest.raises(DistributionSecurityError) as caught:
                validate_safe_link(**fixture["link"])
            codes = {caught.value.code}
            rendered = str(caught.value)
        else:
            content = {
                path: value.encode() for path, value in fixture["content_utf8"].items()
            }
            report = validate_distributable_bundle(
                fixture["bundle"],
                content,
                schema_root=Path(__file__).parents[1] / "schemas",
            )
            codes = {item.code for item in report.diagnostics}
            rendered = repr(report.as_dict())
        assert set(fixture["expected_codes"]) <= codes, fixture["case"]
        assert "invented-fixture-secret-123456" not in rendered
        assert "/home/invented/private.txt" not in rendered
