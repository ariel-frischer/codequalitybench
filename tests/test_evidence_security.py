from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from codequalitybench.evidence.artifacts import ArtifactLedger
from codequalitybench.evidence.policy import EvidenceLimits
from codequalitybench.evidence.security import (
    ScreeningAction,
    ScreeningPolicy,
    screen_candidate_bytes,
    secure_accept_artifact,
)
from codequalitybench.validation.schema_contracts import validate_schema_instance

DETECTOR_ID = "ffb:detector:sha256:" + "d" * 64
POLICY_ID = "ffb:capture-policy:sha256:" + "c" * 64
RETENTION_ID = "ffb:retention-receipt:sha256:" + "e" * 64
SCHEMAS = Path(__file__).parents[1] / "schemas"


def _limits() -> EvidenceLimits:
    return EvidenceLimits(
        per_file_bytes=10_000,
        per_category_bytes=20_000,
        per_cell_bytes=30_000,
        per_study_bytes=40_000,
        per_category_count=10,
        per_cell_count=20,
        per_study_count=30,
    )


def _policy(
    *,
    default_action: ScreeningAction = ScreeningAction.REJECT,
    false_positive_paths: tuple[str, ...] = (),
) -> ScreeningPolicy:
    return ScreeningPolicy(
        detector_id=DETECTOR_ID,
        policy_id=POLICY_ID,
        default_action=default_action,
        false_positive_paths=false_positive_paths,
    )


@pytest.mark.parametrize(
    ("category", "logical_path", "payload", "prohibited"),
    [
        (
            "credential",
            "logs/token.txt",
            b"api_key=invented-secret-value-123456",
            b"invented-secret-value-123456",
        ),
        (
            "authorization_header",
            "logs/http.txt",
            b"Authorization: Bearer invented-token-1234567890",
            b"invented-token-1234567890",
        ),
        (
            "private_key",
            "logs/key.txt",
            b"-----BEGIN PRIVATE KEY-----\ninvented-private-material\n-----END PRIVATE KEY-----",
            b"invented-private-material",
        ),
        (
            "remote_url",
            "metadata/config.txt",
            b"url=https://invented-user:invented-pass@example.invalid/repo.git",
            b"invented-pass",
        ),
        (
            "username",
            "metadata/identity.txt",
            b"user.name=Invented Operator",
            b"Invented Operator",
        ),
        (
            "home_path",
            "logs/path.txt",
            b"output=/home/invented-user/private/result.json",
            b"/home/invented-user",
        ),
        (
            "environment_data",
            "logs/env.txt",
            b"AWS_SECRET_ACCESS_KEY=invented-secret-value-123456",
            b"invented-secret-value-123456",
        ),
        (
            "host_metadata",
            "logs/host.txt",
            b"hostname=runner-invented-01",
            b"runner-invented-01",
        ),
    ],
)
def test_screening_rejects_prohibited_values_without_echo(
    category: str, logical_path: str, payload: bytes, prohibited: bytes
) -> None:
    result = screen_candidate_bytes(logical_path, payload, policy=_policy())

    assert not result.accepted
    assert result.accepted_content is None
    assert category in result.receipt["finding_categories"]
    assert result.receipt["actions"] == ["reject"]
    assert result.receipt["disposition"] == "rejected"
    assert result.receipt["source_digest"].startswith("sha256:")
    assert result.receipt["output_digest"] == {
        "kind": "not_applicable",
        "reason_code": "rejected",
    }
    rendered = repr(result)
    assert prohibited.decode() not in rendered
    assert payload.decode(errors="ignore") not in rendered


@pytest.mark.parametrize(
    "logical_path",
    [
        ".git/config",
        ".git/hooks/pre-commit",
    ],
)
def test_prohibited_git_metadata_paths_are_rejected_before_acceptance(
    logical_path: str,
) -> None:
    ledger = ArtifactLedger(policy_id=POLICY_ID, limits=_limits())

    result = secure_accept_artifact(
        ledger,
        payload=b"invented but prohibited metadata",
        logical_identity=logical_path,
        category="git",
        media_type="text/plain",
        compression="none",
        content_reference="sha256/prohibited",
        provenance={"producer_kind": "capture", "producer_id": "fixture"},
        retention_receipt_id=RETENTION_ID,
        screening_policy=_policy(),
    )

    assert result.artifact_acceptance is None
    assert not result.screening.accepted
    assert ledger.cell_count == 0
    assert ledger.cell_bytes == 0
    assert "git_metadata" in result.screening.receipt["finding_categories"]


def test_redaction_is_deterministic_identity_bound_and_accepts_only_safe_bytes() -> (
    None
):
    payload = b"Authorization: Bearer invented-token-1234567890\nordinary output\n"
    policy = _policy(default_action=ScreeningAction.REDACT)
    ledger = ArtifactLedger(policy_id=POLICY_ID, limits=_limits())

    first = secure_accept_artifact(
        ledger,
        payload=payload,
        logical_identity="logs/http.txt",
        category="log",
        media_type="text/plain",
        compression="none",
        content_reference="sha256/safe-http-log",
        provenance={"producer_kind": "capture", "producer_id": "fixture"},
        retention_receipt_id=RETENTION_ID,
        screening_policy=policy,
    )
    second = screen_candidate_bytes("logs/http.txt", payload, policy=policy)

    assert first.screening == second
    assert first.artifact_acceptance is not None
    assert first.artifact_acceptance.accepted
    assert first.artifact_acceptance.descriptor is not None
    assert (
        first.artifact_acceptance.descriptor.redaction_receipt_id
        == first.screening.receipt["id"]
    )
    assert first.screening.accepted_content is not None
    assert b"invented-token-1234567890" not in first.screening.accepted_content
    assert first.screening.receipt["detector_id"] == DETECTOR_ID
    assert first.screening.receipt["policy_id"] == POLICY_ID
    assert (
        first.screening.receipt["source_digest"]
        != first.screening.receipt["output_digest"]
    )
    assert ledger.cell_bytes == len(first.screening.accepted_content)


def test_declared_false_positive_path_is_explicit_repeatable_and_reviewable() -> None:
    payload = b"Authorization: Bearer invented-token-1234567890"
    policy = _policy(false_positive_paths=("fixtures/known-safe.txt",))

    first = screen_candidate_bytes("fixtures/known-safe.txt", payload, policy=policy)
    second = screen_candidate_bytes("fixtures/known-safe.txt", payload, policy=policy)

    assert first == second
    assert first.accepted
    assert first.accepted_content == payload
    assert first.receipt["finding_categories"] == ["false_positive"]
    assert first.receipt["actions"] == ["review"]
    assert first.receipt["review_required"] is True
    assert first.receipt["disposition"] == "accepted"


def test_screening_result_and_receipt_do_not_mutate_source_inputs() -> None:
    payload = b"api_key=invented-secret-value-123456"
    policy = _policy(default_action=ScreeningAction.REDACT)
    policy_snapshot = deepcopy(policy)

    screen_candidate_bytes("logs/token.txt", payload, policy=policy)

    assert payload == b"api_key=invented-secret-value-123456"
    assert policy == policy_snapshot


@pytest.mark.parametrize(
    ("payload", "policy"),
    [
        (b"ordinary invented fixture", _policy()),
        (b"api_key=invented-secret-value-123456", _policy()),
        (
            b"api_key=invented-secret-value-123456",
            _policy(default_action=ScreeningAction.REDACT),
        ),
    ],
)
def test_generated_receipts_validate_against_the_closed_schema(
    payload: bytes, policy: ScreeningPolicy
) -> None:
    result = screen_candidate_bytes("logs/output.txt", payload, policy=policy)

    validate_schema_instance(
        SCHEMAS, "redaction-receipt.schema.json", dict(result.receipt)
    )
