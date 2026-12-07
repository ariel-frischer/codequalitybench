"""Offline OAuth/EC2/Harbor smoke fixtures, admission and activation-package checks.

Validators only. They never initialize a provider, allocate infrastructure or
activate a policy.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from codequalitybench.identity import (
    make_identity,
)
from codequalitybench.pilot.cloud_admission import (
    AdmissionTrust,
    assess_smoke_admission,
)
from codequalitybench.pilot.cloud_artifacts import (
    SMOKE_TERMINAL_BINDINGS,
    SMOKE_TERMINAL_CLASSES,
    TerminalArtifactError,
    assert_credential_free,
    build_resource_absence_receipt,
    build_terminal_evidence_manifest,
)
from codequalitybench.pilot.cloud_policy import (
    validate_cloud_runner_policy,
    validate_smoke_pilot_policy_proposal,
)
from codequalitybench.pilot.harbor_ec2_activation import (
    ActivationContractError,
    ActivationDecision,
    ActivationOfflineViews,
    AuthorityEnvelope,
    CleanupEvidence,
    ImmutableBindingManifest,
    IndependentBudgetSet,
    PostBindingUserApproval,
    PracticalOAuthPolicy,
    activation_authority_signing_bytes,
    normalize_utc_timestamp,
    select_activation_policy,
)
from codequalitybench.validation.diagnostics import Diagnostic
from codequalitybench.validation.private_pilot_contract import (
    _ID_RE,
    PRIVATE_PILOT_ID,
    PrivatePilotError,
    _load_json,
    load_yaml_mapping,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
)

OAUTH_EC2_HARBOR_FIXTURES_PATH = Path("tests/fixtures/oauth_ec2_harbor/contracts")


SMOKE_PROPOSAL_PATH = Path(
    "specs/016-harbor-ec2-smoke/evidence/smoke-policy-proposal.yaml"
)


SMOKE_ADMISSION_FIXTURE_PATH = Path(
    "tests/fixtures/harbor_ec2_smoke/admission/exact-valid.json"
)


SMOKE_OPERATOR_STATES_PATH = Path(
    "specs/016-harbor-ec2-smoke/evidence/operator-states.yaml"
)


SMOKE_EVIDENCE_FIXTURES_PATH = Path("tests/fixtures/harbor_ec2_smoke/evidence")


SMOKE_EVIDENCE_CHECK_IDS = {
    "FR-021": "FFB-SMOKE-RESOURCE-ABSENCE",
    "FR-022": "FFB-SMOKE-TERMINAL-IDENTITY-GRAPH",
    "FR-023": "FFB-SMOKE-TERMINAL-CLASSES",
    "NFR-004": "FFB-SMOKE-EVIDENCE-REDACTION",
}


@dataclass(frozen=True, slots=True)
class CloudPolicyFixtureResult:
    fixture_id: str
    code: str
    eligible: bool
    non_authorizing: bool


def validate_oauth_ec2_harbor_fixtures(
    root: Path,
) -> tuple[CloudPolicyFixtureResult, ...]:
    """Validate every static OAuth/EC2 policy case and return sanitized check results."""

    fixture_root = root / OAUTH_EC2_HARBOR_FIXTURES_PATH
    paths = sorted(fixture_root.glob("*.json"))
    if len(paths) != 22:
        raise PrivatePilotError(
            "OAuth EC2 Harbor policy fixture set must contain exactly 22 cases"
        )
    results: list[CloudPolicyFixtureResult] = []
    seen_ids: set[str] = set()
    for path in paths:
        fixture = _load_json(path)
        if set(fixture) != {"fixture_id", "contracts", "expected"}:
            raise PrivatePilotError("cloud policy fixture must be a closed mapping")
        fixture_id = fixture.get("fixture_id")
        contracts = fixture.get("contracts")
        expected = fixture.get("expected")
        if (
            not isinstance(fixture_id, str)
            or not fixture_id
            or fixture_id in seen_ids
            or not isinstance(contracts, Mapping)
            or not isinstance(expected, Mapping)
        ):
            raise PrivatePilotError("cloud policy fixture identity or shape is invalid")
        seen_ids.add(fixture_id)
        decision = validate_cloud_runner_policy(contracts, schema_root=root / "schemas")
        if (
            decision.code != expected.get("code")
            or decision.eligible is not expected.get("eligible")
            or decision.non_authorizing is not expected.get("non_authorizing")
        ):
            raise PrivatePilotError(
                f"cloud policy fixture {fixture_id} has unexpected sanitized decision"
            )
        declared_identities = expected.get("contract_identities")
        observed_identities = {
            name: value.get("id")
            for name, value in contracts.items()
            if isinstance(value, Mapping) and isinstance(value.get("id"), str)
        }
        if declared_identities != observed_identities:
            raise PrivatePilotError(
                f"cloud policy fixture {fixture_id} identity evidence is inconsistent"
            )
        results.append(
            CloudPolicyFixtureResult(
                fixture_id=fixture_id,
                code=decision.code,
                eligible=decision.eligible,
                non_authorizing=decision.non_authorizing,
            )
        )
    eligible = [result for result in results if result.eligible]
    if len(eligible) != 1 or eligible[0].fixture_id != "valid-oauth-only":
        raise PrivatePilotError(
            "only valid-oauth-only may be structurally eligible and non-authorizing"
        )
    return tuple(results)


def validate_smoke_terminal_evidence_repository(root: Path) -> list[Diagnostic]:
    """Validate the exact local absence, journal, reaper, and terminal fixtures."""

    fixture_root = root / SMOKE_EVIDENCE_FIXTURES_PATH
    receipt_path = fixture_root / "resource-absence-receipt.json"
    try:
        receipt = _load_json(receipt_path)
        expected_receipt = build_resource_absence_receipt(
            account_id=_required_string(receipt, "account_id"),
            region=_required_string(receipt, "region"),
            ownership_id=_required_string(receipt, "ownership_id"),
            lease_id=_required_string(receipt, "lease_id"),
            lifecycle_id=_required_string(receipt, "lifecycle_id"),
            cleanup_id=_required_string(receipt, "cleanup_id"),
            query_scope_id=_required_string(receipt, "query_scope_id"),
            observed_at=_required_string(receipt, "observed_at"),
            resource_counts=_resource_counts(receipt),
        )
        if receipt != expected_receipt:
            raise PrivatePilotError("resource absence receipt identity is invalid")
        if any(_resource_counts(receipt).values()):
            raise PrivatePilotError(
                "resource absence receipt is not a scoped zero receipt"
            )
    except (OSError, ValueError, TypeError, TerminalArtifactError) as exc:
        return [
            Diagnostic(SMOKE_EVIDENCE_CHECK_IDS["FR-021"], str(receipt_path), str(exc))
        ]

    try:
        typed_path = fixture_root / "typed-incomplete-cases.json"
        typed = _load_json(typed_path)
        expected_bindings = _identity_bindings(typed.get("expected_bindings"))
        if expected_bindings["resource_absence_receipt_id"] != receipt["id"]:
            raise PrivatePilotError("terminal and absence receipt identities disagree")

        complete_path = fixture_root / "complete-manifest.json"
        complete = _load_json(complete_path)
        _validate_terminal_manifest_fixture(complete, receipt, expected_bindings)
        if complete.get("evidence_state") != "complete":
            raise PrivatePilotError("complete terminal manifest is not complete")

        cases = typed.get("cases")
        if (
            not isinstance(cases, list)
            or len(cases) != len(SMOKE_TERMINAL_BINDINGS) * 2
        ):
            raise PrivatePilotError("typed missingness mutation matrix is incomplete")
        seen_cases: set[str] = set()
        for case in cases:
            if not isinstance(case, Mapping):
                raise PrivatePilotError("typed missingness case is malformed")
            case_id = _required_string(case, "case_id")
            if case_id in seen_cases:
                raise PrivatePilotError(
                    "typed missingness case identities are duplicated"
                )
            seen_cases.add(case_id)
            observed = _identity_bindings(case.get("observed_bindings"), complete=False)
            built = build_terminal_evidence_manifest(
                operational_terminal_class="failure",
                stop_reason="synthetic-failure",
                expected_bindings=expected_bindings,
                observed_bindings=observed,
                cleanup_state="termination-confirmed",
                resource_absence_receipt=receipt,
            )
            if built["missingness"] != case.get("expected_missingness"):
                raise PrivatePilotError(
                    "typed missingness fixture outcome is inconsistent"
                )
            if (
                built["operational_terminal_class"] != "failure"
                or built["evidence_state"] != "incomplete"
            ):
                raise PrivatePilotError("typed missingness rewrote operational outcome")
    except (OSError, ValueError, TypeError, TerminalArtifactError) as exc:
        return [
            Diagnostic(SMOKE_EVIDENCE_CHECK_IDS["FR-022"], str(fixture_root), str(exc))
        ]

    try:
        terminal_path = fixture_root / "terminal-classes.json"
        terminal_document = _load_json(terminal_path)
        manifests = terminal_document.get("manifests")
        if not isinstance(manifests, list) or len(manifests) != len(
            SMOKE_TERMINAL_CLASSES
        ):
            raise PrivatePilotError("terminal class fixture count is incomplete")
        observed_classes: set[str] = set()
        for manifest in manifests:
            if not isinstance(manifest, Mapping):
                raise PrivatePilotError("terminal class manifest is malformed")
            _validate_terminal_manifest_fixture(manifest, receipt, expected_bindings)
            observed_classes.add(
                _required_string(manifest, "operational_terminal_class")
            )
            bindings = _identity_bindings(manifest.get("bindings"))
            if bindings["cell_id"] != terminal_document.get(
                "expected_cell_id"
            ) or bindings["attempt_id"] != terminal_document.get("expected_attempt_id"):
                raise PrivatePilotError(
                    "terminal class changed cell or attempt identity"
                )
        if observed_classes != SMOKE_TERMINAL_CLASSES:
            raise PrivatePilotError("terminal class coverage is incomplete")
        _validate_lifecycle_journal(
            _load_json(fixture_root / "lifecycle-journal.json"), expected_bindings
        )
        _validate_reaper_receipt(
            _load_json(fixture_root / "reaper-receipt.json"),
            receipt,
            expected_bindings,
        )
    except (OSError, ValueError, TypeError, TerminalArtifactError) as exc:
        return [
            Diagnostic(SMOKE_EVIDENCE_CHECK_IDS["FR-023"], str(fixture_root), str(exc))
        ]

    try:
        for path in sorted(fixture_root.glob("*.json")):
            assert_credential_free(_load_json(path))
    except (OSError, ValueError, TypeError, TerminalArtifactError) as exc:
        return [
            Diagnostic(SMOKE_EVIDENCE_CHECK_IDS["NFR-004"], str(fixture_root), str(exc))
        ]
    return []


def _validate_terminal_manifest_fixture(
    manifest: Mapping[str, Any],
    receipt: Mapping[str, Any],
    expected_bindings: Mapping[str, str],
) -> None:
    observed = _identity_bindings(manifest.get("bindings"), complete=False)
    rebuilt = build_terminal_evidence_manifest(
        operational_terminal_class=_required_string(
            manifest, "operational_terminal_class"
        ),
        stop_reason=_required_string(manifest, "stop_reason"),
        expected_bindings=expected_bindings,
        observed_bindings=observed,
        cleanup_state=_required_string(manifest, "cleanup_state"),
        resource_absence_receipt=receipt,
    )
    if manifest != rebuilt:
        raise PrivatePilotError(
            "terminal evidence manifest identity or relationships fail"
        )


def _validate_lifecycle_journal(
    journal: Mapping[str, Any], expected_bindings: Mapping[str, str]
) -> None:
    body = {key: value for key, value in journal.items() if key != "id"}
    if journal.get("id") != make_identity("lifecycle-journal", body):
        raise PrivatePilotError("lifecycle journal identity is invalid")
    if (
        journal.get("lifecycle_id") != expected_bindings["coordinator_id"]
        or journal.get("cell_id") != expected_bindings["cell_id"]
        or journal.get("attempt_id") != expected_bindings["attempt_id"]
    ):
        raise PrivatePilotError("lifecycle journal relationships disagree")
    events = journal.get("events")
    if not isinstance(events, list) or not events:
        raise PrivatePilotError("lifecycle journal events are missing")
    for sequence, event in enumerate(events, 1):
        if not isinstance(event, Mapping) or event.get("sequence") != sequence:
            raise PrivatePilotError("lifecycle journal sequence is invalid")
        event_body = {key: value for key, value in event.items() if key != "id"}
        if event.get("id") != make_identity("coordinator-journal-event", event_body):
            raise PrivatePilotError("lifecycle journal event identity is invalid")


def _validate_reaper_receipt(
    reaper: Mapping[str, Any],
    receipt: Mapping[str, Any],
    expected_bindings: Mapping[str, str],
) -> None:
    body = {key: value for key, value in reaper.items() if key != "id"}
    if reaper.get("id") != make_identity("reaper-receipt", body):
        raise PrivatePilotError("reaper receipt identity is invalid")
    if (
        reaper.get("reaper_id") != expected_bindings["reaper_id"]
        or reaper.get("cleanup_id") != expected_bindings["cleanup_id"]
        or reaper.get("resource_absence_receipt_id") != receipt.get("id")
    ):
        raise PrivatePilotError("reaper receipt relationships disagree")
    selected = reaper.get("selected_resource_ids")
    reaped = reaper.get("reaped_resource_ids")
    if not isinstance(selected, list) or selected != reaped:
        raise PrivatePilotError(
            "reaper receipt does not account for selected resources"
        )
    if reaper.get("failures") != []:
        raise PrivatePilotError("reaper receipt contains cleanup failures")


def _identity_bindings(value: object, *, complete: bool = True) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise PrivatePilotError("terminal identity bindings must be a mapping")
    bindings: dict[str, str] = {}
    for field, identity in value.items():
        if not isinstance(field, str) or not isinstance(identity, str):
            raise PrivatePilotError("terminal identity bindings must be strings")
        if _ID_RE.fullmatch(identity) is None:
            raise PrivatePilotError("terminal identity binding is invalid")
        bindings[field] = identity
    if complete and set(bindings) != set(SMOKE_TERMINAL_BINDINGS):
        raise PrivatePilotError("terminal identity bindings are incomplete")
    return bindings


def _resource_counts(receipt: Mapping[str, Any]) -> dict[str, int]:
    value = receipt.get("resource_counts")
    if not isinstance(value, Mapping):
        raise PrivatePilotError("resource absence counts are missing")
    counts: dict[str, int] = {}
    for resource_class, count in value.items():
        if not isinstance(resource_class, str) or type(count) is not int:
            raise PrivatePilotError("resource absence counts are malformed")
        counts[resource_class] = count
    return counts


def _required_string(value: Mapping[str, Any], field: str) -> str:
    item = value.get(field)
    if not isinstance(item, str) or not item:
        raise PrivatePilotError(f"required evidence field is missing: {field}")
    return item


def validate_inactive_smoke_proposal_repository(root: Path) -> list[Diagnostic]:
    """Register one exact proposal while keeping active authorization unchanged."""

    path = root / SMOKE_PROPOSAL_PATH
    try:
        artifact = load_yaml_mapping(path)
        expected_fields = {
            "classification",
            "format_version",
            "feature",
            "proposal_version",
            "active_policy_identity",
            "proposal_status",
            "authorizes_execution",
            "next_permitted_action",
            "proposal",
            "later_required_inputs",
            "prohibited_authority_sources",
            "safety",
        }
        if set(artifact) != expected_fields:
            raise PrivatePilotError("smoke proposal artifact must be a closed mapping")
        if (
            artifact.get("classification")
            != "synthetic-offline-inactive-credential-free-deterministic-non-authorizing"
            or artifact.get("format_version") != "1.0.0"
            or artifact.get("feature") != "016-harbor-ec2-smoke"
            or artifact.get("proposal_version") != "smoke-pilot-proposal-v1"
            or artifact.get("active_policy_identity") != PRIVATE_PILOT_ID
            or artifact.get("proposal_status") != "inactive-non-authorizing"
            or artifact.get("authorizes_execution") is not False
            or artifact.get("next_permitted_action")
            != "review-readiness-inputs-offline"
        ):
            raise PrivatePilotError(
                "smoke proposal metadata must remain exact and non-authorizing"
            )
        proposal = artifact.get("proposal")
        if not isinstance(proposal, Mapping):
            raise PrivatePilotError("smoke proposal record is missing")
        decision = validate_smoke_pilot_policy_proposal(
            proposal, schema_root=root / "schemas"
        )
        if (
            not decision.eligible
            or decision.code != "CLOUD-SMOKE-PROPOSAL-VALID-NON-AUTHORIZING"
            or decision.non_authorizing is not True
            or decision.next_permitted_action != artifact["next_permitted_action"]
        ):
            raise PrivatePilotError("smoke proposal failed exact offline validation")
        if proposal.get("id") == PRIVATE_PILOT_ID:
            raise PrivatePilotError("inactive proposal overlaps active policy identity")
        safety = artifact.get("safety")
        if not isinstance(safety, Mapping) or safety != {
            "synthetic_only": True,
            "offline_only": True,
            "credential_free": True,
            "contains_live_infrastructure_values": False,
            "contains_live_receipt": False,
            "contains_admission": False,
            "contains_approval": False,
            "protected_boundary_calls": 0,
            "live_activity_denied": True,
        }:
            raise PrivatePilotError("smoke proposal safety declaration is incomplete")
        later_inputs = artifact.get("later_required_inputs")
        if (
            not isinstance(later_inputs, Mapping)
            or not later_inputs
            or any(
                not isinstance(value, str) or not value.startswith("required-")
                for value in later_inputs.values()
            )
        ):
            raise PrivatePilotError(
                "smoke proposal must use required external readiness placeholders"
            )
    except (OSError, PrivatePilotError, SchemaContractError) as exc:
        return [Diagnostic("FFB-SMOKE-PROPOSAL", str(path), str(exc))]
    return []


def validate_smoke_admission_repository(root: Path) -> list[Diagnostic]:
    """Validate the synthetic readiness chain and normalized operator states."""

    fixture_path = root / SMOKE_ADMISSION_FIXTURE_PATH
    states_path = root / SMOKE_OPERATOR_STATES_PATH
    try:
        bundle = _load_json(fixture_path)
        if bundle.get("classification") != (
            "synthetic-offline-credential-free-non-authorizing"
        ):
            raise PrivatePilotError("smoke admission fixture classification is invalid")
        records = bundle.get("records")
        trust_value = bundle.get("trust")
        critical_cell = bundle.get("critical_cell")
        revision = bundle.get("repository_revision")
        if (
            not isinstance(records, Mapping)
            or not isinstance(trust_value, Mapping)
            or not isinstance(critical_cell, Mapping)
            or not isinstance(revision, str)
        ):
            raise PrivatePilotError("smoke admission fixture is incomplete")
        trust = AdmissionTrust(
            issuer_id=str(trust_value.get("issuer_id", "")),
            public_key_base64=str(trust_value.get("public_key_base64", "")),
            public_key_fingerprint=str(trust_value.get("public_key_fingerprint", "")),
        )
        observed_at = bundle.get("now")
        if not isinstance(observed_at, str):
            raise PrivatePilotError("smoke admission assessment time is missing")
        decision = assess_smoke_admission(
            records["proposal"],
            environment=records["environment"],
            principal=records["principal"],
            critical_cell=critical_cell,
            readiness=records["readiness"],
            admission=records["admission"],
            approval=records["approval"],
            trust=trust,
            repository_revision=revision,
            landed_revisions=frozenset({revision}),
            active_policy_id=None,
            now=datetime.fromisoformat(observed_at).astimezone(UTC),
            replay_nonces=set(),
            schema_root=root / "schemas",
        )
        if (
            not decision.structurally_complete
            or decision.execution_eligibility_status != "denied-active-policy-mismatch"
            or decision.executable
            or not decision.non_authorizing
        ):
            raise PrivatePilotError(
                "smoke admission fixture must remain structurally complete and non-authorizing"
            )

        states = load_yaml_mapping(states_path)
        expected_names = [
            "proposal-only",
            "readiness-pending",
            "admission-pending",
            "approval-pending",
            "execution-denied",
            "cleanup-required",
            "evidence-review",
        ]
        examples = states.get("states")
        if (
            states.get("classification")
            != "synthetic-offline-inactive-credential-free-deterministic-non-authorizing"
            or states.get("feature") != "016-harbor-ec2-smoke"
            or states.get("active_policy_identity") != PRIVATE_PILOT_ID
            or states.get("authorizes_execution") is not False
            or states.get("contains_live_values") is not False
            or not isinstance(examples, list)
            or [item.get("state") for item in examples if isinstance(item, Mapping)]
            != expected_names
        ):
            raise PrivatePilotError("smoke operator states are incomplete or reordered")
        required_example_fields = {
            "state",
            "status",
            "next_permitted_action",
            "execution_denied",
            "synthetic_example",
        }
        if any(
            not isinstance(item, Mapping)
            or set(item) != required_example_fields
            or item.get("execution_denied") is not True
            or not isinstance(item.get("next_permitted_action"), str)
            or not item["next_permitted_action"]
            for item in examples
        ):
            raise PrivatePilotError(
                "every smoke operator state must expose one denied next action"
            )
        serialized = json.dumps({"fixture": bundle, "states": states}).lower()
        if any(
            marker in serialized
            for marker in (
                "begin private key",
                "aws_secret_access_key",
                "authorization: bearer",
                "https://",
            )
        ):
            raise PrivatePilotError("smoke admission evidence contains prohibited data")
    except (KeyError, OSError, TypeError, ValueError, PrivatePilotError) as exc:
        return [
            Diagnostic(
                "FFB-SMOKE-ADMISSION",
                str(fixture_path),
                "smoke admission or operator-state validation failed"
                if not isinstance(exc, OSError)
                else str(exc),
            )
        ]
    return []


_ACTIVATION_PACKAGE_REQUIRED_FIELDS = frozenset(
    {"proposal", "budgets", "manifest", "authority", "cleanup"}
)


_ACTIVATION_PACKAGE_ALLOWED_FIELDS = _ACTIVATION_PACKAGE_REQUIRED_FIELDS | {"approval"}


def _activation_base64url(value: object, length: int) -> bytes:
    if not isinstance(value, str) or not value or "=" in value:
        raise ValueError("invalid base64url")
    try:
        decoded = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid base64url") from exc
    if len(decoded) != length:
        raise ValueError("invalid base64url length")
    return decoded


def validate_harbor_ec2_activation_package(
    package: Mapping[str, Any],
    *,
    views: ActivationOfflineViews | None = None,
    protected_capabilities: Mapping[str, object] | None = None,
) -> ActivationDecision:
    """Validate local activation records without reaching protected capabilities.

    The injected views and protected-capability ports are deliberately inert in
    this foundational validator. Later trust, time, revocation, and replay
    checks may inspect local views, but no validation path may invoke a
    protected port or return an authorizing result.
    """

    if not isinstance(package, Mapping):
        return ActivationDecision.denied("ACTIVATION-PACKAGE-CLOSED", "package")
    if views is not None and not isinstance(views, ActivationOfflineViews):
        return ActivationDecision.denied("ACTIVATION-VIEWS-INVALID", "package")
    if protected_capabilities is not None and not isinstance(
        protected_capabilities, Mapping
    ):
        return ActivationDecision.denied("ACTIVATION-PORTS-INVALID", "package")

    fields = set(package)
    if (
        _ACTIVATION_PACKAGE_REQUIRED_FIELDS - fields
        or fields - _ACTIVATION_PACKAGE_ALLOWED_FIELDS
    ):
        return ActivationDecision.denied("ACTIVATION-PACKAGE-CLOSED", "package")

    try:
        proposal_value = package["proposal"]
        if not isinstance(proposal_value, Mapping):
            raise ActivationContractError("proposal must be an object")
        proposal_version = proposal_value.get("schema_version")
        if not isinstance(proposal_version, str):
            raise ActivationContractError("proposal version must be explicit")
        proposal_record = select_activation_policy(
            [proposal_value], schema_version=proposal_version
        )
    except (ActivationContractError, TypeError):
        return ActivationDecision.denied(
            "ACTIVATION-RECORD-INVALID", "package.proposal"
        )
    if isinstance(proposal_record, PracticalOAuthPolicy):
        # V1 manifests, signed-credit budgets and approvals cannot admit v2 meaning.
        # No exact successor cell or activation consumer is configured here.
        return ActivationDecision.denied(
            "ACTIVATION-SUCCESSOR-INACTIVE", "package.proposal"
        )

    record_types = (
        ("budgets", IndependentBudgetSet),
        ("manifest", ImmutableBindingManifest),
        ("authority", AuthorityEnvelope),
        ("cleanup", CleanupEvidence),
    )
    parsed: dict[str, Any] = {"proposal": proposal_record}
    for field, record_type in record_types:
        try:
            parsed[field] = record_type.from_dict(package[field])
        except (ActivationContractError, TypeError):
            return ActivationDecision.denied(
                "ACTIVATION-RECORD-INVALID", f"package.{field}"
            )

    approval = None
    if "approval" in package:
        try:
            approval = PostBindingUserApproval.from_dict(package["approval"])
        except (ActivationContractError, TypeError):
            return ActivationDecision.denied(
                "ACTIVATION-RECORD-INVALID", "package.approval"
            )

    proposal = parsed["proposal"]
    budgets = parsed["budgets"]
    manifest = parsed["manifest"]
    authority = parsed["authority"]
    cleanup = parsed["cleanup"]
    if manifest.to_dict()["proposal_id"] != proposal.identity:
        return ActivationDecision.denied(
            "ACTIVATION-BINDING-MISMATCH", "package.manifest"
        )
    manifest_value = manifest.to_dict()
    if manifest_value["budget_set_id"] != budgets.identity:
        return ActivationDecision.denied(
            "ACTIVATION-BINDING-MISMATCH", "package.budgets"
        )
    if authority.to_dict()["manifest_id"] != manifest.identity:
        return ActivationDecision.denied(
            "ACTIVATION-BINDING-MISMATCH", "package.authority"
        )
    if cleanup.to_dict()["manifest_id"] != manifest.identity:
        return ActivationDecision.denied(
            "ACTIVATION-BINDING-MISMATCH", "package.cleanup"
        )
    cleanup_value = cleanup.to_dict()
    lease_value = manifest_value["lease_reaper_and_evidence"]
    if (
        cleanup_value["terminal_artifact_id"] != lease_value["terminal_artifact_id"]
        or cleanup_value["absence_receipt_id"] != lease_value["absence_receipt_id"]
        or cleanup_value["resource_scope"] != lease_value["resource_classes"]
    ):
        return ActivationDecision.denied(
            "ACTIVATION-BINDING-MISMATCH", "package.cleanup"
        )
    if approval is not None:
        approval_value = approval.to_dict()
        authority_value = authority.to_dict()
        if (
            approval_value["proposal_id"] != proposal.identity
            or approval_value["manifest_id"] != manifest.identity
            or approval_value["authority_nonce"] != authority_value["nonce"]
        ):
            return ActivationDecision.denied(
                "ACTIVATION-BINDING-MISMATCH", "package.approval"
            )

        if views is None or not isinstance(views.clock, datetime):
            return ActivationDecision.approval_denied(
                "ACTIVATION-CLOCK-ABSENT", "package.approval"
            )
        if views.clock.tzinfo is None or views.clock.utcoffset() is None:
            return ActivationDecision.approval_denied(
                "ACTIVATION-CLOCK-ABSENT", "package.approval"
            )
        now = views.clock.astimezone(UTC)
        if not (
            normalize_utc_timestamp(authority_value["not_before"])
            <= now
            < normalize_utc_timestamp(authority_value["expires_at"])
        ):
            return ActivationDecision.approval_denied(
                "ACTIVATION-AUTHORITY-STALE", "package.authority"
            )
        trust = views.trust
        revocation = views.revocation
        replay = views.replay
        if not isinstance(trust, Mapping) or set(trust) != {
            "issuer_id",
            "verification_key_id",
            "public_key_base64url",
        }:
            return ActivationDecision.approval_denied(
                "ACTIVATION-TRUST-ABSENT", "package.authority"
            )
        if (
            trust["issuer_id"] != authority_value["issuer_id"]
            or trust["verification_key_id"] != authority_value["verification_key_id"]
        ):
            return ActivationDecision.approval_denied(
                "ACTIVATION-TRUST-MISMATCH", "package.authority"
            )
        if (
            not isinstance(revocation, Mapping)
            or dict(revocation) != authority_value["revocation"]
            or not isinstance(replay, Mapping)
            or replay.get("nonce") != authority_value["nonce"]
            or replay.get("consumed") is not False
        ):
            return ActivationDecision.approval_denied(
                "ACTIVATION-AUTHORITY-STATE", "package.authority"
            )
        try:
            Ed25519PublicKey.from_public_bytes(
                _activation_base64url(trust["public_key_base64url"], 32)
            ).verify(
                _activation_base64url(authority_value["signature"], 64),
                activation_authority_signing_bytes(authority_value),
            )
        except (InvalidSignature, ValueError):
            return ActivationDecision.approval_denied(
                "ACTIVATION-SIGNATURE-INVALID", "package.authority"
            )
        manifest_closed = normalize_utc_timestamp(manifest_value["closed_at"])
        approval_created = normalize_utc_timestamp(approval_value["created_at"])
        approval_expires = normalize_utc_timestamp(approval_value["expires_at"])
        if not manifest_closed < approval_created <= now < approval_expires:
            return ActivationDecision.approval_denied(
                "ACTIVATION-APPROVAL-STALE", "package.approval"
            )
        proposal_value = proposal.to_dict()
        aws_value = manifest_value["aws_authority_and_network"]
        compute_value = manifest_value["compute_storage_and_ownership"]
        expected_scope = {
            **proposal_value["selection"],
            **proposal_value["attempt_policy"],
            "repository_revision": manifest_value["repository_binding"]["revision"],
            "account_id": aws_value["account_id"],
            "region": aws_value["region"],
            "principal_arn": aws_value["principal_arn"],
            "vpc_id": aws_value["vpc_id"],
            "subnet_id": aws_value["subnet_id"],
            "security_group_id": aws_value["security_group_id"],
            "coordinator_cidr": aws_value["coordinator_cidr"],
            "ami_id": compute_value["ami_id"],
            "ami_digest": compute_value["ami_digest"],
            "instance_type": compute_value["instance_type"],
            "architecture": compute_value["architecture"],
            "root_volume_gib": compute_value["root_volume_gib"],
            "ownership_tags": compute_value["ownership_tags"],
            "lease_seconds": manifest_value["lease_reaper_and_evidence"][
                "lease_seconds"
            ],
            "cleanup_action": manifest_value["lease_reaper_and_evidence"][
                "cleanup_action"
            ],
            "resource_classes": manifest_value["lease_reaper_and_evidence"][
                "resource_classes"
            ],
            "model_budget": budgets.to_dict()["model_budget"],
            "infrastructure_budget": budgets.to_dict()["infrastructure_budget"],
        }
        if approval_value["scope"] != expected_scope:
            return ActivationDecision.approval_denied(
                "ACTIVATION-APPROVAL-SCOPE", "package.approval"
            )

    return ActivationDecision.structurally_eligible(
        approval_present=approval is not None
    )


__all__ = [
    "SMOKE_EVIDENCE_CHECK_IDS",
    "SMOKE_EVIDENCE_FIXTURES_PATH",
    "ActivationOfflineViews",
    "validate_harbor_ec2_activation_package",
    "validate_inactive_smoke_proposal_repository",
    "validate_smoke_admission_repository",
    "validate_smoke_terminal_evidence_repository",
]
