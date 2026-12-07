from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry, Resource

from codequalitybench.identity import (
    IdentityError,
    artifact_content_digest,
    canonical_bytes,
    canonical_event_bytes,
    content_digest,
    event_content_digest,
    make_identity,
    make_observability_identity,
)
from codequalitybench.observability.models import (
    DrillDownReference,
    EligibilityDecision,
    EligibilityState,
    EventReference,
    MissingnessDisposition,
    MissingnessState,
    ObservabilityProfile,
    ProfileLevel,
    Uncertainty,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
    validate_schema_set,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"
FORBIDDEN_REQUIRED_FIELDS = {
    "harbor",
    "pier",
    "swebench",
    "locus",
    "python",
    "provider",
    "model",
    "runner",
    "language",
}
MISSINGNESS_STATES = {
    "observed",
    "not_collected",
    "unavailable",
    "not_applicable",
    "invalid",
    "redacted",
    "censored",
    "structurally_missing",
}
IDENTITIES = {
    kind: f"ffb:{kind}:sha256:" + character * 64
    for kind, character in (
        ("study", "1"),
        ("matched-replicate", "2"),
        ("treatment-outcome", "3"),
        ("stage-observation", "4"),
        ("attempt", "5"),
        ("execution-trajectory", "6"),
        ("raw-event", "7"),
        ("evidence-artifact", "8"),
        ("task-lifecycle", "9"),
        ("experiment", "a"),
        ("analysis-plan", "b"),
        ("treatment", "c"),
        ("lifecycle-stage", "d"),
        ("producer", "e"),
    )
}


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def hierarchy_records() -> dict[str, dict[str, Any]]:
    eligibility = {
        "correctness": True,
        "safety": True,
        "state": "eligible",
        "eligible": True,
    }
    policy = {
        "retention": "standard",
        "distribution": "restricted",
        "redaction": "not_required",
        "legal_hold": False,
    }
    records: dict[str, dict[str, Any]] = {
        "study-evidence.schema.json": {
            "schema_version": "1.0.0",
            "record_kind": "study",
            "id": IDENTITIES["study"],
            "experiment_id": IDENTITIES["experiment"],
            "analysis_plan_id": IDENTITIES["analysis-plan"],
            "profile": {"level": "smoke", "version": "1.0.0"},
            "expected_treatment_ids": [IDENTITIES["treatment"]],
            "matched_replicate_ids": [IDENTITIES["matched-replicate"]],
        },
        "matched-replicate.schema.json": {
            "schema_version": "1.0.0",
            "record_kind": "matched-replicate",
            "id": IDENTITIES["matched-replicate"],
            "study_id": IDENTITIES["study"],
            "task_lifecycle_id": IDENTITIES["task-lifecycle"],
            "replicate_id": "replicate-0001",
            "expected_arms": [
                {
                    "treatment_id": IDENTITIES["treatment"],
                    "outcome_id": IDENTITIES["treatment-outcome"],
                    "disposition": "observed",
                }
            ],
        },
        "treatment-outcome.schema.json": {
            "schema_version": "1.0.0",
            "record_kind": "treatment-outcome",
            "id": IDENTITIES["treatment-outcome"],
            "study_id": IDENTITIES["study"],
            "matched_replicate_id": IDENTITIES["matched-replicate"],
            "treatment_id": IDENTITIES["treatment"],
            "technical_seed": 0,
            "eligibility": eligibility,
            "stage_observation_ids": [IDENTITIES["stage-observation"]],
            "attempt_ids": [IDENTITIES["attempt"]],
            "primary_attempt_rule": "lowest_ordinal_eligible_attempt",
            "primary_attempt_id": IDENTITIES["attempt"],
        },
        "stage-observation.schema.json": {
            "schema_version": "1.0.0",
            "record_kind": "stage-observation",
            "id": IDENTITIES["stage-observation"],
            "study_id": IDENTITIES["study"],
            "treatment_outcome_id": IDENTITIES["treatment-outcome"],
            "lifecycle_stage_id": IDENTITIES["lifecycle-stage"],
            "stage_order": 0,
            "disclosure_state": "disclosed",
            "entry_state": "entered",
            "completion_state": "completed",
            "survival_state": "survived",
            "censoring_state": "not_censored",
            "eligibility": eligibility,
            "attempt_ids": [IDENTITIES["attempt"]],
            "evidence_ids": [IDENTITIES["evidence-artifact"]],
        },
        "attempt.schema.json": {
            "schema_version": "1.0.0",
            "record_kind": "attempt",
            "id": IDENTITIES["attempt"],
            "study_id": IDENTITIES["study"],
            "treatment_outcome_id": IDENTITIES["treatment-outcome"],
            "stage_observation_id": IDENTITIES["stage-observation"],
            "ordinal": 0,
            "selection_disposition": "primary",
            "start_state": "started",
            "terminal_state": "completed",
            "trajectory_ids": [IDENTITIES["execution-trajectory"]],
        },
        "execution-trajectory.schema.json": {
            "schema_version": "1.0.0",
            "record_kind": "execution-trajectory",
            "id": IDENTITIES["execution-trajectory"],
            "study_id": IDENTITIES["study"],
            "treatment_outcome_id": IDENTITIES["treatment-outcome"],
            "attempt_id": IDENTITIES["attempt"],
            "stream_id": "trusted-stream-0001",
            "event_ids": [IDENTITIES["raw-event"]],
            "terminal_disposition": "completed",
        },
        "raw-event.schema.json": {
            "schema_version": "1.0.0",
            "record_kind": "raw-event",
            "id": IDENTITIES["raw-event"],
            "study_id": IDENTITIES["study"],
            "trajectory_id": IDENTITIES["execution-trajectory"],
            "stream_id": "trusted-stream-0001",
            "sequence": 0,
            "predecessor_event_id": None,
            "producer_id": IDENTITIES["producer"],
            "declared_time": {
                "value": "2026-08-27T00:00:01Z",
                "semantics": "producer_declared",
            },
            "observed_time": {
                "value": "2026-08-27T00:00:00Z",
                "semantics": "observer_recorded",
            },
            "event_kind": "attempt_started",
            "payload_version": "1.0.0",
            "subject_references": [
                {
                    "record_id": IDENTITIES["attempt"],
                    "record_kind": "attempt",
                    "relationship": "documents",
                }
            ],
            "payload": {"status": "started"},
            "content_checksum": "sha256:" + "f" * 64,
        },
        "evidence-artifact-manifest.schema.json": {
            "schema_version": "1.0.0",
            "record_kind": "evidence-artifact",
            "id": IDENTITIES["evidence-artifact"],
            "study_id": IDENTITIES["study"],
            "artifact_checksum": "sha256:" + "0" * 64,
            "byte_size": 14,
            "media_type": "application/json",
            "producing_event_id": IDENTITIES["raw-event"],
            "provenance": [
                {
                    "record_id": IDENTITIES["raw-event"],
                    "record_kind": "raw-event",
                    "relationship": "produced_by",
                }
            ],
            "logical_path": "evidence/output.json",
            "policy": policy,
        },
    }
    return records


def test_hierarchy_record_schemas_accept_complete_runner_neutral_records() -> None:
    records = hierarchy_records()
    for schema_name, record in records.items():
        validate_schema_instance(SCHEMAS, schema_name, record)


def test_hierarchy_record_schemas_are_closed_kind_qualified_and_versioned() -> None:
    for schema_name, record in hierarchy_records().items():
        schema = load_json(SCHEMAS / schema_name)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["additionalProperties"] is False
        assert schema["properties"]["schema_version"]["const"] == "1.0.0"
        assert schema["properties"]["record_kind"]["const"] == record["record_kind"]

        with pytest.raises(SchemaContractError):
            validate_schema_instance(SCHEMAS, schema_name, record | {"runner": "x"})
        wrong_kind = "study" if record["record_kind"] != "study" else "raw-event"
        with pytest.raises(SchemaContractError):
            validate_schema_instance(
                SCHEMAS, schema_name, record | {"record_kind": wrong_kind}
            )


def test_hierarchy_record_schemas_reject_missing_identity_and_cross_kind_links() -> (
    None
):
    records = hierarchy_records()
    for schema_name, record in records.items():
        without_id = dict(record)
        without_id.pop("id")
        with pytest.raises(SchemaContractError):
            validate_schema_instance(SCHEMAS, schema_name, without_id)

    wrong_study = records["matched-replicate.schema.json"] | {
        "study_id": IDENTITIES["attempt"]
    }
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "matched-replicate.schema.json", wrong_study)

    wrong_attempt = records["execution-trajectory.schema.json"] | {
        "attempt_id": IDENTITIES["treatment-outcome"]
    }
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS, "execution-trajectory.schema.json", wrong_attempt
        )


def test_matched_records_require_complete_distinct_expected_arm_accounting() -> None:
    record = hierarchy_records()["matched-replicate.schema.json"]
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS, "matched-replicate.schema.json", record | {"expected_arms": []}
        )
    duplicate = record | {"expected_arms": record["expected_arms"] * 2}
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "matched-replicate.schema.json", duplicate)


def test_gate_and_event_contracts_reject_inconsistent_or_ambiguous_values() -> None:
    records = hierarchy_records()
    outcome = records["treatment-outcome.schema.json"]
    bad_gate = outcome | {
        "eligibility": {
            "correctness": False,
            "safety": True,
            "state": "eligible",
            "eligible": True,
        }
    }
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "treatment-outcome.schema.json", bad_gate)

    event = records["raw-event.schema.json"]
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS,
            "raw-event.schema.json",
            event | {"sequence": 1, "predecessor_event_id": None},
        )
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS,
            "raw-event.schema.json",
            event | {"sequence": 0, "predecessor_event_id": IDENTITIES["raw-event"]},
        )


def test_artifact_manifest_rejects_host_paths_and_invalid_distribution_state() -> None:
    artifact = hierarchy_records()["evidence-artifact-manifest.schema.json"]
    for unsafe in (
        "/home/user/output.json",
        "C:/private/output.json",
        "../output.json",
    ):
        with pytest.raises(SchemaContractError):
            validate_schema_instance(
                SCHEMAS,
                "evidence-artifact-manifest.schema.json",
                artifact | {"logical_path": unsafe},
            )
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS,
            "evidence-artifact-manifest.schema.json",
            artifact | {"host_path": "/home/user/output.json"},
        )


def test_shared_observability_schema_is_closed_versioned_and_complete() -> None:
    schema = load_json(SCHEMAS / "observability-common.schema.json")

    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"].endswith("/observability-common.schema.json")
    assert schema["properties"]["schema_version"]["const"] == "1.0.0"
    assert set(schema["$defs"]["missingness_state"]["enum"]) == MISSINGNESS_STATES
    assert schema["$defs"]["missingness_disposition"]["additionalProperties"] is False
    assert schema["$defs"]["source_reference"]["additionalProperties"] is False
    assert schema["$defs"]["uncertainty"]["additionalProperties"] is False
    assert schema["$defs"]["drill_down_reference"]["additionalProperties"] is False

    validate_schema_set(SCHEMAS)
    validate_schema_instance(
        SCHEMAS,
        "observability-common.schema.json",
        {"schema_version": "1.0.0"},
    )


def test_shared_schema_rejects_ambiguous_missingness_and_unsafe_paths() -> None:
    schema = load_json(SCHEMAS / "observability-common.schema.json")
    registry = Registry().with_resource(schema["$id"], Resource.from_contents(schema))

    def validate(definition: str, value: object) -> None:
        Draft202012Validator(
            {
                "$id": "https://factoryflowbench.local/schemas/test-probe.schema.json",
                "$ref": f"observability-common.schema.json#/$defs/{definition}",
            },
            registry=registry,
        ).validate(value)

    valid_missingness = {
        "state": "unavailable",
        "reason": "trusted source did not provide the observation",
    }
    validate("missingness_disposition", valid_missingness)
    with pytest.raises(ValidationError):
        validate("missingness_disposition", {"state": "unavailable"})
    with pytest.raises(ValidationError):
        validate("missingness_disposition", {"state": "unknown"})
    with pytest.raises(ValidationError):
        validate("logical_path", "../../private.txt")
    with pytest.raises(ValidationError):
        validate("logical_path", "/absolute/path.txt")
    validate("logical_path", "evidence/replicate-1/output.json")


def test_identity_helpers_preserve_existing_semantics_and_support_observability() -> (
    None
):
    record = {"id": "ignored", "schema_version": "1.0.0", "value": 0}
    changed_id = record | {"id": "a-different-id"}

    assert canonical_bytes(record) == canonical_bytes(changed_id)
    assert content_digest(record) == content_digest(changed_id)
    assert make_identity("example", record) == make_identity("example", changed_id)

    event = {
        "id": "ffb:raw-event:sha256:" + "0" * 64,
        "schema_version": "1.0.0",
        "sequence": 0,
        "payload": {"value": 3},
        "content_checksum": "sha256:" + "1" * 64,
    }
    event_changed_identity = event | {"id": "ffb:raw-event:sha256:" + "2" * 64}
    event_changed_checksum = event | {"content_checksum": "sha256:" + "3" * 64}
    assert canonical_event_bytes(event) == canonical_event_bytes(event_changed_identity)
    assert canonical_event_bytes(event) == canonical_event_bytes(event_changed_checksum)
    assert event_content_digest(event) == event_content_digest(event_changed_checksum)
    assert artifact_content_digest(b"exact artifact bytes") == artifact_content_digest(
        b"exact artifact bytes"
    )
    assert artifact_content_digest(b"exact artifact bytes") != artifact_content_digest(
        b"changed artifact bytes"
    )

    observability = {"schema_version": "1.0.0", "value": "unchanged"}
    identity = make_observability_identity("raw-event", observability)
    assert identity.startswith("ffb:raw-event:sha256:")
    for kind in ("not-a-contract", "raw_event", "RawEvent"):
        with pytest.raises(IdentityError):
            make_observability_identity(kind, observability)
    with pytest.raises(IdentityError, match="schema_version"):
        make_observability_identity("study", {"value": "missing version"})


def test_canonical_observability_schemas_have_no_runner_specific_required_fields() -> (
    None
):
    registry = load_json(SCHEMAS / "registry.json")
    canonical_paths = sorted(
        entry["path"] for entry in registry["schemas"] if entry["adapter_only"] is False
    )
    for relative_path in canonical_paths:
        path = SCHEMAS / relative_path
        document = load_json(path)
        required = set(document.get("required", []))
        # Analyzer evidence requires a language discriminator, never runner identity.
        forbidden = FORBIDDEN_REQUIRED_FIELDS
        if path.name in {
            "language-analyzer-receipt.schema.json",
            "language-analyzer-receipt-v2.schema.json",
        }:
            assert "language" in required
            forbidden = forbidden - {"language"}
        assert not required & forbidden, path.name


def test_schema_compiler_rejects_remote_references_and_duplicate_ids(
    tmp_path: Path,
) -> None:
    root = tmp_path / "schemas"
    root.mkdir()
    (root / "one.schema.json").write_text(
        json.dumps(
            {
                "$id": "https://factoryflowbench.local/schemas/one.schema.json",
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {"value": {"$ref": "https://example.invalid/value.json"}},
            }
        )
    )
    with pytest.raises(SchemaContractError, match="nonlocal"):
        validate_schema_set(root)

    (root / "two.schema.json").write_text(
        json.dumps(
            {
                "$id": "https://factoryflowbench.local/schemas/one.schema.json",
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
            }
        )
    )
    with pytest.raises(SchemaContractError, match="duplicate"):
        validate_schema_set(root)


def test_typed_observability_values_are_frozen_and_use_schema_vocabulary() -> None:
    assert {item.value for item in MissingnessState} == MISSINGNESS_STATES

    missing = MissingnessDisposition(
        state=MissingnessState.UNAVAILABLE,
        reason="not present in the trusted fixture",
    )
    decision = EligibilityDecision(
        correctness=True,
        safety=True,
        state=EligibilityState.ELIGIBLE,
    )
    profile = ObservabilityProfile(
        level=ProfileLevel.SMOKE,
        version="1.0.0",
        required_evidence_classes=("raw_events", "artifact_manifests"),
    )
    uncertainty = Uncertainty(
        method="exact-binomial",
        assumptions=("independent observations",),
        effective_sample_size=1,
        interval=(0.0, 1.0),
    )
    reference = EventReference(event_id="ffb:raw-event:sha256:" + "a" * 64, sequence=0)
    assert reference.event_id is not None
    drill_down = DrillDownReference(
        claim_id="ffb:metric-receipt:sha256:" + "b" * 64,
        source_ids=(reference.event_id,),
    )

    assert missing.to_dict()["state"] == "unavailable"
    assert decision.to_dict()["eligible"] is True
    assert profile.to_dict()["level"] == "smoke"
    assert uncertainty.to_dict()["effective_sample_size"] == 1
    assert reference.to_dict()["sequence"] == 0
    assert drill_down.to_dict()["source_ids"] == [reference.event_id]
    with pytest.raises(FrozenInstanceError):
        missing.reason = "mutated"  # type: ignore[misc]
