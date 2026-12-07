from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from codequalitybench.identity import canonical_bytes, make_identity, verify_identity
from codequalitybench.observability.models import (
    EligibilityDecision,
    MissingnessDisposition,
    MissingnessState,
)
from codequalitybench.observability.reducers import (
    MetricInput,
    ReducerError,
    ReducerRequest,
    freeze_receipt,
    reduce_metric,
)
from codequalitybench.validation.observability import validate_source_specific_receipt
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"
RECEIPT_FIXTURES = ROOT / "examples" / "observability" / "core" / "receipts"
FULL_RECEIPT_FIXTURES = ROOT / "examples" / "observability" / "full" / "receipts"
STUDY_ID = "ffb:study:sha256:" + "1" * 64
ANALYSIS_PLAN_ID = "ffb:analysis-plan:sha256:" + "2" * 64
OUTCOME_A = "ffb:treatment-outcome:sha256:" + "3" * 64
OUTCOME_B = "ffb:treatment-outcome:sha256:" + "4" * 64
ARTIFACT_ID = "ffb:evidence-artifact:sha256:" + "5" * 64
RUBRIC_ID = "ffb:rubric:sha256:" + "6" * 64
ASSIGNMENT_ID = "ffb:review-assignment:sha256:" + "7" * 64
REVIEWER_A = "ffb:reviewer:sha256:" + "8" * 64


def observed(
    source_id: str,
    value: str,
    *,
    units: str = "s",
    correctness: bool = True,
    safety: bool = True,
) -> MetricInput:
    return MetricInput(
        source_id=source_id,
        value=Decimal(value),
        units=units,
        eligibility=EligibilityDecision(correctness=correctness, safety=safety),
        missingness=MissingnessDisposition(
            MissingnessState.OBSERVED,
            "value recorded by immutable source evidence",
            expected_subject=source_id,
            source_references=(source_id,),
        ),
    )


def request(
    *inputs: MetricInput, parameters: dict[str, str] | None = None
) -> ReducerRequest:
    return ReducerRequest(
        study_id=STUDY_ID,
        analysis_plan_id=ANALYSIS_PLAN_ID,
        metric_id="wall_time_seconds",
        reducer_id="arithmetic_mean",
        reducer_version="1.0.0",
        inputs=inputs,
        parameters=MappingProxyType(parameters or {"decimal_places": "3"}),
    )


def test_reducer_is_allowlisted_exact_and_byte_repeatable() -> None:
    reduction = request(
        observed(OUTCOME_B, "2.005"),
        observed(OUTCOME_A, "1.004"),
    )

    first = reduce_metric(reduction)
    second = reduce_metric(reduction)

    assert first == second
    assert first["source_references"] == [OUTCOME_A, OUTCOME_B]
    assert first["result"] == {
        "missingness": {
            "state": "observed",
            "reason": "two eligible observations reduced",
        },
        "value": "1.505",
        "units": "s",
    }
    assert canonical_bytes(first) == canonical_bytes(second)
    assert verify_identity(first, expected_kind="metric-receipt")
    validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", first)


def test_canonical_input_order_does_not_change_receipt_bytes() -> None:
    forward = request(observed(OUTCOME_A, "1"), observed(OUTCOME_B, "2"))
    reverse = request(observed(OUTCOME_B, "2"), observed(OUTCOME_A, "1"))

    assert freeze_receipt(forward) == freeze_receipt(reverse)


def test_semantic_inputs_and_parameters_change_identity() -> None:
    baseline = reduce_metric(request(observed(OUTCOME_A, "1.000")))
    changed_value = reduce_metric(request(observed(OUTCOME_A, "1.001")))
    changed_parameters = reduce_metric(
        request(observed(OUTCOME_A, "1.000"), parameters={"decimal_places": "2"})
    )

    assert len({baseline["id"], changed_value["id"], changed_parameters["id"]}) == 3
    assert changed_parameters["result"]["value"] == "1.00"


def test_failed_hard_gate_emits_no_eligible_value() -> None:
    receipt = reduce_metric(
        request(observed(OUTCOME_A, "99", correctness=False, safety=True))
    )

    assert receipt["eligibility"] == {
        "correctness": False,
        "safety": True,
        "state": "ineligible",
        "eligible": False,
        "reason": "one or more source observations failed a hard gate",
    }
    assert "value" not in receipt["result"]
    assert receipt["result"]["missingness"]["state"] == "not_applicable"
    validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", receipt)


def test_observed_zero_is_not_missing() -> None:
    receipt = reduce_metric(request(observed(OUTCOME_A, "0")))

    assert receipt["result"]["value"] == "0.000"
    assert receipt["result"]["missingness"]["state"] == "observed"


@pytest.mark.parametrize(
    "state",
    [
        MissingnessState.NOT_COLLECTED,
        MissingnessState.UNAVAILABLE,
        MissingnessState.NOT_APPLICABLE,
        MissingnessState.INVALID,
        MissingnessState.REDACTED,
        MissingnessState.CENSORED,
        MissingnessState.STRUCTURALLY_MISSING,
    ],
)
def test_every_absence_state_is_preserved(state: MissingnessState) -> None:
    source = MetricInput(
        source_id=OUTCOME_A,
        value=None,
        units="s",
        eligibility=EligibilityDecision(correctness=True, safety=True),
        missingness=MissingnessDisposition(
            state,
            f"fixture for {state.value}",
            expected_subject=OUTCOME_A,
            source_references=(OUTCOME_A,),
        ),
    )

    receipt = reduce_metric(request(source))

    assert "value" not in receipt["result"]
    assert receipt["result"]["missingness"]["state"] == state.value
    validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", receipt)


def test_reducer_rejects_undeclared_or_unsupported_contracts() -> None:
    valid = request(observed(OUTCOME_A, "1"))

    with pytest.raises(ReducerError, match="unsupported metric"):
        reduce_metric(
            ReducerRequest(
                study_id=valid.study_id,
                analysis_plan_id=valid.analysis_plan_id,
                metric_id="opaque_overall_score",
                reducer_id=valid.reducer_id,
                reducer_version=valid.reducer_version,
                inputs=valid.inputs,
                parameters=valid.parameters,
            )
        )

    with pytest.raises(ReducerError, match="predeclared"):
        reduce_metric(
            ReducerRequest(
                study_id=valid.study_id,
                analysis_plan_id=valid.analysis_plan_id,
                metric_id=valid.metric_id,
                reducer_id=valid.reducer_id,
                reducer_version=valid.reducer_version,
                inputs=valid.inputs,
                parameters=valid.parameters,
                predeclared=False,
            )
        )

    with pytest.raises(ReducerError, match="version"):
        reduce_metric(
            ReducerRequest(
                study_id=valid.study_id,
                analysis_plan_id=valid.analysis_plan_id,
                metric_id=valid.metric_id,
                reducer_id=valid.reducer_id,
                reducer_version="2.0.0",
                inputs=valid.inputs,
                parameters=valid.parameters,
            )
        )


def test_reducer_rejects_units_floats_duplicates_and_conflicting_missingness() -> None:
    with pytest.raises(ReducerError, match="units"):
        reduce_metric(request(observed(OUTCOME_A, "1", units="ms")))

    with pytest.raises((ReducerError, TypeError), match="Decimal|float|canonical"):
        MetricInput(  # type: ignore[arg-type]
            source_id=OUTCOME_A,
            value=1.5,  # type: ignore[arg-type]
            units="s",
            eligibility=EligibilityDecision(correctness=True, safety=True),
            missingness=MissingnessDisposition(
                MissingnessState.OBSERVED, "invalid float input"
            ),
        )

    with pytest.raises(ReducerError, match="duplicate"):
        reduce_metric(request(observed(OUTCOME_A, "1"), observed(OUTCOME_A, "2")))

    with pytest.raises(ReducerError, match="missingness"):
        MetricInput(
            source_id=OUTCOME_A,
            value=Decimal(1),
            units="s",
            eligibility=EligibilityDecision(correctness=True, safety=True),
            missingness=MissingnessDisposition(
                MissingnessState.UNAVAILABLE, "value cannot coexist with absence"
            ),
        )


def test_reduction_does_not_mutate_source_objects_or_serialized_evidence() -> None:
    source_record: dict[str, Any] = {
        "id": OUTCOME_A,
        "eligibility": {"correctness": True, "safety": True},
        "measurement": {"value": "1.250", "units": "s"},
    }
    before = json.dumps(source_record, sort_keys=True).encode()
    source_copy = deepcopy(source_record)
    metric_input = observed(source_record["id"], source_record["measurement"]["value"])

    reduce_metric(request(metric_input))

    assert source_record == source_copy
    assert json.dumps(source_record, sort_keys=True).encode() == before


def test_request_and_inputs_are_immutable() -> None:
    reduction = request(observed(OUTCOME_A, "1"))

    with pytest.raises(AttributeError):
        reduction.metric_id = "changed"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        reduction.inputs[0].units = "ms"  # type: ignore[misc]


def _request_from_fixture(document: dict[str, object]) -> ReducerRequest:
    raw_inputs = document["inputs"]
    assert isinstance(raw_inputs, list)
    inputs: list[MetricInput] = []
    for raw_input in raw_inputs:
        assert isinstance(raw_input, dict)
        missingness = raw_input["missingness"]
        assert isinstance(missingness, dict)
        raw_value = raw_input.get("value")
        inputs.append(
            MetricInput(
                source_id=str(raw_input["source_id"]),
                value=Decimal(str(raw_value)) if raw_value is not None else None,
                units=str(raw_input["units"]),
                eligibility=EligibilityDecision(
                    correctness=bool(raw_input["correctness"]),
                    safety=bool(raw_input["safety"]),
                ),
                missingness=MissingnessDisposition(
                    MissingnessState(str(missingness["state"])),
                    str(missingness["reason"]),
                    expected_subject=str(raw_input["source_id"]),
                    source_references=(str(raw_input["source_id"]),),
                ),
            )
        )
    parameters = document["parameters"]
    assert isinstance(parameters, dict)
    return ReducerRequest(
        study_id=str(document["study_id"]),
        analysis_plan_id=str(document["analysis_plan_id"]),
        metric_id=str(document["metric_id"]),
        reducer_id=str(document["reducer_id"]),
        reducer_version=str(document["reducer_version"]),
        inputs=tuple(inputs),
        parameters=MappingProxyType(
            {str(key): str(value) for key, value in parameters.items()}
        ),
        predeclared=bool(document["predeclared"]),
    )


def test_static_receipt_fixtures_are_complete_and_byte_reproducible() -> None:
    manifest = json.loads((RECEIPT_FIXTURES / "manifest.json").read_text())
    cases = manifest["cases"]
    assert len(cases) == 12
    assert {case["case"] for case in cases} >= {
        "eligible-mean",
        "observed-zero",
        "ineligible-correctness",
        "ineligible-safety",
        "ineligible-both",
        "missing-not-collected",
        "missing-unavailable",
        "missing-not-applicable",
        "missing-invalid",
        "missing-redacted",
        "missing-censored",
        "missing-structurally-missing",
    }

    for case in cases:
        request_path = RECEIPT_FIXTURES / case["request"]
        expected_path = RECEIPT_FIXTURES / case["expected_receipt"]
        before = request_path.read_bytes()
        reduction = _request_from_fixture(json.loads(before))

        assert freeze_receipt(reduction) == expected_path.read_bytes()
        assert request_path.read_bytes() == before
        validate_schema_instance(
            SCHEMAS,
            "metric-receipt.schema.json",
            json.loads(expected_path.read_bytes()),
        )


def test_documented_receipt_bytes_checksums_and_rejection_cases_are_closed() -> None:
    receipt_paths = sorted(
        path for path in RECEIPT_FIXTURES.glob("*.json") if path.name != "manifest.json"
    )
    assert len(receipt_paths) == 9
    for receipt_path in receipt_paths:
        receipt = json.loads(receipt_path.read_bytes())
        validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", receipt)
        frozen = json.dumps(
            receipt,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        bytes_path = RECEIPT_FIXTURES / "expected-bytes" / f"{receipt_path.stem}.bytes"
        sha_path = RECEIPT_FIXTURES / "expected-bytes" / f"{receipt_path.stem}.sha256"
        assert bytes_path.read_bytes() == frozen
        assert sha_path.read_text().strip() == hashlib.sha256(frozen).hexdigest()


def _source_receipt(source_kind: str) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "metric-receipt",
        "study_id": STUDY_ID,
        "metric_id": "maintainer_review",
        "source_kind": source_kind,
        "source_references": [ARTIFACT_ID],
        "inputs": [
            {
                "source_id": ARTIFACT_ID,
                "units": "judgment",
                "eligibility": {
                    "correctness": True,
                    "safety": True,
                    "state": "indeterminate",
                    "eligible": False,
                    "reason": "review evidence is diagnostic until gate-first aggregation",
                },
                "missingness": {
                    "state": "not_applicable",
                    "reason": "source artifact is cited rather than numerically reduced",
                },
            }
        ],
        "eligibility": {
            "correctness": True,
            "safety": True,
            "state": "indeterminate",
            "eligible": False,
            "reason": "source-specific judgment cannot set scoring eligibility",
        },
        "uncertainty_contribution": {
            "status": "contributes",
            "reason": "individual source receipt remains available to aggregation",
        },
    }
    if source_kind == "deterministic_analyzer":
        receipt["metric_id"] = "static_diagnostic"
        receipt["method_contract"] = {
            "method_id": "offline-static-analyzer",
            "method_version": "1.2.0",
            "analysis_plan_id": ANALYSIS_PLAN_ID,
            "predeclared": True,
            "configuration": {"ruleset": "maintainability-v1"},
            "input_selection": "all_declared_inputs",
            "input_order": "source_identity_ascending",
            "rounding": "not_applicable",
            "output_definition": "diagnostic category with no gate authority",
            "applicability": {
                "status": "applicable",
                "languages": ["python"],
                "domains": ["source-maintainability"],
            },
            "baseline": {
                "kind": "declared_reference",
                "description": "comparison against the frozen repository baseline",
            },
            "limitations": [
                "diagnostic only",
                "cannot establish correctness, safety, or maintainer acceptance",
            ],
        }
        receipt["result"] = {
            "missingness": {"state": "observed", "reason": "analyzer completed"},
            "value": "2",
            "units": "finding",
        }
    elif source_kind == "blinded_human_review":
        receipt["method_contract"] = {
            "method_id": "maintainer-rubric",
            "method_version": "1.0.0",
            "analysis_plan_id": ANALYSIS_PLAN_ID,
            "predeclared": True,
            "configuration": {"locale": "en"},
            "assignment_id": ASSIGNMENT_ID,
            "reviewer_id": REVIEWER_A,
            "reviewed_artifact_id": ARTIFACT_ID,
            "rubric_id": RUBRIC_ID,
            "rubric_version": "1.0.0",
            "blinding_status": "blinded",
            "conflict_status": "none_declared",
            "abstention": {"abstained": False, "reason": "review completed"},
            "compromise_disposition": "usable",
        }
        receipt["result"] = {
            "missingness": {"state": "observed", "reason": "review completed"},
            "answers": [{"question_id": "readable", "answer": "yes"}],
            "judgment": "acceptable_with_notes",
            "rationale": "The change is understandable and the limitations are explicit.",
            "confidence": "0.80",
            "duration_seconds": "240",
        }
    else:
        receipt["method_contract"] = {
            "method_id": "diagnostic-llm-rubric",
            "method_version": "1.0.0",
            "analysis_plan_id": ANALYSIS_PLAN_ID,
            "predeclared": True,
            "configuration": {"temperature": "0"},
            "rubric_id": RUBRIC_ID,
            "rubric_version": "1.0.0",
            "prompt_checksum": "sha256:" + "a" * 64,
            "model_id": "offline-fixture-model",
            "model_version": "fixture-1",
            "repetition": 0,
            "presentation_order": [ARTIFACT_ID],
            "calibration": "not_calibrated; diagnostic fixture only",
            "diagnostic_only": True,
            "authority": "diagnostic_only",
        }
        receipt["result"] = {
            "missingness": {
                "state": "observed",
                "reason": "diagnostic judgment present",
            },
            "judgment": "prefers_failed_outcome",
            "rationale": "Preference is retained only to test the authority boundary.",
            "uncertainty": "uncalibrated",
        }
    receipt["id"] = make_identity("metric-receipt", receipt)
    return receipt


@pytest.mark.parametrize(
    "source_kind",
    [
        "deterministic_analyzer",
        "blinded_human_review",
        "diagnostic_llm_judgment",
    ],
)
def test_source_specific_receipts_are_schema_valid_and_directly_isolated(
    source_kind: str,
) -> None:
    receipt = _source_receipt(source_kind)

    validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", receipt)
    assert validate_source_specific_receipt(receipt) == []
    assert verify_identity(receipt, expected_kind="metric-receipt")


def test_source_variants_reject_substitution_and_missing_provenance() -> None:
    analyzer = _source_receipt("deterministic_analyzer")
    analyzer["method_contract"].pop("limitations")
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", analyzer)

    human = _source_receipt("blinded_human_review")
    human["method_contract"]["diagnostic_only"] = True
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", human)

    llm = _source_receipt("diagnostic_llm_judgment")
    llm["method_contract"].pop("prompt_checksum")
    with pytest.raises(SchemaContractError):
        validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", llm)


def test_human_conflict_abstention_and_compromised_blinding_are_explicit() -> None:
    conflicted = _source_receipt("blinded_human_review")
    conflicted["method_contract"]["conflict_status"] = "conflict_declared"
    conflicted["method_contract"]["compromise_disposition"] = "excluded"
    conflicted["result"] = {
        "missingness": {
            "state": "invalid",
            "reason": "declared reviewer conflict excludes this judgment",
        },
        "rationale": "Receipt retained without a usable judgment.",
        "confidence": "0",
        "duration_seconds": "120",
    }
    conflicted["id"] = make_identity("metric-receipt", conflicted)
    validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", conflicted)
    assert validate_source_specific_receipt(conflicted) == []

    abstained = _source_receipt("blinded_human_review")
    abstained["method_contract"]["abstention"] = {
        "abstained": True,
        "reason": "insufficient domain expertise",
    }
    abstained["method_contract"]["compromise_disposition"] = "excluded"
    abstained["result"] = {
        "missingness": {
            "state": "not_collected",
            "reason": "reviewer abstained",
        },
        "rationale": "No judgment was supplied.",
        "confidence": "0",
        "duration_seconds": "30",
    }
    abstained["id"] = make_identity("metric-receipt", abstained)
    validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", abstained)
    assert validate_source_specific_receipt(abstained) == []

    compromised = _source_receipt("blinded_human_review")
    compromised["method_contract"]["blinding_status"] = "compromised"
    compromised["method_contract"]["compromise_disposition"] = "excluded"
    compromised["result"]["missingness"] = {
        "state": "invalid",
        "reason": "accidental unblinding excludes this judgment",
    }
    compromised["result"].pop("answers")
    compromised["result"].pop("judgment")
    compromised["id"] = make_identity("metric-receipt", compromised)
    validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", compromised)
    assert validate_source_specific_receipt(compromised) == []


def test_llm_diagnostic_cannot_rescue_failed_gate_or_set_eligibility() -> None:
    receipt = _source_receipt("diagnostic_llm_judgment")
    receipt["eligibility"] = {
        "correctness": False,
        "safety": True,
        "state": "ineligible",
        "eligible": False,
        "reason": "correctness hard gate failed",
    }
    receipt["id"] = make_identity("metric-receipt", receipt)
    assert validate_source_specific_receipt(receipt) == []

    rescued = deepcopy(receipt)
    rescued["eligibility"] = {
        "correctness": False,
        "safety": True,
        "state": "eligible",
        "eligible": True,
        "reason": "LLM preferred the failed outcome",
    }
    rescued["id"] = make_identity("metric-receipt", rescued)
    diagnostics = validate_source_specific_receipt(rescued)
    assert {item.code for item in diagnostics} == {
        "CHECK-GATE-ELIGIBILITY",
        "CHECK-LLM-DIAGNOSTIC-BOUNDARY",
    }


def test_source_references_must_exactly_match_cited_input_evidence() -> None:
    receipt = _source_receipt("deterministic_analyzer")
    receipt["source_references"] = [OUTCOME_A]
    receipt["id"] = make_identity("metric-receipt", receipt)

    diagnostics = validate_source_specific_receipt(receipt)

    assert [item.code for item in diagnostics] == ["CHECK-RECEIPT-SOURCE-ISOLATION"]


def test_full_source_specific_fixture_corpus_preserves_authority_and_absence() -> None:
    manifest = json.loads((FULL_RECEIPT_FIXTURES / "manifest.json").read_text())
    assert len(manifest["records"]) == 9
    assert manifest["optional_evidence"] == [
        {
            "source_kind": "diagnostic_llm_judgment",
            "disposition": "explicitly_absent",
            "missingness": {
                "state": "not_collected",
                "reason": (
                    "Full profile fixture permits optional diagnostic LLM evidence "
                    "to be absent"
                ),
            },
        }
    ]

    receipts = [
        json.loads((FULL_RECEIPT_FIXTURES / name).read_text())
        for name in manifest["records"]
    ]
    for receipt in receipts:
        validate_schema_instance(SCHEMAS, "metric-receipt.schema.json", receipt)
        assert validate_source_specific_receipt(receipt) == []
        assert set(receipt["source_references"]) == {
            item["source_id"] for item in receipt["inputs"]
        }

    human_receipts = [
        receipt
        for receipt in receipts
        if receipt["source_kind"] == "blinded_human_review"
    ]
    assert len({item["method_contract"]["reviewer_id"] for item in human_receipts}) == 5
    observed_judgments = {
        item["result"]["judgment"]
        for item in human_receipts
        if item["result"]["missingness"]["state"] == "observed"
    }
    assert observed_judgments == {"acceptable_with_notes", "needs_changes"}

    llm_receipts = [
        receipt
        for receipt in receipts
        if receipt["source_kind"] == "diagnostic_llm_judgment"
    ]
    assert all(item["eligibility"]["eligible"] is False for item in llm_receipts)
    failed_preference = next(
        item
        for item in llm_receipts
        if item["result"].get("judgment") == "prefers_failed_outcome"
        and item["eligibility"]["correctness"] is False
    )
    assert failed_preference["method_contract"]["diagnostic_only"] is True
