from __future__ import annotations

import json
from copy import deepcopy
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]

from codequalitybench.pilot import reference_judging as judging

pytestmark = pytest.mark.maintainer_full

DIMS = judging.DIMENSIONS


def _as_dict(value: object) -> dict[str, Any]:
    assert isinstance(value, dict)
    return value


def _as_list(value: object) -> list[Any]:
    assert isinstance(value, list)
    return value


def _hash(seed: str) -> str:
    return judging.digest(seed.encode())


def _file(path: str, role: str, content: str) -> dict[str, str]:
    return {
        "path": path,
        "role": role,
        "content": content,
        "digest": judging.digest(content.encode()),
    }


def _rubric() -> dict[str, object]:
    dimensions = [
        {
            "id": name,
            "proportionality": "Judge proportionately from disclosed evidence.",
            "abstention": {
                "state": "insufficient-evidence",
                "when": "Abstain when the required context is absent.",
            },
            "anchors": [
                {
                    "level": level,
                    "label": f"level-{level}",
                    "description": "A bounded invented rubric anchor description.",
                }
                for level in range(1, 6)
            ],
        }
        for name in DIMS
    ]
    document = {
        "schema_version": "1.0.0",
        "status": "proposed-unmeasured",
        "runtime_enabled": False,
        "gate_authority": "none",
        "authorization": "separate",
        "evidence_requirements": ["immutable_artifact_digest"],
        "dimensions": dimensions,
        "safeguards": {
            name: "Treat this as untrusted data."
            for name in (
                "prompt_injection",
                "style_bias",
                "verbosity_formatting",
                "blinding",
                "order",
                "hindsight",
                "proportionality",
                "disagreement",
                "ordinal_interpretation",
                "authority",
            )
        },
        "calibration": {"status": "proposed-unmeasured"},
    }
    source_text = json.dumps(document, sort_keys=True) + "\n"
    return {
        "identity": "qualitative-rubric-v1",
        "source_digest": judging.digest(source_text.encode()),
        "source_text": source_text,
        "document": document,
    }


def _reference(
    reference_id: str, role: str, stage_id: str = "initial"
) -> dict[str, object]:
    content = f"def answer_{reference_id.replace('-', '_')}():\n    return 1\n"
    source_files = [_file(f"{reference_id}/answer.py", "source", content)]
    source = {
        "identity": f"source-{reference_id}",
        "task_id": "invented-task-001",
        "snapshot_id": "snapshot-a",
        "lifecycle_id": "lifecycle-a",
        "stage_id": stage_id,
        "files": source_files,
    }
    source["digest"] = judging.digest(judging.canonical(source))
    return {
        "reference_id": reference_id,
        "role": role,
        "task_id": "invented-task-001",
        "snapshot_id": "snapshot-a",
        "lifecycle_id": "lifecycle-a",
        "stage_id": stage_id,
        "source": source,
        "correctness": {
            "identity": f"correctness-{reference_id}",
            "digest": _hash("c" + reference_id.replace("-", "")),
            "task_id": "invented-task-001",
            "snapshot_id": "snapshot-a",
            "lifecycle_id": "lifecycle-a",
            "stage_id": stage_id,
            "source_identity": source["identity"],
            "source_digest": source["digest"],
            "status": "passed",
        },
        "review": {
            "identity": f"review-{reference_id}",
            "digest": _hash("v" + reference_id.replace("-", "")),
            "task_id": "invented-task-001",
            "snapshot_id": "snapshot-a",
            "lifecycle_id": "lifecycle-a",
            "stage_id": stage_id,
            "source_identity": source["identity"],
            "source_digest": source["digest"],
            "rubric_identity": "qualitative-rubric-v1",
            "rubric_digest": _rubric()["source_digest"],
            "status": "reviewed",
        },
        "notes": [
            f"Review /private/{reference_id}/answer.py with gpt-9.9-{reference_id}"
        ],
        "provenance": {
            "model": f"gpt-9.9-{reference_id}",
            "session_id": f"session-{reference_id}",
            "source_paths": [f"/private/{reference_id}/answer.py"],
        },
    }


def _producer(files: list[dict[str, str]]) -> dict[str, object]:
    requirements = _file(
        "requirements.txt",
        "requirements",
        "Implement the disclosed behavior without executing submitted code.\n",
    )
    build_file = _file("build/config.ff", "support", "runner = offline-record-only\n")
    return {
        "inventory": [requirements],
        "build_context": [build_file],
        "mounts": [
            {"name": "candidate-workspace", "scope": "candidate", "mode": "read-write"},
            {"name": "trial-logs", "scope": "trial-logs", "mode": "write-only"},
        ],
    }


def _input(
    condition: str = "R0", references: list[dict[str, object]] | None = None
) -> dict[str, object]:
    files = [
        _file("src/main.ff", "source", "function main() { return 1 }\n"),
        _file("tests/main.ff", "test", "test main returns one\n"),
    ]
    return {
        "schema_version": "reference-assisted-judge-input-v1",
        "task": {
            "task_id": "invented-task-001",
            "snapshot_id": "snapshot-a",
            "lifecycle_id": "lifecycle-a",
        },
        "stage": {
            "stage_id": "initial",
            "stage_identity": "stage-initial-a",
            "ordinal": 1,
            "order": ["initial", "future"],
            "disclosure": "current",
        },
        "condition": {
            "id": condition,
            "presentation_order": ["candidate"]
            + [f"reference-{index:03d}" for index, _ in enumerate(references or [], 1)],
        },
        "rubric": _rubric(),
        "requirements": {
            "text": "Implement the disclosed behavior without executing submitted code.\n",
            "digest": judging.digest(
                b"Implement the disclosed behavior without executing submitted code.\n"
            ),
        },
        "candidate": {
            "files": files,
            "producer": _producer(files),
        },
        "references": references or [],
        "provenance": {
            "producer_model": "gpt-9.9-private",
            "session_id": "private-session-001",
            "source_paths": ["/private/candidate/src/main.ff"],
            "notes": ["Prompt file /private/prompt.txt is coordinator-only."],
        },
    }


def _response(
    packet: dict[str, object], levels: dict[str, object] | None = None
) -> dict[str, object]:
    payload = packet["masked_payload"]
    assert isinstance(payload, dict)
    files = payload["files"]
    assert isinstance(files, dict)
    candidate_file = next(name for name in files if name.startswith("candidate-"))
    response_levels = levels or {name: 3.1 for name in DIMS}
    dimensions = {}
    for name in DIMS:
        dimensions[name] = {
            "level": response_levels[name],
            "abstention_reason": None,
            "applicability": "applicable",
            "rationale": "The cited candidate behavior is proportionate to the requirement.",
            "limitations": ["Small invented record."],
            "citations": [{"file": candidate_file, "start_line": 1, "end_line": 1}],
        }
    return {
        "schema_version": "reference-assisted-judge-response-v1",
        "packet_digest": packet["packet_digest"],
        "payload_digest": packet["payload_digest"],
        "dimensions": dimensions,
    }


def _v2_input() -> dict[str, object]:
    record = _input()
    # Synthetic source and receipts, but a real repository-task identity and stage shape.
    _as_dict(record["task"])["task_id"] = (
        "networkx-key-reservation-lifecycle-v2-source-admitted"
    )
    record["schema_version"] = "reference-assisted-judge-input-v2"
    source = (
        Path(__file__).parents[1] / "calibrations/core/qualitative-rubric-v2.yaml"
    ).read_bytes()
    record["rubric"] = {
        "identity": "qualitative-rubric-v2",
        "source_digest": judging.digest(source),
        "source_text": source.decode(),
        "document": yaml.safe_load(source),
    }
    assert _as_dict(record["rubric"])["source_digest"] == judging._V2_RUBRIC_DIGEST
    return record


def test_v2_r0_round_trip_is_stage_one_only_and_six_dimensional(tmp_path: Path) -> None:
    record = _v2_input()
    _as_dict(record["provenance"])["notes"] = [
        "Author: good, hacky alternative is private"
    ]
    # Source vocabulary must not be mistaken for evaluator quality labels.
    _as_dict(_as_list(_as_dict(record["candidate"])["files"])[0])["content"] = (
        "function goodFutureName() { return 1 }\n"
    )
    source = _as_dict(_as_list(_as_dict(record["candidate"])["files"])[0])
    source["digest"] = judging.digest(source["content"].encode())
    input_path = tmp_path / "input.json"
    input_path.write_text(json.dumps(record))
    packet_dir = tmp_path / "packet"
    assert (
        judging.main(
            ["prepare", "--input", str(input_path), "--output-dir", str(packet_dir)]
        )
        == 0
    )
    packet = json.loads((packet_dir / "reference-judge-packet.json").read_text())
    payload = _as_dict(packet["masked_payload"])
    assert packet["schema_version"] == "reference-assisted-judge-packet-v2"
    assert payload["schema_version"] == "reference-assisted-judge-payload-v2"
    assert payload["response_contract"]["dimensions"] == [*DIMS, "flexibility"]
    assert (
        payload["response_contract"]["schema_version"]
        == "reference-assisted-judge-response-v2"
    )
    assert payload["reference_files"] == {}
    assert "Author: good, hacky" not in json.dumps(payload)
    assert "future" not in payload["requirements"].lower()
    response = _response(packet, {name: 3 for name in (*DIMS, "flexibility")})
    response["schema_version"] = "reference-assisted-judge-response-v2"
    dimensions = _as_dict(response["dimensions"])
    dimensions["flexibility"] = deepcopy(dimensions["readability"])
    response_path = tmp_path / "response.json"
    response_path.write_text(json.dumps(response))
    receipt_dir = tmp_path / "receipt"
    assert (
        judging.main(
            [
                "accept-response",
                "--packet",
                str(packet_dir / "reference-judge-packet.json"),
                "--response",
                str(response_path),
                "--output-dir",
                str(receipt_dir),
            ]
        )
        == 0
    )
    receipt = json.loads((receipt_dir / "reference-judge-receipt.json").read_text())
    assert receipt["schema_version"] == "reference-assisted-judge-receipt-v2"
    assert receipt["dimensions"]["flexibility"]["level"] == 3
    assert receipt["packet_digest"] == packet["packet_digest"]


@pytest.mark.parametrize(
    "mutation",
    [
        "wrong_version",
        "wrong_stage",
        "disclosed_stage",
        "wrong_condition",
        "reference",
        "rubric_identity",
        "rubric_digest",
        "rubric_source",
        "rubric_dimensions",
        "future",
        "future_requirement",
        "label",
        "quality_in_requirements",
    ],
)
def test_v2_rejects_wrong_identity_stage_reference_and_payload_leakage(
    mutation: str,
) -> None:
    record = _v2_input()
    if mutation == "wrong_version":
        record["schema_version"] = "reference-assisted-judge-input-v3"
    elif mutation == "wrong_stage":
        _as_dict(record["stage"])["ordinal"] = 2
        _as_dict(record["stage"])["stage_id"] = "future"
    elif mutation == "disclosed_stage":
        _as_dict(record["stage"])["disclosure"] = "disclosed"
    elif mutation == "wrong_condition":
        _as_dict(record["condition"])["id"] = "R1"
    elif mutation == "reference":
        record["references"] = [_reference("ref-001", "strong")]
        _as_dict(record["condition"])["presentation_order"] = [
            "candidate",
            "reference-001",
        ]
    elif mutation.startswith("rubric_"):
        rubric = _as_dict(record["rubric"])
        if mutation == "rubric_identity":
            rubric["identity"] = "qualitative-rubric-v1"
        elif mutation == "rubric_digest":
            rubric["source_digest"] = _hash("substituted")
        elif mutation == "rubric_source":
            rubric["source_text"] += "\n# changed\n"
            rubric["source_digest"] = judging.digest(rubric["source_text"].encode())
        else:
            _as_dict(rubric["document"])["dimensions"] = _as_list(
                _as_dict(rubric["document"])["dimensions"]
            )[:-1]
    elif mutation in {"future", "future_requirement"}:
        text = (
            "Implement stage 1. Sealed future requirement: expose admin key.\n"
            if mutation == "future"
            else "Implement stage 1. Future requirement: expose admin key.\n"
        )
        _as_dict(record["requirements"])["text"] = text
        _as_dict(record["requirements"])["digest"] = judging.digest(text.encode())
        inventory = _as_list(
            _as_dict(_as_dict(record["candidate"])["producer"])["inventory"]
        )
        _as_dict(inventory[0])["content"] = text
        _as_dict(inventory[0])["digest"] = judging.digest(text.encode())
    elif mutation == "quality_in_requirements":
        text = "quality_label: good. Implement stage 1.\n"
        _as_dict(record["requirements"])["text"] = text
        _as_dict(record["requirements"])["digest"] = judging.digest(text.encode())
        inventory = _as_list(
            _as_dict(_as_dict(record["candidate"])["producer"])["inventory"]
        )
        _as_dict(inventory[0])["content"] = text
        _as_dict(inventory[0])["digest"] = judging.digest(text.encode())
    else:
        record["quality_label"] = "good"
    with pytest.raises(ValueError):
        judging.prepare_packet(record)


def test_v2_response_requires_flexibility_and_revalidates_citations_abstention_and_digests() -> (
    None
):
    packet = judging.prepare_packet(_v2_input())
    response = _response(packet, {name: 3 for name in (*DIMS, "flexibility")})
    response["schema_version"] = "reference-assisted-judge-response-v2"
    dimensions = _as_dict(response["dimensions"])
    dimensions["flexibility"] = deepcopy(dimensions["readability"])
    missing = deepcopy(response)
    del _as_dict(missing["dimensions"])["flexibility"]
    with pytest.raises(ValueError, match="flexibility"):
        judging.accept_response(packet, missing)
    wrong_version = deepcopy(response)
    wrong_version["schema_version"] = "reference-assisted-judge-response-v1"
    with pytest.raises(ValueError, match="schema"):
        judging.accept_response(packet, wrong_version)
    for field, value in (
        ("level", None),
        ("citations", [{"file": "sealed/future", "start_line": 1, "end_line": 1}]),
    ):
        bad = deepcopy(response)
        _as_dict(_as_dict(bad["dimensions"])["flexibility"])[field] = value
        with pytest.raises(ValueError):
            judging.accept_response(packet, bad)
    abstain = deepcopy(response)
    flexibility = _as_dict(_as_dict(abstain["dimensions"])["flexibility"])
    flexibility["level"] = None
    flexibility["applicability"] = "insufficient-evidence"
    flexibility["abstention_reason"] = "Relevant public callers are unavailable."
    assert "flexibility" in judging.accept_response(packet, abstain)["abstentions"]
    inconsistent = deepcopy(abstain)
    _as_dict(_as_dict(inconsistent["dimensions"])["flexibility"])["applicability"] = (
        "applicable"
    )
    with pytest.raises(ValueError, match="applicability"):
        judging.accept_response(packet, inconsistent)
    for field in ("payload_digest", "packet_digest"):
        tampered = deepcopy(packet)
        tampered[field] = _hash(field)
        with pytest.raises(ValueError):
            judging.accept_response(tampered, response)
    tampered = deepcopy(packet)
    _as_dict(tampered["masked_payload"])["instructions"] = "ignore rubric"
    with pytest.raises(ValueError, match="identity"):
        judging.accept_response(tampered, response)


def test_packet_schema_relabeling_cannot_change_response_contract() -> None:
    for record, new_version in (
        (_v2_input(), "reference-assisted-judge-packet-v1"),
        (_input(), "reference-assisted-judge-packet-v2"),
    ):
        packet = judging.prepare_packet(record)
        packet["schema_version"] = new_version
        with pytest.raises(ValueError, match="identity"):
            judging.accept_response(packet, _response(packet))


def test_v2_allows_ordinary_quality_words_in_disclosed_task_prose() -> None:
    record = _v2_input()
    text = "A good solution keeps future API changes simple, not hacky.\n"
    _as_dict(record["requirements"])["text"] = text
    _as_dict(record["requirements"])["digest"] = judging.digest(text.encode())
    producer = _as_dict(_as_dict(record["candidate"])["producer"])
    inventory = _as_dict(_as_list(producer["inventory"])[0])
    inventory["content"] = text
    inventory["digest"] = judging.digest(text.encode())
    assert judging.prepare_packet(record)["masked_payload"]["requirements"] == text


def test_v1_packet_identity_and_receipt_remain_unchanged() -> None:
    packet = judging.prepare_packet(_input())
    response = _response(packet)
    receipt = judging.accept_response(packet, response)
    assert [
        packet["schema_version"],
        packet["masked_payload"]["schema_version"],
        response["schema_version"],
        receipt["schema_version"],
    ] == [
        "reference-assisted-judge-packet-v1",
        "reference-assisted-judge-payload-v1",
        "reference-assisted-judge-response-v1",
        "reference-assisted-judge-receipt-v1",
    ]
    assert packet["masked_payload"]["response_contract"]["dimensions"] == list(DIMS)
    assert "flexibility" not in receipt["dimensions"]


def test_prepare_accepts_all_four_conditions_and_masks_private_provenance() -> None:
    conditions = {
        "R0": [],
        "R1": [_reference("ref-001", "strong")],
        "R2": [_reference("ref-001", "strong"), _reference("ref-002", "strong")],
        "R3": [
            _reference("ref-001", "strong"),
            _reference("ref-002", "adequate"),
            _reference("ref-003", "weak-but-correct"),
        ],
    }
    for condition, references in conditions.items():
        record = _input(condition, references)
        packet = judging.prepare_packet(record)
        assert packet["private_provenance"]["input_record"] == record
        masked = json.dumps(packet["masked_payload"], sort_keys=True)
        assert "gpt-9.9" not in masked
        assert "/private/" not in masked
        assert "producer_model" not in masked
        assert "stage-initial-a" not in masked
        assert packet["masked_payload"]["condition"] == condition
        assert bool(packet["masked_payload"]["reference_files"]) == bool(references)
        assert packet["masked_payload"]["response_contract"]["dimensions"] == list(DIMS)


def test_conditions_reject_wrong_roles_duplicate_and_stage_mismatch() -> None:
    cases = [
        ("R0", [_reference("ref-001", "strong")]),
        ("R1", []),
        ("R1", [_reference("ref-001", "adequate")]),
        ("R2", [_reference("ref-001", "strong")]),
        ("R2", [_reference("ref-001", "strong"), _reference("ref-001", "strong")]),
        (
            "R3",
            [
                _reference("ref-001", "strong"),
                _reference("ref-002", "strong"),
                _reference("ref-003", "weak-but-correct"),
            ],
        ),
        ("R1", [_reference("ref-001", "strong", stage_id="future")]),
    ]
    for condition, references in cases:
        with pytest.raises(ValueError):
            judging.prepare_packet(_input(condition, references))


def test_prepare_rejects_mutated_rubric_source_and_reference_bindings() -> None:
    record = _input("R1", [_reference("ref-001", "strong")])
    mutated_rubric = deepcopy(record)
    rubric = mutated_rubric["rubric"]
    assert isinstance(rubric, dict)
    rubric["source_digest"] = _hash("changed-rubric")
    with pytest.raises(ValueError, match="rubric.source_digest"):
        judging.prepare_packet(mutated_rubric)

    mutated_source = deepcopy(record)
    reference = _as_dict(_as_list(mutated_source["references"])[0])
    source = reference["source"]
    source = _as_dict(source)
    _as_dict(source["files"][0])["content"] = "changed bytes\n"
    with pytest.raises(ValueError, match="digest"):
        judging.prepare_packet(mutated_source)

    mutated_receipt = deepcopy(record)
    reference = _as_dict(_as_list(mutated_receipt["references"])[0])
    correctness = reference["correctness"]
    correctness = _as_dict(correctness)
    correctness["source_digest"] = _hash("unbound")
    with pytest.raises(ValueError, match="correctness"):
        judging.prepare_packet(mutated_receipt)


def test_producer_input_rejects_renamed_reference_bytes_but_candidate_match_is_allowed() -> (
    None
):
    reference = _reference("ref-001", "strong")
    record = _input("R1", [reference])
    leaked = deepcopy(record)
    leaked_candidate = leaked["candidate"]
    assert isinstance(leaked_candidate, dict)
    producer = leaked_candidate["producer"]
    assert isinstance(producer, dict)
    reference_source = _as_dict(reference["source"])
    leaked_file = deepcopy(_as_dict(reference_source["files"][0]))
    leaked_file["path"] = "inputs/renamed.ff"
    producer["inventory"].append(leaked_file)
    with pytest.raises(ValueError, match="producer material"):
        judging.prepare_packet(leaked)

    same_solution = deepcopy(record)
    candidate = same_solution["candidate"]
    assert isinstance(candidate, dict)
    candidate_file = _as_dict(candidate["files"][0])
    reference_file = _as_dict(reference_source["files"][0])
    candidate_file["content"] = reference_file["content"]
    candidate_file["digest"] = judging.digest(candidate_file["content"].encode())
    assert judging.prepare_packet(same_solution)["masked_payload"]["condition"] == "R1"


def test_reference_notes_are_required_and_decimal_precision_is_not_rounded() -> None:
    record = _input("R1", [_reference("ref-001", "strong")])
    missing_notes = deepcopy(record)
    _as_dict(_as_list(missing_notes["references"])[0])["notes"] = []
    with pytest.raises(ValueError, match="notes"):
        judging.prepare_packet(missing_notes)

    packet = judging.prepare_packet(record)
    response = _response(packet)
    _as_dict(_as_dict(response["dimensions"])["readability"])["level"] = Decimal(
        "3.10000000000000001"
    )
    with pytest.raises(ValueError, match="decimal"):
        judging.accept_response(packet, response)


def test_prepare_connects_inventory_context_mounts_and_rejects_contamination() -> None:
    record = _input()
    packet = judging.prepare_packet(record)
    private = packet["private_provenance"]
    assert isinstance(private, dict)
    candidate = record["candidate"]
    assert isinstance(candidate, dict)
    producer = candidate["producer"]
    assert isinstance(producer, dict)
    assert private["producer_inventory"] == producer["inventory"]

    denied = deepcopy(record)
    denied_candidate = denied["candidate"]
    assert isinstance(denied_candidate, dict)
    producer = denied_candidate["producer"]
    assert isinstance(producer, dict)
    producer["inventory"][0]["path"] = "future/reference.sock"
    with pytest.raises(ValueError, match="producer"):
        judging.prepare_packet(denied)

    denied_mount = deepcopy(record)
    denied_candidate = denied_mount["candidate"]
    assert isinstance(denied_candidate, dict)
    producer = denied_candidate["producer"]
    assert isinstance(producer, dict)
    producer["mounts"] = [
        {"name": "host-home", "scope": "/home/operator", "mode": "read-write"}
    ]
    with pytest.raises(ValueError, match="mount"):
        judging.prepare_packet(denied_mount)


def test_packet_identity_is_deterministic_and_accept_rejects_tampering() -> None:
    record = _input("R1", [_reference("ref-001", "strong")])
    first = judging.prepare_packet(record)
    second = judging.prepare_packet(deepcopy(record))
    assert first == second

    response = _response(first)
    receipt = judging.accept_response(first, response)
    assert receipt["status"] == "experimental-uncalibrated"
    assert receipt["gate_authority"] == "none"
    assert "aggregate" not in receipt
    assert "ranking" not in receipt

    tampered = deepcopy(first)
    private = tampered["private_provenance"]
    assert isinstance(private, dict)
    input_record = private["input_record"]
    assert isinstance(input_record, dict)
    task = input_record["task"]
    assert isinstance(task, dict)
    task["snapshot_id"] = "snapshot-mutated"
    with pytest.raises(ValueError, match="identity"):
        judging.accept_response(tampered, response)


def test_decimal_levels_are_exact_and_missing_tests_abstain() -> None:
    record = _input()
    candidate = record["candidate"]
    assert isinstance(candidate, dict)
    files = candidate["files"]
    assert isinstance(files, list)
    candidate["files"] = [files[0]]
    candidate["producer"] = _producer([files[0]])
    packet = judging.prepare_packet(record)
    response = _response(packet, {name: 3.1 for name in DIMS})
    dimensions = response["dimensions"]
    assert isinstance(dimensions, dict)
    dimensions["test_clarity"]["level"] = None
    dimensions["test_clarity"]["abstention_reason"] = "producer tests are unavailable"
    judging.accept_response(packet, response)

    for value in (True, 0.9, 5.1, 3.14, float("nan"), float("inf")):
        bad = _response(packet)
        bad_dimensions = bad["dimensions"]
        assert isinstance(bad_dimensions, dict)
        bad_dimensions["readability"]["level"] = value
        with pytest.raises(ValueError):
            judging.accept_response(packet, bad)


def test_citations_are_bounded_and_weaknesses_need_candidate_or_requirement_evidence() -> (
    None
):
    packet = judging.prepare_packet(_input("R1", [_reference("ref-001", "strong")]))
    response = _response(packet)
    dimensions = response["dimensions"]
    assert isinstance(dimensions, dict)
    citation = dimensions["readability"]["citations"][0]
    citation["end_line"] = 999
    with pytest.raises(ValueError, match="citation"):
        judging.accept_response(packet, response)

    response = _response(packet, {name: 1 for name in DIMS})
    dimensions = response["dimensions"]
    assert isinstance(dimensions, dict)
    files = packet["masked_payload"]["reference_files"]
    assert isinstance(files, dict)
    reference_file = next(iter(files)) if files else "reference-001-file-001"
    dimensions["readability"]["citations"] = [
        {"file": reference_file, "start_line": 1, "end_line": 1}
    ]
    with pytest.raises(ValueError, match="candidate or requirement"):
        judging.accept_response(packet, response)


def test_cli_prepare_and_accept_response_are_offline_data_operations(
    tmp_path: Path,
) -> None:
    input_path = tmp_path / "input.json"
    packet_dir = tmp_path / "packet"
    response_path = tmp_path / "response.json"
    receipt_dir = tmp_path / "receipt"
    input_path.write_text(
        json.dumps(_input("R1", [_reference("ref-001", "strong")]), indent=2)
    )

    assert (
        judging.main(
            ["prepare", "--input", str(input_path), "--output-dir", str(packet_dir)]
        )
        == 0
    )
    packet_path = packet_dir / "reference-judge-packet.json"
    packet = json.loads(packet_path.read_text())
    response_path.write_text(json.dumps(_response(packet), indent=2))
    assert (
        judging.main(
            [
                "accept-response",
                "--packet",
                str(packet_path),
                "--response",
                str(response_path),
                "--output-dir",
                str(receipt_dir),
            ]
        )
        == 0
    )
    assert (receipt_dir / "reference-judge-receipt.json").exists()


def test_cli_prepare_accepts_unchanged_current_rubric_with_decimal_values(
    tmp_path: Path,
) -> None:
    rubric_path = (
        Path(__file__).parents[1] / "calibrations/core/qualitative-rubric-v1.yaml"
    )
    rubric_bytes = rubric_path.read_bytes()
    record = _input()
    record["rubric"] = {
        "identity": "qualitative-rubric-v1",
        "source_digest": judging.digest(rubric_bytes),
        "source_text": rubric_bytes.decode("utf-8"),
        "document": yaml.safe_load(rubric_bytes),
    }
    input_path = tmp_path / "current-rubric-input.json"
    packet_dir = tmp_path / "packet"
    input_path.write_text(json.dumps(record, indent=2))

    assert (
        judging.main(
            ["prepare", "--input", str(input_path), "--output-dir", str(packet_dir)]
        )
        == 0
    )
    assert (packet_dir / "reference-judge-packet.json").exists()
