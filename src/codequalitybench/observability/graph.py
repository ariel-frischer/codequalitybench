"""Trusted-local validation for the immutable observability evidence graph.

This module only consumes caller-supplied records and optional trusted artifact
bytes. It never discovers a runner, executes a subprocess, follows a remote
reference, or changes source material. Validation is deliberately split into
schema-shaped checks and graph checks so a report can identify the first
broken boundary without hiding the remaining diagnostics.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from codequalitybench.identity import (
    IDENTITY_RE,
    artifact_content_digest,
    event_content_digest,
    verify_identity,
)
from codequalitybench.validation.diagnostics import Diagnostic

Record = Mapping[str, Any]
RecordInput = Mapping[str, Record] | Iterable[Record]

_SCHEMA_NAMES = {
    "study": "study-evidence.schema.json",
    "matched-replicate": "matched-replicate.schema.json",
    "treatment-outcome": "treatment-outcome.schema.json",
    "stage-observation": "stage-observation.schema.json",
    "attempt": "attempt.schema.json",
    "execution-trajectory": "execution-trajectory.schema.json",
    "raw-event": "raw-event.schema.json",
    "evidence-artifact": "evidence-artifact-manifest.schema.json",
}


@dataclass(frozen=True, slots=True)
class GraphValidationResult:
    """Deterministic graph diagnostics and non-fatal clock observations."""

    diagnostics: tuple[Diagnostic, ...] = ()
    time_anomalies: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.diagnostics

    def __bool__(self) -> bool:
        return self.ok

    def __iter__(self):
        return iter(self.diagnostics)

    def as_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "diagnostics": [
                {"code": item.code, "path": item.path, "message": item.message}
                for item in self.diagnostics
            ],
            "time_anomalies": list(self.time_anomalies),
        }


@dataclass(frozen=True, slots=True)
class TrustedLocalGraph:
    """A read-only in-memory view over trusted local records and artifact bytes."""

    records: tuple[dict[str, Any], ...]
    artifact_bytes: tuple[tuple[str, bytes], ...] = ()

    def validate(
        self, *, schema_root: Path | None = None, verify_identities: bool = False
    ) -> GraphValidationResult:
        return validate_evidence_graph(
            self.records,
            artifact_bytes=dict(self.artifact_bytes),
            schema_root=schema_root,
            verify_identities=verify_identities,
        )


def _record_items(records: RecordInput) -> list[tuple[str, dict[str, Any]]]:
    if isinstance(records, Mapping):
        if "record_kind" in records:
            return [(str(records.get("id", "<record>")), dict(records))]
        return [
            (str(key), dict(value))
            for key, value in records.items()
            if isinstance(value, Mapping)
        ]
    return [
        (str(index), dict(value))
        for index, value in enumerate(records)
        if isinstance(value, Mapping)
    ]


def _add(diagnostics: list[Diagnostic], code: str, path: str, message: str) -> None:
    diagnostics.append(Diagnostic(code, path, message))


def _identity_kind(identity: object) -> str | None:
    if not isinstance(identity, str):
        return None
    match = IDENTITY_RE.fullmatch(identity)
    return match.group("kind") if match else None


def _safe_logical_path(value: object) -> bool:
    if not isinstance(value, str) or not value or "\x00" in value:
        return False
    if value.startswith(("/", "\\", "~")):
        return False
    if re.match(r"^[A-Za-z]:", value) or value.startswith("//"):
        return False
    if "\\" in value:
        return False
    components = value.split("/")
    if any(component in {"", ".", ".."} for component in components):
        return False
    return all(re.fullmatch(r"[A-Za-z0-9._-]+", component) for component in components)


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _check_record_shape(
    records: list[tuple[str, dict[str, Any]]],
    by_id: dict[str, dict[str, Any]],
    diagnostics: list[Diagnostic],
    *,
    schema_root: Path | None,
    verify_identities: bool,
) -> None:
    for source, record in records:
        path = source or "<record>"
        record_id = record.get("id")
        kind = record.get("record_kind")
        if not isinstance(kind, str) or _identity_kind(record_id) != kind:
            _add(
                diagnostics,
                "CHECK-OBSERVABILITY-CONTRACT-COVERAGE",
                path,
                "record id and record_kind must be a matching immutable identity",
            )
        if isinstance(record_id, str):
            if record_id in by_id:
                _add(
                    diagnostics,
                    "CHECK-HIERARCHY-REFERENCES",
                    path,
                    "duplicate immutable record identity",
                )
            else:
                by_id[record_id] = record
        else:
            _add(
                diagnostics,
                "CHECK-OBSERVABILITY-CONTRACT-COVERAGE",
                path,
                "record must contain an immutable id",
            )
        if (
            verify_identities
            and isinstance(kind, str)
            and not verify_identity(record, expected_kind=kind)
        ):
            _add(
                diagnostics,
                "CHECK-IMMUTABLE-IDENTITY",
                path,
                "record identity does not match its canonical content",
            )
        if schema_root is not None and isinstance(kind, str):
            schema_name = _SCHEMA_NAMES.get(kind)
            if schema_name is not None:
                try:
                    from codequalitybench.validation.schema_contracts import (
                        SchemaContractError,
                        validate_schema_instance,
                    )

                    validate_schema_instance(schema_root, schema_name, record)
                except (OSError, SchemaContractError) as exc:
                    _add(
                        diagnostics,
                        "CHECK-OBSERVABILITY-CONTRACT-COVERAGE",
                        path,
                        str(exc),
                    )


def _resolve(
    by_id: Mapping[str, dict[str, Any]],
    diagnostics: list[Diagnostic],
    owner: str,
    value: object,
    expected_kind: str,
) -> dict[str, Any] | None:
    if not isinstance(value, str):
        _add(
            diagnostics,
            "CHECK-HIERARCHY-REFERENCES",
            owner,
            f"reference must be an immutable {expected_kind} identity",
        )
        return None
    actual_kind = _identity_kind(value)
    if actual_kind != expected_kind:
        _add(
            diagnostics,
            "CHECK-HIERARCHY-REFERENCES",
            owner,
            f"reference must target {expected_kind}, not {actual_kind or 'unknown'}",
        )
        return None
    target = by_id.get(value)
    if target is None:
        _add(
            diagnostics,
            "CHECK-HIERARCHY-REFERENCES",
            owner,
            f"orphaned {expected_kind} reference",
        )
    return target


def _same_study(
    diagnostics: list[Diagnostic], owner: str, record: Record, study_id: object
) -> None:
    if record.get("study_id") != study_id:
        _add(
            diagnostics,
            "CHECK-HIERARCHY-REFERENCES",
            owner,
            "reference crosses the declared study boundary",
        )


def _validate_hierarchy(
    by_id: Mapping[str, dict[str, Any]], diagnostics: list[Diagnostic]
) -> None:
    for study_id, study in sorted(by_id.items()):
        if study.get("record_kind") != "study":
            continue
        expected_treatments = study.get("expected_treatment_ids", [])
        expected_treatment_set = (
            set(expected_treatments) if isinstance(expected_treatments, list) else set()
        )
        matched_ids = study.get("matched_replicate_ids", [])
        if not isinstance(matched_ids, list):
            continue
        for matched_id in matched_ids:
            matched = _resolve(
                by_id, diagnostics, study_id, matched_id, "matched-replicate"
            )
            if matched is None:
                continue
            _same_study(diagnostics, matched_id, matched, study_id)
            arms = matched.get("expected_arms", [])
            if not isinstance(arms, list):
                continue
            seen_treatments: set[object] = set()
            for arm in arms:
                if not isinstance(arm, Mapping):
                    _add(
                        diagnostics,
                        "CHECK-HIERARCHY-REFERENCES",
                        matched_id,
                        "expected arm must be an object",
                    )
                    continue
                treatment_id = arm.get("treatment_id")
                if treatment_id in seen_treatments:
                    _add(
                        diagnostics,
                        "CHECK-HIERARCHY-REFERENCES",
                        matched_id,
                        "matched replicate contains duplicate treatment arm",
                    )
                seen_treatments.add(treatment_id)
                if treatment_id not in expected_treatment_set:
                    _add(
                        diagnostics,
                        "CHECK-HIERARCHY-REFERENCES",
                        matched_id,
                        "treatment arm is not in the study predeclaration",
                    )
                outcome_id = arm.get("outcome_id")
                if outcome_id is None:
                    continue
                outcome = _resolve(
                    by_id, diagnostics, matched_id, outcome_id, "treatment-outcome"
                )
                if outcome is None:
                    continue
                if outcome.get("matched_replicate_id") != matched_id:
                    _add(
                        diagnostics,
                        "CHECK-HIERARCHY-REFERENCES",
                        outcome_id,
                        "treatment outcome does not belong to its matched replicate",
                    )
                _same_study(diagnostics, outcome_id, outcome, study_id)
                if outcome.get("treatment_id") != treatment_id:
                    _add(
                        diagnostics,
                        "CHECK-HIERARCHY-REFERENCES",
                        outcome_id,
                        "treatment outcome does not match its expected arm",
                    )
                _validate_outcome(by_id, diagnostics, outcome_id, outcome, study_id)
            if seen_treatments != expected_treatment_set:
                _add(
                    diagnostics,
                    "CHECK-HIERARCHY-REFERENCES",
                    matched_id,
                    "expected treatment-arm accounting does not match study scope",
                )


def _validate_outcome(
    by_id: Mapping[str, dict[str, Any]],
    diagnostics: list[Diagnostic],
    outcome_id: str,
    outcome: Record,
    study_id: object,
) -> None:
    stage_ids = outcome.get("stage_observation_ids", [])
    if isinstance(stage_ids, list):
        stage_orders: list[int] = []
        for stage_id in stage_ids:
            stage = _resolve(
                by_id, diagnostics, outcome_id, stage_id, "stage-observation"
            )
            if stage is None:
                continue
            _same_study(diagnostics, stage_id, stage, study_id)
            if stage.get("treatment_outcome_id") != outcome_id:
                _add(
                    diagnostics,
                    "CHECK-HIERARCHY-REFERENCES",
                    stage_id,
                    "stage observation does not belong to its treatment outcome",
                )
            order = stage.get("stage_order")
            if isinstance(order, int) and not isinstance(order, bool):
                stage_orders.append(order)
            _validate_stage(by_id, diagnostics, stage_id, stage, study_id, outcome_id)
        if stage_orders != sorted(set(stage_orders)):
            _add(
                diagnostics,
                "CHECK-HIERARCHY-REFERENCES",
                outcome_id,
                "stage observations must be unique and ordered",
            )

    attempt_ids = outcome.get("attempt_ids", [])
    if isinstance(attempt_ids, list):
        ordinals: list[int] = []
        for attempt_id in attempt_ids:
            attempt = _resolve(by_id, diagnostics, outcome_id, attempt_id, "attempt")
            if attempt is None:
                continue
            _same_study(diagnostics, attempt_id, attempt, study_id)
            if attempt.get("treatment_outcome_id") != outcome_id:
                _add(
                    diagnostics,
                    "CHECK-HIERARCHY-REFERENCES",
                    attempt_id,
                    "attempt does not belong to its treatment outcome",
                )
            ordinal = attempt.get("ordinal")
            if isinstance(ordinal, int) and not isinstance(ordinal, bool):
                ordinals.append(ordinal)
            _validate_attempt(
                by_id, diagnostics, attempt_id, attempt, study_id, outcome_id
            )
        if ordinals != list(range(len(ordinals))):
            _add(
                diagnostics,
                "CHECK-HIERARCHY-REFERENCES",
                outcome_id,
                "declared attempts must have contiguous ordinals starting at zero",
            )
    primary_id = outcome.get("primary_attempt_id")
    if primary_id is not None and primary_id not in (attempt_ids or []):
        _add(
            diagnostics,
            "CHECK-HIERARCHY-REFERENCES",
            outcome_id,
            "primary attempt must be one of the declared attempts",
        )


def _validate_stage(
    by_id: Mapping[str, dict[str, Any]],
    diagnostics: list[Diagnostic],
    stage_id: str,
    stage: Record,
    study_id: object,
    outcome_id: str,
) -> None:
    for attempt_id in stage.get("attempt_ids", []):
        attempt = _resolve(by_id, diagnostics, stage_id, attempt_id, "attempt")
        if attempt is not None:
            _same_study(diagnostics, attempt_id, attempt, study_id)
            if attempt.get("treatment_outcome_id") != outcome_id:
                _add(
                    diagnostics,
                    "CHECK-HIERARCHY-REFERENCES",
                    stage_id,
                    "stage attempt crosses the treatment outcome boundary",
                )
    for evidence_id in stage.get("evidence_ids", []):
        evidence = _resolve(
            by_id, diagnostics, stage_id, evidence_id, "evidence-artifact"
        )
        if evidence is not None:
            _same_study(diagnostics, evidence_id, evidence, study_id)


def _validate_attempt(
    by_id: Mapping[str, dict[str, Any]],
    diagnostics: list[Diagnostic],
    attempt_id: str,
    attempt: Record,
    study_id: object,
    outcome_id: str,
) -> None:
    for trajectory_id in attempt.get("trajectory_ids", []):
        trajectory = _resolve(
            by_id, diagnostics, attempt_id, trajectory_id, "execution-trajectory"
        )
        if trajectory is None:
            continue
        _same_study(diagnostics, trajectory_id, trajectory, study_id)
        if trajectory.get("attempt_id") != attempt_id:
            _add(
                diagnostics,
                "CHECK-ATTEMPT-TRAJECTORY-SEPARATION",
                trajectory_id,
                "execution trajectory does not belong to its attempt",
            )
        if trajectory.get("treatment_outcome_id") != outcome_id:
            _add(
                diagnostics,
                "CHECK-ATTEMPT-TRAJECTORY-SEPARATION",
                trajectory_id,
                "execution trajectory crosses the treatment outcome boundary",
            )


def _validate_event_chains(
    by_id: Mapping[str, dict[str, Any]],
    diagnostics: list[Diagnostic],
) -> tuple[str, ...]:
    events = [
        (record_id, record)
        for record_id, record in by_id.items()
        if record.get("record_kind") == "raw-event"
    ]
    streams: dict[object, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    anomalies: list[str] = []
    for event_id, event in events:
        streams[event.get("stream_id")].append((event_id, event))
        if event_content_digest(event) != event.get("content_checksum"):
            _add(
                diagnostics,
                "CHECK-EVENT-CHAIN",
                event_id,
                "raw event content checksum does not match immutable event content",
            )
        payload = event.get("payload")
        if isinstance(payload, Mapping):
            if _contains_derived_conclusion(payload):
                _add(
                    diagnostics,
                    "CHECK-RAW-DERIVED-SEPARATION",
                    event_id,
                    "raw event payload contains a derived conclusion",
                )
        else:
            _add(
                diagnostics,
                "CHECK-EVENT-CHAIN",
                event_id,
                "raw event payload must be an object",
            )

    for stream_id, stream_events in sorted(
        streams.items(), key=lambda pair: str(pair[0])
    ):
        ordered = sorted(
            stream_events,
            key=lambda pair: (
                pair[1].get("sequence", -1)
                if isinstance(pair[1].get("sequence"), int)
                else -1,
                pair[0],
            ),
        )
        sequences = [event.get("sequence") for _, event in ordered]
        if sequences != list(range(len(ordered))):
            _add(
                diagnostics,
                "CHECK-EVENT-CHAIN",
                str(stream_id),
                "event sequence must be contiguous, unique, and start at zero",
            )
        previous_time: datetime | None = None
        for index, (event_id, event) in enumerate(ordered):
            predecessor = event.get("predecessor_event_id")
            expected_predecessor = None if index == 0 else ordered[index - 1][0]
            if predecessor != expected_predecessor:
                _add(
                    diagnostics,
                    "CHECK-EVENT-CHAIN",
                    event_id,
                    "predecessor must be null at sequence zero or the preceding event in this stream",
                )
            if isinstance(predecessor, str):
                predecessor_event = by_id.get(predecessor)
                if (
                    predecessor_event is None
                    or predecessor_event.get("stream_id") != stream_id
                ):
                    _add(
                        diagnostics,
                        "CHECK-EVENT-CHAIN",
                        event_id,
                        "predecessor reference crosses the event-stream boundary",
                    )
            current_time = _parse_time(
                (event.get("declared_time") or {}).get("value")
                if isinstance(event.get("declared_time"), Mapping)
                else None
            )
            if (
                current_time is not None
                and previous_time is not None
                and current_time < previous_time
            ):
                anomalies.append(
                    f"{stream_id}:{event.get('sequence')}:declared_time_backward"
                )
            if current_time is not None:
                previous_time = current_time
    return tuple(sorted(anomalies))


def _validate_trajectories(
    by_id: Mapping[str, dict[str, Any]], diagnostics: list[Diagnostic]
) -> None:
    for trajectory_id, trajectory in sorted(by_id.items()):
        if trajectory.get("record_kind") != "execution-trajectory":
            continue
        event_ids = trajectory.get("event_ids", [])
        if not isinstance(event_ids, list):
            continue
        if len(event_ids) != len(set(event_ids)):
            _add(
                diagnostics,
                "CHECK-EVENT-CHAIN",
                trajectory_id,
                "execution trajectory cannot list the same event more than once",
            )
        owned_events = sorted(
            (
                event
                for event in by_id.values()
                if event.get("record_kind") == "raw-event"
                and event.get("trajectory_id") == trajectory_id
                and event.get("stream_id") == trajectory.get("stream_id")
            ),
            key=lambda event: (
                event.get("sequence", -1)
                if isinstance(event.get("sequence"), int)
                else -1,
                str(event.get("id")),
            ),
        )
        authoritative_ids = [event.get("id") for event in owned_events]
        if event_ids != authoritative_ids:
            _add(
                diagnostics,
                "CHECK-EVENT-CHAIN",
                trajectory_id,
                "trajectory event inventory must exactly match authoritative stream sequence",
            )
        for event_id in event_ids:
            event = _resolve(by_id, diagnostics, trajectory_id, event_id, "raw-event")
            if event is None:
                continue
            if event.get("trajectory_id") != trajectory_id:
                _add(
                    diagnostics,
                    "CHECK-EVENT-CHAIN",
                    trajectory_id,
                    "trajectory event does not cite its owning trajectory",
                )
            if event.get("stream_id") != trajectory.get("stream_id"):
                _add(
                    diagnostics,
                    "CHECK-EVENT-CHAIN",
                    trajectory_id,
                    "trajectory event crosses the declared stream boundary",
                )


def _contains_derived_conclusion(value: object) -> bool:
    derived_keys = {
        "aggregate",
        "conclusion",
        "eligibility",
        "judgment",
        "metric",
        "score",
        "result",
        "verdict",
    }
    if isinstance(value, Mapping):
        return any(
            (isinstance(key, str) and key.lower() in derived_keys)
            or _contains_derived_conclusion(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return any(_contains_derived_conclusion(item) for item in value)
    return False


def _validate_artifacts(
    by_id: Mapping[str, dict[str, Any]],
    diagnostics: list[Diagnostic],
    artifact_bytes: Mapping[str, bytes],
) -> None:
    for artifact_id, artifact in sorted(by_id.items()):
        if artifact.get("record_kind") != "evidence-artifact":
            continue
        logical_path = artifact.get("logical_path")
        if not _safe_logical_path(logical_path):
            _add(
                diagnostics,
                "CHECK-ARTIFACT-MANIFEST",
                artifact_id,
                "logical_path must be a normalized safe bundle-relative path",
            )
        if artifact.get("producing_event_id") not in by_id:
            _add(
                diagnostics,
                "CHECK-ARTIFACT-MANIFEST",
                artifact_id,
                "producing event reference is missing",
            )
        elif _identity_kind(artifact.get("producing_event_id")) != "raw-event":
            _add(
                diagnostics,
                "CHECK-ARTIFACT-MANIFEST",
                artifact_id,
                "producing event must reference a raw event",
            )
        for provenance in artifact.get("provenance", []):
            if not isinstance(provenance, Mapping):
                _add(
                    diagnostics,
                    "CHECK-ARTIFACT-MANIFEST",
                    artifact_id,
                    "artifact provenance entries must be objects",
                )
                continue
            _resolve(
                by_id,
                diagnostics,
                artifact_id,
                provenance.get("record_id"),
                str(provenance.get("record_kind") or "record"),
            )
        if not isinstance(logical_path, str) or logical_path not in artifact_bytes:
            continue
        content = artifact_bytes[logical_path]
        if not isinstance(content, bytes):
            _add(
                diagnostics,
                "CHECK-ARTIFACT-MANIFEST",
                artifact_id,
                "trusted artifact content must be bytes",
            )
            continue
        if artifact.get("artifact_checksum") != artifact_content_digest(content):
            _add(
                diagnostics,
                "CHECK-ARTIFACT-MANIFEST",
                artifact_id,
                "artifact checksum does not match exact trusted bytes",
            )
        if artifact.get("byte_size") != len(content):
            _add(
                diagnostics,
                "CHECK-ARTIFACT-MANIFEST",
                artifact_id,
                "artifact byte_size does not match exact trusted bytes",
            )


def validate_evidence_graph(
    records: RecordInput,
    *,
    artifact_bytes: Mapping[str, bytes] | None = None,
    schema_root: Path | None = None,
    verify_identities: bool = False,
) -> GraphValidationResult:
    """Validate trusted local records without reordering or mutating them.

    ``verify_identities`` is opt-in because a fully linked evidence graph can
    contain intentional reverse references. Producers that have a separately
    frozen canonical identity projection can enable the stricter content check;
    all calls still enforce kind-qualified identity syntax and reference closure.
    """

    diagnostics: list[Diagnostic] = []
    items = _record_items(records)
    by_id: dict[str, dict[str, Any]] = {}
    _check_record_shape(
        items,
        by_id,
        diagnostics,
        schema_root=schema_root,
        verify_identities=verify_identities,
    )
    _validate_hierarchy(by_id, diagnostics)
    _validate_trajectories(by_id, diagnostics)
    time_anomalies = _validate_event_chains(by_id, diagnostics)
    _validate_artifacts(by_id, diagnostics, artifact_bytes or {})
    return GraphValidationResult(
        diagnostics=tuple(sorted(set(diagnostics))),
        time_anomalies=time_anomalies,
    )


def load_trusted_local_graph(root: Path) -> TrustedLocalGraph:
    """Load only JSON record documents and referenced regular artifact files."""

    records: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*.json")):
        if path.is_symlink():
            continue
        try:
            value = json.loads(path.read_text())
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(value, dict) and isinstance(value.get("record_kind"), str):
            records.append(value)

    artifact_bytes: dict[str, bytes] = {}
    for record in records:
        logical_path = record.get("logical_path")
        if not isinstance(logical_path, str) or not _safe_logical_path(logical_path):
            continue
        candidate = root / logical_path
        if candidate.is_file() and not candidate.is_symlink():
            try:
                artifact_bytes[logical_path] = candidate.read_bytes()
            except OSError:
                continue
    return TrustedLocalGraph(tuple(records), tuple(sorted(artifact_bytes.items())))


validate_graph = validate_evidence_graph


__all__ = [
    "GraphValidationResult",
    "TrustedLocalGraph",
    "load_trusted_local_graph",
    "validate_evidence_graph",
    "validate_graph",
]
