"""Canonical aggregate-report validation and deterministic text rendering.

This module is deliberately offline and side-effect free. Canonical JSON remains the
authoritative report. The text renderer is a bounded review view over a validated report.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codequalitybench.identity import verify_identity
from codequalitybench.validation.diagnostics import Diagnostic
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

_PROHIBITED_SCORE_FIELDS = frozenset(
    {
        "overall_score",
        "universal_score",
        "universal_winner",
        "winner",
        "weights",
        "weight_vector",
        "rank",
        "ranking",
        "rankings",
    }
)
_TERMINAL_RAW_KINDS = frozenset(
    {"raw-event", "evidence-artifact", "evidence-artifact-manifest"}
)
_REFERENCE_FIELDS = frozenset(
    {
        "artifact_ids",
        "attempt_ids",
        "event_ids",
        "evidence_ids",
        "receipt_ids",
        "references",
        "source_ids",
        "source_references",
        "stage_observation_ids",
        "stream_ids",
        "trajectory_ids",
    }
)


class ReportValidationError(ValueError):
    """Raised when a canonical report or its drill-down graph is invalid."""


@dataclass(frozen=True, slots=True)
class ReportValidationResult:
    claim_count: int = 0
    max_depth: int = 0
    receipt_ids: tuple[str, ...] = ()
    raw_evidence_ids: tuple[str, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.diagnostics

    def __bool__(self) -> bool:
        return self.ok

    def __iter__(self):
        return iter(self.diagnostics)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "claim_count": self.claim_count,
            "max_depth": self.max_depth,
            "receipt_ids": list(self.receipt_ids),
            "raw_evidence_ids": list(self.raw_evidence_ids),
            "diagnostics": [
                {"code": item.code, "path": item.path, "message": item.message}
                for item in self.diagnostics
            ],
        }


def _mapping(value: object, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ReportValidationError(f"{field} must be an object")
    return value


def _sequence(value: object, field: str) -> Sequence[Any]:
    if not isinstance(value, list | tuple):
        raise ReportValidationError(f"{field} must be an array")
    return value


def _reject_universal_scores(value: object, path: str = "report") -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if str(key).lower() in _PROHIBITED_SCORE_FIELDS:
                raise ReportValidationError(
                    f"universal scoring field {path}.{key} is prohibited"
                )
            _reject_universal_scores(item, f"{path}.{key}")
    elif isinstance(value, list | tuple):
        for index, item in enumerate(value):
            _reject_universal_scores(item, f"{path}[{index}]")


def _validate_denominators(report: Mapping[str, Any]) -> None:
    completeness = _mapping(
        report.get("evidence_completeness"), "evidence_completeness"
    )
    required = completeness.get("required")
    present = completeness.get("present")
    missing = completeness.get("missing")
    if not all(
        isinstance(item, int) and not isinstance(item, bool)
        for item in (required, present, missing)
    ):
        raise ReportValidationError("evidence completeness counts must be integers")
    assert isinstance(required, int)
    assert isinstance(present, int)
    assert isinstance(missing, int)
    if required != present + missing:
        raise ReportValidationError(
            "evidence completeness requires required = present plus missing"
        )

    scope = _mapping(report.get("scope"), "scope")
    expected_arms = scope.get("expected_arms")
    matched = _mapping(report.get("matched_population"), "matched_population")
    if isinstance(expected_arms, int) and matched.get("expected") != expected_arms:
        raise ReportValidationError(
            "matched population expected count must equal scope expected arms"
        )
    gates = _mapping(report.get("hard_gates"), "hard_gates")
    eligible = gates.get("eligible", 0)
    ineligible = gates.get("ineligible", 0)
    expected = gates.get("expected")
    if (
        isinstance(eligible, int)
        and isinstance(ineligible, int)
        and isinstance(expected, int)
        and expected != eligible + ineligible
    ):
        raise ReportValidationError(
            "hard-gate expected count must equal eligible plus ineligible"
        )
    for index, distribution in enumerate(
        _sequence(report.get("distributions"), "distributions")
    ):
        item = _mapping(distribution, f"distributions[{index}]")
        expected_count = item.get("expected_count")
        observed_count = item.get("observed_count")
        values = item.get("values")
        if isinstance(expected_count, int) and isinstance(observed_count, int):
            if observed_count > expected_count:
                raise ReportValidationError(
                    f"distributions[{index}] observed count exceeds expected count"
                )
            if isinstance(values, list) and len(values) != observed_count:
                raise ReportValidationError(
                    f"distributions[{index}] values must match observed count"
                )


def _report_receipt_ids(value: object) -> set[str]:
    receipt_ids: set[str] = set()
    if isinstance(value, Mapping):
        for key, item in value.items():
            if key == "receipt_ids" and isinstance(item, list):
                receipt_ids.update(entry for entry in item if isinstance(entry, str))
            else:
                receipt_ids.update(_report_receipt_ids(item))
    elif isinstance(value, list | tuple):
        for item in value:
            receipt_ids.update(_report_receipt_ids(item))
    return receipt_ids


def _record_references(record: Mapping[str, Any]) -> tuple[str, ...]:
    references: set[str] = set()
    for field, value in record.items():
        if field not in _REFERENCE_FIELDS:
            continue
        if isinstance(value, str):
            references.add(value)
        elif isinstance(value, list | tuple):
            references.update(item for item in value if isinstance(item, str))
        elif isinstance(value, Mapping):
            references.update(item for item in value.values() if isinstance(item, str))
    inputs = record.get("inputs")
    if isinstance(inputs, list | tuple):
        for item in inputs:
            if isinstance(item, Mapping) and isinstance(item.get("source_id"), str):
                references.add(item["source_id"])
    return tuple(sorted(references))


def _index_records(
    records: Iterable[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]],
    claim_id: str,
) -> dict[str, Mapping[str, Any]]:
    if isinstance(records, Mapping):
        source: Iterable[Mapping[str, Any]] = (
            (records,) if "record_kind" in records else records.values()
        )
    else:
        source = records
    index: dict[str, Mapping[str, Any]] = {}
    for record in source:
        if not isinstance(record, Mapping):
            raise ReportValidationError(
                f"claim {claim_id}: drill-down record must be an object"
            )
        identity = record.get("id")
        if not isinstance(identity, str):
            raise ReportValidationError(
                f"claim {claim_id}: drill-down record has no immutable identity"
            )
        if identity in index:
            raise ReportValidationError(
                f"claim {claim_id}: ambiguous identity {identity} appears more than once"
            )
        index[identity] = record
    return index


def _walk_claim(
    *,
    claim_id: str,
    source_ids: Sequence[Any],
    index: Mapping[str, Mapping[str, Any]],
    study_id: str,
) -> tuple[int, set[str], set[str]]:
    receipt_ids: set[str] = set()
    raw_ids: set[str] = set()
    max_depth = 0

    def visit(identity: str, depth: int, path: tuple[str, ...]) -> None:
        nonlocal max_depth
        if identity in path:
            cycle = " -> ".join((*path, identity))
            raise ReportValidationError(
                f"claim {claim_id}: circular drill-down reference {cycle}"
            )
        if depth > 6:
            raise ReportValidationError(
                f"claim {claim_id}: drill-down exceeds six conceptual levels at {identity}"
            )
        record = index.get(identity)
        if record is None:
            raise ReportValidationError(
                f"claim {claim_id}: broken source reference {identity}"
            )
        record_study = record.get("study_id")
        if isinstance(record_study, str) and record_study != study_id:
            raise ReportValidationError(
                f"claim {claim_id}: cross-study source {identity} belongs to {record_study}"
            )
        max_depth = max(max_depth, depth)
        kind = record.get("record_kind")
        if kind == "metric-receipt":
            receipt_ids.add(identity)
        if kind in _TERMINAL_RAW_KINDS:
            raw_ids.add(identity)
        for reference in _record_references(record):
            visit(reference, depth + 1, (*path, identity))

    for source_id in source_ids:
        if not isinstance(source_id, str):
            raise ReportValidationError(
                f"claim {claim_id}: source identity must be a string"
            )
        visit(source_id, 1, ())
    if not receipt_ids:
        raise ReportValidationError(
            f"claim {claim_id}: drill-down reaches no metric receipt"
        )
    if not raw_ids:
        raise ReportValidationError(
            f"claim {claim_id}: drill-down reaches no raw event or evidence artifact"
        )
    return max_depth, receipt_ids, raw_ids


def validate_report(
    report: Mapping[str, Any],
    records: Iterable[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]],
    *,
    schema_root: Path | None = None,
) -> ReportValidationResult:
    """Validate report semantics and complete claim-to-raw-evidence reachability."""

    if schema_root is not None:
        validate_schema_instance(schema_root, "aggregate-report.schema.json", report)
    _reject_universal_scores(report)
    _validate_denominators(report)
    study_id = report.get("study_id")
    if not isinstance(study_id, str):
        raise ReportValidationError("report study_id must be an immutable identity")
    drill_down = _sequence(report.get("drill_down"), "drill_down")
    first_claim = "<unidentified-claim>"
    if drill_down and isinstance(drill_down[0], Mapping):
        first_claim = str(drill_down[0].get("claim_id", first_claim))
    index = _index_records(records, first_claim)
    all_receipts: set[str] = set()
    all_raw: set[str] = set()
    max_depth = 0
    seen_claims: set[str] = set()
    for position, entry in enumerate(drill_down):
        item = _mapping(entry, f"drill_down[{position}]")
        claim_id = item.get("claim_id")
        if not isinstance(claim_id, str):
            raise ReportValidationError(
                f"drill_down[{position}] claim_id must be an immutable identity"
            )
        if claim_id in seen_claims:
            raise ReportValidationError(f"ambiguous claim identity {claim_id}")
        seen_claims.add(claim_id)
        depth, receipts, raw = _walk_claim(
            claim_id=claim_id,
            source_ids=_sequence(
                item.get("source_ids"), f"claim {claim_id} source_ids"
            ),
            index=index,
            study_id=study_id,
        )
        max_depth = max(max_depth, depth)
        all_receipts.update(receipts)
        all_raw.update(raw)
    declared_receipts = _report_receipt_ids(report)
    unlinked = declared_receipts - all_receipts
    if unlinked:
        raise ReportValidationError(
            "report receipt lineage is missing from drill-down: "
            + ", ".join(sorted(unlinked))
        )
    if not verify_identity(report, expected_kind="aggregate-report"):
        raise ReportValidationError(
            "aggregate report identity does not match canonical JSON"
        )
    return ReportValidationResult(
        claim_count=len(drill_down),
        max_depth=max_depth,
        receipt_ids=tuple(sorted(all_receipts)),
        raw_evidence_ids=tuple(sorted(all_raw)),
    )


def _receipt_suffix(items: Mapping[str, Any]) -> str:
    values = items.get("receipt_ids", [])
    return ", receipts=" + str(len(values)) if isinstance(values, list) else ""


def render_report_text(
    report: Mapping[str, Any],
    records: Iterable[Mapping[str, Any]]
    | Mapping[str, Mapping[str, Any]]
    | None = None,
    *,
    schema_root: Path | None = None,
) -> str:
    """Render a deterministic default view with at most 12 sections and 200 lines."""

    result = (
        validate_report(report, records, schema_root=schema_root)
        if records is not None
        else ReportValidationResult(
            claim_count=len(report.get("drill_down", [])),
            max_depth=0,
            receipt_ids=tuple(sorted(_report_receipt_ids(report))),
            raw_evidence_ids=(),
        )
    )
    scope = _mapping(report["scope"], "scope")
    completeness = _mapping(report["evidence_completeness"], "evidence_completeness")
    gates = _mapping(report["hard_gates"], "hard_gates")
    matched = _mapping(report["matched_population"], "matched_population")
    lines = [
        "FactoryFlowBench observability report",
        "Canonical JSON is authoritative.",
        f"Report: {report['id']}",
        "",
        "## Scope and profile",
        f"study={report['study_id']}",
        f"profile={report['profile']['level']}@{report['profile']['version']}",
        f"expected_replicates={scope['expected_replicates']}, expected_arms={scope['expected_arms']}",
        "",
        "## Evidence completeness",
        f"required={completeness['required']}, present={completeness['present']}, missing={completeness['missing']}",
        "",
        "## Hard gates",
        f"eligible={gates.get('eligible', 0)}, ineligible={gates.get('ineligible', 0)}{_receipt_suffix(gates)}",
        "",
        "## Matched coverage",
        f"expected={matched.get('expected', 0)}, observed={matched.get('observed', 0)}{_receipt_suffix(matched)}",
        "",
        "## Stage survival",
    ]
    for stage in report["stage_survival"]:
        lines.append(
            f"stage={stage['stage_order']}, entered={stage['entered']}, survived={stage['survived']}{_receipt_suffix(stage)}"
        )
    lines.extend(["", "## Distributions"])
    for distribution in report["distributions"]:
        values = ",".join(distribution["values"])
        lines.append(
            f"metric={distribution['metric_id']}, population={distribution['population']}, "
            f"observed={distribution['observed_count']}/{distribution['expected_count']}, "
            f"units={distribution['units']}, values=[{values}]{_receipt_suffix(distribution)}"
        )
    lines.extend(["", "## Uncertainty"])
    for uncertainty in report["uncertainty"]:
        interval = ",".join(uncertainty["interval"])
        lines.append(
            f"metric={uncertainty['metric_id']}, method={uncertainty['method']}, "
            f"n={uncertainty['effective_sample_size']}, interval=[{interval}]{_receipt_suffix(uncertainty)}"
        )
    lines.extend(["", "## Missingness"])
    missingness = report["missingness"]
    missing_counts = [
        f"{key}={missingness[key]}"
        for key in sorted(missingness)
        if key != "receipt_ids"
    ]
    lines.append(", ".join(missing_counts) + _receipt_suffix(missingness))
    lines.extend(["", "## Reviewer agreement"])
    for agreement in report["reviewer_agreement"]:
        lines.append(
            f"rubric={agreement['rubric_id']}, reviewers={agreement['effective_reviewer_count']}, "
            f"agreement={agreement['agreement']}{_receipt_suffix(agreement)}"
        )
    lines.extend(["", "## Pareto views"])
    for view in report["pareto_views"]:
        axes = ",".join(view["axis_ids"])
        lines.append(
            f"population={view['population']}, axes=[{axes}], dominance_relations={len(view['dominance'])}{_receipt_suffix(view)}"
        )
    compatibility = report["compatibility"]
    lines.extend(
        [
            "",
            "## Compatibility",
            f"disposition={compatibility['disposition']}",
        ]
    )
    lines.extend(f"warning={warning}" for warning in compatibility["warnings"])
    lines.extend(
        [
            "",
            "## Drill-down",
            f"claims={result.claim_count}, receipts={len(result.receipt_ids)}, raw_evidence={len(result.raw_evidence_ids)}, max_depth={result.max_depth}",
        ]
    )
    for entry in sorted(report["drill_down"], key=lambda item: item["claim_id"]):
        lines.append(
            f"claim={entry['claim_id']} -> {','.join(sorted(entry['source_ids']))}"
        )
    text = "\n".join(lines) + "\n"
    if sum(line.startswith("## ") for line in lines) > 12:
        raise ReportValidationError("default text view exceeds 12 top-level sections")
    if sum(bool(line.strip()) for line in lines) > 200:
        raise ReportValidationError("default text view exceeds 200 nonblank lines")
    return text


def render_aggregate_report(
    report: Mapping[str, Any],
    evidence: Iterable[Mapping[str, Any]]
    | Mapping[str, Mapping[str, Any]]
    | None = None,
    *,
    records: Iterable[Mapping[str, Any]]
    | Mapping[str, Mapping[str, Any]]
    | None = None,
    schema_root: Path | None = None,
) -> str:
    """Render the bounded default view without replacing canonical JSON authority."""

    if evidence is not None and records is not None:
        raise ReportValidationError("provide either evidence or records, not both")
    supplied = evidence if evidence is not None else records
    return render_report_text(report, supplied, schema_root=schema_root)


def _sanitized_report_message(error: ReportValidationError) -> str:
    message = str(error)
    if "broken source" in message:
        return "claim source does not resolve in trusted local evidence"
    if "cross-study" in message:
        return "claim source belongs to a different study"
    if "circular" in message:
        return "claim drill-down is circular"
    if "six conceptual levels" in message:
        return "claim drill-down exceeds six conceptual levels"
    if "ambiguous identity" in message:
        return "claim source identity is ambiguous"
    return message


def validate_aggregate_report(
    report: Mapping[str, Any],
    *,
    evidence: Iterable[Mapping[str, Any]]
    | Mapping[str, Mapping[str, Any]]
    | None = None,
    records: Iterable[Mapping[str, Any]]
    | Mapping[str, Mapping[str, Any]]
    | None = None,
    schema_root: Path | None = None,
) -> ReportValidationResult:
    """Return stable named diagnostics instead of raising for repository validation."""

    if evidence is not None and records is not None:
        return ReportValidationResult(
            diagnostics=(
                Diagnostic(
                    "CHECK-REPORT-CONTRACT",
                    "report",
                    "provide either evidence or records, not both",
                ),
            )
        )
    supplied = evidence if evidence is not None else records
    if supplied is None:
        supplied = ()
    path = str(report.get("id", "<unidentified-aggregate-report>"))
    try:
        if schema_root is not None:
            validate_schema_instance(
                schema_root, "aggregate-report.schema.json", dict(report)
            )
    except SchemaContractError as exc:
        return ReportValidationResult(
            0,
            0,
            (),
            (),
            (Diagnostic("CHECK-REPORT-CONTRACT", path, str(exc)),),
        )
    try:
        return validate_report(report, supplied, schema_root=schema_root)
    except ReportValidationError as exc:
        contract_markers = (
            "identity",
            "universal scoring",
            "evidence completeness",
            "matched population",
            "hard-gate",
            "distributions[",
        )
        code = (
            "CHECK-REPORT-CONTRACT"
            if any(marker in str(exc) for marker in contract_markers)
            else "CHECK-REPORT-DRILLDOWN"
        )
        return ReportValidationResult(
            0,
            0,
            (),
            (),
            (Diagnostic(code, path, _sanitized_report_message(exc)),),
        )


def canonical_report_json(report: Mapping[str, Any]) -> bytes:
    """Return stable UTF-8 JSON bytes for the authoritative report view."""

    import json

    return (
        json.dumps(
            report,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


validate_report_contract = validate_aggregate_report
validate_drill_down = validate_aggregate_report


__all__ = (
    "ReportValidationError",
    "ReportValidationResult",
    "canonical_report_json",
    "render_aggregate_report",
    "render_report_text",
    "validate_aggregate_report",
    "validate_drill_down",
    "validate_report",
    "validate_report_contract",
)
