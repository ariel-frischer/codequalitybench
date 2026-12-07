"""Fail-closed attachment of deterministic Core reports to retained pilot outcomes."""

from __future__ import annotations

import hashlib
import html
import json
import os
import shutil
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codequalitybench.identity import artifact_content_digest
from codequalitybench.pilot.evidence import scan_for_secrets
from codequalitybench.quality import CoreAnalysisArtifacts, analyze_retained_outcome
from codequalitybench.quality.models import QualityAttachment
from codequalitybench.quality.reporting import extract_html_semantics
from codequalitybench.validation.schema_contracts import validate_schema_instance

_POLICY_ID = "private-pilot-v1"
_ALLOWED_TASKS = frozenset(
    {"simple-001-diagnostic-bag", "simple-002-canonical-header-map"}
)
_ALLOWED_MODEL = "gpt-5.6-luna"
_ALLOWED_EFFORT = "max"
_ALLOWED_REPLICATE = "replicate-0003"


class CorePostprocessError(RuntimeError):
    """Raised before attachment when retained evidence or authority is invalid."""


@dataclass(frozen=True, slots=True)
class CoreAttachmentResult:
    artifacts: CoreAnalysisArtifacts
    attachment: QualityAttachment
    receipt_path: Path
    json_path: Path
    html_path: Path
    attachment_path: Path

    @property
    def references(self) -> tuple[Path, ...]:
        return tuple(
            sorted(
                (
                    self.attachment_path,
                    self.html_path,
                    self.json_path,
                    self.receipt_path,
                )
            )
        )


@dataclass(frozen=True, slots=True)
class TerminalCoreAttachmentResult:
    attachment_identity: str
    receipt_path: Path
    json_path: Path
    html_path: Path
    attachment_path: Path

    @property
    def references(self) -> tuple[Path, ...]:
        return tuple(
            sorted(
                (
                    self.attachment_path,
                    self.html_path,
                    self.json_path,
                    self.receipt_path,
                )
            )
        )


def _canonical_document_bytes(document: dict[str, Any]) -> bytes:
    return json.dumps(
        document,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _read_object(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        raise CorePostprocessError(
            f"{label} must be one valid local JSON object"
        ) from exc
    if not isinstance(value, dict):
        raise CorePostprocessError(f"{label} must be one valid local JSON object")
    return value


def _require_active_policy(repository: Path) -> None:
    # The ten-cell study policy is the verbatim historical compatibility record.
    safety_path = repository / "docs/safety-history.md"
    if safety_path.is_symlink() or not safety_path.is_file():
        raise CorePostprocessError(
            "docs/safety-history.md must be one repository-local regular file"
        )
    text = safety_path.read_text(encoding="utf-8")
    required = (
        "**Policy identity:** `private-pilot-v1`",
        "**Active authorization version:** `ten-cell-replicate-0004`",
        "**Status:** current, sole active policy scope",
        "The two simple-task Luna max `replicate-0003` outcomes are historical evidence only.",
        "They are `historical_non_executable`",
        "no retry, replacement",
        "fallback selection",
    )
    if any(marker not in text for marker in required):
        raise CorePostprocessError(
            "docs/safety-history.md does not match the exact active policy"
        )
    retained_path = (
        repository / "specs/012-promote-medium-study/evidence/retained-results.yaml"
    )
    if retained_path.is_symlink() or not retained_path.is_file():
        raise CorePostprocessError("retained Luna reference evidence is missing")
    retained_text = retained_path.read_text(encoding="utf-8")
    if any(
        marker not in retained_text
        for marker in (
            "simple-001-diagnostic-bag",
            "simple-002-canonical-header-map",
            "replicate-0003",
            "historical_non_executable",
            "prospective_attempts_consumed: 0",
        )
    ):
        raise CorePostprocessError("retained Luna reference evidence is incomplete")


def _require_authorized_binding(
    *,
    repository: Path,
    retained_root: Path,
    input_root: Path,
    outcome_id: str,
    policy_id: str,
    task_id: str,
    model: str,
    reasoning_effort: str,
    replicate_id: str,
    attempt: int,
    retention_status: str,
) -> tuple[Path, Path, dict[str, Any]]:
    _require_active_policy(repository)
    if (
        policy_id != _POLICY_ID
        or task_id not in _ALLOWED_TASKS
        or model != _ALLOWED_MODEL
        or reasoning_effort != _ALLOWED_EFFORT
        or replicate_id != _ALLOWED_REPLICATE
        or attempt != 1
    ):
        raise CorePostprocessError(
            "Core postprocessing binding is not exactly authorized"
        )
    if retention_status != "retained":
        raise CorePostprocessError(
            "Core postprocessing requires an already retained outcome"
        )
    if input_root.is_symlink():
        raise CorePostprocessError("Core input root must not be a symlink")
    try:
        retained = retained_root.resolve(strict=True)
        source = input_root.resolve(strict=True)
    except OSError as exc:
        raise CorePostprocessError(
            "retained and input roots must already exist"
        ) from exc
    if not source.is_relative_to(retained):
        raise CorePostprocessError("Core input root must be inside the retained root")
    manifest_path = source / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise CorePostprocessError("Core manifest must be one retained regular file")
    manifest = _read_object(manifest_path, "Core manifest")
    outcome = manifest.get("outcome")
    if not isinstance(outcome, dict):
        raise CorePostprocessError("Core manifest outcome binding is missing")
    if outcome.get("id") != outcome_id or outcome.get("retention_status") != "retained":
        raise CorePostprocessError(
            "Core manifest outcome identity or retention is mismatched"
        )
    return retained, source, manifest


def _write_exact(path: Path, content: bytes) -> None:
    path.write_bytes(content)
    with path.open("rb") as stream:
        os.fsync(stream.fileno())


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _scan_staged_outputs(paths: Iterable[Path]) -> tuple[str, ...]:
    return scan_for_secrets(tuple(paths)).findings


def _replace(source: Path, destination: Path) -> None:
    os.replace(source, destination)


def attach_core_quality(
    *,
    repository: Path,
    retained_root: Path,
    input_root: Path,
    outcome_id: str,
    policy_id: str,
    task_id: str,
    model: str,
    reasoning_effort: str,
    replicate_id: str,
    attempt: int,
    retention_status: str,
) -> CoreAttachmentResult:
    """Analyze exact retained evidence and attach validated reports without authority changes."""

    repository = repository.resolve(strict=True)
    retained, source, _ = _require_authorized_binding(
        repository=repository,
        retained_root=retained_root,
        input_root=input_root,
        outcome_id=outcome_id,
        policy_id=policy_id,
        task_id=task_id,
        model=model,
        reasoning_effort=reasoning_effort,
        replicate_id=replicate_id,
        attempt=attempt,
        retention_status=retention_status,
    )
    artifacts = analyze_retained_outcome(source)
    if (
        artifacts.receipt.outcome_id != outcome_id
        or artifacts.report.outcome_id != outcome_id
    ):
        raise CorePostprocessError(
            "analyzer output is not bound to the retained outcome"
        )
    if artifacts.report.gate_snapshot != artifacts.receipt.gate_snapshot:
        raise CorePostprocessError("analyzer output changed the retained gate snapshot")

    receipt_document = json.loads(artifacts.receipt_bytes)
    report_document = json.loads(artifacts.json_bytes)
    if extract_html_semantics(artifacts.html_bytes) != report_document:
        raise CorePostprocessError("Core JSON and HTML semantics differ")
    schema_root = repository / "schemas"
    validate_schema_instance(
        schema_root, "core-quality-receipt.schema.json", receipt_document
    )
    validate_schema_instance(
        schema_root, "core-quality-report.schema.json", report_document
    )

    attachment = QualityAttachment.create(
        outcome_id=outcome_id,
        receipt_id=artifacts.receipt.id,
        json_digest=artifact_content_digest(artifacts.json_bytes),
        html_digest=artifact_content_digest(artifacts.html_bytes),
    )
    attachment_document = attachment.to_dict()
    validate_schema_instance(
        schema_root, "core-quality-attachment.schema.json", attachment_document
    )
    attachment_bytes = _canonical_document_bytes(attachment_document)

    output_root = retained / "core-quality"
    output_root.mkdir(mode=0o700, exist_ok=True)
    if (
        output_root.resolve().parent != retained
        or output_root.stat().st_dev != retained.stat().st_dev
    ):
        raise CorePostprocessError("Core output must remain on the retained filesystem")
    stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=output_root))
    receipt_name = f"{artifacts.receipt.id}.json"
    json_name = f"{attachment.json_digest}.json"
    html_name = f"{attachment.html_digest}.html"
    try:
        staged_receipt = stage / receipt_name
        staged_json = stage / json_name
        staged_html = stage / html_name
        staged_attachment = stage / "attachment.json"
        _write_exact(staged_receipt, artifacts.receipt_bytes)
        _write_exact(staged_json, artifacts.json_bytes)
        _write_exact(staged_html, artifacts.html_bytes)
        _write_exact(staged_attachment, attachment_bytes)
        findings = _scan_staged_outputs(
            (staged_receipt, staged_json, staged_html, staged_attachment)
        )
        if findings:
            raise CorePostprocessError("Core staged output secret scan failed")
        _fsync_directory(stage)
        for staged in (staged_receipt, staged_json, staged_html):
            destination = output_root / staged.name
            if destination.exists() and destination.read_bytes() != staged.read_bytes():
                raise CorePostprocessError("content-addressed Core artifact collision")
            os.replace(staged, destination)
        try:
            _replace(staged_attachment, output_root / "attachment.json")
            _fsync_directory(output_root)
        except OSError as exc:
            raise CorePostprocessError("atomic attachment failed") from exc
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    return CoreAttachmentResult(
        artifacts=artifacts,
        attachment=attachment,
        receipt_path=output_root / receipt_name,
        json_path=output_root / json_name,
        html_path=output_root / html_name,
        attachment_path=output_root / "attachment.json",
    )


def _sha256_bytes(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def attach_terminal_core_quality(
    *, retained_root: Path
) -> TerminalCoreAttachmentResult:
    """Attach deterministic multidimensional diagnostics to a terminal package.

    This postprocessor reads retained bytes only. It cannot change gates, eligibility,
    execution state, authorization, attempts, retries, or replacement policy.
    """

    try:
        retained = retained_root.resolve(strict=True)
    except OSError as exc:
        raise CorePostprocessError("terminal retained root must already exist") from exc
    if retained_root.is_symlink() or not retained.is_dir():
        raise CorePostprocessError(
            "terminal retained root must be one regular directory"
        )
    manifest_path = retained / "manifest.json"
    manifest = _read_object(manifest_path, "terminal evidence manifest")
    if manifest.get("record_kind") != "terminal-evidence-package":
        raise CorePostprocessError("terminal evidence manifest has the wrong kind")
    secret_scan = manifest.get("secret_scan")
    if not isinstance(secret_scan, dict) or secret_scan.get("status") != "passed":
        raise CorePostprocessError(
            "terminal evidence must pass secret scan before Core"
        )
    artifacts = manifest.get("artifacts")
    gates = manifest.get("gate_results")
    if not isinstance(artifacts, dict) or not isinstance(gates, dict):
        raise CorePostprocessError("terminal evidence is missing artifacts or gates")

    dimensions = [
        {
            "name": name,
            "evidence_status": declaration.get("status", "missing"),
            "source_identity": declaration.get("artifact_identity"),
            "limitations": (
                []
                if declaration.get("status") == "observed"
                else [str(declaration.get("reason", "evidence unavailable"))]
            ),
        }
        for name, declaration in sorted(artifacts.items())
        if isinstance(declaration, dict)
    ]
    document = {
        "schema_version": "1.0.0",
        "record_kind": "terminal-core-quality-report",
        "package_identity": manifest.get("package_identity"),
        "cell_identity": manifest.get("cell_identity"),
        "terminal_state": manifest.get("terminal_state"),
        "gate_snapshot": gates,
        "scoring_eligible": manifest.get("scoring_eligible") is True,
        "dimensions": dimensions,
        "missingness": [
            item for dimension in dimensions for item in dimension["limitations"]
        ],
        "judge": "not-run",
        "authorization_effect": "none",
        "retry_effect": "none",
        "replacement_effect": "none",
    }
    json_bytes = _canonical_document_bytes(document)
    json_digest = _sha256_bytes(json_bytes)
    semantic_json = json.dumps(document, indent=2, sort_keys=True)
    html_bytes = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>Terminal Core quality evidence</title></head><body><main>"
        "<h1>Terminal Core quality evidence</h1>"
        "<p>Correctness and safety are hard gates. No LLM judge was used.</p>"
        f'<pre id="core-model">{html.escape(semantic_json)}</pre>'
        "</main></body></html>"
    ).encode()
    html_digest = _sha256_bytes(html_bytes)
    receipt = {
        "schema_version": "1.0.0",
        "record_kind": "terminal-core-quality-receipt",
        "package_identity": manifest.get("package_identity"),
        "cell_identity": manifest.get("cell_identity"),
        "gate_snapshot": gates,
        "scoring_eligible": manifest.get("scoring_eligible") is True,
        "json_digest": json_digest,
        "html_digest": html_digest,
        "authorization_effect": "none",
    }
    receipt_bytes = _canonical_document_bytes(receipt)
    receipt_digest = _sha256_bytes(receipt_bytes)
    attachment_without_identity = {
        "schema_version": "1.0.0",
        "record_kind": "terminal-core-quality-attachment",
        "package_identity": manifest.get("package_identity"),
        "receipt_digest": receipt_digest,
        "json_digest": json_digest,
        "html_digest": html_digest,
        "status": "attached",
    }
    attachment_identity = (
        "ffb:terminal-core-quality-attachment:sha256:"
        + hashlib.sha256(
            _canonical_document_bytes(attachment_without_identity)
        ).hexdigest()
    )
    attachment = {
        **attachment_without_identity,
        "identity": attachment_identity,
    }
    attachment_bytes = _canonical_document_bytes(attachment)

    output_root = retained / "core-quality"
    output_root.mkdir(mode=0o700, exist_ok=True)
    receipt_path = output_root / f"{receipt_digest}.json"
    json_path = output_root / f"{json_digest}.json"
    html_path = output_root / f"{html_digest}.html"
    attachment_path = output_root / "attachment.json"
    expected = {
        receipt_path: receipt_bytes,
        json_path: json_bytes,
        html_path: html_bytes,
        attachment_path: attachment_bytes,
    }
    if attachment_path.exists():
        if any(
            not path.is_file() or path.read_bytes() != content
            for path, content in expected.items()
        ):
            raise CorePostprocessError("terminal Core attachment collision")
        return TerminalCoreAttachmentResult(
            attachment_identity, receipt_path, json_path, html_path, attachment_path
        )

    stage = Path(tempfile.mkdtemp(prefix=".terminal-core-stage-", dir=output_root))
    try:
        staged: dict[Path, Path] = {}
        for destination, content in expected.items():
            candidate = stage / destination.name
            _write_exact(candidate, content)
            staged[destination] = candidate
        if _scan_staged_outputs(staged.values()):
            raise CorePostprocessError("terminal Core staged output secret scan failed")
        _fsync_directory(stage)
        for destination in (receipt_path, json_path, html_path):
            os.replace(staged[destination], destination)
        _replace(staged[attachment_path], attachment_path)
        _fsync_directory(output_root)
    except OSError as exc:
        raise CorePostprocessError("atomic terminal Core attachment failed") from exc
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return TerminalCoreAttachmentResult(
        attachment_identity, receipt_path, json_path, html_path, attachment_path
    )


__all__ = [
    "CoreAttachmentResult",
    "CorePostprocessError",
    "TerminalCoreAttachmentResult",
    "attach_core_quality",
    "attach_terminal_core_quality",
]
