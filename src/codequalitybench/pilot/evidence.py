from __future__ import annotations

import hashlib
import html
import json
import os
import re
import shutil
import tempfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from codequalitybench.pilot.credit_evidence import DebitReconciliation


@dataclass(frozen=True)
class Usage:
    input: int
    cache_read: int
    cache_write: int
    output: int
    reasoning: int = 0


@dataclass(frozen=True)
class PriceTable:
    effective_date: str
    currency: str
    input_per_million: float
    cached_input_per_million: float
    cache_write_per_million: float
    output_per_million: float


@dataclass(frozen=True)
class CostEvidence:
    actual_oauth_billing: str
    api_equivalent_usd: float
    reasoning_tokens: int | None
    reasoning_status: str
    price_table: dict[str, Any]


@dataclass(frozen=True)
class SecretScanResult:
    ok: bool
    findings: tuple[str, ...]


def bind_provider_credit_evidence(
    reconciliation: DebitReconciliation,
    *,
    model_equivalent_api_cost: str | float,
) -> dict[str, Any]:
    """Build a secret-free evidence view without conflating accounting dimensions."""

    if not isinstance(reconciliation, DebitReconciliation):
        raise TypeError("reconciliation must be one DebitReconciliation")
    return {
        "account_fingerprint": reconciliation.account_fingerprint,
        "accounting_completeness": reconciliation.status,
        "actual_provider_debit": reconciliation.actual_debit,
        "canonical_unit": reconciliation.canonical_unit,
        "code": reconciliation.code,
        "discrepancy": (
            reconciliation.message if reconciliation.status == "discrepancy" else None
        ),
        "evidence_id": reconciliation.evidence_id,
        "ledger_id": reconciliation.ledger_id,
        "maximum_reserved_debit": reconciliation.maximum_reserved_debit,
        "missing_reason": (
            reconciliation.message if reconciliation.status == "missing" else None
        ),
        "model_equivalent_api_cost": model_equivalent_api_cost,
        "observed_at": reconciliation.observed_at,
        "receipt_id": reconciliation.receipt_id,
        "reconciliation_id": reconciliation.reconciliation_id,
        "request_id": reconciliation.request_id,
        "reservation_id": reconciliation.reservation_id,
        "source_evidence_id": reconciliation.source_evidence_id,
    }


def api_equivalent_cost(usage: Usage, prices: PriceTable) -> CostEvidence:
    amount = (
        usage.input * prices.input_per_million
        + usage.cache_read * prices.cached_input_per_million
        + usage.cache_write * prices.cache_write_per_million
        + usage.output * prices.output_per_million
    ) / 1_000_000
    return CostEvidence(
        actual_oauth_billing="unknown",
        api_equivalent_usd=amount,
        reasoning_tokens=usage.reasoning,
        reasoning_status="reported-by-pi-ai-0.84.3-as-subset-of-output",
        price_table=asdict(prices),
    )


_CREDENTIAL_PATTERNS = (
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?i)(access|refresh|id)[_-]?token\s*[=:]\s*[^\s,}\"]{8,}"),
    re.compile(r"(?i)OPENAI_API_KEY\s*[=:]\s*[^\s,}\"]{8,}"),
)


def scan_for_secrets(
    paths: Iterable[Path], *, forbidden_values: Iterable[str] = ()
) -> SecretScanResult:
    findings: list[str] = []
    forbidden = tuple(value for value in forbidden_values if value)
    for path in paths:
        if not path.is_file():
            continue
        text = path.read_text(errors="replace")
        if any(value in text for value in forbidden):
            findings.append(f"{path}:forbidden-value")
        for pattern in _CREDENTIAL_PATTERNS:
            if pattern.search(text):
                findings.append(f"{path}:credential-pattern")
    return SecretScanResult(ok=not findings, findings=tuple(sorted(set(findings))))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_integrity_manifest(root: Path) -> dict[str, Any]:
    files = {
        path.relative_to(root).as_posix(): "sha256:" + _sha256(path)
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.name not in {"checksums.json", "checksums.sha256"}
    }
    encoded = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return {
        "algorithm": "sha256",
        "files": files,
        "root_sha256": "sha256:" + hashlib.sha256(encoded).hexdigest(),
    }


def render_reports(bundle: dict[str, Any], output_prefix: Path) -> tuple[Path, Path]:
    output_prefix.parent.mkdir(parents=True, exist_ok=True)
    html_path = output_prefix.with_suffix(".html")
    text_path = output_prefix.with_suffix(".txt")
    risk = bundle["risk"]
    title = f"CodeQualityBench pilot {bundle['run_id']}"
    sections = [
        ("Status", str(bundle["status"])),
        ("Correctness gate", str(bundle["correctness_gate"])),
        ("Safety gate", str(bundle["safety_gate"])),
        ("Usage", json.dumps(bundle["usage"], sort_keys=True)),
        ("Cost", json.dumps(bundle["cost"], sort_keys=True)),
        ("Blast radius", risk["blast_radius"]),
        ("Mitigations", risk["mitigations"]),
        ("Required review action", risk["required_review_action"]),
    ]
    text_lines = [
        title,
        "=" * len(title),
        "",
        f"{risk['level']} Risk",
        risk["rationale"],
        "",
    ]
    for heading, value in sections:
        text_lines.extend([heading, "-" * len(heading), str(value), ""])
    text_path.write_text("\n".join(text_lines))

    html_sections = "".join(
        f"<h2>{html.escape(heading)}</h2><pre>{html.escape(str(value))}</pre>"
        for heading, value in sections
    )
    html_path.write_text(
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{html.escape(title)}</title></head><body>"
        f"<h1>{html.escape(title)}</h1><section><h2>{html.escape(str(risk['level']))} Risk</h2>"
        f"<p>{html.escape(str(risk['rationale']))}</p></section>{html_sections}</body></html>"
    )
    return html_path, text_path


SECRET_PATTERNS = _CREDENTIAL_PATTERNS


def secret_scan(root: Path, *, canaries: Iterable[str] = ()) -> tuple[str, ...]:
    paths = [candidate for candidate in root.rglob("*") if candidate.is_file()]
    return scan_for_secrets(paths, forbidden_values=canaries).findings


@dataclass(frozen=True)
class EvidenceBundle:
    root: Path

    required_files = (
        "manifest.json",
        "readiness.json",
        "attempts.jsonl",
        "mini-swe-agent.trajectory.json",
        "trajectory.atif.json",
        "events.jsonl",
        "controller.stdout.log",
        "controller.stderr.log",
        "broker.audit.jsonl",
        "patch.diff",
        "verifier.json",
        "usage.json",
        "cost.json",
        "report.json",
        "report.txt",
        "report.html",
    )

    def finalize(self, *, canaries: Iterable[str] = ()) -> str:
        for relative in self.required_files:
            if not (self.root / relative).is_file():
                raise FileNotFoundError(relative)
        findings = secret_scan(self.root, canaries=canaries)
        (self.root / "secret-scan.json").write_text(
            json.dumps(
                {"ok": not findings, "findings": list(findings)},
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        if findings:
            raise RuntimeError(f"secret scan failed: {', '.join(findings)}")
        integrity = build_integrity_manifest(self.root)
        payload = json.dumps(integrity, indent=2, sort_keys=True) + "\n"
        (self.root / "checksums.json").write_text(payload)
        return str(integrity["root_sha256"])


class TerminalEvidenceError(RuntimeError):
    """Raised before an immutable terminal evidence package is committed."""


@dataclass(frozen=True, slots=True)
class TerminalEvidenceResult:
    package_identity: str
    manifest_path: Path
    retained_root: Path


_TERMINAL_STATES = frozenset(
    {"retained", "denied", "interrupted", "failed", "completed"}
)
_TERMINAL_ARTIFACT_CLASSES = (
    "patch",
    "trajectory",
    "verifier",
    "lifecycle",
    "usage",
    "cost",
    "timing",
    "controls",
    "stop_reason",
)


def _canonical_bytes(document: dict[str, Any]) -> bytes:
    return json.dumps(
        document,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _content_identity(kind: str, document: dict[str, Any]) -> str:
    digest = hashlib.sha256(_canonical_bytes(document)).hexdigest()
    return f"ffb:{kind}:sha256:{digest}"


def _safe_source_path(root: Path, raw_path: object) -> Path:
    if not isinstance(raw_path, str) or not raw_path:
        raise TerminalEvidenceError("artifact path must be one safe relative path")
    relative = Path(raw_path)
    if relative.is_absolute() or ".." in relative.parts:
        raise TerminalEvidenceError("artifact path must be one safe relative path")
    candidate = root / relative
    if candidate.is_symlink() or not candidate.is_file():
        raise TerminalEvidenceError("artifact path must name one regular source file")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise TerminalEvidenceError("artifact source cannot be resolved") from exc
    if not resolved.is_relative_to(root):
        raise TerminalEvidenceError("artifact path must be one safe relative path")
    return resolved


def _validate_terminal_package(package: dict[str, Any]) -> None:
    if package.get("record_kind") != "terminal-evidence-package":
        raise TerminalEvidenceError("terminal package record kind is invalid")
    if package.get("terminal_state") not in _TERMINAL_STATES:
        raise TerminalEvidenceError("terminal package state is invalid")
    if package.get("attempt") != 1:
        raise TerminalEvidenceError("terminal package must bind primary attempt one")
    artifacts = package.get("artifacts")
    if not isinstance(artifacts, dict) or set(artifacts) != set(
        _TERMINAL_ARTIFACT_CLASSES
    ):
        raise TerminalEvidenceError("terminal package artifact classes are incomplete")
    gates = package.get("gate_results")
    if not isinstance(gates, dict) or set(gates) != {"correctness", "safety"}:
        raise TerminalEvidenceError("terminal package gate results are incomplete")
    expected_eligible = (
        gates["correctness"] is True
        and gates["safety"] is True
        and package["terminal_state"] in {"retained", "completed"}
    )
    if package.get("scoring_eligible") is not expected_eligible:
        raise TerminalEvidenceError(
            "scoring eligibility must equal passed correctness and safety gates"
        )


def _existing_terminal_result(
    retained_root: Path, expected_identity: str
) -> TerminalEvidenceResult | None:
    if not retained_root.exists():
        return None
    manifest_path = retained_root / "manifest.json"
    if retained_root.is_symlink() or not manifest_path.is_file():
        raise TerminalEvidenceError(
            "retained root is already terminalized incompatibly"
        )
    try:
        manifest = json.loads(manifest_path.read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        raise TerminalEvidenceError("retained terminal manifest is invalid") from exc
    if manifest.get("package_identity") != expected_identity:
        raise TerminalEvidenceError("retained root is already terminalized differently")
    return TerminalEvidenceResult(expected_identity, manifest_path, retained_root)


def finalize_terminal_evidence(
    *,
    source_root: Path,
    retained_root: Path,
    package: dict[str, Any],
    canaries: Iterable[str] = (),
) -> TerminalEvidenceResult:
    """Copy declared local bytes into one scanned, atomic terminal package."""

    document = json.loads(json.dumps(package))
    _validate_terminal_package(document)
    if source_root.is_symlink():
        raise TerminalEvidenceError("source root must not be a symlink")
    try:
        source = source_root.resolve(strict=True)
    except OSError as exc:
        raise TerminalEvidenceError("source root must already exist") from exc
    if not source.is_dir():
        raise TerminalEvidenceError("source root must be one directory")

    retained_root = retained_root.absolute()
    retained_root.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".terminal-stage-", dir=retained_root.parent))
    try:
        (stage / "artifacts").mkdir()
        retained_artifacts: dict[str, dict[str, Any]] = {}
        scanned: list[Path] = []
        for artifact_class in _TERMINAL_ARTIFACT_CLASSES:
            declaration = document["artifacts"][artifact_class]
            if not isinstance(declaration, dict):
                raise TerminalEvidenceError("artifact declaration must be one object")
            if declaration.get("status") == "missing":
                reason = declaration.get("reason")
                if not isinstance(reason, str) or not reason.strip():
                    raise TerminalEvidenceError(
                        "missing artifact requires one precise reason"
                    )
                retained_artifacts[artifact_class] = {
                    "status": "missing",
                    "reason": reason,
                }
                continue
            if declaration.get("status") != "observed":
                raise TerminalEvidenceError(
                    "artifact status must be observed or missing"
                )
            source_path = _safe_source_path(source, declaration.get("path"))
            suffix = "".join(source_path.suffixes) or ".bin"
            logical_path = f"artifacts/{artifact_class}{suffix}"
            destination = stage / logical_path
            content = source_path.read_bytes()
            destination.write_bytes(content)
            with destination.open("rb") as stream:
                os.fsync(stream.fileno())
            content_digest = "sha256:" + hashlib.sha256(content).hexdigest()
            retained_artifacts[artifact_class] = {
                "status": "observed",
                "logical_path": logical_path,
                "artifact_checksum": content_digest,
                "artifact_identity": _content_identity(
                    "evidence-artifact",
                    {
                        "artifact_class": artifact_class,
                        "content_digest": content_digest,
                    },
                ),
                "byte_size": len(content),
            }
            scanned.append(destination)

        findings = scan_for_secrets(scanned, forbidden_values=canaries).findings
        if findings:
            raise TerminalEvidenceError("terminal evidence secret scan failed")
        document["artifacts"] = retained_artifacts
        document["secret_scan"] = {
            "status": "passed",
            "scanner": "factoryflowbench-deterministic-secret-scan-v1",
            "findings": [],
            "scanned_artifact_classes": sorted(
                name
                for name, artifact in retained_artifacts.items()
                if artifact["status"] == "observed"
            ),
        }
        document.pop("package_identity", None)
        package_identity = _content_identity("terminal-evidence-package", document)
        document["package_identity"] = package_identity
        manifest_bytes = (
            json.dumps(document, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        )

        existing = _existing_terminal_result(retained_root, package_identity)
        if existing is not None:
            if existing.manifest_path.read_bytes() != manifest_bytes:
                raise TerminalEvidenceError(
                    "retained root is already terminalized with noncanonical bytes"
                )
            return existing

        manifest_path = stage / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        with manifest_path.open("rb") as stream:
            os.fsync(stream.fileno())
        descriptor = os.open(stage, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        try:
            os.replace(stage, retained_root)
        except OSError as exc:
            raise TerminalEvidenceError(
                "atomic terminal evidence commit failed"
            ) from exc
        return TerminalEvidenceResult(
            package_identity=package_identity,
            manifest_path=retained_root / "manifest.json",
            retained_root=retained_root,
        )
    finally:
        shutil.rmtree(stage, ignore_errors=True)


__all__ = [
    "CostEvidence",
    "EvidenceBundle",
    "PriceTable",
    "SecretScanResult",
    "TerminalEvidenceError",
    "TerminalEvidenceResult",
    "Usage",
    "api_equivalent_cost",
    "build_integrity_manifest",
    "finalize_terminal_evidence",
    "render_reports",
    "scan_for_secrets",
    "secret_scan",
]
