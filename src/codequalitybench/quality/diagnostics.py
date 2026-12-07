"""Offline raw-size analysis and exact-calibration abstention handling."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from codequalitybench.quality.models import Disposition, DispositionState


@dataclass(frozen=True, slots=True)
class RawLoc:
    total: int
    by_file: dict[str, int]
    unavailable_files: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CalibratedDiagnostic:
    metric: str
    value: Any
    disposition: Disposition
    calibration_id: str | None
    analyzer_identity: str | None
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class StaticDiagnostics:
    raw_loc: RawLoc
    complexity: CalibratedDiagnostic
    duplication: CalibratedDiagnostic


def _unsupported(metric: str, language: str) -> CalibratedDiagnostic:
    return CalibratedDiagnostic(
        metric,
        None,
        Disposition(
            DispositionState.UNSUPPORTED,
            f"no exact reviewed {language} {metric} calibration is declared",
        ),
        None,
        None,
        ("no fallback or LOC-based estimate is permitted",),
    )


def analyze_static_diagnostics(
    files: dict[str, str | bytes],
    *,
    language: str,
    retained_diagnostics: dict[str, dict[str, Any]] | None = None,
) -> StaticDiagnostics:
    counts: dict[str, int] = {}
    unavailable: list[str] = []
    for path in sorted(files):
        value = files[path]
        if isinstance(value, bytes):
            try:
                text = value.decode("utf-8")
            except UnicodeDecodeError:
                unavailable.append(path)
                continue
        elif isinstance(value, str):
            text = value
        else:
            unavailable.append(path)
            continue
        counts[path] = len(text.splitlines())

    diagnostics: dict[str, CalibratedDiagnostic] = {}
    for metric in ("complexity", "duplication"):
        evidence = (retained_diagnostics or {}).get(metric)
        if not isinstance(evidence, dict) or evidence.get("applicable") is not True:
            diagnostics[metric] = _unsupported(metric, language)
            continue
        required = {"value", "calibration_id", "analyzer_identity", "language"}
        if set(evidence) < required or evidence.get("language") != language:
            diagnostics[metric] = CalibratedDiagnostic(
                metric,
                None,
                Disposition(
                    DispositionState.INVALID,
                    "retained diagnostic does not exactly match the declared context",
                ),
                evidence.get("calibration_id")
                if isinstance(evidence.get("calibration_id"), str)
                else None,
                evidence.get("analyzer_identity")
                if isinstance(evidence.get("analyzer_identity"), str)
                else None,
                (
                    "version, configuration, language, scope, and anchors must all match",
                ),
            )
            continue
        diagnostics[metric] = CalibratedDiagnostic(
            metric,
            evidence["value"],
            Disposition(
                DispositionState.OBSERVED, "exact retained calibrated observation"
            ),
            str(evidence["calibration_id"]),
            str(evidence["analyzer_identity"]),
            tuple(sorted(str(item) for item in evidence.get("limitations", []))),
        )
    return StaticDiagnostics(
        RawLoc(sum(counts.values()), counts, tuple(unavailable)),
        diagnostics["complexity"],
        diagnostics["duplication"],
    )
