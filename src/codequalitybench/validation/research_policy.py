from __future__ import annotations

from pathlib import Path

from codequalitybench.validation.diagnostics import Diagnostic

REQUIRED_SOURCES = ("deep-swe", "slop-code-bench", "scb-problems", "jcode-bench")


def validate_research_policy(root: Path) -> list[Diagnostic]:
    path = root / "docs" / "research-provenance.md"
    if not path.is_file():
        return [
            Diagnostic(
                "FFB-RESEARCH-MISSING",
                str(path),
                "research provenance document is missing",
            )
        ]
    text = path.read_text().lower()
    diagnostics = [
        Diagnostic(
            "FFB-RESEARCH-SOURCE", str(path), f"missing research source: {source}"
        )
        for source in REQUIRED_SOURCES
        if source not in text
    ]
    no_license_detected = (
        "no license file detected" in text or "no detected license" in text
    )
    ideas_only = "ideas only" in text or "ideas-only" in text
    if not no_license_detected or not ideas_only:
        diagnostics.append(
            Diagnostic(
                "FFB-RESEARCH-JCODE-LICENSE",
                str(path),
                "Jcode Bench must remain ideas-only because no license was detected",
            )
        )
    if "no code" not in text and "do not copy" not in text:
        diagnostics.append(
            Diagnostic(
                "FFB-RESEARCH-COPY",
                str(path),
                "concept-only reuse prohibition is missing",
            )
        )
    return diagnostics
