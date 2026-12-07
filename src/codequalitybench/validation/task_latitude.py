"""Latitude declarations for two-stage lifecycle drafts.

A stage spec may leave a choice open ("not part of this contract", "do not
prescribe ..."). Every such sentence must be declared in the draft's sidecar
``benchmarks/task-latitude/<draft-id>/latitude.json``. Each clause names
positive probe patches under the sidecar's ``probes/``, one per allowed option,
and ``lifecycle_authoring`` grades each one as a ``positive:<name>`` variant of
the clause's stage. A verifier may then assert only signals that every probe
passes. A flagged sentence that is an obligation, not an open choice, is
listed under ``acknowledged`` with the reason. The sidecar lives outside the
draft so that declaring latitude never changes draft identities; it is bound to
the draft by the draft manifest digest. This module reads bytes only; it never
applies or runs a probe.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from codequalitybench.identity import artifact_content_digest
from codequalitybench.repository_task_drafts import (
    LIFECYCLE_DRAFTS,
    lifecycle_stage_files,
    lifecycle_stages,
)
from codequalitybench.validation.diagnostics import Diagnostic

LATITUDE_SCHEMA = "ffb-task-latitude-v1"
LATITUDE_ROOT = Path("benchmarks/task-latitude")
LATITUDE_FILE = "latitude.json"
_DRAFT_ROOT = Path("benchmarks/repository-task-drafts")


def draft_stages(draft_id: str) -> tuple[str, ...]:
    """The ordered stage names of a registered lifecycle draft."""
    for task_id, entry in LIFECYCLE_DRAFTS.items():
        if entry["draft_id"] == draft_id:
            return lifecycle_stages(task_id)
    raise ValueError(f"{draft_id} is not a registered lifecycle draft")


def stage_specs(stages: tuple[str, ...]) -> dict[str, str]:
    """The one spec file per stage whose latitude a clause of that stage declares."""
    return {stage: lifecycle_stage_files(stage).prompt_path for stage in stages}


# The single list of wording that marks a sentence as latitude. It is a floor,
# not proof of completeness: authors declare every open choice even when no
# pattern flags it. A false positive is resolved by declaring the clause, never
# by narrowing this list.
LATITUDE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bnot part of (?:this|the) contract\b",
        r"\bout of scope\b",
        r"\bunspecified\b",
        r"\bnot specified\b",
        r"\bmay or may not\b",
        r"\bdo not prescribe\b",
        r"\ba prescribed\b",
        r"\bnot reconstructing a particular\b",
        r"\bany implementation\b",
        r"\bimplementation[- ]defined\b",
        r"\bleft to the implementation\b",
        r"\beither\b.*\bor\b",
        r"\bis not required\b",
        r"\bno\b.*\bis required\b",
        r"\bno\b[^.]*\bis introduced\b",
        r"\bdoes not require\b",
        r"\bdoes not promise\b",
        r"\bdo(?:es)? not imply\b",
        r"\b(?:is|are|does|do)n['\u2019]t\b",
    )
)
# Graded historical revisions that predate this rule and are no longer
# current. Their undeclared sentences are listed by
# ``python -m codequalitybench.validation.task_latitude`` instead of failing.
# Every other lifecycle draft must have a valid, complete sidecar.
REPORT_ONLY_DRAFTS = frozenset(
    {
        "boltons-queue-lifecycle-v2",
        "tinydb-transaction-lifecycle-v2",
        "tinydb-transaction-lifecycle-v3",
        "websockets-byte-budget-lifecycle-v2",
    }
)
_KEYS = frozenset({"schema", "draft_digest", "clauses", "acknowledged"})
_ACKNOWLEDGED_KEYS = frozenset({"source", "quote", "reason"})
_CLAUSE_KEYS = frozenset({"id", "stage", "source", "quote", "probes"})
_CLAUSE_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_PROBE_PATH = re.compile(r"probes/([a-z0-9]+(?:-[a-z0-9]+)*)\.patch")
_LIST_MARKER = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\"'(*_\[])")


@dataclass(frozen=True, slots=True)
class Acknowledged:
    """A flagged spec sentence reviewed as an obligation, not an open choice."""

    source: str
    quote: str


@dataclass(frozen=True, slots=True)
class Latitude:
    """A validated sidecar: declared open choices and reviewed non-latitude."""

    clauses: tuple[LatitudeClause, ...]
    acknowledged: tuple[Acknowledged, ...]


@dataclass(frozen=True, slots=True)
class LatitudeClause:
    """One declared open choice and the probes that exercise its options."""

    clause_id: str
    stage: str
    source: str
    quote: str
    probes: tuple[str, ...]


def _normalized(text: str) -> str:
    return " ".join(text.split())


def spec_sentences(text: str) -> list[str]:
    """Split Markdown prose into whitespace-normalized sentences.

    Paragraphs and list items are separate units, so a sentence never spans a
    list boundary; hard-wrapped lines inside one unit are joined.
    """
    units: list[list[str]] = []
    current: list[str] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            if current:
                units.append(current)
            current = []
            if line.strip():
                units.append([line.lstrip("# ")])
            continue
        if _LIST_MARKER.match(line):
            if current:
                units.append(current)
            current = [_LIST_MARKER.sub("", line)]
            continue
        current.append(line)
    if current:
        units.append(current)
    sentences: list[str] = []
    for unit in units:
        joined = _normalized(" ".join(unit))
        sentences.extend(part for part in _SENTENCE_END.split(joined) if part)
    return sentences


def latitude_sentences(text: str) -> list[str]:
    """Return every sentence of *text* that uses latitude wording."""
    return [
        sentence
        for sentence in spec_sentences(text)
        if any(pattern.search(sentence) for pattern in LATITUDE_PATTERNS)
    ]


def _regular_file(base: Path, relative: str) -> Path:
    path = base / relative
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{relative} is missing or not a regular file")
    return path


def sidecar_path(root: Path, draft_id: str) -> Path:
    """Return the latitude sidecar directory of one draft."""
    return root / LATITUDE_ROOT / draft_id


def _spec_quote(
    package: Path,
    where: str,
    source: object,
    quote: object,
    specs: Mapping[str, str],
) -> str:
    if source not in specs.values():
        raise ValueError(f"{where} source must be one of {sorted(specs.values())}")
    if not isinstance(quote, str) or not _normalized(quote):
        raise ValueError(f"{where} quote must be a non-empty string")
    spec = _normalized(_regular_file(package, str(source)).read_text())
    if _normalized(quote) not in spec:
        raise ValueError(f"{where} quote no longer occurs verbatim in {source}")
    return _normalized(quote)


def load_latitude(root: Path, draft_id: str) -> Latitude:
    """Validate a draft's sidecar against its manifest, spec files and probes."""
    sidecar = sidecar_path(root, draft_id)
    package = root / _DRAFT_ROOT / draft_id
    stages = draft_stages(draft_id)
    specs = stage_specs(stages)
    raw = json.loads(_regular_file(sidecar, LATITUDE_FILE).read_bytes())
    if (
        not isinstance(raw, dict)
        or set(raw) != _KEYS
        or raw["schema"] != LATITUDE_SCHEMA
        or not isinstance(raw["clauses"], list)
        or not isinstance(raw["acknowledged"], list)
    ):
        raise ValueError(
            f"{LATITUDE_FILE} must be {{schema: {LATITUDE_SCHEMA}, draft_digest, "
            "clauses, acknowledged}"
        )
    manifest = artifact_content_digest(
        _regular_file(package, "draft.json").read_bytes()
    )
    if raw["draft_digest"] != manifest:
        raise ValueError(
            f"{LATITUDE_FILE} is stale: draft_digest does not match draft.json ({manifest})"
        )
    clauses: list[LatitudeClause] = []
    for index, item in enumerate(raw["clauses"]):
        where = f"{LATITUDE_FILE} clause {index}"
        if not isinstance(item, dict) or set(item) != _CLAUSE_KEYS:
            raise ValueError(f"{where} must have exactly {sorted(_CLAUSE_KEYS)}")
        clause_id, stage, source = item["id"], item["stage"], item["source"]
        quote, probes = item["quote"], item["probes"]
        if not isinstance(clause_id, str) or not _CLAUSE_ID.fullmatch(clause_id):
            raise ValueError(f"{where} id must be a lowercase slug")
        if any(clause.clause_id == clause_id for clause in clauses):
            raise ValueError(f"{where} id {clause_id} is duplicated")
        if stage not in specs:
            raise ValueError(f"{where} stage must be one of {list(stages)}")
        if source != specs[stage]:
            raise ValueError(f"{where} source must be {specs[stage]}")
        quote = _spec_quote(package, where, source, quote, specs)
        if (
            not isinstance(probes, list)
            or not probes
            or len(set(probes)) != len(probes)
            or not all(isinstance(probe, str) for probe in probes)
        ):
            raise ValueError(f"{where} probes must be a non-empty list of unique paths")
        for probe in probes:
            if not _PROBE_PATH.fullmatch(probe):
                raise ValueError(f"{where} probe {probe} is not probes/<name>.patch")
            _regular_file(sidecar, probe)
        clauses.append(LatitudeClause(clause_id, stage, source, quote, tuple(probes)))
    acknowledged: list[Acknowledged] = []
    for index, item in enumerate(raw["acknowledged"]):
        where = f"{LATITUDE_FILE} acknowledged {index}"
        if not isinstance(item, dict) or set(item) != _ACKNOWLEDGED_KEYS:
            raise ValueError(f"{where} must have exactly {sorted(_ACKNOWLEDGED_KEYS)}")
        if not isinstance(item["reason"], str) or not item["reason"].strip():
            raise ValueError(f"{where} reason must say why this is not latitude")
        quote = _spec_quote(package, where, item["source"], item["quote"], specs)
        acknowledged.append(Acknowledged(str(item["source"]), quote))
    declared = {probe for clause in clauses for probe in clause.probes}
    present = (
        {
            path.relative_to(sidecar).as_posix()
            for path in (sidecar / "probes").iterdir()
        }
        if (sidecar / "probes").is_dir()
        else set()
    )
    if present - declared:
        raise ValueError(f"undeclared probe files: {sorted(present - declared)}")
    return Latitude(tuple(clauses), tuple(acknowledged))


def latitude_probe_variants(
    root: Path, draft_id: str, stage: str
) -> dict[str, tuple[str, ...]]:
    """Map each sidecar probe declared for *stage* to its ``positive:<name>`` variant.

    Patch paths are absolute, so they resolve regardless of the draft package.
    """
    sidecar = sidecar_path(root, draft_id).absolute()
    if not (sidecar / LATITUDE_FILE).is_file():
        return {}
    variants: dict[str, tuple[str, ...]] = {}
    for clause in load_latitude(root, draft_id).clauses:
        if clause.stage != stage:
            continue
        for probe in clause.probes:
            match = _PROBE_PATH.fullmatch(probe)
            if match is None:
                raise ValueError(f"latitude probe {probe} is malformed")
            variants["positive:" + match.group(1)] = (str(sidecar / probe),)
    return variants


def undeclared_latitude(
    package: Path, latitude: Latitude | None, stages: tuple[str, ...]
) -> list[tuple[str, str]]:
    """Return ``(source, sentence)`` for latitude wording nothing declares.

    A flagged sentence is covered by a clause quote, or by an acknowledged
    quote that records why it is an obligation rather than an open choice.
    """
    missing: list[tuple[str, str]] = []
    for source in stage_specs(stages).values():
        quotes = (
            [clause.quote for clause in latitude.clauses if clause.source == source]
            + [item.quote for item in latitude.acknowledged if item.source == source]
            if latitude is not None
            else []
        )
        text = _regular_file(package, source).read_text()
        missing.extend(
            (source, sentence)
            for sentence in latitude_sentences(text)
            if not any(sentence in quote for quote in quotes)
        )
    return missing


def _draft_ids() -> list[str]:
    return sorted(str(entry["draft_id"]) for entry in LIFECYCLE_DRAFTS.values())


def validate_lifecycle_latitude(root: Path) -> list[Diagnostic]:
    """Require a valid, complete latitude sidecar for each current lifecycle draft."""
    diagnostics: list[Diagnostic] = []
    draft_ids = _draft_ids()
    base = root / LATITUDE_ROOT
    if base.is_dir():
        diagnostics.extend(
            Diagnostic(
                "FFB-TASK-LATITUDE",
                str(entry),
                "latitude sidecar has no registered lifecycle draft",
            )
            for entry in sorted(base.iterdir())
            if entry.name not in draft_ids
        )
    for draft_id in draft_ids:
        package = root / _DRAFT_ROOT / draft_id
        if not package.is_dir():
            continue
        sidecar = sidecar_path(root, draft_id)
        if draft_id in REPORT_ONLY_DRAFTS and not sidecar.exists():
            continue
        try:
            missing = undeclared_latitude(
                package, load_latitude(root, draft_id), draft_stages(draft_id)
            )
        except (OSError, ValueError, UnicodeDecodeError) as error:
            diagnostics.append(
                Diagnostic(
                    "FFB-TASK-LATITUDE", str(sidecar / LATITUDE_FILE), str(error)
                )
            )
            continue
        diagnostics.extend(
            Diagnostic(
                "FFB-TASK-LATITUDE",
                str(package / source),
                f"latitude wording is not declared in {sidecar / LATITUDE_FILE}: "
                f"{sentence}",
            )
            for source, sentence in missing
        )
    return diagnostics


def latitude_report(root: Path) -> dict[str, list[dict[str, str]]]:
    """List undeclared latitude sentences for every lifecycle draft."""
    report: dict[str, list[dict[str, str]]] = {}
    for draft_id in _draft_ids():
        package = root / _DRAFT_ROOT / draft_id
        if not package.is_dir():
            continue
        latitude = (
            load_latitude(root, draft_id)
            if sidecar_path(root, draft_id).exists()
            else None
        )
        report[draft_id] = [
            {"source": source, "sentence": sentence}
            for source, sentence in undeclared_latitude(
                package, latitude, draft_stages(draft_id)
            )
        ]
    return report


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    args = parser.parse_args(arguments)
    print(json.dumps(latitude_report(args.repository.resolve()), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
