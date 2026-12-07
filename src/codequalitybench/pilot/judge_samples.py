"""Repeat judge samples of one fetched run: which of them may be averaged.

``cqb cloud score --rescore`` archives the prior scoring state on the Volume as
``scoring-attempt-NNN``; ``cqb cloud fetch`` retains each archived attempt's
judge outputs under ``scoring/attempts/NNN/completion`` beside the current
``scoring/completion``. A sample is one accepted stage receipt whose binding
still matches its bytes. Samples of one stage are compatible only when every
field of the compatibility key is readable and equal to the current sample's:

- rubric identity and rubric source digest (``input.json`` ``rubric``),
- judge model, judge effort and the version of the program that ran the judge
  (``transport-accounting.json``; a sample recorded before versions were kept
  counts as ``unrecorded``, so it is never averaged with a versioned one),
- judge input schema version (``input.json`` ``schema_version``),
- the stage's gold reference: ``reference_id`` plus the manifest-bound patch
  chain digests (``input.json`` ``gold``).

The current sample always sets the key; incompatible, unreadable, errored or
unaccepted samples are retained on disk but never averaged. Nothing here reads
the network or rewrites a retained file.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final

from codequalitybench.pilot.benchmark_report_scoring import (
    JUDGE_INTEGRITY_CONCERNS,
    _rating_state,
)
from codequalitybench.quality.language_metrics import canonical, digest

# Under the fetched ``scoring`` directory; ``NNN`` mirrors ``scoring-attempt-NNN``.
ATTEMPTS_DIRECTORY: Final = "attempts"
ATTEMPT_NAME: Final = re.compile(r"[0-9]{3}\Z")
COMPLETION_DIRECTORY: Final = "completion"
STATE_FILE: Final = "completion-state.json"
STAGE_DIRECTORY: Final = re.compile(r"stage-[0-9]{3}\Z")
# Exactly what one sample needs to be read and validated.
STAGE_FILES: Final = frozenset(
    {
        "input.json",
        "response.json",
        "reference-judge-receipt.json",
        "receipt-binding.json",
        "transport-accounting.json",
    }
)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


@dataclass(frozen=True, slots=True)
class JudgeSample:
    """One accepted stage judgment and the configuration that produced it."""

    stage_id: str
    key: tuple[str, ...]
    subject: tuple[object, ...]
    receipt_digest: str
    dimensions: Mapping[str, Any]
    integrity: str | None


def _load(path: Path) -> Any:
    if path.is_symlink() or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _gold_digest(gold: object) -> str | None:
    """Digest of the stage's manifest-bound gold: reference and patch chain."""
    if not isinstance(gold, Mapping) or not _text(gold.get("reference_id")):
        return None
    patches = gold.get("patches")
    if (
        not isinstance(patches, list)
        or not patches
        or any(
            not isinstance(item, Mapping)
            or set(item) != {"path", "digest"}
            or not _text(item["path"])
            or not isinstance(item["digest"], str)
            or not _DIGEST.fullmatch(item["digest"])
            for item in patches
        )
    ):
        return None
    return digest(canonical({"reference_id": gold["reference_id"], "patches": patches}))


UNRECORDED_BROKER_VERSION: Final = "unrecorded"


def compatibility_key(stage_dir: Path) -> tuple[str, ...] | None:
    """The compatibility key of one retained judge stage, or None if unreadable."""
    record = _load(stage_dir / "input.json")
    accounting = _load(stage_dir / "transport-accounting.json")
    if not isinstance(record, Mapping) or not isinstance(accounting, Mapping):
        return None
    rubric = record.get("rubric")
    rubric = rubric if isinstance(rubric, Mapping) else {}
    key = (
        rubric.get("identity"),
        rubric.get("source_digest"),
        accounting.get("model"),
        accounting.get("effort"),
        accounting.get("broker_version") or UNRECORDED_BROKER_VERSION,
        record.get("schema_version"),
        _gold_digest(record.get("gold")),
    )
    if not all(_text(value) for value in key):
        return None
    return tuple(str(value) for value in key)


def _stage_sample(completion: Path, state_stage: object) -> JudgeSample | None:
    if not isinstance(state_stage, Mapping) or state_stage.get("judge_status") != (
        "accepted"
    ):
        return None
    stage_id, stage_dir = state_stage.get("stage_id"), state_stage.get("stage_dir")
    if not _text(stage_id) or not isinstance(stage_dir, str):
        return None
    relative = PurePosixPath(stage_dir)
    if relative.parts[:1] != ("judge",) or len(relative.parts) != 2:
        return None
    if not STAGE_DIRECTORY.fullmatch(relative.parts[1]):
        return None
    directory = completion.joinpath(*relative.parts)
    if directory.is_symlink() or directory.parent.is_symlink():
        return None
    receipt = _load(directory / "reference-judge-receipt.json")
    binding = _load(directory / "receipt-binding.json")
    accounting = _load(directory / "transport-accounting.json")
    if not all(isinstance(v, Mapping) for v in (receipt, binding, accounting)):
        return None
    receipt_digest = digest(canonical(receipt))
    if (
        binding.get("receipt_digest") != receipt_digest
        or state_stage.get("receipt_digest") != receipt_digest
        or binding.get("stage_id") != stage_id
        or accounting.get("stage_id") != stage_id
    ):
        return None
    key = compatibility_key(directory)
    dimensions = receipt.get("dimensions")
    if key is None or not isinstance(dimensions, Mapping) or not dimensions:
        return None
    for item in dimensions.values():
        if not isinstance(item, Mapping):
            return None
        state, _ = _rating_state(item.get("level"))
        if state == "invalid":
            return None
    integrity = receipt.get("integrity")
    concern = integrity.get("concern") if isinstance(integrity, Mapping) else None
    return JudgeSample(
        stage_id=str(stage_id),
        key=key,
        subject=(
            binding.get("task_id"),
            stage_id,
            binding.get("stage_identity"),
            binding.get("candidate_source_digest", binding.get("source_digest")),
        ),
        receipt_digest=receipt_digest,
        dimensions=dimensions,
        integrity=concern if concern in JUDGE_INTEGRITY_CONCERNS else None,
    )


def completion_samples(completion: Path) -> dict[str, JudgeSample]:
    """Accepted, binding-valid samples of one completion root, by stage."""
    state = _load(completion / STATE_FILE)
    stages = state.get("stages") if isinstance(state, Mapping) else None
    samples: dict[str, JudgeSample] = {}
    ambiguous: set[str] = set()
    for state_stage in stages if isinstance(stages, list) else []:
        sample = _stage_sample(completion, state_stage)
        if sample is None:
            continue
        if sample.stage_id in samples:
            ambiguous.add(sample.stage_id)
        samples[sample.stage_id] = sample
    return {k: v for k, v in samples.items() if k not in ambiguous}


def _archived_completions(scoring_root: Path) -> list[Path]:
    root = scoring_root / ATTEMPTS_DIRECTORY
    if root.is_symlink() or not root.is_dir():
        return []
    return [
        path / COMPLETION_DIRECTORY
        for path in sorted(root.iterdir())
        if ATTEMPT_NAME.fullmatch(path.name)
        and path.is_dir()
        and not path.is_symlink()
        and not (path / COMPLETION_DIRECTORY).is_symlink()
    ]


def compatible_judge_samples(
    scoring_root: Path, judge: Mapping[str, Any]
) -> dict[str, tuple[tuple[Mapping[str, Any], str | None], ...]]:
    """Per stage, the (dimensions, integrity) of every compatible sample.

    Only stages whose current sample is the one the report shows (same receipt
    digest as ``judge``) and that have at least one compatible archived sample
    are returned; every other stage keeps its single current sample.
    """
    shown = {
        str(stage.get("stage_id")): stage.get("receipt_digest")
        for stage in judge.get("stages") or []
        if isinstance(stage, Mapping)
    }
    current = completion_samples(scoring_root / COMPLETION_DIRECTORY)
    archived = [
        completion_samples(path) for path in _archived_completions(scoring_root)
    ]
    result: dict[str, tuple[tuple[Mapping[str, Any], str | None], ...]] = {}
    for stage_id, sample in current.items():
        if shown.get(stage_id) != sample.receipt_digest:
            continue
        matches = [sample] + [
            other[stage_id]
            for other in archived
            if stage_id in other
            and other[stage_id].key == sample.key
            and other[stage_id].subject == sample.subject
        ]
        if len(matches) > 1:
            result[stage_id] = tuple((m.dimensions, m.integrity) for m in matches)
    return result


__all__ = [
    "ATTEMPTS_DIRECTORY",
    "STAGE_FILES",
    "JudgeSample",
    "compatibility_key",
    "compatible_judge_samples",
    "completion_samples",
]
