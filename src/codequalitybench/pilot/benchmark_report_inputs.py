"""Bounded loading and validation of retained benchmark result JSON.

Reads report inputs only. It never executes source files, invokes a provider or
judge, or assigns a canonical benchmark score.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from codequalitybench.pilot.site_header import safe_header_link

MAX_INPUT_BYTES: Final = 1_048_576


MAX_TOTAL_INPUT_BYTES: Final = 8 * MAX_INPUT_BYTES


MAX_JSON_DEPTH: Final = 16


# Source-bound analyzer receipts contain per-function and per-finding records.
# Keep a finite node bound alongside the existing byte/depth limits.
MAX_JSON_ITEMS: Final = 65536


MAX_EVIDENCE_LINKS: Final = 64


MAX_EVIDENCE_CONTENT_BYTES: Final = 256 * 1024


REQUIRED_INPUTS: Final = ("manifest.json", "outcome.json", "cleanup.json", "grade.json")


OPTIONAL_INPUTS: Final = ("judge-diagnostics.json", "judge.json")


_MISSING = object()


_LINK_KEYS = frozenset(
    {
        "href",
        "link",
        "links",
        "source_link",
        "source_links",
        "evidence_link",
        "evidence_links",
        "artifact_link",
        "artifact_links",
        "report_link",
        "report_links",
        "url",
        "urls",
    }
)


class ReportInputError(ValueError):
    """Raised when retained report input is malformed or unsafe to display."""


@dataclass(frozen=True, slots=True)
class BenchmarkBundle:
    """Validated, data-only input records for one benchmark result."""

    manifest: dict[str, Any]
    outcome: dict[str, Any]
    cleanup: dict[str, Any]
    grade: dict[str, Any]
    judge: dict[str, Any] | None
    input_digests: dict[str, str]


def _duplicate_free_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReportInputError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ReportInputError(f"non-finite JSON number is not allowed: {value}")


def _validate_json_shape(
    value: object, *, depth: int = 0, count: list[int] | None = None
) -> None:
    if count is None:
        count = [0]
    if depth > MAX_JSON_DEPTH:
        raise ReportInputError("JSON nesting exceeds the input bound")
    count[0] += 1
    if count[0] > MAX_JSON_ITEMS:
        raise ReportInputError("JSON item count exceeds the input bound")
    if isinstance(value, str) and len(value) > MAX_INPUT_BYTES:
        raise ReportInputError("JSON string exceeds the input bound")
    if isinstance(value, float) and not math.isfinite(value):
        raise ReportInputError("non-finite JSON number is not allowed")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ReportInputError("JSON object keys must be strings")
            _validate_json_shape(item, depth=depth + 1, count=count)
    elif isinstance(value, list):
        for item in value:
            _validate_json_shape(item, depth=depth + 1, count=count)


def _safe_relative_link(value: object) -> str:
    try:
        return safe_header_link(value)
    except ValueError as exc:
        raise ReportInputError(str(exc).replace("header ", "")) from exc


def _validate_links(value: object, *, key: str = "") -> None:
    if isinstance(value, Mapping):
        for name, item in value.items():
            lowered = name.lower()
            if lowered in _LINK_KEYS or lowered.endswith(("_url", "_uri", "_href")):
                _validate_link_value(item)
            else:
                _validate_links(item, key=lowered)
    elif isinstance(value, list):
        if key in _LINK_KEYS or key.endswith(("_url", "_uri", "_href")):
            for item in value:
                _safe_relative_link(
                    item if not isinstance(item, Mapping) else item.get("href")
                )
        else:
            for item in value:
                _validate_links(item, key=key)


def _validate_link_value(value: object) -> None:
    if isinstance(value, list):
        for item in value:
            if isinstance(item, Mapping):
                _safe_relative_link(item.get("href", item.get("url")))
            else:
                _safe_relative_link(item)
    elif isinstance(value, Mapping):
        _safe_relative_link(value.get("href", value.get("url")))
    else:
        _safe_relative_link(value)


def _read_json_file(path: Path) -> tuple[dict[str, Any], str]:
    if path.is_symlink() or not path.is_file():
        raise ReportInputError(f"unsafe or missing input: {path.name}")
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_INPUT_BYTES:
            raise ReportInputError(f"input exceeds bound: {path.name}")
        raw = path.read_bytes()
        if len(raw) > MAX_INPUT_BYTES:
            raise ReportInputError(f"input exceeds bound: {path.name}")
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_duplicate_free_pairs,
            parse_constant=_reject_constant,
        )
    except ReportInputError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ReportInputError(f"malformed JSON input: {path.name}") from error
    if not isinstance(value, dict):
        raise ReportInputError(f"JSON object required: {path.name}")
    _validate_json_shape(value)
    _validate_links(value)
    return value, "sha256:" + hashlib.sha256(raw).hexdigest()


def _validate_source_evidence(manifest: Mapping[str, Any]) -> None:
    raw = None
    for key in ("source_links", "evidence_links", "artifact_links", "links"):
        if key in manifest and manifest[key] is not None:
            raw = manifest[key]
            break
    if not isinstance(raw, list):
        return
    if len(raw) > MAX_EVIDENCE_LINKS:
        raise ReportInputError("evidence link count exceeds the input bound")
    for item in raw:
        if not isinstance(item, Mapping) or "evidence" not in item:
            continue
        evidence = item["evidence"]
        if not isinstance(evidence, Mapping):
            raise ReportInputError("source evidence must be an object")
        kind = evidence.get("kind")
        if kind not in {"json", "code"}:
            raise ReportInputError("source evidence kind must be json or code")
        language = evidence.get("language")
        if language is not None and (
            not isinstance(language, str) or len(language) > 64
        ):
            raise ReportInputError("source evidence language exceeds the input bound")
        content = evidence.get("content", _MISSING)
        if content is _MISSING:
            continue
        if kind == "code" and content is not None and not isinstance(content, str):
            raise ReportInputError("code source evidence content must be a string")
        try:
            encoded = _pretty(content).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise ReportInputError(
                "source evidence content must be JSON data"
            ) from error
        if len(encoded) > MAX_EVIDENCE_CONTENT_BYTES:
            raise ReportInputError("source evidence content exceeds the input bound")


def _private_directory(path: Path) -> None:
    if (
        not path.is_absolute()
        or path != path.resolve()
        or path.is_symlink()
        or not path.is_dir()
    ):
        raise ReportInputError("input directory must be an absolute, real directory")
    try:
        info = path.stat()
    except OSError as error:
        raise ReportInputError("input directory cannot be inspected") from error
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ReportInputError(
            "input directory must be owned by the current user and not group/world writable"
        )


def _private_file(path: Path) -> None:
    if (
        not path.is_absolute()
        or path != path.resolve()
        or path.is_symlink()
        or not path.is_file()
    ):
        raise ReportInputError("input JSON must be an absolute, real file")
    try:
        info = path.stat()
    except OSError as error:
        raise ReportInputError("input JSON cannot be inspected") from error
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ReportInputError(
            "input JSON must be owned by the current user and not group/world writable"
        )


def load_benchmark_bundle(input_dir: Path | str) -> BenchmarkBundle:
    """Load exactly the bounded saved-data envelope used by the private renderer."""

    directory = Path(input_dir).expanduser()
    _private_directory(directory)
    total_size = 0
    records: dict[str, dict[str, Any]] = {}
    digests: dict[str, str] = {}
    for name in REQUIRED_INPUTS:
        path = directory / name
        try:
            total_size += path.stat().st_size
        except OSError as error:
            raise ReportInputError(f"missing input: {name}") from error
        records[name], digests[name] = _read_json_file(path)
    if total_size > MAX_TOTAL_INPUT_BYTES:
        raise ReportInputError("combined input exceeds the input bound")
    judge: dict[str, Any] | None = None
    for name in OPTIONAL_INPUTS:
        path = directory / name
        if path.exists():
            try:
                total_size += path.stat().st_size
            except OSError as error:
                raise ReportInputError(
                    f"cannot inspect optional input: {name}"
                ) from error
            if total_size > MAX_TOTAL_INPUT_BYTES:
                raise ReportInputError("combined input exceeds the input bound")
            judge, digests[name] = _read_json_file(path)
            break
    if judge is None:
        for source in (records["grade.json"], records["outcome.json"]):
            embedded = source.get("judge", source.get("judge_diagnostics"))
            if isinstance(embedded, Mapping):
                judge = dict(embedded)
                break
    _validate_source_evidence(records["manifest.json"])
    return BenchmarkBundle(
        manifest=records["manifest.json"],
        outcome=records["outcome.json"],
        cleanup=records["cleanup.json"],
        grade=records["grade.json"],
        judge=judge,
        input_digests=digests,
    )


def load_benchmark_bundle_json(input_path: Path | str) -> BenchmarkBundle:
    """Load one bounded JSON envelope containing the records for one run."""

    path = Path(input_path).expanduser()
    _private_file(path)
    value, digest = _read_json_file(path)
    return _bundle_from_mapping(value, input_digests={"input.json": digest})


def _bundle_from_mapping(
    value: Mapping[str, Any], *, input_digests: dict[str, str] | None = None
) -> BenchmarkBundle:
    required = ("manifest", "outcome", "cleanup", "grade")
    if any(not isinstance(value.get(key), Mapping) for key in required):
        raise ReportInputError(
            "mapping input must contain manifest, outcome, cleanup and grade objects"
        )
    materialized = {key: dict(value[key]) for key in required}
    judge_value = value.get("judge")
    judge = dict(judge_value) if isinstance(judge_value, Mapping) else None
    items: list[Mapping[str, Any]] = list(materialized.values())
    if judge is not None:
        items.append(judge)
    for item in items:
        _validate_json_shape(item)
        _validate_links(item)
    _validate_source_evidence(materialized["manifest"])
    return BenchmarkBundle(
        manifest=materialized["manifest"],
        outcome=materialized["outcome"],
        cleanup=materialized["cleanup"],
        grade=materialized["grade"],
        judge=judge,
        input_digests=input_digests or {},
    )


def _as_bundle(
    value: BenchmarkBundle | Mapping[str, Any] | Path | str,
) -> BenchmarkBundle:
    if isinstance(value, BenchmarkBundle):
        return value
    if isinstance(value, Mapping):
        return _bundle_from_mapping(value)
    return load_benchmark_bundle(value)


def _pretty(value: object) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False
    )
