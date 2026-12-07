"""Pure, versioned language-metric evidence shared by Core, reports and judges.

Collection is a separate private adapter. This module never imports or starts tools.
Semantic receipts are repeatable. Collection artifacts separately bind exact raw logs,
whose timestamps may differ, to those receipts and their normalized tool outputs.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

SCHEMA_VERSION = "language-analyzer-receipt-v1"
REPOSITORY_SCHEMA_VERSION = "language-analyzer-receipt-v2"
REPOSITORY_PROFILE_SCHEMA = "repository-aware-analysis-profile-v1"
UPSTREAM_COMPARISON_SCHEMA = "language-analyzer-upstream-comparison-v1"
SELECTION_PROFILE = "source-only-v1"
REPOSITORY_SELECTION_PROFILE = "repository-aware-v1"
METRICS = (
    "physical_loc",
    "source_loc",
    "comment_loc",
    "blank_loc",
    "file_size",
    "function_size",
    "cyclomatic_complexity",
    "nesting_depth",
    "duplication",
    "lint_findings",
    "type_findings",
    "cognitive_complexity",
    "dependency_cycles",
    "coupling",
    "coverage",
    "mutation",
    "maintainability_index",
)
STATES = {"observed", "unsupported", "error", "not_requested"}
_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_EXCLUDED = {
    "vendor",
    "generated",
    "third_party",
    "node_modules",
    "__pycache__",
    ".git",
}
_ROOT_EXCLUDED = {"build", "dist"}
_SUFFIX = {"python": (".py",), "go": (".go",), "typescript": (".ts",)}
_CONTEXT_KEYS = {"task_id", "lifecycle_id", "stage_id", "stage_identity"}
_METRIC_KEYS = {"state", "value", "unit", "tool", "reason", "ranges"}
_RECEIPT_KEYS = {
    "schema_version",
    "id",
    "context",
    "language",
    "source_digest",
    "files",
    "baseline_digest",
    "baseline_receipt_id",
    "baseline_analysis_digest",
    "baseline_files",
    "selection",
    "tools",
    "metrics",
    "churn",
    "deltas",
    "limitations",
}
_REPOSITORY_RECEIPT_KEYS = _RECEIPT_KEYS | {
    "analysis_profile",
    "upstream_comparison",
}


def canonical(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _object(value: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError(f"invalid {label} fields")
    return value


def _text(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ValueError(f"invalid {label}")


def select_sources(
    files: dict[str, str], language: str
) -> tuple[dict[str, str], dict[str, str]]:
    if not isinstance(files, dict) or len(files) > 256:
        raise ValueError("source must be a bounded file mapping")
    included: dict[str, str] = {}
    excluded: dict[str, str] = {}
    total = 0
    for path, content in sorted(files.items()):
        if not isinstance(path, str) or not _PATH.fullmatch(path):
            raise ValueError("unsafe source path")
        if not isinstance(content, str) or "\x00" in content:
            raise ValueError("source must be UTF-8 text without NUL")
        size = len(content.encode("utf-8"))
        total += size
        if size > 262144 or total > 2097152:
            raise ValueError("source byte limit exceeded")
        parts = path.split("/")
        if (
            set(parts) & _EXCLUDED
            or parts[0] in _ROOT_EXCLUDED
            or ".generated." in path
        ):
            excluded[path] = "generated/vendor path excluded by " + SELECTION_PROFILE
        elif not path.endswith(_SUFFIX.get(language, ())):
            excluded[path] = "outside declared language source suffix scope"
        else:
            included[path] = content
    return included, excluded


def _file_records(files: dict[str, str]) -> dict[str, Any]:
    return {
        path: {"digest": digest(text.encode()), "lines": len(text.splitlines())}
        for path, text in sorted(files.items())
    }


def _tree_digest(records: dict[str, Any]) -> str:
    return digest(canonical({path: item["digest"] for path, item in records.items()}))


def missing(state: str, reason: str, unit: str = "not_applicable") -> dict[str, Any]:
    return {
        "state": state,
        "value": None,
        "unit": unit,
        "tool": None,
        "reason": reason,
        "ranges": [],
    }


def _churn(files: dict[str, str], baseline: dict[str, str] | None) -> dict[str, Any]:
    if baseline is None:
        return missing(
            "not_requested", "previous-stage baseline was not supplied", "lines"
        )
    rows = []
    for path in sorted(files.keys() | baseline.keys()):
        before = baseline.get(path, "").splitlines(keepends=True)
        after = files.get(path, "").splitlines(keepends=True)
        additions = deletions = 0
        for tag, a, b, c, d in difflib.SequenceMatcher(
            None, before, after, autojunk=False
        ).get_opcodes():
            if tag != "equal":
                deletions += b - a
                additions += d - c
        rows.append(
            {"path": path, "added_lines": additions, "deleted_lines": deletions}
        )
    return {
        "state": "observed",
        "value": {
            "files": rows,
            "added_lines": sum(row["added_lines"] for row in rows),
            "deleted_lines": sum(row["deleted_lines"] for row in rows),
        },
        "unit": "lines",
        "tool": None,
        "reason": "deterministic exact-text SequenceMatcher, autojunk disabled",
        "ranges": [],
    }


def _numeric_delta(current: Any, previous: Any) -> Any:
    if type(current) in (int, float) and type(previous) in (int, float):
        return current - previous
    if isinstance(current, dict) and isinstance(previous, dict):
        result = {
            key: current[key] - previous[key]
            for key in sorted(current.keys() & previous.keys())
            if type(current[key]) in (int, float)
            and type(previous[key]) in (int, float)
        }
        return result or None
    return None


_COMPARISON_METRICS = ("lint_findings", "type_findings", "duplication")


def _tool_profile(
    value: Mapping[str, Any], *, source_files: bool = True
) -> dict[str, tuple[str, bytes]]:
    tools = value.get("tools")
    if not isinstance(tools, Mapping):
        return {}
    result: dict[str, tuple[str, bytes]] = {}
    for name, tool in tools.items():
        if not isinstance(name, str) or not isinstance(tool, Mapping):
            continue
        version = tool.get("version")
        configuration = tool.get("configuration")
        if isinstance(version, str) and isinstance(configuration, Mapping):
            kept = dict(configuration)
            if not source_files:
                kept.pop("source_files", None)
            result[name] = (version, canonical(kept))
    return result


def _analyzed_sources(value: Mapping[str, Any]) -> set[str]:
    """Source files the analyzers were told to read."""
    tools = value.get("tools")
    return {
        str(path)
        for tool in (tools.values() if isinstance(tools, Mapping) else ())
        if isinstance(tool, Mapping) and isinstance(tool.get("configuration"), Mapping)
        for path in tool["configuration"].get("source_files") or ()
    }


def _finding_items(
    value: Mapping[str, Any], metric: str
) -> list[dict[str, Any]] | None:
    metrics = value.get("metrics")
    if not isinstance(metrics, Mapping):
        return None
    measurement = metrics.get(metric)
    if not isinstance(measurement, Mapping) or measurement.get("state") != "observed":
        return None
    raw_value = measurement.get("value")
    if not isinstance(raw_value, Mapping):
        return None
    # Clone blocks are the duplication metric's findings.
    findings = raw_value.get("duplicates" if metric == "duplication" else "findings")
    if not isinstance(findings, list):
        return None
    return [dict(item) for item in findings if isinstance(item, Mapping)]


def _finding_key(value: Mapping[str, Any]) -> bytes:
    if "fragment" in value:
        return canonical(dict(value))
    keys = ("path", "line", "column", "code", "rule", "severity", "message")
    return canonical({key: value.get(key) for key in keys})


def _withheld_comparison_scope(reason: str) -> dict[str, Any]:
    return {
        "state": "withheld",
        "unchanged": None,
        "introduced": None,
        "resolved": None,
        "reason": reason,
    }


def _scope_within(
    upstream: Mapping[str, str] | None, current: Mapping[str, str] | None
) -> bool:
    """Upstream covers the candidate's paths, less files the candidate added."""
    if upstream is None or current is None:
        return upstream is current
    return bool(upstream) and upstream.items() <= current.items()


def compare_finding_scopes(
    current: Mapping[str, Any],
    upstream: Mapping[str, Any],
    *,
    current_repository_paths: Mapping[str, str] | None = None,
    upstream_repository_paths: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compare finding sets only when the pinned analyzer profile is identical."""

    profile_reason: str | None = None
    if _tool_profile(current, source_files=False) != _tool_profile(
        upstream, source_files=False
    ):
        profile_reason = "analyzer versions or configurations are not comparable"
    sources, upstream_sources = _analyzed_sources(current), _analyzed_sources(upstream)
    added_files = (
        current_repository_paths != upstream_repository_paths
        or sources != upstream_sources
    )
    if not upstream_sources <= sources or not _scope_within(
        upstream_repository_paths, current_repository_paths
    ):
        profile_reason = "repository source path scopes are not comparable"
    scopes: dict[str, Any] = {}
    for metric in _COMPARISON_METRICS:
        current_items = _finding_items(current, metric)
        upstream_items = _finding_items(upstream, metric)
        if profile_reason is not None:
            scopes[metric] = _withheld_comparison_scope(profile_reason)
            continue
        if current_items is None or upstream_items is None:
            scopes[metric] = _withheld_comparison_scope(
                "one or both analyzer scopes are unavailable"
            )
            continue
        current_by_key = {_finding_key(item): item for item in current_items}
        upstream_by_key = {_finding_key(item): item for item in upstream_items}
        scopes[metric] = {
            "state": "comparable",
            "unchanged": [
                current_by_key[key]
                for key in sorted(current_by_key.keys() & upstream_by_key.keys())
            ],
            "introduced": [
                current_by_key[key]
                for key in sorted(current_by_key.keys() - upstream_by_key.keys())
            ],
            "resolved": [
                upstream_by_key[key]
                for key in sorted(upstream_by_key.keys() - current_by_key.keys())
            ],
            "reason": "same pinned analyzer versions and configurations; files the "
            "submission added have no upstream findings"
            if added_files
            else "same pinned analyzer versions, configurations and source path scope",
        }
    comparable = any(scope["state"] == "comparable" for scope in scopes.values())
    return {
        "schema_version": UPSTREAM_COMPARISON_SCHEMA,
        "state": "comparable" if comparable else "withheld",
        "scopes": scopes,
        "profile_digest": digest(
            canonical(
                {
                    "tools": {
                        name: {
                            "version": version,
                            "configuration": configuration.decode(),
                        }
                        for name, (version, configuration) in sorted(
                            _tool_profile(current).items()
                        )
                    },
                    "repository_paths": dict(current_repository_paths or {}),
                }
            )
        ),
    }


def _repository_profile(
    *,
    language: str,
    repository_paths: Mapping[str, str],
    support_paths: Mapping[str, str] | list[str] | tuple[str, ...],
    config_paths: Mapping[str, str] | list[str] | tuple[str, ...],
) -> dict[str, Any]:
    support = sorted(
        support_paths.values() if isinstance(support_paths, Mapping) else support_paths
    )
    config = sorted(
        config_paths.values() if isinstance(config_paths, Mapping) else config_paths
    )
    profile = {
        "schema_version": REPOSITORY_PROFILE_SCHEMA,
        "name": REPOSITORY_SELECTION_PROFILE,
        "language": language,
        "source_paths": dict(sorted(repository_paths.items())),
        "support_files": support,
        "config_files": config,
        "network": "disabled",
        "candidate_config_execution": "disabled",
        "plugins": "disabled",
    }
    profile["id"] = digest(
        canonical({key: value for key, value in profile.items() if key != "id"})
    )
    return profile


def _validate_repository_profile(value: Any, record: Mapping[str, Any]) -> None:
    if not isinstance(value, Mapping) or set(value) != {
        "schema_version",
        "name",
        "language",
        "source_paths",
        "support_files",
        "config_files",
        "network",
        "candidate_config_execution",
        "plugins",
        "id",
    }:
        raise ValueError("invalid repository analysis profile")
    if value["schema_version"] != REPOSITORY_PROFILE_SCHEMA:
        raise ValueError("unsupported repository analysis profile")
    if value["name"] != REPOSITORY_SELECTION_PROFILE:
        raise ValueError("invalid repository analysis profile name")
    _text(value["language"], "repository profile language")
    if value["language"] != record["language"]:
        raise ValueError("repository profile language mismatch")
    paths = value["source_paths"]
    if not isinstance(paths, Mapping) or set(paths) != set(record["files"]):
        raise ValueError("repository profile source path bijection mismatch")
    actual: list[str] = []
    for logical, path in paths.items():
        _text(logical, "repository logical path")
        _text(path, "repository actual path")
        if not _PATH.fullmatch(path):
            raise ValueError("unsafe repository actual path")
        actual.append(path)
    if len(set(actual)) != len(actual):
        raise ValueError("repository source path mapping is not bijective")
    for key in ("support_files", "config_files"):
        values = value[key]
        if not isinstance(values, list) or any(
            not isinstance(item, str) or not _PATH.fullmatch(item) for item in values
        ):
            raise ValueError("invalid repository support/config paths")
    if set(actual) & (set(value["support_files"]) | set(value["config_files"])):
        raise ValueError("repository source/support/config paths overlap")
    if (
        value["network"] != "disabled"
        or value["candidate_config_execution"] != "disabled"
        or value["plugins"] != "disabled"
    ):
        raise ValueError("repository analyzer safety profile is not disabled")
    expected_id = digest(canonical({key: value[key] for key in value if key != "id"}))
    if value["id"] != expected_id:
        raise ValueError("repository analysis profile identity mismatch")


def _validate_collection_binding(
    collection: Any,
    receipt: Mapping[str, Any],
    *,
    label: str,
) -> None:
    if not isinstance(collection, Mapping):
        raise ValueError(f"invalid {label} collection")  # noqa: TRY004
    collection_tools = collection.get("tools")
    receipt_tools = receipt.get("tools")
    if not isinstance(collection_tools, Mapping) or not isinstance(
        receipt_tools, Mapping
    ):
        raise ValueError(f"invalid {label} analyzer tools")  # noqa: TRY004
    if set(collection_tools) != set(receipt_tools):
        raise ValueError(f"{label} tool observation coverage mismatch")
    for name, tool in collection_tools.items():
        if (
            not isinstance(name, str)
            or not isinstance(tool, Mapping)
            or set(tool)
            != {
                "version",
                "configuration",
                "output",
            }
        ):
            raise ValueError(f"invalid {label} tool observation")
        expected = receipt_tools.get(name)
        if not isinstance(expected, Mapping) or any(
            tool[key] != expected.get(key)
            for key in ("version", "configuration", "output")
        ):
            raise ValueError(f"{label} tool observation mismatch")

    collection_metrics = collection.get("metrics")
    receipt_metrics = receipt.get("metrics")
    if not isinstance(collection_metrics, Mapping) or not isinstance(
        receipt_metrics, Mapping
    ):
        raise ValueError(f"invalid {label} metric observations")  # noqa: TRY004
    for name, measurement in collection_metrics.items():
        if name not in receipt_metrics or receipt_metrics[name] != measurement:
            raise ValueError(f"{label} metric observation mismatch")


def _validate_upstream_comparison(value: Any) -> None:
    if not isinstance(value, Mapping) or set(value) != {
        "schema_version",
        "state",
        "baseline_receipt_id",
        "baseline_source_digest",
        "profile_digest",
        "scopes",
        "limitations",
    }:
        raise ValueError("invalid upstream comparison")
    if value["schema_version"] != UPSTREAM_COMPARISON_SCHEMA:
        raise ValueError("unsupported upstream comparison")
    if value["state"] not in {"comparable", "withheld", "unavailable"}:
        raise ValueError("invalid upstream comparison state")
    for key in ("baseline_receipt_id", "baseline_source_digest", "profile_digest"):
        if value[key] is not None and (
            not isinstance(value[key], str) or not _DIGEST.fullmatch(value[key])
        ):
            raise ValueError("invalid upstream comparison identity")
    scopes = value["scopes"]
    if not isinstance(scopes, Mapping) or set(scopes) != set(_COMPARISON_METRICS):
        raise ValueError("invalid upstream comparison scopes")
    for scope in scopes.values():
        if not isinstance(scope, Mapping) or set(scope) != {
            "state",
            "unchanged",
            "introduced",
            "resolved",
            "reason",
        }:
            raise ValueError("invalid upstream comparison scope")
        if scope["state"] not in {"comparable", "withheld"}:
            raise ValueError("invalid upstream comparison scope state")
        if scope["state"] == "withheld":
            if any(
                scope[key] is not None
                for key in ("unchanged", "introduced", "resolved")
            ):
                raise ValueError("withheld comparison scope contains findings")
        elif any(
            not isinstance(scope[key], list)
            for key in ("unchanged", "introduced", "resolved")
        ):
            raise ValueError("comparable comparison scope is malformed")
        _text(scope["reason"], "upstream comparison reason")
    if not isinstance(value["limitations"], list) or any(
        not isinstance(item, str) for item in value["limitations"]
    ):
        raise ValueError("invalid upstream comparison limitations")
    comparable = any(scope["state"] == "comparable" for scope in scopes.values())
    if (value["state"] == "comparable") != comparable:
        raise ValueError("upstream comparison state is inconsistent with scopes")


def build_receipt(
    *,
    files: dict[str, str],
    language: str,
    context: dict[str, str],
    collection: dict[str, Any],
    baseline: dict[str, str] | None = None,
    baseline_collection: dict[str, Any] | None = None,
    baseline_receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if baseline_receipt is not None:
        if baseline is None or baseline_collection is None:
            raise ValueError(
                "baseline receipt requires source and analyzer observations"
            )
        validate_receipt(baseline_receipt, files=baseline)
        _validate_collection_binding(
            baseline_collection, baseline_receipt, label="baseline"
        )
    selected, excluded = select_sources(files, language)
    previous = select_sources(baseline, language)[0] if baseline is not None else None
    tools = {}
    for name, tool in collection["tools"].items():
        _object(tool, {"version", "configuration", "output"}, "collected tool")
        tools[name] = {
            **deepcopy(tool),
            "configuration_digest": digest(canonical(tool["configuration"])),
            "normalized_output_digest": digest(canonical(tool["output"])),
        }
    measurements = deepcopy(collection["metrics"])
    for name in METRICS:
        if name not in measurements:
            deferred = name in {"coverage", "mutation", "maintainability_index"}
            measurements[name] = missing(
                "not_requested" if deferred else "unsupported",
                "outside static profile"
                if deferred
                else "no verified analyzer observation for this metric",
            )
    deltas = {}
    for name, measurement in measurements.items():
        prior = (baseline_collection or {}).get("metrics", {}).get(name, {})
        current_tool = measurement.get("tool")
        prior_tool = prior.get("tool")
        same_tool = (
            current_tool == prior_tool
            and current_tool in collection["tools"]
            and collection["tools"][current_tool].get("version")
            == (baseline_collection or {})
            .get("tools", {})
            .get(prior_tool, {})
            .get("version")
            and collection["tools"][current_tool].get("configuration")
            == (baseline_collection or {})
            .get("tools", {})
            .get(prior_tool, {})
            .get("configuration")
        )
        value = (
            _numeric_delta(measurement["value"], prior.get("value"))
            if measurement["state"] == prior.get("state") == "observed"
            and measurement["unit"] == prior.get("unit")
            and same_tool
            else None
        )
        deltas[name] = {
            "state": "observed" if value is not None else "not_requested",
            "value": value,
            "unit": measurement["unit"],
            "tool": current_tool if value is not None else None,
            "reason": "current minus previous-stage comparable numeric summary"
            if value is not None
            else "no comparable observed numeric baseline",
            "ranges": [],
        }
    records = _file_records(files)
    baseline_records = _file_records(baseline) if baseline is not None else None
    result = {
        "schema_version": SCHEMA_VERSION,
        "context": deepcopy(context),
        "language": language,
        "files": records,
        "source_digest": _tree_digest(records),
        "baseline_files": baseline_records,
        "baseline_receipt_id": baseline_receipt["id"]
        if baseline_receipt is not None
        else None,
        "baseline_analysis_digest": digest(
            canonical({key: baseline_collection[key] for key in ("tools", "metrics")})
        )
        if baseline_collection is not None
        else None,
        "baseline_digest": _tree_digest(baseline_records)
        if baseline_records is not None
        else None,
        "selection": {
            "profile": SELECTION_PROFILE,
            "included": sorted(selected),
            "excluded": excluded,
        },
        "tools": tools,
        "metrics": measurements,
        "churn": _churn(selected, previous),
        "deltas": deltas,
        "limitations": [
            "Raw language/tool-specific observations, not calibrated quality ratings or correctness gates.",
            "Lexical metrics do not establish semantic correctness or cross-language equivalence.",
            "Raw invocation logs are separately bound by the collection artifact; normalized output digests bind repeatable evidence.",
        ],
    }
    result["id"] = digest(canonical(result))
    validate_receipt(result, files=files, context=context)
    return result


def build_repository_receipt(
    *,
    files: dict[str, str],
    language: str,
    context: dict[str, str],
    collection: dict[str, Any],
    repository_paths: Mapping[str, str],
    support_paths: list[str] | tuple[str, ...] = (),
    config_paths: list[str] | tuple[str, ...] = (),
    baseline: dict[str, str] | None = None,
    baseline_collection: dict[str, Any] | None = None,
    baseline_receipt: dict[str, Any] | None = None,
    upstream_files: dict[str, str] | None = None,
    upstream_collection: dict[str, Any] | None = None,
    upstream_receipt: dict[str, Any] | None = None,
    upstream_repository_paths: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build a repository-layout receipt around the unchanged v1 calculations."""

    result = build_receipt(
        files=files,
        language=language,
        context=context,
        collection=collection,
        baseline=baseline,
        baseline_collection=baseline_collection,
        baseline_receipt=baseline_receipt,
    )
    profile = _repository_profile(
        language=language,
        repository_paths=repository_paths,
        support_paths=support_paths,
        config_paths=config_paths,
    )
    if (
        upstream_files is None
        or upstream_collection is None
        or upstream_receipt is None
    ):
        scopes = {
            metric: _withheld_comparison_scope(
                "pinned upstream analyzer evidence was not supplied"
            )
            for metric in _COMPARISON_METRICS
        }
        comparison = {
            "schema_version": UPSTREAM_COMPARISON_SCHEMA,
            "state": "unavailable",
            "baseline_receipt_id": None,
            "baseline_source_digest": None,
            "profile_digest": None,
            "scopes": scopes,
            "limitations": [
                "Pinned upstream source and same-profile analyzer evidence were not retained."
            ],
        }
    else:
        validate_receipt(upstream_receipt, files=upstream_files)
        if upstream_receipt["context"] != context:
            raise ValueError("upstream receipt context mismatch")
        if upstream_receipt["language"] != language:
            raise ValueError("upstream receipt language mismatch")
        _validate_collection_binding(
            upstream_collection, upstream_receipt, label="upstream"
        )
        if (
            not isinstance(upstream_repository_paths, Mapping)
            or set(upstream_repository_paths) != set(upstream_receipt["files"])
            or not _scope_within(upstream_repository_paths, repository_paths)
        ):
            raise ValueError("upstream repository path scope mismatch")
        comparison = compare_finding_scopes(
            collection,
            upstream_collection,
            current_repository_paths=repository_paths,
            upstream_repository_paths=upstream_repository_paths,
        )
        comparison.update(
            {
                "baseline_receipt_id": upstream_receipt["id"],
                "baseline_source_digest": upstream_receipt["source_digest"],
                "limitations": [
                    "Finding changes are diagnostic only and do not alter functional grading or eligibility.",
                    "Only scopes with observed findings and identical analyzer profiles are compared.",
                ],
            }
        )
    result = deepcopy(result)
    result["schema_version"] = REPOSITORY_SCHEMA_VERSION
    result["analysis_profile"] = profile
    result["upstream_comparison"] = comparison
    result["limitations"] = list(result["limitations"]) + [
        "Repository-aware profile preserves logical receipt aliases while executing analyzers against explicitly bound actual paths.",
        "Candidate configuration and plugins are retained as inert context; analyzer network access remains disabled.",
    ]
    result["id"] = digest(
        canonical({key: value for key, value in result.items() if key != "id"})
    )
    validate_receipt(result, files=files, context=context)
    return result


def _validate_records(records: Any) -> None:
    if not isinstance(records, dict) or len(records) > 256:
        raise ValueError("invalid source records")
    for path, item in records.items():
        if not isinstance(path, str) or not _PATH.fullmatch(path):
            raise ValueError("invalid source path")
        _object(item, {"digest", "lines"}, "source record")
        if (
            not isinstance(item["digest"], str)
            or not _DIGEST.fullmatch(item["digest"])
            or type(item["lines"]) is not int
            or item["lines"] < 0
        ):
            raise ValueError("invalid source record identity or line count")


def _validate_metric(value: Any, record: dict[str, Any]) -> None:
    _object(value, _METRIC_KEYS, "metric")
    if value["state"] not in STATES:
        raise ValueError("invalid metric state")
    _text(value["unit"], "metric unit")
    _text(value["reason"], "metric reason")
    if value["state"] != "observed" and value["value"] is not None:
        raise ValueError("missing metric cannot have a measured value")
    if value["state"] == "observed" and value["value"] is None:
        raise ValueError("observed metric must have a value")
    if value["tool"] is not None and value["tool"] not in record["tools"]:
        raise ValueError("unknown metric tool")
    if not isinstance(value["ranges"], list) or len(value["ranges"]) > 10000:
        raise ValueError("invalid source ranges")
    for span in value["ranges"]:
        _object(span, {"path", "start_line", "end_line"}, "source range")
        if (
            span["path"] not in record["selection"]["included"]
            or type(span["start_line"]) is not int
            or type(span["end_line"]) is not int
            or not 1
            <= span["start_line"]
            <= span["end_line"]
            <= record["files"][span["path"]]["lines"]
        ):
            raise ValueError("invalid source range")


def validate_receipt(
    record: Any,
    *,
    files: dict[str, str] | None = None,
    context: dict[str, str] | None = None,
    source_digest: str | None = None,
) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError("invalid language receipt fields")  # noqa: TRY004
    schema_version = record.get("schema_version")
    keys = (
        _REPOSITORY_RECEIPT_KEYS
        if schema_version == REPOSITORY_SCHEMA_VERSION
        else _RECEIPT_KEYS
    )
    _object(record, keys, "language receipt")
    encoded = canonical(record)
    if len(encoded) > 8388608:
        raise ValueError("language receipt size exceeded")
    if record["id"] != digest(
        canonical({key: value for key, value in record.items() if key != "id"})
    ):
        raise ValueError("language receipt identity mismatch")
    if record["schema_version"] not in {SCHEMA_VERSION, REPOSITORY_SCHEMA_VERSION}:
        raise ValueError("unsupported language receipt version")
    _object(record["context"], _CONTEXT_KEYS, "context")
    for value in record["context"].values():
        _text(value, "context identity")
    _text(record["language"], "language")
    if context is not None and record["context"] != context:
        raise ValueError("language receipt context mismatch")
    _validate_records(record["files"])
    if record["source_digest"] != _tree_digest(record["files"]):
        raise ValueError("source identity mismatch")
    if files is not None and record["files"] != _file_records(files):
        raise ValueError("source content mismatch")
    if source_digest is not None:
        expected = (
            next(iter(record["files"].values()))["digest"]
            if len(record["files"]) == 1
            else record["source_digest"]
        )
        if source_digest != expected:
            raise ValueError("source digest mismatch")
    for key in ("baseline_receipt_id", "baseline_analysis_digest"):
        if record[key] is not None and (
            not isinstance(record[key], str) or not _DIGEST.fullmatch(record[key])
        ):
            raise ValueError("invalid baseline provenance identity")
        if record[key] is not None and record["baseline_files"] is None:
            raise ValueError("baseline provenance without source")
    if record["baseline_files"] is None:
        if record["baseline_digest"] is not None:
            raise ValueError("baseline identity mismatch")
    else:
        _validate_records(record["baseline_files"])
        if record["baseline_digest"] != _tree_digest(record["baseline_files"]):
            raise ValueError("baseline identity mismatch")
    selection = _object(
        record["selection"], {"profile", "included", "excluded"}, "selection"
    )
    if (
        selection["profile"] != SELECTION_PROFILE
        or not isinstance(selection["included"], list)
        or not isinstance(selection["excluded"], dict)
    ):
        raise ValueError("invalid selection profile")
    included, excluded = select_sources(
        {path: "" for path in record["files"]}, record["language"]
    )
    if selection["included"] != sorted(included) or selection["excluded"] != excluded:
        raise ValueError("source selection mismatch")
    if not isinstance(record["tools"], dict) or len(record["tools"]) > 20:
        raise ValueError("invalid tools")
    for name, tool in record["tools"].items():
        _text(name, "tool name")
        _object(
            tool,
            {
                "version",
                "configuration",
                "output",
                "configuration_digest",
                "normalized_output_digest",
            },
            "tool",
        )
        _text(tool["version"], "tool version")
        unavailable = (
            tool["version"] == "unknown"
            and isinstance(tool["output"], dict)
            and tool["output"].get("state") == "error"
        )
        if not unavailable and not re.fullmatch(
            r"(?:go)?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?", tool["version"]
        ):
            raise ValueError("tool version must be pinned")
        if (
            not isinstance(tool["configuration"], dict)
            or not isinstance(tool["output"], dict)
            or tool["configuration_digest"] != digest(canonical(tool["configuration"]))
            or tool["normalized_output_digest"] != digest(canonical(tool["output"]))
        ):
            raise ValueError("tool configuration/output digest mismatch")
    for key in ("metrics", "deltas"):
        _object(record[key], set(METRICS), key)
        for measurement in record[key].values():
            _validate_metric(measurement, record)
            tool = record["tools"].get(measurement["tool"])
            if (
                measurement["state"] == "observed"
                and tool
                and tool["version"] == "unknown"
            ):
                raise ValueError("observed metric requires a pinned tool version")
    _validate_metric(record["churn"], record)
    if not isinstance(record["limitations"], list) or any(
        not isinstance(item, str) for item in record["limitations"]
    ):
        raise ValueError("invalid limitations")
    if record["schema_version"] == REPOSITORY_SCHEMA_VERSION:
        _validate_repository_profile(record["analysis_profile"], record)
        _validate_upstream_comparison(record["upstream_comparison"])
    return record


def collection_artifact(
    receipt: dict[str, Any], collection: dict[str, Any]
) -> dict[str, Any]:
    validate_receipt(receipt)
    outputs = deepcopy(collection["raw_outputs"])
    if set(outputs) != set(receipt["tools"]):
        raise ValueError("raw output tool coverage mismatch")
    for name, output in outputs.items():
        _object(output, {"stdout", "stderr", "returncode"}, "raw output")
        if (
            not isinstance(output["stdout"], str)
            or not isinstance(output["stderr"], str)
            or (
                type(output["returncode"]) is not int
                and not (
                    output["returncode"] is None
                    and receipt["tools"][name]["output"].get("state") == "error"
                )
            )
        ):
            raise ValueError("invalid raw output")
    result = {
        "schema_version": "language-analyzer-collection-v1",
        "receipt_id": receipt["id"],
        "raw_outputs": outputs,
        "raw_output_digests": {
            name: digest(canonical(output)) for name, output in outputs.items()
        },
        "normalized_output_digests": {
            name: tool["normalized_output_digest"]
            for name, tool in receipt["tools"].items()
        },
    }
    result["id"] = digest(canonical(result))
    return result


def evidence_projection(receipt: dict[str, Any]) -> dict[str, Any]:
    """One evaluator-only projection for HTML and blinded citation text."""
    validate_receipt(receipt)
    result = {
        "receipt_id": receipt["id"],
        "language": receipt["language"],
        "source_digest": receipt["source_digest"],
        "baseline_digest": receipt["baseline_digest"],
        "tools": {
            name: {
                "version": tool["version"],
                "configuration_digest": tool["configuration_digest"],
                "normalized_output_digest": tool["normalized_output_digest"],
            }
            for name, tool in receipt["tools"].items()
        },
        "metrics": deepcopy(receipt["metrics"]),
        "deltas": deepcopy(receipt["deltas"]),
        "churn": deepcopy(receipt["churn"]),
        "limitations": list(receipt["limitations"]),
    }
    if receipt["schema_version"] == REPOSITORY_SCHEMA_VERSION:
        result["analysis_profile"] = deepcopy(receipt["analysis_profile"])
        result["upstream_comparison"] = deepcopy(receipt["upstream_comparison"])
    return result


def evidence_text(receipt: dict[str, Any]) -> str:
    """Stable one-record-per-line metric evidence suitable for bounded citations."""
    projection = evidence_projection(receipt)
    lines = [
        "Static metric evidence. Use alongside source, never automatically prefer lower LOC or complexity."
    ]
    for key in (
        "receipt_id",
        "language",
        "source_digest",
        "baseline_digest",
        "tools",
        "analysis_profile",
        "upstream_comparison",
    ):
        if key not in projection:
            continue
        lines.append(key + ": " + canonical(projection[key]).decode())
    for name in METRICS:
        lines.append(name + ": " + canonical(projection["metrics"][name]).decode())
        lines.append(name + " delta: " + canonical(projection["deltas"][name]).decode())
    lines.append("churn: " + canonical(projection["churn"]).decode())
    lines.extend(projection["limitations"])
    return "\n".join(lines) + "\n"
