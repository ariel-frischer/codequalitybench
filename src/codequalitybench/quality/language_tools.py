"""Contained, versioned static-analyzer adapters for selected source trees."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tokenize
import tomllib
from collections.abc import Iterable, Mapping
from importlib import metadata
from pathlib import Path, PurePosixPath
from typing import Any

from codequalitybench.quality._language_runner import (
    ContainedResult,
    run_contained,
    validate_relative_path,
)

_TOOL_VERSIONS = {
    "pygount": "3.2.0",
    "lizard": "1.24.0",
    "jscpd": "5.2.0",
    "ruff": "0.16.4",
    "mypy": "2.3.1",
    "biome": "2.5.12",
    "typescript": "7.0.2",
    "go": "go1.25.10",
}

_PYTHON_DISTRIBUTIONS = {
    "pygount": "pygount",
    "lizard": "lizard",
    "ruff": "ruff",
    "mypy": "mypy",
}
_NODE_PACKAGES = {
    "jscpd": "jscpd",
    "biome": "@biomejs/biome",
    "typescript": "typescript",
}

_CORE_METRICS = (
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
)

_LANGUAGE_ALIASES = {
    "py": "python",
    "python": "python",
    "go": "go",
    "ts": "typescript",
    "tsx": "typescript",
    "typescript": "typescript",
}
_LANGUAGE_SUFFIXES = {
    "python": (".py",),
    "go": (".go",),
    "typescript": (".ts",),
}
_EXCLUDED_PARTS = frozenset(
    {
        ".git",
        "__pycache__",
        "generated",
        "node_modules",
        "third_party",
        "vendor",
    }
)
_ROOT_EXCLUDED_PARTS = frozenset({"build", "dist"})
_MAX_SOURCE_FILES = 256
_MAX_SOURCE_BYTES = 8 * 1024 * 1024
_MAX_DIAGNOSTICS = 1000
REPOSITORY_ANALYSIS_PROFILE = "repository-aware-v1"
REPOSITORY_ANALYSIS_PROFILE_SCHEMA = "repository-aware-analysis-profile-v1"

_DIAGNOSTIC_RE = re.compile(
    r"^(?P<path>[^:\n]+):(?P<line>\d+)(?::(?P<column>\d+))?(?::\s*)?(?P<message>.*)$"
)


def _metric(
    state: str,
    value: Any = None,
    *,
    unit: str,
    tool: str | None,
    reason: str,
    ranges: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    return {
        "state": state,
        "value": value,
        "unit": unit,
        "tool": tool,
        "reason": reason,
        "ranges": list(ranges),
    }


def _base_metrics() -> dict[str, dict[str, Any]]:
    units = {
        "physical_loc": "lines",
        "source_loc": "lines",
        "comment_loc": "lines",
        "blank_loc": "lines",
        "file_size": "bytes",
        "function_size": "lines",
        "cyclomatic_complexity": "complexity",
        "nesting_depth": "levels",
        "duplication": "percent",
        "lint_findings": "findings",
        "type_findings": "findings",
    }
    return {
        name: _metric(
            "not_requested",
            unit=units[name],
            tool=None,
            reason="no analyzer has been selected",
        )
        for name in _CORE_METRICS
    }


def _set_unsupported(metrics: dict[str, dict[str, Any]], reason: str) -> None:
    for item in metrics.values():
        item.update(state="unsupported", reason=reason)


def _is_excluded(path: str) -> bool:
    parts = Path(path).parts
    return bool(
        _EXCLUDED_PARTS.intersection(parts)
        or (parts and parts[0] in _ROOT_EXCLUDED_PARTS)
        or ".generated." in path
    )


def _source_files(files: Mapping[str, str], language: str) -> dict[str, str]:
    suffixes = _LANGUAGE_SUFFIXES[language]
    return {
        path: content
        for path, content in files.items()
        if path.endswith(suffixes) and not _is_excluded(path)
    }


def _workspace_paths(paths: Iterable[str]) -> list[str]:
    return [f"/workspace/{path}" for path in sorted(paths)]


_RUFF_CONFIG_FILES = (".ruff.toml", "ruff.toml", "pyproject.toml")
_RULE_CODE = re.compile(r"[A-Z]+[0-9]*")


def _ruff_repository_settings(config: Mapping[str, str]) -> dict[str, Any]:
    """Line length and ignored rules from the repository's pinned Ruff settings.

    Only these declarative values are taken. The rule families stay pinned and
    the file itself is never handed to Ruff, so nothing it names is executed.
    """
    for name in _RUFF_CONFIG_FILES:
        if name not in config:
            continue
        try:
            table: Any = tomllib.loads(config[name])
        except tomllib.TOMLDecodeError:
            return {}
        if name == "pyproject.toml":
            tool = table.get("tool")
            table = tool.get("ruff") if isinstance(tool, dict) else None
        if not isinstance(table, dict):
            continue
        lint = table.get("lint")
        settings: dict[str, Any] = {}
        length = table.get("line-length")
        if type(length) is int and 1 <= length <= 320:
            settings["line_length"] = length
        ignored = sorted(
            {
                code
                for scope in (table, lint if isinstance(lint, dict) else {})
                for key in ("ignore", "extend-ignore")
                if isinstance(scope.get(key), list)
                for code in scope[key]
                if isinstance(code, str) and _RULE_CODE.fullmatch(code)
            }
        )
        if ignored:
            settings["ignore"] = ignored
        return settings
    return {}


def python_code_view(text: str) -> tuple[str, list[int]]:
    """Python source without comments, docstrings and blank lines.

    Returns the remaining text and the original line number of each kept line.
    A string that is a statement of its own counts as a docstring. Source that
    does not tokenize is returned unchanged.
    """
    lines = io.StringIO(text).readlines()
    dropped: set[int] = set()
    comment_start: dict[int, int] = {}
    try:
        statement_start = True
        strings: list[tokenize.TokenInfo] = []
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                comment_start[token.start[0]] = token.start[1]
            elif token.type in (tokenize.NL, tokenize.INDENT, tokenize.DEDENT):
                continue
            elif token.type == tokenize.NEWLINE:
                for item in strings:
                    dropped.update(range(item.start[0], item.end[0] + 1))
                strings = []
                statement_start = True
            elif token.type == tokenize.STRING and (statement_start or strings):
                strings.append(token)
                statement_start = False
            else:
                strings = []
                statement_start = False
    except (tokenize.TokenError, SyntaxError, ValueError):
        return text, list(range(1, len(lines) + 1))
    kept: list[int] = []
    code: list[str] = []
    for number, line in enumerate(lines, 1):
        if number in dropped:
            continue
        if number in comment_start:
            line = line[: comment_start[number]]
        if line.strip():
            kept.append(number)
            code.append(line.rstrip() + "\n")
    return "".join(code), kept


def _normalize_repository_files(
    files: Mapping[str, str] | None, label: str
) -> dict[str, str]:
    if files is None:
        return {}
    if not isinstance(files, Mapping):
        raise TypeError(f"{label} must be a mapping of relative paths to UTF-8 strings")
    result: dict[str, str] = {}
    total_bytes = 0
    for path, content in files.items():
        normalized = validate_relative_path(path)
        if not isinstance(content, str):
            raise TypeError(f"{label} must map paths to UTF-8 strings")
        try:
            encoded = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"{label} contents must be valid UTF-8") from exc
        if normalized in result:
            raise ValueError(f"duplicate {label} path")
        result[normalized] = content
        total_bytes += len(encoded)
    if len(result) > _MAX_SOURCE_FILES or total_bytes > _MAX_SOURCE_BYTES:
        raise ValueError(f"{label} exceeds analyzer input bounds")
    return result


def _repository_configuration(
    source: Mapping[str, str],
    support: Mapping[str, str],
    config: Mapping[str, str],
) -> dict[str, Any]:
    return {
        "analysis_profile": REPOSITORY_ANALYSIS_PROFILE,
        "analysis_profile_schema": REPOSITORY_ANALYSIS_PROFILE_SCHEMA,
        "source_files": sorted(source),
        "support_files": sorted(support),
        "config_files": sorted(config),
        "exclusions": sorted(_EXCLUDED_PARTS),
        "root_exclusions": sorted(_ROOT_EXCLUDED_PARTS),
        "network": "disabled",
        "candidate_config_execution": "disabled",
        "plugins": "disabled",
    }


def _annotate_repository_collection(
    result: dict[str, Any],
    *,
    source: Mapping[str, str],
    support: Mapping[str, str],
    config: Mapping[str, str],
) -> dict[str, Any]:
    profile = _repository_configuration(source, support, config)
    tools = result.get("tools")
    if not isinstance(tools, dict):
        raise ValueError(  # noqa: TRY004
            "repository analyzer returned malformed tool observations"
        )
    for tool in tools.values():
        if not isinstance(tool, dict) or not isinstance(
            tool.get("configuration"), dict
        ):
            raise ValueError(  # noqa: TRY004
                "repository analyzer returned malformed tool configuration"
            )
        tool["configuration"].update(profile)
    result["analysis_profile"] = profile
    return result


def _tool_configuration(language: str, files: Mapping[str, str]) -> dict[str, Any]:
    versions = {name: _TOOL_VERSIONS[name] for name in ("pygount", "lizard", "jscpd")}
    versions["pygments"] = "2.21.0"
    if language == "python":
        versions.update(ruff=_TOOL_VERSIONS["ruff"], mypy=_TOOL_VERSIONS["mypy"])
    elif language == "go":
        versions["go"] = _TOOL_VERSIONS["go"]
    else:
        versions.update(
            biome=_TOOL_VERSIONS["biome"],
            typescript=_TOOL_VERSIONS["typescript"],
        )
    return {
        "language": language,
        "source_files": sorted(files),
        "exclusions": sorted(_EXCLUDED_PARTS),
        "root_exclusions": sorted(_ROOT_EXCLUDED_PARTS),
        "excluded_filename_patterns": ["*.generated.*"],
        "pinned_versions": versions,
        "limits": {
            "max_files": _MAX_SOURCE_FILES,
            "max_source_bytes": _MAX_SOURCE_BYTES,
            "max_diagnostics": _MAX_DIAGNOSTICS,
            "max_wall_seconds": 30,
            "max_cpu_seconds": 15,
            "max_processes": 256,
            "max_output_bytes": 4 * 1024 * 1024,
        },
    }


def _tool_configuration_for(
    name: str, configuration: Mapping[str, Any]
) -> dict[str, Any]:
    result = dict(configuration)
    language = str(configuration.get("language", ""))
    profile: dict[str, Any] = {"name": name}
    if name == "pygount":
        profile.update(
            format="json",
            output="STDOUT",
            encoding="utf-8",
            source_count_field="sourceCount",
        )
    elif name == "lizard":
        profile.update(
            language=language,
            flags=[
                "-V",
                "-E",
                "NS",
                "--csv",
                "--no-gitignore",
                "-t",
                "1",
                "-i",
                "-1",
            ],
        )
    elif name == "jscpd":
        profile.update(
            format={"python": "python", "go": "go", "typescript": "typescript"}.get(
                language, language
            ),
            reporters=["json"],
            min_lines=5,
            min_tokens=50,
            workers=1,
            no_gitignore=True,
            colors=False,
            tips=False,
            absolute=True,
            exit_code=0,
            excluded_parts=sorted(_EXCLUDED_PARTS),
            excluded_root_parts=sorted(_ROOT_EXCLUDED_PARTS),
        )
        if language == "python":
            profile.update(comments="excluded", docstrings="excluded")
    elif name == "ruff":
        profile.update(
            flags=[
                "check",
                "--isolated",
                "--output-format",
                "json",
                "--no-cache",
                "--select",
                "E,F",
            ],
            select=["E", "F"],
            isolated=True,
            fix=False,
            cache=False,
        )
        settings = result.pop("ruff_repository_settings", None)
        if settings:
            profile["repository_settings"] = settings
            if "line_length" in settings:
                profile["flags"] += ["--line-length", str(settings["line_length"])]
    elif name == "mypy":
        profile.update(
            flags=[
                "--config-file=/dev/null",
                "--output=json",
                "--no-incremental",
                "--cache-dir=/tmp/mypy-cache",
                "--follow-imports=skip",
            ],
            config_file="/dev/null",
            no_site_packages=False,
            plugins=False,
            unresolved_external_imports="typed-as-any-excluded-from-count-and-disclosed",
        )
    elif name == "biome":
        profile.update(
            flags=[
                "lint",
                "--reporter=json",
                "--no-errors-on-unmatched",
                "--vcs-enabled=false",
                "--max-diagnostics=100",
            ],
            config_content=json.dumps(
                {
                    "linter": {"enabled": True, "rules": {"recommended": True}},
                    "vcs": {"enabled": False},
                },
                separators=(",", ":"),
            ),
        )
    elif name == "typescript":
        profile.update(
            flags=[
                "--noEmit",
                "--pretty",
                "false",
                "--noErrorTruncation",
                "--strict",
                "--skipLibCheck",
                "--noResolve",
                "--module",
                "commonjs",
            ],
            compiler_options={
                "noEmit": True,
                "pretty": False,
                "noErrorTruncation": True,
                "strict": True,
                "skipLibCheck": True,
                "noResolve": True,
                "module": "commonjs",
            },
        )
    elif name == "go":
        profile.update(
            commands={
                "vet": [
                    "vet",
                    "-json",
                    "-mod=readonly",
                    "-buildvcs=false",
                    "./...",
                ],
                "build": [
                    "build",
                    "-json",
                    "-mod=readonly",
                    "-buildvcs=false",
                    "-p",
                    "1",
                    "-o",
                    "/output/analyzer.bin",
                    ".",
                ],
            },
            environment={
                "CGO_ENABLED": "0",
                "GOPROXY": "off",
                "GOSUMDB": "off",
                "GONOSUMDB": "*",
                "GOTOOLCHAIN": "local",
                "GOFLAGS": "-mod=readonly -buildvcs=false",
            },
            generated_support_files=configuration.get("generated_support_files", []),
            go_mod_content=configuration.get("go_mod_content"),
        )
    elif name == "python-syntax":
        profile.update(flags=["-I", "-c"], script=_syntax_script())
    result["profile"] = profile
    return result


def _record_tool(
    tools: dict[str, dict[str, Any]],
    raw_outputs: dict[str, dict[str, Any]],
    name: str,
    configuration: dict[str, Any],
    result: ContainedResult,
    output: dict[str, Any],
) -> None:
    version = _actual_tool_version(name)
    if result.returncode is None and output.get("state") == "error":
        version = None
    tools[name] = {
        "version": version or "unknown",
        "configuration": _tool_configuration_for(name, configuration),
        "output": output,
    }
    raw_outputs[name] = {
        "stdout": result.stdout,
        "stderr": result.stderr,
        "returncode": result.returncode,
    }


def _missing_tool(
    tools: dict[str, dict[str, Any]],
    raw_outputs: dict[str, dict[str, Any]],
    name: str,
    configuration: dict[str, Any],
    message: str,
) -> None:
    result = ContainedResult("", message, None)
    _record_tool(
        tools,
        raw_outputs,
        name,
        configuration,
        result,
        {
            "state": "error",
            "reason": message,
            "failure_class": "setup",
            "setup_diagnostics": [],
            "findings": [],
            "notes": [],
            "diagnostic_counts": {"code": 0, "setup": 0, "notes": 0},
        },
    )


def _python_distribution_version(distribution: str) -> str | None:
    try:
        return metadata.version(distribution)
    except metadata.PackageNotFoundError:
        return None


def _node_package_version(package: str) -> str | None:
    root = _node_root()
    if root is None:
        return None
    package_json = root / "node_modules" / package / "package.json"
    try:
        document = json.loads(package_json.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    version = document.get("version") if isinstance(document, dict) else None
    return version if isinstance(version, str) else None


def _actual_tool_version(name: str) -> str | None:
    if name in _PYTHON_DISTRIBUTIONS:
        return _python_distribution_version(_PYTHON_DISTRIBUTIONS[name])
    if name in _NODE_PACKAGES:
        return _node_package_version(_NODE_PACKAGES[name])
    if name == "go":
        executable = _go_executable()
        return _go_version(executable) if executable else None
    if name == "python-syntax":
        return ".".join(str(value) for value in sys.version_info[:3])
    return None


def _version_mismatch(name: str) -> str | None:
    expected = _TOOL_VERSIONS.get(name)
    if expected is None:
        return None
    actual = _actual_tool_version(name)
    if actual is None:
        return f"{name} pinned version {expected} is not installed in the task-local analyzer environment"
    if actual != expected:
        return f"{name} version mismatch: expected {expected}, found {actual}"
    if name == "pygount":
        pygments = _python_distribution_version("pygments")
        if pygments != "2.21.0":
            return f"pygount parser version mismatch: expected Pygments 2.21.0, found {pygments or 'unknown'}"
    return None


def _tool_error_reason(
    raw_outputs: Mapping[str, dict[str, Any]], name: str, fallback: str
) -> str:
    stderr = raw_outputs.get(name, {}).get("stderr")
    return str(stderr).strip() or fallback


def _runner_failure(result: ContainedResult) -> str | None:
    if result.timed_out:
        return "analyzer exceeded the wall-time bound"
    if result.output_limited:
        return "analyzer exceeded the output bound"
    if result.returncode is None:
        return "analyzer did not produce a return code"
    return None


def _path_from_output(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    path = value.replace("\\", "/")
    if "/workspace/" in path:
        path = path.split("/workspace/", 1)[1]
    elif path.startswith("workspace/"):
        path = path.removeprefix("workspace/")
    try:
        return validate_relative_path(path)
    except ValueError:
        return None


def _range(path: str | None, start: Any, end: Any = None) -> dict[str, Any] | None:
    if path is None:
        return None
    try:
        start_line = max(1, int(start))
        end_line = max(start_line, int(end if end is not None else start_line))
    except (TypeError, ValueError):
        return None
    return {"path": path, "start_line": start_line, "end_line": end_line}


def _function_ranges(functions: Iterable[dict[str, Any]]) -> Iterable[dict[str, Any]]:
    for function in functions:
        item = _range(function["path"], function["start_line"], function["end_line"])
        if item is not None:
            yield item


def _file_ranges(files: Mapping[str, str]) -> Iterable[dict[str, Any]]:
    for path, content in files.items():
        line_count = len(content.splitlines())
        if line_count:
            item = _range(path, 1, line_count)
            if item is not None:
                yield item


def _diagnostic_ranges(diagnostics: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    ranges: list[dict[str, Any]] = []
    for diagnostic in diagnostics:
        item = _range(
            _path_from_output(
                diagnostic.get("path")
                or diagnostic.get("file")
                or diagnostic.get("filename")
            ),
            diagnostic.get("line", 1),
            diagnostic.get("end_line") or diagnostic.get("line", 1),
        )
        if item is not None:
            ranges.append(item)
        if len(ranges) >= _MAX_DIAGNOSTICS:
            break
    return ranges


def _parse_json_lines(text: str) -> list[Any]:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        value = None
    if value is not None:
        return value if isinstance(value, list) else [value]
    values: list[Any] = []
    for line in text.splitlines():
        try:
            values.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return values


def _parse_json_documents(text: str) -> list[Any]:
    decoder = json.JSONDecoder()
    values: list[Any] = []
    position = 0
    while position < len(text):
        while position < len(text) and text[position].isspace():
            position += 1
        if position >= len(text):
            break
        try:
            value, end = decoder.raw_decode(text, position)
        except json.JSONDecodeError:
            position += 1
            continue
        values.append(value)
        position = end
    return values


def _normalize_diagnostic(
    *,
    path: Any,
    line: Any,
    column: Any = 1,
    message: Any = "",
    rule: Any = None,
    severity: Any = None,
    code: Any = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "path": _path_from_output(path),
        "line": max(1, int(line or 1)),
        "column": max(1, int(column or 1)),
        "message": str(message),
    }
    if rule:
        result["rule"] = str(rule)
    if severity:
        result["severity"] = str(severity).lower()
    if code:
        result["code"] = str(code)
    return result


_NOTE_SEVERITIES = frozenset({"note", "info", "information", "hint"})
_SETUP_CODES = frozenset(
    {
        "config-file",
        "import",
        "import-error",
        "import-not-found",
        "import-untyped",
    }
)


def _diagnostic_class(diagnostic: Mapping[str, Any], *, tool: str) -> str:
    severity = str(diagnostic.get("severity", "")).strip().lower()
    message = str(diagnostic.get("message", "")).strip().lower()
    code = str(diagnostic.get("code", "")).strip().lower()
    if severity in _NOTE_SEVERITIES or message.startswith("note:"):
        return "notes"
    if diagnostic.get("path") is None and tool in {"mypy", "ruff"}:
        return "setup"
    if tool == "mypy" and (
        code in _SETUP_CODES
        or "cannot find implementation or library stub" in message
        or "skipping analyzing" in message
        or "py.typed" in message
        or "configuration file" in message
        or "config file" in message
    ):
        return "setup"
    if tool == "ruff" and (
        code in {"config", "configuration"}
        or "configuration" in message
        or "unknown option" in message
        or "invalid value" in message
        or "failed to parse" in message
    ):
        return "setup"
    return "code"


def classify_diagnostics(
    diagnostics: Iterable[Mapping[str, Any]], *, tool: str
) -> dict[str, list[dict[str, Any]]]:
    """Partition native output without treating setup failures as code findings."""

    result: dict[str, list[dict[str, Any]]] = {"code": [], "setup": [], "notes": []}
    for diagnostic in diagnostics:
        if not isinstance(diagnostic, Mapping):
            continue
        item = dict(diagnostic)
        result[_diagnostic_class(item, tool=tool)].append(item)
        if sum(len(items) for items in result.values()) >= _MAX_DIAGNOSTICS:
            break
    return result


_IMPORT_MODULE_RE = re.compile(r'"([^"]+)"')


def _unresolved_external_imports(
    setup: Iterable[Mapping[str, Any]], workspace_paths: Iterable[str]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split mypy setup diagnostics into unresolved third-party imports and the rest.

    An import whose top-level module names nothing in the analyzed workspace can only
    come from a package the contained analyzer environment does not install (for
    example an optional dependency behind ``try: import ...``). mypy still checks
    every workspace file and types that module as ``Any``, exactly as
    ``--ignore-missing-imports`` would. A missing workspace-local module remains a
    setup failure.
    """
    local_names = {
        part.removesuffix(".pyi").removesuffix(".py")
        for path in workspace_paths
        for part in PurePosixPath(path).parts
    }
    external: list[dict[str, Any]] = []
    remaining: list[dict[str, Any]] = []
    for diagnostic in setup:
        item = dict(diagnostic)
        code = str(item.get("code", "")).strip().lower()
        message = str(item.get("message", ""))
        lowered = message.lower()
        module = _IMPORT_MODULE_RE.search(message)
        is_import = code in {"import-not-found", "import-untyped"} or (
            "cannot find implementation or library stub" in lowered
            or "library stubs not installed" in lowered
            or "skipping analyzing" in lowered
        )
        if (
            is_import
            and item.get("path") is not None
            and module is not None
            and module.group(1).split(".", 1)[0] not in local_names
        ):
            item["module"] = module.group(1)
            external.append(item)
        else:
            remaining.append(item)
    return external, remaining


def _diagnostic_output(
    diagnostics: Iterable[Mapping[str, Any]], *, tool: str
) -> dict[str, Any]:
    classified = classify_diagnostics(diagnostics, tool=tool)
    return {
        "findings": classified["code"],
        "setup_diagnostics": classified["setup"],
        "notes": classified["notes"],
        "diagnostic_counts": {
            "code": len(classified["code"]),
            "setup": len(classified["setup"]),
            "notes": len(classified["notes"]),
        },
    }


def _parse_text_diagnostics(text: str) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    for line in text.splitlines():
        match = _DIAGNOSTIC_RE.match(line.strip())
        if match is None:
            continue
        diagnostics.append(
            _normalize_diagnostic(
                path=match.group("path"),
                line=match.group("line"),
                column=match.group("column"),
                message=match.group("message"),
            )
        )
        if len(diagnostics) >= _MAX_DIAGNOSTICS:
            break
    return diagnostics


def _parse_typescript_diagnostics(text: str) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    pattern = re.compile(
        r"^(?P<path>.+?)\((?P<line>\d+),(?P<column>\d+)\):\s*"
        r"(?P<severity>error|warning)\s+(?P<code>TS\d+):\s*(?P<message>.*)$"
    )
    for line in text.splitlines():
        match = pattern.match(line.strip())
        if match is None:
            continue
        diagnostics.append(
            _normalize_diagnostic(
                path=match.group("path"),
                line=match.group("line"),
                column=match.group("column"),
                message=match.group("message"),
                code=match.group("code"),
                severity=match.group("severity"),
            )
        )
        if len(diagnostics) >= _MAX_DIAGNOSTICS:
            break
    return diagnostics


def _python_command(module: str, *args: str) -> list[str]:
    return [sys.executable, "-I", "-m", module, *args]


def _python_script_command(script_name: str, *args: str) -> list[str] | None:
    script = Path(sys.executable).parent / script_name
    if not script.is_file():
        return None
    return [sys.executable, "-I", script.as_posix(), *args]


def _node_root() -> Path | None:
    configured = os.environ.get("FACTORYFLOWBENCH_ANALYZER_ROOT")
    root = Path(configured) if configured else Path.cwd() / "pilot" / "analyzers"
    if not root.is_absolute():
        root = root.resolve()
    return root if root.is_dir() else None


def _node_binary(name: str) -> Path | None:
    root = _node_root()
    if root is not None:
        candidate = root / "node_modules" / ".bin" / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which(name)
    return Path(found) if found else None


def _node_executable() -> Path | None:
    found = shutil.which("node")
    return Path(found).resolve() if found else None


def _node_script(package: str, relative: str) -> Path | None:
    root = _node_root()
    if root is None:
        return None
    path = root / "node_modules" / package / relative
    return path if path.is_file() else None


def _go_version(executable: str) -> str:
    try:
        result = subprocess.run(
            [executable, "version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    parts = result.stdout.split()
    return (
        parts[2] if len(parts) >= 3 and parts[0:2] == ["go", "version"] else "unknown"
    )


def _go_executable() -> str | None:
    found = shutil.which("go")
    if found is None:
        return None
    path = Path(found)
    if "/mise/shims/" not in path.as_posix():
        return found
    mise = shutil.which("mise")
    if mise is None:
        return None
    try:
        result = subprocess.run(
            [mise, "which", "go"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    selected = result.stdout.strip()
    return selected if Path(selected).is_file() else None


def _parse_pygount(
    result: ContainedResult, paths: set[str]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    try:
        document = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {}, []
    rows: list[dict[str, Any]] = []
    for row in document.get("files", []):
        path = _path_from_output(row.get("path"))
        if path not in paths:
            continue
        rows.append(
            {
                "path": path,
                "line_count": int(row.get("lineCount", 0)),
                "source_count": int(row.get("sourceCount", 0)),
                "documentation_count": int(row.get("documentationCount", 0)),
                "empty_count": int(row.get("emptyCount", 0)),
                "state": row.get("state"),
            }
        )
    summary = {
        "files": rows,
        "total": {
            "physical_loc": sum(row["line_count"] for row in rows),
            "source_loc": sum(row["source_count"] for row in rows),
            "comment_loc": sum(row["documentation_count"] for row in rows),
            "blank_loc": sum(row["empty_count"] for row in rows),
        },
    }
    return summary, rows


def _parse_lizard(
    result: ContainedResult,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    lines = result.stdout.splitlines()
    # Lizard pads extension columns in the CSV header ("  NS  ").
    header = [name.strip() for name in next(csv.reader(lines[:1]), [])]
    reader = csv.DictReader(lines[1:], fieldnames=header)
    for raw in reader:
        try:
            path = _path_from_output(raw.get("file"))
            if path is None:
                continue
            row = {
                "path": path,
                "function": str(raw.get("function", "")),
                "start_line": int(raw.get("start", 1)),
                "end_line": int(raw.get("end", raw.get("start", 1))),
                "nloc": int(raw.get("NLOC", 0)),
                "cyclomatic": int(raw.get("CCN", 0)),
                "length": int(raw.get("length", 0)),
                "nesting": int(raw.get("NS", 0) or 0),
            }
        except (TypeError, ValueError):
            continue
        rows.append(row)
        if len(rows) >= _MAX_DIAGNOSTICS:
            break
    summary = {
        "functions": rows,
        "count": len(rows),
        "function_size": {
            "count": len(rows),
            "total": sum(row["length"] for row in rows),
            "max": max((row["length"] for row in rows), default=0),
            "distribution": sorted(row["length"] for row in rows),
        },
        "cyclomatic_complexity": {
            "count": len(rows),
            "total": sum(row["cyclomatic"] for row in rows),
            "max": max((row["cyclomatic"] for row in rows), default=0),
            "distribution": sorted(row["cyclomatic"] for row in rows),
        },
        "nesting_depth": {
            "count": len(rows),
            "total": sum(row["nesting"] for row in rows),
            "max": max((row["nesting"] for row in rows), default=0),
            "distribution": sorted(row["nesting"] for row in rows),
        },
    }
    return rows, summary


def _parse_jscpd(
    result: ContainedResult,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    report_bytes = next(
        (
            value
            for key, value in (result.output_files or {}).items()
            if key.endswith(".json")
        ),
        None,
    )
    if report_bytes is None:
        return {}, []
    try:
        report = json.loads(report_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}, []
    duplicates = report.get("duplicates", [])
    normalized: list[dict[str, Any]] = []
    ranges: list[dict[str, Any]] = []
    for duplicate in duplicates[:_MAX_DIAGNOSTICS]:
        fragments = [
            fragment
            for fragment in (
                duplicate.get("firstFile"),
                duplicate.get("secondFile"),
            )
            if isinstance(fragment, dict)
        ]
        normalized_fragments: list[dict[str, Any]] = []
        for fragment in fragments:
            path = _path_from_output(fragment.get("name") or fragment.get("file"))
            item = _range(path, fragment.get("start", 1), fragment.get("end", 1))
            if item is None:
                continue
            normalized_fragments.append(item)
            ranges.append(item)
        normalized.append(
            {
                "format": duplicate.get("format"),
                "lines": duplicate.get("lines"),
                "tokens": duplicate.get("tokens"),
                "fragment": normalized_fragments,
                "kind": duplicate.get("kind", "exact"),
            }
        )
    statistics = report.get("statistics", {})
    percentage = None
    if isinstance(statistics, dict):
        total = statistics.get("total", {})
        if isinstance(total, dict):
            percentage = total.get("percentage")
    return {
        "duplicates": normalized,
        "percentage": percentage,
        "count": len(normalized),
    }, ranges


def _invoke(
    name: str,
    command: list[str] | None,
    files: Mapping[str, str],
    configuration: dict[str, Any],
    tools: dict[str, dict[str, Any]],
    raw_outputs: dict[str, dict[str, Any]],
) -> ContainedResult | None:
    if command is None:
        _missing_tool(
            tools,
            raw_outputs,
            name,
            configuration,
            f"{name} executable is not installed in the task-local analyzer environment",
        )
        return None
    mismatch = _version_mismatch(name)
    if mismatch is not None:
        _missing_tool(tools, raw_outputs, name, configuration, mismatch)
        return None
    try:
        result = run_contained(command, files=files)
    except (OSError, RuntimeError, ValueError) as exc:
        _missing_tool(tools, raw_outputs, name, configuration, str(exc))
        return None
    return result


def _syntax_script() -> str:
    return (
        "import ast, sys\n"
        "for path in sys.argv[1:]:\n"
        "    try:\n"
        "        with open(path, encoding='utf-8') as handle:\n"
        "            ast.parse(handle.read(), filename=path)\n"
        "    except (SyntaxError, UnicodeError) as exc:\n"
        "        line = getattr(exc, 'lineno', 1) or 1\n"
        "        column = getattr(exc, 'offset', 1) or 1\n"
        "        print(f'{path}:{line}:{column}: {exc}')\n"
        "        raise SystemExit(1)\n"
    )


def _apply_failure(
    metrics: dict[str, dict[str, Any]], names: Iterable[str], reason: str
) -> None:
    for name in names:
        metrics[name].update(state="error", value=None, reason=reason, tool=None)


def _collect_python(
    source: dict[str, str],
    all_files: dict[str, str],
    ruff_settings: Mapping[str, Any] | None = None,
) -> tuple[
    dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]
]:
    metrics = _base_metrics()
    tools: dict[str, dict[str, Any]] = {}
    raw_outputs: dict[str, dict[str, Any]] = {}
    configuration = _tool_configuration("python", source)
    paths = set(source)
    command = _invoke(
        "pygount",
        _python_script_command(
            "pygount",
            "--format",
            "json",
            "--out",
            "STDOUT",
            "--encoding",
            "utf-8",
            *_workspace_paths(paths),
        ),
        all_files,
        configuration,
        tools,
        raw_outputs,
    )
    if command is None:
        _apply_failure(
            metrics,
            ("physical_loc", "source_loc", "comment_loc", "blank_loc"),
            _tool_error_reason(raw_outputs, "pygount", "Pygount is unavailable"),
        )
    else:
        output, rows = _parse_pygount(command, paths)
        failure = _runner_failure(command)
        if failure or not rows and paths:
            _apply_failure(
                metrics,
                ("physical_loc", "source_loc", "comment_loc", "blank_loc"),
                failure or "Pygount returned no file results",
            )
        else:
            total = output["total"]
            for name, key in (
                ("physical_loc", "physical_loc"),
                ("source_loc", "source_loc"),
                ("comment_loc", "comment_loc"),
                ("blank_loc", "blank_loc"),
            ):
                metrics[name] = _metric(
                    "observed",
                    total[key],
                    unit="lines",
                    tool="pygount",
                    reason="Pygount JSON line accounting",
                )
        _record_tool(tools, raw_outputs, "pygount", configuration, command, output)

    file_size = sum(len(content.encode("utf-8")) for content in source.values())
    metrics["file_size"] = _metric(
        "observed",
        file_size,
        unit="bytes",
        tool="pygount",
        reason="UTF-8 byte size of selected source files",
        ranges=_file_ranges(source),
    )

    syntax = _invoke(
        "python-syntax",
        [sys.executable, "-I", "-c", _syntax_script(), *_workspace_paths(paths)],
        all_files,
        configuration,
        tools,
        raw_outputs,
    )
    syntax_error = (
        syntax is None or _runner_failure(syntax) is not None or syntax.returncode != 0
    )
    if syntax is not None:
        syntax_diagnostics = _parse_text_diagnostics(
            syntax.stderr + "\n" + syntax.stdout
        )
        output = {"diagnostics": syntax_diagnostics}
        _record_tool(tools, raw_outputs, "python-syntax", configuration, syntax, output)
    else:
        syntax_diagnostics = []
    if syntax_error:
        reason = (
            "native Python syntax diagnostics failed; lexical analyzers are not trusted"
        )
        _apply_failure(
            metrics,
            (
                "function_size",
                "cyclomatic_complexity",
                "nesting_depth",
                "lint_findings",
                "type_findings",
            ),
            reason,
        )
    else:
        lizard = _invoke(
            "lizard",
            _python_command(
                "lizard",
                "-l",
                "python",
                "-V",
                "-E",
                "NS",
                "--csv",
                "--no-gitignore",
                "-t",
                "1",
                "-i",
                "-1",
                *_workspace_paths(paths),
            ),
            all_files,
            configuration,
            tools,
            raw_outputs,
        )
        if lizard is None:
            _apply_failure(
                metrics,
                ("function_size", "cyclomatic_complexity", "nesting_depth"),
                _tool_error_reason(raw_outputs, "lizard", "Lizard is unavailable"),
            )
        else:
            functions, output = _parse_lizard(lizard)
            failure = _runner_failure(lizard)
            if failure:
                _apply_failure(
                    metrics,
                    ("function_size", "cyclomatic_complexity", "nesting_depth"),
                    failure,
                )
            else:
                for name, key in (
                    ("function_size", "function_size"),
                    ("cyclomatic_complexity", "cyclomatic_complexity"),
                    ("nesting_depth", "nesting_depth"),
                ):
                    metrics[name] = _metric(
                        "observed",
                        output[key],
                        unit="lines"
                        if name == "function_size"
                        else "complexity"
                        if name == "cyclomatic_complexity"
                        else "levels",
                        tool="lizard",
                        reason="Lizard CSV function analysis with NS nesting extension",
                        ranges=(item for item in _function_ranges(functions)),
                    )
            _record_tool(tools, raw_outputs, "lizard", configuration, lizard, output)

        ruff_settings = dict(ruff_settings or {})
        ruff_configuration = (
            {**configuration, "ruff_repository_settings": ruff_settings}
            if ruff_settings
            else configuration
        )
        ignored = tuple(ruff_settings.get("ignore", ()))
        ruff = _invoke(
            "ruff",
            _python_command(
                "ruff",
                "check",
                "--isolated",
                "--output-format",
                "json",
                "--no-cache",
                "--select",
                "E,F",
                *(
                    ("--line-length", str(ruff_settings["line_length"]))
                    if "line_length" in ruff_settings
                    else ()
                ),
                *_workspace_paths(paths),
            ),
            all_files,
            ruff_configuration,
            tools,
            raw_outputs,
        )
        if ruff is None:
            _apply_failure(
                metrics,
                ("lint_findings",),
                _tool_error_reason(raw_outputs, "ruff", "Ruff is unavailable"),
            )
        else:
            values = _parse_json_lines(ruff.stdout)
            raw_findings = [
                _normalize_diagnostic(
                    path=value.get("filename"),
                    line=value.get("location", {}).get("row", 1),
                    column=value.get("location", {}).get("column", 1),
                    message=value.get("message", ""),
                    rule=value.get("code"),
                    severity="error",
                )
                for value in values
                if isinstance(value, dict) and value.get("filename")
            ]
            classified = classify_diagnostics(raw_findings, tool="ruff")
            findings = [
                finding
                for finding in classified["code"]
                if not (ignored and str(finding.get("rule", "")).startswith(ignored))
            ]
            setup_diagnostics = classified["setup"]
            failure = _runner_failure(ruff)
            if failure:
                _apply_failure(metrics, ("lint_findings",), failure)
            elif setup_diagnostics:
                _apply_failure(
                    metrics,
                    ("lint_findings",),
                    "Ruff setup/configuration failure: "
                    + str(setup_diagnostics[0].get("message", "unavailable")),
                )
            elif ruff.returncode != 0 and not findings:
                _apply_failure(
                    metrics,
                    ("lint_findings",),
                    "Ruff failed without parseable diagnostics",
                )
            else:
                metrics["lint_findings"] = _metric(
                    "observed",
                    {"count": len(findings), "findings": findings},
                    unit="findings",
                    tool="ruff",
                    reason="Ruff E/F rule findings"
                    + (
                        " with the repository's pinned line length and ignored rules"
                        if ruff_settings
                        else " with isolated default settings"
                    ),
                    ranges=_diagnostic_ranges(findings),
                )
            _record_tool(
                tools,
                raw_outputs,
                "ruff",
                ruff_configuration,
                ruff,
                {
                    **_diagnostic_output(raw_findings, tool="ruff"),
                    "failure_class": "setup" if setup_diagnostics else "code",
                },
            )

        mypy = _invoke(
            "mypy",
            _python_command(
                "mypy",
                "--config-file=/dev/null",
                "--output=json",
                "--no-incremental",
                "--cache-dir=/tmp/mypy-cache",
                "--follow-imports=skip",
                *_workspace_paths(paths),
            ),
            all_files,
            configuration,
            tools,
            raw_outputs,
        )
        if mypy is None:
            _apply_failure(
                metrics,
                ("type_findings",),
                _tool_error_reason(raw_outputs, "mypy", "mypy is unavailable"),
            )
        else:
            values = _parse_json_lines(mypy.stdout)
            raw_type_findings: list[dict[str, Any]] = []
            for value in values:
                if not isinstance(value, dict):
                    continue
                raw_type_findings.append(
                    _normalize_diagnostic(
                        path=value.get("file"),
                        line=value.get("line", 1),
                        column=value.get("column", 1),
                        message=value.get("message", ""),
                        code=value.get("code"),
                        severity=value.get("severity", "error"),
                    )
                )
            if not raw_type_findings:
                raw_type_findings = _parse_text_diagnostics(
                    mypy.stdout + "\n" + mypy.stderr
                )
            classified = classify_diagnostics(raw_type_findings, tool="mypy")
            type_findings = classified["code"]
            unresolved_imports, setup_diagnostics = _unresolved_external_imports(
                classified["setup"], all_files
            )
            notes = classified["notes"]
            failure = _runner_failure(mypy)
            if failure:
                _apply_failure(metrics, ("type_findings",), failure)
            elif setup_diagnostics:
                _apply_failure(
                    metrics,
                    ("type_findings",),
                    "mypy setup/config/import-environment failure: "
                    + str(setup_diagnostics[0].get("message", "unavailable")),
                )
            elif mypy.returncode != 0 and not type_findings and not unresolved_imports:
                _apply_failure(
                    metrics,
                    ("type_findings",),
                    "mypy failed without parseable diagnostics",
                )
            else:
                reason = "mypy code diagnostics; notes excluded from error count"
                if unresolved_imports:
                    modules = sorted({item["module"] for item in unresolved_imports})
                    reason += (
                        f"; {len(unresolved_imports)} unresolved third-party import(s)"
                        f" typed as Any and excluded ({', '.join(modules)})"
                    )
                metrics["type_findings"] = _metric(
                    "observed",
                    {
                        "count": len(type_findings),
                        "findings": type_findings,
                        "notes": notes,
                        "unresolved_external_imports": unresolved_imports,
                    },
                    unit="findings",
                    tool="mypy",
                    reason=reason,
                    ranges=_diagnostic_ranges(type_findings),
                )
            _record_tool(
                tools,
                raw_outputs,
                "mypy",
                configuration,
                mypy,
                {
                    **_diagnostic_output(raw_type_findings, tool="mypy"),
                    "failure_class": "setup" if setup_diagnostics else "code",
                },
            )

    _collect_duplication(
        metrics, tools, raw_outputs, "python", source, all_files, configuration
    )
    return metrics, tools, raw_outputs


def _collect_duplication(
    metrics: dict[str, dict[str, Any]],
    tools: dict[str, dict[str, Any]],
    raw_outputs: dict[str, dict[str, Any]],
    language: str,
    source: dict[str, str],
    all_files: dict[str, str],
    configuration: dict[str, Any],
) -> None:
    binary = _node_binary("jscpd")
    command = None
    node = _node_executable()
    jscpd_script = _node_script("jscpd", "run-jscpd.js")
    if binary is not None and node is not None and jscpd_script is not None:
        command = [
            node.as_posix(),
            jscpd_script.as_posix(),
            "--format",
            {"python": "python", "go": "go", "typescript": "typescript"}[language],
            "--reporters",
            "json",
            "--min-lines",
            "5",
            "--min-tokens",
            "50",
            "--workers",
            "1",
            "--no-gitignore",
            "--no-colors",
            "--no-tips",
            "--absolute",
            "--exit-code",
            "0",
            "--output",
            "/output",
            "--ignore",
            ",".join(
                [
                    *(f"**/{part}/**" for part in sorted(_EXCLUDED_PARTS)),
                    *(f"{part}/**" for part in sorted(_ROOT_EXCLUDED_PARTS)),
                ]
            ),
            *_workspace_paths(source),
        ]
    views = (
        {path: python_code_view(text) for path, text in source.items()}
        if language == "python"
        else {}
    )
    result = _invoke(
        "jscpd",
        command,
        {**all_files, **{path: view[0] for path, view in views.items()}},
        configuration,
        tools,
        raw_outputs,
    )
    if result is None:
        reason = _tool_error_reason(raw_outputs, "jscpd", "jscpd is unavailable")
        metrics["duplication"].update(state="error", reason=reason, tool="jscpd")
        return
    output, ranges = _parse_jscpd(result)
    for item in ranges:
        # Report clones at their lines in the original source.
        kept = views.get(item["path"], ("", []))[1]
        if kept:
            for key in ("start_line", "end_line"):
                item[key] = kept[min(item[key], len(kept)) - 1]
    failure = _runner_failure(result)
    if failure or not output and result.returncode != 0:
        metrics["duplication"].update(
            state="error",
            value=None,
            reason=failure or "jscpd produced no JSON report",
            tool="jscpd",
        )
    else:
        metrics["duplication"] = _metric(
            "observed",
            {
                "count": output.get("count", 0),
                "percentage": output.get("percentage", 0),
                "duplicates": output.get("duplicates", []),
            },
            unit="percent",
            tool="jscpd",
            reason="jscpd exact-token duplication with fixed 5-line/50-token thresholds"
            + (
                "; Python comments, docstrings and blank lines excluded"
                if language == "python"
                else ""
            ),
            ranges=ranges,
        )
    _record_tool(tools, raw_outputs, "jscpd", configuration, result, output)


def _collect_go(
    source: dict[str, str], all_files: dict[str, str]
) -> tuple[
    dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]
]:
    metrics = _base_metrics()
    tools: dict[str, dict[str, Any]] = {}
    raw_outputs: dict[str, dict[str, Any]] = {}
    configuration = _tool_configuration("go", source)
    native_files = {
        path: content
        for path, content in all_files.items()
        if path == "go.mod" or path in source
    }
    if "go.mod" not in native_files:
        native_files["go.mod"] = (
            "module example.com/factoryflowbench-analyzer\n\ngo 1.25\n"
        )
        configuration["generated_support_files"] = ["go.mod"]
    configuration["go_mod_content"] = native_files["go.mod"]
    go = _go_executable()
    if go is None:
        _missing_tool(
            tools, raw_outputs, "go", configuration, "go executable is not installed"
        )
        reason = _tool_error_reason(
            raw_outputs, "go", "native Go 1.25.10 toolchain is unavailable"
        )
        _apply_failure(metrics, ("lint_findings", "type_findings"), reason)
        _collect_loc_and_structural(
            metrics, tools, raw_outputs, "go", source, native_files, configuration
        )
        _collect_duplication(
            metrics, tools, raw_outputs, "go", source, native_files, configuration
        )
        _apply_failure(
            metrics,
            ("function_size", "cyclomatic_complexity", "nesting_depth"),
            "native Go syntax validation is unavailable; lexical analyzers are not trusted",
        )
        return metrics, tools, raw_outputs

    vet = _invoke(
        "go",
        [go, "vet", "-json", "-mod=readonly", "-buildvcs=false", "./..."],
        native_files,
        configuration,
        tools,
        raw_outputs,
    )
    vet_findings = _parse_go_diagnostics(vet.stdout + "\n" + vet.stderr) if vet else []
    vet_failure = _runner_failure(vet) if vet is not None else None
    if vet is None or vet_failure:
        _apply_failure(
            metrics, ("lint_findings",), vet_failure or "native Go vet unavailable"
        )
    elif vet.returncode != 0 and not vet_findings:
        _apply_failure(
            metrics, ("lint_findings",), "go vet failed without parseable diagnostics"
        )
    else:
        metrics["lint_findings"] = _metric(
            "observed",
            {"count": len(vet_findings), "findings": vet_findings},
            unit="findings",
            tool="go",
            reason="native go vet JSON diagnostics",
            ranges=_diagnostic_ranges(vet_findings),
        )

    build = _invoke(
        "go",
        [
            go,
            "build",
            "-json",
            "-mod=readonly",
            "-buildvcs=false",
            "-p",
            "1",
            "-o",
            "/output/analyzer.bin",
            ".",
        ],
        native_files,
        configuration,
        tools,
        raw_outputs,
    )
    build_findings = (
        _parse_go_diagnostics(build.stdout + "\n" + build.stderr) if build else []
    )
    build_failure = _runner_failure(build) if build is not None else None
    if build is None or build_failure:
        _apply_failure(
            metrics, ("type_findings",), build_failure or "native Go build unavailable"
        )
    elif build.returncode != 0 and not build_findings:
        _apply_failure(
            metrics, ("type_findings",), "go build failed without parseable diagnostics"
        )
    else:
        metrics["type_findings"] = _metric(
            "observed",
            {"count": len(build_findings), "findings": build_findings},
            unit="findings",
            tool="go",
            reason="native Go compiler diagnostics from bounded build",
            ranges=_diagnostic_ranges(build_findings),
        )
    combined = build or vet
    if combined is not None:
        output = {
            "vet": {
                "findings": vet_findings,
                "returncode": vet.returncode if vet else None,
            },
            "build": {
                "findings": build_findings,
                "returncode": build.returncode if build else None,
            },
            "version": _go_version(go),
        }
        tools["go"] = {
            "version": output["version"],
            "configuration": _tool_configuration_for("go", configuration),
            "output": output,
        }
        raw_outputs["go"] = {
            "stdout": (vet.stdout if vet else "")
            + "\n--- build ---\n"
            + (build.stdout if build else ""),
            "stderr": (vet.stderr if vet else "")
            + "\n--- build ---\n"
            + (build.stderr if build else ""),
            "returncode": build.returncode
            if build is not None
            else vet.returncode
            if vet is not None
            else None,
        }
    _collect_loc_and_structural(
        metrics, tools, raw_outputs, "go", source, native_files, configuration
    )
    _collect_duplication(
        metrics, tools, raw_outputs, "go", source, native_files, configuration
    )
    if build is None or build_failure is not None or build.returncode != 0:
        _apply_failure(
            metrics,
            ("function_size", "cyclomatic_complexity", "nesting_depth"),
            "native Go syntax diagnostics failed; lexical analyzers are not trusted",
        )
    return metrics, tools, raw_outputs


def _parse_go_diagnostics(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def visit(value: Any) -> None:
        if len(findings) >= _MAX_DIAGNOSTICS:
            return
        if isinstance(value, dict):
            if "message" in value:
                position = str(value.get("posn") or value.get("file") or "")
                match = re.match(r"^(.*):(\d+):(\d+)$", position)
                path = match.group(1) if match else position
                line = match.group(2) if match else value.get("line", 1)
                column = match.group(3) if match else value.get("column", 1)
                findings.append(
                    _normalize_diagnostic(
                        path=path,
                        line=line,
                        column=column,
                        message=value.get("message"),
                        code=value.get("category") or value.get("analyzer"),
                        severity="error",
                    )
                )
            for nested in value.values():
                visit(nested)
        elif isinstance(value, list):
            for nested in value:
                visit(nested)

    for item in _parse_json_documents(text):
        visit(item)
    if not findings:
        findings = _parse_text_diagnostics(text)
    return findings[:_MAX_DIAGNOSTICS]


def _collect_loc_and_structural(
    metrics: dict[str, dict[str, Any]],
    tools: dict[str, dict[str, Any]],
    raw_outputs: dict[str, dict[str, Any]],
    language: str,
    source: dict[str, str],
    all_files: dict[str, str],
    configuration: dict[str, Any],
) -> None:
    paths = set(source)
    pygount = _invoke(
        "pygount",
        _python_script_command(
            "pygount",
            "--format",
            "json",
            "--out",
            "STDOUT",
            "--encoding",
            "utf-8",
            *_workspace_paths(paths),
        ),
        all_files,
        configuration,
        tools,
        raw_outputs,
    )
    if pygount is None:
        _apply_failure(
            metrics,
            ("physical_loc", "source_loc", "comment_loc", "blank_loc"),
            _tool_error_reason(raw_outputs, "pygount", "Pygount is unavailable"),
        )
    else:
        output, rows = _parse_pygount(pygount, paths)
        total = output.get("total", {})
        if rows and not _runner_failure(pygount):
            for name, key in (
                ("physical_loc", "physical_loc"),
                ("source_loc", "source_loc"),
                ("comment_loc", "comment_loc"),
                ("blank_loc", "blank_loc"),
            ):
                metrics[name] = _metric(
                    "observed",
                    total[key],
                    unit="lines",
                    tool="pygount",
                    reason="Pygount JSON line accounting",
                )
        else:
            _apply_failure(
                metrics,
                ("physical_loc", "source_loc", "comment_loc", "blank_loc"),
                "Pygount failed to account for selected files",
            )
        _record_tool(tools, raw_outputs, "pygount", configuration, pygount, output)

    metrics["file_size"] = _metric(
        "observed",
        sum(len(content.encode("utf-8")) for content in source.values()),
        unit="bytes",
        tool="pygount",
        reason="UTF-8 byte size of selected source files",
        ranges=_file_ranges(source),
    )
    lizard = _invoke(
        "lizard",
        _python_command(
            "lizard",
            "-l",
            language,
            "-V",
            "-E",
            "NS",
            "--csv",
            "--no-gitignore",
            "-t",
            "1",
            "-i",
            "-1",
            *_workspace_paths(paths),
        ),
        all_files,
        configuration,
        tools,
        raw_outputs,
    )
    if lizard is None:
        _apply_failure(
            metrics,
            ("function_size", "cyclomatic_complexity", "nesting_depth"),
            _tool_error_reason(raw_outputs, "lizard", "Lizard is unavailable"),
        )
    else:
        functions, output = _parse_lizard(lizard)
        if _runner_failure(lizard):
            _apply_failure(
                metrics,
                ("function_size", "cyclomatic_complexity", "nesting_depth"),
                _runner_failure(lizard) or "Lizard failed",
            )
        else:
            for name, key, unit in (
                ("function_size", "function_size", "lines"),
                ("cyclomatic_complexity", "cyclomatic_complexity", "complexity"),
                ("nesting_depth", "nesting_depth", "levels"),
            ):
                metrics[name] = _metric(
                    "observed",
                    output[key],
                    unit=unit,
                    tool="lizard",
                    reason="Lizard CSV function analysis with NS nesting extension",
                    ranges=_function_ranges(functions),
                )
        _record_tool(tools, raw_outputs, "lizard", configuration, lizard, output)


def _collect_typescript(
    source: dict[str, str], all_files: dict[str, str]
) -> tuple[
    dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]
]:
    metrics = _base_metrics()
    tools: dict[str, dict[str, Any]] = {}
    raw_outputs: dict[str, dict[str, Any]] = {}
    configuration = _tool_configuration("typescript", source)
    paths = set(source)
    node = _node_executable()
    tsc_script = _node_script("typescript", "bin/tsc")
    tsc_command = None
    if node is not None and tsc_script is not None:
        tsc_command = [
            node.as_posix(),
            tsc_script.as_posix(),
            "--noEmit",
            "--pretty",
            "false",
            "--noErrorTruncation",
            "--strict",
            "--skipLibCheck",
            "--noResolve",
            "--module",
            "commonjs",
            *_workspace_paths(paths),
        ]
    typescript = _invoke(
        "typescript", tsc_command, all_files, configuration, tools, raw_outputs
    )
    ts_findings = (
        _parse_typescript_diagnostics(typescript.stdout + "\n" + typescript.stderr)
        if typescript
        else []
    )
    typescript_failure = _runner_failure(typescript) if typescript is not None else None
    syntax_error = (
        typescript is None
        or typescript_failure is not None
        or (typescript is not None and typescript.returncode != 0 and not ts_findings)
        or any(
            str(diagnostic.get("code", "")).startswith(("TS100", "TS110", "TS111"))
            for diagnostic in ts_findings
        )
    )
    if typescript is None or typescript_failure:
        _apply_failure(
            metrics,
            ("type_findings",),
            typescript_failure or "TypeScript compiler is unavailable",
        )
    elif typescript.returncode != 0 and not ts_findings:
        _apply_failure(
            metrics,
            ("type_findings",),
            "TypeScript compiler failed without parseable diagnostics",
        )
    else:
        metrics["type_findings"] = _metric(
            "observed",
            {"count": len(ts_findings), "findings": ts_findings},
            unit="findings",
            tool="typescript",
            reason="TypeScript bounded no-project diagnostics",
            ranges=_diagnostic_ranges(ts_findings),
        )
    if typescript is not None:
        _record_tool(
            tools,
            raw_outputs,
            "typescript",
            configuration,
            typescript,
            {"findings": ts_findings, "syntax_error": syntax_error},
        )

    biome = _node_binary("biome")
    biome_script = _node_script("@biomejs/biome", "bin/biome")
    biome_config = dict(all_files)
    biome_config[".factoryflowbench/biome.json"] = json.dumps(
        {
            "linter": {"enabled": True, "rules": {"recommended": True}},
            "vcs": {"enabled": False},
        },
        separators=(",", ":"),
    )
    biome_command = None
    if biome is not None and node is not None and biome_script is not None:
        biome_command = [
            node.as_posix(),
            biome_script.as_posix(),
            "lint",
            "--config-path=/workspace/.factoryflowbench/biome.json",
            "--reporter=json",
            "--no-errors-on-unmatched",
            "--vcs-enabled=false",
            "--max-diagnostics=100",
            *_workspace_paths(paths),
        ]
    biome_result = _invoke(
        "biome", biome_command, biome_config, configuration, tools, raw_outputs
    )
    biome_values = _parse_json_lines(biome_result.stdout) if biome_result else []
    biome_findings = _parse_biome_diagnostics(biome_values)
    biome_failure = _runner_failure(biome_result) if biome_result is not None else None
    if biome_result is None or biome_failure:
        _apply_failure(
            metrics,
            ("lint_findings",),
            biome_failure or "Biome executable is unavailable",
        )
    elif biome_result.returncode != 0 and not biome_findings:
        _apply_failure(
            metrics, ("lint_findings",), "Biome failed without parseable diagnostics"
        )
    elif syntax_error:
        _apply_failure(
            metrics,
            ("lint_findings",),
            "native TypeScript syntax diagnostics failed; Biome findings are not trusted",
        )
    else:
        metrics["lint_findings"] = _metric(
            "observed",
            {"count": len(biome_findings), "findings": biome_findings},
            unit="findings",
            tool="biome",
            reason="Biome fixed recommended lint profile",
            ranges=_diagnostic_ranges(biome_findings),
        )
    if biome_result is not None:
        _record_tool(
            tools,
            raw_outputs,
            "biome",
            configuration,
            biome_result,
            {"findings": biome_findings},
        )

    _collect_loc_and_structural(
        metrics, tools, raw_outputs, "typescript", source, all_files, configuration
    )
    _collect_duplication(
        metrics, tools, raw_outputs, "typescript", source, all_files, configuration
    )
    if syntax_error:
        _apply_failure(
            metrics,
            ("function_size", "cyclomatic_complexity", "nesting_depth"),
            "native TypeScript syntax diagnostics failed; lexical analyzers are not trusted",
        )
    return metrics, tools, raw_outputs


def _parse_biome_diagnostics(values: list[Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for value in values:
        if not isinstance(value, dict):
            continue
        for diagnostic in value.get("diagnostics", []):
            if not isinstance(diagnostic, dict):
                continue
            location = diagnostic.get("location", {})
            span = location.get("span", {}) if isinstance(location, dict) else {}
            path_value = location.get("path") if isinstance(location, dict) else None
            if isinstance(path_value, dict):
                path_value = path_value.get("file")
            source_code = diagnostic.get("description", diagnostic.get("message", ""))
            findings.append(
                _normalize_diagnostic(
                    path=path_value,
                    line=span.get("start", {}).get("line", 1)
                    if isinstance(span, dict)
                    else 1,
                    column=span.get("start", {}).get("column", 1)
                    if isinstance(span, dict)
                    else 1,
                    message=source_code,
                    rule=diagnostic.get("category"),
                    severity="error",
                )
            )
            if len(findings) >= _MAX_DIAGNOSTICS:
                return findings
    return findings


def collect_metrics(files: dict[str, str], language: str) -> dict[str, Any]:
    """Collect deterministic raw static metrics from already selected source files."""

    if not isinstance(files, dict):
        raise TypeError("files must be a dict of safe relative paths to UTF-8 strings")
    normalized: dict[str, str] = {}
    total_bytes = 0
    for path, content in files.items():
        safe_path = validate_relative_path(path)
        if not isinstance(content, str):
            raise TypeError("files must map paths to UTF-8 strings")
        try:
            encoded = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("source contents must be valid UTF-8") from exc
        total_bytes += len(encoded)
        normalized[safe_path] = content
    if len(normalized) > _MAX_SOURCE_FILES or total_bytes > _MAX_SOURCE_BYTES:
        raise ValueError("selected source exceeds analyzer input bounds")

    normalized_language = _LANGUAGE_ALIASES.get(str(language).strip().lower())
    metrics = _base_metrics()
    if normalized_language is None:
        _set_unsupported(metrics, f"language is unsupported: {language}")
        return {"tools": {}, "metrics": metrics, "raw_outputs": {}}
    source = _source_files(normalized, normalized_language)
    if not source:
        for item in metrics.values():
            item.update(
                state="not_requested",
                reason="no selected source files match this language",
            )
        return {"tools": {}, "metrics": metrics, "raw_outputs": {}}
    if normalized_language == "python":
        metrics, tools, raw_outputs = _collect_python(source, normalized)
    elif normalized_language == "go":
        metrics, tools, raw_outputs = _collect_go(source, normalized)
    else:
        metrics, tools, raw_outputs = _collect_typescript(source, normalized)
    return {"tools": tools, "metrics": metrics, "raw_outputs": raw_outputs}


def collect_repository_metrics(
    source_files: Mapping[str, str],
    language: str,
    *,
    support_files: Mapping[str, str] | None = None,
    config_files: Mapping[str, str] | None = None,
    pinned_config_files: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Collect source metrics with an explicit repository layout and safe support files.

    Source paths are the actual repository paths supplied by the caller. Support and
    configuration files are mounted read-only for import/config context only. The
    fixed tool commands do not load candidate configuration or plugins and the
    contained runner keeps the network disabled. ``pinned_config_files`` are the
    untouched repository's configuration files, never the submission's; Ruff
    takes its line length and ignored rules from them.
    """

    source = _normalize_repository_files(source_files, "repository source files")
    support = _normalize_repository_files(support_files, "repository support files")
    config = _normalize_repository_files(config_files, "repository config files")
    overlap = (
        (set(source) & set(support))
        | (set(source) & set(config))
        | (set(support) & set(config))
    )
    if overlap:
        raise ValueError("repository source/support/config paths must be disjoint")
    all_files = {**source, **support, **config}
    if (
        len(all_files) > _MAX_SOURCE_FILES
        or sum(len(content.encode("utf-8")) for content in all_files.values())
        > _MAX_SOURCE_BYTES
    ):
        raise ValueError("repository analyzer input exceeds bounds")

    normalized_language = _LANGUAGE_ALIASES.get(str(language).strip().lower())
    metrics = _base_metrics()
    if normalized_language is None:
        _set_unsupported(metrics, f"language is unsupported: {language}")
        return {"tools": {}, "metrics": metrics, "raw_outputs": {}}
    selected = _source_files(source, normalized_language)
    if set(selected) != set(source):
        raise ValueError("repository source files must match the declared language")
    if not selected:
        for item in metrics.values():
            item.update(
                state="not_requested",
                reason="no selected source files match this language",
            )
        return {"tools": {}, "metrics": metrics, "raw_outputs": {}}
    if normalized_language == "python":
        metrics, tools, raw_outputs = _collect_python(
            selected,
            all_files,
            _ruff_repository_settings(
                _normalize_repository_files(
                    pinned_config_files, "pinned repository config files"
                )
            ),
        )
    elif normalized_language == "go":
        metrics, tools, raw_outputs = _collect_go(selected, all_files)
    else:
        metrics, tools, raw_outputs = _collect_typescript(selected, all_files)
    return _annotate_repository_collection(
        {"tools": tools, "metrics": metrics, "raw_outputs": raw_outputs},
        source=selected,
        support=support,
        config=config,
    )


__all__ = [
    "REPOSITORY_ANALYSIS_PROFILE",
    "REPOSITORY_ANALYSIS_PROFILE_SCHEMA",
    "classify_diagnostics",
    "collect_metrics",
    "collect_repository_metrics",
]
