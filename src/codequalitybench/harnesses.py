"""Harnesses: the agent program that runs a stage, recorded as a run treatment.

Two harnesses exist. ``mini-swe-agent`` is the default for every provider
route; a result without a harness record used it. ``claude-code`` is the
unmodified Claude Code program, selected by the ``claude-code`` provider route
and always recorded as ``treatment.harness`` with the exact program version.

A Claude Code run on the Claude subscription and a mini-SWE-agent run on the
Anthropic API with the same model, effort and limits share every control
except the harness. ``control_request`` returns that shared request so the two
can be paired like instruction-set arms.
"""

from __future__ import annotations

import functools
import hashlib
import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codequalitybench.provider_routes import provider_routes

MINI_SWE_AGENT = "mini-swe-agent"
MINI_SWE_AGENT_VERSION = "2.4.6"
CLAUDE_CODE = "claude-code"
HARNESS_IDS = frozenset({MINI_SWE_AGENT, CLAUDE_CODE})
# Provider route of a harness-bound route -> the API route billing the same model.
_ROUTE_FAMILY = {CLAUDE_CODE: "anthropic"}
# Why each provider route runs its harness: a short label recorded with every
# run and shown in reports. The harness follows the route, so it differs by
# model family and cross-family results are not harness-matched.
HARNESS_REASONS = {
    CLAUDE_CODE: "Claude subscription; no API spend",
    "openrouter": "reference harness; OpenRouter key",
    "openai": "reference harness; OpenAI API key",
    "anthropic": "reference harness; Anthropic API key",
    "openai-codex": "reference harness; Codex subscription",
    "opencode-go": "reference harness; OpenCode Go subscription",
}
_REASON_MAX = 80
CLAUDE_CODE_BINARY_ENV = "FFB_CLAUDE_CODE_BINARY"
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
_CLAUDE_VERSION_OUTPUT = re.compile(r"([0-9]+\.[0-9]+\.[0-9]+) \(Claude Code\)\s*\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class HarnessError(ValueError):
    """Raised when a harness binary or recorded harness identity is unusable."""


def harness_for(provider: str) -> str:
    """The harness a provider route runs."""
    return CLAUDE_CODE if provider == CLAUDE_CODE else MINI_SWE_AGENT


def instruction_delivery(harness: str) -> str:
    """How an instruction set reaches the agent under ``harness``.

    Claude Code reads ``CLAUDE.md`` memory files, not a prompt prefix.
    """
    return "claude-md" if harness == CLAUDE_CODE else "task-prompt-prefix"


def control_request(request: Mapping[str, Any]) -> dict[str, Any]:
    """The request with a harness-bound route replaced by its API route."""
    family = _ROUTE_FAMILY.get(str(request.get("provider")))
    if family is None:
        return dict(request)
    return {
        **request,
        "provider": family,
        "authentication": provider_routes()[family],
    }


def harness_reason(provider: str) -> str:
    """The recorded reason ``provider``'s route runs its harness."""
    return HARNESS_REASONS[provider]


def harness_selection(provider: str, version: str | None) -> dict[str, Any]:
    """Every run's harness record: program, version and the route's reason.

    ``version`` is ``None`` only in a preview of a Claude Code run, before the
    binary is resolved.
    """
    harness = harness_for(provider)
    return {
        "id": harness,
        "version": MINI_SWE_AGENT_VERSION if harness == MINI_SWE_AGENT else version,
        "reason": harness_reason(provider),
    }


def harness_treatment(selection: Mapping[str, Any]) -> dict[str, Any]:
    """The treatment fields of a run's harness; empty for the default harness."""
    if selection["id"] == MINI_SWE_AGENT:
        return {}
    return {"harness": dict(selection)}


def _valid_reason(value: object) -> bool:
    return (
        isinstance(value, str) and 0 < len(value) <= _REASON_MAX and value.isprintable()
    )


def validate_run_harness(value: object) -> dict[str, str]:
    """Check a retained run ``harness`` record and return a plain copy.

    ``reason`` is optional: runs retained before it was recorded lack it.
    """
    if (
        not isinstance(value, Mapping)
        or not {"id", "version"} <= set(value) <= {"id", "version", "reason"}
        or value["id"] not in HARNESS_IDS
        or not isinstance(value["version"], str)
        or _VERSION.fullmatch(value["version"]) is None
        or ("reason" in value and not _valid_reason(value["reason"]))
    ):
        raise HarnessError("harness record is malformed")
    return dict(value)


def validate_harness_record(value: object) -> dict[str, str]:
    """Check a retained ``treatment.harness`` record and return a plain copy."""
    checked = validate_run_harness(value)
    if checked["id"] != CLAUDE_CODE:
        raise HarnessError("harness treatment record is malformed")
    return checked


@dataclass(frozen=True)
class ClaudeCodeBinary:
    """One resolved Claude Code executable; identity is its version and digest."""

    path: Path
    version: str
    digest: str

    def runtime_record(self) -> dict[str, str]:
        return {
            "id": CLAUDE_CODE,
            "version": self.version,
            "binary_path": str(self.path),
            "binary_digest": self.digest,
        }


def _file_digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            hasher.update(chunk)
    return "sha256:" + hasher.hexdigest()


@functools.cache
def resolve_claude_code_binary() -> ClaudeCodeBinary:
    """Resolve the Claude Code executable once per process.

    ``FFB_CLAUDE_CODE_BINARY`` names it explicitly; otherwise ``claude`` on
    ``PATH``. Links are resolved so a later self-update cannot swap the bytes
    between the stages of one lifecycle run. The version is read with
    ``--version`` under an empty home, so no user configuration is loaded.
    """
    configured = os.environ.get(CLAUDE_CODE_BINARY_ENV)
    found = configured or shutil.which("claude")
    if not found:
        raise HarnessError(
            f"Claude Code is not installed: put `claude` on PATH or set "
            f"{CLAUDE_CODE_BINARY_ENV}"
        )
    path = Path(found).resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise HarnessError(f"Claude Code binary is not an executable file: {path}")
    try:
        completed = subprocess.run(
            [str(path), "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise HarnessError("Claude Code version is unavailable") from None
    match = _CLAUDE_VERSION_OUTPUT.fullmatch(completed.stdout.strip())
    if completed.returncode != 0 or match is None:
        raise HarnessError("Claude Code version is unavailable")
    return ClaudeCodeBinary(path, match.group(1), _file_digest(path))


def validate_runtime_harness(runtime: Mapping[str, Any]) -> None:
    """A runtime names its binary exactly when its route runs Claude Code."""
    record = runtime.get("harness")
    if harness_for(str(runtime.get("provider"))) != CLAUDE_CODE:
        if record is not None:
            raise HarnessError("runtime harness binding mismatch")
        return
    if (
        not isinstance(record, Mapping)
        or set(record) != {"id", "version", "binary_path", "binary_digest"}
        or record["id"] != CLAUDE_CODE
        or not isinstance(record["version"], str)
        or _VERSION.fullmatch(record["version"]) is None
        or not isinstance(record["binary_path"], str)
        or not Path(record["binary_path"]).is_absolute()
        or not isinstance(record["binary_digest"], str)
        or _DIGEST.fullmatch(record["binary_digest"]) is None
    ):
        raise HarnessError("runtime harness binding mismatch")


def verify_claude_code_binary(record: Mapping[str, Any]) -> Path:
    """Return the runtime's binary path after re-checking its digest."""
    path = Path(str(record["binary_path"]))
    if path.is_symlink() or not path.is_file():
        raise HarnessError("Claude Code binary is missing")
    if _file_digest(path) != record["binary_digest"]:
        raise HarnessError("Claude Code binary changed after admission")
    return path
