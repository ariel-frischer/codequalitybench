"""Opt-in upload of a finished run's evidence to the private R2 backup.

Off by default for every user. An operator enables it either per shell with
``FFB_EVIDENCE_SYNC=r2`` or for a checkout with the ignored file
``.local/evidence-sync.json`` (``{"evidence_sync": "r2"}``) in the main checkout;
the environment variable wins, so ``FFB_EVIDENCE_SYNC=off`` disables a configured
checkout. When enabled, ``scripts/evidence-backup`` uploads only the run's own
unit(s) with ``-path``, keeping its state and bucket manifest consistent. A sync
failure prints one warning and never changes the run's result or exit status.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

ENV = "FFB_EVIDENCE_SYNC"
CONFIG = Path(".local/evidence-sync.json")
_TIMEOUT_SECONDS = 1800

Runner = Callable[..., subprocess.CompletedProcess[str]]


def _warn(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def main_checkout(repository: Path) -> Path | None:
    """The main checkout owning ``repository`` (worktrees share its config)."""
    try:
        common = subprocess.run(
            ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
            cwd=repository,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return Path(common).parent if common else None


def sync_mode(checkout: Path | None, environ: Mapping[str, str]) -> str:
    """``r2`` when opted in, otherwise ``off``."""
    value = environ.get(ENV)
    if value is None and checkout is not None:
        try:
            config: Any = json.loads((checkout / CONFIG).read_text(encoding="utf-8"))
        except FileNotFoundError:
            config = None
        value = config.get("evidence_sync") if isinstance(config, dict) else None
    return "r2" if isinstance(value, str) and value.strip().lower() == "r2" else "off"


def sync_run_evidence(
    output: Path,
    repository: Path,
    *,
    environ: Mapping[str, str] | None = None,
    runner: Runner = subprocess.run,
    warn: Callable[[str], None] = _warn,
) -> bool:
    """Upload ``output`` when opted in. Never raises; True only on success."""
    try:
        checkout = main_checkout(repository)
        if sync_mode(checkout, os.environ if environ is None else environ) != "r2":
            return False
        script = repository / "scripts/evidence-backup/main.go"
        if checkout is None or not script.is_file():
            warn("evidence sync skipped: scripts/evidence-backup is unavailable")
            return False
        completed = runner(
            ["go", "run", str(script), "-apply", "-path", str(output)],
            cwd=checkout,
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
        )
    except Exception as error:  # noqa: BLE001 - a backup must never fail the run
        warn(f"evidence sync to R2 failed (run result unchanged): {error}")
        return False
    if completed.returncode != 0:
        # `go run` appends its own "exit status N" line after the tool's error.
        detail = [
            line
            for line in (completed.stderr or completed.stdout or "")
            .strip()
            .splitlines()
            if not line.startswith("exit status ")
        ]
        warn(
            "evidence sync to R2 failed (run result unchanged): "
            + (detail[-1] if detail else f"exit {completed.returncode}")
        )
        return False
    summary = (completed.stdout or "").strip().splitlines()
    warn(f"evidence sync to R2: {summary[0] if summary else 'done'}")
    return True


__all__ = ["CONFIG", "ENV", "main_checkout", "sync_mode", "sync_run_evidence"]
