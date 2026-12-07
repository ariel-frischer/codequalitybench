from __future__ import annotations

import os
import shutil
from pathlib import Path

from codequalitybench.pilot.orchestrator import (
    _validated_project_environment,
    resolve_project_environment,
)


def build_broker_sandbox_command(
    *,
    python_package: Path,
    python_environment: Path | None = None,
    node_package: Path,
    auth_file: Path,
    run_dir: Path,
    socket_dir: Path,
    config_file: Path,
    shared_ledger_path: Path | None = None,
) -> list[str]:
    """Build the trusted broker namespace without workspace or task mounts."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise RuntimeError("bubblewrap is required for the live pilot")
    node = Path(shutil.which("node") or "")
    if not node.is_file():
        raise RuntimeError("a pinned Node runtime is required for the live pilot")
    node_root = node.parents[1]
    system_files = (
        Path("/etc/resolv.conf"),
        Path("/etc/hosts"),
        Path("/etc/nsswitch.conf"),
        Path("/etc/ssl/certs/ca-certificates.crt"),
    )
    missing_system_files = [str(path) for path in system_files if not path.is_file()]
    if missing_system_files:
        raise RuntimeError(
            "required broker system files are unavailable: "
            + ", ".join(missing_system_files)
        )
    if python_environment is None:
        python_environment = resolve_project_environment()
    try:
        python_environment = _validated_project_environment(python_environment)
    except RuntimeError as exc:
        raise RuntimeError("the pinned project Python environment is required") from exc
    python = python_environment / "bin" / "python"
    python_runtime = python.resolve(strict=True).parents[1]
    command = [
        bwrap,
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--share-net",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind",
        "/lib64",
        "/lib64",
        "--ro-bind",
        str(node_root),
        "/opt/node",
        "--dir",
        "/etc",
        "--dir",
        "/etc/ssl",
        "--dir",
        "/etc/ssl/certs",
    ]
    for system_file in system_files:
        command.extend(("--ro-bind", str(system_file), str(system_file)))
    if shared_ledger_path is not None:
        shared_ledger_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(shared_ledger_path.parent, 0o700)
        command.extend(
            (
                "--bind",
                str(shared_ledger_path.parent),
                str(shared_ledger_path.parent),
            )
        )
    command.extend(
        [
            "--dir",
            "/opt/factoryflowbench",
            "--ro-bind",
            str(python_package),
            "/opt/factoryflowbench/codequalitybench",
            "--ro-bind",
            str(python_environment),
            "/opt/venv",
            "--ro-bind",
            str(python_runtime),
            "/opt/python",
            "--ro-bind",
            str(node_package),
            "/opt/broker",
            "--bind",
            str(run_dir),
            "/run/ffb",
            "--bind",
            str(socket_dir),
            "/run/ffb-socket",
            "--ro-bind",
            str(auth_file),
            "/run/secrets/openai-auth.json",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--setenv",
            "PATH",
            "/opt/node/bin:/usr/bin",
            "--setenv",
            "PYTHONPATH",
            "/opt/factoryflowbench:/opt/venv/lib/python3.13/site-packages",
            "--setenv",
            "HOME",
            "/nonexistent",
            "--setenv",
            "FFB_OPENAI_AUTH_FILE",
            "/run/secrets/openai-auth.json",
            "/opt/python/bin/python3.13",
            "-m",
            "codequalitybench.pilot.broker_service",
            "--config",
            "/run/ffb/" + config_file.name,
        ]
    )
    return command
