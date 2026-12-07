from __future__ import annotations

import os
import stat
import sys
from collections.abc import Mapping
from pathlib import Path

_SAFE_OPTIONAL_ENV = (
    "LANG",
    "LC_ALL",
    "TZ",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "XDG_RUNTIME_DIR",
)


def _has_symlinked_component(path: Path) -> bool:
    """Return whether an exact path or any existing ancestor is a symlink."""
    current = Path(os.path.normpath(str(path.absolute())))
    while True:
        try:
            info = current.lstat()
        except FileNotFoundError:
            pass
        except OSError:
            return True
        else:
            if stat.S_ISLNK(info.st_mode):
                return True
        if current.parent == current:
            return False
        current = current.parent


def _executable_file(path: Path) -> bool:
    return (
        not _has_symlinked_component(path)
        and path.is_file()
        and os.access(path, os.X_OK)
    )


def _trusted_uv_interpreter_root() -> Path | None:
    """Return the real interpreter root selected by the running Python process."""
    base_prefix = Path(sys.base_prefix)
    if not base_prefix.is_absolute() or _has_symlinked_component(base_prefix):
        return None
    try:
        root = base_prefix.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if root != base_prefix or not root.is_dir():
        return None
    return root


def _validated_python_launcher(environment: Path) -> bool:
    """Validate an environment's direct or trusted uv-linked Python launcher."""
    python = environment / "bin" / "python"
    if not python.is_symlink():
        return _executable_file(python)
    if _has_symlinked_component(python.parent):
        return False
    try:
        link_target = python.readlink()
        if not link_target.is_absolute():
            return False
        resolved_target = python.resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    trusted_root = _trusted_uv_interpreter_root()
    if (
        trusted_root is None
        or not resolved_target.is_relative_to(trusted_root)
        or _has_symlinked_component(resolved_target)
    ):
        return False
    try:
        mode = resolved_target.lstat().st_mode
    except OSError:
        return False
    return stat.S_ISREG(mode) and os.access(resolved_target, os.X_OK)


def _validated_project_environment(path: Path) -> Path:
    if _has_symlinked_component(path):
        raise RuntimeError("the pinned project Python environment is unavailable")
    environment = path.resolve()
    if not environment.is_dir() or not _validated_python_launcher(environment):
        raise RuntimeError("the pinned project Python environment is unavailable")
    return environment


def resolve_project_environment() -> Path:
    """Resolve the process-approved Python environment for a trusted runtime."""
    configured = os.environ.get("UV_PROJECT_ENVIRONMENT")
    if configured is not None:
        path = Path(configured)
        if not path.is_absolute():
            raise RuntimeError("UV_PROJECT_ENVIRONMENT must be an absolute path")
        return _validated_project_environment(path)
    return _validated_project_environment(Path(sys.prefix))


def resolve_harbor_executable(worktree: Path) -> Path:
    executable = resolve_project_environment() / "bin" / "harbor"
    if (
        _has_symlinked_component(executable)
        or not executable.is_file()
        or not os.access(executable, os.X_OK)
    ):
        raise RuntimeError("the pinned project Harbor executable is unavailable")
    return executable


def build_controller_environment(
    *,
    source: Mapping[str, str],
    run_dir: Path,
    runtime_config: Path,
    python_path: Path,
) -> dict[str, str]:
    """Build the Harbor controller environment from an explicit safe allowlist."""
    controller_home = run_dir / "controller-home"
    mini_config = run_dir / "mini-swe-empty-config"
    temporary = run_dir / "controller-tmp"
    for directory in (controller_home, mini_config, temporary):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o700)

    environment = {
        "PATH": source.get("PATH", "/usr/bin:/bin"),
        "HOME": str(controller_home),
        "TMPDIR": str(temporary),
        "PYTHONPATH": str(python_path),
        "FFB_PILOT_RUNTIME_CONFIG": str(runtime_config),
        "MSWEA_GLOBAL_CONFIG_DIR": str(mini_config),
        "MSWEA_SILENT_STARTUP": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
    }
    for key in _SAFE_OPTIONAL_ENV:
        value = source.get(key)
        if value:
            environment[key] = value
    return environment
