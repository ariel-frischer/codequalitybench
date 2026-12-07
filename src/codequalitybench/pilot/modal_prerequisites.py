"""Passive Modal backend prerequisites for previews, doctor and the controller.

This module never imports the Modal SDK, never reads credential contents and
never contacts Modal. It reports presence by name and path only. The optional
``modal`` extra is imported only by the host Harbor controller and host cleanup.
"""

from __future__ import annotations

import importlib.util
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

TASK_BACKENDS = ("local", "modal")
MODAL_TOKEN_NAMES = ("MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET")
# Non-secret Modal client selectors forwarded to the trusted host controller.
_MODAL_SELECTOR_NAMES = ("MODAL_PROFILE", "MODAL_ENVIRONMENT")
# Inside a Modal Function container the client authenticates with the
# container's own identity, not tokens (``--controller modal``).
MODAL_CONTAINER_NAMES = (
    "MODAL_IS_REMOTE",
    "MODAL_SERVER_URL",
    "MODAL_TASK_ID",
    "MODAL_IDENTITY_TOKEN",
)


def modal_config_path(
    source: Mapping[str, str] | None = None, home: Path | None = None
) -> Path:
    """Return the Modal client config path the SDK would read."""
    environment = os.environ if source is None else source
    configured = environment.get("MODAL_CONFIG_PATH")
    if configured:
        return Path(configured).expanduser()
    return (Path.home() if home is None else home) / ".modal.toml"


def modal_prerequisites(
    source: Mapping[str, str] | None = None, home: Path | None = None
) -> dict[str, Any]:
    """Check the Modal package and auth presence by name/path only."""
    environment = os.environ if source is None else source
    container_identity = environment.get("MODAL_IS_REMOTE") == "1" and all(
        environment.get(name) for name in MODAL_CONTAINER_NAMES
    )
    token_names = all(environment.get(name) for name in MODAL_TOKEN_NAMES)
    config = modal_config_path(environment, home)
    config_present = config.is_file()
    auth_source = (
        "container-identity"
        if container_identity
        else "environment"
        if token_names
        else "config-file"
        if config_present
        else None
    )
    return {
        "modal_package": {"present": importlib.util.find_spec("modal") is not None},
        "modal_auth": {
            "present": auth_source is not None,
            "source": auth_source,
            "environment_names": list(MODAL_TOKEN_NAMES),
            "config_path": str(config),
        },
        "modal_contacted": False,
        "credentials_read": False,
    }


def modal_prerequisite_fixes(checks: Mapping[str, Any]) -> list[str]:
    """Return operator fixes for missing Modal prerequisites."""
    fixes = []
    if not checks["modal_package"]["present"]:
        fixes.append("uv sync --frozen --all-groups --extra modal")
    if not checks["modal_auth"]["present"]:
        fixes.append("modal token new (or set MODAL_TOKEN_ID and MODAL_TOKEN_SECRET)")
    return fixes


def modal_controller_environment(
    source: Mapping[str, str], home: Path | None = None
) -> dict[str, str]:
    """Project Modal client auth for the trusted Harbor controller only.

    The controller runs with a private ``HOME``. Tokens from the environment
    pass through by name; otherwise the absolute config path is forwarded.
    Inside a Modal controller Function, the container identity passes through
    instead. None of these values ever reach the task sandbox.
    """
    selected = {
        name: source[name] for name in _MODAL_SELECTOR_NAMES if source.get(name)
    }
    if source.get("MODAL_IS_REMOTE") == "1":
        if not all(source.get(name) for name in MODAL_CONTAINER_NAMES):
            raise RuntimeError("Modal container identity is unavailable")
        return selected | {name: source[name] for name in MODAL_CONTAINER_NAMES}
    if all(source.get(name) for name in MODAL_TOKEN_NAMES):
        return selected | {name: source[name] for name in MODAL_TOKEN_NAMES}
    config = modal_config_path(source, home)
    if not config.is_absolute() or not config.is_file():
        raise RuntimeError(
            "Modal authentication is unavailable; run `modal token new` or set "
            "MODAL_TOKEN_ID and MODAL_TOKEN_SECRET"
        )
    return selected | {"MODAL_CONFIG_PATH": str(config.resolve())}


__all__ = [
    "MODAL_CONTAINER_NAMES",
    "MODAL_TOKEN_NAMES",
    "TASK_BACKENDS",
    "modal_config_path",
    "modal_controller_environment",
    "modal_prerequisite_fixes",
    "modal_prerequisites",
]
