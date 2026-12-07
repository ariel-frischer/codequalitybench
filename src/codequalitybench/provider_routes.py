"""Public provider route registry and host-side API-key credential binding.

Each route id maps to one authentication label and, for API-key routes, the
auth-file field and host environment variable that may supply the key. The
broker's ``pilot/broker/provider.mjs`` registers the matching pi-ai adapter
under the same route id. An additional route needs one ``register_route`` call
here and one ``registerPublicRoute`` call in the broker.

Credential rule for API-key routes: an explicit ``--auth-file`` always wins;
the host environment variable is read only when ``--auth-file`` is omitted.
An environment key is copied into a fresh ``0600`` file inside a private
``0700`` directory, handed to the bubblewrap broker as its read-only auth file,
and deleted when the run ends. The key never enters the task environment,
evidence, logs or stdout.

The ``claude-code`` route reuses this binding for a long-lived Claude
subscription token (``claude setup-token``). That token is held only by the
credential gateway (``pilot/claude_gateway.py``), which serves the unmodified
Claude Code program; the pi-ai broker never dispatches with it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

_MAX_AUTH_FILE_BYTES = 65_536


class CredentialError(ValueError):
    """A route credential is missing or malformed. Messages never hold key bytes."""


@dataclass(frozen=True)
class ProviderRoute:
    provider: str
    authentication: str
    # API-key routes only; ``None`` means the auth file is route-specific
    # material that only the broker parses (the existing OAuth route).
    credential_field: str | None = None
    env_var: str | None = None
    key_pattern: re.Pattern[str] | None = None

    @property
    def is_api_key_route(self) -> bool:
        return self.credential_field is not None


_ROUTES: dict[str, ProviderRoute] = {}


def register_route(route: ProviderRoute) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", route.provider):
        raise ValueError("provider route id is invalid")
    if route.provider in _ROUTES:
        raise ValueError(f"provider route is already registered: {route.provider}")
    if route.is_api_key_route and (route.env_var is None or route.key_pattern is None):
        raise ValueError("API-key provider route needs an env var and key pattern")
    _ROUTES[route.provider] = route


def provider_routes() -> dict[str, str]:
    """Selectable provider id -> its single authentication label."""
    return {provider: route.authentication for provider, route in _ROUTES.items()}


def get_route(provider: str) -> ProviderRoute:
    try:
        return _ROUTES[provider]
    except KeyError:
        raise ValueError(f"unsupported provider route: {provider}") from None


register_route(ProviderRoute("openai-codex", "chatgpt-oauth"))
register_route(
    ProviderRoute(
        "openrouter",
        "openrouter-api-key",
        credential_field="openrouter_api_key",
        env_var="OPENROUTER_API_KEY",
        key_pattern=re.compile(r"sk-or-[A-Za-z0-9_-]{16,256}"),
    )
)
register_route(
    ProviderRoute(
        "openai",
        "openai-api-key",
        credential_field="openai_api_key",
        env_var="OPENAI_API_KEY",
        key_pattern=re.compile(r"sk-(?!ant-|or-)[A-Za-z0-9_-]{20,256}"),
    )
)
register_route(
    ProviderRoute(
        "anthropic",
        "anthropic-api-key",
        credential_field="anthropic_api_key",
        env_var="ANTHROPIC_API_KEY",
        # API keys only: ``sk-ant-oat`` subscription OAuth tokens never match.
        key_pattern=re.compile(r"sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{16,256}"),
    )
)
register_route(
    ProviderRoute(
        "claude-code",
        "claude-subscription",
        credential_field="claude_code_oauth_token",
        env_var="CLAUDE_CODE_OAUTH_TOKEN",
        key_pattern=re.compile(r"sk-ant-oat01-[A-Za-z0-9_-]{16,512}"),
    )
)
# Subscription allowance, not per-token billing: the broker refuses a response
# that reports a charge outside the Go plan. Older keys start ``sk-``; keys
# from the current console start ``oc_sk_``.
register_route(
    ProviderRoute(
        "opencode-go",
        "opencode-go-subscription",
        credential_field="opencode_api_key",
        env_var="OPENCODE_API_KEY",
        key_pattern=re.compile(r"(?:sk-(?!ant-|or-)|oc_sk_)[A-Za-z0-9_-]{20,256}"),
    )
)


def _checked_key(route: ProviderRoute, value: object, source: str) -> str:
    assert route.key_pattern is not None
    if not isinstance(value, str) or not route.key_pattern.fullmatch(value):
        raise CredentialError(
            f"{source} does not hold a well-formed {route.provider} API key"
        )
    return value


def _check_auth_file(route: ProviderRoute, auth_file: Path) -> None:
    try:
        if not stat.S_ISREG(auth_file.lstat().st_mode):
            raise CredentialError("--auth-file is not a regular file")
        if auth_file.stat().st_size > _MAX_AUTH_FILE_BYTES:
            raise CredentialError("--auth-file is too large")
        document = json.loads(auth_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise CredentialError("--auth-file is not a readable JSON object") from None
    if not isinstance(document, Mapping):
        raise CredentialError("--auth-file is not a readable JSON object")
    assert route.credential_field is not None
    _checked_key(
        route,
        document.get(route.credential_field),
        f"--auth-file field {route.credential_field}",
    )


def _private_root(environ: Mapping[str, str]) -> Path | None:
    runtime = environ.get("XDG_RUNTIME_DIR")
    if not runtime:
        return None
    path = Path(runtime)
    try:
        info = path.lstat()
    except OSError:
        return None
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        return None
    return path


@contextmanager
def route_credential_file(
    provider: str,
    auth_file: Path | None,
    environ: Mapping[str, str] | None = None,
) -> Iterator[Path]:
    """Yield the broker auth file for ``provider``, failing closed first.

    ``auth_file`` wins when given. Otherwise an API-key route reads its host
    environment variable into a run-scoped private file that is always
    deleted on exit, including failures.
    """
    route = get_route(provider)
    source = os.environ if environ is None else environ
    if auth_file is not None:
        if route.is_api_key_route:
            _check_auth_file(route, auth_file)
        yield auth_file
        return
    if not route.is_api_key_route:
        raise CredentialError(f"--provider {provider} requires --auth-file ABS")
    assert route.env_var is not None and route.credential_field is not None
    if not source.get(route.env_var):
        raise CredentialError(
            f"--provider {provider} requires --auth-file ABS or {route.env_var}"
        )
    key = _checked_key(route, source[route.env_var], route.env_var)
    directory = Path(
        tempfile.mkdtemp(prefix="ffb-credential-", dir=_private_root(source))
    )
    try:
        path = directory / "auth.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({route.credential_field: key}, handle)
        yield path
    finally:
        shutil.rmtree(directory, ignore_errors=True)
