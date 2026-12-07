"""Credential handoff for the Modal-hosted controller and its bubblewrap broker.

Each provider route has its own Modal Secret (``ffb-broker-auth`` for the
Codex OAuth route, ``ffb-broker-auth-<provider>`` otherwise) holding one
variable. The report judge always uses the Codex OAuth route, so a run on
another provider loads the Codex Secret as a separate judge credential. Before
any operator, Harbor or agent code starts, the
controller moves the bytes into a ``0600`` file inside a fresh ``0700``
directory on tmpfs, deletes the variable from ``os.environ`` and zeroes the
inherited string that ``/proc/<pid>/environ`` serves. That file is the
ordinary ``auth_file`` the operator already hands to the broker as a
read-only bind inside its bubblewrap namespace. Every later child process
starts from an explicit allowlisted environment, so the Secret never reaches
Harbor's or the agent's environment, the task Sandbox or retained evidence.
Modal's container init (``dumb-init``, pid 1) keeps its own exec-time copy,
which only same-container root code can read. The controller runs trusted
code only; model commands run in the separate task Sandbox.

A real Modal probe showed that bubblewrap 0.8.0 runs in a Modal Function on
gVisor (``4.19.0-gvisor``) as root with ``--unshare-all --share-net``: new
pid/mount/user namespaces, enforced read-only binds, a cleared environment and
HTTPS egress. The broker keeps its local namespace, and results record
``modal-controller-bwrap-v1``. If bubblewrap cannot build that namespace the
run fails closed. There is no weaker fallback.

The broker never refreshes OAuth tokens. ``pilot/broker/provider.mjs`` passes
the stored access token to the pi-ai stream adapter as a static API key and
rejects stale tokens (``refresh_policy: "disabled-fail-closed"``). The pi-ai
refresh grant lives only in its OAuth login helper, which the broker never
imports. :func:`persist_refreshed_credentials` still stores changed auth bytes
in a controller-owned Modal Dict keyed to the Secret they descend from, so a
future refreshing broker cannot strand the rotated refresh token. A new
``cqb cloud auth push`` supersedes any stored descendant.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Mapping, MutableMapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from codequalitybench.provider_routes import (
    CredentialError,
    _checked_key,
    get_route,
    provider_routes,
)

CLOUD_AUTH_SECRET_NAME = "ffb-broker-auth"
CLOUD_AUTH_ENV = "FFB_CLOUD_AUTH_JSON"
CLOUD_AUTH_DICT_NAME = "ffb-broker-auth-refreshed"
CLOUD_CONTAINMENT = "modal-controller-bwrap-v1"
REFRESH_POLICY = "disabled-fail-closed"
# The route whose Secret keeps the original unsuffixed names, so a Secret
# pushed before per-provider Secrets stays valid.
_DEFAULT_PROVIDER = "openai-codex"
_DICT_KEY = "auth"
_MAX_AUTH_BYTES = 65_536


def _checked_provider(provider: str) -> str:
    try:
        get_route(provider)
    except ValueError:
        raise CloudCredentialError(f"unsupported provider route: {provider}") from None
    return provider


def cloud_auth_secret_name(provider: str) -> str:
    """The Modal Secret holding ``provider``'s broker credential."""
    if _checked_provider(provider) == _DEFAULT_PROVIDER:
        return CLOUD_AUTH_SECRET_NAME
    return f"{CLOUD_AUTH_SECRET_NAME}-{provider}"


def cloud_auth_env(provider: str) -> str:
    """The variable ``provider``'s Secret sets; distinct per route, so several
    Secrets can be attached to one Function."""
    if _checked_provider(provider) == _DEFAULT_PROVIDER:
        return CLOUD_AUTH_ENV
    return f"{CLOUD_AUTH_ENV}_{provider.upper().replace('-', '_')}"


def _dict_key(provider: str) -> str:
    return _DICT_KEY if provider == _DEFAULT_PROVIDER else f"{_DICT_KEY}:{provider}"


class CredentialStore(Protocol):
    """The subset of ``modal.Dict`` the controller uses; a dict also fits."""

    def get(self, key: str, default: Any = None) -> Any: ...

    def __setitem__(self, key: str, value: Any) -> None: ...


class CloudCredentialError(ValueError):
    """Cloud credential handoff failed. Messages never hold credential bytes."""


@dataclass(frozen=True, slots=True)
class CredentialHandle:
    """Broker auth file for one controller run.

    ``auth_file`` replaces the laptop ``--auth-file``. ``source_digest`` names
    the pushed Secret the bytes descend from; ``loaded_digest`` names the bytes
    written for this run. Neither digest belongs in retained evidence.
    ``judge`` is the separate judge-route credential when the judge's route
    differs from the run's; otherwise the judge uses ``auth_file``.
    """

    auth_file: Path
    containment: str
    credential_source: str
    source_digest: str
    loaded_digest: str
    judge: CredentialHandle | None = None

    @property
    def judge_auth_file(self) -> Path:
        return self.auth_file if self.judge is None else self.judge.auth_file

    def close(self) -> None:
        shutil.rmtree(self.auth_file.parent, ignore_errors=True)
        if self.judge is not None:
            self.judge.close()


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validated_auth_bytes(raw: str | bytes, provider: str, source: str) -> bytes:
    """Return canonical auth bytes or raise without echoing any content."""
    data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    if not data or len(data) > _MAX_AUTH_BYTES:
        raise CloudCredentialError(f"{source} is empty or too large")
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise CloudCredentialError(f"{source} is not a JSON object") from None
    if not isinstance(document, Mapping) or not document:
        raise CloudCredentialError(f"{source} is not a JSON object")
    try:
        route = get_route(provider)
    except ValueError:
        raise CloudCredentialError(f"unsupported provider route: {provider}") from None
    if route.is_api_key_route:
        assert route.credential_field is not None
        try:
            _checked_key(
                route,
                document.get(route.credential_field),
                f"{source} field {route.credential_field}",
            )
        except CredentialError as error:
            raise CloudCredentialError(str(error)) from None
    return data


def cloud_auth_secret_payload(auth_file: Path, provider: str) -> dict[str, str]:
    """Validate a laptop auth file and return the Modal Secret payload.

    ``cqb cloud auth push`` passes the result to Modal only. Never print it.
    """
    source = "--auth-file"
    try:
        info = auth_file.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise CloudCredentialError(f"{source} is not a regular file")
        if info.st_size > _MAX_AUTH_BYTES:
            raise CloudCredentialError(f"{source} is empty or too large")
        data = auth_file.read_bytes()
    except OSError:
        raise CloudCredentialError(f"{source} is unreadable") from None
    data = _validated_auth_bytes(data, provider, source)
    return {cloud_auth_env(provider): data.decode("utf-8")}


def _libc_entries(name: str) -> list[tuple[int, int]]:
    """Return address and length of each ``name=`` string in libc's environ."""
    environ = ctypes.POINTER(ctypes.c_void_p).in_dll(ctypes.CDLL(None), "environ")
    prefix = name.encode() + b"="
    entries = []
    index = 0
    while environ[index]:
        address = environ[index]
        entry = ctypes.string_at(address)
        if entry.startswith(prefix):
            entries.append((address, len(entry)))
        index += 1
    return entries


def _environ_holds(name: str) -> bool:
    prefix = name.encode() + b"="
    try:
        block = Path("/proc/self/environ").read_bytes()
    except OSError:
        return False
    return any(entry.startswith(prefix) for entry in block.split(b"\0"))


def scrub_credential_environment(
    environ: MutableMapping[str, str] | None = None, name: str = CLOUD_AUTH_ENV
) -> str | None:
    """Remove ``name`` from the process environment and return its value.

    Fails closed if ``/proc/self/environ`` still exposes the variable.
    """
    # Inherited strings live in the exec-time block that /proc/<pid>/environ
    # serves; unsetenv only unlinks them. Record them first, then zero them.
    entries = _libc_entries(name)
    value = os.environ.pop(name, None)
    if environ is not None and environ is not os.environ:
        supplied = environ.pop(name, None)
        value = supplied if supplied is not None else value
    for address, length in entries:
        ctypes.memset(address, 0, length)
    if name in os.environ or _environ_holds(name):
        raise CloudCredentialError(f"{name} could not be scrubbed from the process")
    return value


def verify_bwrap_containment() -> str:
    """Build the broker's namespace shape once; fail closed if it is unavailable."""
    bwrap = shutil.which("bwrap")
    true = "/usr/bin/true"
    if bwrap is None or not Path(true).is_file():
        raise CloudCredentialError("bubblewrap is required for the cloud broker")
    command = [bwrap, "--die-with-parent", "--new-session", "--unshare-all"]
    command += ["--share-net", "--clearenv"]
    for path in ("/usr", "/lib", "/lib64"):
        if Path(path).exists():
            command += ["--ro-bind", path, path]
    command += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", true]
    try:
        completed = subprocess.run(
            command,
            env={"PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise CloudCredentialError(
            "bubblewrap broker namespace is unavailable"
        ) from None
    if completed.returncode != 0:
        raise CloudCredentialError("bubblewrap broker namespace is unavailable")
    return CLOUD_CONTAINMENT


def _refreshed_descendant(
    store: CredentialStore | None, source_digest: str, provider: str
) -> bytes | None:
    if store is None:
        return None
    entry = store.get(_dict_key(provider))
    if not isinstance(entry, Mapping) or entry.get("source_digest") != source_digest:
        # Absent, or a descendant of an older push: the pushed Secret wins.
        return None
    return _validated_auth_bytes(entry.get("auth", ""), provider, CLOUD_AUTH_DICT_NAME)


def _secret_bytes(
    raw: str | None, provider: str, store: CredentialStore | None
) -> tuple[bytes, str, str]:
    """Validate one route's Secret value; prefer its refreshed descendant."""
    name = cloud_auth_env(provider)
    if raw is None:
        raise CloudCredentialError(
            f"Modal Secret {cloud_auth_secret_name(provider)} with {name} is "
            f"missing; run `cqb cloud auth push --provider {provider}`"
        )
    data = _validated_auth_bytes(raw, provider, f"Modal Secret {name}")
    source_digest = _digest(data)
    refreshed = _refreshed_descendant(store, source_digest, provider)
    if refreshed is not None:
        return refreshed, "modal-dict-refreshed", source_digest
    return data, "modal-secret", source_digest


def _write_auth_file(workdir: Path, data: bytes) -> Path:
    directory = Path(tempfile.mkdtemp(prefix="ffb-broker-auth-", dir=workdir))
    try:
        os.chmod(directory, 0o700)
        path = directory / "auth.json"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return path


def prepare_cloud_credentials(
    workdir: Path,
    *,
    provider: str,
    judge_provider: str | None = None,
    environ: MutableMapping[str, str] | None = None,
    refreshed_store: CredentialStore | None = None,
    containment_check: Callable[[], str] = verify_bwrap_containment,
) -> CredentialHandle:
    """Move the Secrets into broker-only auth files and scrub the environment.

    Call before importing or starting the operator, Harbor or the agent. Every
    route's variable is scrubbed, even when validation fails. ``workdir`` must
    be a tmpfs path outside the output Volume. ``judge_provider`` also loads
    the judge route's credential when it differs from ``provider``.
    """
    raw = {
        route: scrub_credential_environment(environ, cloud_auth_env(route))
        for route in provider_routes()
    }
    agent = _secret_bytes(raw.get(provider), provider, refreshed_store)
    judge = None
    if judge_provider is not None and judge_provider != provider:
        judge = _secret_bytes(raw.get(judge_provider), judge_provider, refreshed_store)
    del raw
    containment = containment_check()
    workdir = workdir.resolve()
    workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    judge_handle = None
    if judge is not None:
        data, credential_source, source_digest = judge
        judge_handle = CredentialHandle(
            auth_file=_write_auth_file(workdir, data),
            containment=containment,
            credential_source=credential_source,
            source_digest=source_digest,
            loaded_digest=_digest(data),
        )
    data, credential_source, source_digest = agent
    try:
        path = _write_auth_file(workdir, data)
    except BaseException:
        if judge_handle is not None:
            judge_handle.close()
        raise
    return CredentialHandle(
        auth_file=path,
        containment=containment,
        credential_source=credential_source,
        source_digest=source_digest,
        loaded_digest=_digest(data),
        judge=judge_handle,
    )


def _default_store() -> CredentialStore:
    import modal

    return modal.Dict.from_name(CLOUD_AUTH_DICT_NAME, create_if_missing=True)


def persist_refreshed_credentials(
    handle: CredentialHandle,
    *,
    provider: str,
    store: CredentialStore | None = None,
) -> str:
    """Store changed auth bytes as the pushed Secret's refreshed descendant.

    Returns ``"unchanged"`` or ``"persisted"``. Unreadable or malformed bytes
    are never stored.
    """
    try:
        data = handle.auth_file.read_bytes()
    except OSError:
        raise CloudCredentialError("broker auth file is unavailable") from None
    if _digest(data) == handle.loaded_digest:
        return "unchanged"
    data = _validated_auth_bytes(data, provider, "refreshed broker auth file")
    target = _default_store() if store is None else store
    target[_dict_key(provider)] = {
        "source_digest": handle.source_digest,
        "auth": data.decode("utf-8"),
    }
    return "persisted"


def cloud_credential_evidence(handle: CredentialHandle, refresh: str) -> dict[str, Any]:
    """Non-secret record of the handoff for results. Holds no digests or bytes."""
    return {
        "containment": handle.containment,
        "credential_source": handle.credential_source,
        "secret_environment_scrubbed": True,
        "refresh_policy": REFRESH_POLICY,
        "refreshed_credentials": refresh,
    }


@contextmanager
def cloud_credential_session(
    workdir: Path,
    *,
    provider: str,
    judge_provider: str | None = None,
    environ: MutableMapping[str, str] | None = None,
    store: CredentialStore | None = None,
    containment_check: Callable[[], str] = verify_bwrap_containment,
    evidence_path: Path | None = None,
) -> Iterator[CredentialHandle]:
    """Prepare, yield, then persist and remove the broker credentials.

    The body runs only after the scrub, so Harbor started inside it can never
    inherit a Secret. ``evidence_path`` receives the non-secret handoff
    record, including the run credential's refresh outcome, after the body
    finishes.
    """
    target = _default_store() if store is None else store
    handle = prepare_cloud_credentials(
        workdir,
        provider=provider,
        judge_provider=judge_provider,
        environ=environ,
        refreshed_store=target,
        containment_check=containment_check,
    )
    try:
        yield handle
    finally:
        try:
            refresh = persist_refreshed_credentials(
                handle, provider=provider, store=target
            )
            if handle.judge is not None and judge_provider is not None:
                persist_refreshed_credentials(
                    handle.judge, provider=judge_provider, store=target
                )
        finally:
            handle.close()
        if evidence_path is not None:
            fd = os.open(evidence_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump(
                    cloud_credential_evidence(handle, refresh), output, sort_keys=True
                )
                output.write("\n")


__all__ = [
    "CLOUD_AUTH_DICT_NAME",
    "CLOUD_AUTH_ENV",
    "CLOUD_AUTH_SECRET_NAME",
    "CLOUD_CONTAINMENT",
    "REFRESH_POLICY",
    "CloudCredentialError",
    "CredentialHandle",
    "CredentialStore",
    "cloud_auth_env",
    "cloud_auth_secret_name",
    "cloud_auth_secret_payload",
    "cloud_credential_evidence",
    "cloud_credential_session",
    "persist_refreshed_credentials",
    "prepare_cloud_credentials",
    "scrub_credential_environment",
    "verify_bwrap_containment",
]
