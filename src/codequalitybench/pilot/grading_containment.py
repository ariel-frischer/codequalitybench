"""Which containment isolates retained-source grading in this process.

Local grading (the default) runs every check and analyzer in a bubblewrap
namespace with ``--unshare-all``, which includes a fresh network namespace.
Under Modal's gVisor a new network namespace cannot bring up loopback, so the
Modal grading Function instead runs with Modal's ``block_network=True``, first
proves that outbound connections fail, and only then lets bubblewrap share the
already-blocked network (``--unshare-all --share-net``). Grade records name the
containment that actually applied.
"""

from __future__ import annotations

import contextlib
import socket
from collections.abc import Callable, Iterator, Sequence
from typing import Any

LOCAL_GRADING_CONTAINMENT = "bubblewrap-unshare-all-copied-toolchain-no-credentials"
MODAL_GRADING_CONTAINMENT = (
    "modal-network-blocked-function-bubblewrap-share-net-copied-toolchain-"
    "no-credentials"
)
GRADING_CONTAINMENTS = frozenset({LOCAL_GRADING_CONTAINMENT, MODAL_GRADING_CONTAINMENT})
# Literal addresses and names: a blocked Function must fail both DNS and TCP.
EGRESS_PROBES: tuple[tuple[str, int], ...] = (
    ("1.1.1.1", 443),
    ("8.8.8.8", 53),
    ("api.openai.com", 443),
    ("chatgpt.com", 443),
)
_PROBE_TIMEOUT_SECONDS = 3.0

_active: str = LOCAL_GRADING_CONTAINMENT


class NetworkNotBlocked(RuntimeError):
    """An outbound connection succeeded where the network must be blocked."""


def grading_containment() -> str:
    """The containment label every grade record written now must carry."""
    return _active


def bwrap_network_arguments() -> list[str]:
    """Extra bubblewrap arguments after ``--unshare-all`` for the active mode."""
    return ["--share-net"] if _active == MODAL_GRADING_CONTAINMENT else []


def _connect(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=_PROBE_TIMEOUT_SECONDS):
        pass


def probe_egress(
    probes: Sequence[tuple[str, int]] = EGRESS_PROBES,
    *,
    connect: Callable[[str, int], None] = _connect,
) -> list[dict[str, Any]]:
    """Try each outbound connection once; record whether it was refused."""
    results = []
    for host, port in probes:
        try:
            connect(host, port)
        except OSError as exc:
            results.append(
                {
                    "target": f"{host}:{port}",
                    "blocked": True,
                    "error": type(exc).__name__,
                }
            )
        else:
            results.append({"target": f"{host}:{port}", "blocked": False})
    return results


@contextlib.contextmanager
def network_blocked_function(
    *, probe: Callable[[], list[dict[str, Any]]] = probe_egress
) -> Iterator[list[dict[str, Any]]]:
    """Grade under Modal's blocked network, or refuse if any egress succeeds."""
    global _active
    results = probe()
    if not results or not all(item.get("blocked") is True for item in results):
        raise NetworkNotBlocked("an outbound connection succeeded; refusing to grade")
    previous, _active = _active, MODAL_GRADING_CONTAINMENT
    try:
        yield results
    finally:
        _active = previous


__all__ = [
    "EGRESS_PROBES",
    "GRADING_CONTAINMENTS",
    "LOCAL_GRADING_CONTAINMENT",
    "MODAL_GRADING_CONTAINMENT",
    "NetworkNotBlocked",
    "bwrap_network_arguments",
    "grading_containment",
    "network_blocked_function",
    "probe_egress",
]
