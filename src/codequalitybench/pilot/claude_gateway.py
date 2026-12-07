"""Credential gateway for the unmodified Claude Code program (``claude-code`` route).

Claude Code runs inside the task sandbox with a run-scoped gateway token and no
subscription credential. This gateway runs in the broker's bubblewrap namespace,
holds the real token, and relays only ``POST /v1/messages`` for the admitted
model and effort, replacing the ``Authorization`` header on the way out. It
enforces the run's request, wall-time, token and list-price ceilings and writes
the same broker-private accounting summary as the pi-ai broker.

Token conventions match ``ModelPrices.request_cost``: input excludes both cache
classes; the total-token ceiling excludes cache reads.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import socket
import ssl
import threading
import time
from collections.abc import Mapping
from decimal import Decimal
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingMixIn, UnixStreamServer
from typing import Any

from codequalitybench.pilot.broker import (
    ACCOUNTING_SUMMARY_SCHEMA_VERSION,
    BrokerBudgetReceipt,
    validate_accounting_summary,
)
from codequalitybench.pilot.model_prices import ModelPrices
from codequalitybench.provider_routes import get_route

PROVIDER = "claude-code"
UPSTREAM_HOST = "api.anthropic.com"
CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
MAX_REQUEST_BYTES = 64 * 1024 * 1024
UPSTREAM_READ_TIMEOUT_SECONDS = 600
_HOP_HEADERS = frozenset(
    {
        "accept-encoding",
        "authorization",
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "x-api-key",
    }
)
# Anthropic list price of a one-hour cache write, as a multiple of base input.
# The catalog's cache-write rate is the five-minute one (1.25x).
ONE_HOUR_CACHE_WRITE_INPUT_MULTIPLE = 2
_REASONS = {
    "request-count": "request-count-limit",
    "wall-time": "wall-time-limit",
    "total-tokens": "total-token-limit",
    "output-tokens": "output-token-limit",
    "api-equivalent-cost": "api-equivalent-cost-limit",
}


def gateway_token(capability: str) -> str:
    """The run-scoped bearer Claude Code presents; useless outside this run."""
    digest = hashlib.sha256(f"claude-code-gateway:{capability}".encode()).hexdigest()
    return f"sk-ant-oat01-ffb-{digest}"


def load_subscription_token(auth_file: Path) -> str:
    route = get_route(PROVIDER)
    fd = os.open(auth_file, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        value = json.loads(handle.read(65_536))
    if not isinstance(value, dict) or set(value) != {route.credential_field}:
        raise ValueError("claude-code auth file shape mismatch")
    token = value[route.credential_field]
    if (
        type(token) is not str
        or route.key_pattern is None
        or not route.key_pattern.fullmatch(token)
    ):
        raise ValueError("claude-code auth file token is malformed")
    return token


class _StreamUsage:
    """Usage from an Anthropic Messages response (SSE or one JSON object)."""

    def __init__(self, *, sse: bool) -> None:
        self.sse = sse
        self.buffer = b""
        self.counts = {"input": 0, "cache_read": 0, "cache_write": 0, "output": 0}
        # Subsets of ``cache_write`` and ``output``: reported, never added to totals.
        self.cache_write_1h = 0
        self.thinking = 0
        self.final = False

    def _take(self, usage: object) -> bool:
        if not isinstance(usage, dict):
            return False
        for key, field in (
            ("input", "input_tokens"),
            ("cache_read", "cache_read_input_tokens"),
            ("cache_write", "cache_creation_input_tokens"),
            ("output", "output_tokens"),
        ):
            value = usage.get(field)
            if type(value) is int and value >= 0:
                self.counts[key] = value
        for name, group, field in (
            ("cache_write_1h", "cache_creation", "ephemeral_1h_input_tokens"),
            ("thinking", "output_tokens_details", "thinking_tokens"),
        ):
            details = usage.get(group)
            value = details.get(field) if isinstance(details, dict) else None
            if type(value) is int and value >= 0:
                setattr(self, name, value)
        return type(usage.get("output_tokens")) is int

    def feed(self, chunk: bytes) -> None:
        self.buffer += chunk
        if not self.sse:
            return
        *lines, self.buffer = self.buffer.split(b"\n")
        for line in lines:
            if not line.startswith(b"data:"):
                continue
            try:
                event = json.loads(line[5:])
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            if event.get("type") == "message_start":
                message = event.get("message")
                self._take(message.get("usage") if isinstance(message, dict) else None)
            elif event.get("type") == "message_delta":
                self.final = self._take(event.get("usage")) or self.final

    def close(self) -> None:
        if self.sse:
            return
        try:
            body = json.loads(self.buffer)
        except ValueError:
            return
        if isinstance(body, dict):
            self.final = self._take(body.get("usage"))


class _Refused(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        self.status, self.code, self.message = status, code, message


class GatewayServer(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        config: Mapping[str, Any],
        *,
        token: str,
        capability: str,
        upstream: tuple[str, int] = (UPSTREAM_HOST, 443),
        upstream_tls: bool = True,
    ) -> None:
        if config["public_request"]["provider"] != PROVIDER:
            raise ValueError("gateway serves the claude-code route only")
        self.config = config
        self.token = token
        self.capability = capability
        self.bearer = gateway_token(capability)
        self.upstream = upstream
        self.upstream_tls = upstream_tls
        self.prices = ModelPrices.from_config(config["list_pricing"])
        self.max_cost = Decimal(str(config["max_cost_usd"]))
        self.origin = time.monotonic()
        self.lock = threading.Lock()
        self.request_count = self.dispatch_count = self.response_count = 0
        self.event_count = 0
        self.usage = {"input": 0, "cache_read": 0, "cache_write": 0, "output": 0}
        self.cost = Decimal(0)
        self.thinking = 0
        self.retry_reasons: dict[str, int] = {}
        self.accounting_status = "complete"
        self.terminal: BrokerBudgetReceipt | None = None
        self.overshoot = False
        self.finished = False
        self.audit_fd = os.open(
            config["audit_path"],
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        super().__init__(str(config["socket_path"]), _Handler)
        os.chmod(str(config["socket_path"]), 0o600)

    # --- accounting -----------------------------------------------------

    def audit(self, event: dict[str, Any]) -> None:
        """Append one secret-free row: no header values and no bodies."""
        with self.lock:
            self.event_count += 1
            os.write(
                self.audit_fd,
                (
                    json.dumps(event | {"redaction_status": "passed"}, sort_keys=True)
                ).encode()
                + b"\n",
            )

    def _totals(self) -> tuple[int, int]:
        total = sum(self.usage.values())
        return total, total - self.usage["cache_read"]

    def _stop(self, dimension: str, *, dispatched: bool) -> BrokerBudgetReceipt:
        """Record the first budget stop. Caller holds the lock."""
        config = self.config
        if self.terminal is None:
            self.terminal = BrokerBudgetReceipt.from_mapping(
                {
                    "schema_version": 1,
                    "run_id": config["run_id"],
                    "attempt": 1,
                    "request_id": f"claude-code-request-{self.request_count}",
                    "dimension": dimension,
                    "phase": "post_response" if dispatched else "pre_dispatch",
                    "reason": _REASONS[dimension],
                    "provider_dispatched": dispatched,
                    "request_count": self.request_count,
                    "dispatch_count": self.dispatch_count,
                    "response_count": self.response_count,
                    "observed": {
                        "total_tokens": self._totals()[0],
                        "output_tokens": self.usage["output"],
                        "cost_usd": format(self.cost, "f"),
                    },
                    "projected": {
                        "total_tokens": None,
                        "output_tokens": None,
                        "cost_usd": None,
                    },
                    "ceilings": {
                        "request_count": config["max_requests"],
                        "wall_seconds": config["max_wall_seconds"],
                        "total_tokens": config["max_total_tokens"],
                        "output_tokens": config["max_output_tokens"],
                        "provider_max_output_tokens": config[
                            "max_output_tokens_per_request"
                        ],
                        "cost_usd": format(self.max_cost, "f"),
                    },
                    "elapsed_seconds": time.monotonic() - self.origin,
                    "estimate_basis": None,
                    "accounting_status": self.accounting_status,
                }
            )
            self.overshoot = self.overshoot or dispatched
        return self.terminal

    def admit(self, body: bytes) -> int:
        """Validate one Messages request and reserve its dispatch."""
        try:
            payload = json.loads(body)
        except ValueError:
            raise _Refused(400, "invalid-json", "request body is not JSON") from None
        config = self.config
        output_config = (
            payload.get("output_config") if isinstance(payload, dict) else None
        )
        if not isinstance(payload, dict) or payload.get("model") != config["model"]:
            raise _Refused(400, "model-mismatch", "model is not admitted for this run")
        if (
            not isinstance(output_config, dict)
            or output_config.get("effort") != config["reasoning"]
        ):
            raise _Refused(
                400, "effort-mismatch", "effort is not admitted for this run"
            )
        max_tokens = payload.get("max_tokens")
        if (
            type(max_tokens) is not int
            or not 0 < max_tokens <= config["max_output_tokens_per_request"]
        ):
            raise _Refused(400, "max-tokens", "max_tokens exceeds the run limit")
        with self.lock:
            if self.finished:
                raise _Refused(400, "finished", "run is finished")
            if self.terminal is None:
                if time.monotonic() - self.origin >= config["max_wall_seconds"]:
                    self._stop("wall-time", dispatched=False)
                elif self.request_count >= config["max_requests"]:
                    self._stop("request-count", dispatched=False)
            if self.terminal is not None:
                raise _Refused(
                    400, "budget", f"run budget exhausted: {self.terminal.reason}"
                )
            self.request_count += 1
            self.dispatch_count += 1
            return self.request_count

    def settle(self, status: int | None, usage: _StreamUsage | None) -> None:
        """Account one upstream outcome and apply post-response ceilings."""
        with self.lock:
            if status is None or status == 429 or status >= 500:
                reason = (
                    "connection-reset"
                    if status is None
                    else "http-429"
                    if status == 429
                    else "http-5xx"
                )
                self.retry_reasons[reason] = self.retry_reasons.get(reason, 0) + 1
                return
            self.response_count += 1
            if not 200 <= status < 300 or usage is None:
                return
            if not usage.final:
                self.accounting_status = "incomplete"
            for key, value in usage.counts.items():
                self.usage[key] += value
            counts = usage.counts
            self.thinking += min(usage.thinking, counts["output"])
            rates = self.prices.tier(
                counts["input"] + counts["cache_read"] + counts["cache_write"]
            )
            self.cost += self.prices.request_cost(
                input_tokens=counts["input"],
                cached_input_tokens=counts["cache_read"],
                cache_write_tokens=counts["cache_write"],
                output_tokens=counts["output"],
            ) + min(usage.cache_write_1h, counts["cache_write"]) * (
                ONE_HOUR_CACHE_WRITE_INPUT_MULTIPLE * rates.input - rates.cache_write
            ) / Decimal(1_000_000)
            config = self.config
            if self._totals()[1] > config["max_total_tokens"]:
                self._stop("total-tokens", dispatched=True)
            elif self.usage["output"] > config["max_output_tokens"]:
                self._stop("output-tokens", dispatched=True)
            elif self.cost > self.max_cost:
                self._stop("api-equivalent-cost", dispatched=True)

    def summary(self) -> dict[str, Any]:
        with self.lock:
            return {
                "schema_version": ACCOUNTING_SUMMARY_SCHEMA_VERSION,
                "run_id": self.config["run_id"],
                "attempt": 1,
                "request_count": self.request_count,
                "dispatch_count": self.dispatch_count,
                "response_count": self.response_count,
                "event_count": self.event_count,
                "accounting_status": self.accounting_status,
                "usage": {
                    "input_tokens": self.usage["input"],
                    "cached_input_tokens": self.usage["cache_read"],
                    "cache_write_tokens": self.usage["cache_write"],
                    "output_tokens": self.usage["output"],
                    # Thinking is a subset of output tokens, as the API reports it.
                    "reasoning_tokens": self.thinking,
                    "total_tokens": self._totals()[0],
                },
                "cost_usd": format(self.cost, "f"),
                # Claude Code retries by itself; each retry is a counted request.
                "retry_count": sum(self.retry_reasons.values()),
                "retry_status": "reported",
                "terminal_receipt": (
                    None if self.terminal is None else self.terminal.to_dict()
                ),
                "overshoot": self.overshoot,
                "retry_reasons": dict(sorted(self.retry_reasons.items())),
            }

    def finish(self) -> None:
        """Write the broker-private accounting summary once and stop serving."""
        with self.lock:
            if self.finished:
                raise _Refused(400, "finished", "run is finished")
            self.finished = True
        summary = validate_accounting_summary(
            self.summary(), run_id=self.config["run_id"], attempt=1
        )
        path = Path(self.config["audit_path"]).with_name("accounting-summary.json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps(summary, sort_keys=True).encode() + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        threading.Thread(target=self.shutdown, daemon=True).start()

    def connect_upstream(self) -> http.client.HTTPConnection:
        host, port = self.upstream
        remaining = self.config["max_wall_seconds"] - (time.monotonic() - self.origin)
        timeout = max(1.0, min(UPSTREAM_READ_TIMEOUT_SECONDS, remaining))
        if not self.upstream_tls:
            return http.client.HTTPConnection(host, port, timeout=timeout)
        return http.client.HTTPSConnection(
            host,
            port,
            timeout=timeout,
            context=ssl.create_default_context(cafile=CA_FILE),
        )


class _Handler(BaseHTTPRequestHandler):
    server: GatewayServer

    def log_message(self, format: str, *args: Any) -> None:
        del format, args

    def _bearer_is(self, expected: str) -> bool:
        supplied = self.headers.get("Authorization", "")
        return hmac.compare_digest(supplied.encode(), f"Bearer {expected}".encode())

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _discard_body(self) -> None:
        """Read the declared request body so the client finishes sending it.

        Answering and closing while the body is still in flight makes the
        client fail with a broken pipe instead of seeing the refusal.
        """

        try:
            remaining = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return
        remaining = min(remaining, MAX_REQUEST_BYTES)
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 65536))
            if not chunk:
                return
            remaining -= len(chunk)

    def _refuse(self, refusal: _Refused, *, body_read: bool = False) -> None:
        if not body_read:
            self._discard_body()
        self.server.audit(
            {"status": "refused", "error_code": refusal.code, "http": refusal.status}
        )
        # ``invalid_request_error`` with 4xx is not retried by Claude Code.
        self._json(
            refusal.status,
            {
                "type": "error",
                "error": {
                    "type": "invalid_request_error",
                    "message": f"factoryflowbench gateway: {refusal.message}",
                },
            },
        )

    def do_GET(self) -> None:
        self._refuse(_Refused(404, "route", "only POST /v1/messages is served"))

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET

    def do_POST(self) -> None:
        self.close_connection = True
        body_read = False
        try:
            route = self.path.split("?", 1)[0]
            if route in {"/ffb/finish", "/ffb/status"}:
                if not self._bearer_is(self.server.capability):
                    raise _Refused(401, "capability", "capability mismatch")
                if route == "/ffb/finish":
                    self.server.finish()
                self._json(200, self.server.summary())
                return
            if route != "/v1/messages":
                raise _Refused(404, "route", "only POST /v1/messages is served")
            if not self._bearer_is(self.server.bearer):
                raise _Refused(401, "bearer", "gateway token mismatch")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                raise _Refused(411, "length", "Content-Length is required") from None
            if not 0 < length <= MAX_REQUEST_BYTES:
                raise _Refused(413, "length", "request body size is not admitted")
            body = self.rfile.read(length)
            body_read = True
            request_number = self.server.admit(body)
        except _Refused as refusal:
            self._refuse(refusal, body_read=body_read)
            return
        self._relay(body, request_number)

    def _relay(self, body: bytes, request_number: int) -> None:
        server = self.server
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in _HOP_HEADERS
        }
        headers["Authorization"] = f"Bearer {server.token}"
        headers["Accept-Encoding"] = "identity"
        status: int | None = None
        usage: _StreamUsage | None = None
        upstream = server.connect_upstream()
        try:
            upstream.request("POST", self.path, body=body, headers=headers)
            response = upstream.getresponse()
            status = response.status
            usage = _StreamUsage(
                sse="text/event-stream" in response.headers.get("Content-Type", "")
            )
            self.send_response(status)
            for name, value in response.headers.items():
                if name.lower() not in _HOP_HEADERS:
                    self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            while chunk := response.read1(65_536):
                usage.feed(chunk)
                self.wfile.write(chunk)
                self.wfile.flush()
            usage.close()
        except (OSError, http.client.HTTPException):
            if status is None:
                try:
                    self._json(
                        502,
                        {
                            "type": "error",
                            "error": {
                                "type": "api_error",
                                "message": "factoryflowbench gateway: upstream failed",
                            },
                        },
                    )
                except OSError:
                    pass
        finally:
            upstream.close()
            server.settle(status, usage)
            server.audit(
                {
                    "status": "relayed" if status is not None else "upstream-failed",
                    "request": request_number,
                    "http": status,
                    "usage_final": bool(usage and usage.final),
                }
            )


def gateway_main(
    config: Mapping[str, Any], *, auth_file: Path, capability: str
) -> None:
    """Serve one run inside the broker namespace until the host finishes it."""
    server = GatewayServer(
        config, token=load_subscription_token(auth_file), capability=capability
    )
    fd = os.open(
        config["ready_path"],
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(fd, "wb") as handle:
        handle.write(b"ready\n")
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: Path, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self._path))


def _control(socket_path: Path, capability: str, route: str, timeout: float) -> Any:
    connection = _UnixConnection(socket_path, timeout)
    try:
        connection.request(
            "POST",
            route,
            body=b"",
            headers={"Authorization": f"Bearer {capability}", "Content-Length": "0"},
        )
        response = connection.getresponse()
        payload = response.read()
        if response.status != 200:
            raise RuntimeError("claude-code gateway refused the control request")
        return json.loads(payload)
    finally:
        connection.close()


def gateway_status(socket_path: Path, capability: str, *, timeout: float = 5) -> Any:
    """Current accounting (summary shape) without ending the run."""
    return _control(socket_path, capability, "/ffb/status", timeout)


def finish_gateway(socket_path: Path, capability: str, *, timeout: float = 5) -> Any:
    """Finalize broker-owned accounting and stop the gateway."""
    return _control(socket_path, capability, "/ffb/finish", timeout)
