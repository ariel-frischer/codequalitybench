"""Credential gateway for the claude-code route, against a fake upstream."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from codequalitybench.pilot.broker import validate_accounting_summary
from codequalitybench.pilot.claude_gateway import (
    GatewayServer,
    finish_gateway,
    gateway_status,
    gateway_token,
    load_subscription_token,
)

TOKEN = "sk-ant-oat01-" + "s" * 40
CAPABILITY = "c" * 64
USAGE = {
    "input_tokens": 100,
    "cache_read_input_tokens": 1000,
    "cache_creation_input_tokens": 50,
    "output_tokens": 20,
}


class FakeUpstream(ThreadingHTTPServer):
    """Anthropic Messages stand-in: records headers and bodies it receives."""

    def __init__(
        self,
        *,
        status: int = 200,
        sse: bool = True,
        usage: dict[str, Any] | None = None,
    ) -> None:
        self.status = status
        self.sse = sse
        self.usage = USAGE if usage is None else usage
        self.seen: list[dict[str, Any]] = []
        super().__init__(("127.0.0.1", 0), _UpstreamHandler)


class _UpstreamHandler(BaseHTTPRequestHandler):
    server: FakeUpstream

    def log_message(self, format: str, *args: Any) -> None:
        del format, args

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append(
            {"path": self.path, "headers": dict(self.headers), "body": body}
        )
        if self.server.status != 200:
            payload = b'{"type":"error","error":{"type":"overloaded_error"}}'
            self.send_response(self.server.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.server.sse:
            usage = self.server.usage
            start = {**usage, "output_tokens": 1}
            final = {
                k: usage[k]
                for k in ("output_tokens", "output_tokens_details")
                if k in usage
            }
            events: list[dict[str, Any]] = [
                {"type": "message_start", "message": {"usage": start}},
                {"type": "message_delta", "usage": final},
                {"type": "message_stop"},
            ]
            payload = b"".join(
                b"event: "
                + event["type"].encode()
                + b"\ndata: "
                + json.dumps(event).encode()
                + b"\n\n"
                for event in events
            )
            content_type = "text/event-stream"
        else:
            payload = json.dumps(
                {"type": "message", "usage": self.server.usage}
            ).encode()
            content_type = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def _config(tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    tier = {
        "input_tokens_above": 0,
        "input_per_million": "5",
        "output_per_million": "25",
        "cache_read_per_million": "0.5",
        "cache_write_per_million": "6.25",
    }
    return {
        "public_request": {"provider": "claude-code"},
        "run_id": "run-1",
        "model": "claude-opus-5-5",
        "reasoning": "medium",
        "list_pricing": {"basis": "pi-ai-catalog-list", "tiers": [tier]},
        "max_cost_usd": 5.0,
        "max_requests": 3,
        "max_total_tokens": 100_000,
        "max_output_tokens": 20_000,
        "max_output_tokens_per_request": 8192,
        "max_wall_seconds": 600,
        "socket_path": str(tmp_path / "gw.sock"),
        "audit_path": str(tmp_path / "broker.audit.jsonl"),
    } | overrides


def _start(
    tmp_path: Path, upstream: FakeUpstream, **overrides: Any
) -> Iterator[GatewayServer]:
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    server = GatewayServer(
        _config(tmp_path, **overrides),
        token=TOKEN,
        capability=CAPABILITY,
        upstream=("127.0.0.1", upstream.server_address[1]),
        upstream_tls=False,
    )
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    ).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        upstream.shutdown()
        upstream.server_close()


@pytest.fixture
def upstream() -> FakeUpstream:
    return FakeUpstream()


@pytest.fixture
def gateway(tmp_path: Path, upstream: FakeUpstream) -> Iterator[GatewayServer]:
    yield from _start(tmp_path, upstream)


class _Unix(http.client.HTTPConnection):
    def __init__(self, path: str) -> None:
        super().__init__("localhost", timeout=10)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)


def _post(
    server: GatewayServer,
    body: dict[str, Any] | bytes,
    *,
    path: str = "/v1/messages?beta=true",
    bearer: str | None = None,
    method: str = "POST",
) -> tuple[int, bytes]:
    connection = _Unix(server.config["socket_path"])
    payload = body if isinstance(body, bytes) else json.dumps(body).encode()
    connection.request(
        method,
        path,
        body=payload,
        headers={
            "Authorization": f"Bearer {bearer or gateway_token(CAPABILITY)}",
            "Content-Type": "application/json",
            "anthropic-beta": "oauth-2025-04-20",
            "Accept-Encoding": "gzip",
        },
    )
    response = connection.getresponse()
    try:
        return response.status, response.read()
    finally:
        connection.close()


def _request(**overrides: Any) -> dict[str, Any]:
    return {
        "model": "claude-opus-5-5",
        "max_tokens": 8192,
        "output_config": {"effort": "medium"},
        "stream": True,
        "messages": [{"role": "user", "content": "hi"}],
    } | overrides


def test_relays_with_the_real_token_and_counts_usage(
    gateway: GatewayServer, upstream: FakeUpstream
) -> None:
    status, body = _post(gateway, _request())

    assert status == 200
    assert b"message_delta" in body
    [seen] = upstream.seen
    assert seen["path"] == "/v1/messages?beta=true"
    assert seen["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert seen["headers"]["Accept-Encoding"] == "identity"
    assert seen["headers"]["anthropic-beta"] == "oauth-2025-04-20"
    assert json.loads(seen["body"]) == _request()
    summary = gateway_status(Path(gateway.config["socket_path"]), CAPABILITY)
    assert summary["request_count"] == summary["response_count"] == 1
    assert summary["usage"] == {
        "input_tokens": 100,
        "cached_input_tokens": 1000,
        "cache_write_tokens": 50,
        "output_tokens": 20,
        "reasoning_tokens": 0,
        "total_tokens": 1170,
    }
    # 100*5 + 20*25 + 1000*0.5 + 50*6.25 per million.
    assert summary["cost_usd"] == "0.0018125"
    assert summary["terminal_receipt"] is None


def test_json_responses_are_counted(tmp_path: Path) -> None:
    for server in _start(tmp_path, FakeUpstream(sse=False)):
        assert _post(server, _request(stream=False))[0] == 200
        summary = gateway_status(Path(server.config["socket_path"]), CAPABILITY)
        assert summary["usage"]["output_tokens"] == 20
        assert summary["accounting_status"] == "complete"


@pytest.mark.parametrize("sse", [True, False])
def test_one_hour_cache_writes_and_thinking_are_accounted(
    tmp_path: Path, sse: bool
) -> None:
    usage = USAGE | {
        "cache_creation": {
            "ephemeral_5m_input_tokens": 10,
            "ephemeral_1h_input_tokens": 40,
        },
        "output_tokens_details": {"thinking_tokens": 7},
    }
    for server in _start(tmp_path, FakeUpstream(sse=sse, usage=usage)):
        assert _post(server, _request(stream=sse))[0] == 200
        summary = gateway_status(Path(server.config["socket_path"]), CAPABILITY)
        assert summary["usage"]["reasoning_tokens"] == 7
        assert summary["usage"]["total_tokens"] == 1170
        # The 40 one-hour tokens cost 2 * input (10) instead of 6.25 per million.
        assert summary["cost_usd"] == "0.0019625"


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"model": "claude-sonnet-5"}, "model-mismatch"),
        ({"output_config": {"effort": "high"}}, "effort-mismatch"),
        ({"output_config": None}, "effort-mismatch"),
        ({"max_tokens": 8193}, "max-tokens"),
        ({"max_tokens": "8192"}, "max-tokens"),
    ],
)
def test_refuses_unadmitted_requests_before_dispatch(
    gateway: GatewayServer,
    upstream: FakeUpstream,
    change: dict[str, Any],
    code: str,
) -> None:
    status, body = _post(gateway, _request(**change))

    assert status == 400
    assert json.loads(body)["error"]["type"] == "invalid_request_error"
    assert upstream.seen == []
    audit = Path(gateway.config["audit_path"]).read_text().splitlines()
    assert json.loads(audit[-1])["error_code"] == code


def test_refuses_wrong_bearer_route_and_method(
    gateway: GatewayServer, upstream: FakeUpstream
) -> None:
    assert _post(gateway, _request(), bearer=TOKEN)[0] == 401
    assert _post(gateway, _request(), path="/v1/complete")[0] == 404
    assert _post(gateway, _request(), path="/api/oauth/profile")[0] == 404
    assert _post(gateway, _request(), method="PUT")[0] == 404
    assert _post(gateway, b"not json")[0] == 400
    # The run capability is the control bearer, never a messages bearer.
    assert _post(gateway, _request(), bearer=CAPABILITY)[0] == 401
    assert upstream.seen == []


def test_refusal_reaches_a_client_that_sends_its_body_late(
    gateway: GatewayServer,
) -> None:
    payload = json.dumps(_request()).encode()
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(10)
    client.connect(gateway.config["socket_path"])
    try:
        client.sendall(
            b"POST /v1/messages HTTP/1.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer wrong\r\n"
            + f"Content-Length: {len(payload)}\r\n\r\n".encode()
        )
        # Long enough for a gateway that answers without reading the body to
        # close the socket, which would break the send below.
        time.sleep(0.2)
        client.sendall(payload)
        status_line = client.makefile("rb").readline()
    finally:
        client.close()

    assert status_line.split()[1] == b"401"


def test_control_routes_require_the_capability(gateway: GatewayServer) -> None:
    socket_path = Path(gateway.config["socket_path"])
    with pytest.raises(RuntimeError):
        gateway_status(socket_path, gateway_token(CAPABILITY))
    with pytest.raises(RuntimeError):
        finish_gateway(socket_path, "wrong")


def test_request_limit_stops_before_dispatch(
    gateway: GatewayServer, upstream: FakeUpstream
) -> None:
    for _ in range(3):
        assert _post(gateway, _request())[0] == 200
    status, body = _post(gateway, _request())

    assert status == 400
    assert b"request-count-limit" in body
    assert len(upstream.seen) == 3
    receipt = gateway_status(Path(gateway.config["socket_path"]), CAPABILITY)[
        "terminal_receipt"
    ]
    assert receipt["dimension"] == "request-count"
    assert receipt["provider_dispatched"] is False


@pytest.mark.parametrize(
    ("overrides", "dimension"),
    [
        ({"max_total_tokens": 100}, "total-tokens"),
        ({"max_output_tokens": 10}, "output-tokens"),
        ({"max_cost_usd": 0.001}, "api-equivalent-cost"),
    ],
)
def test_usage_ceilings_stop_the_next_request(
    tmp_path: Path, overrides: dict[str, Any], dimension: str
) -> None:
    upstream = FakeUpstream()
    for server in _start(tmp_path, upstream, **overrides):
        assert _post(server, _request())[0] == 200
        assert _post(server, _request())[0] == 400
        assert len(upstream.seen) == 1
        summary = gateway_status(Path(server.config["socket_path"]), CAPABILITY)
        assert summary["terminal_receipt"]["dimension"] == dimension
        assert summary["overshoot"] is True


def test_wall_limit_stops_before_dispatch(tmp_path: Path) -> None:
    upstream = FakeUpstream()
    for server in _start(tmp_path, upstream, max_wall_seconds=0):
        status, body = _post(server, _request())
        assert status == 400
        assert b"wall-time-limit" in body
        assert upstream.seen == []


def test_upstream_errors_are_retries_not_responses(tmp_path: Path) -> None:
    for server in _start(tmp_path, FakeUpstream(status=529)):
        assert _post(server, _request())[0] == 529
        summary = gateway_status(Path(server.config["socket_path"]), CAPABILITY)
        assert summary["request_count"] == 1
        assert summary["response_count"] == 0
        assert summary["retry_reasons"] == {"http-5xx": 1}


def test_finish_writes_a_valid_summary_and_no_secret(
    gateway: GatewayServer, tmp_path: Path
) -> None:
    assert _post(gateway, _request())[0] == 200
    finish_gateway(Path(gateway.config["socket_path"]), CAPABILITY)

    summary = json.loads((tmp_path / "accounting-summary.json").read_text())
    validate_accounting_summary(summary, run_id="run-1", attempt=1)
    assert summary["request_count"] == 1
    for path in tmp_path.iterdir():
        if path.is_file():
            data = path.read_bytes()
            assert TOKEN.encode() not in data
            assert gateway_token(CAPABILITY).encode() not in data


def test_subscription_token_file_shape(tmp_path: Path) -> None:
    auth = tmp_path / "auth.json"
    auth.write_text(json.dumps({"claude_code_oauth_token": TOKEN}))
    assert load_subscription_token(auth) == TOKEN
    auth.write_text(json.dumps({"claude_code_oauth_token": TOKEN, "x": 1}))
    with pytest.raises(ValueError, match="shape"):
        load_subscription_token(auth)
    auth.write_text(json.dumps({"claude_code_oauth_token": "sk-ant-api03-x"}))
    with pytest.raises(ValueError, match="malformed"):
        load_subscription_token(auth)
