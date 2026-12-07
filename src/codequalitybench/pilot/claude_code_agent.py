"""Harbor agent that runs the unmodified Claude Code program (``claude -p``).

The task sandbox has no network. Claude Code inside it reaches the credential
gateway in the broker namespace as ``ANTHROPIC_BASE_URL`` on loopback, through
one controller-held channel:

- Docker: a Unix socket the host controller binds in the agent log mount
  (``/logs/agent``) and relays byte for byte; a small in-container forwarder
  turns loopback TCP into that socket.
- Modal: the sandbox shares no mount, so an in-sandbox bridge carries the same
  bytes as text frames over the stdin/stdout of one long-lived exec the
  controller holds. The sandbox stays ``block_network=True``.

Claude Code is given only the run-scoped gateway token; the subscription token
never leaves the gateway.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import math
import os
import shlex
import tempfile
import time
from pathlib import Path
from typing import Any

from harbor.agents.base import AgentContext, BaseAgent  # type: ignore[import-untyped]

from codequalitybench.harnesses import CLAUDE_CODE, verify_claude_code_binary
from codequalitybench.pilot.claude_gateway import gateway_status, gateway_token

CONTAINER_ROOT = "/opt/ffb-claude"
CONTAINER_HOME = f"{CONTAINER_ROOT}/home"
RELAY_SOCKET = "gw.sock"
FORWARD_PORT = 41923
KILL_AFTER_SECONDS = 10
EXEC_GRACE_SECONDS = 30
_RELAY_CHUNK = 65_536
_BRIDGE_CHUNK = 32_768
_BRIDGE_LINE_LIMIT = 1 << 20
_BRIDGE_CONNECTIONS = 64
READY_FILE = f"{CONTAINER_ROOT}/forward.ready"

# Runs inside the task container (Python image); standard library only.
FORWARDER = """\
import asyncio, sys

PORT, SOCKET, READY = int(sys.argv[1]), sys.argv[2], sys.argv[3]


async def pipe(reader, writer):
    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


async def handle(client_reader, client_writer):
    try:
        upstream_reader, upstream_writer = await asyncio.open_unix_connection(SOCKET)
    except OSError:
        client_writer.close()
        return
    await asyncio.gather(
        pipe(client_reader, upstream_writer), pipe(upstream_reader, client_writer)
    )


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", PORT)
    open(READY, "w").close()
    async with server:
        await server.serve_forever()


asyncio.run(main())
"""

# Runs inside the Modal task sandbox. One line per frame on stdin/stdout:
# "<connection> <O|D|C> <base64>". The sandbox opens (O); either side sends
# data (D) and closes (C).
BRIDGE = """\
import asyncio, base64, os, sys

PORT, READY = int(sys.argv[1]), sys.argv[2]
writers = {}
count = 0


def send(conn, kind, data=b""):
    sys.stdout.write(f"{conn} {kind} {base64.b64encode(data).decode()}\\n")
    sys.stdout.flush()


async def handle(reader, writer):
    global count
    count += 1
    conn = count
    writers[conn] = writer
    send(conn, "O")
    try:
        while chunk := await reader.read(32768):
            send(conn, "D", chunk)
    except OSError:
        pass
    finally:
        if writers.pop(conn, None) is not None:
            writer.close()
        send(conn, "C")


async def pump(loop):
    while line := await loop.run_in_executor(None, sys.stdin.buffer.readline):
        try:
            head, kind, payload = line.split(b" ", 2)
            conn, data = int(head), base64.b64decode(payload)
        except ValueError:
            continue
        writer = writers.get(conn)
        if writer is None:
            continue
        if kind == b"D":
            try:
                writer.write(data)
                await writer.drain()
            except OSError:
                pass
        else:
            del writers[conn]
            writer.close()


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", PORT)
    open(READY, "w").close()
    async with server:
        await pump(asyncio.get_running_loop())
    os._exit(0)


asyncio.run(main())
"""


def _retain_public_terminal_reason(runtime: dict[str, Any], reason: str) -> None:
    from codequalitybench.pilot.local_operator import _exclusive_json

    with contextlib.suppress(FileExistsError, KeyError, OSError, TypeError, ValueError):
        _exclusive_json(
            Path(str(runtime["run_dir"])) / "broker-private/terminal.json",
            {"reason": reason},
        )


def bridge_command() -> str:
    """The long-lived Modal exec whose stdin/stdout carry the gateway bytes."""
    return shlex.join(
        ["python3", f"{CONTAINER_ROOT}/forward.py", str(FORWARD_PORT), READY_FILE]
    )


def claude_command(
    model: str,
    effort: str,
    limit: int,
    *,
    inline_environment: dict[str, str] | None = None,
) -> str:
    """The in-container script: start the forwarder, then ``claude -p``.

    The stage instruction arrives on stdin. GNU ``timeout`` bounds the run
    inside the sandbox; the host watchdog stops the container as a backstop.
    With ``inline_environment`` (Modal, which accepts no exec environment) the
    bridge is already running and the script exports the variables itself.
    """
    ready = READY_FILE
    claude = shlex.join(
        [
            "timeout",
            f"--kill-after={KILL_AFTER_SECONDS}",
            str(limit),
            f"{CONTAINER_ROOT}/claude",
            "-p",
            "--model",
            model,
            "--effort",
            effort,
            "--output-format",
            "stream-json",
            "--verbose",
            "--dangerously-skip-permissions",
            "--no-session-persistence",
        ]
    )
    wait = (
        f"for _ in $(seq 100); do [ -e {ready} ] && break; sleep 0.1; done\n"
        f"[ -e {ready} ] || {{ %secho 'forwarder did not start' >&2; exit 70; }}\n"
    )
    run = f"{claude} < {CONTAINER_ROOT}/instruction.md\n"
    if inline_environment is not None:
        exports = "".join(
            f"export {name}={shlex.quote(value)}\n"
            for name, value in inline_environment.items()
        )
        return exports + wait % "" + run
    forwarder = shlex.join(
        [
            "python3",
            f"{CONTAINER_ROOT}/forward.py",
            str(FORWARD_PORT),
            f"/logs/agent/{RELAY_SOCKET}",
            ready,
        ]
    )
    return (
        f"{forwarder} >/dev/null 2>&1 & forward=$!\n"
        + wait % "kill $forward; "
        + run
        + "code=$?\n"
        "kill $forward 2>/dev/null\n"
        "exit $code\n"
    )


def claude_environment(capability: str, max_output_tokens: int) -> dict[str, str]:
    """Exec environment: the gateway token only, no host configuration."""
    return {
        "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{FORWARD_PORT}",
        "CLAUDE_CODE_OAUTH_TOKEN": gateway_token(capability),
        "HOME": CONTAINER_HOME,
        # Claude Code refuses skipped permissions as root outside a sandbox.
        "IS_SANDBOX": "1",
        "DISABLE_AUTOUPDATER": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(max_output_tokens),
    }


def stream_result(stdout: str) -> dict[str, Any] | None:
    """The final ``result`` event of a stream-json transcript, if any."""
    result = None
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and event.get("type") == "result":
            result = event
    return result


def exit_status(
    *,
    terminal_receipt: object,
    deadline_passed: bool,
    result: dict[str, Any] | None,
    return_code: int | None,
) -> str:
    """Budget stop, then deadline, then Claude Code's own verdict."""
    if terminal_receipt is not None:
        return "LimitsExceeded"
    if deadline_passed:
        return "TimeExceeded"
    if (
        return_code == 0
        and result is not None
        and result.get("subtype") == "success"
        and result.get("is_error") is False
    ):
        return "Submitted"
    return "AgentError"


class _Relay:
    """Host relay: ``logs_dir/gw.sock`` to the gateway socket, bytes only."""

    def __init__(self, logs_dir: Path, gateway: Path) -> None:
        self.logs_dir = logs_dir
        self.gateway = gateway
        self.server: asyncio.AbstractServer | None = None
        self.connections = 0

    async def start(self) -> None:
        path = self.logs_dir / RELAY_SOCKET
        # Bind through the directory descriptor: Harbor log paths can exceed
        # the 108-byte Unix socket path limit.
        fd = os.open(self.logs_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.server = await asyncio.start_unix_server(
                self._handle, path=f"/proc/self/fd/{fd}/{RELAY_SOCKET}"
            )
        finally:
            os.close(fd)
        # The container user differs from the host user.
        path.chmod(0o666)

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.connections += 1
        try:
            gateway_reader, gateway_writer = await asyncio.open_unix_connection(
                str(self.gateway)
            )
        except OSError:
            writer.close()
            return
        await asyncio.gather(
            _pipe(reader, gateway_writer), _pipe(gateway_reader, writer)
        )

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self.server.wait_closed(), timeout=5)
        with contextlib.suppress(OSError):
            (self.logs_dir / RELAY_SOCKET).unlink()


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while chunk := await reader.read(_RELAY_CHUNK):
            writer.write(chunk)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


class _ExecBridge:
    """Modal relay: one sandbox exec stream to the gateway socket.

    Frames come from the task sandbox and are untrusted. All they can reach is
    the gateway socket, exactly what the Docker relay exposes.
    """

    def __init__(self, stream: Any, gateway: Path) -> None:
        self.stream = stream
        self.gateway = gateway
        self.connections = 0
        self._writers: dict[int, asyncio.StreamWriter] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._lock = asyncio.Lock()

    async def start(self) -> None:
        self._spawn(self._read())

    def _spawn(self, coroutine: Any) -> None:
        task = asyncio.create_task(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _send(self, conn: int, kind: str, data: bytes = b"") -> None:
        async with self._lock:
            await self.stream.write(
                f"{conn} {kind} {base64.b64encode(data).decode()}\n"
            )

    async def _read(self) -> None:
        buffer = ""
        async for text in self.stream:
            *lines, buffer = (buffer + text).split("\n")
            if len(buffer) > _BRIDGE_LINE_LIMIT:
                return
            for line in lines:
                await self._frame(line)

    async def _frame(self, line: str) -> None:
        try:
            head, kind, payload = line.split(" ", 2)
            conn, data = int(head), base64.b64decode(payload, validate=True)
        except ValueError:
            return
        if kind == "O":
            if conn in self._writers or len(self._writers) >= _BRIDGE_CONNECTIONS:
                return
            self.connections += 1
            try:
                reader, opened = await asyncio.open_unix_connection(str(self.gateway))
            except OSError:
                await self._send(conn, "C")
                return
            self._writers[conn] = opened
            self._spawn(self._upstream(conn, reader))
            return
        writer = self._writers.get(conn)
        if writer is None:
            return
        if kind == "D":
            with contextlib.suppress(OSError):
                writer.write(data)
                await writer.drain()
        elif kind == "C":
            del self._writers[conn]
            writer.close()

    async def _upstream(self, conn: int, reader: asyncio.StreamReader) -> None:
        # A dead stream or socket only ends this connection.
        with contextlib.suppress(Exception):
            while chunk := await reader.read(_BRIDGE_CHUNK):
                await self._send(conn, "D", chunk)
            await self._send(conn, "C")
        if (writer := self._writers.pop(conn, None)) is not None:
            writer.close()

    async def stop(self) -> None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self.stream.close(), timeout=5)
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for writer in self._writers.values():
            writer.close()
        self._writers.clear()


class ClaudeCodeAgent(BaseAgent):
    """Credential-free controller for one public ``claude-code`` stage."""

    SUPPORTS_ATIF = False

    def __init__(
        self, logs_dir: Path, model_name: str | None = None, **kwargs: Any
    ) -> None:
        from codequalitybench.pilot.public_operator import validate_public_runtime

        if kwargs.pop("extra_env", None):
            raise ValueError("the claude-code controller forbids agent environment")
        runtime_path = os.environ.get("FFB_PILOT_RUNTIME_CONFIG")
        if not runtime_path:
            raise ValueError("the claude-code controller requires a public runtime")
        runtime = json.loads(Path(runtime_path).read_text())
        validate_public_runtime(runtime)
        if runtime.get("provider") != CLAUDE_CODE:
            raise ValueError("runtime route is not claude-code")
        if model_name != runtime["model"]:
            raise ValueError("the claude-code controller requires the runtime model")
        super().__init__(logs_dir, model_name=model_name, extra_env={}, **kwargs)
        self.runtime: dict[str, Any] = runtime
        self.binary = verify_claude_code_binary(runtime["harness"])
        self.harness_version = str(runtime["harness"]["version"])

    @staticmethod
    def name() -> str:
        return "factoryflowbench-claude-code"

    def version(self) -> str:
        return self.harness_version

    async def setup(self, environment: Any) -> None:
        del environment
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    async def run(
        self, instruction: str, environment: Any, context: AgentContext
    ) -> None:
        from codequalitybench.pilot.local_operator import retain_agent_outcome

        try:
            await self._run(instruction, environment, context)
        except (Exception, KeyboardInterrupt, asyncio.CancelledError):
            retain_agent_outcome(self.runtime, "AgentError")
            raise
        status = (context.metadata or {}).get("exit_status")
        retain_agent_outcome(self.runtime, status)
        if status == "LimitsExceeded":
            _retain_public_terminal_reason(self.runtime, "LimitsExceeded")

    def _deadline(self) -> float:
        return float(self.runtime["protected_origin"]) + float(
            self.runtime["max_wall_seconds"]
        )

    async def _install(
        self, environment: Any, instruction: str, forwarder: str
    ) -> None:
        """Copy the binary, forwarder, instruction and optional CLAUDE.md."""
        await environment.exec(
            shlex.join(["mkdir", "-p", f"{CONTAINER_HOME}/.claude"]), timeout_sec=30
        )
        await environment.upload_file(self.binary, f"{CONTAINER_ROOT}/claude")
        with tempfile.TemporaryDirectory() as staging:
            directory = Path(staging)
            (directory / "forward.py").write_text(forwarder, encoding="utf-8")
            (directory / "instruction.md").write_text(instruction, encoding="utf-8")
            await environment.upload_file(
                directory / "forward.py", f"{CONTAINER_ROOT}/forward.py"
            )
            await environment.upload_file(
                directory / "instruction.md", f"{CONTAINER_ROOT}/instruction.md"
            )
        # Written only for the claude-md instruction-set delivery.
        instruction_set = Path(self.runtime["run_dir"]) / "task/instruction-set.md"
        if instruction_set.is_file() and not instruction_set.is_symlink():
            await environment.upload_file(
                instruction_set, f"{CONTAINER_HOME}/.claude/CLAUDE.md"
            )
        await environment.exec(
            shlex.join(["chmod", "0755", f"{CONTAINER_ROOT}/claude"]), timeout_sec=30
        )

    async def _run(
        self, instruction: str, environment: Any, context: AgentContext
    ) -> None:
        from codequalitybench.pilot.local_operator import (
            enforce_stage_deadline,
            inspect_local_environment,
            local_guard,
            retain_local_source,
        )

        runtime = self.runtime
        on_modal = runtime.get("task_backend") == "modal"
        if on_modal:
            from codequalitybench.pilot.static_modal import inspect_modal_environment

            await inspect_modal_environment(environment, runtime, self.logs_dir)
        else:
            await inspect_local_environment(environment, runtime, self.logs_dir)
        local_guard(runtime)
        capability = Path(runtime["capability_file"]).read_text().strip()
        gateway = Path(str(runtime["socket_path"]))
        await self._install(environment, instruction, BRIDGE if on_modal else FORWARDER)
        local_guard(runtime)
        limit = max(1, math.ceil(self._deadline() - time.monotonic()))
        exec_seconds = limit + KILL_AFTER_SECONDS + EXEC_GRACE_SECONDS
        claude_env = claude_environment(
            capability, int(runtime["max_output_tokens_per_request"])
        )
        relay: _Relay | _ExecBridge
        if on_modal:
            relay = _ExecBridge(
                await environment.open_stream(bridge_command(), exec_seconds), gateway
            )
        else:
            relay = _Relay(self.logs_dir, gateway)
        await relay.start()
        watchdog_fired = asyncio.Event()
        watchdog = asyncio.create_task(
            enforce_stage_deadline(environment, runtime, watchdog_fired)
        )
        stdout = ""
        return_code: int | None = None
        try:
            try:
                completed = await asyncio.wait_for(
                    environment.exec(
                        claude_command(
                            str(self.model_name),
                            str(runtime["reasoning"]),
                            limit,
                            inline_environment=claude_env if on_modal else None,
                        ),
                        cwd="/app",
                        env=None if on_modal else claude_env,
                        timeout_sec=exec_seconds,
                    ),
                    timeout=limit + KILL_AFTER_SECONDS + 2 * EXEC_GRACE_SECONDS,
                )
                stdout = completed.stdout or ""
                return_code = completed.return_code
                (self.logs_dir / "claude-code.stderr.log").write_text(
                    completed.stderr or "", encoding="utf-8"
                )
            except TimeoutError:
                pass
            except Exception:
                # A container stopped at the deadline fails its exec.
                if not watchdog_fired.is_set():
                    raise
        finally:
            try:
                if not watchdog_fired.is_set():
                    watchdog.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await watchdog
            finally:
                await relay.stop()
                await retain_local_source(environment, runtime)
        # Written by the host after the run, from the exec stream, not from a
        # file the task could rewrite.
        (self.logs_dir / "claude-code.stream.jsonl").write_text(
            stdout, encoding="utf-8"
        )
        retain_trajectory(
            self.logs_dir,
            stdout,
            instruction=instruction,
            session_id=str(runtime["run_id"]),
            harness_version=self.harness_version,
        )
        status = await asyncio.to_thread(gateway_status, gateway, capability)
        result = stream_result(stdout)
        outcome = exit_status(
            terminal_receipt=status.get("terminal_receipt"),
            deadline_passed=watchdog_fired.is_set()
            or time.monotonic() >= self._deadline(),
            result=result,
            return_code=return_code,
        )
        usage = status["usage"]
        context.n_input_tokens = (
            usage["input_tokens"]
            + usage["cached_input_tokens"]
            + usage["cache_write_tokens"]
        )
        context.n_cache_tokens = usage["cached_input_tokens"]
        context.n_output_tokens = usage["output_tokens"]
        context.cost_usd = float(status["cost_usd"])
        context.metadata = {
            "actual_billing_status": "claude_subscription",
            "api_equivalent_cost_usd": float(status["cost_usd"]),
            "attempt": 1,
            "exit_status": outcome,
            "harness": f"{CLAUDE_CODE}=={self.harness_version}",
            "model": self.model_name,
            "reasoning": runtime["reasoning"],
            "claude_code_return_code": return_code,
            "claude_code_result_subtype": None
            if result is None
            else result.get("subtype"),
            "claude_code_num_turns": None
            if result is None
            else result.get("num_turns"),
            "relay_connections": relay.connections,
            "stage_id": "initial",
            "lifecycle_complete": False,
            "experimental": True,
        }
        if status.get("terminal_receipt") is not None:
            context.metadata["budget_terminal"] = status["terminal_receipt"]
        (self.logs_dir / "controller-summary.json").write_text(
            json.dumps(context.metadata, indent=2, sort_keys=True) + "\n"
        )


def retain_trajectory(
    logs_dir: Path,
    stdout: str,
    *,
    instruction: str,
    session_id: str,
    harness_version: str,
) -> None:
    """Write the ATIF reading of the transcript beside the native stream.

    The stream is another program's output: a shape the normalizer rejects is
    recorded, never allowed to fail a finished stage.
    """
    from codequalitybench.pilot.claude_code_trajectory import stream_to_atif

    try:
        trajectory, losslessness = stream_to_atif(
            stdout,
            instruction=instruction,
            session_id=session_id,
            harness_version=harness_version,
        )
    except ValueError as error:
        losslessness = {
            "format": "ATIF",
            "native": "claude-code.stream.jsonl",
            "native_retained_byte_for_byte": True,
            "normalized": False,
            "reason": type(error).__name__,
        }
    else:
        (logs_dir / "trajectory.json").write_text(
            json.dumps(trajectory, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    (logs_dir / "trajectory-losslessness.json").write_text(
        json.dumps(losslessness, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
