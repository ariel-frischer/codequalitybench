"""Small, fail-closed bubblewrap runner for selected static-analysis inputs."""

from __future__ import annotations

import os
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from codequalitybench.pilot.grading_containment import bwrap_network_arguments

_MAX_WALL_SECONDS = 30.0
_MAX_CPU_SECONDS = 15
_MAX_ADDRESS_SPACE = 4 * 1024 * 1024 * 1024
_MAX_PROCESSES = 256
_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_OUTPUT_FILES = 32
_MAX_OUTPUT_FILE_BYTES = 16 * 1024 * 1024
_DEFAULT_OUTPUT_BYTES = 4 * 1024 * 1024

_ALLOWED_EXECUTABLE_NAMES = frozenset(
    {
        "biome",
        "go",
        "jscpd",
        "lizard",
        "mypy",
        "node",
        "pygount",
        "python",
        "python3",
        "python3.13",
        "ruff",
        "tsc",
    }
)


@dataclass(frozen=True, slots=True)
class ContainedResult:
    """Bounded subprocess result with volatile timing intentionally omitted."""

    stdout: str
    stderr: str
    returncode: int | None
    timed_out: bool = False
    output_limited: bool = False
    output_files: dict[str, bytes] | None = None


def validate_relative_path(path: str) -> str:
    """Validate a source path before it crosses into the contained workspace."""

    if not isinstance(path, str) or not path or "\x00" in path:
        raise ValueError("source paths must be non-empty relative UTF-8 names")
    if "\\" in path:
        raise ValueError("source paths must use POSIX relative separators")
    parsed = PurePosixPath(path)
    if parsed.is_absolute() or any(part in {"", ".", ".."} for part in parsed.parts):
        raise ValueError("source paths must be relative and must not contain ..")
    return parsed.as_posix()


def _venv_root(path: Path) -> Path | None:
    """The virtual environment holding ``path``, whatever its directory name.

    Bound whole so ``pyvenv.cfg`` and site-packages are visible: the Modal image
    venv is ``/opt/ffb/venv``, not a ``.venv`` checkout directory.
    """
    for parent in path.parents:
        if (parent / "pyvenv.cfg").is_file():
            return parent
    return None


def _runtime_roots(argv: Sequence[str]) -> set[Path]:
    roots: set[Path] = set()
    for item in argv:
        if not item.startswith("/"):
            continue
        path = Path(item)
        if not path.exists():
            continue
        resolved = path.resolve()
        if "/node_modules/" in resolved.as_posix():
            parts = resolved.parts
            index = next(
                (i for i, part in enumerate(parts) if part == "node_modules"),
                None,
            )
            if index is not None and index >= 1:
                roots.add(Path(*parts[:index]))
                continue
        venv_root = _venv_root(path)
        if venv_root is not None:
            roots.add(venv_root)
            venv_bin = venv_root / "bin"
            for candidate in venv_bin.glob("python*"):
                if not candidate.is_symlink():
                    continue
                target = os.readlink(candidate)
                if target.startswith("/"):
                    roots.add(Path(target).parent.parent)
            if resolved != path:
                roots.add(resolved.parent)
            continue
        if "/mise/installs/" in resolved.as_posix():
            roots.add(Path(*resolved.parts[: resolved.parts.index("installs") + 3]))
            continue
        roots.add(path.parent if path.is_file() else path)
        if resolved != path:
            roots.add(resolved.parent)
    return roots


def _add_parent_dirs(arguments: list[str], path: Path) -> None:
    """Create mountpoint parents beneath masked home before a bind mount."""

    if not path.is_absolute() or path.parent == path:
        return
    parents: list[Path] = []
    current = path.parent
    while current != Path("/") and current != Path("/home"):
        parents.append(current)
        current = current.parent
    for parent in reversed(parents):
        arguments.extend(("--dir", parent.as_posix()))


def _append_runtime_bind(arguments: list[str], root: Path) -> None:
    if not root.exists():
        return
    destination = root.as_posix()
    if destination.startswith("/home/"):
        _add_parent_dirs(arguments, root)
    arguments.extend(("--ro-bind", root.as_posix(), destination))


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    """Kill the owned subprocess group, including descendants in the sandbox."""

    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    except PermissionError:
        process.kill()


def _wait_until(process: subprocess.Popen[bytes], deadline: float) -> bool:
    """Reap a process using only the remaining wall budget."""

    if process.poll() is not None:
        return True
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        _kill_process_group(process)
        _reap_after_kill(process)
        return False
    try:
        process.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _kill_process_group(process)
        _reap_after_kill(process)
        return False
    return time.monotonic() <= deadline


def _reap_after_kill(process: subprocess.Popen[bytes]) -> bool:
    """Reap an already-killed owned process without an unbounded wait."""

    if process.poll() is not None:
        return True
    try:
        process.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        return False
    return True


def _bounded_read(
    process: subprocess.Popen[bytes],
    max_output_bytes: int,
    max_wall_seconds: float,
) -> tuple[bytes, bytes, bool, bool]:
    selector = selectors.DefaultSelector()
    streams: dict[int, bytearray] = {}
    stdout_fd = process.stdout.fileno() if process.stdout is not None else None
    stderr_fd = process.stderr.fileno() if process.stderr is not None else None
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            selector.register(stream, selectors.EVENT_READ)
            streams[stream.fileno()] = bytearray()

    limited = False
    deadline = time.monotonic() + max_wall_seconds
    timed_out = False
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _kill_process_group(process)
                break
            for key, _ in selector.select(min(remaining, 0.25)):
                fd = key.fd
                chunk = os.read(fd, 65536)
                if not chunk:
                    selector.unregister(fd)
                    continue
                buffer = streams[fd]
                remaining_bytes = max_output_bytes - sum(
                    len(item) for item in streams.values()
                )
                if remaining_bytes <= 0:
                    limited = True
                    _kill_process_group(process)
                    break
                buffer.extend(chunk[:remaining_bytes])
                if len(chunk) > remaining_bytes:
                    limited = True
                    _kill_process_group(process)
                    break
            if limited:
                break
        deadline_expired = time.monotonic() > deadline
        if process.poll() is None:
            if limited:
                if not _reap_after_kill(process):
                    timed_out = True
            elif not _wait_until(process, deadline):
                timed_out = True
        elif deadline_expired or process.returncode is None:
            timed_out = True
    finally:
        selector.close()
    stdout = bytes(streams.get(stdout_fd, b"")) if stdout_fd is not None else b""
    stderr = bytes(streams.get(stderr_fd, b"")) if stderr_fd is not None else b""
    return stdout, stderr, timed_out, limited


def _safe_output_files(output_root: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    captured_bytes = 0
    for path in output_root.rglob("*"):
        try:
            relative_path = path.relative_to(output_root)
        except ValueError:
            continue
        ancestors = [output_root]
        ancestor = output_root
        for part in relative_path.parts:
            ancestor /= part
            ancestors.append(ancestor)
        if any(path_part.is_symlink() for path_part in ancestors):
            continue
        try:
            descriptor = os.open(
                path,
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            )
        except OSError:
            continue
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                continue
            if (
                len(result) >= _MAX_OUTPUT_FILES
                or metadata.st_size > _MAX_OUTPUT_FILE_BYTES
                or captured_bytes + metadata.st_size > _MAX_OUTPUT_FILE_BYTES
            ):
                continue
            chunks: list[bytes] = []
            remaining = metadata.st_size
            while remaining:
                chunk = os.read(descriptor, min(1024 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            if remaining:
                continue
            content = b"".join(chunks)
        finally:
            os.close(descriptor)
        relative = relative_path.as_posix()
        result[relative] = content
        captured_bytes += len(content)
    return result


def _restore_tree_permissions(source_root: Path) -> None:
    """Restore owned temporary source permissions before TemporaryDirectory cleanup."""

    if not source_root.exists() or source_root.is_symlink():
        return
    for path in sorted(source_root.rglob("*"), key=lambda item: len(item.parts)):
        if path.is_symlink():
            continue
        path.chmod(0o755 if path.is_dir() else 0o644)
    source_root.chmod(0o755)


def run_contained(
    argv: Sequence[str],
    *,
    files: Mapping[str, str] | None = None,
    environment: Mapping[str, str] | None = None,
    max_output_bytes: int = _DEFAULT_OUTPUT_BYTES,
    max_wall_seconds: float = _MAX_WALL_SECONDS,
) -> ContainedResult:
    """Run one fixed analyzer command in a private, read-only source workspace.

    ``argv`` must name one of the explicitly supported analyzer runtimes. The
    caller owns the command profile; this runner only supplies filesystem,
    namespace, environment, and finite-resource containment.
    """

    if not argv:
        raise ValueError("contained command cannot be empty")
    if max_output_bytes <= 0:
        raise ValueError("max_output_bytes must be positive")
    if max_output_bytes > _DEFAULT_OUTPUT_BYTES:
        raise ValueError("max_output_bytes exceeds the containment bound")
    if max_wall_seconds <= 0 or max_wall_seconds > _MAX_WALL_SECONDS:
        raise ValueError("max_wall_seconds must be within the containment bound")
    executable = Path(argv[0])
    if executable.name not in _ALLOWED_EXECUTABLE_NAMES:
        raise ValueError(f"executable is not on the analyzer allowlist: {argv[0]}")
    if not executable.is_absolute() or not executable.exists():
        raise ValueError(f"analyzer executable is unavailable: {argv[0]}")

    normalized_files: dict[str, str] = {}
    for name, content in (files or {}).items():
        normalized = validate_relative_path(name)
        if not isinstance(content, str):
            raise TypeError("source contents must be UTF-8 strings")
        try:
            content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("source contents must be valid UTF-8") from exc
        normalized_files[normalized] = content

    bwrap = shutil.which("bwrap")
    if bwrap is None:
        raise RuntimeError("bubblewrap is required for contained analyzers")
    prlimit = shutil.which("prlimit")
    if prlimit is None:
        raise RuntimeError("prlimit is required for contained analyzers")
    with tempfile.TemporaryDirectory(prefix="factoryflowbench-language-") as temp_root:
        root = Path(temp_root)
        source_root = root / "source"
        output_root = root / "output"
        source_root.mkdir()
        output_root.mkdir()
        for name, content in normalized_files.items():
            destination = source_root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8", newline="")
        for directory in sorted(
            {path.parent for path in source_root.rglob("*") if path.is_file()},
            key=lambda item: len(item.parts),
        ):
            directory.chmod(0o555)
        for path in source_root.rglob("*"):
            if path.is_file():
                path.chmod(0o444)
        source_root.chmod(0o555)

        command: list[str] = [bwrap]
        command.extend(
            (
                "--unshare-all",
                *bwrap_network_arguments(),
                "--new-session",
                "--die-with-parent",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--ro-bind",
                "/lib",
                "/lib",
            )
        )
        for system_dir in ("/lib64", "/bin", "/sbin"):
            if Path(system_dir).exists():
                command.extend(("--ro-bind", system_dir, system_dir))
        command.extend(
            (
                "--dir",
                "/etc",
                "--ro-bind",
                "/etc/ld.so.cache",
                "/etc/ld.so.cache",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--tmpfs",
                "/home",
                "--tmpfs",
                "/root",
                "--tmpfs",
                "/run",
                "--ro-bind",
                source_root.as_posix(),
                "/workspace",
                "--bind",
                output_root.as_posix(),
                "/output",
                "--chdir",
                "/workspace",
            )
        )
        for runtime_root in sorted(
            _runtime_roots(argv), key=lambda item: len(item.parts)
        ):
            _append_runtime_bind(command, runtime_root)

        path_entries = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        path_entries.extend(
            root.as_posix() + "/bin"
            for root in _runtime_roots(argv)
            if (root / "bin").is_dir()
        )
        env = {
            "PATH": os.pathsep.join(dict.fromkeys(path_entries)),
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPYCACHEPREFIX": "/tmp/pycache",
            "GOTOOLCHAIN": "local",
            "GOPROXY": "off",
            "GOSUMDB": "off",
            "GONOSUMDB": "*",
            "CGO_ENABLED": "0",
            "GOFLAGS": "-mod=readonly -buildvcs=false",
            "JSCPD_NO_TIPS": "1",
            "BIOME_LOG_LEVEL": "none",
        }
        if environment:
            for key, value in environment.items():
                if "=" in key or "\x00" in key or "\x00" in value:
                    raise ValueError("invalid contained environment entry")
                env[key] = value
        for key, value in env.items():
            command.extend(("--setenv", key, value))

        inner_command = [
            prlimit,
            f"--cpu={_MAX_CPU_SECONDS}",
            f"--as={_MAX_ADDRESS_SPACE}",
            f"--nproc={_MAX_PROCESSES}",
            f"--fsize={_MAX_FILE_BYTES}",
            "--",
            *argv,
        ]
        command.extend(inner_command)
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            stdout, stderr, timed_out, output_limited = _bounded_read(
                process, max_output_bytes, max_wall_seconds
            )
            if process.poll() is None:
                _kill_process_group(process)
                try:
                    process.wait(timeout=0.5)
                except subprocess.TimeoutExpired:
                    pass
            return ContainedResult(
                stdout.decode("utf-8", errors="replace"),
                stderr.decode("utf-8", errors="replace"),
                process.returncode,
                timed_out,
                output_limited,
                _safe_output_files(output_root),
            )
        finally:
            _restore_tree_permissions(source_root)


__all__ = ["ContainedResult", "run_contained", "validate_relative_path"]
