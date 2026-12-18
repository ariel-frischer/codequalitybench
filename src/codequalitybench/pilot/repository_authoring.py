"""Explicit offline contained authoring checks, never a model benchmark runner.

Not invoked by discovery or ordinary make check. Every baseline/reference test
runs in a fresh, credential-free, network-disabled bubblewrap namespace.
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time
from pathlib import Path
from typing import Any

from codequalitybench.pilot.grading_containment import bwrap_network_arguments
from codequalitybench.pilot.repository_checks import (
    _DRIVER,
    CheckControl,
    canary_module,
    expected_behavioral_ids,
    expected_regression_ids,
    new_control,
    parse_collection,
    parse_receipt,
    supervised_run,
)
from codequalitybench.pilot.repository_runtime import materialize_test_toolchain
from codequalitybench.pilot.run_grading import GraderUnavailable
from codequalitybench.repository_tasks import (
    REPOSITORY_TASK_IDS,
    digest,
    load_task,
    materialize_repository,
)


def sandbox_command(
    workspace: Path,
    verifier: Path,
    arguments: list[str],
    *,
    toolchain: Path | None = None,
    read_only: bool = False,
) -> list[str]:
    """Expose only runtime libraries, one disposable repository, and its verifier."""
    bwrap = shutil.which("bwrap")
    if bwrap is None or sys.version_info[:2] != (3, 13):
        raise ValueError("authoring checks require bubblewrap and Python 3.13")
    for path in (workspace, verifier, *((toolchain,) if toolchain is not None else ())):
        if path.is_symlink() or not path.is_dir():
            raise ValueError("authoring inputs must be real directories")
    command = [
        bwrap,
        "--unshare-all",
        *bwrap_network_arguments(),
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    for name in ("lib", "lib64", "bin", "sbin"):
        path = Path("/") / name
        if path.is_symlink():
            command += ["--symlink", os.readlink(path), str(path)]
        elif path.is_dir():
            command += ["--ro-bind", str(path), str(path)]
    command += [
        "--ro-bind",
        str(Path(sys.base_prefix).resolve()),
        "/opt/python",
        "--ro-bind",
        str(toolchain.absolute())
        if toolchain is not None
        else sysconfig.get_path("purelib"),
        "/opt/site",
        "--ro-bind" if read_only else "--bind",
        str(workspace.absolute()),
        "/app",
        "--ro-bind",
        str(verifier.absolute()),
        "/verifier",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        *(["--size", "67108864"] if read_only else []),
        "--tmpfs",
        "/tmp",
        "--setenv",
        "PATH",
        "/opt/python/bin:/usr/bin",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "PYTHONPATH",
        "/app/src:/app:/opt/site",
        "--setenv",
        "PYTHONNOUSERSITE",
        "1",
        "--setenv",
        "PYTHONDONTWRITEBYTECODE",
        "1",
        "--setenv",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "1",
        "--setenv",
        "MALLOC_ARENA_MAX",
        "2",
        "--chdir",
        "/app",
        "/opt/python/bin/python3.13",
        *arguments,
    ]
    return command


def _limits() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024**2, 16 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_check(
    workspace: Path,
    verifier: Path,
    arguments: list[str],
    log: Path,
    *,
    control: CheckControl,
    toolchain: Path | None = None,
) -> dict[str, Any]:
    """Run one contained driver, sending its control record only on stdin."""
    start = time.monotonic()
    command = sandbox_command(workspace, verifier, arguments, toolchain=toolchain)
    with log.open("xb") as stream:
        try:
            result = subprocess.run(
                command,
                input=control.encode(),
                stdout=stream,
                stderr=subprocess.STDOUT,
                timeout=120,
                env={"PATH": "/usr/bin:/bin"},
                preexec_fn=_limits,
                check=False,
            )
            code = result.returncode
        except subprocess.TimeoutExpired:
            code = 124
    return {
        "arguments": arguments,
        "returncode": code,
        "elapsed_seconds": time.monotonic() - start,
        "log": str(log),
        "log_digest": digest(log.read_bytes()),
    }


def probe_sandbox(scratch: Path, *, toolchain: Path) -> None:
    """Start the exact check namespace once with no candidate code in it.

    Raises ``GraderUnavailable`` when bubblewrap cannot build the namespace,
    for example when a new network namespace cannot bring up loopback. The
    probe runs only an empty interpreter, so candidate output can never make a
    real test outcome look like an infrastructure failure.
    """
    workspace, verifier = scratch / "probe-workspace", scratch / "probe-verifier"
    workspace.mkdir()
    verifier.mkdir()
    command = sandbox_command(
        workspace, verifier, ["-I", "-S", "-c", ""], toolchain=toolchain
    )
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
            env={"PATH": "/usr/bin:/bin"},
            preexec_fn=_limits,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise GraderUnavailable("sandbox-unavailable: probe timed out") from error
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).decode(errors="replace").strip()
        raise GraderUnavailable(f"sandbox-unavailable: {detail or result.returncode}")


def check_variant(
    repository: Path, task_id: str, variant: str, output: Path
) -> dict[str, Any]:
    """Evaluate reviewed task authoring artifacts in contained disposable trees."""
    task, files = load_task(repository, task_id)
    root = repository / "benchmarks/repository-tasks" / task_id
    variants = {
        "baseline": None,
        "reference": "reference/solution.patch",
        "alternative": "reference/alternative.patch",
    }
    variants.update(
        {
            f"negative:{Path(name).stem}": name
            for name in task["file_digests"]
            if name.startswith("negative/") and name.endswith(".patch")
        }
    )
    if variant not in variants:
        raise ValueError("unknown repository authoring variant")
    if not output.is_absolute() or output.exists() or output.is_symlink():
        raise ValueError("authoring output must be a fresh absolute directory")
    output.mkdir(mode=0o700, parents=True)
    scratch = os.environ.get("JCODE_SCRATCH_DIR")
    with tempfile.TemporaryDirectory(
        prefix="ffb-repository-authoring-", dir=scratch
    ) as temporary:
        base = Path(temporary)
        workspace = base / "repository"
        materialize_repository(files, workspace)
        toolchain = base / "toolchain"
        materialize_test_toolchain(toolchain)
        verifier_files = {
            name.removeprefix("verifier/"): (root / name).read_bytes()
            for name in task["file_digests"]
            if name.startswith("verifier/")
        }
        pristine_workspace = base / "pristine"
        shutil.copytree(workspace, pristine_workspace)
        patch = variants[variant]
        if patch is not None:
            # Git applies text only, with its traversal and symlink protections.
            # No hooks, task imports, shell, or repository-owned command runs here.
            patched = subprocess.run(
                ["git", "apply", "--check", str((root / patch).absolute())],
                cwd=workspace,
                capture_output=True,
                timeout=15,
                env={
                    "PATH": "/usr/bin:/bin",
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "HOME": str(base),
                    "GIT_CEILING_DIRECTORIES": str(base),
                },
                check=False,
            )
            if patched.returncode:
                raise ValueError("reference patch does not apply to pinned upstream")
            subprocess.run(
                ["git", "apply", str((root / patch).absolute())],
                cwd=workspace,
                capture_output=True,
                timeout=15,
                env={
                    "PATH": "/usr/bin:/bin",
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "HOME": str(base),
                    "GIT_CEILING_DIRECTORIES": str(base),
                },
                check=True,
            )
        regression_workspace = base / "regression"
        shutil.copytree(workspace, regression_workspace)
        regression_arguments = [
            "-I",
            "-S",
            "/verifier/driver.py",
            "regression",
            *task["regression_tests"],
        ]
        expected = expected_behavioral_ids(verifier_files)
        behavioral = supervised_run(
            run_check,
            control := new_control(
                "behavioral", canary_module=canary_module("behavioral", expected)
            ),
            workspace,
            base / "verifier-behavioral",
            verifier_files,
            ["-I", "-S", "/verifier/driver.py", "behavioral"],
            output / "behavior.log",
            toolchain=toolchain,
        )
        behavioral.update(
            parse_receipt(
                (output / "behavior.log").read_bytes(),
                behavioral["returncode"],
                control,
                expected=expected,
            )
        )
        # The pristine tree, not the candidate, fixes which upstream tests run.
        collection = supervised_run(
            run_check,
            control := new_control("regression", collect_only=True),
            pristine_workspace,
            base / "verifier-collection",
            verifier_files,
            regression_arguments,
            base / "collection.log",
            toolchain=toolchain,
        )
        collected = parse_collection(
            (base / "collection.log").read_bytes(), collection["returncode"], control
        )
        if collected is None:
            raise ValueError("pristine regression collection failed")
        patched_files = {
            path.relative_to(regression_workspace).as_posix(): path.read_bytes()
            for path in regression_workspace.rglob("*")
            if path.is_file()
        }
        expected = expected_regression_ids(collected, patched_files, files)
        regression = supervised_run(
            run_check,
            control := new_control(
                "regression", canary_module=canary_module("regression", expected)
            ),
            regression_workspace,
            base / "verifier-regression",
            verifier_files,
            regression_arguments,
            output / "regression.log",
            toolchain=toolchain,
        )
        regression.update(
            parse_receipt(
                (output / "regression.log").read_bytes(),
                regression["returncode"],
                control,
                expected=expected,
                exact=False,
            )
        )
        result = {
            "schema_version": "repository-authoring-evidence-v1",
            "task_id": task_id,
            "task_digest": digest((root / "task.json").read_bytes()),
            "variant": variant,
            "patch_digest": digest((root / patch).read_bytes()) if patch else None,
            "upstream_commit": task["upstream"]["commit"],
            "source_files": len(files),
            "source_bytes": sum(map(len, files.values())),
            "behavioral": behavioral,
            "regression": regression,
            "correctness": behavioral["status"] == regression["status"] == "passed",
            "verifier_driver_digest": digest(_DRIVER.encode()),
            "containment": "bubblewrap-unshare-all-copied-toolchain-no-credentials",
            "model_execution": False,
            "difficulty_calibrated": False,
            "corpus_accepted": False,
        }
    (output / "result.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n"
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument("--task", required=True, choices=sorted(REPOSITORY_TASK_IDS))
    parser.add_argument(
        "--variant",
        required=True,
        help="baseline, reference, alternative, or negative:<name>",
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--execute-authoring-checks",
        action="store_true",
        required=True,
        help="explicitly run only contained offline reference/baseline checks, never a model",
    )
    args = parser.parse_args()
    try:
        result = check_variant(
            args.repository.resolve(), args.task, args.variant, args.output
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(
            json.dumps(
                {"status": "failed", "error": str(error), "model_execution": False}
            )
        )
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["correctness"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
