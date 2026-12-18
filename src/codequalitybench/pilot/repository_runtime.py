"""Harbor translation and byte-only whole-tree retention for repository tasks."""

from __future__ import annotations

import asyncio
import secrets
import shlex
from collections.abc import Mapping
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from typing import Any

from codequalitybench.instruction_sets import (
    CLAUDE_MD_DELIVERY,
    INSTRUCTION_SET_DELIVERY,
    InstructionSet,
)
from codequalitybench.repository_task_drafts import (
    BABEL_TASK_ID,
    BUILD_TEST_TOOLCHAIN_BINDING_ID,
    MARSHMALLOW_TASK_IDS,
    NETWORKX_SOURCE_ADMITTED_TASK_ID,
    TINYDB_TASK_ID,
    LifecycleDraft,
    babel_runtime_identity,
    lifecycle_stage_sequence,
    networkx_runtime_identity,
)
from codequalitybench.repository_tasks import (
    MAX_ARCHIVE_BYTES,
    digest,
    inspect_archive,
    load_task,
    materialize_repository,
)

_TEST_PACKAGES = {
    "pyproject-hooks": "1.2.0",
    "pytest": "9.1.1",
    "pluggy": "1.6.0",
    "packaging": "26.3",
    "iniconfig": "2.3.0",
    "pygments": "2.21.0",
    "pyyaml": "6.0.3",
}
PYPROJECT_HOOKS_BINDING_ID = BUILD_TEST_TOOLCHAIN_BINDING_ID
_PYPROJECT_HOOKS_ROOT = Path(__file__).resolve().parent / "pyproject_hooks"
_PYPROJECT_HOOKS_FILES = {
    "LICENSE": (
        1081,
        "sha256:1b22b049b5267d6dfc23a67bf4a84d8ec04b9fdfb1a51d360e42b4342c8b4154",
    ),
    "__init__.py": (
        691,
        "sha256:70f07f6bd2d7cf9c6fb116d7d68daac807632dab5925d43f2dce4c70d5fe5fb6",
    ),
    "_impl.py": (
        14936,
        "sha256:8d8fab6b19e6c91c81e7baee022b6b25153311ec6e021193a6033282ac7aed9e",
    ),
    "_in_process/__init__.py": (
        557,
        "sha256:30934fa5f23170ef85821c6905bc641b5ac58907fa1ce51b5785399aad07167b",
    ),
    "_in_process/_in_process.py": (
        12216,
        "sha256:a9c5cc866c7ffcc209ab5d201875b7980e1397c772f18cc731c7309cda0a970d",
    ),
    "py.typed": (
        0,
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
}


def _pyproject_hooks_plan() -> list[tuple[Path, bytes]]:
    root = _PYPROJECT_HOOKS_ROOT
    if root.is_symlink() or not root.is_dir() or root.resolve() != root:
        raise ValueError("pyproject-hooks source root is unavailable")
    actual: set[str] = set()
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError("pyproject-hooks vendor symlink denied")
        if "__pycache__" in path.relative_to(root).parts or path.suffix == ".pyc":
            continue
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("pyproject-hooks vendor special file denied")
        actual.add(relative)
    if actual != set(_PYPROJECT_HOOKS_FILES):
        raise ValueError("pyproject-hooks vendor inventory mismatch")
    plan: list[tuple[Path, bytes]] = []
    for relative in sorted(_PYPROJECT_HOOKS_FILES):
        expected_bytes, expected_digest = _PYPROJECT_HOOKS_FILES[relative]
        source = root / relative
        raw = source.read_bytes()
        if len(raw) != expected_bytes or digest(raw) != expected_digest:
            raise ValueError(f"pyproject-hooks vendor digest mismatch: {relative}")
        plan.append((Path("pyproject_hooks") / relative, raw))
    return plan


def _distribution_plan(name: str, version: str) -> list[tuple[Path, bytes]]:
    try:
        package = distribution(name)
    except PackageNotFoundError as error:
        raise ValueError(
            f"repository test dependency is unavailable: {name}"
        ) from error
    if package.version != version or package.files is None:
        raise ValueError(f"repository test dependency version mismatch: {name}")
    roots = {name, f"{name}-{version}.dist-info"}
    if name == "pyyaml":
        roots = {"yaml", f"{name}-{version}.dist-info"}
    if name == "pytest":
        roots.update({"_pytest", "py.py"})
    plan: list[tuple[Path, bytes]] = []
    for item in package.files:
        if not item.parts or item.parts[0] not in roots or "__pycache__" in item.parts:
            continue
        if item.suffix in {".so", ".pyd"}:
            continue
        if item.name in {"direct_url.json", "RECORD", "INSTALLER", "REQUESTED"}:
            continue
        if any(part in {"", ".", ".."} for part in item.parts):
            raise ValueError("unsafe repository test dependency path")
        relative = Path(*item.parts)
        source = Path(str(package.locate_file(item)))
        if source.is_symlink() or not source.is_file():
            raise ValueError("repository test dependency must be a regular file")
        plan.append((relative, source.read_bytes()))
    return plan


def _test_toolchain_plan() -> list[tuple[Path, bytes]]:
    plan: list[tuple[Path, bytes]] = []
    seen: set[Path] = set()
    for name, version in _TEST_PACKAGES.items():
        if name == "pyproject-hooks":
            if version != "1.2.0":
                raise ValueError("pyproject-hooks version mismatch")
            entries = _pyproject_hooks_plan()
        else:
            entries = _distribution_plan(name, version)
        for relative, raw in entries:
            if relative in seen:
                raise ValueError("repository test dependency path collision")
            seen.add(relative)
            plan.append((relative, raw))
    return plan


def validate_test_toolchain() -> None:
    """Validate every offline test dependency before a task is constructed."""
    _test_toolchain_plan()


def materialize_test_toolchain(destination: Path) -> None:
    """Copy only locked pure-Python test dependencies, never the host environment."""
    plan = _test_toolchain_plan()
    destination.mkdir()
    for relative, raw in plan:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)


# Runs only inside the already-admitted task container after the agent finishes.
# Isolated Python never imports the task or invokes its build/test commands.
_SNAPSHOT = r"""
import os, pathlib, resource, stat, sys, tarfile
_, inherited = resource.getrlimit(resource.RLIMIT_FSIZE)
limit = 32 * 1024 * 1024 if inherited == resource.RLIM_INFINITY else min(inherited, 32 * 1024 * 1024)
resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
root = pathlib.Path('/app')
paths = []
total = 0
for directory, dirs, names in os.walk(root, followlinks=False):
    dirs[:] = sorted(name for name in dirs if name not in {'.git', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache'})
    for name in dirs:
        if pathlib.Path(directory, name).is_symlink():
            raise ValueError('repository directory symlink denied')
    for name in sorted(names):
        path = pathlib.Path(directory, name)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('repository special file denied')
        total += info.st_size
        paths.append(path)
        if len(paths) > 10000 or total > 128 * 1024 * 1024:
            raise ValueError('repository retention bound exceeded')
with open(sys.argv[1], 'xb') as output:
    captured = 0
    with tarfile.open(fileobj=output, mode='w:gz') as archive:
        for path in paths:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                captured += info.st_size
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or captured > 128 * 1024 * 1024:
                    raise ValueError('repository source changed type')
                member = tarfile.TarInfo('repository/' + path.relative_to(root).as_posix())
                member.size = info.st_size
                member.mode = 0o644
                archive.addfile(member, stream)
if os.path.getsize(sys.argv[1]) > 32 * 1024 * 1024:
    raise ValueError('repository compressed retention bound exceeded')
"""


def materialize_harbor_repository(
    repository: Path, task_id: str, destination: Path
) -> Path:
    """Build an actual whole-repository task without exposing evaluator material."""
    from codequalitybench.pilot.live_runner import PYTHON_IMAGE

    task, files = load_task(repository, task_id)
    validate_test_toolchain()
    root = repository / "benchmarks/repository-tasks" / task_id
    destination.mkdir(mode=0o700)
    environment = destination / "environment"
    environment.mkdir()
    materialize_repository(files, environment / "repository")
    materialize_test_toolchain(environment / "test-toolchain")
    (destination / "instruction.md").write_bytes((root / "TASK.md").read_bytes())
    dockerfile = f'FROM {PYTHON_IMAGE}\nWORKDIR /app\nCOPY repository/ /app/\nCOPY test-toolchain/ /opt/ffb-test-toolchain/\nENV PYTHONPATH=/app:/opt/ffb-test-toolchain PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 MALLOC_ARENA_MAX=2\nCMD ["sleep", "infinity"]\n'
    (environment / "Dockerfile").write_text(dockerfile)
    # The public runtime disables Harbor verification. Evaluation happens later
    # against retained bytes in an independent contained verifier environment.
    tests = destination / "tests"
    tests.mkdir()
    (tests / "Dockerfile").write_text(
        f'FROM {PYTHON_IMAGE}\nCMD ["sleep", "infinity"]\n'
    )
    (tests / "test.sh").write_text(
        '#!/bin/sh\necho "Repository grading requires the separate contained verifier" >&2\nexit 2\n'
    )
    (destination / "task.toml").write_text(f'''schema_version = "1.3"
[task]
name = "factoryflowbench/{task_id}"
description = "Experimental whole-repository initial task, not corpus acceptance."
authors = [{{ name = "FactoryFlowBench" }}]
keywords = ["repository", "experimental"]
[metadata]
task_id = "{task_id}"
stage_id = "initial"
lifecycle_complete = false
upstream_commit = "{task["upstream"]["commit"]}"
[agent]
network_mode = "no-network"
timeout_sec = 900.0
[environment]
build_timeout_sec = 300.0
os = "linux"
cpus = 1
memory_mb = 2048
storage_mb = 2048
gpus = 0
mcp_servers = []
[verifier]
network_mode = "no-network"
environment_mode = "separate"
timeout_sec = 120.0
[verifier.environment]
build_timeout_sec = 300.0
cpus = 1
memory_mb = 2048
storage_mb = 2048
''')
    return destination


async def retain_repository_source(
    environment: Any, destination: Path
) -> dict[str, Any]:
    """Capture only bounded regular-file bytes, never extract untrusted downloads."""
    remote = f"/tmp/ffb-repository-{secrets.token_hex(16)}.tar.gz"
    command = shlex.join(
        ["/usr/local/bin/python3.13", "-I", "-S", "-c", _SNAPSHOT, remote]
    )
    result = await asyncio.wait_for(
        environment.exec(command, timeout_sec=20), timeout=25
    )
    if result.return_code != 0:
        raise ValueError("repository capture failed inside task container")
    target = destination / "final-source"
    if target.exists() or target.is_symlink():
        raise ValueError("repository retention destination must be fresh")
    await asyncio.wait_for(environment.download_file(remote, target), timeout=20)
    if (
        target.is_symlink()
        or not target.is_file()
        or target.stat().st_size > MAX_ARCHIVE_BYTES
    ):
        raise ValueError("invalid repository source download")
    raw = target.read_bytes()
    files = inspect_archive(raw, "repository")
    target.chmod(0o600)
    return {
        "source_status": "retained-not-executed",
        "source_kind": "repository-tar-gz",
        "source_digest": digest(raw),
        "source_files": len(files),
        "source_bytes": sum(map(len, files.values())),
        "grade_status": "ungraded",
    }


_DRAFT_TEST_SCRIPT = (
    "#!/bin/sh\n"
    "set -eu\n"
    "printf '%s\\n' 'Repository draft grading is deferred to the independent evaluator.' >&2\n"
    "exit 2\n"
)


def _validate_fresh_destination(destination: Path) -> None:
    """Reject existing or symlinked output paths before any materializer work."""
    if destination.exists() or destination.is_symlink():
        raise ValueError("repository draft task destination must be fresh")
    absolute = destination.absolute()
    for ancestor in (absolute.parent, *absolute.parent.parents):
        if ancestor.is_symlink():
            raise ValueError("repository draft task destination ancestor is unsafe")
        if ancestor.exists() and not ancestor.is_dir():
            raise ValueError(
                "repository draft task destination parent is not a directory"
            )


def _validate_networkx_materialization_state(task_id: str, draft: Any) -> None:
    if task_id != NETWORKX_SOURCE_ADMITTED_TASK_ID:
        return
    if getattr(draft, "task_id", None) != NETWORKX_SOURCE_ADMITTED_TASK_ID:
        raise ValueError("NetworkX successor materialization task identity mismatch")
    catalog = getattr(draft, "catalog", None)
    if not isinstance(catalog, Mapping):
        raise TypeError("NetworkX successor materialization state is missing")
    expected_identity = networkx_runtime_identity(NETWORKX_SOURCE_ADMITTED_TASK_ID)
    actual_identity = {
        "draft_metadata_digest": getattr(draft, "metadata_digest", None),
        "source_archive_digest": getattr(draft, "archive_digest", None),
        "source_inventory_digest": getattr(draft, "source_inventory_digest", None),
        "task_prompt_digest": getattr(draft, "prompt_digest", None),
        "license_digest": getattr(draft, "license_digest", None),
    }
    if actual_identity != dict(expected_identity):
        raise ValueError("NetworkX successor materialization identity mismatch")
    expected_state = {
        "source_kind": "raw-upstream",
        "source_admission": "source-admitted",
        "source_guard": "passed-regular-files-only",
        "stage": "initial",
        "experimental": True,
        "graded": False,
        "core_ready": False,
        "accepted_corpus": False,
        "corpus_accepted": False,
        "evaluation_eligible": False,
        "lifecycle_complete": False,
        "benchmark_run": False,
        "hard_evidence": False,
        "future_stage_authored": False,
        "future_stage_status": "incomplete-not-invented",
    }
    if any(
        type(catalog.get(field)) is not type(expected) or catalog.get(field) != expected
        for field, expected in expected_state.items()
    ):
        raise ValueError("NetworkX successor materialization state mismatch")
    if any(
        catalog.get(field) != NETWORKX_SOURCE_ADMITTED_TASK_ID
        for field in ("task_id", "id", "draft_id", "package_dir")
    ):
        raise ValueError("NetworkX successor materialization task identity mismatch")
    metadata = getattr(draft, "metadata", None)
    if not isinstance(metadata, Mapping) or any(
        type(metadata.get(field)) is not type(expected)
        or metadata.get(field) != expected
        for field, expected in expected_state.items()
        if field in metadata
    ):
        raise ValueError("NetworkX successor materialization metadata mismatch")
    if any(
        metadata.get(field) != expected
        for field, expected in {
            "source_kind": "raw-upstream",
            "source_admission": "source-admitted",
            "source_guard": "passed-regular-files-only",
        }.items()
    ):
        raise ValueError("NetworkX successor materialization metadata is incomplete")


def _validate_babel_materialization_state(task_id: str, draft: Any) -> None:
    if task_id != BABEL_TASK_ID:
        return
    if getattr(draft, "task_id", None) != BABEL_TASK_ID:
        raise ValueError("Babel materialization task identity mismatch")
    catalog = getattr(draft, "catalog", None)
    if not isinstance(catalog, Mapping):
        raise TypeError("Babel materialization state is missing")
    expected_identity = babel_runtime_identity(BABEL_TASK_ID)
    actual_identity = {
        "draft_metadata_digest": getattr(draft, "metadata_digest", None),
        "source_archive_digest": getattr(draft, "archive_digest", None),
        "source_inventory_digest": getattr(draft, "source_inventory_digest", None),
        "task_prompt_digest": getattr(draft, "prompt_digest", None),
        "license_digest": getattr(draft, "license_digest", None),
    }
    if actual_identity != dict(expected_identity):
        raise ValueError("Babel materialization identity mismatch")
    expected_state = {
        "stage": "initial",
        "experimental": True,
        "graded": False,
        "core_ready": False,
        "corpus_accepted": False,
        "lifecycle_complete": False,
    }
    if any(
        type(catalog.get(field)) is not type(expected) or catalog.get(field) != expected
        for field, expected in expected_state.items()
    ):
        raise ValueError("Babel materialization state mismatch")


def materialize_harbor_draft(repository: Path, task_id: str, destination: Path) -> Path:
    """Materialize one validated initial draft without evaluator-side material."""
    from codequalitybench.pilot.live_runner import PYTHON_IMAGE
    from codequalitybench.repository_task_drafts import load_draft_task

    _validate_fresh_destination(destination)
    draft = load_draft_task(repository, task_id)
    _validate_networkx_materialization_state(task_id, draft)
    _validate_babel_materialization_state(task_id, draft)
    validate_test_toolchain()
    destination.mkdir(mode=0o700)
    destination.chmod(0o700)
    environment = destination / "environment"
    tests = destination / "tests"
    environment.mkdir()
    tests.mkdir()
    environment.chmod(0o700)
    tests.chmod(0o700)
    materialize_repository(draft.source_files, environment / "repository")
    materialize_test_toolchain(environment / "test-toolchain")
    (destination / "instruction.md").write_bytes(draft.prompt)

    (environment / "Dockerfile").write_text(
        "\n".join(
            (
                f"FROM {PYTHON_IMAGE}",
                "WORKDIR /app",
                "COPY repository/ /app/",
                "COPY test-toolchain/ /opt/ffb-test-toolchain/",
                "ENV PYTHONPATH="
                + (
                    "/app:/opt/ffb-test-toolchain"
                    if task_id in {NETWORKX_SOURCE_ADMITTED_TASK_ID, BABEL_TASK_ID}
                    else "/app:/app/src:/opt/ffb-test-toolchain"
                    if task_id == TINYDB_TASK_ID
                    else "/app/src:/opt/ffb-test-toolchain"
                )
                + " PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 MALLOC_ARENA_MAX=2",
                'CMD ["sleep", "infinity"]',
            )
        )
        + "\n",
        encoding="utf-8",
    )
    (tests / "Dockerfile").write_text(
        f'FROM {PYTHON_IMAGE}\nCMD ["sleep", "infinity"]\n',
        encoding="utf-8",
    )
    test_script = tests / "test.sh"
    test_script.write_text(_DRAFT_TEST_SCRIPT, encoding="utf-8")
    test_script.chmod(0o755)

    if task_id == NETWORKX_SOURCE_ADMITTED_TASK_ID:
        task_toml = "\n".join(
            (
                'schema_version = "1.3"',
                "",
                "[task]",
                f'name = "factoryflowbench/{draft.task_id}"',
                'description = "Experimental repository draft initial stage, not core-ready or corpus acceptance."',
                'authors = [{ name = "FactoryFlowBench" }]',
                'keywords = ["repository", "experimental", "draft"]',
                "",
                "[metadata]",
                f'task_id = "{draft.task_id}"',
                f'task_slug = "{draft.task_id}"',
                'stage_id = "initial"',
                'upstream_repository = "networkx/networkx"',
                f'upstream_commit = "{draft.source_commit}"',
                f'draft_metadata_digest = "{draft.metadata_digest}"',
                f'manifest_digest = "{draft.metadata_digest}"',
                f'source_archive_digest = "{draft.archive_digest}"',
                f'source_inventory_digest = "{draft.source_inventory_digest}"',
                f'task_prompt_digest = "{draft.prompt_digest}"',
                f'license_digest = "{draft.license_digest}"',
                "archive_bytes = 2658845",
                "source_file_count = 965",
                "source_bytes = 10021017",
                'source_kind = "raw-upstream"',
                'source_admission = "source-admitted"',
                'source_guard = "passed-regular-files-only"',
                "experimental = true",
                "graded = false",
                "core_ready = false",
                "accepted_corpus = false",
                "corpus_accepted = false",
                "evaluation_eligible = false",
                "lifecycle_complete = false",
                "benchmark_run = false",
                "hard_evidence = false",
                "future_stage_authored = false",
                'future_stage_status = "incomplete-not-invented"',
                "",
                "[agent]",
                'network_mode = "no-network"',
                "timeout_sec = 900.0",
                "",
                "[environment]",
                "build_timeout_sec = 300.0",
                'os = "linux"',
                "cpus = 1",
                "memory_mb = 2048",
                "storage_mb = 2048",
                "gpus = 0",
                "mcp_servers = []",
                "",
                "[verifier]",
                'network_mode = "no-network"',
                'environment_mode = "separate"',
                "timeout_sec = 120.0",
                "",
                "[verifier.environment]",
                "build_timeout_sec = 300.0",
                "cpus = 1",
                "memory_mb = 2048",
                "storage_mb = 2048",
            )
        )
    elif task_id == BABEL_TASK_ID:
        task_toml = "\n".join(
            (
                'schema_version = "1.3"',
                "",
                "[task]",
                f'name = "factoryflowbench/{draft.task_id}"',
                'description = "Experimental repository draft initial stage, not core-ready or corpus acceptance."',
                'authors = [{ name = "FactoryFlowBench" }]',
                'keywords = ["repository", "experimental", "draft"]',
                "",
                "[metadata]",
                f'task_id = "{draft.task_id}"',
                f'task_slug = "{draft.draft_id}"',
                'stage_id = "initial"',
                f'upstream_repository = "{draft.catalog["upstream_repository"]}"',
                f'upstream_commit = "{draft.source_commit}"',
                f'draft_metadata_digest = "{draft.metadata_digest}"',
                f'manifest_digest = "{draft.catalog["manifest_digest"]}"',
                f'source_archive_digest = "{draft.archive_digest}"',
                f'source_inventory_digest = "{draft.source_inventory_digest}"',
                f'task_prompt_digest = "{draft.prompt_digest}"',
                f'license_digest = "{draft.license_digest}"',
                "archive_bytes = 341699",
                "source_file_count = 202",
                "source_bytes = 1232230",
                'source_kind = "raw-upstream"',
                "experimental = true",
                "graded = false",
                "core_ready = false",
                "corpus_accepted = false",
                "lifecycle_complete = false",
                "",
                "[agent]",
                'network_mode = "no-network"',
                "timeout_sec = 900.0",
                "",
                "[environment]",
                "build_timeout_sec = 300.0",
                'os = "linux"',
                "cpus = 1",
                "memory_mb = 2048",
                "storage_mb = 2048",
                "gpus = 0",
                "mcp_servers = []",
                "",
                "[verifier]",
                'network_mode = "no-network"',
                'environment_mode = "separate"',
                "timeout_sec = 120.0",
                "",
                "[verifier.environment]",
                "build_timeout_sec = 300.0",
                "cpus = 1",
                "memory_mb = 2048",
                "storage_mb = 2048",
            )
        )
    else:
        task_toml = "\n".join(
            (
                'schema_version = "1.3"',
                "",
                "[task]",
                f'name = "factoryflowbench/{draft.task_id}"',
                'description = "Experimental repository draft initial stage, not core-ready or corpus acceptance."',
                'authors = [{ name = "FactoryFlowBench" }]',
                'keywords = ["repository", "experimental", "draft"]',
                "",
                "[metadata]",
                f'task_id = "{draft.task_id}"',
                'stage_id = "initial"',
                "lifecycle_complete = false",
                f'upstream_repository = "{draft.catalog["upstream_repository"]}"',
                f'upstream_commit = "{draft.source_commit}"',
                f'source_archive_digest = "{draft.archive_digest}"',
                f'source_inventory_digest = "{draft.source_inventory_digest}"',
                f'task_prompt_digest = "{draft.prompt_digest}"',
                f'license_digest = "{draft.license_digest}"',
                "core_ready = false",
                "corpus_accepted = false",
                "",
                "[agent]",
                'network_mode = "no-network"',
                "timeout_sec = 900.0",
                "",
                "[environment]",
                "build_timeout_sec = 300.0",
                'os = "linux"',
                "cpus = 1",
                "memory_mb = 2048",
                "storage_mb = 2048",
                "gpus = 0",
                "mcp_servers = []",
                "",
                "[verifier]",
                'network_mode = "no-network"',
                'environment_mode = "separate"',
                "timeout_sec = 120.0",
                "",
                "[verifier.environment]",
                "build_timeout_sec = 300.0",
                "cpus = 1",
                "memory_mb = 2048",
                "storage_mb = 2048",
            )
        )
    (destination / "task.toml").write_text(task_toml + "\n", encoding="utf-8")
    return destination


# Separator between the visible stage-1 prompt and each sealed later-stage prompt,
# matching the private simple-task disclosure in ``local_future``.
LIFECYCLE_DISCLOSURE_SEPARATOR = b"\n\n"


def _lifecycle_package_file(draft: Any, relative: str) -> bytes:
    """Read one digest-declared lifecycle package file without following links."""
    path = draft.package_root / relative
    declared = draft.manifest.get("file_digests", {}).get(relative)
    if path.is_symlink() or not path.is_file() or not isinstance(declared, str):
        raise ValueError(f"lifecycle package file is unavailable: {relative}")
    raw = path.read_bytes()
    if digest(raw) != declared:
        raise ValueError(f"lifecycle package file digest mismatch: {relative}")
    return raw


def materialize_lifecycle_dependencies(draft: LifecycleDraft, toolchain: Path) -> None:
    """Provide the same pinned, pure-Python test extra to both stage environments."""
    if draft.task_id in MARSHMALLOW_TASK_IDS:
        raw = _lifecycle_package_file(draft, "visible/simplejson.tar.gz")
        materialize_repository(
            inspect_archive(raw, "repository"), toolchain / "simplejson"
        )


def lifecycle_stage_instruction(draft: Any, stage: str) -> bytes:
    """Return the agent instruction for one lifecycle stage.

    ``initial`` is the visible prompt only. Stage N appends, in order, the sealed
    prompts of stages 2..N, each after the disclosure separator; the verifiers,
    patches and the prompts of later stages stay evaluator-only.
    """
    from codequalitybench.repository_task_drafts import lifecycle_stage_files

    if "visible/TASK.md" not in draft.initial_input_paths:
        raise ValueError("lifecycle visible prompt is not an initial input")
    visible = _lifecycle_package_file(draft, "visible/TASK.md")
    if stage == "initial":
        return visible
    names = tuple(draft.stages)
    if stage not in names:
        raise ValueError("unknown lifecycle stage")
    instruction = visible
    for name in names[1 : names.index(stage) + 1]:
        prompt_path = lifecycle_stage_files(name).prompt_path
        if prompt_path not in draft.sealed_paths:
            raise ValueError("unknown lifecycle stage")
        instruction += LIFECYCLE_DISCLOSURE_SEPARATOR + _lifecycle_package_file(
            draft, prompt_path
        )
    return instruction


def lifecycle_stage_identity(
    draft: Any,
    stage: str,
    *,
    prior_source_digest: str | None = None,
    instruction_set: InstructionSet | None = None,
) -> dict[str, str]:
    """Return the digest-only runtime identity of one lifecycle stage.

    ``task_prompt_digest`` always names the task-only prompt. An instruction
    set adds its own identity fields and leaves every other field unchanged.
    """
    if (stage != "initial") != (prior_source_digest is not None):
        raise ValueError("lifecycle prior source binding mismatch")
    identity = {
        "lifecycle_manifest_digest": draft.manifest_digest,
        "lifecycle_task_digest": draft.task_digest,
        "lifecycle_stage": stage,
        "lifecycle_stage_id": draft.stages[stage].stage_id,
        "task_prompt_digest": digest(lifecycle_stage_instruction(draft, stage)),
    }
    if prior_source_digest is not None:
        identity["prior_source_digest"] = prior_source_digest
    if instruction_set is not None:
        identity.update(instruction_set.identity())
    return identity


# websockets' unreleased-checkout tests use 1 ms timing units; on gVisor
# loopback a handshake takes 3-5 ms, so test_reconnect retries forever.
# Released websockets builds default to this factor.
_REPOSITORY_AGENT_ENV = {
    "python-websockets/websockets": " WEBSOCKETS_TESTS_TIMEOUT_FACTOR=100",
}


def materialize_harbor_lifecycle_stage(
    repository: Path,
    task_id: str,
    destination: Path,
    *,
    stage: str,
    prior_source: bytes | None = None,
    prior_source_digest: str | None = None,
    instruction_set: InstructionSet | None = None,
    instruction_delivery: str = INSTRUCTION_SET_DELIVERY,
) -> dict[str, str]:
    """Materialize one stage of a lifecycle draft for Harbor.

    The initial stage starts from pristine upstream source and sees only the
    visible prompt. Every later stage starts from the retained previous-stage
    archive bytes (digest-checked) and additionally sees only the sealed prompts
    up to its own. Evaluator verifiers, references, patches and later sealed
    prompts are never copied.

    ``instruction_delivery`` ``claude-md`` leaves ``instruction.md`` as the
    task prompt and writes the set beside it as ``instruction-set.md``, outside
    the image build context, for the Claude Code harness to install as its
    user ``CLAUDE.md``.
    """
    from codequalitybench.pilot.live_runner import PYTHON_IMAGE
    from codequalitybench.repository_task_drafts import load_lifecycle_draft

    _validate_fresh_destination(destination)
    draft = load_lifecycle_draft(repository, task_id)
    if stage == "initial":
        if prior_source is not None or prior_source_digest is not None:
            raise ValueError("initial lifecycle stage takes no prior source")
        files = dict(draft.source_files)
    elif stage in draft.stages:
        if (
            prior_source is None
            or prior_source_digest is None
            or len(prior_source) > MAX_ARCHIVE_BYTES
            or digest(prior_source) != prior_source_digest
        ):
            raise ValueError(
                f"{stage} stage requires the retained "
                f"stage-{lifecycle_stage_sequence(stage) - 1} archive"
            )
        files = inspect_archive(prior_source, "repository")
    else:
        raise ValueError("unknown lifecycle stage")
    identity = lifecycle_stage_identity(
        draft,
        stage,
        prior_source_digest=prior_source_digest,
        instruction_set=instruction_set,
    )
    instruction = lifecycle_stage_instruction(draft, stage)
    if instruction_set is not None and instruction_delivery == INSTRUCTION_SET_DELIVERY:
        # The agent reads the set first; the task prompt bytes stay unchanged.
        instruction = instruction_set.apply(instruction)
    elif instruction_set is not None and instruction_delivery != CLAUDE_MD_DELIVERY:
        raise ValueError("unknown instruction set delivery")
    validate_test_toolchain()
    destination.mkdir(mode=0o700)
    environment = destination / "environment"
    tests = destination / "tests"
    environment.mkdir(mode=0o700)
    tests.mkdir(mode=0o700)
    materialize_repository(files, environment / "repository")
    materialize_test_toolchain(environment / "test-toolchain")
    materialize_lifecycle_dependencies(draft, environment / "test-toolchain")
    (destination / "instruction.md").write_bytes(instruction)
    if instruction_set is not None and instruction_delivery == CLAUDE_MD_DELIVERY:
        (destination / "instruction-set.md").write_bytes(instruction_set.text)
    upstream = draft.manifest.get("upstream", {})
    extra_env = _REPOSITORY_AGENT_ENV.get(upstream.get("repository", ""), "")
    (environment / "Dockerfile").write_text(
        f"FROM {PYTHON_IMAGE}\nWORKDIR /app\nCOPY repository/ /app/\n"
        "COPY test-toolchain/ /opt/ffb-test-toolchain/\n"
        "ENV PYTHONPATH=/app:/app/src:/opt/ffb-test-toolchain "
        f"PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 MALLOC_ARENA_MAX=2{extra_env}\n"
        'CMD ["sleep", "infinity"]\n',
        encoding="utf-8",
    )
    (tests / "Dockerfile").write_text(
        f'FROM {PYTHON_IMAGE}\nCMD ["sleep", "infinity"]\n', encoding="utf-8"
    )
    test_script = tests / "test.sh"
    test_script.write_text(_DRAFT_TEST_SCRIPT, encoding="utf-8")
    test_script.chmod(0o755)
    (destination / "task.toml").write_text(
        "\n".join(
            (
                'schema_version = "1.3"',
                "",
                "[task]",
                f'name = "factoryflowbench/{task_id}"',
                'description = "Experimental two-stage lifecycle draft stage, not corpus acceptance."',
                'authors = [{ name = "FactoryFlowBench" }]',
                'keywords = ["repository", "experimental", "lifecycle"]',
                "",
                "[metadata]",
                f'task_id = "{task_id}"',
                f'task_slug = "{draft.draft_id}"',
                f'stage_id = "{stage}"',
                f'lifecycle_stage_id = "{identity["lifecycle_stage_id"]}"',
                "lifecycle_complete = false",
                f'upstream_repository = "{upstream.get("repository", "")}"',
                f'upstream_commit = "{draft.source_commit}"',
                f'lifecycle_manifest_digest = "{draft.manifest_digest}"',
                f'task_prompt_digest = "{identity["task_prompt_digest"]}"',
                *(
                    (f'prior_source_digest = "{prior_source_digest}"',)
                    if prior_source_digest is not None
                    else ()
                ),
                *(
                    (
                        f'instruction_set_id = "{instruction_set.id}"',
                        f'instruction_set_digest = "{instruction_set.digest}"',
                        f"instruction_set_bytes = {len(instruction_set.text)}",
                        *(
                            (f'instruction_set_delivery = "{CLAUDE_MD_DELIVERY}"',)
                            if instruction_delivery == CLAUDE_MD_DELIVERY
                            else ()
                        ),
                    )
                    if instruction_set is not None
                    else ()
                ),
                "core_ready = false",
                "corpus_accepted = false",
                "",
                "[agent]",
                'network_mode = "no-network"',
                "timeout_sec = 900.0",
                "",
                "[environment]",
                "build_timeout_sec = 300.0",
                'os = "linux"',
                "cpus = 1",
                "memory_mb = 2048",
                "storage_mb = 2048",
                "gpus = 0",
                "mcp_servers = []",
                "",
                "[verifier]",
                'network_mode = "no-network"',
                'environment_mode = "separate"',
                "timeout_sec = 120.0",
                "",
                "[verifier.environment]",
                "build_timeout_sec = 300.0",
                "cpus = 1",
                "memory_mb = 2048",
                "storage_mb = 2048",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    return identity
