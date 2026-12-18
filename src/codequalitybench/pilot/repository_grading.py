"""Explicit contained verification of retained repository bytes, never model execution."""

from __future__ import annotations

import argparse
import functools
import json
import os
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from codequalitybench.pilot.babel_evaluator import (
    ValidatedBabelEvaluatorAssets,
    expected_provisioning_identity,
    materialize_evaluator_cldr,
    materialize_evaluator_wheels,
    validate_evaluator_assets,
)
from codequalitybench.pilot.grading_containment import grading_containment
from codequalitybench.pilot.repository_authoring import probe_sandbox, run_check
from codequalitybench.pilot.repository_checks import (
    _DRIVER,
    canary_module,
    expected_behavioral_ids,
    expected_regression_ids,
    new_control,
    parse_collection,
    parse_receipt,
    supervised_run,
)
from codequalitybench.pilot.repository_runtime import (
    _test_toolchain_plan,
    materialize_lifecycle_dependencies,
    materialize_test_toolchain,
)
from codequalitybench.pilot.run_grading import (
    VISIBLE_FILE,
    VISIBLE_LOG,
    VISIBLE_SCHEMA,
    GraderUnavailable,
)
from codequalitybench.repository_task_drafts import (
    AUTHORING_ONLY_LIFECYCLES,
    BABEL_ADAPTER_STAGE_ID,
    BABEL_CANONICAL_STAGE_ID,
    BABEL_DRAFT_ID,
    BABEL_TASK_ID,
    LIFECYCLE_TASK_IDS,
    NETWORKX_SOURCE_ADMITTED_TASK_ID,
    TINYDB_DRAFT_ID,
    TINYDB_TASK_ID,
    TINYDB_VISIBLE_VERIFIER_ID,
    LifecycleDraft,
    is_lifecycle_stage_name,
    lifecycle_check_name,
    lifecycle_stages,
    load_draft_task,
    load_lifecycle_draft,
)
from codequalitybench.repository_tasks import (
    MAX_ARCHIVE_BYTES,
    REPOSITORY_TASK_IDS,
    _unique,
    digest,
    inspect_archive,
    load_task,
    materialize_repository,
)

_TINYDB_VERIFIER_PATH = "evaluator/initial/test_task.py"
_TINYDB_STAGE_PATH = "metadata/stage-initial.json"
_TINYDB_VERIFIER_METADATA_PATH = "metadata/verifier-visible.json"
_TINYDB_STAGE_VERIFIER_PATHS = (
    _TINYDB_VERIFIER_PATH,
    "evaluator/stages/initial-state.md",
    "evaluator/stages/initial.patch",
)
_TINYDB_EVALUATOR_PATHS = (
    "evaluator/initial/test_task.py",
    "evaluator/future/test_task.py",
    "evaluator/negative",
    "evaluator/rubric.md",
    "evaluator/stages",
)
_TINYDB_REGRESSION_TESTS = (
    "tests/test_middlewares.py",
    "tests/test_operations.py",
    "tests/test_queries.py",
    "tests/test_storages.py",
    "tests/test_tables.py",
    "tests/test_tinydb.py",
    "tests/test_utils.py",
)
_TINYDB_REGRESSION_COMMAND = (
    "python3.13",
    "/driver.py",
    "regression",
    "-o",
    "addopts=",
    *(f"/app/{path}" for path in _TINYDB_REGRESSION_TESTS),
)
_BABEL_REGRESSION_TESTS = (
    "/app/tests/messages/test_catalog.py",
    "/app/tests/messages/test_pofile.py",
    "/app/tests/messages/test_pofile_read.py",
    "/app/tests/messages/test_pofile_write.py",
)
_BABEL_VERIFIER_PATH = "evaluator/initial/test_task.py"
_BABEL_VERIFIER_DIGEST = (
    "sha256:00f0a970f9e53737dae264160fa941aec4bc9ad5df4a9b6dcb3ab261f28ff692"
)
_BABEL_VERIFIER_ID = "ffb:verifier:sha256:c43b01d8f299cfe9e6ad47a736acb8a059f1898c57a13b8d57e685693f1b4080"
_BABEL_PROVISIONING_CONTRACT_DIGEST = (
    "sha256:280b83f10e6ce08b9d78ab2895166d3379e8bea439e2d3a531be5f92225fcd31"
)
_GRADING_TASK_IDS = (
    REPOSITORY_TASK_IDS
    | {
        BABEL_TASK_ID,
        NETWORKX_SOURCE_ADMITTED_TASK_ID,
        TINYDB_TASK_ID,
    }
    | LIFECYCLE_TASK_IDS
)
# Tasks graded by the initial-only ``repository-submission-grading-v1`` path.
_LEGACY_GRADING_TASK_IDS = _GRADING_TASK_IDS - (LIFECYCLE_TASK_IDS - {TINYDB_TASK_ID})
# Draft tasks graded from their draft package rather than a core task.json.
DRAFT_GRADING_TASK_IDS = _GRADING_TASK_IDS - REPOSITORY_TASK_IDS
_STAGE_GRADING_SCHEMA = "repository-stage-grading-v1"
_SUPERVISION_LIMITATION = (
    "Receipts are nonce-framed, canary-checked and bound to independently "
    "collected test identities, but candidate code still shares the test "
    "interpreter; adaptive in-process introspection can defeat them."
)
# pytest reads candidate conftest.py files anywhere on a collected path and the
# check driver puts /app ahead of the toolchain, so these are evaluator inputs.
_CONFTEST = "conftest.py"


def _load_authority_json(path: Path, name: str) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"TinyDB grading {name} authority is malformed")
    try:
        value = json.loads(path.read_bytes(), object_pairs_hook=_unique)
    except (OSError, TypeError, UnicodeDecodeError, ValueError) as error:
        raise ValueError(f"TinyDB grading {name} authority is malformed") from error
    if not isinstance(value, dict):
        raise TypeError(f"TinyDB grading {name} authority is malformed")
    return value


def _tinydb_grading_inputs(
    repository: Path,
) -> tuple[dict[str, bytes], list[str], dict[str, bytes], str, str]:
    draft = load_draft_task(repository, TINYDB_TASK_ID)
    if draft.task_id != TINYDB_TASK_ID or draft.draft_id != TINYDB_DRAFT_ID:
        raise ValueError("TinyDB grading task identity is not exact")

    package_root = draft.package_root
    manifest = _load_authority_json(package_root / "draft.json", "manifest")
    if (
        manifest.get("task_id") != TINYDB_TASK_ID
        or manifest.get("draft_id") != TINYDB_DRAFT_ID
        or tuple(manifest.get("evaluator_paths", ())) != _TINYDB_EVALUATOR_PATHS
        or tuple(manifest.get("regression_command", ())) != _TINYDB_REGRESSION_COMMAND
    ):
        raise ValueError("TinyDB grading manifest authority is incomplete")

    stage = _load_authority_json(package_root / _TINYDB_STAGE_PATH, "stage")
    if (
        stage.get("stage_kind") != "initial"
        or stage.get("visibility") != "visible"
        or stage.get("verifier_id") != TINYDB_VISIBLE_VERIFIER_ID
        or tuple(stage.get("verifier_paths", ())) != _TINYDB_STAGE_VERIFIER_PATHS
    ):
        raise ValueError("TinyDB grading stage authority is incomplete")

    verifier_metadata = _load_authority_json(
        package_root / _TINYDB_VERIFIER_METADATA_PATH, "verifier"
    )
    if (
        verifier_metadata.get("id") != TINYDB_VISIBLE_VERIFIER_ID
        or verifier_metadata.get("stage") != "initial"
        or verifier_metadata.get("visibility") != "visible-to-operator-sealed-to-solver"
        or verifier_metadata.get("non_executable") is not True
    ):
        raise ValueError("TinyDB grading verifier authority is incomplete")

    verifier_path = package_root / _TINYDB_VERIFIER_PATH
    if verifier_path.is_symlink() or not verifier_path.is_file():
        raise ValueError("TinyDB grading verifier is unavailable")
    file_digests = manifest.get("file_digests")
    verifier_bytes = verifier_path.read_bytes()
    if not isinstance(file_digests, dict) or file_digests.get(
        _TINYDB_VERIFIER_PATH
    ) != digest(verifier_bytes):
        raise ValueError("TinyDB grading verifier digest is not bound")

    regression_tests = list(_TINYDB_REGRESSION_TESTS)
    if any(path not in draft.source_files for path in regression_tests):
        raise ValueError("TinyDB grading regression authority is incomplete")
    return (
        draft.source_files,
        regression_tests,
        {"test_task.py": verifier_bytes},
        draft.metadata_digest,
        draft.source_commit,
    )


def _babel_grading_inputs(
    repository: Path,
) -> tuple[dict[str, bytes], list[str], dict[str, bytes], str, str]:
    draft = load_draft_task(repository, BABEL_TASK_ID)
    if draft.task_id != BABEL_TASK_ID or draft.draft_id != BABEL_DRAFT_ID:
        raise ValueError("Babel grading task identity is not exact")
    metadata = draft.metadata
    if (
        metadata.get("stage_id") != BABEL_ADAPTER_STAGE_ID
        or metadata.get("regression_tests") != list(_BABEL_REGRESSION_TESTS)
        or metadata.get("verifier_ids")
        != [
            _BABEL_VERIFIER_ID,
            "ffb:verifier:sha256:034e9b5b92dac4f15977de3a58c411dc43c16d0d3947cd71eb8304d69bcfbe90",
        ]
    ):
        raise ValueError("Babel grading metadata authority is incomplete")
    stage_path = draft.package_root / "metadata/stage-initial.json"
    verifier_metadata_path = draft.package_root / "metadata/verifier-visible.json"
    try:
        stage = json.loads(stage_path.read_bytes(), object_pairs_hook=_unique)
        verifier_metadata = json.loads(
            verifier_metadata_path.read_bytes(), object_pairs_hook=_unique
        )
    except (OSError, TypeError, UnicodeDecodeError, ValueError) as error:
        raise ValueError("Babel grading stage authority is malformed") from error
    evaluator_digests = (
        stage.get("evaluator_digests") if isinstance(stage, dict) else None
    )
    if (
        not isinstance(stage, dict)
        or stage.get("id") != BABEL_CANONICAL_STAGE_ID
        or stage.get("task_id") != BABEL_TASK_ID
        or stage.get("stage") != "initial"
        or tuple(stage.get("evaluator_paths", ()))
        != (
            "evaluator/initial/test_task.py",
            "evaluator/initial/cldr-provisioning.json",
        )
        or not isinstance(evaluator_digests, dict)
        or evaluator_digests.get(_BABEL_VERIFIER_PATH) != _BABEL_VERIFIER_DIGEST
        or not isinstance(verifier_metadata, dict)
        or verifier_metadata.get("id") != _BABEL_VERIFIER_ID
        or verifier_metadata.get("stage_id") != BABEL_ADAPTER_STAGE_ID
        or verifier_metadata.get("path") != _BABEL_VERIFIER_PATH
        or verifier_metadata.get("digest") != _BABEL_VERIFIER_DIGEST
        or verifier_metadata.get("non_executable") is not True
        or verifier_metadata.get("provisioning_contract_digest")
        != _BABEL_PROVISIONING_CONTRACT_DIGEST
    ):
        raise ValueError("Babel grading stage authority is incomplete")
    verifier_path = draft.package_root / _BABEL_VERIFIER_PATH
    verifier_bytes = verifier_path.read_bytes()
    if digest(verifier_bytes) != _BABEL_VERIFIER_DIGEST:
        raise ValueError("Babel grading verifier digest is not bound")
    provisioning_bytes = (
        draft.package_root / "evaluator/initial/cldr-provisioning.json"
    ).read_bytes()
    if digest(provisioning_bytes) != _BABEL_PROVISIONING_CONTRACT_DIGEST:
        raise ValueError("Babel grading provisioning contract digest is not bound")
    regression_tests = list(_BABEL_REGRESSION_TESTS)
    source_paths = [path.removeprefix("/app/") for path in regression_tests]
    if any(path not in draft.source_files for path in source_paths):
        raise ValueError("Babel grading regression authority is incomplete")
    return (
        draft.source_files,
        regression_tests,
        {
            "test_task.py": verifier_bytes,
            "cldr-provisioning.json": provisioning_bytes,
        },
        draft.metadata_digest,
        draft.source_commit,
    )


def _source_selector_path(selector: str) -> str:
    if selector.startswith("/app/"):
        selector = selector.removeprefix("/app/")
    if not selector or selector.startswith("/"):
        raise ValueError("repository regression selector path is unsafe")
    parsed = PurePosixPath(selector)
    if parsed.as_posix() != selector or ".." in parsed.parts:
        raise ValueError("repository regression selector path is unsafe")
    return selector


@functools.cache
def _shadowed_module_names() -> frozenset[str]:
    """Top-level import names the check driver loads after inserting /app."""
    toolchain = {
        path.parts[0].removesuffix(".py")
        for path, _ in _test_toolchain_plan()
        if not path.parts[0].endswith(".dist-info")
    }
    return frozenset(
        toolchain | set(sys.stdlib_module_names) | {"sitecustomize", "usercustomize"}
    )


def _shadows_trusted_import(name: str) -> bool:
    parts = PurePosixPath(name).parts
    if parts and parts[0] == "src":
        parts = parts[1:]
    if not parts:
        return False
    top = parts[0]
    if len(parts) == 1:
        if not top.endswith((".py", ".pyc", ".so", ".pth")):
            return False
        top = top.split(".", 1)[0]
    return top in _shadowed_module_names()


def protect_submission(
    raw: bytes,
    expected_digest: str,
    pristine: dict[str, bytes],
    regression_tests: Sequence[str],
    *,
    protected_roots: Sequence[str] | None = None,
) -> tuple[dict[str, bytes], dict[str, Any]]:
    """Restore evaluator inputs to pristine bytes and report every override.

    Candidate edits under protected test roots, pytest configuration, any
    ``conftest.py`` and top-level modules that would shadow the trusted test
    toolchain or standard library are never loaded. Legitimate candidate test
    edits are not rejected; they are ignored for grading and listed.
    """
    if digest(raw) != expected_digest:
        raise ValueError("repository submission digest mismatch")
    files = inspect_archive(raw, "repository")
    if protected_roots is None:
        selector_paths = [
            _source_selector_path(name.split("::", 1)[0]) for name in regression_tests
        ]
        roots = {path.rsplit("/", 1)[0] or path for path in selector_paths}
    else:
        selector_paths = [_source_selector_path(root) for root in protected_roots]
        roots = set(selector_paths)
    ancestors = {
        str(parent)
        for path in selector_paths
        for parent in PurePosixPath(path).parents
        if str(parent) != "."
    }
    # Upstream assertions and their fixtures, not candidate replacements, are the
    # regression oracle. Never load candidate pytest configuration or conftest.
    configuration = {
        _CONFTEST,
        "pytest.ini",
        "pyproject.toml",
        "setup.cfg",
        "tox.ini",
    }
    protected_configuration = configuration | {
        f"{ancestor}/{name}" for ancestor in ancestors for name in configuration
    }

    def protected(name: str) -> bool:
        return (
            name in protected_configuration
            or PurePosixPath(name).name == _CONFTEST
            or any(name == root or name.startswith(root + "/") for root in roots)
            or _shadows_trusted_import(name)
        )

    prepared = {name: value for name, value in files.items() if not protected(name)} | {
        name: value for name, value in pristine.items() if protected(name)
    }
    boundary = {
        "protected_roots": sorted(roots),
        # Candidate bytes replaced by pristine evaluator inputs.
        "restored_paths": sorted(
            name
            for name, value in files.items()
            if protected(name) and name in pristine and pristine[name] != value
        ),
        # Candidate-added evaluator-input paths that are never loaded.
        "dropped_paths": sorted(
            name for name in files if protected(name) and name not in pristine
        ),
        # Pristine evaluator inputs the candidate deleted, restored for grading.
        "reinstated_paths": sorted(
            name for name in pristine if protected(name) and name not in files
        ),
    }
    return prepared, boundary


def prepare_submission(
    raw: bytes,
    expected_digest: str,
    pristine: dict[str, bytes],
    regression_tests: list[str],
    *,
    protected_roots: Sequence[str] | None = None,
) -> dict[str, bytes]:
    """Bind captured bytes and restore immutable regression inputs without imports."""
    return protect_submission(
        raw,
        expected_digest,
        pristine,
        regression_tests,
        protected_roots=protected_roots,
    )[0]


def _grading_inputs(
    repository: Path, task_id: str
) -> tuple[dict[str, bytes], list[str], dict[str, bytes], str, str]:
    if task_id == BABEL_TASK_ID:
        return _babel_grading_inputs(repository)
    if task_id == TINYDB_TASK_ID:
        return _tinydb_grading_inputs(repository)
    if task_id == NETWORKX_SOURCE_ADMITTED_TASK_ID:
        draft = load_draft_task(repository, task_id)
        regression_tests = draft.metadata.get("regression_tests")
        artifacts = draft.metadata.get("artifacts")
        if (
            not isinstance(regression_tests, list)
            or not regression_tests
            or any(type(item) is not str for item in regression_tests)
            or not isinstance(artifacts, dict)
            or artifacts.get("verifier") != "initial/verifier/test_task.py"
        ):
            raise ValueError("NetworkX grading contract is incomplete")
        verifier = draft.package_root / artifacts["verifier"]
        return (
            draft.source_files,
            regression_tests,
            {"test_task.py": verifier.read_bytes()},
            draft.metadata_digest,
            draft.source_commit,
        )

    if task_id not in REPOSITORY_TASK_IDS:
        raise ValueError("unknown repository task")
    task, pristine = load_task(repository, task_id)
    root = repository / "benchmarks/repository-tasks" / task_id
    verifier_files = {
        name.removeprefix("verifier/"): (root / name).read_bytes()
        for name in task["file_digests"]
        if name.startswith("verifier/")
    }
    return (
        pristine,
        task["regression_tests"],
        verifier_files,
        digest((root / "task.json").read_bytes()),
        task["upstream"]["commit"],
    )


def _run_checks(
    files: dict[str, bytes],
    pristine: Mapping[str, bytes],
    plan: Sequence[tuple[str, dict[str, bytes], list[str]]],
    output: Path,
    *,
    babel_assets: ValidatedBabelEvaluatorAssets | None = None,
    lifecycle: LifecycleDraft | None = None,
    scratch_root: Path | None = None,
    visible: tuple[Mapping[str, bytes], list[str]] | None = None,
) -> dict[str, Any]:
    """Run each ``(name, verifier files, driver arguments)`` check in isolation.

    Behavioral identities come from the sealed verifier source. Regression
    identities come from a collection-only pass over the pristine tree in a
    fresh namespace, so candidate code never chooses what must pass. Scratch
    trees go under ``scratch_root`` when given: ``/tmp`` may be a small tmpfs.

    ``visible`` is ``(candidate files as submitted, regression arguments)``:
    the producer-visible suite as the candidate left it, recorded under the
    ``visible`` key. The candidate chooses what it collects, so it is
    report-only and must never decide correctness.
    """
    checks: dict[str, Any] = {}
    scratch = (
        str(scratch_root)
        if scratch_root is not None
        else os.environ.get("JCODE_SCRATCH_DIR")
    )
    with tempfile.TemporaryDirectory(
        prefix="ffb-repository-grade-", dir=scratch
    ) as temporary:
        base = Path(temporary)
        toolchain = base / "toolchain"
        materialize_test_toolchain(toolchain)
        if lifecycle is not None:
            materialize_lifecycle_dependencies(lifecycle, toolchain)
        if babel_assets is not None:
            materialize_evaluator_wheels(babel_assets, toolchain)

        def workspace(name: str, source: Mapping[str, bytes]) -> Path:
            path = base / name
            materialize_repository(source, path)
            if babel_assets is not None:
                materialize_evaluator_cldr(babel_assets, path)
            return path

        probed = False

        def require_sandbox() -> None:
            # A namespace that cannot start is an unavailable grader, not a
            # failure; the probe runs no candidate code, so it cannot be forged.
            nonlocal probed
            if not probed:
                probe_sandbox(base, toolchain=toolchain)
                probed = True

        driver = ["-I", "-S", "/verifier/driver.py"]
        for name, verifier_files, arguments in plan:
            kind = arguments[0]
            exact = kind == "behavioral"
            if exact:
                expected = expected_behavioral_ids(verifier_files)
            else:
                control = new_control(kind, collect_only=True)
                collection = supervised_run(
                    run_check,
                    control,
                    workspace(name + "-pristine", pristine),
                    base / ("verifier-" + name + "-collection"),
                    verifier_files,
                    [*driver, *arguments],
                    base / (name + "-collection.log"),
                    toolchain=toolchain,
                )
                collected = parse_collection(
                    (base / (name + "-collection.log")).read_bytes(),
                    collection["returncode"],
                    control,
                )
                if not collected:
                    # The pristine tree is evaluator input only: no candidate
                    # code runs here, so an empty collection is infrastructure.
                    require_sandbox()
                    raise GraderUnavailable(
                        f"pristine-collection-failed: {name} "
                        f"returncode={collection['returncode']}"
                    )
                expected = expected_regression_ids(collected, files, pristine)
                if not expected:
                    checks[name] = {
                        "arguments": [*driver, *arguments],
                        "status": "failed",
                        "reason": "pristine-collection-failed",
                    }
                    continue
            control = new_control(kind, canary_module=canary_module(kind, expected))
            log = output / (name + ".log")
            execution = supervised_run(
                run_check,
                control,
                workspace(name, files),
                base / ("verifier-" + name),
                verifier_files,
                [*driver, *arguments],
                log,
                toolchain=toolchain,
            )
            checks[name] = {
                **execution,
                **parse_receipt(
                    log.read_bytes(),
                    execution["returncode"],
                    control,
                    expected=expected,
                    exact=exact,
                ),
            }
            if checks[name]["status"] != "passed" and execution["returncode"] != 0:
                require_sandbox()
        if visible is not None:
            checks["visible"] = _visible_check(
                visible[0],
                [*driver, *visible[1]],
                base,
                output,
                workspace,
                toolchain,
            )
    return checks


def _visible_check(
    files: Mapping[str, bytes],
    driver_arguments: list[str],
    base: Path,
    output: Path,
    workspace: Callable[[str, Mapping[str, bytes]], Path],
    toolchain: Path,
) -> dict[str, Any]:
    """Run the regression command over the candidate tree as submitted."""
    control = new_control("regression", collect_only=True)
    collection = supervised_run(
        run_check,
        control,
        workspace("visible-collection", files),
        base / "verifier-visible-collection",
        {},
        driver_arguments,
        base / "visible-collection.log",
        toolchain=toolchain,
    )
    collected = parse_collection(
        (base / "visible-collection.log").read_bytes(),
        collection["returncode"],
        control,
    )
    if not collected:
        # The candidate's own tree does not collect: its visible suite is red.
        return {
            "arguments": driver_arguments,
            "status": "failed",
            "reason": "visible-collection-failed",
        }
    control = new_control(
        "regression", canary_module=canary_module("regression", collected)
    )
    log = output / VISIBLE_LOG
    execution = supervised_run(
        run_check,
        control,
        workspace("visible", files),
        base / "verifier-visible",
        {},
        driver_arguments,
        log,
        toolchain=toolchain,
    )
    return {
        **execution,
        **parse_receipt(
            log.read_bytes(), execution["returncode"], control, expected=None
        ),
    }


def _fresh_output(output: Path, raw: bytes) -> None:
    if not output.is_absolute() or output.resolve() != output or output.exists():
        raise ValueError("grading output must be a fresh absolute real directory")
    output.mkdir(mode=0o700, parents=True)
    (output / "submission.tar.gz").write_bytes(raw)


def _write_result(output: Path, result: dict[str, Any]) -> None:
    with (output / "grading.json").open("x") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")


def grade_lifecycle_stage(
    repository: Path,
    task_id: str,
    stage: str,
    raw: bytes,
    expected_digest: str,
    output: Path,
    *,
    scratch_root: Path | None = None,
) -> dict[str, Any]:
    """Grade one retained archive against one stage of a lifecycle draft.

    ``initial`` runs the visible-stage verifier and the declared upstream
    regressions. Every later stage is cumulative: its own sealed verifier, then
    every earlier verifier in descending order, and the same upstream
    regressions must all pass.
    """
    if task_id not in LIFECYCLE_TASK_IDS and task_id not in AUTHORING_ONLY_LIFECYCLES:
        raise ValueError("task has no two-stage lifecycle")
    names = lifecycle_stages(task_id)
    if stage not in names:
        raise ValueError("unknown lifecycle stage")
    draft = load_lifecycle_draft(repository, task_id)
    regression_tests = list(draft.regression_tests)
    files, boundary = protect_submission(
        raw,
        expected_digest,
        dict(draft.source_files),
        regression_tests,
        protected_roots=draft.protected_roots,
    )
    verifiers = {
        name: (lifecycle_check_name(name), draft.stages[name]) for name in names
    }
    stage_checks = tuple(reversed(names[: names.index(stage) + 1]))
    plan: list[tuple[str, dict[str, bytes], list[str]]] = [
        (
            verifiers[name][0],
            {"test_task.py": verifiers[name][1].verifier},
            ["behavioral"],
        )
        for name in stage_checks
    ]
    plan.append(("regression", {}, ["regression", *regression_tests]))
    _fresh_output(output, raw)
    checks = _run_checks(
        files,
        draft.source_files,
        plan,
        output,
        scratch_root=scratch_root,
        visible=_visible_input(raw, draft),
        lifecycle=draft,
    )
    visible = checks.pop("visible")
    for name in stage_checks:
        checks[verifiers[name][0]]["expected_collected"] = len(
            expected_behavioral_ids({"test_task.py": verifiers[name][1].verifier})
        )
    passed = all(check["status"] == "passed" for check in checks.values())
    result = {
        "schema_version": _STAGE_GRADING_SCHEMA,
        "task_id": task_id,
        "task_digest": draft.task_digest,
        "draft_manifest_digest": draft.manifest_digest,
        "stage": stage,
        "stage_id": draft.stages[stage].stage_id,
        "verifier_ids": {name: verifiers[name][1].verifier_id for name in stage_checks},
        "cumulative": stage != "initial",
        "source_digest": expected_digest,
        "verifier_driver_digest": digest(_DRIVER.encode()),
        "upstream_commit": draft.source_commit,
        "status": "completed" if passed else "failed",
        "correctness": passed,
        "checks": checks,
        "evaluator_boundary": boundary,
        "containment": grading_containment(),
        "experimental": True,
        "model_execution": False,
        "lifecycle_complete": False,
        "difficulty_calibrated": False,
        "corpus_accepted": False,
        "limitations": [
            (
                "Offline grading of one retained archive per stage; the grade "
                "does not itself establish lifecycle completion."
            ),
            _SUPERVISION_LIMITATION,
            "No model execution, publication, calibrated comparison or aggregate score.",
        ],
    }
    _write_result(output, result)
    _write_visible(output, task_id, stage, expected_digest, visible)
    return result


def _visible_input(
    raw: bytes, draft: LifecycleDraft
) -> tuple[dict[str, bytes], list[str]]:
    """The submitted tree, except modules that would shadow the test toolchain."""
    files = inspect_archive(raw, "repository")
    pristine = draft.source_files
    tree = {
        name: value
        for name, value in files.items()
        if not _shadows_trusted_import(name)
    } | {
        name: value for name, value in pristine.items() if _shadows_trusted_import(name)
    }
    return tree, ["regression", *draft.regression_tests]


def _write_visible(
    output: Path, task_id: str, stage: str, source_digest: str, check: Mapping[str, Any]
) -> dict[str, Any]:
    """Write the report-only visible-suite record beside, not inside, the grade.

    It stays out of ``grading.json`` so the correctness record, and every
    digest bound to it, is identical with or without this diagnostic.
    """
    record = {
        "schema_version": VISIBLE_SCHEMA,
        "task_id": task_id,
        "stage": stage,
        "source_digest": source_digest,
        "report_only": True,
        "check": dict(check),
    }
    with (output / VISIBLE_FILE).open("x") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return record


def record_visible_check(
    repository: Path,
    task_id: str,
    stage: str,
    grading: Path,
    *,
    scratch_root: Path | None = None,
) -> dict[str, Any]:
    """Add the visible-suite record to an existing stage grading directory.

    Regrades saved runs for the false-pass count without touching their
    correctness record: it reads only the retained archive and grade identity.
    """
    if not grading.is_absolute() or grading.resolve() != grading:
        raise ValueError("grading directory must be an absolute real path")
    grade = json.loads((grading / "grading.json").read_text())
    if grade.get("task_id") != task_id or grade.get("stage") != stage:
        raise ValueError("grading directory does not match task and stage")
    raw = (grading / "submission.tar.gz").read_bytes()
    if digest(raw) != grade.get("source_digest"):
        raise ValueError("retained archive does not match its grade")
    if (grading / VISIBLE_FILE).exists() or (grading / VISIBLE_LOG).exists():
        raise ValueError("visible record already exists")
    draft = load_lifecycle_draft(repository, task_id)
    checks = _run_checks(
        {},
        draft.source_files,
        [],
        grading,
        scratch_root=scratch_root,
        visible=_visible_input(raw, draft),
    )
    return _write_visible(grading, task_id, stage, digest(raw), checks["visible"])


def grade_submission(
    repository: Path,
    task_id: str,
    raw: bytes,
    expected_digest: str,
    output: Path,
    *,
    evaluator_assets: Path | None = None,
    stage: str | None = None,
    scratch_root: Path | None = None,
) -> dict[str, Any]:
    """Explicitly execute finite isolated checks against digest-bound source.

    ``stage`` selects two-stage lifecycle grading; lifecycle-only drafts default
    to their initial stage.
    """
    if stage is not None or task_id in LIFECYCLE_TASK_IDS - _LEGACY_GRADING_TASK_IDS:
        if evaluator_assets is not None:
            raise ValueError("evaluator_assets is only supported for Babel")
        return grade_lifecycle_stage(
            repository,
            task_id,
            stage or "initial",
            raw,
            expected_digest,
            output,
            scratch_root=scratch_root,
        )
    babel_assets: ValidatedBabelEvaluatorAssets | None = None
    if task_id == BABEL_TASK_ID:
        if evaluator_assets is None:
            raise ValueError("Babel evaluator assets are required")
        babel_assets = validate_evaluator_assets(evaluator_assets)
    elif evaluator_assets is not None:
        raise ValueError("evaluator_assets is only supported for Babel")
    pristine, regression_tests, verifier_files, task_digest, upstream_commit = (
        _grading_inputs(repository, task_id)
    )
    if task_id == BABEL_TASK_ID:
        submitted_files = inspect_archive(raw, "repository")
        if any(PurePosixPath(name).suffix == ".dat" for name in submitted_files):
            raise ValueError("Babel candidate evaluator data is not allowed")
    files = prepare_submission(raw, expected_digest, pristine, regression_tests)
    if task_id == BABEL_TASK_ID and any(
        PurePosixPath(name).suffix == ".dat" for name in files
    ):
        raise ValueError("Babel candidate evaluator data is not allowed")
    _fresh_output(output, raw)
    checks = _run_checks(
        files,
        pristine,
        [
            ("behavioral", verifier_files, ["behavioral"]),
            ("regression", verifier_files, ["regression", *regression_tests]),
        ],
        output,
        babel_assets=babel_assets,
        scratch_root=scratch_root,
    )
    passed = all(check["status"] == "passed" for check in checks.values())
    result = {
        "schema_version": "repository-submission-grading-v1",
        "task_id": task_id,
        "task_digest": task_digest,
        "source_digest": expected_digest,
        "verifier_driver_digest": digest(_DRIVER.encode()),
        "upstream_commit": upstream_commit,
        "status": "completed" if passed else "failed",
        "correctness": passed,
        "checks": checks,
        "containment": grading_containment(),
        "experimental": True,
        "model_execution": False,
        "lifecycle_complete": False,
        "difficulty_calibrated": False,
        "corpus_accepted": False,
        "limitations": [
            "Initial-stage behavior only, not full lifecycle or adversarial verifier resistance.",
            _SUPERVISION_LIMITATION,
            "No model execution, publication, calibrated comparison or aggregate score.",
        ],
    }
    if babel_assets is not None:
        result["evaluator_provisioning"] = expected_provisioning_identity()
    _write_result(output, result)
    return result


def _stage_argument(value: str) -> str:
    if not is_lifecycle_stage_name(value):
        raise argparse.ArgumentTypeError(f"unknown lifecycle stage {value!r}")
    return value


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument("--task", required=True, choices=sorted(_GRADING_TASK_IDS))
    parser.add_argument(
        "--stage",
        type=_stage_argument,
        help="grade one stage of a lifecycle draft (initial, future, stage3, ...)",
    )
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--source-digest", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--execute-grading", required=True, action="store_true")
    parser.add_argument("--evaluator-assets", type=Path)
    args = parser.parse_args(arguments)
    try:
        source = args.source
        if not source.is_absolute() or source.resolve() != source:
            raise ValueError("source must be an absolute real file")
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_size > MAX_ARCHIVE_BYTES
            ):
                raise ValueError("source must be a bounded regular archive")
            raw = stream.read(MAX_ARCHIVE_BYTES + 1)
        if len(raw) > MAX_ARCHIVE_BYTES:
            raise ValueError("source exceeds archive bound")
        grade_kwargs: dict[str, Any] = {}
        if args.evaluator_assets is not None:
            grade_kwargs["evaluator_assets"] = args.evaluator_assets
        if args.stage is not None:
            grade_kwargs["stage"] = args.stage
        result = grade_submission(
            args.repository.resolve(),
            args.task,
            raw,
            args.source_digest,
            args.output,
            **grade_kwargs,
        )
    except GraderUnavailable as error:
        print(
            json.dumps(
                {
                    "status": "not_graded",
                    "reason": f"grader-unavailable: {error}",
                    "model_execution": False,
                }
            )
        )
        return 2
    except (OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(
            json.dumps(
                {"status": "failed", "error": str(error), "model_execution": False}
            )
        )
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["correctness"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
