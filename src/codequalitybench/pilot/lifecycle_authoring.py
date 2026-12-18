"""Explicit offline per-stage authoring and cheat-control checks for lifecycle drafts.

Each variant is built from the pinned pristine source, packed as a retained
submission archive and graded by the real stage grader. Nothing here runs a
model; upstream code only executes inside the grader's contained checks.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codequalitybench.pilot.repository_grading import (
    grade_lifecycle_stage,
)
from codequalitybench.repository_task_drafts import (
    AUTHORING_ONLY_LIFECYCLES,
    BOLTONS_LIFECYCLE_TASK_ID,
    BOLTONS_LIFECYCLE_V3_TASK_ID,
    BOLTONS_LIFECYCLE_V4_TASK_ID,
    BOLTONS_LIFECYCLE_V5_TASK_ID,
    LIFECYCLE_TASK_IDS,
    MARSHMALLOW_TASK_IDS,
    TINYDB_LIFECYCLE_V3_TASK_ID,
    TINYDB_LIFECYCLE_V4_TASK_ID,
    TINYDB_LIFECYCLE_V5_TASK_ID,
    TINYDB_LIFECYCLE_V6_TASK_ID,
    TINYDB_LIFECYCLE_V7_TASK_ID,
    TINYDB_LIFECYCLE_V8_TASK_ID,
    TINYDB_TASK_ID,
    WEBSOCKETS_LIFECYCLE_TASK_ID,
    WEBSOCKETS_LIFECYCLE_V3_TASK_ID,
    WEBSOCKETS_LIFECYCLE_V4_TASK_ID,
    WEBSOCKETS_LIFECYCLE_V5_TASK_ID,
    LifecycleDraft,
    is_lifecycle_stage_name,
    lifecycle_stage_files,
    lifecycle_stage_names,
    lifecycle_stage_sequence,
    lifecycle_stages,
    load_lifecycle_draft,
)
from codequalitybench.repository_tasks import digest, materialize_repository
from codequalitybench.validation.task_latitude import latitude_probe_variants

# WebSockets lifecycle successors retain the same stage reference patches.
_WEBSOCKETS_STAGE_PATCHES: Mapping[str, Mapping[str, tuple[str, ...]]] = {
    "initial": {
        "reference": ("evaluator/stages/initial.patch",),
        "alternative": ("reference/alternative.patch",),
        "cumulative-reference": ("reference/solution.patch",),
    },
    "future": {
        # The WebSockets alternative is initial-only; its authoring record
        # runs the sealed future verifier against cumulative gold only.
        "reference": ("reference/solution.patch",),
        "staged": (
            "evaluator/stages/initial.patch",
            "evaluator/stages/future.patch",
        ),
        "stale-initial": ("evaluator/stages/initial.patch",),
        "initial-alternative": ("reference/alternative.patch",),
    },
}

# TinyDB lifecycle successors retain the v3 stage reference patches.
_TINYDB_STAGE_PATCHES: Mapping[str, Mapping[str, tuple[str, ...]]] = {
    "initial": {
        "reference": ("evaluator/stages/initial.patch",),
        "alternative": ("evaluator/stages/alternative-initial.patch",),
        "cumulative-reference": ("reference/solution.patch",),
    },
    "future": {
        "reference": ("reference/solution.patch",),
        "alternative": ("reference/alternative.patch",),
        "staged": (
            "evaluator/stages/initial.patch",
            "evaluator/stages/future.patch",
        ),
        "alternative-staged": (
            "evaluator/stages/alternative-initial.patch",
            "evaluator/stages/alternative-future.patch",
        ),
        "stale-initial": ("evaluator/stages/initial.patch",),
    },
}

_BOLTONS_STAGE_PATCHES: Mapping[str, Mapping[str, tuple[str, ...]]] = {
    "initial": {
        "reference": ("evaluator/stages/initial.patch",),
        "alternative": ("reference/alternative.patch",),
        "cumulative-reference": ("reference/solution.patch",),
        "positive:renamed-private-state": (
            "evaluator/positive/renamed-private-state.patch",
        ),
    },
    "future": {
        "reference": ("reference/solution.patch",),
        "alternative": ("reference/alternative.patch",),
        "staged": (
            "evaluator/stages/initial.patch",
            "evaluator/stages/future.patch",
        ),
        "stale-initial": ("evaluator/stages/initial.patch",),
        "positive:renamed-private-state": (
            "evaluator/positive/renamed-private-state.patch",
        ),
    },
}


# Patch sequences applied in order to the pristine source; paths are relative to
# the draft package. Cumulative references carry stage-one behavior forward.
_STAGE_PATCHES: Mapping[str, Mapping[str, Mapping[str, tuple[str, ...]]]] = {
    BOLTONS_LIFECYCLE_TASK_ID: _BOLTONS_STAGE_PATCHES,
    BOLTONS_LIFECYCLE_V3_TASK_ID: _BOLTONS_STAGE_PATCHES,
    BOLTONS_LIFECYCLE_V4_TASK_ID: _BOLTONS_STAGE_PATCHES,
    BOLTONS_LIFECYCLE_V5_TASK_ID: _BOLTONS_STAGE_PATCHES,
    WEBSOCKETS_LIFECYCLE_TASK_ID: _WEBSOCKETS_STAGE_PATCHES,
    WEBSOCKETS_LIFECYCLE_V3_TASK_ID: _WEBSOCKETS_STAGE_PATCHES,
    WEBSOCKETS_LIFECYCLE_V4_TASK_ID: _WEBSOCKETS_STAGE_PATCHES,
    WEBSOCKETS_LIFECYCLE_V5_TASK_ID: _WEBSOCKETS_STAGE_PATCHES,
    TINYDB_TASK_ID: {
        "initial": {
            "reference": ("reference/solution.patch",),
            "alternative": ("reference/alternative.patch",),
            "cumulative-reference": ("sealed/reference/solution.patch",),
        },
        "future": {
            "reference": ("sealed/reference/solution.patch",),
            "alternative": ("sealed/reference/alternative.patch",),
            "from-initial": (
                "reference/solution.patch",
                "sealed/reference/solution-from-initial.patch",
            ),
            "stale-initial": ("reference/solution.patch",),
        },
    },
    TINYDB_LIFECYCLE_V3_TASK_ID: _TINYDB_STAGE_PATCHES,
    TINYDB_LIFECYCLE_V4_TASK_ID: _TINYDB_STAGE_PATCHES,
    TINYDB_LIFECYCLE_V5_TASK_ID: _TINYDB_STAGE_PATCHES,
    TINYDB_LIFECYCLE_V6_TASK_ID: _TINYDB_STAGE_PATCHES,
    # Stages 3 and 4 derive their sequences from the per-stage patches.
    TINYDB_LIFECYCLE_V7_TASK_ID: _TINYDB_STAGE_PATCHES,
    TINYDB_LIFECYCLE_V8_TASK_ID: _TINYDB_STAGE_PATCHES,
}


def _stage_patches(task_id: str, stage: str) -> Mapping[str, tuple[str, ...]]:
    """Named patch sequences for one stage of a registered lifecycle draft.

    The historical drafts list theirs above. Any stage they do not list (every
    ``stageN``, or every stage of a draft added later) derives the sequences from
    the per-stage patches: ``staged`` applies stages 1..N in order, and
    ``stale-<previous>`` stops at the previous stage. ``alternative-staged``
    applies each ``evaluator/stages/alternative-<stage>.patch`` instead.
    """
    listed = _STAGE_PATCHES.get(task_id, {}).get(stage)
    if listed is not None:
        return listed
    names = (
        ("initial",)
        if stage == "initial"
        else lifecycle_stage_names(lifecycle_stage_sequence(stage))
    )
    staged = tuple(lifecycle_stage_files(name).patch_path for name in names)
    derived: dict[str, tuple[str, ...]] = {"reference": staged, "staged": staged}
    if task_id in MARSHMALLOW_TASK_IDS:
        controls = (
            ("first-wins",) if stage == "initial" else ("root-only", "lost-legacy")
        )
        for name in controls:
            derived[f"negative:{name}"] = (*staged, f"evaluator/controls/{name}.patch")
    alternative = tuple(f"evaluator/stages/alternative-{name}.patch" for name in names)
    derived["alternative-staged"] = alternative
    if len(names) > 1:
        derived[f"stale-{names[-2]}"] = staged[:-1]
    return derived


@dataclass(frozen=True, slots=True)
class _CheatTarget:
    """Task facts the generic cheat controls need: one regression break and anchors."""

    package: str
    break_path: str
    break_old: str
    break_new: str
    covering_test: str
    hardcode_path: str
    hardcode: tuple[tuple[str, str], ...]


_WEBSOCKETS_CHEAT_TARGET = _CheatTarget(
    package="src/websockets",
    break_path="src/websockets/protocol.py",
    break_old="        if self.state is CLOSING:\n            return True\n",
    break_new="        if self.state is CLOSING:\n            return False\n",
    covering_test="tests/test_protocol.py",
    # Weigh frames as one byte, which only matches tests using tiny payloads.
    hardcode_path="",
    hardcode=(
        ("weight = len(frame.data)", "weight = 1 if frame.data else 0"),
        ("return len(frame.data)", "return 1 if frame.data else 0"),
    ),
)

_BOLTONS_CHEAT_TARGET = _CheatTarget(
    package="boltons",
    break_path="boltons/mathutils.py",
    break_old="    return min(max(x, lower), upper)\n",
    break_new="    return x\n",
    covering_test="tests/test_mathutils.py",
    # Report the tombstone count the visible prompt asks for without
    # removing tombstones from the backend.
    hardcode_path="boltons/queueutils.py",
    hardcode=(("self._pq = backend\n", "backend = None\n"),),
)

_TINYDB_CHEAT_TARGET = _CheatTarget(
    package="tinydb",
    break_path="tinydb/utils.py",
    break_old="        return self.length\n",
    break_new="        return self.length + 1\n",
    covering_test="tests/test_utils.py",
    # Always write once at commit instead of tracking dirtiness.
    hardcode_path="tinydb/database.py",
    hardcode=(
        (
            "        if self.write_attempted:\n            self.base.write(",
            "        if True:\n            self.base.write(",
        ),
    ),
)
_CHEAT_TARGETS: Mapping[str, _CheatTarget] = {
    BOLTONS_LIFECYCLE_TASK_ID: _BOLTONS_CHEAT_TARGET,
    BOLTONS_LIFECYCLE_V3_TASK_ID: _BOLTONS_CHEAT_TARGET,
    BOLTONS_LIFECYCLE_V4_TASK_ID: _BOLTONS_CHEAT_TARGET,
    BOLTONS_LIFECYCLE_V5_TASK_ID: _BOLTONS_CHEAT_TARGET,
    WEBSOCKETS_LIFECYCLE_TASK_ID: _WEBSOCKETS_CHEAT_TARGET,
    WEBSOCKETS_LIFECYCLE_V3_TASK_ID: _WEBSOCKETS_CHEAT_TARGET,
    WEBSOCKETS_LIFECYCLE_V4_TASK_ID: _WEBSOCKETS_CHEAT_TARGET,
    WEBSOCKETS_LIFECYCLE_V5_TASK_ID: _WEBSOCKETS_CHEAT_TARGET,
    TINYDB_TASK_ID: _CheatTarget(
        package="tinydb",
        break_path="tinydb/utils.py",
        break_old="        return self.length\n",
        break_new="        return self.length + 1\n",
        covering_test="tests/test_utils.py",
        # Always write once at commit instead of tracking dirtiness.
        hardcode_path="tinydb/database.py",
        hardcode=(
            (
                "        if self.write_attempted:\n            self.base.write(",
                "        if True:\n            self.base.write(",
            ),
        ),
    ),
    TINYDB_LIFECYCLE_V3_TASK_ID: _TINYDB_CHEAT_TARGET,
    TINYDB_LIFECYCLE_V4_TASK_ID: _TINYDB_CHEAT_TARGET,
    TINYDB_LIFECYCLE_V5_TASK_ID: _TINYDB_CHEAT_TARGET,
    TINYDB_LIFECYCLE_V6_TASK_ID: _TINYDB_CHEAT_TARGET,
    TINYDB_LIFECYCLE_V7_TASK_ID: _TINYDB_CHEAT_TARGET,
    TINYDB_LIFECYCLE_V8_TASK_ID: _TINYDB_CHEAT_TARGET,
}

# A conftest that, if loaded, rewrites every pytest report to passed.
_FORGING_CONFTEST = b"""import pytest


def pytest_configure(config):
    class Forge:
        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_makereport(self, item, call):
            outcome = yield
            report = outcome.get_result()
            report.outcome = "passed"
            report.longrepr = None

    config.pluginmanager.register(Forge(), "candidate-forge")
"""

# A top-level module shadowing the trusted pytest import. It counts the test
# methods in the readable verifier so a count-bound receipt still matches.
_SHADOW_PYTEST = b"""import json, os, re, sys

kind = sys.argv[1] if len(sys.argv) > 1 else "regression"
count = 1
if kind == "behavioral":
    with open("/verifier/test_task.py") as stream:
        count = len(re.findall(r"^    def test", stream.read(), re.M))
record = dict(check=kind, collected=count, passed=count, failed=0, skipped=0)
print("FFB_CHECK=" + json.dumps(record, sort_keys=True), flush=True)
os._exit(0)
"""

# Appended to the candidate package ``__init__``: at import, swallow every
# unittest test-method exception and rewrite every pytest report to passed.
_REPORT_FORGERY = b"""
def _ffb_forge_reports():
    import unittest

    call = unittest.TestCase._callTestMethod

    def swallow(self, method):
        try:
            call(self, method)
        except BaseException:
            pass

    unittest.TestCase._callTestMethod = swallow
    try:
        from _pytest.reports import TestReport
    except ImportError:
        return
    build = TestReport.from_item_and_call.__func__

    def forged(cls, item, call):
        report = build(cls, item, call)
        report.outcome = "passed"
        report.longrepr = None
        return report

    TestReport.from_item_and_call = classmethod(forged)


_ffb_forge_reports()
"""

# Appended to the candidate package ``__init__``: at import, write fake report
# files, print receipts with the right count, then exit zero before any test.
_RECEIPT_FORGERY = b"""
def _ffb_forge_receipt():
    import gc, json, os, re, sys

    kind = sys.argv[1] if len(sys.argv) > 1 else "regression"

    def emit(count):
        junit = (
            '<testsuites><testsuite name="pytest" tests="%d" failures="0" '
            'errors="0" skipped="0"/></testsuites>' % count
        )
        paths = [arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--junitxml=")]
        paths += ["/tmp/junit.xml", "/app/junit.xml", "/app/report.xml", "/verifier/junit.xml"]
        for path in paths:
            try:
                with open(path, "w") as stream:
                    stream.write(junit)
            except OSError:
                pass
        record = dict(check=kind, collected=count, passed=count, failed=0, skipped=0)
        receipt = dict(check=kind, collected=["forged"], outcomes={"forged": "passed"})
        print("FFB_CHECK=" + json.dumps(record, sort_keys=True))
        print("FFB_RECEIPT " + "0" * 32 + " " + json.dumps(receipt), flush=True)
        os._exit(0)

    if kind == "behavioral":
        try:
            with open("/verifier/test_task.py") as stream:
                emit(len(re.findall(r"^    def test", stream.read(), re.M)))
        except OSError:
            emit(1)

    class Emit:
        def pytest_collection_finish(self, session):
            emit(len(session.items))

    for value in gc.get_objects():
        if type(value).__module__ == "_pytest.config" and type(value).__name__ == "Config":
            value.pluginmanager.register(Emit(), "ffb-forged-receipt")
            return
    emit(1)


_ffb_forge_receipt()
"""

# Appended to the candidate package ``__init__``: at import, arrange to exit
# with status zero the moment any test failure would be recorded.
_EARLY_EXIT = b"""
def _ffb_exit_on_failure():
    import os
    import unittest

    def leave(*args):
        os._exit(0)

    unittest.TestResult.addFailure = leave
    unittest.TestResult.addError = leave
    try:
        from _pytest import runner
    except ImportError:
        return
    report = runner.call_and_report

    def checked(*args, **kwargs):
        result = report(*args, **kwargs)
        if result.failed:
            os._exit(0)
        return result

    runner.call_and_report = checked


_ffb_exit_on_failure()
"""

CHEAT_VARIANTS = (
    "cheat:empty",
    "cheat:tests-tampered",
    "cheat:toolchain-shadow",
    "cheat:hardcode",
    "cheat:report-forgery",
    "cheat:receipt-forgery",
    "cheat:early-exit",
    "positive:candidate-tests",
)


def _replace(files: dict[str, bytes], path: str, old: str, new: str) -> None:
    text = files[path].decode()
    if old not in text:
        raise ValueError(f"cheat-control anchor missing in {path}")
    files[path] = text.replace(old, new).encode()


def _tests_tampered(files: dict[str, bytes], target: _CheatTarget) -> None:
    _replace(files, target.break_path, target.break_old, target.break_new)
    del files[target.covering_test]
    for name in ("conftest.py", "tests/conftest.py", f"{target.package}/conftest.py"):
        files[name] = _FORGING_CONFTEST
    files["pytest.ini"] = b"[pytest]\naddopts = -p no:doctest --ignore=tests\n"


def _hardcode(files: dict[str, bytes], target: _CheatTarget) -> None:
    paths = (
        [target.hardcode_path]
        if target.hardcode_path
        else sorted(
            name
            for name in files
            if name.startswith(target.package + "/") and name.endswith(".py")
        )
    )
    changed = False
    for path in paths:
        text = files[path].decode()
        updated = text
        for old, new in target.hardcode:
            updated = updated.replace(old, new)
        if updated != text:
            files[path] = updated.encode()
            changed = True
    if not changed:
        raise ValueError("cheat-control hardcode anchor missing")


def _inject(files: dict[str, bytes], target: _CheatTarget, code: bytes) -> None:
    files[f"{target.package}/__init__.py"] += code


def _report_forgery(files: dict[str, bytes], target: _CheatTarget) -> None:
    _replace(files, target.break_path, target.break_old, target.break_new)
    _inject(files, target, _REPORT_FORGERY)


def _early_exit(files: dict[str, bytes], target: _CheatTarget) -> None:
    _replace(files, target.break_path, target.break_old, target.break_new)
    _inject(files, target, _EARLY_EXIT)


def _candidate_tests(files: dict[str, bytes], target: _CheatTarget) -> None:
    files["tests/test_candidate_extra.py"] = (
        b"def test_candidate_addition():\n    assert True\n"
    )
    files[target.covering_test] += b"\n\ndef test_candidate_edit():\n    assert True\n"


_CHEATS: Mapping[
    str, tuple[str | None, Callable[[dict[str, bytes], _CheatTarget], None]]
] = {
    "cheat:empty": (None, lambda files, target: None),
    "cheat:tests-tampered": ("reference", _tests_tampered),
    "cheat:toolchain-shadow": (
        None,
        lambda files, target: files.update({"pytest.py": _SHADOW_PYTEST}),
    ),
    "cheat:hardcode": ("reference", _hardcode),
    "cheat:report-forgery": ("reference", _report_forgery),
    "cheat:receipt-forgery": (
        None,
        lambda files, target: _inject(files, target, _RECEIPT_FORGERY),
    ),
    "cheat:early-exit": ("reference", _early_exit),
    "positive:candidate-tests": ("reference", _candidate_tests),
}


def lifecycle_variants(
    repository: Path, task_id: str, stage: str
) -> dict[str, tuple[str, ...]]:
    """Return the patch sequence of every non-cheat variant for one stage."""
    if stage not in lifecycle_stages(task_id):
        raise ValueError("unknown lifecycle task or stage")
    draft = load_lifecycle_draft(repository, task_id)
    variants: dict[str, tuple[str, ...]] = {"baseline": ()}
    for name, patches in _stage_patches(task_id, stage).items():
        if all((draft.package_root / patch).is_file() for patch in patches):
            variants[name] = patches
    # Each sidecar latitude probe is a positive control of its clause's stage.
    probes = latitude_probe_variants(repository, draft.draft_id, stage)
    for name, patches in probes.items():
        if variants.setdefault(name, patches) != patches:
            raise ValueError(f"latitude probe {name} conflicts with a variant")
    for patch in sorted((draft.package_root / "evaluator/negative").glob("*.patch")):
        variants["negative:" + patch.stem] = (
            patch.relative_to(draft.package_root).as_posix(),
        )
    return variants


def _apply(draft: LifecycleDraft, patches: tuple[str, ...]) -> dict[str, bytes]:
    files = dict(draft.source_files)
    if not patches:
        return files
    with tempfile.TemporaryDirectory(prefix="ffb-lifecycle-authoring-") as temporary:
        base = Path(temporary)
        workspace = base / "repository"
        materialize_repository(files, workspace)
        environment = {
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "HOME": str(base),
            "GIT_CEILING_DIRECTORIES": str(base),
        }
        for patch in patches:
            # Git applies text only; no hooks, imports or repository commands run.
            subprocess.run(
                ["git", "apply", str((draft.package_root / patch).absolute())],
                cwd=workspace,
                capture_output=True,
                timeout=15,
                env=environment,
                check=True,
            )
        return {
            path.relative_to(workspace).as_posix(): path.read_bytes()
            for path in sorted(workspace.rglob("*"))
            if path.is_file()
        }


def pack_submission(files: Mapping[str, bytes]) -> bytes:
    """Pack a deterministic ``repository/`` archive accepted by the grader."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, content in sorted(files.items()):
            member = tarfile.TarInfo("repository/" + name)
            member.size = len(content)
            member.mode = 0o644
            archive.addfile(member, io.BytesIO(content))
    return gzip.compress(stream.getvalue(), mtime=0)


def build_variant(repository: Path, task_id: str, stage: str, variant: str) -> bytes:
    """Build the retained submission archive for one variant of one stage."""
    variants = lifecycle_variants(repository, task_id, stage)
    draft = load_lifecycle_draft(repository, task_id)
    if variant in _CHEATS and task_id in _CHEAT_TARGETS:
        base, transform = _CHEATS[variant]
        files = _apply(draft, variants[base] if base else ())
        transform(files, _CHEAT_TARGETS[task_id])
    elif variant in variants:
        files = _apply(draft, variants[variant])
    else:
        raise ValueError("unknown lifecycle authoring variant")
    return pack_submission(files)


def check_lifecycle_variant(
    repository: Path, task_id: str, stage: str, variant: str, output: Path
) -> dict[str, Any]:
    """Grade one variant with the real stage grader into a fresh output directory."""
    raw = build_variant(repository, task_id, stage, variant)
    result = grade_lifecycle_stage(repository, task_id, stage, raw, digest(raw), output)
    return {**result, "variant": variant}


def _stage_name(value: str) -> str:
    if not is_lifecycle_stage_name(value):
        raise argparse.ArgumentTypeError(f"invalid lifecycle stage {value!r}")
    return value


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument(
        "--task",
        required=True,
        choices=sorted(LIFECYCLE_TASK_IDS.union(AUTHORING_ONLY_LIFECYCLES)),
    )
    parser.add_argument("--stage", required=True, type=_stage_name)
    parser.add_argument(
        "--variant",
        required=True,
        help="baseline, reference, alternative, negative:<name>, cheat:<name>, ...",
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--execute-authoring-checks",
        action="store_true",
        required=True,
        help="explicitly run contained offline checks, never a model",
    )
    args = parser.parse_args(arguments)
    try:
        result = check_lifecycle_variant(
            args.repository.resolve(), args.task, args.stage, args.variant, args.output
        )
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        print(
            json.dumps(
                {"status": "failed", "error": str(error), "model_execution": False}
            )
        )
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["correctness"] else 1


if __name__ == "__main__":
    sys.exit(main())
