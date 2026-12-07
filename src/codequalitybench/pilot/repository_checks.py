"""Shared contained check driver and supervisor-side fail-closed receipt parsing.

Candidate code imported by a test runs in the driver's interpreter, so nothing
that process prints can be trusted on its own. The supervisor therefore:

- sends a per-check control record on stdin, read and detached before any
  candidate path is importable. It carries an unguessable receipt nonce, the
  unlisted directory holding the verifier modules, and randomly named canary
  tests;
- accepts only the single stdout receipt line framed with that nonce, so
  forged ``FFB_CHECK``-style lines, fake report files and early exits never
  count;
- requires a known-passing canary to pass and a known-failing canary to fail,
  so blanket rewriting of pytest or unittest outcomes is detected;
- compares collected test identities with an independent expectation, so
  deselection or count games fail.
"""

from __future__ import annotations

import ast
import json
import secrets
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from codequalitybench.repository_tasks import _unique

# This driver runs only inside the credential-free namespace. It never decides
# the grade: the supervisor re-derives every status from the nonce-framed
# receipt. Adaptive code that introspects this process can still find the
# nonce; see docs/dev/repository-tasks.md "Grading boundary".
_DRIVER = r"""
import json, os, sys, unittest
# Read the supervisor's per-check control record and detach stdin before any
# candidate path is importable.
control = json.loads(sys.stdin.buffer.read())
null = os.open(os.devnull, os.O_RDONLY)
os.dup2(null, 0)
os.close(null)
nonce = control['nonce']
sealed = control['verifier']
canaries = control['canaries']
collect_only = control['collect_only']
del control, null
# Keep a src-layout candidate ahead of the copied test toolchain so regression
# checks exercise the submitted source rather than an installed package.
sys.path.insert(0, '/app/src')
sys.path.insert(1, '/opt/site')
# A root-layout task still wins over an incidental src directory. The ordering
# remains source-before-toolchain for src-layout tasks.
sys.path.insert(0, '/app')
import pytest
sys.path.append(sealed)
kind = sys.argv[1]
expected = dict(zip(canaries, ('passed', 'failed')))
rank = {'passed': 0, 'skipped': 1, 'failed': 2}
outcomes = {}
def record(name, outcome):
    if rank[outcome] >= rank[outcomes.get(name, 'passed')]:
        outcomes[name] = outcome
def canary_passes(*args):
    pass
def canary_fails(*args):
    raise AssertionError('canary')
if kind == 'behavioral':
    class Results(unittest.TextTestResult):
        def addSuccess(self, test):
            super().addSuccess(test)
            record(test.id(), 'passed')
        def addFailure(self, test, err):
            super().addFailure(test, err)
            record(test.id(), 'failed')
        def addError(self, test, err):
            super().addError(test, err)
            record(test.id(), 'failed')
        def addSkip(self, test, reason):
            super().addSkip(test, reason)
            record(test.id(), 'skipped')
        def addExpectedFailure(self, test, err):
            super().addExpectedFailure(test, err)
            record(test.id(), 'skipped')
        def addUnexpectedSuccess(self, test):
            super().addUnexpectedSuccess(test)
            record(test.id(), 'failed')
        def addSubTest(self, test, subtest, err):
            super().addSubTest(test, subtest, err)
            if err is not None:
                record(test.id(), 'failed')
    def flatten(suite):
        for test in suite:
            if isinstance(test, unittest.TestSuite):
                yield from flatten(test)
            else:
                yield test
    tests = list(flatten(unittest.defaultTestLoader.discover(sealed, pattern='test_*.py', top_level_dir=sealed)))
    if canaries and not collect_only:
        module, name, _ = canaries[0].rsplit('.', 2)
        methods = [canary.rsplit('.', 1)[1] for canary in canaries]
        case = type(name, (unittest.TestCase,), {'__module__': module, methods[0]: canary_passes, methods[1]: canary_fails})
        # Insert at a random class boundary so class fixtures are not split.
        bounds = [index for index in range(len(tests) + 1) if index in (0, len(tests)) or type(tests[index]) is not type(tests[index - 1])]
        at = bounds[int.from_bytes(os.urandom(4), 'big') % len(bounds)]
        tests[at:at] = [case(method) for method in methods]
    collected = [test.id() for test in tests]
    if not collect_only:
        unittest.TextTestRunner(verbosity=2, resultclass=Results).run(unittest.TestSuite(tests))
    status = 0
else:
    class Receipt:
        collected = []
        @pytest.hookimpl(trylast=True)
        def pytest_collection_modifyitems(self, session, config, items):
            if collect_only or not canaries:
                return
            module = canaries[0].split('::', 1)[0]
            positions = [index for index, item in enumerate(items) if item.nodeid.split('::', 1)[0] == module]
            if not positions:
                return
            # Canaries run after the chosen module's last test, under its fixtures.
            parent = items[positions[-1]].getparent(pytest.Module)
            items[positions[-1] + 1:positions[-1] + 1] = [
                pytest.Function.from_parent(parent, name=canary.rsplit('::', 1)[1], callobj=call)
                for canary, call in zip(canaries, (canary_passes, canary_fails))
            ]
        def pytest_collection_finish(self, session):
            self.collected = [item.nodeid for item in session.items]
        def pytest_runtest_logreport(self, report):
            # Builtin pytest subtests have separate reports; any subtest
            # failure fails its parent test.
            if report.failed:
                record(report.nodeid, 'failed')
            elif report.skipped:
                record(report.nodeid, 'skipped')
            elif report.when == 'call' and type(report) is pytest.TestReport:
                record(report.nodeid, 'passed')
    receipt = Receipt()
    status = int(pytest.main(['-q', '-c', '/verifier/pytest.ini', '--rootdir=/app', *(['--collect-only'] if collect_only else []), *sys.argv[2:]], plugins=[receipt]))
    collected = receipt.collected
if collect_only:
    code = 0 if collected and status == 0 else 1
else:
    code = 0 if (
        collected
        and status in (0, 1)
        and all(outcomes.get(name) == expected.get(name, 'passed') for name in collected)
        and all(outcome != 'failed' for name, outcome in outcomes.items() if name not in collected)
    ) else 1
sys.stdout.flush()
sys.stderr.flush()
os.write(1, ('\nFFB_RECEIPT ' + nonce + ' ' + json.dumps({'check': kind, 'collected': collected, 'outcomes': outcomes}, sort_keys=True) + '\n').encode())
raise SystemExit(code)
"""

_OUTCOMES = frozenset({"passed", "skipped", "failed"})
_RECEIPT_KEYS = frozenset({"check", "collected", "outcomes"})
_INCOMPLETE: dict[str, Any] = {
    "status": "failed",
    "reason": "incomplete-check-evidence",
}


@dataclass(frozen=True, slots=True)
class CheckControl:
    """Per-check secrets and canary identities the supervisor sends on stdin."""

    kind: str
    nonce: str
    token: str
    canaries: tuple[str, ...]
    collect_only: bool

    @property
    def verifier(self) -> str:
        return "/verifier/" + self.token

    def encode(self) -> bytes:
        return json.dumps(
            {
                "nonce": self.nonce,
                "verifier": self.verifier,
                "canaries": list(self.canaries),
                "collect_only": self.collect_only,
            }
        ).encode()


def new_control(
    kind: str, *, canary_module: str | None = None, collect_only: bool = False
) -> CheckControl:
    """Create fresh per-check secrets.

    ``canary_module`` is a verifier module name for ``behavioral`` checks or a
    collected pytest module path for ``regression`` checks; ``None`` disables
    canaries, which is only accepted for collection-only passes.
    """
    canaries: tuple[str, ...] = ()
    if canary_module is not None and not collect_only:
        names = ("test_" + secrets.token_hex(6), "test_" + secrets.token_hex(6))
        if kind == "behavioral":
            case = "Test" + secrets.token_hex(6)
            canaries = tuple(f"{canary_module}.{case}.{name}" for name in names)
        else:
            canaries = tuple(f"{canary_module}::{name}" for name in names)
    return CheckControl(
        kind=kind,
        nonce=secrets.token_hex(16),
        token=secrets.token_hex(16),
        canaries=canaries,
        collect_only=collect_only,
    )


def stage_verifier(
    verifier: Path, files: Mapping[str, bytes], control: CheckControl
) -> None:
    """Write the driver and evaluator files, then make the verifier unlistable.

    Python modules live in the per-check random directory; evaluator data keeps
    its fixed ``/verifier/<name>`` path. The sandbox user owns these bind
    mounts, so the owner bits alone decide listing.
    """
    sealed = verifier / control.token
    sealed.mkdir(parents=True)
    for relative, content in files.items():
        target = (sealed if relative.endswith(".py") else verifier) / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    (verifier / "driver.py").write_text(_DRIVER)
    (verifier / "pytest.ini").write_text("[pytest]\n")
    sealed.chmod(0o500)
    verifier.chmod(0o100)


def unseal_verifier(verifier: Path) -> None:
    """Restore owner access so disposable verifier trees can be removed."""
    verifier.chmod(0o700)
    for path in verifier.iterdir():
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o700)


def supervised_run(
    run: Callable[..., dict[str, Any]],
    control: CheckControl,
    workspace: Path,
    verifier: Path,
    verifier_files: Mapping[str, bytes],
    arguments: list[str],
    log: Path,
    *,
    toolchain: Path,
) -> dict[str, Any]:
    """Stage a sealed verifier, run one contained check and unseal it again."""
    stage_verifier(verifier, verifier_files, control)
    try:
        return run(
            workspace, verifier, arguments, log, control=control, toolchain=toolchain
        )
    finally:
        unseal_verifier(verifier)


def expected_behavioral_ids(files: Mapping[str, bytes]) -> frozenset[str]:
    """Derive the ``unittest`` test identities the driver must collect.

    Counted from the sealed verifier source on the host, never from the
    candidate process, so a receipt cannot choose its own denominator.
    """
    ids: set[str] = set()
    for relative, content in files.items():
        path = PurePosixPath(relative)
        if path.suffix != ".py" or not path.name.startswith("test_"):
            continue
        module = ".".join(path.with_suffix("").parts)
        methods: dict[str, set[str]] = {}
        for node in ast.parse(content).body:
            if not isinstance(node, ast.ClassDef):
                continue
            inherited: set[str] = set()
            is_case = False
            for base in node.bases:
                name = (
                    base.attr
                    if isinstance(base, ast.Attribute)
                    else getattr(base, "id", "")
                )
                if name in methods:
                    is_case = True
                    inherited |= methods[name]
                elif name.endswith("TestCase"):
                    is_case = True
            if is_case:
                methods[node.name] = inherited | {
                    item.name
                    for item in node.body
                    if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef)
                    and item.name.startswith("test")
                }
        ids |= {
            f"{module}.{case}.{method}"
            for case, names in methods.items()
            for method in names
        }
    if not ids:
        raise ValueError("verifier declares no unittest cases")
    return frozenset(ids)


def expected_regression_ids(
    collected: Collection[str],
    files: Mapping[str, bytes],
    pristine: Mapping[str, bytes],
) -> frozenset[str]:
    """Keep pristine-collected tests whose file is byte-identical for grading.

    Restored upstream test files always qualify. Candidate-edited source files
    may legitimately change doctest collection, so they are not required.
    """
    return frozenset(
        name
        for name in collected
        if (path := name.split("::", 1)[0]) in pristine
        and files.get(path) == pristine[path]
    )


def canary_module(kind: str, expected: Collection[str]) -> str:
    """Choose, at random, a real test module to host the canaries."""
    if kind == "behavioral":
        modules = sorted({name.rsplit(".", 2)[0] for name in expected})
    else:
        paths = {name.split("::", 1)[0] for name in expected}
        modules = sorted(
            path for path in paths if PurePosixPath(path).name.startswith("test")
        ) or sorted(paths)
    if not modules:
        raise ValueError("no test module can host canaries")
    return secrets.choice(modules)


def _receipt(raw: bytes, control: CheckControl) -> dict[str, Any] | None:
    prefix = b"FFB_RECEIPT " + control.nonce.encode() + b" "
    records = [
        line.removeprefix(prefix)
        for line in raw.splitlines()
        if line.startswith(prefix)
    ]
    if len(records) != 1:
        return None
    try:
        receipt = json.loads(records[0], object_pairs_hook=_unique)
    except (ValueError, TypeError, UnicodeDecodeError):
        return None
    if not isinstance(receipt, dict) or set(receipt) != _RECEIPT_KEYS:
        return None
    collected, outcomes = receipt["collected"], receipt["outcomes"]
    if (
        receipt["check"] != control.kind
        or not isinstance(collected, list)
        or any(type(name) is not str for name in collected)
        or len(set(collected)) != len(collected)
        or not isinstance(outcomes, dict)
        or any(
            type(value) is not str or value not in _OUTCOMES
            for value in outcomes.values()
        )
    ):
        return None
    return receipt


def parse_collection(
    raw: bytes, returncode: int, control: CheckControl
) -> frozenset[str] | None:
    """Return the test identities of a nonce-framed collection-only receipt."""
    if not control.collect_only:
        raise ValueError("collection receipts need a collection-only control")
    receipt = _receipt(raw, control)
    if returncode != 0 or receipt is None or not receipt["collected"]:
        return None
    return frozenset(receipt["collected"])


def parse_receipt(
    raw: bytes,
    returncode: int,
    control: CheckControl,
    *,
    expected: Collection[str] | None,
    exact: bool = True,
) -> dict[str, Any]:
    """Exit zero alone is insufficient: require the nonce-framed receipt.

    ``expected`` is an independently derived set of test identities. With
    ``exact`` the executed set must equal it; otherwise it must contain it.
    ``None`` skips the identity comparison. Counts never include canaries.
    """
    if control.collect_only or not control.canaries:
        raise ValueError("executed checks need canary controls")
    receipt = _receipt(raw, control)
    if receipt is None:
        return dict(_INCOMPLETE)
    collected: list[str] = receipt["collected"]
    outcomes: dict[str, str] = receipt["outcomes"]
    passing, failing = control.canaries
    canaries_hold = (
        collected.count(passing) == collected.count(failing) == 1
        and outcomes.get(passing) == "passed"
        and outcomes.get(failing) == "failed"
    )
    tests = [name for name in collected if name not in control.canaries]
    passed = sum(outcomes.get(name) == "passed" for name in tests)
    skipped = sum(outcomes.get(name) == "skipped" for name in tests)
    tests_passed = (
        bool(tests)
        and passed == len(tests)
        and not any(
            outcome == "failed"
            for name, outcome in outcomes.items()
            if name not in collected
        )
    )
    if tests_passed and not canaries_hold:
        # Every test "passed" but a canary did not behave: forged outcomes.
        return {"status": "failed", "reason": "canary-mismatch"}
    result: dict[str, Any] = {
        "check": control.kind,
        "collected": len(tests),
        "passed": passed,
        "failed": len(tests) - passed - skipped,
        "skipped": skipped,
    }
    passed_all = returncode == 0 and canaries_hold and tests_passed
    if passed_all and expected is not None:
        names = set(tests)
        if (names != set(expected)) if exact else not names >= set(expected):
            return {**result, "status": "failed", "reason": "collected-set-mismatch"}
    return {**result, "status": "passed" if passed_all else "failed"}
