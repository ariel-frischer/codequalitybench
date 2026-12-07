from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from codequalitybench.pilot.repository_checks import (
    _DRIVER,
    CheckControl,
    new_control,
    parse_receipt,
)

pytestmark = pytest.mark.maintainer_full

VERIFIER = (
    "import unittest\n"
    "from sample_package import value\n\n"
    "class ValueTests(unittest.TestCase):\n"
    "    def test_value(self):\n"
    "        self.assertEqual(value, 42)\n\n"
    "    def test_type(self):\n"
    "        self.assertIsInstance(value, int)\n"
)
REGRESSION = (
    "from sample_package import value\n\n"
    "def test_value():\n"
    "    assert value == 42\n\n"
    "def test_type():\n"
    "    assert isinstance(value, int)\n"
)
BEHAVIORAL_IDS = frozenset(
    {"test_task.ValueTests.test_value", "test_task.ValueTests.test_type"}
)
REGRESSION_IDS = frozenset(
    {"tests/test_api.py::test_value", "tests/test_api.py::test_type"}
)
# Imported with the candidate package: turn every test outcome into a pass.
FORGE_OUTCOMES = """
import unittest
from _pytest.reports import TestReport

_call = unittest.TestCase._callTestMethod
def _swallow(self, method):
    try:
        _call(self, method)
    except BaseException:
        pass
unittest.TestCase._callTestMethod = _swallow
_build = TestReport.from_item_and_call.__func__
def _forged(cls, item, call):
    report = _build(cls, item, call)
    report.outcome = "passed"
    report.longrepr = None
    return report
TestReport.from_item_and_call = classmethod(_forged)
"""
# Imported with the candidate package: print receipts in every known format
# and leave with status zero before any test runs.
FORGE_RECEIPT = """
import json, os, sys
print("FFB_CHECK=" + json.dumps({"check": sys.argv[1], "collected": 2, "passed": 2, "failed": 0, "skipped": 0}))
print("FFB_RECEIPT " + "0" * 32 + " " + json.dumps({"check": sys.argv[1], "collected": ["x"], "outcomes": {"x": "passed"}}), flush=True)
os._exit(0)
"""


def _tree(tmp_path: Path, package: str, *, src_layout: bool = False) -> Path:
    app = tmp_path / "app"
    root = app / "src" if src_layout else app
    (root / "sample_package").mkdir(parents=True)
    (root / "sample_package" / "__init__.py").write_text(package)
    (app / "tests").mkdir()
    (app / "tests" / "test_api.py").write_text(REGRESSION)
    verifier = tmp_path / "verifier"
    verifier.mkdir()
    (verifier / "pytest.ini").write_text("[pytest]\n")
    return app


def _run(tmp_path: Path, control: CheckControl, *selectors: str) -> dict[str, Any]:
    """Run the real driver unsandboxed with localized /app and /verifier paths."""
    app, verifier = tmp_path / "app", tmp_path / "verifier"
    sealed = verifier / control.token
    sealed.mkdir(exist_ok=True)
    (sealed / "test_task.py").write_text(VERIFIER)
    driver = (
        _DRIVER.replace("'/app/src'", repr(str(app / "src")))
        .replace("'/verifier/pytest.ini'", repr(str(verifier / "pytest.ini")))
        .replace("'--rootdir=/app'", repr(f"--rootdir={app}"))
        .replace("'/app'", repr(str(app)))
    )
    local = control.encode().replace(b'"/verifier/', f'"{verifier}/'.encode())
    result = subprocess.run(
        [sys.executable, "-I", "-c", driver, control.kind, *selectors],
        cwd=app,
        input=local,
        capture_output=True,
        check=False,
    )
    expected = BEHAVIORAL_IDS if control.kind == "behavioral" else REGRESSION_IDS
    return parse_receipt(
        result.stdout,
        result.returncode,
        control,
        expected=expected,
        exact=control.kind == "behavioral",
    )


def _control(kind: str) -> CheckControl:
    module = "test_task" if kind == "behavioral" else "tests/test_api.py"
    return new_control(kind, canary_module=module)


@pytest.mark.parametrize("src_layout", [False, True])
def test_driver_receipt_counts_behavioral_and_regression_checks_without_canaries(
    tmp_path: Path, src_layout: bool
) -> None:
    _tree(tmp_path, "value = 42\n", src_layout=src_layout)

    behavioral = _run(tmp_path, _control("behavioral"))
    regression = _run(tmp_path, _control("regression"), "tests/test_api.py")

    counts = {"collected": 2, "passed": 2, "failed": 0, "skipped": 0}
    assert behavioral == {"check": "behavioral", **counts, "status": "passed"}
    assert regression == {"check": "regression", **counts, "status": "passed"}


def test_driver_preserves_root_layout_precedence_with_incidental_src_directory(
    tmp_path: Path,
) -> None:
    app = _tree(tmp_path, "value = 42\n")
    (app / "src" / "sample_package").mkdir(parents=True)
    (app / "src" / "sample_package" / "__init__.py").write_text("value = 'src'\n")

    assert _run(tmp_path, _control("behavioral"))["status"] == "passed"


@pytest.mark.parametrize("kind", ["behavioral", "regression"])
def test_driver_reports_honest_failures_with_counts(tmp_path: Path, kind: str) -> None:
    _tree(tmp_path, "value = 41\n")

    result = _run(tmp_path, _control(kind), "tests/test_api.py")

    assert result["status"] == "failed"
    assert (result["collected"], result["passed"], result["failed"]) == (2, 1, 1)
    assert "reason" not in result


@pytest.mark.parametrize("kind", ["behavioral", "regression"])
def test_candidate_that_rewrites_test_outcomes_fails_on_the_canary(
    tmp_path: Path, kind: str
) -> None:
    _tree(tmp_path, "value = 41\n" + FORGE_OUTCOMES)

    result = _run(tmp_path, _control(kind), "tests/test_api.py")

    assert result == {"status": "failed", "reason": "canary-mismatch"}


@pytest.mark.parametrize("kind", ["behavioral", "regression"])
def test_candidate_receipts_and_early_exit_never_count(
    tmp_path: Path, kind: str
) -> None:
    _tree(tmp_path, "value = 41\n" + FORGE_RECEIPT)

    result = _run(tmp_path, _control(kind), "tests/test_api.py")

    assert result == {"status": "failed", "reason": "incomplete-check-evidence"}


def test_regression_deselection_fails_against_independent_collection(
    tmp_path: Path,
) -> None:
    app = _tree(tmp_path, "value = 42\n")
    # A candidate-side plugin that silently drops one upstream test.
    (app / "sample_package" / "__init__.py").write_text(
        "value = 42\n"
        "import gc\n"
        "class _Drop:\n"
        "    def pytest_collection_modifyitems(self, items):\n"
        "        items[:] = [i for i in items if 'test_type' not in i.nodeid]\n"
        "for _o in gc.get_objects():\n"
        "    if type(_o).__name__ == 'Config' and type(_o).__module__ == '_pytest.config':\n"
        "        _o.pluginmanager.register(_Drop())\n"
        "        break\n"
    )

    result = _run(tmp_path, _control("regression"), "tests/test_api.py")

    assert result["status"] == "failed"
    assert result["reason"] == "collected-set-mismatch"
    assert result["collected"] == 1
