"""Infrastructure-only stage redo for bounded public stages."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from codequalitybench.pilot.stage_redo import (
    INFRA_FAILURE_FILE,
    INFRA_OUTCOME,
    attempt_record,
    detect_infra_failure,
    run_stage_attempts,
)

pytestmark = pytest.mark.maintainer_full

_OWNER = "b" * 32


def _run_id(index: int) -> str:
    return f"bounded-cli-v1/task/{str(index) * 32}"


def _infra_file(run_dir: Path, reason: str, owner: str = _OWNER) -> None:
    (run_dir / "broker-private").mkdir(parents=True, exist_ok=True)
    (run_dir / INFRA_FAILURE_FILE).write_text(
        json.dumps({"container_owner": owner, "reason": reason, "source": "test"})
    )


@pytest.mark.parametrize(
    ("result", "reason"),
    [
        ({"execution_outcome": "error", "terminal_reason": "AgentError"}, None),
        ({"execution_outcome": "error", "broker_returncode": 1}, "broker-died"),
        ({"execution_outcome": "completed", "broker_returncode": 1}, None),
        ({"execution_outcome": "limits_exceeded", "broker_returncode": 1}, None),
    ],
)
def test_only_explicit_evidence_on_an_execution_error_is_infrastructure(
    tmp_path: Path, result: dict[str, Any], reason: str | None
) -> None:
    assert (
        detect_infra_failure(result, tmp_path, owner=_OWNER, suspend_gap_seconds=0)
        == reason
    )


def test_controller_file_must_be_owner_bound_and_a_known_reason(tmp_path: Path) -> None:
    error = {"execution_outcome": "error", "terminal_reason": "AgentError"}
    _infra_file(tmp_path, "sandbox-timeout", owner="c" * 32)
    assert (
        detect_infra_failure(error, tmp_path, owner=_OWNER, suspend_gap_seconds=0)
        is None
    )
    (tmp_path / INFRA_FAILURE_FILE).unlink()
    _infra_file(tmp_path, "model-overloaded")
    assert (
        detect_infra_failure(error, tmp_path, owner=_OWNER, suspend_gap_seconds=0)
        is None
    )
    (tmp_path / INFRA_FAILURE_FILE).unlink()
    _infra_file(tmp_path, "sandbox-timeout")
    assert (
        detect_infra_failure(error, tmp_path, owner=_OWNER, suspend_gap_seconds=0)
        == "sandbox-timeout"
    )
    # Limits stop a run even when the sandbox also died: never redone.
    over = {"execution_outcome": "limits_exceeded", "terminal_reason": "LimitsExceeded"}
    assert (
        detect_infra_failure(over, tmp_path, owner=_OWNER, suspend_gap_seconds=0)
        is None
    )


def test_host_suspend_gap_over_sixty_seconds_is_infrastructure(tmp_path: Path) -> None:
    error = {"execution_outcome": "error"}
    assert (
        detect_infra_failure(error, tmp_path, owner=_OWNER, suspend_gap_seconds=60)
        is None
    )
    assert (
        detect_infra_failure(error, tmp_path, owner=_OWNER, suspend_gap_seconds=61)
        == "host-suspended"
    )


class _Execute:
    def __init__(self, results: list[dict[str, Any]]) -> None:
        self.results = results
        self.calls: list[tuple[Path, dict[str, Any] | None]] = []

    def __call__(self, source: bytes, output: Path, **kwargs: Any) -> dict[str, Any]:
        assert source == b"pristine"
        self.calls.append((output, kwargs.get("stage_redo")))
        return {"run_id": _run_id(len(self.calls)), **self.results[len(self.calls) - 1]}


def test_infra_failure_is_redone_once_from_the_same_source(tmp_path: Path) -> None:
    execute = _Execute(
        [
            {"execution_outcome": "error", "infra_failure": "sandbox-timeout"},
            {"execution_outcome": "completed"},
        ]
    )
    attempts = run_stage_attempts(
        execute, (tmp_path / "a", tmp_path / "b"), b"pristine"
    )
    assert [path for path, _ in attempts] == [tmp_path / "a", tmp_path / "b"]
    assert execute.calls[1][1] == {
        "attempt": 2,
        "redo_of": _run_id(1),
        "reason": "sandbox-timeout",
    }
    first = attempt_record(1, "a", attempts[0][1], {})
    assert (first["outcome"], first["infra_reason"]) == (
        INFRA_OUTCOME,
        "sandbox-timeout",
    )
    assert attempt_record(2, "b", attempts[1][1], {})["outcome"] == "completed"


@pytest.mark.parametrize(
    "result",
    [
        {"execution_outcome": "completed"},
        {"execution_outcome": "limits_exceeded", "terminal_reason": "LimitsExceeded"},
        # A stale infra field never admits a redo of a budget stop.
        {"execution_outcome": "limits_exceeded", "infra_failure": "broker-died"},
        {"execution_outcome": "error", "terminal_reason": "AgentError"},
    ],
)
def test_correctness_limits_and_model_errors_are_never_redone(
    tmp_path: Path, result: dict[str, Any]
) -> None:
    execute = _Execute([result])
    attempts = run_stage_attempts(
        execute, (tmp_path / "a", tmp_path / "b"), b"pristine"
    )
    assert len(attempts) == 1 and len(execute.calls) == 1


def test_second_infra_failure_is_final_without_a_third_attempt(tmp_path: Path) -> None:
    execute = _Execute(
        [
            {"execution_outcome": "error", "infra_failure": "sandbox-timeout"},
            {"execution_outcome": "error", "infra_failure": "broker-died"},
        ]
    )
    attempts = run_stage_attempts(
        execute, (tmp_path / "a", tmp_path / "b"), b"pristine"
    )
    assert len(execute.calls) == 2
    assert attempt_record(2, "b", attempts[1][1], {})["outcome"] == INFRA_OUTCOME


def test_modal_sandbox_timeout_mid_exec_triggers_exactly_one_redo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    modal = pytest.importorskip("modal")
    fixtures = pytest.importorskip("test_static_modal")

    fake = fixtures._FakeModal()
    for name in ("Image", "App", "Sandbox"):
        monkeypatch.setattr(fixtures.harbor_modal, name, getattr(fake, name))
        monkeypatch.setattr(modal, name, getattr(fake, name))

    def timed_out(*args: Any, **kwargs: Any) -> None:
        raise modal.exception.SandboxTimeoutError("sandbox timed out")

    redo_markers: list[Any] = []

    def execute(output: Path, *, stage_redo: Any = None) -> dict[str, Any]:
        redo_markers.append(stage_redo)
        environment = fixtures._environment(output)
        asyncio.run(environment.start(force_build=False))
        if stage_redo is None:
            fake.sandboxes[-1].exec = fixtures._Aio(timed_out)
        try:
            asyncio.run(environment.exec("true"))
            outcome = "completed"
        except modal.exception.SandboxTimeoutError:
            outcome = "error"
        finally:
            asyncio.run(environment.stop(delete=True))
        result = {"run_id": _run_id(len(redo_markers)), "execution_outcome": outcome}
        infra = detect_infra_failure(
            result, output / "evidence", owner=fixtures._OWNER, suspend_gap_seconds=0
        )
        if infra is not None:
            result["infra_failure"] = infra
        return result

    attempts = run_stage_attempts(execute, (tmp_path / "one", tmp_path / "two"))

    assert redo_markers == [
        None,
        {"attempt": 2, "redo_of": _run_id(1), "reason": "sandbox-timeout"},
    ]
    assert [result["execution_outcome"] for _, result in attempts] == [
        "error",
        "completed",
    ]
    assert json.loads((tmp_path / "one/evidence" / INFRA_FAILURE_FILE).read_text()) == {
        "container_owner": fixtures._OWNER,
        "reason": "sandbox-timeout",
        "source": "modal-sandbox",
    }
    assert not (tmp_path / "two/evidence" / INFRA_FAILURE_FILE).exists()
    # Each attempt ran in its own fresh sandbox, and both were terminated.
    assert len(fake.sandboxes) == 2 and all(box.terminated for box in fake.sandboxes)
