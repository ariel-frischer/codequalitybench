from __future__ import annotations

import json
from pathlib import Path

import pytest

from codequalitybench.pilot.harbor_core_input import materialize_harbor_core_input
from codequalitybench.quality.inputs import load_retained_input
from codequalitybench.quality.patches import parse_patch

pytestmark = pytest.mark.maintainer_full


def test_materializes_actual_harbor_layout_idempotently(tmp_path: Path) -> None:
    retained = tmp_path / "cell"
    baseline = retained / "task/environment/repository"
    job = retained / "harbor-jobs/task/task__abc"
    artifacts = job / "artifacts/logs/artifacts"
    agent = job / "agent"
    baseline.mkdir(parents=True)
    artifacts.mkdir(parents=True)
    agent.mkdir(parents=True)
    (baseline / "headermap.go").write_text("package headermap\nfunc Old() {}\n")
    (job / "result.json").write_text("{}\n")
    (artifacts / "model.patch").write_text(
        "diff -ruN /opt/pristine/headermap.go /app/headermap.go\n"
        "--- /opt/pristine/headermap.go\t0\n"
        "+++ /app/headermap.go\t1\n"
        "@@ -1,2 +1,2 @@\n"
        " package headermap\n"
        "-func Old() {}\n"
        "+func New() {}\n"
    )
    (artifacts / "final-source").write_text("package headermap\nfunc New() {}\n")
    (agent / "trajectory.json").write_text('{"events": [], "complete": true}\n')
    (agent / "controller-summary.json").write_text('{"requests": 1}\n')
    report = {
        "task_id": "simple-002-canonical-header-map",
        "cell_digest": "sha256:" + "1" * 64,
        "attempt": 1,
        "model": "gpt-5.6-luna",
        "reasoning_effort": "max",
        "correctness_gate": True,
        "safety_gate": True,
        "scoring_eligible": True,
        "usage": {"provider_requests": 1},
    }

    first, outcome_id = materialize_harbor_core_input(
        retained_root=retained, report=report
    )
    first_bytes = (first / "manifest.json").read_bytes()
    second, repeated_id = materialize_harbor_core_input(
        retained_root=retained, report=report
    )
    loaded = load_retained_input(second)

    assert repeated_id == outcome_id
    assert (second / "manifest.json").read_bytes() == first_bytes
    assert loaded.outcome.id == outcome_id
    geometry = parse_patch(loaded.source_bytes["model_patch"])
    assert geometry.additions == 1
    final = json.loads(loaded.source_bytes["final_workspace"])
    assert final["files"]["headermap.go"].endswith("func New() {}\n")
