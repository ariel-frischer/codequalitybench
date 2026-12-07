from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from codequalitybench.pilot.report_export import ExportError, build_public_export
from codequalitybench.pilot.report_projection import (
    ProjectionError,
    project_reviewed_bundle,
)

pytestmark = pytest.mark.maintainer_full

SENTINELS = (
    "OPERATOR_SECRET_SENTINEL",
    "FUTURE_PROMPT_SENTINEL",
    "REFERENCE_SOLUTION_SENTINEL",
    "PROVIDER_LOG_SENTINEL",
    "RAW_JUDGE_CITATION_SENTINEL",
    "RAW_EVIDENCE_SENTINEL",
    "CREDENTIAL_VALUE_SENTINEL",
    "PRIVATE_PATH_SENTINEL",
    "TASK_STAGE_ID_SENTINEL",
    "TASK_CHECK_NAME_SENTINEL",
    "STARTER_CODE_SENTINEL",
    "PLAN_SCOPE_SENTINEL",
    "PROVIDER_RECORD_SENTINEL",
)

REPORT_FIELDS: dict[str, list[str]] = {
    "manifest.json": [
        "agent",
        "effort",
        "model",
        "report_id",
        "task_id",
        "title",
    ],
    "outcome.json": [
        "lifecycle_complete",
        "stages[].elapsed_seconds",
        "stages[].outcome",
        "stages[].sequence",
        "stages[].stage_id",
        "status",
    ],
    "cleanup.json": ["status"],
    "grade.json": [
        "stages[].grade_status",
        "stages[].stage_id",
        "stages[].verification.failures",
        "stages[].verification.status",
        "stages[].verification.tests_run",
        "status",
    ],
}
TASK_FIELDS = [
    "task.language",
    "task.repository",
    "task.summary",
    "task.task_id",
    "task.title",
    "task.upstream_commit",
    "task.visible_prompt",
]


def _write_json(path: Path, value: object) -> str:
    raw = (
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        + b"\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _records() -> dict[str, dict[str, Any]]:
    return {
        "manifest.json": {
            "agent": "fixture-agent",
            "credential_value": SENTINELS[6],
            "effort": "offline",
            "judge": {
                "citations": [{"excerpt": SENTINELS[4]}],
            },
            "model": "illustrative-model",
            "operator_secret": SENTINELS[0],
            "provider": {"name": SENTINELS[12]},
            "private_path": SENTINELS[7],
            "scope": {"name": SENTINELS[11]},
            "report_id": "run-1",
            "source_links": [
                {
                    "evidence": {"content": SENTINELS[5]},
                    "href": "private/source.py",
                }
            ],
            "task_id": "task-1",
            "title": "Safe retained report",
        },
        "outcome.json": {
            "future_prompt": SENTINELS[1],
            "lifecycle_complete": False,
            "provider_log": SENTINELS[3],
            "stages": [
                {
                    "elapsed_seconds": 1.25,
                    "outcome": "failed",
                    "reference_solution": SENTINELS[2],
                    "sequence": 1,
                    "stage_id": "initial",
                }
            ],
            "status": "failed",
        },
        "cleanup.json": {
            "operator_receipt": SENTINELS[0],
            "status": "owned-cleanup-complete",
        },
        "grade.json": {
            "judge": {"citations": [{"excerpt": SENTINELS[4]}]},
            "stages": [
                {
                    "grade_status": "failed",
                    "private_prompt": SENTINELS[1],
                    "reference_solution": SENTINELS[2],
                    "stage_id": "initial",
                    "verification": {
                        "failures": 1,
                        "provider_log": SENTINELS[3],
                        "status": "failed",
                        "tests_run": 2,
                    },
                }
            ],
            "status": "failed",
        },
    }


def _task() -> dict[str, Any]:
    return {
        "private_metadata": SENTINELS[7],
        "task": {
            "checks": [{"name": SENTINELS[9], "status": "visible check"}],
            "language": "python",
            "prompt": SENTINELS[1],
            "provider": {"name": SENTINELS[12]},
            "provenance": {"path": SENTINELS[7]},
            "repository": "example/project",
            "scope": {"name": SENTINELS[11]},
            "source_files": [{"content": SENTINELS[5], "path": "solution.py"}],
            "stages": [
                {
                    "checks": [SENTINELS[2], "visible check"],
                    "stage_id": SENTINELS[8],
                }
            ],
            "starter_code": SENTINELS[10],
            "summary": "Safe task summary.",
            "task_id": "task-1",
            "title": "Safe retained task",
            "upstream_commit": "a" * 40,
            "visible_prompt": "Visible task prompt.",
        },
    }


def _review(
    source: Path, *, fields: dict[str, list[str]] | None = None
) -> dict[str, Any]:
    records = _records()
    report_dir = source / "reports" / "run-1"
    specs: dict[str, Any] = {}
    for name, value in records.items():
        digest = _write_json(report_dir / name, value)
        specs[name] = {
            "fields": (fields or REPORT_FIELDS)[name],
            "sha256": digest,
        }
    task_digest = _write_json(source / "tasks" / "task-1.json", _task())
    (report_dir / "raw-private-evidence.json").write_text(
        SENTINELS[5], encoding="utf-8"
    )
    return {
        "project": "factoryflowbench",
        "release": "release-001",
        "report": {
            "files": specs,
            "report_id": "run-1",
            "source_dir": "reports/run-1",
            "task_id": "task-1",
        },
        "renderer_revision": "renderer-fixture-001",
        "review_id": "projection-review-001",
        "reviewed": True,
        "schema_version": "reviewed-bundle-projection-v1",
        "task": {
            "fields": TASK_FIELDS,
            "sha256": task_digest,
            "source_file": "tasks/task-1.json",
            "task_id": "task-1",
        },
    }


def _tree_bytes(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _reverse_nested_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _reverse_nested_keys(value[key]) for key in reversed(tuple(value))}
    if isinstance(value, list):
        return [_reverse_nested_keys(item) for item in value]
    return value


def test_projection_redacts_private_fields_and_builds_through_strict_export(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    review = _review(source)
    before = _tree_bytes(source)

    receipt = project_reviewed_bundle(
        review, source_root=source, output_root=tmp_path / "reviewed"
    )

    assert set(receipt.files) == {
        "reports/run-1/cleanup.json",
        "reports/run-1/grade.json",
        "reports/run-1/manifest.json",
        "reports/run-1/outcome.json",
        "tasks/task-1.json",
    }
    assert receipt.manifest["schema_version"] == "public-report-export-v1"
    assert receipt.manifest["review_id"] == review["review_id"]
    assert _tree_bytes(source) == before
    assert not (
        receipt.bundle_root / "reports" / "run-1" / "raw-private-evidence.json"
    ).exists()

    projected_json = json.dumps(receipt.manifest, ensure_ascii=False, sort_keys=True)
    assert all(sentinel not in projected_json for sentinel in SENTINELS)
    for content in _tree_bytes(receipt.bundle_root).values():
        text = content.decode("utf-8")
        assert all(sentinel not in text for sentinel in SENTINELS)

    export = build_public_export(
        receipt.manifest,
        source_root=receipt.bundle_root,
        output_root=tmp_path / "public",
    )
    assert export.urls["run-1"].endswith("reports/run-1/report.html")
    assert export.task_urls["task-1"].endswith("tasks/task-1/index.html")
    report_html = (export.release_root / "reports" / "run-1" / "report.html").read_text(
        encoding="utf-8"
    )
    assert all(sentinel not in report_html for sentinel in SENTINELS)
    assert "Failed" in report_html
    assert "Not observed" in report_html
    assert "initial" in report_html
    task_html = (export.release_root / "tasks" / "task-1" / "index.html").read_text(
        encoding="utf-8"
    )
    assert all(sentinel not in task_html for sentinel in SENTINELS)
    assert "Visible task prompt." in task_html
    assert 'href="https://github.com/example/project"' in task_html
    for content in _tree_bytes(export.release_root).values():
        assert all(sentinel not in content.decode("utf-8") for sentinel in SENTINELS)


def test_projection_is_deterministic_across_source_object_ordering(
    tmp_path: Path,
) -> None:
    first_source = tmp_path / "first-source"
    first_review = _review(first_source)
    first = project_reviewed_bundle(
        first_review, source_root=first_source, output_root=tmp_path / "first-output"
    )

    second_source = tmp_path / "second-source"
    second_review = _review(second_source)
    for path in sorted((second_source / "reports" / "run-1").glob("*.json")):
        if path.name == "raw-private-evidence.json":
            continue
        value = json.loads(path.read_text(encoding="utf-8"))
        path.write_bytes(
            json.dumps(
                _reverse_nested_keys(value), ensure_ascii=False, indent=2
            ).encode("utf-8")
            + b"\n"
        )
    task_path = second_source / "tasks" / "task-1.json"
    task_value = json.loads(task_path.read_text(encoding="utf-8"))
    task_path.write_bytes(
        json.dumps(
            _reverse_nested_keys(task_value), ensure_ascii=False, indent=2
        ).encode("utf-8")
        + b"\n"
    )
    first_source_tree = _tree_bytes(first_source)
    second_source_tree = _tree_bytes(second_source)
    assert first_source_tree != second_source_tree
    assert any(
        first_source_tree[path] != second_source_tree[path]
        for path in first_source_tree
    )
    for path, spec in [
        *[
            (
                second_source / "reports" / "run-1" / name,
                second_review["report"]["files"][name],
            )
            for name in REPORT_FIELDS
        ],
        (task_path, second_review["task"]),
    ]:
        spec["sha256"] = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    second = project_reviewed_bundle(
        second_review, source_root=second_source, output_root=tmp_path / "second-output"
    )

    assert _tree_bytes(first.bundle_root) == _tree_bytes(second.bundle_root)
    assert first.manifest == second.manifest
    assert first.digests == second.digests

    first_export = build_public_export(
        first.manifest,
        source_root=first.bundle_root,
        output_root=tmp_path / "first-public",
    )
    second_export = build_public_export(
        second.manifest,
        source_root=second.bundle_root,
        output_root=tmp_path / "second-public",
    )
    assert _tree_bytes(first_export.release_root) == _tree_bytes(
        second_export.release_root
    )


def test_projection_rejects_identity_or_digest_errors_before_writes(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    review = _review(source)
    for mutation in ("reviewed", "report_id", "task_id", "digest"):
        candidate = deepcopy(review)
        output = tmp_path / f"output-{mutation}"
        if mutation == "reviewed":
            candidate["reviewed"] = False
        elif mutation == "report_id":
            candidate["report"]["report_id"] = "wrong-report"
        elif mutation == "task_id":
            candidate["task"]["task_id"] = "wrong-task"
        else:
            candidate["report"]["files"]["manifest.json"]["sha256"] = (
                "sha256:" + "0" * 64
            )
        with pytest.raises(ProjectionError):
            project_reviewed_bundle(candidate, source_root=source, output_root=output)
        assert not output.exists()


def test_projection_rejects_forbidden_opaque_and_conflicting_paths(
    tmp_path: Path,
) -> None:
    cases = [
        ("outcome.json", ["judge"]),
        ("outcome.json", ["stages"]),
        ("grade.json", ["stages[].verification"]),
        ("outcome.json", ["stages[].stage_id", "stages[]"]),
        ("outcome.json", ["stages[].stage_id", "stages[].stage_id"]),
        ("outcome.json", ["private_prompt"]),
    ]
    for index, (name, fields) in enumerate(cases):
        source = tmp_path / f"source-{index}"
        review = _review(source)
        review["report"]["files"][name]["fields"] = fields
        with pytest.raises(ProjectionError, match="allowlist|field"):
            project_reviewed_bundle(
                review, source_root=source, output_root=tmp_path / f"output-{index}"
            )
        assert not (tmp_path / f"output-{index}").exists()


@pytest.mark.parametrize(
    ("kind", "field"),
    [
        ("task", "task.stages[].stage_id"),
        ("task", "task.stages[].checks[]"),
        ("task", "task.checks[].name"),
        ("task", "task.prompt"),
        ("task", "task.starter_code"),
        ("report", "scope.name"),
        ("report", "provider.name"),
    ],
)
def test_projection_rejects_contextual_private_field_selection(
    tmp_path: Path, kind: str, field: str
) -> None:
    source = tmp_path / "source"
    review = _review(source)
    if kind == "task":
        review["task"]["fields"] = [field]
    else:
        review["report"]["files"]["manifest.json"]["fields"] = [field]

    with pytest.raises(ProjectionError, match="allowlist|field|private") as error:
        project_reviewed_bundle(
            review, source_root=source, output_root=tmp_path / "output"
        )
    assert all(sentinel not in str(error.value) for sentinel in SENTINELS)
    assert not (tmp_path / "output").exists()


def test_projection_rejects_source_output_overlap_and_symlink_paths(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    review = _review(source)

    with pytest.raises(ProjectionError, match="overlap"):
        project_reviewed_bundle(review, source_root=source, output_root=source)
    assert _tree_bytes(source)

    with pytest.raises(ProjectionError, match="overlap"):
        project_reviewed_bundle(review, source_root=source, output_root=source.parent)

    alias = tmp_path / "source-alias"
    alias.symlink_to(source, target_is_directory=True)
    with pytest.raises(ProjectionError, match="symlink"):
        project_reviewed_bundle(
            review, source_root=source, output_root=alias / "reviewed"
        )
    assert not (alias / "reviewed").exists()

    outside = tmp_path / "outside"
    outside.mkdir()
    output_alias = tmp_path / "output-alias"
    output_alias.symlink_to(outside, target_is_directory=True)
    with pytest.raises(ProjectionError, match="symlink"):
        project_reviewed_bundle(
            review, source_root=source, output_root=output_alias / "reviewed"
        )
    assert not (outside / "reviewed").exists()


def test_projection_rejects_existing_nonempty_output_without_overwrite(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    review = _review(source)
    output = tmp_path / "output"
    output.mkdir()
    sentinel = output / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")

    with pytest.raises(ProjectionError, match="empty|overwrite"):
        project_reviewed_bundle(review, source_root=source, output_root=output)
    assert sentinel.read_text(encoding="utf-8") == "keep"


def test_projection_failure_errors_do_not_include_private_values(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    review = _review(source)
    review["report"]["files"]["manifest.json"]["fields"] = ["operator_secret"]

    with pytest.raises(ProjectionError) as error:
        project_reviewed_bundle(
            review, source_root=source, output_root=tmp_path / "output"
        )
    message = str(error.value)
    assert all(sentinel not in message for sentinel in SENTINELS)


def test_strict_exporter_still_rejects_unprojected_private_extra_file(
    tmp_path: Path,
) -> None:
    source = tmp_path / "source"
    review = _review(source)
    with pytest.raises(ExportError, match="allowlist"):
        build_public_export(
            {
                "schema_version": "public-report-export-v1",
                "project": "factoryflowbench",
                "release": "release-001",
                "reviewed": True,
                "review_id": "review",
                "renderer_revision": "renderer",
                "reports": [
                    {
                        "report_id": "run-1",
                        "task_id": "task-1",
                        "source_dir": "reports/run-1",
                        "files": {
                            name: {
                                "fields": list(REPORT_FIELDS[name]),
                                "sha256": spec["sha256"],
                            }
                            for name, spec in review["report"]["files"].items()
                        },
                    }
                ],
                "tasks": [
                    {
                        "task_id": "task-1",
                        "source_file": "tasks/task-1.json",
                        "sha256": review["task"]["sha256"],
                        "fields": TASK_FIELDS,
                    }
                ],
            },
            source_root=source,
            output_root=tmp_path / "public",
        )
