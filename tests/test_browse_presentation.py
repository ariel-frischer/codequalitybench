from __future__ import annotations

from pathlib import Path

import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape

pytestmark = pytest.mark.maintainer_full
ROOT = Path(__file__).parents[1]
TEMPLATES = ROOT / "src/codequalitybench/pilot/browser_templates"


def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=select_autoescape(("html",)),
    )


def _render(name: str, **context: object) -> str:
    values: dict[str, object] = {
        "title": "Browse",
        "lede": "Browse retained records.",
        "header": "",
        "chrome": {"home_href": "/", "nav": [], "footer_nav": []},
        "style": "",
    }
    values.update(context)
    return _environment().get_template(name).render(**values)


def test_task_list_uses_compact_semantic_rows_with_readable_titles() -> None:
    rendered = _render(
        "browser_tasks.html",
        title="Task library",
        lede="Browse tasks.",
        current_tasks=[
            {
                "task_href": "/tasks/task-123",
                "title": "A readable repository task",
                "task_id": "task-123",
                "report_ids": ["run-1", "run-2"],
            }
        ],
    )

    assert '<a href="/tasks/task-123">A readable repository task</a>' in rendered


def test_benchmark_list_uses_compact_rows_and_preserves_report_task_links() -> None:
    rendered = _render(
        "browser_ledger.html",
        title="Benchmarks",
        lede="Browse reports.",
        report_sections=[
            {
                "id": "repository-benchmarks",
                "title": "Repository benchmarks",
                "items": [
                    {
                        "report_href": "/reports/run-1/report.html",
                        "title": "Luna low / Task One",
                        "model": "gpt-5.6-luna",
                        "effort": "low",
                        "task_href": "/tasks/task-1",
                    }
                ],
            }
        ],
        repository_groups=[
            {
                "task_id": "task-1",
                "versions": [
                    {
                        "report_id": "run-1",
                        "report_href": "/reports/run-1/report.html",
                        "title": "Luna low / Task One",
                        "model": "gpt-5.6-luna",
                        "effort": "low",
                        "task_href": "/tasks/task-1",
                        "lifecycle_label": "Initial stage only",
                        "stage_rows": [],
                    }
                ],
            }
        ],
        microbenchmark_rows=[],
        microbenchmark_chart="",
    )

    assert 'href="/reports/run-1/report.html"' in rendered
    assert 'href="/tasks/task-1"' in rendered
    assert "gpt-5.6-luna" in rendered
    assert "Entirely AI-generated, with no human review." in rendered
