"""Trust-boundary coverage for compact browse collections."""

from pathlib import Path

import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape

pytestmark = pytest.mark.maintainer_full
TEMPLATES = Path(__file__).parents[1] / "src/codequalitybench/pilot/browser_templates"


@pytest.mark.parametrize("kind", ["task", "report"])
@pytest.mark.parametrize("has_record", [False, True])
def test_compact_collections_preserve_escaping_and_empty_states(
    kind: str, has_record: bool
) -> None:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=select_autoescape(("html",)),
    )
    malicious_title = '<script>alert("record")</script>'
    record = {
        "title": malicious_title,
        "task_id": "task-1",
        "task_href": "/tasks/task-1",
        "report_href": "/reports/run-1/report.html",
        "report_id": "run-1",
        "report_ids": [],
        "model": "model-one",
        "effort": "low",
        "lifecycle_label": "Lifecycle unavailable",
        "stage_rows": [],
    }
    section = {
        "id": "repository-tasks" if kind == "task" else "repository-benchmarks",
        "title": "Repository tasks" if kind == "task" else "Repository benchmarks",
        "items": [record] if has_record else [],
    }
    context = {
        "style": "",
        "header": "",
        "chrome": {"home_href": "/", "nav": [], "footer_nav": []},
        "current_tasks": [record] if has_record else [],
        "report_sections": [section],
        "repository_groups": (
            [{"task_id": "task-1", "versions": [record]}]
            if kind == "report" and has_record
            else []
        ),
        "microbenchmark_rows": [],
        "microbenchmark_chart": "",
    }
    template = "browser_tasks.html" if kind == "task" else "browser_ledger.html"
    html = env.get_template(template).render(**context)
    assert malicious_title not in html
    if has_record:
        assert "&lt;script&gt;" in html
        assert '<li class="browse-row">' in html
        assert 'href="/tasks/task-1"' in html
        if kind == "report":
            assert 'href="/reports/run-1/report.html"' in html
    else:
        assert 'class="browser-empty"' in html
        assert '<li class="browse-row">' not in html


def test_task_detail_template_has_explainer_hierarchy_and_withholds_sealed_prompt() -> (
    None
):
    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        autoescape=select_autoescape(("html",)),
    )
    html = env.get_template("browser_task.html").render(
        style="",
        header="",
        chrome={"home_href": "/", "nav": [], "footer_nav": []},
        task={
            "task_id": "task-1",
            "title": "Readable task",
            "summary_html": "<p>Summary</p>",
            "language": "python",
            "source_files": [],
            "stages": [
                {
                    "sequence": 1,
                    "title": "Sealed future change",
                    "kind": "maintenance",
                    "visibility": "sealed",
                    "summary": "Visible lifecycle summary",
                    "prompt": "SECRET SEALED PROMPT",
                    "checks": ["Check remains visible."],
                }
            ],
            "provenance": {"stars_observed_at": '<script>alert("metadata")</script>'},
        },
        task_reports=[],
    )

    assert '<script>alert("metadata")</script>' not in html
    assert "&lt;script&gt;alert" in html
    assert "SECRET SEALED PROMPT" not in html
