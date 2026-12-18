"""Public task briefs for the frozen studies, independent of leaderboard eligibility."""

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from markupsafe import Markup, escape

from codequalitybench import repository_task_drafts as drafts
from codequalitybench.pilot.report_catalog import _read_visible_prompt

_OLD = {
    "TinyDB": drafts.TINYDB_LIFECYCLE_V7_TASK_ID,
    "WebSockets": drafts.WEBSOCKETS_LIFECYCLE_V4_TASK_ID,
    "Boltons": drafts.BOLTONS_LIFECYCLE_V4_TASK_ID,
}
TASKS = {
    "v0.1": _OLD,
    "v0.3": _OLD,
    "v0.4": {
        "TinyDB": drafts.TINYDB_LIFECYCLE_V8_TASK_ID,
        "WebSockets": drafts.WEBSOCKETS_LIFECYCLE_V5_TASK_ID,
        "Boltons": drafts.BOLTONS_LIFECYCLE_V5_TASK_ID,
    },
    "v0.5": {
        "TinyDB": drafts.TINYDB_PAGES_TASK_ID,
        "Click": drafts.CLICK_ALIASES_TASK_ID,
        "Rich": drafts.RICH_FORMATTING_TASK_ID,
    },
    "v0.6": {
        name: drafts.STUDY06_TASKS[name.lower()]
        for name in ("TinyDB", "Click", "Rich", "WebSockets", "h11")
    },
    "v0.7": {
        name: drafts.STUDY06_TASKS[name.lower()].rsplit("-v", 1)[0] + "-v3"
        for name in ("TinyDB", "Click", "Rich", "WebSockets", "h11")
    },
}

_BRIEFS = {
    "TinyDB": (
        "Report pages",
        "Filter, sort and select fields for one page of orders.",
        "Combine regional tables in one report with multiple sort keys.",
        "Export a consistent snapshot even if the tables change during iteration.",
    ),
    "Click": (
        "Command aliases",
        "Let a shortcut invoke a command under its registered name.",
        "Support visible shortcuts and warn when an old alias is used.",
        "Resolve and complete nested command paths without running callbacks.",
    ),
    "Rich": (
        "Conditional table formatting",
        "Highlight incident rows using rules evaluated when the table is rendered.",
        "Style individual cells while respecting the order of competing rules.",
        "Expose computed body styles without laying out or rendering the table.",
    ),
    "WebSockets": (
        "Header overlays",
        "Override default headers while preserving repeated fields and the originals.",
        "Combine several sources in order, then remove selected names.",
        "Apply overrides to one request or response without changing later handshakes.",
    ),
    "h11": (
        "HTTP trailer validation",
        "Add opt-in checks for trailer declarations and fields in both directions.",
        "Restrict trailers to a caller-supplied set of allowed names.",
        "Change the policy between requests on a persistent connection.",
    ),
}


def brief(name: str, task_id: str) -> dict[str, Any]:
    title, *steps = _BRIEFS[name]
    steps = steps[: len(drafts.lifecycle_stages(task_id))]
    return {
        "task_id": task_id,
        "title": f"{name}: {title}",
        "summary": steps[0],
        "stages": [{"sequence": i, "title": step} for i, step in enumerate(steps, 1)],
    }


PROMPT_FILE = "study-prompts-v05-v06.json"
PROMPT_SHA = "b5e7a1ccb23cc7f0dade3e60dbdbbe75b9599bd7871694235b49f9eefb10a8ea"


def detail(task_id: str, registry_dir: Path) -> dict[str, Any] | None:
    for version in ("v0.5", "v0.6", "v0.7"):
        for name, key in TASKS[version].items():
            if key != task_id:
                continue
            item = brief(name, key)
            folder = drafts.AUTHORING_ONLY_LIFECYCLES[key]["draft_id"]
            root = (
                Path(__file__).resolve().parents[3]
                / "benchmarks/repository-task-drafts"
                / folder
            )
            upstream = json.loads((root / "draft.json").read_text())["upstream"]
            item.update(
                repository=upstream["repository"],
                upstream_commit=upstream["commit"],
                language="Python",
                study_version=version,
                summary=f"{version} tested {len(item['stages'])} changes. The first started from the pinned repository. Each later change built on the previous submission.",
            )
            # Only the reviewed, completed runs' Plain instructions. Never
            # traverse sealed draft folders or accept arbitrary registry text.
            path = registry_dir / PROMPT_FILE
            if (
                version != "v0.7"
                and path.is_file()
                and not path.is_symlink()
                and path.stat().st_size <= 80000
            ):
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() == PROMPT_SHA:
                    for stage, text in zip(
                        item["stages"], json.loads(data)[key], strict=True
                    ):
                        stage["prompt"] = text
                    item["full_prompts"] = True
            if not item.get("full_prompts"):
                item["stages"][0]["prompt"] = _read_visible_prompt(
                    root / "visible/TASK.md"
                )
            return item
    return None


def link_tasks(text: str, version: str) -> Markup:
    """Link plain study text only; never interpret an input string as HTML."""
    tasks = TASKS.get(version, {})
    if not tasks:
        return escape(text)
    parts = re.split(
        r"\b(" + "|".join(map(re.escape, tasks)) + r"|websockets|boltons)\b", str(text)
    )
    result = []
    for part in parts:
        key = {"websockets": "WebSockets", "boltons": "Boltons"}.get(part.lower(), part)
        if key in tasks:
            result.append(Markup('<a href="/tasks/{}">{}</a>').format(tasks[key], part))
        else:
            result.append(escape(part))
    return Markup("").join(result)
