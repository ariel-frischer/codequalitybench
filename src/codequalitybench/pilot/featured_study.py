"""Featured study: a private, hand-curated result summary that leads the homepage.

A study is a small JSON document of titled tables kept next to the browser
registry (``study.json``). It reports a comparison that was not produced by the
benchmark pipeline, so it never enters the leaderboard: when the file exists the
homepage shows it instead, and the leaderboard stays reachable at ``/archive``.
A missing file means no study. An unreadable or malformed file is an error, never
a partial page.

Optional, additive fields carry what the plain text cannot: per-item pass/fail
``strips`` on a highlight or figure; ``models``, up to two per-model finding
cards; a ``version`` label; a ``name``, the short word or two the study is
referred to by; ``changes``, what this study did differently from
the one before it, listed on the Studies page; ``detail``, a link to a longer
write-up kept as Markdown in ``studies/`` beside the registry; and ``earlier``,
older studies, each on its own page. A study without them renders as plain
text and tables. ``scoreboard`` replaces the lead highlight with a small table
of scores per setup, each row with a caption and optional detail lines.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

STUDY_FILENAME = "study.json"
STUDY_PAGES_DIRNAME = "studies"
SCHEMA_VERSION = "private-featured-study-v1"

_TEXT_FIELDS = ("title", "date", "lead", "answer", "caveat")
_STUDY_FIELDS = {
    *_TEXT_FIELDS,
    "version",
    "name",
    "direction",
    "icon",
    "detail",
    "runs",
    "changes",
    "highlights",
    "scoreboard",
    "arms",
    "models",
    "sections",
    "limits",
}
_ROOT_FIELDS = {"schema_version", "earlier", *_STUDY_FIELDS}
_MAX_EARLIER = 4
_SECTION_FIELDS = {"id", "heading", "note", "columns", "rows"}
_VERDICT_DIRECTIONS = ("up", "down", "eq")
_STRIP_CELLS = frozenset("pfn")
_MAX_STRIP_CELLS = 12
_ARM_ICONS = ("plain", "rules", "plan")
# Lucide icon names; study_macros.html holds the drawing for each.
STUDY_ICONS = ("shapes", "list-checks", "drafting-compass", "layers", "ruler")
_MAX_ARMS = 4
_MAX_ARM_POINTS = 6
_MAX_CHANGES = 8
_MAX_MODELS = 2
_MAX_MODEL_ROWS = 2
_MAX_ROW_FIGURES = 3
_MAX_SCORE_COLUMNS = 4
_MAX_SCORE_ROWS = 4
_MAX_SCORE_DETAILS = 5


class StudyError(ValueError):
    """The study file exists but cannot be shown."""


def _text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise StudyError(f"{where} must be a nonblank string")
    return value.strip()


def _items(value: object, where: str) -> list[Any]:
    if not isinstance(value, list) or not value:
        raise StudyError(f"{where} must be a nonempty list")
    return value


def _fields(value: object, allowed: set[str], where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise StudyError(f"{where} must be an object")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise StudyError(f"{where} has unknown fields: {', '.join(unknown)}")
    return value


def _cell(value: object, where: str) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise StudyError(f"{where} must be text or a number")
    return str(value)


def _strips(value: object, expected: int, where: str) -> list[str]:
    """Pass/fail strips: one string per figure item, one letter per stage."""

    if not isinstance(value, list) or len(value) != expected:
        raise StudyError(f"{where} must be a list with {expected} strips")
    strips = []
    for index, strip in enumerate(value):
        if (
            not isinstance(strip, str)
            or not 0 < len(strip) <= _MAX_STRIP_CELLS
            or not set(strip) <= _STRIP_CELLS
        ):
            raise StudyError(
                f"{where}[{index}] must be 1 to {_MAX_STRIP_CELLS} of p (pass), "
                "f (fail) or n (not reached)"
            )
        strips.append(strip)
    return strips


def item_count(value: str) -> int:
    """Number of items in a figure value: parts separated by a middle dot."""

    return len(value.split(" · "))


def _direction(value: object, where: str) -> str:
    if value not in _VERDICT_DIRECTIONS:
        raise StudyError(f"{where} must be one of {', '.join(_VERDICT_DIRECTIONS)}")
    return str(value)


def _figure(value: object, where: str) -> dict[str, Any]:
    figure = _fields(value, {"caption", "value", "strips", "direction"}, where)
    text = _text(figure.get("value"), f"{where}.value")
    direction = figure.get("direction")
    parsed: dict[str, Any] = {
        "caption": _text(figure.get("caption"), f"{where}.caption"),
        "value": text,
        "direction": _direction(direction, f"{where}.direction")
        if direction is not None
        else None,
    }
    if figure.get("strips") is not None:
        parsed["strips"] = _strips(
            figure["strips"], item_count(text), f"{where}.strips"
        )
    return parsed


def _model_row(value: object, where: str) -> dict[str, Any]:
    row = _fields(value, {"heading", "verdict", "figures"}, where)
    verdict = _fields(row.get("verdict"), {"direction", "text"}, f"{where}.verdict")
    direction = _direction(verdict.get("direction"), f"{where}.verdict.direction")
    figures = _items(row.get("figures"), f"{where}.figures")
    if len(figures) > _MAX_ROW_FIGURES:
        raise StudyError(f"{where}.figures has more than {_MAX_ROW_FIGURES} figures")
    return {
        "heading": _text(row.get("heading"), f"{where}.heading"),
        "verdict": {
            "direction": direction,
            "text": _text(verdict.get("text"), f"{where}.verdict.text"),
        },
        "figures": [
            _figure(item, f"{where}.figures[{index}]")
            for index, item in enumerate(figures)
        ],
    }


def _model(value: object, where: str) -> dict[str, Any]:
    model = _fields(value, {"role", "name", "rows", "note"}, where)
    rows = _items(model.get("rows"), f"{where}.rows")
    if len(rows) > _MAX_MODEL_ROWS:
        raise StudyError(f"{where}.rows has more than {_MAX_MODEL_ROWS} rows")
    note = model.get("note")
    return {
        "role": _text(model.get("role"), f"{where}.role"),
        "name": _text(model.get("name"), f"{where}.name"),
        "rows": [
            _model_row(row, f"{where}.rows[{index}]") for index, row in enumerate(rows)
        ],
        "note": _text(note, f"{where}.note") if note is not None else None,
    }


def _section(value: object, where: str) -> dict[str, Any]:
    section = _fields(value, _SECTION_FIELDS, where)
    section_id = _text(section.get("id"), f"{where}.id")
    if not section_id.replace("-", "").isalnum() or not section_id.isascii():
        raise StudyError(f"{where}.id must use ASCII letters, digits and hyphens")
    columns = [
        _text(column, f"{where}.columns[{index}]")
        for index, column in enumerate(
            _items(section.get("columns"), f"{where}.columns")
        )
    ]
    rows = []
    for index, row in enumerate(_items(section.get("rows"), f"{where}.rows")):
        if not isinstance(row, list) or len(row) != len(columns):
            raise StudyError(f"{where}.rows[{index}] must have {len(columns)} cells")
        rows.append([_cell(cell, f"{where}.rows[{index}]") for cell in row])
    note = section.get("note")
    return {
        "id": section_id,
        "heading": _text(section.get("heading"), f"{where}.heading"),
        "note": _text(note, f"{where}.note") if note is not None else None,
        "columns": columns,
        "rows": rows,
    }


def is_page_slug(value: object) -> bool:
    """Whether ``value`` can name a write-up: ASCII letters, digits and hyphens."""

    return (
        isinstance(value, str)
        and value.isascii()
        and value.replace("-", "").isalnum()
        and not value.startswith("-")
    )


def _detail(value: object, where: str) -> dict[str, str]:
    detail = _fields(value, {"label", "page"}, where)
    if not is_page_slug(detail.get("page")):
        raise StudyError(f"{where}.page must use ASCII letters, digits and hyphens")
    return {
        "label": _text(detail.get("label"), f"{where}.label"),
        "page": detail["page"],
    }


def _runs(value: object, where: str) -> dict[str, str]:
    """A link to the study's run pages: the files in ``study-runs/<slug>/``."""
    runs = _fields(value, {"label", "slug"}, where)
    if not is_page_slug(runs.get("slug")):
        raise StudyError(f"{where}.slug must use ASCII letters, digits and hyphens")
    return {"label": _text(runs.get("label"), f"{where}.label"), "slug": runs["slug"]}


def _limit(value: object, where: str) -> dict[str, Any]:
    """One limit: plain text, or ``text`` with a ``more`` link to a write-up."""
    if isinstance(value, str):
        return {"text": _text(value, where), "more": None}
    limit = _fields(value, {"text", "more"}, where)
    more = limit.get("more")
    return {
        "text": _text(limit.get("text"), f"{where}.text"),
        "more": _detail(more, f"{where}.more") if more is not None else None,
    }


def study_pages(study: Mapping[str, Any]) -> set[str]:
    """Every write-up a validated study links: its detail and its limits' ``more``."""
    links = [study["detail"], *(limit["more"] for limit in study["limits"])]
    return {link["page"] for link in links if link is not None}


def _arm(value: object, where: str) -> dict[str, Any]:
    arm = _fields(value, {"icon", "name", "what", "why", "points"}, where)
    if arm.get("icon") not in _ARM_ICONS:
        raise StudyError(f"{where}.icon must be one of {', '.join(_ARM_ICONS)}")
    points = arm.get("points")
    if points is not None:
        points = _items(points, f"{where}.points")
        if len(points) > _MAX_ARM_POINTS:
            raise StudyError(f"{where}.points has more than {_MAX_ARM_POINTS} points")
    return {
        "icon": arm["icon"],
        **{
            field: _text(arm.get(field), f"{where}.{field}")
            for field in ("name", "what", "why")
        },
        "points": [
            _text(point, f"{where}.points[{index}]")
            for index, point in enumerate(points or [])
        ],
    }


def _scoreboard(value: object, where: str) -> dict[str, Any]:
    """Scores per setup: one row each, with a caption and optional detail lines."""
    board = _fields(value, {"label", "columns", "note", "rows"}, where)
    columns = _items(board.get("columns"), f"{where}.columns")
    if len(columns) > _MAX_SCORE_COLUMNS:
        raise StudyError(f"{where}.columns has more than {_MAX_SCORE_COLUMNS} columns")
    rows = _items(board.get("rows"), f"{where}.rows")
    if len(rows) > _MAX_SCORE_ROWS:
        raise StudyError(f"{where}.rows has more than {_MAX_SCORE_ROWS} rows")
    parsed_rows = []
    for index, item in enumerate(rows):
        at = f"{where}.rows[{index}]"
        row = _fields(item, {"name", "caption", "scores", "detail"}, at)
        scores = row.get("scores")
        if not isinstance(scores, list) or len(scores) != len(columns):
            raise StudyError(f"{at}.scores must have {len(columns)} values")
        detail = row.get("detail")
        if detail is not None:
            detail = _items(detail, f"{at}.detail")
            if len(detail) > _MAX_SCORE_DETAILS:
                raise StudyError(
                    f"{at}.detail has more than {_MAX_SCORE_DETAILS} lines"
                )
        parsed_rows.append(
            {
                "name": _text(row.get("name"), f"{at}.name"),
                "caption": _text(row.get("caption"), f"{at}.caption"),
                "scores": [_cell(score, f"{at}.scores") for score in scores],
                "detail": [
                    _text(line, f"{at}.detail[{line_index}]")
                    for line_index, line in enumerate(detail or [])
                ],
            }
        )
    note = board.get("note")
    return {
        "label": _text(board.get("label"), f"{where}.label"),
        "columns": [
            _text(column, f"{where}.columns[{index}]")
            for index, column in enumerate(columns)
        ],
        "note": _text(note, f"{where}.note") if note is not None else None,
        "rows": parsed_rows,
    }


def _study(root: Mapping[str, Any], name: str) -> dict[str, Any]:
    study: dict[str, Any] = {
        field: _text(root.get(field), f"{name}.{field}") for field in _TEXT_FIELDS
    }
    version, detail, short = root.get("version"), root.get("detail"), root.get("name")
    direction = root.get("direction")
    study["direction"] = (
        _direction(direction, f"{name}.direction") if direction is not None else None
    )
    study["version"] = (
        _text(version, f"{name}.version") if version is not None else None
    )
    study["name"] = _text(short, f"{name}.name") if short is not None else None
    icon = root.get("icon")
    if icon is not None and icon not in STUDY_ICONS:
        raise StudyError(f"{name}.icon must be one of {', '.join(STUDY_ICONS)}")
    study["icon"] = icon
    arms = root.get("arms")
    if arms is None:
        study["arms"] = []
    else:
        arms = _items(arms, f"{name}.arms")
        if len(arms) > _MAX_ARMS:
            raise StudyError(f"{name}.arms has more than {_MAX_ARMS} arms")
        study["arms"] = [
            _arm(item, f"{name}.arms[{index}]") for index, item in enumerate(arms)
        ]
    study["detail"] = _detail(detail, f"{name}.detail") if detail is not None else None
    runs = root.get("runs")
    study["runs"] = _runs(runs, f"{name}.runs") if runs is not None else None
    changes = root.get("changes")
    if changes is not None:
        changes = _items(changes, f"{name}.changes")
        if len(changes) > _MAX_CHANGES:
            raise StudyError(f"{name}.changes has more than {_MAX_CHANGES} entries")
    study["changes"] = [
        _text(item, f"{name}.changes[{index}]")
        for index, item in enumerate(changes or [])
    ]
    highlights = []
    for index, item in enumerate(_items(root.get("highlights"), f"{name}.highlights")):
        where = f"{name}.highlights[{index}]"
        highlight = _fields(item, {"label", "value", "strips"}, where)
        parsed: dict[str, Any] = {
            "label": _text(highlight.get("label"), f"{where}.label"),
            "value": _text(highlight.get("value"), f"{where}.value"),
        }
        if highlight.get("strips") is not None:
            parsed["strips"] = _strips(
                highlight["strips"], item_count(parsed["value"]), f"{where}.strips"
            )
        highlights.append(parsed)
    study["highlights"] = highlights
    scoreboard = root.get("scoreboard")
    study["scoreboard"] = (
        _scoreboard(scoreboard, f"{name}.scoreboard")
        if scoreboard is not None
        else None
    )
    models = root.get("models")
    if models is None:
        study["models"] = []
    else:
        models = _items(models, f"{name}.models")
        if len(models) > _MAX_MODELS:
            raise StudyError(f"{name}.models has more than {_MAX_MODELS} models")
        study["models"] = [
            _model(item, f"{name}.models[{index}]") for index, item in enumerate(models)
        ]
    study["sections"] = [
        _section(item, f"{name}.sections[{index}]")
        for index, item in enumerate(_items(root.get("sections"), f"{name}.sections"))
    ]
    study["limits"] = [
        _limit(item, f"{name}.limits[{index}]")
        for index, item in enumerate(_items(root.get("limits"), f"{name}.limits"))
    ]
    return study


def parse_study(document: object) -> dict[str, Any]:
    """Validate a study document and return the fields the homepage renders."""

    root = _fields(document, _ROOT_FIELDS, "study")
    if root.get("schema_version") != SCHEMA_VERSION:
        raise StudyError(f"study.schema_version must be {SCHEMA_VERSION!r}")
    study = _study(root, "study")
    earlier = root.get("earlier")
    if earlier is None:
        study["earlier"] = []
    else:
        earlier = _items(earlier, "study.earlier")
        if len(earlier) > _MAX_EARLIER:
            raise StudyError(f"study.earlier has more than {_MAX_EARLIER} studies")
        study["earlier"] = [
            _study(
                _fields(item, _STUDY_FIELDS, f"study.earlier[{index}]"),
                f"study.earlier[{index}]",
            )
            for index, item in enumerate(earlier)
        ]
    # Section ids become HTML ids, so they are unique across the whole page.
    ids = [
        section["id"]
        for part in (study, *study["earlier"])
        for section in part["sections"]
    ]
    if len(set(ids)) != len(ids):
        raise StudyError("study.sections ids must be unique")
    return study


def load_study(path: Path) -> dict[str, Any] | None:
    """Return the study at ``path``, or ``None`` when no study file exists."""

    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise StudyError(f"study file is unreadable: {error}") from error
    try:
        document = json.loads(raw)
    except ValueError as error:
        raise StudyError(f"study file is not valid JSON: {error}") from error
    return parse_study(document)
