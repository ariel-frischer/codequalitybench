"""Presentation of the featured study: graphics derived from the study's own values.

Nothing here carries a number of its own. Score bars come from table cells that
are plain integers from 0 to 100 in a table whose note says the scale is
``0 to 100``; pass/fail strips come from ``pass``/``fail`` words in cells;
the hero readings and per-model figures come from the highlight and figure value
strings. A value that does not fit a pattern is shown as the plain text it is.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from markupsafe import Markup, escape

_SEPARATOR = " · "
_SCALE_NOTE = "0 to 100"
_SCALE_CAPTION = "out of 100"
_MAX_SCORE = 100
_MAX_DOTS = 12

_SHIFT = re.compile(r"(\d{1,3}) → (\d{1,3})(?: \((.+)\))?")
_DOTS = re.compile(r"(\d+) of (\d+)(?: (.+))?")
_COUNT = re.compile(r"(.+?) (\d+) of (\d+)")
_BAR = re.compile(r"(.+?) (\d{1,3})")
_LABELLED = re.compile(r"(.+?) ([+−-]?\$?\d+(?:[.,]\d+)*)")
_METHOD = re.compile(r"(.+?) (\d{1,3})(?!\d|\.\d)(.*)", re.DOTALL)
_STAGE_TOKEN = re.compile(r"\b(pass(?:ed)?|fail(?:ed)?)\b(?: ×(\d+))?|\bnot reached\b")
_NUMBER = re.compile(r"-?\d+(?:[.,]\d+)*")
_FIGURE_NUMBER = re.compile(r"\$?\d+(?:[.,]\d+)*")
_TOTAL_ROW = re.compile(r"(?:mean|total|average)\b", re.IGNORECASE)
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
_RUNS = re.compile(r"(\d{1,3}(?:\.\d+)?) \((\d{1,3}(?:, \d{1,3})+)\)")
_MEAN = re.compile(r"\d{1,3}(?:\.\d+)?")
_DIFF = re.compile(r"([+−-]\d+(?:\.\d+)?)(?: \((\d+(?:\.\d+)?)\))?")
_CLEAR_AT = 2  # a difference is marked once it exceeds this many standard errors


def arm_class(name: str) -> str:
    """Colour class for an instruction arm, chosen from its name."""

    lowered = name.lower()
    if "plan" in lowered:
        return "a-plan"
    if "rule" in lowered or "principle" in lowered:
        return "a-rules"
    return "a-plain"


def _score(text: str) -> int | None:
    if text.isascii() and text.isdigit() and int(text) <= _MAX_SCORE:
        return int(text)
    return None


def _change(text: str) -> float | None:
    """A signed change (``+9``, ``−3``) or an exact zero, else nothing."""

    if not re.fullmatch(r"[+−-]\d+(?:\.\d+)?|0", text):
        return None
    return float(text.replace("−", "-"))


def parse_figure(
    value: str, context: str, strips: Sequence[str] | None = None
) -> dict[str, Any]:
    """Read a highlight or figure value as a shift, dots, rows or plain text.

    Rows are one line per ``·``-separated item: a count (``Plain 1 of 3``), a
    0 to 100 score with its bar, or any other labelled number once there are
    two or more to compare (``Plain $5.10 · Rules $4.68``). Signed numbers
    (``Boltons −3 · TinyDB +10``) are changes: each gets a bar from a centre
    line, scaled to the largest change in the figure.

    ``context`` is the label or caption; a 0 to 100 reading needs it to say so.
    """

    scaled = _SCALE_CAPTION in context
    shift = _SHIFT.fullmatch(value)
    if shift and scaled:
        before, after = int(shift[1]), int(shift[2])
        if max(before, after) <= _MAX_SCORE:
            return {"kind": "shift", "a": before, "b": after, "cap": shift[3]}
    dots = _DOTS.fullmatch(value)
    if dots and int(dots[2]) <= _MAX_DOTS and int(dots[1]) <= int(dots[2]):
        return {
            "kind": "dots",
            "on": int(dots[1]),
            "total": int(dots[2]),
            "text": value,
        }
    parts = value.split(_SEPARATOR)
    counts = [_COUNT.fullmatch(part) for part in parts]
    if all(counts):
        rows = []
        for index, match in enumerate(counts):
            assert match is not None
            rows.append(
                {
                    "label": match[1],
                    "count": f"{match[2]} of {match[3]}",
                    "strip": list(strips[index]) if strips else None,
                    "bar": None,
                    "arm": arm_class(match[1]),
                }
            )
        return {"kind": "rows", "rows": rows}
    bars = [_BAR.fullmatch(part) for part in parts]
    if scaled and all(bars):
        rows = []
        for match in bars:
            assert match is not None
            score = _score(match[2])
            if score is None:
                break
            rows.append(
                {
                    "label": match[1],
                    "count": None,
                    "strip": None,
                    "bar": score,
                    "arm": arm_class(match[1]),
                }
            )
        else:
            return {"kind": "rows", "rows": rows}
    labelled = [_LABELLED.fullmatch(part) for part in parts]
    if len(parts) > 1 and all(labelled):
        rows = [
            {
                "label": match[1],
                "count": match[2],
                "strip": None,
                "bar": None,
                "arm": arm_class(match[1]),
            }
            for match in labelled
            if match is not None
        ]
        changes = [_change(match[2]) for match in labelled if match is not None]
        largest = max((abs(change) for change in changes if change), default=0)
        if largest and None not in changes:
            for row, change in zip(rows, changes, strict=True):
                assert change is not None
                row["delta"] = {
                    "size": round(abs(change) / largest * 100),
                    "sign": "pos" if change > 0 else "neg" if change < 0 else "nil",
                }
        return {"kind": "rows", "rows": rows}
    return {"kind": "text", "text": value}


def glance_items(
    highlights: Sequence[Mapping[str, Any]], *, lead: bool = True
) -> list[dict[str, Any]]:
    """Hero readings: short readings sit above row readings.

    The first reading leads at full width unless a scoreboard leads instead
    (``lead=False``).
    """

    items = [
        {
            "label": item["label"],
            "figure": parse_figure(item["value"], item["label"], item.get("strips")),
            "wide": False,
        }
        for item in highlights
    ]
    first, rest = (items[:1], items[1:]) if lead else ([], items)
    for item in first:
        item["lead"] = True
    rest.sort(key=lambda item: item["figure"]["kind"] == "rows")
    if len(rest) % 2:
        rest[-1]["wide"] = True
    return first + rest


def found_view(study: Mapping[str, Any]) -> dict[str, Any]:
    """The headline sentence, the notes under it and any per-model cards."""

    headline, *rest = _SENTENCE_END.split(study["answer"], maxsplit=1)
    cards = []
    for model in study.get("models", []):
        rows = []
        for row in model["rows"]:
            rows.append(
                {
                    "heading": row["heading"],
                    "verdict": row["verdict"],
                    "figures": [
                        {
                            "caption": figure["caption"],
                            "direction": figure["direction"],
                            "figure": parse_figure(
                                figure["value"],
                                figure["caption"],
                                figure.get("strips"),
                            ),
                        }
                        for figure in row["figures"]
                    ],
                }
            )
        cards.append({**model, "rows": rows})
    return {
        "headline": headline,
        "notes": [text for text in (*rest, study["lead"]) if text],
        "cards": cards,
    }


def _strip_html(cells: Sequence[str]) -> Markup:
    return Markup("").join(Markup('<i class="{}"></i>').format(cell) for cell in cells)


def _stage_tokens(text: str) -> list[re.Match[str]]:
    return list(_STAGE_TOKEN.finditer(text))


def _strip_for(tokens: Sequence[re.Match[str]]) -> list[str]:
    cells: list[str] = []
    for token in tokens:
        if token[1] is None:
            cells.append("n")
        else:
            cells.extend(token[1][0] * min(int(token[2] or 1), _MAX_DOTS))
    return cells[:_MAX_DOTS]


def _stage_text(text: str, tokens: Sequence[re.Match[str]]) -> Markup:
    out: list[Markup | str] = []
    cursor = 0
    for token in tokens:
        out.append(escape(text[cursor : token.start()]))
        if token[1] is None:
            out.append(escape(token[0]))
        else:
            tone = "ok" if token[1].startswith("pass") else "bad"
            out.append(Markup('<span class="{}">{}</span>').format(tone, token[1]))
            out.append(escape(token[0][len(token[1]) :]))
        cursor = token.end()
    out.append(escape(text[cursor:]))
    return Markup("").join(out)


def _bar(value: int, arm: str, *, top: bool) -> Markup:
    return Markup(
        '<span class="sc {}{}"><span class="m">{}</span>'
        '<span class="sb" style="--v:{}" aria-hidden="true"></span></span>'
    ).format(arm, " top" if top else "", value, value)


def _shift_bar(before: int, after: int) -> Markup:
    return Markup(
        '<span class="sc"><span class="m">{} → {}</span>'
        '<span class="sb shift" style="--a:{};--b:{}" aria-hidden="true"></span></span>'
    ).format(before, after, before, after)


def _methods(text: str) -> Markup | None:
    parts = text.split(_SEPARATOR)
    matches = [_METHOD.fullmatch(part) for part in parts]
    if len(parts) < 2 or not all(matches):
        return None
    items = []
    for match in matches:
        assert match is not None
        name, number, rest = match[1], int(match[2]), match[3]
        score = _score(match[2])
        if score is None:
            return None
        parenthetical = re.fullmatch(r" \((\$\d+(?:[.,]\d+)*)\)", rest)
        if parenthetical:
            reading = Markup('<span class="m">{} ({})</span>').format(
                number, parenthetical[1]
            )
            tail: Markup | str = ""
        else:
            reading = Markup('<span class="m">{}</span>').format(number)
            tail = _wrap_numbers(rest)
        items.append(
            Markup(
                '<li class="{}"><span class="mt">{} {}{}</span>'
                '<span class="sb" style="--v:{}" aria-hidden="true"></span></li>'
            ).format(arm_class(name), name, reading, tail, score)
        )
    return Markup('<ul class="methods">{}</ul>').format(Markup("").join(items))


def _wrap_numbers(text: str) -> Markup:
    out: list[Markup | str] = []
    cursor = 0
    for match in _FIGURE_NUMBER.finditer(text):
        out.append(escape(text[cursor : match.start()]))
        out.append(Markup('<span class="m">{}</span>').format(match[0]))
        cursor = match.end()
    out.append(escape(text[cursor:]))
    return Markup("").join(out)


def _plain_cell(text: str) -> tuple[str, Markup]:
    lowered = text.lower()
    if lowered.startswith("correct"):
        return "cell-ok", escape(text)
    if lowered.startswith("wrong"):
        return "cell-bad", escape(text)
    if text and text[0] in "$0123456789" and not _NUMBER.fullmatch(text):
        return "m", escape(text)
    return "", escape(text)


def _runs_cell(mean: str, runs: Sequence[str], arm: str, *, bar: bool) -> Markup:
    """An average with its single runs underneath, and its bar on a 0 to 100 scale."""

    graphic = (
        Markup('<span class="sb" style="--v:{}" aria-hidden="true"></span>').format(
            mean
        )
        if bar
        else Markup("")
    )
    below = (
        Markup('<span class="rc-runs">{}</span>').format(_SEPARATOR.join(runs))
        if runs
        else Markup("")
    )
    return Markup(
        '<span class="rc {}"><span class="sc"><span class="m">{}</span>{}</span>{}</span>'
    ).format(arm, mean, graphic, below)


def _diff_cell(match: re.Match[str]) -> Markup:
    """A signed difference, marked only when it clears its standard error."""

    change, error = float(match[1].replace("−", "-")), match[2]
    tone = ""
    if error is not None and abs(change) > _CLEAR_AT * float(error):
        tone = " pos" if change > 0 else " neg"
    spread = (
        Markup('<span class="dc-se">±{}</span>').format(error)
        if error is not None
        else Markup("")
    )
    return Markup('<span class="dc{}"><span class="m">{}</span>{}</span>').format(
        tone, match[1].replace("-", "−"), spread
    )


def section_view(section: Mapping[str, Any]) -> dict[str, Any]:
    """One evidence table with bars and strips derived from its cells."""

    columns = section["columns"]
    rows = section["rows"]
    scaled = _SCALE_NOTE in (section["note"] or "")
    token_lists = [[_stage_tokens(cell) for cell in row[1:]] for row in rows]
    stripped = (
        bool(rows)
        and len(columns) > 1
        and all(tokens for row in token_lists for tokens in row)
    )
    graphic = False
    top_marked = False
    table_class = ""
    live = not stripped
    run_columns = {
        index
        for row in rows
        for index, cell in enumerate(row[1:], start=1)
        if live and _RUNS.fullmatch(cell)
    }
    has_diffs = False
    view_rows = []
    summary: list[dict[str, Any]] = []
    summary_label = ""
    for row_index, row in enumerate(rows):
        total = _TOTAL_ROW.match(row[0]) is not None
        scores = [_score(cell) if scaled and not stripped else None for cell in row[1:]]
        winners = [value for value in scores if value is not None]
        best = max(winners) if len(winners) > 1 else None
        cells = [{"tag": "th", "cls": "", "html": escape(row[0])}]
        for index, cell in enumerate(row[1:], start=1):
            score = scores[index - 1]
            shift = _SHIFT.fullmatch(cell) if scaled and not stripped else None
            methods = _methods(cell) if scaled and not stripped else None
            runs = _RUNS.fullmatch(cell) if index in run_columns else None
            mean = _MEAN.fullmatch(cell) if index in run_columns else None
            diff = _DIFF.fullmatch(cell) if live else None
            if runs or mean:
                graphic = graphic or scaled
                cells.append(
                    {
                        "tag": "td",
                        "cls": "",
                        "html": _runs_cell(
                            runs[1] if runs else cell,
                            runs[2].split(", ") if runs else (),
                            arm_class(columns[index]),
                            bar=scaled,
                        ),
                    }
                )
            elif diff:
                has_diffs = True
                cells.append({"tag": "td", "cls": "", "html": _diff_cell(diff)})
            elif stripped:
                tokens = token_lists[row_index][index - 1]
                html = Markup(
                    '<span class="strip" aria-hidden="true">{}</span>{}'
                ).format(_strip_html(_strip_for(tokens)), _stage_text(cell, tokens))
                graphic = True
                cells.append({"tag": "td", "cls": "", "html": html})
            elif score is not None:
                top = best is not None and score == best
                top_marked = top_marked or top
                graphic = True
                cells.append(
                    {
                        "tag": "td",
                        "cls": "",
                        "html": _bar(score, arm_class(columns[index]), top=top),
                    }
                )
            elif shift and max(int(shift[1]), int(shift[2])) <= _MAX_SCORE:
                graphic = True
                cells.append(
                    {
                        "tag": "td",
                        "cls": "",
                        "html": _shift_bar(int(shift[1]), int(shift[2])),
                    }
                )
            elif methods is not None:
                graphic = True
                table_class = "table-tinydb"
                cells.append({"tag": "td", "cls": "", "html": methods})
            else:
                cls, html = _plain_cell(cell)
                cells.append({"tag": "td", "cls": cls, "html": html})
        if total and len(winners) > 1 and len(winners) == len(scores):
            summary_label = row[0]
            summary = [
                {"label": column, "value": value, "arm": arm_class(column)}
                for column, value in zip(columns[1:], winners)
            ]
        view_rows.append({"total": total, "cells": cells})
    key = "strips" if stripped else None
    if key is None and graphic:
        key = "bars-top" if top_marked else "bars"
    return {
        "id": section["id"],
        "heading": section["heading"],
        "note": section["note"],
        "columns": columns,
        "rows": view_rows,
        "table_class": table_class,
        "key": key,
        "summary": summary,
        "runs": bool(run_columns),
        "diffs": has_diffs,
        "summary_label": summary_label,
    }
