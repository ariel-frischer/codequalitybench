from __future__ import annotations

import html
from html.parser import HTMLParser

import pytest

from codequalitybench.pilot.code_highlight import _highlight_code

pytestmark = pytest.mark.maintainer_full


class _TextContent(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


@pytest.mark.parametrize(
    ("language", "source", "token_classes"),
    [
        (
            "python",
            'def greet(name):\n    return f"Hi {name}"  # note\n',
            {"tok-keyword", "tok-function", "tok-string", "tok-comment"},
        ),
        (
            "go",
            'package main\nfunc main() { println("ok") }\n',
            {"tok-keyword", "tok-name", "tok-builtin", "tok-string"},
        ),
        (
            "typescript",
            'const count: number = 1;\nfunction run(): string { return "ok"; }\n',
            {"tok-keyword", "tok-name", "tok-string", "tok-number"},
        ),
        (
            "json",
            '{\n  "enabled": true,\n  "count": 2\n}\n',
            {"tok-string", "tok-keyword", "tok-number"},
        ),
    ],
)
def test_supported_languages_emit_token_spans_and_exact_text(
    language: str, source: str, token_classes: set[str]
) -> None:
    markup = _highlight_code(source, language)
    text = _TextContent()
    text.feed(markup)

    assert "".join(text.parts) == source
    for token_class in token_classes:
        assert f'class="{token_class}"' in markup


def test_highlighting_escapes_code_without_changing_decoded_text() -> None:
    source = 'const html: string = "<safe>";\n'
    markup = _highlight_code(source, "typescript")
    text = _TextContent()
    text.feed(markup)

    assert "&lt;safe&gt;" in markup
    assert "".join(text.parts) == source


def test_unknown_language_is_escaped_plain_text() -> None:
    source = "<unknown>\tvalue\r\n"

    assert _highlight_code(source, "rust") == html.escape(source, quote=False).replace(
        "\r", "&#13;"
    )
    assert "<span" not in _highlight_code(source, "rust")


def test_crlf_and_trailing_newline_survive_highlighting() -> None:
    source = "def value():\r\n\treturn '<safe>'\r\n"
    markup = _highlight_code(source, "python")
    text = _TextContent()
    text.feed(markup)

    assert "&#13;" in markup
    assert "\t" in markup
    assert "".join(text.parts) == source


def test_common_language_aliases_use_the_same_lexers() -> None:
    source = "const value = 1;\n"

    assert "tok-keyword" in _highlight_code(source, "ts")
    assert "tok-keyword" in _highlight_code(source, "golang")
    assert "tok-keyword" in _highlight_code("def value():\n    pass\n", "py")
    assert "tok-string" in _highlight_code('{"value": "ok"}\n', "json")
