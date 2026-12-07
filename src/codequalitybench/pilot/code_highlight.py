"""Private, deterministic syntax highlighting for retained source snippets."""

from __future__ import annotations

import html
import re
from collections.abc import Iterator
from typing import Final

from pygments.lexers import (  # type: ignore[import-untyped]
    GoLexer,
    JsonLexer,
    PythonLexer,
    TypeScriptLexer,
)
from pygments.token import Token, _TokenType  # type: ignore[import-untyped]

_LEXERS: Final = {
    "go": GoLexer,
    "golang": GoLexer,
    "json": JsonLexer,
    "py": PythonLexer,
    "python": PythonLexer,
    "python3": PythonLexer,
    "ts": TypeScriptLexer,
    "tsx": TypeScriptLexer,
    "typescript": TypeScriptLexer,
}


def _escape_code_text(value: str) -> str:
    """Escape code text while keeping CR and CRLF observable after HTML parsing."""

    return html.escape(value, quote=False).replace("\r", "&#13;")


def _token_class(token_type: _TokenType) -> str | None:
    """Return a small, stable CSS vocabulary for a Pygments token type."""

    for parent, name in (
        (Token.Comment, "comment"),
        (Token.Keyword, "keyword"),
        (Token.Operator, "operator"),
        (Token.Punctuation, "punctuation"),
        (Token.Literal.String, "string"),
        (Token.Literal.Number, "number"),
        (Token.Literal, "literal"),
        (Token.Name.Function, "function"),
        (Token.Name.Class, "class"),
        (Token.Name.Builtin, "builtin"),
        (Token.Name.Constant, "constant"),
        (Token.Name.Variable, "variable"),
        (Token.Name.Namespace, "namespace"),
        (Token.Name.Tag, "string"),
        (Token.Name, "name"),
    ):
        if token_type in parent:
            return name
    return None


def _tokens(source: str, language: str) -> Iterator[tuple[_TokenType, str]]:
    lexer_type = _LEXERS.get(language.strip().lower())
    if lexer_type is None:
        return
    lexer = lexer_type()
    for _, token_type, value in lexer.get_tokens_unprocessed(source):
        yield token_type, value


def _highlight_code(source: str, language: object) -> str:
    """Highlight supported source while preserving every source character.

    ``get_tokens_unprocessed`` is intentionally used directly.  Unlike formatted
    output helpers, it does not normalize line endings before the HTML escaping
    step. Unknown languages remain safely escaped plain text.
    """

    normalized = str(language).strip().lower()
    if normalized not in _LEXERS:
        return _escape_code_text(source)

    output: list[str] = []
    for token_type, value in _tokens(source, normalized):
        escaped = _escape_code_text(value)
        if not escaped:
            continue
        token_class = _token_class(token_type)
        if token_class is None:
            output.append(escaped)
        else:
            output.append(f'<span class="tok-{token_class}">{escaped}</span>')
    return "".join(output)


def _language_class(value: object) -> str:
    """Create a safe, normalized language class for surrounding markup."""

    language = str(value).strip().lower()
    return re.sub(r"[^a-z0-9_-]+", "-", language).strip("-")
