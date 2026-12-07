from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from codequalitybench.validation.safety import (
    ExecutionRequestRejected,
    guard_public_request,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codequalitybench validate",
        description="Validate CodeQualityBench artifacts offline.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        metavar="PATH",
        help="trusted local repository, observability artifact, or report path",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def validate_repository(path: Path) -> Any:
    """Load the heavyweight offline validator only for the legacy validate route."""
    from codequalitybench.validation.validators import validate_repository as validator

    return validator(path)


def _render_text(ok: bool, diagnostics: list[dict[str, str]]) -> str:
    if ok:
        return "CodeQualityBench validation passed"
    lines = ["CodeQualityBench validation failed"]
    lines.extend(
        f"{item['code']} {item['path']}: {item['message']}" for item in diagnostics
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        guard_public_request(arguments)
    except ExecutionRequestRejected as exc:
        print(str(exc), file=sys.stderr)
        return 2

    parse_arguments = (
        arguments[1:] if arguments and arguments[0] == "validate" else arguments
    )
    parser = build_parser()
    try:
        namespace = parser.parse_args(parse_arguments)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 1

    try:
        result = validate_repository(Path(namespace.path))
    except ModuleNotFoundError:
        print(
            "codequalitybench validate: error: optional validation dependencies are "
            "not installed; run `uv sync --all-groups` and retry",
            file=sys.stderr,
        )
        return 2
    diagnostics = [
        {"code": item.code, "path": item.path, "message": item.message}
        for item in result.diagnostics
    ]
    payload = {"ok": result.ok, "diagnostics": diagnostics}
    if namespace.format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(_render_text(result.ok, diagnostics))
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
