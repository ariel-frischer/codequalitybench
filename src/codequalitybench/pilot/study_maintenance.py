"""Descriptive Python maintenance signals, independent of correctness and J100."""

import ast
from collections import Counter
from collections.abc import Mapping
from difflib import SequenceMatcher
from pathlib import PurePosixPath

Files = Mapping[str, bytes]
Lines = dict[str, list[str]]


def _production(files: Files, root: str) -> Lines:
    result = {}
    for name, data in files.items():
        path = PurePosixPath(name)
        if (
            path.is_relative_to(root)
            and path.suffix == ".py"
            and not {"test", "tests"}.intersection(path.parts)
            and not path.name.startswith("test_")
            and not path.name.endswith("_test.py")
        ):
            result[name] = data.decode().splitlines()
    return result


def _align(before: Lines, after: Lines) -> int:
    """Align only unambiguous exact moves. Edited moves count as delete + add."""
    removed = before.keys() - after.keys()
    added = after.keys() - before.keys()
    moves = 0
    for path in sorted(removed):
        matches = [k for k in added if after[k] == before[path]]
        if len(matches) == 1 and sum(before[k] == before[path] for k in removed) == 1:
            after[path] = after.pop(matches[0])
            added.remove(matches[0])
            moves += 1
    return moves


def _structure(tree: Lines) -> tuple[int, Counter[tuple[str, ...]]]:
    branches = 0
    windows: Counter[tuple[str, ...]] = Counter()
    kinds = (
        ast.If,
        ast.IfExp,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.ExceptHandler,
        ast.comprehension,
    )
    for lines in tree.values():
        branches += sum(
            isinstance(node, kinds) for node in ast.walk(ast.parse("\n".join(lines)))
        )
        code = [
            s.strip() for s in lines if s.strip() and not s.lstrip().startswith("#")
        ]
        windows.update(tuple(code[i : i + 6]) for i in range(len(code) - 5))
    return branches, Counter({key: n - 1 for key, n in windows.items() if n > 1})


def _edits(a: list[str], b: list[str]):
    for tag, i, j, k, end in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag != "equal":
            yield i, j, k, end


def transition(
    upstream: Files, previous: Files, current: Files | None, root: str
) -> dict[str, int] | None:
    """Measure one submitted change; unavailable source never becomes zero work."""
    if current is None:
        return None
    old, base, after = (
        _production(files, root) for files in (upstream, previous, current)
    )
    _align(base, old)
    moves = _align(base, after)
    files = churn = rework = 0
    for path in base.keys() | after.keys():
        if base.get(path) == after.get(path):
            continue
        files += 1
        lines = base.get(path, [])
        introduced = {
            n
            for _, _, k, end in _edits(old.get(path, []), lines)
            for n in range(k, end)
        }
        for i, j, k, end in _edits(lines, after.get(path, [])):
            churn += j - i + end - k
            rework += sum(n in introduced for n in range(i, j))
    x, dx = _structure(base)
    y, dy = _structure(after)
    return {
        "renames": moves,
        "files": files,
        "churn": churn,
        "rework": rework,
        "branch_delta": y - x,
        "duplicate_windows": sum((dy - dx).values()),
    }
