"""Offline scaffolding and completeness checks for repository task packages.

``new_task`` turns one commit of a local Git checkout into a draft package in the
existing ``repository-task-v1`` format. The draft deliberately fails validation
until an author replaces every placeholder and records a dated star observation.
Neither command fetches anything, executes task code, or registers a package for
discovery or execution; registration remains a separate reviewed code change.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Callable, Mapping
from datetime import date
from pathlib import Path
from typing import Any

from codequalitybench.repository_tasks import (
    MAX_ARCHIVE_BYTES,
    MAX_FILES,
    MAX_TREE_BYTES,
    REPOSITORY_TASKS,
    digest,
    inspect_archive,
    validate_package,
)

PLACEHOLDER = "FFB-AUTHORING-INCOMPLETE"
_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2]
    / "schemas"
    / "repository-task-package.schema.json"
)
_TASK_ID = re.compile(r"repo-(simple|medium|hard)-[0-9]{3}-([a-z0-9-]+)\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_GITHUB_URL = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?\Z"
)
_LICENSE_NAME = re.compile(
    r"(licen[cs]e|copying)([.-][A-Za-z0-9.-]*)?\Z", re.IGNORECASE
)
_GIT_TIMEOUT_SECONDS = 120
_NEGATIVE_HINT = "add at least one negative/<name>.patch negative control"


class TaskAuthoringError(ValueError):
    """Raised before any package bytes are published."""


def _git(source: Path, *arguments: str, limit: int) -> bytes:
    """Run one local Git read with a fixed, user-config-free environment."""
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("GIT_") and key not in {"XDG_CONFIG_HOME"}
    }
    environment.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_TERMINAL_PROMPT="0",
        GIT_OPTIONAL_LOCKS="0",
    )
    command = [
        "git",
        "-c",
        "core.autocrlf=false",
        "-c",
        "tar.umask=0002",
        "-C",
        str(source),
        *arguments,
    ]
    try:
        with tempfile.TemporaryFile() as stdout:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=subprocess.PIPE,
                env=environment,
                timeout=_GIT_TIMEOUT_SECONDS,
                check=False,
            )
            if completed.returncode != 0:
                detail = completed.stderr.decode(errors="replace").strip()[:500]
                raise TaskAuthoringError(f"git {arguments[0]} failed: {detail}")
            if os.fstat(stdout.fileno()).st_size > limit:
                raise TaskAuthoringError(f"git {arguments[0]} output bound exceeded")
            stdout.seek(0)
            return stdout.read()
    except FileNotFoundError as error:
        raise TaskAuthoringError("git is required for task authoring") from error
    except subprocess.TimeoutExpired as error:
        raise TaskAuthoringError(f"git {arguments[0]} timed out") from error


def _repository_from_url(url: str) -> str:
    match = _GITHUB_URL.fullmatch(url)
    if match is None:
        raise TaskAuthoringError(
            "--repo-url must be https://github.com/<owner>/<repository>; the "
            "package format records GitHub metadata and immutable archive URLs"
        )
    return f"{match.group(1)}/{match.group(2)}"


def _license_path(files: Mapping[str, bytes], requested: str | None) -> str:
    if requested is not None:
        if requested not in files:
            raise TaskAuthoringError(
                f"license file not present at the pinned commit: {requested}"
            )
        return requested
    candidates = sorted(
        name for name in files if "/" not in name and _LICENSE_NAME.fullmatch(name)
    )
    if not candidates:
        raise TaskAuthoringError(
            "no top-level license file (LICENSE, LICENCE, COPYING) at the pinned "
            "commit; the repository is not eligible without preserved license text"
        )
    if len(candidates) > 1:
        raise TaskAuthoringError(
            "multiple license files found; choose one with --license-path: "
            + ", ".join(candidates)
        )
    return candidates[0]


def _license_kind(text: bytes) -> str:
    """Recognize the two eligible licenses; anything else stays a placeholder."""
    body = " ".join(text.decode(errors="replace").split())
    if "Permission is hereby granted, free of charge" in body:
        return "MIT"
    if (
        "Redistribution and use in source and binary forms" in body
        and "Neither the name" in body
    ):
        return "BSD-3-Clause"
    return PLACEHOLDER


def _placeholders(task_id: str, repository: str, commit: str) -> dict[str, bytes]:
    marker = PLACEHOLDER
    return {
        "TASK.md": (
            f"# {marker}: task title\n\n"
            f"{marker}: replace this file with the agent-visible behavioral\n"
            f"requirements for `{task_id}` against `{repository}` at `{commit}`,\n"
            "including explicit non-goals. It is the only authored text the\n"
            "agent receives besides the pristine upstream source.\n"
        ).encode(),
        "AUTHORING.md": (
            "# Authoring notes\n\n"
            f"{marker}: complete every item, then run `cqb task check <dir>`.\n\n"
            f"- Source: `{repository}` at commit `{commit}`, archived locally\n"
            "  with `git archive` by `cqb task new`.\n"
            "- Record the dated GitHub star observation (at least 500) in\n"
            "  `task.json` `upstream.stars` and `upstream.stars_observed_at`.\n"
            "- Confirm the preserved license text and `upstream.license`.\n"
            "- Write `TASK.md`, two distinct reference patches, the behavioral\n"
            "  verifier, and at least one `negative/<name>.patch` control.\n"
            "- List existing upstream regression targets in `regression_tests`.\n"
            "- Document design rationale, verifier coverage and limitations.\n"
            "- Refresh `file_digests` after editing any file.\n"
            "- Registration for discovery or execution is a separate reviewed\n"
            "  code change; this package does not register itself.\n"
        ).encode(),
        "reference/solution.patch": (
            f"# {marker}: unified diff of the primary reference solution\n"
        ).encode(),
        "reference/alternative.patch": (
            f"# {marker}: unified diff of a distinct alternative solution\n"
        ).encode(),
        "verifier/test_task.py": (
            f'"""{marker}: behavioral verifier for {task_id}."""\n\n'
            "raise SystemExit(\n"
            f'    "{marker}: replace with evaluator-only behavioral tests"\n'
            ")\n"
        ).encode(),
    }


def _output_target(output: Path) -> Path:
    output = output.expanduser().absolute()
    for item in (output, *output.parents):
        if item.is_symlink():
            raise TaskAuthoringError("output path must not contain symlinks")
    if output.exists():
        if not output.is_dir():
            raise TaskAuthoringError(f"output exists and is not a directory: {output}")
        if any(output.iterdir()):
            raise TaskAuthoringError(
                f"refusing to overwrite non-empty output directory: {output}"
            )
    elif not output.parent.is_dir():
        raise TaskAuthoringError(f"output parent directory missing: {output.parent}")
    return output


def new_task(
    *,
    source: Path,
    commit: str,
    task_id: str,
    difficulty: str,
    repo_url: str,
    output: Path,
    license_path: str | None = None,
) -> dict[str, Any]:
    """Write a draft package; return its manifest. Nothing is published on error."""
    match = _TASK_ID.fullmatch(task_id)
    if match is None:
        raise TaskAuthoringError(
            "--id must match repo-<simple|medium|hard>-<NNN>-<lowercase-slug>"
        )
    if match.group(1) != difficulty:
        raise TaskAuthoringError(
            f"--difficulty {difficulty} does not match task id prefix {match.group(1)}"
        )
    if not _COMMIT.fullmatch(commit):
        raise TaskAuthoringError("--commit must be a full 40-character lowercase SHA")
    repository = _repository_from_url(repo_url)
    target = _output_target(output)
    source = source.expanduser().absolute()
    if not source.is_dir():
        raise TaskAuthoringError(f"source checkout not found: {source}")
    resolved = _git(
        source, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}", limit=128
    )
    if resolved.decode().strip() != commit:
        raise TaskAuthoringError(f"commit not present in source checkout: {commit}")
    prefix = f"{repository.split('/')[-1]}-{commit}"
    tar_bytes = _git(
        source,
        "archive",
        "--format=tar",
        f"--prefix={prefix}/",
        commit,
        limit=MAX_TREE_BYTES + MAX_FILES * 1024 + 10240,
    )
    archive = gzip.compress(tar_bytes, compresslevel=9, mtime=0)
    try:
        files = inspect_archive(archive, prefix)
    except ValueError as error:
        raise TaskAuthoringError(
            f"source archive is not admissible: {error}"
        ) from error
    license_name = _license_path(files, license_path)
    assets = {
        "upstream.tar.gz": archive,
        "LICENSE.upstream": files[license_name],
        **_placeholders(task_id, repository, commit),
    }
    manifest: dict[str, Any] = {
        "schema_version": "repository-task-v1",
        "task_id": task_id,
        "name": match.group(2),
        "difficulty": difficulty,
        "difficulty_basis": "design-uncalibrated",
        "language": "python",
        "stage": "initial",
        "status": "experimental",
        "python_path": ".",
        "regression_tests": [],
        "upstream": {
            "repository": repository,
            "commit": commit,
            "stars": None,
            "stars_observed_at": None,
            "metadata_url": f"https://api.github.com/repos/{repository}",
            "archive_url": f"https://codeload.github.com/{repository}/tar.gz/{commit}",
            "archive_prefix": prefix,
            "license": _license_kind(files[license_name]),
            "license_path": license_name,
        },
        "file_digests": {name: digest(raw) for name, raw in sorted(assets.items())},
    }
    staging = Path(tempfile.mkdtemp(prefix=".ffb-task-new-", dir=target.parent))
    try:
        for name, raw in assets.items():
            path = staging / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as handle:
                handle.write(raw)
        (staging / "task.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        )
        staging.chmod(0o755)
        # Atomic publish: rename fails if the target became non-empty meanwhile.
        os.rename(staging, target)
    except OSError as error:
        shutil.rmtree(staging, ignore_errors=True)
        raise TaskAuthoringError(f"could not publish draft package: {error}") from error
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return manifest


def _issue(code: str, path: str, message: str) -> dict[str, str]:
    return {"code": code, "path": path, "message": message}


def _package_files(root: Path) -> dict[str, Path]:
    files: dict[str, Path] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if ".scratch" in relative.parts or relative.as_posix() == "task.json":
            continue
        if path.is_symlink() or path.is_file():
            files[relative.as_posix()] = path
    return files


def _archive_commit(raw: bytes) -> str | None:
    """Return the commit ``git archive`` recorded in the pax global header."""
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            archive.next()
            comment = archive.pax_headers.get("comment")
    except (tarfile.TarError, EOFError, OSError):
        return None
    return comment if isinstance(comment, str) else None


def check_task(root: Path) -> dict[str, Any]:
    """List every concrete item that keeps a package from validating."""
    root = root.expanduser().absolute()
    if not root.is_dir():
        raise TaskAuthoringError(f"package directory not found: {root}")
    manifest_path = root / "task.json"
    try:
        if manifest_path.stat().st_size > 1024 * 1024:
            raise OSError("manifest exceeds 1 MiB")
        manifest = json.loads(manifest_path.read_bytes())
    except (OSError, json.JSONDecodeError) as error:
        return {
            "ok": False,
            "task_id": None,
            "issues": [_issue("manifest", "task.json", f"unreadable: {error}")],
        }
    if not isinstance(manifest, dict):
        return {
            "ok": False,
            "task_id": None,
            "issues": [_issue("manifest", "task.json", "must be a JSON object")],
        }
    upstream = manifest.get("upstream")
    upstream = upstream if isinstance(upstream, dict) else {}
    # Specific checks below explain these fields; skip the generic schema echo.
    covered: set[tuple[str, ...]] = {
        ("upstream", "stars"),
        ("upstream", "stars_observed_at"),
    }
    if upstream.get("license") == PLACEHOLDER:
        covered.add(("upstream", "license"))
    if manifest.get("regression_tests") == []:
        covered.add(("regression_tests",))
    issues = _schema_issues(manifest, covered)
    task_id = manifest.get("task_id")
    if isinstance(task_id, str) and root.name != task_id:
        issues.append(
            _issue(
                "layout",
                ".",
                f"package directory must be named {task_id} to be registrable",
            )
        )
    stars = upstream.get("stars")
    if type(stars) is not int:
        issues.append(
            _issue("stars", "task.json", "record the observed GitHub star count")
        )
    elif stars < 500:
        issues.append(
            _issue("stars", "task.json", f"{stars} stars is below the 500 threshold")
        )
    observed = upstream.get("stars_observed_at")
    if not isinstance(observed, str) or not _dated(observed):
        issues.append(
            _issue("stars", "task.json", "record the star observation date YYYY-MM-DD")
        )
    if upstream.get("license") == PLACEHOLDER:
        issues.append(
            _issue(
                "license", "task.json", "confirm upstream.license (MIT or BSD-3-Clause)"
            )
        )
    if not manifest.get("regression_tests"):
        issues.append(
            _issue(
                "regression",
                "task.json",
                "list existing upstream regression targets in regression_tests",
            )
        )
    issues.extend(_file_issues(root, manifest, upstream))
    if not issues:
        catalog = next(
            (item for item in REPOSITORY_TASKS if item["id"] == task_id), None
        )
        try:
            validate_package(root, str(task_id), catalog)
        except (ValueError, OSError) as error:
            issues.append(_issue("manifest", "task.json", str(error)))
    return {"ok": not issues, "task_id": task_id, "issues": issues}


def _dated(value: str) -> bool:
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) is not None


def _schema_issues(
    manifest: Mapping[str, Any], covered: set[tuple[str, ...]]
) -> list[dict[str, str]]:
    from jsonschema import Draft202012Validator, FormatChecker

    if not _SCHEMA_PATH.is_file():
        raise TaskAuthoringError(
            "repository task schema unavailable: use a complete source checkout"
        )
    schema = json.loads(_SCHEMA_PATH.read_bytes())
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    return [
        _issue(
            "schema",
            "task.json",
            (".".join(str(part) for part in error.absolute_path) or "<root>")
            + f": {error.message}",
        )
        for error in sorted(
            validator.iter_errors(manifest), key=lambda item: str(item.absolute_path)
        )
        if tuple(str(part) for part in error.absolute_path) not in covered
    ]


def _file_issues(
    root: Path, manifest: Mapping[str, Any], upstream: Mapping[str, Any]
) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    recorded = manifest.get("file_digests")
    recorded = recorded if isinstance(recorded, dict) else {}
    files = _package_files(root)
    for name, path in files.items():
        if path.is_symlink():
            issues.append(_issue("inventory", name, "symlinks are not allowed"))
            continue
        if path.stat().st_size > MAX_ARCHIVE_BYTES:
            issues.append(_issue("inventory", name, "file exceeds the asset bound"))
            continue
        raw = path.read_bytes()
        actual = digest(raw)
        claimed = recorded.get(name)
        if claimed is None:
            issues.append(
                _issue("digest", name, f"not listed in file_digests (actual {actual})")
            )
        elif claimed != actual:
            issues.append(
                _issue("digest", name, f"recorded {claimed}, actual {actual}")
            )
        if name != "upstream.tar.gz" and PLACEHOLDER.encode() in raw:
            issues.append(_issue("placeholder", name, f"replace {PLACEHOLDER} content"))
        if name == "upstream.tar.gz":
            commit = _archive_commit(raw)
            if commit is not None and commit != upstream.get("commit"):
                issues.append(
                    _issue("archive", name, f"archive records commit {commit}")
                )
    for name in sorted(set(recorded) - set(files)):
        issues.append(_issue("inventory", name, "listed in file_digests but missing"))
    if not any(
        name.startswith("negative/") and name.endswith(".patch") for name in files
    ):
        issues.append(_issue("negative", "negative/", _NEGATIVE_HINT))
    return issues


def add_task_parser(
    subparsers: Any, add_format_arguments: Callable[[argparse.ArgumentParser], None]
) -> None:
    task = subparsers.add_parser(
        "task",
        help="scaffold or check a repository task package offline",
        allow_abbrev=False,
    )
    actions = task.add_subparsers(dest="task_command", required=True)
    new = actions.add_parser(
        "new",
        help="create a draft package from a local Git checkout (no network)",
        allow_abbrev=False,
    )
    new.add_argument("--source", required=True, metavar="PATH", help="local checkout")
    new.add_argument("--commit", required=True, help="full 40-character commit SHA")
    new.add_argument("--id", required=True, dest="task_id", help="new task ID")
    new.add_argument(
        "--difficulty", required=True, choices=("simple", "medium", "hard")
    )
    new.add_argument(
        "--repo-url", required=True, help="https://github.com/<owner>/<repository>"
    )
    new.add_argument(
        "--output", required=True, metavar="DIR", help="new or empty directory"
    )
    new.add_argument(
        "--license-path",
        metavar="PATH",
        help="upstream license file when auto-detection is ambiguous",
    )
    add_format_arguments(new)
    check = actions.add_parser(
        "check",
        help="list what keeps a package from validating",
        allow_abbrev=False,
    )
    check.add_argument("path", metavar="DIR", help="package directory")
    add_format_arguments(check)


def run_task_command(arguments: argparse.Namespace, output_format: str) -> int:
    """Dispatch ``cqb task``; raises ``TaskAuthoringError`` before any publish."""
    if arguments.task_command == "new":
        manifest = new_task(
            source=Path(arguments.source),
            commit=arguments.commit,
            task_id=arguments.task_id,
            difficulty=arguments.difficulty,
            repo_url=arguments.repo_url,
            output=Path(arguments.output),
            license_path=arguments.license_path,
        )
        output = str(Path(arguments.output).expanduser().absolute())
        payload = {"output": output, "draft": True, "task": manifest}
        if output_format == "json":
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(
                f"Draft package written to {output}\n"
                f"Replace every {PLACEHOLDER} marker, record the dated star "
                f"observation, then run: cqb task check {output}"
            )
        return 0
    result = check_task(Path(arguments.path))
    if output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    elif result["ok"]:
        print(f"Repository task package {result['task_id']} is complete")
    else:
        print(f"Repository task package incomplete ({len(result['issues'])} items):")
        for item in result["issues"]:
            print(f"- [{item['code']}] {item['path']}: {item['message']}")
    return 0 if result["ok"] else 1
