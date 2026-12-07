"""Offline, runner-neutral inventory of experimental repository task packages.

Importing this module never fetches source, imports task code, or starts a runner.
Upstream archives and evaluator assets remain checkout-only, outside the wheel.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
from collections.abc import Mapping
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Any

REPOSITORY_TASKS: tuple[dict[str, Any], ...] = (
    {
        "id": "repo-simple-001-boltons-queue-compaction",
        "name": "boltons-queue-compaction",
        "difficulty": "simple",
        "upstream_repository": "mahmoud/boltons",
        "upstream_commit": "961dcff3f42e73b245aef65e377fe82763b257bb",
        "upstream_archive_digest": "sha256:f76efdefb1cd681b2e995d4f435196c279306d9bd4bf78d2f09c39eb9828882b",
    },
    {
        "id": "repo-medium-001-more-itertools-bounded-peekable",
        "name": "more-itertools-bounded-peekable",
        "difficulty": "medium",
        "upstream_repository": "more-itertools/more-itertools",
        "upstream_commit": "9ed3dbb0ae527230cd156d91d0af305478558fba",
        "upstream_archive_digest": "sha256:704093de311378b3cfc157dd1a1cc3db80bf3470e72184fd9bb2f10906c88723",
    },
    {
        "id": "repo-hard-001-tinydb-transactions",
        "name": "tinydb-transactions",
        "difficulty": "hard",
        "upstream_repository": "msiemens/tinydb",
        "upstream_commit": "4aa53111d72c9cbaafcdc039211caf49f4face6f",
        "upstream_archive_digest": "sha256:2a8db4fc3ec5880e84dfbaad06cd19baa281154206476a6a32c72c1cedd5b262",
    },
    {
        "id": "repo-medium-002-websockets-byte-budget-lifecycle-v1",
        "name": "WebSockets receive-queue byte-budget lifecycle",
        "difficulty": "medium",
        "upstream_repository": "python-websockets/websockets",
        "upstream_commit": "ad8d970e7678f0c1d676f988d9e0072c7f3626a5",
        "upstream_archive_digest": "sha256:925dad31573da47660f1393481a682780f4ed4570f3e72eccc1d36ac0d06702a",
        "source_mode": "complete-derived-regular-file",
        "derived_archive_digest": "sha256:b3a84613fba5263b76a57f9e88cbeabe09cdf9b059558c0dd593ba857bac359e",
        "transform_receipt_digest": "sha256:2ca96a6735eaf4db2f5f82ed893bbabcf7583102fef7ba0aefcdf70039048fce",
        "derived_snapshot_id": "ffb:repository-snapshot:sha256:891c5b0a3e9726e536bf9d18e6eef565d1beec73ce7f0fe2c885b1dd59dc2165",
        "raw_snapshot_id": "ffb:repository-snapshot:sha256:9fae22833f149223dba1ff3f47d3af0a35166007af9b695b8b5f3d6367f046bd",
        "raw_link_count": 16,
        "unique_target_count": 6,
        "source_executed": False,
        "execution_eligible": False,
        "evaluation_eligible": False,
        "core_ready": False,
        "corpus_accepted": False,
    },
)
for _task in REPOSITORY_TASKS:
    _task.update(
        benchmark_kind="repository",
        stage="initial",
        experimental=True,
        graded=False,
        difficulty_basis="design-uncalibrated",
    )
REPOSITORY_TASK_IDS = frozenset(task["id"] for task in REPOSITORY_TASKS)
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_TREE_BYTES = 128 * 1024 * 1024
MAX_FILES = 10000
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_FIELDS = {
    "schema_version",
    "task_id",
    "name",
    "difficulty",
    "difficulty_basis",
    "language",
    "stage",
    "status",
    "python_path",
    "regression_tests",
    "upstream",
    "file_digests",
    "source_binding",
}
_BASE_FIELDS = _FIELDS - {"source_binding"}
_UPSTREAM_FIELDS = {
    "repository",
    "commit",
    "stars",
    "stars_observed_at",
    "metadata_url",
    "archive_url",
    "archive_prefix",
    "license",
    "license_path",
}
_REQUIRED_FILES = {
    "upstream.tar.gz",
    "LICENSE.upstream",
    "TASK.md",
    "AUTHORING.md",
    "reference/solution.patch",
    "reference/alternative.patch",
    "verifier/test_task.py",
}
_SOURCE_FILES = {"source-snapshot.tar.gz", "source-transform.json"}
_WEBSOCKETS_TASK_ID = "repo-medium-002-websockets-byte-budget-lifecycle-v1"
_WEBSOCKETS_RAW_ARCHIVE_DIGEST = (
    "sha256:925dad31573da47660f1393481a682780f4ed4570f3e72eccc1d36ac0d06702a"
)
_WEBSOCKETS_DERIVED_ARCHIVE_DIGEST = (
    "sha256:b3a84613fba5263b76a57f9e88cbeabe09cdf9b059558c0dd593ba857bac359e"
)
_WEBSOCKETS_RECEIPT_DIGEST = (
    "sha256:2ca96a6735eaf4db2f5f82ed893bbabcf7583102fef7ba0aefcdf70039048fce"
)
_WEBSOCKETS_DERIVED_SNAPSHOT_ID = "ffb:repository-snapshot:sha256:891c5b0a3e9726e536bf9d18e6eef565d1beec73ce7f0fe2c885b1dd59dc2165"
_WEBSOCKETS_RAW_SNAPSHOT_ID = "ffb:repository-snapshot:sha256:9fae22833f149223dba1ff3f47d3af0a35166007af9b695b8b5f3d6367f046bd"
_WEBSOCKETS_SOURCE_BINDING_FIELDS = {
    "mode",
    "execution_eligible",
    "evaluation_eligible",
    "core_ready",
    "corpus_accepted",
    "non_executable",
    "source_executed",
    "raw_disposition",
    "derived_disposition",
    "raw_snapshot_id",
    "source",
    "raw_archive",
    "derived_snapshot",
    "receipt",
    "license",
}
_WEBSOCKETS_SOURCE_FIELDS = {
    "repository",
    "commit",
    "archive_prefix",
    "license",
    "license_path",
}
_WEBSOCKETS_ARCHIVE_FIELDS = {"package_path", "bytes", "digest"}
_WEBSOCKETS_DERIVED_FIELDS = {
    "package_path",
    "bytes",
    "digest",
    "snapshot_id",
    "member_count",
    "regular_file_count",
    "regular_bytes",
}
_WEBSOCKETS_RECEIPT_FIELDS = {
    "package_path",
    "digest",
    "schema_version",
    "transform_version",
    "projection",
    "complete",
    "link_count",
    "unique_target_count",
}
_WEBSOCKETS_LICENSE_FIELDS = {
    "package_path",
    "raw_member_path",
    "derived_member_path",
    "bytes",
    "digest",
    "disposition",
}
_TAR_ZERO_BLOCK = bytes(tarfile.BLOCKSIZE)
_TAR_EOF_BLOCKS = _TAR_ZERO_BLOCK * 2


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate repository task field")
        value[key] = item
    return value


def _relative(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or "\\" in value
        or any(ord(char) < 32 for char in value)
    ):
        raise ValueError("invalid repository-relative path")
    parts = value.split("/")
    if any(part in {"", ".", "..", ".git"} for part in parts):
        raise ValueError("unsafe repository-relative path")
    return value


def _real_path(path: Path) -> None:
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ValueError("repository task paths must not contain symlinks")


def _has_canonical_tar_end(expanded: bytes, offset: int) -> bool:
    end = offset + len(_TAR_EOF_BLOCKS)
    return (
        len(expanded) >= end
        and expanded[offset:end] == _TAR_EOF_BLOCKS
        and not any(expanded[end:])
    )


def _check_tar_headers(expanded: bytes) -> None:
    """Bound physical extension headers before tarfile interprets their payloads."""
    offset = 0
    metadata_run = 0
    for index in range(MAX_FILES + 1):
        block = expanded[offset : offset + tarfile.BLOCKSIZE]
        if block == _TAR_ZERO_BLOCK:
            if not _has_canonical_tar_end(expanded, offset):
                raise ValueError("repository archive has invalid tar termination")
            return
        if not block:
            raise ValueError("repository archive is missing tar termination")
        if index >= MAX_FILES:
            raise ValueError("repository archive member bound exceeded")
        if len(block) != tarfile.BLOCKSIZE:
            raise ValueError("truncated repository archive header")
        member = tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
        if member.size < 0:
            raise ValueError("repository archive member bound exceeded")
        if member.type in {
            tarfile.XHDTYPE,
            tarfile.XGLTYPE,
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
        }:
            metadata_run += 1
            if member.size > 8192 or metadata_run > 4:
                raise ValueError("repository archive metadata bound exceeded")
        else:
            metadata_run = 0
            if not member.isfile() and not member.isdir():
                raise ValueError(
                    "repository archives allow only regular files and directories"
                )
        offset += tarfile.BLOCKSIZE + ((member.size + 511) // 512) * 512
    raise ValueError("repository archive member bound exceeded")


def inspect_archive(raw: bytes, prefix: str) -> dict[str, bytes]:
    """Read bounded regular files without extracting or trusting tar metadata."""
    _relative(prefix)
    if "/" in prefix or len(raw) > MAX_ARCHIVE_BYTES:
        raise ValueError("repository archive bounds exceeded")
    files: dict[str, bytes] = {}
    names: set[str] = set()
    total = 0
    try:
        expanded_bound = MAX_TREE_BYTES + MAX_FILES * 1024 + 10240
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as compressed:
            expanded = compressed.read(expanded_bound + 1)
        if len(expanded) > expanded_bound:
            raise ValueError("expanded repository archive bound exceeded")
        _check_tar_headers(expanded)
        with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as archive:
            for index, member in enumerate(archive):
                if index >= MAX_FILES or member.size < 0:
                    raise ValueError("repository archive member bound exceeded")
                name = member.name.rstrip("/") if member.isdir() else member.name
                _relative(name)
                if name == prefix and member.isdir():
                    continue
                if not name.startswith(prefix + "/"):
                    raise ValueError("repository archive root mismatch")
                relative = _relative(name[len(prefix) + 1 :])
                if relative in names:
                    raise ValueError("duplicate repository archive path")
                names.add(relative)
                if member.isdir():
                    continue
                if not member.isfile() or member.issparse():
                    raise ValueError(
                        "repository archives allow only regular files and directories"
                    )
                total += member.size
                if total > MAX_TREE_BYTES:
                    raise ValueError("expanded repository archive bound exceeded")
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError("missing repository archive file")
                content = stream.read(member.size + 1)
                if len(content) != member.size:
                    raise ValueError("truncated repository archive file")
                files[relative] = content
    except (tarfile.TarError, EOFError, OSError) as error:
        raise ValueError("invalid repository archive") from error
    if not files:
        raise ValueError("empty repository archive")
    for name in names:
        if any(
            str(parent) in files
            for parent in PurePosixPath(name).parents
            if str(parent) != "."
        ):
            raise ValueError("repository archive file/directory collision")
    return files


def materialize_repository(files: Mapping[str, bytes], destination: Path) -> None:
    """Write a fresh visible tree only. No reference, evaluator, or Git history."""
    _real_path(destination)
    for name in files:
        _relative(name)
    destination.mkdir(mode=0o700)
    for name, content in sorted(files.items()):
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as handle:
            handle.write(content)
        path.chmod(0o644)


def _mapping_fields(value: Any, fields: set[str], label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError(f"{label} fields mismatch")
    return value


def _nonnegative_int(value: Any, label: str) -> None:
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a nonnegative integer")


def _validate_source_binding(
    binding: Any, catalog: Mapping[str, Any], source: Mapping[str, Any]
) -> Mapping[str, Any]:
    expected_catalog = {
        "upstream_repository": "python-websockets/websockets",
        "upstream_commit": "ad8d970e7678f0c1d676f988d9e0072c7f3626a5",
        "source_mode": "complete-derived-regular-file",
        "upstream_archive_digest": _WEBSOCKETS_RAW_ARCHIVE_DIGEST,
        "derived_archive_digest": _WEBSOCKETS_DERIVED_ARCHIVE_DIGEST,
        "transform_receipt_digest": _WEBSOCKETS_RECEIPT_DIGEST,
        "derived_snapshot_id": _WEBSOCKETS_DERIVED_SNAPSHOT_ID,
        "raw_snapshot_id": _WEBSOCKETS_RAW_SNAPSHOT_ID,
        "raw_link_count": 16,
        "unique_target_count": 6,
        "source_executed": False,
        "execution_eligible": False,
        "evaluation_eligible": False,
        "core_ready": False,
        "corpus_accepted": False,
    }
    if any(catalog.get(field) != value for field, value in expected_catalog.items()):
        raise ValueError("WebSockets catalog source identity mismatch")
    binding = _mapping_fields(
        binding, _WEBSOCKETS_SOURCE_BINDING_FIELDS, "source binding"
    )
    for field in (
        "execution_eligible",
        "evaluation_eligible",
        "core_ready",
        "corpus_accepted",
        "source_executed",
    ):
        if binding[field] is not False:
            raise ValueError(f"source binding {field} must remain false")
    if binding["non_executable"] is not True:
        raise ValueError("source binding must remain non-executable")
    if binding["mode"] != "complete-derived-regular-file":
        raise ValueError("unsupported source binding mode")
    if binding["raw_disposition"] != "source-retained-not-admitted":
        raise ValueError("raw source disposition changed")
    if binding["derived_disposition"] != "complete-derived-regular-file-authoring-only":
        raise ValueError("derived source disposition changed")
    if binding["raw_snapshot_id"] != catalog["raw_snapshot_id"]:
        raise ValueError("raw snapshot identity mismatch")

    source_binding = _mapping_fields(
        binding["source"], _WEBSOCKETS_SOURCE_FIELDS, "source binding source"
    )
    expected_source = {
        "repository": "python-websockets/websockets",
        "commit": "ad8d970e7678f0c1d676f988d9e0072c7f3626a5",
        "archive_prefix": "websockets-ad8d970e7678f0c1d676f988d9e0072c7f3626a5",
        "license": "BSD-3-Clause",
        "license_path": "LICENSE",
    }
    if dict(source_binding) != expected_source:
        raise ValueError("source binding repository or license identity mismatch")

    raw_archive = _mapping_fields(
        binding["raw_archive"], _WEBSOCKETS_ARCHIVE_FIELDS, "raw archive binding"
    )
    if dict(raw_archive) != {
        "package_path": "upstream.tar.gz",
        "bytes": 529580,
        "digest": _WEBSOCKETS_RAW_ARCHIVE_DIGEST,
    }:
        raise ValueError("raw archive binding mismatch")

    derived_snapshot = _mapping_fields(
        binding["derived_snapshot"],
        _WEBSOCKETS_DERIVED_FIELDS,
        "derived snapshot binding",
    )
    if dict(derived_snapshot) != {
        "package_path": "source-snapshot.tar.gz",
        "bytes": 535659,
        "digest": _WEBSOCKETS_DERIVED_ARCHIVE_DIGEST,
        "snapshot_id": _WEBSOCKETS_DERIVED_SNAPSHOT_ID,
        "member_count": 425,
        "regular_file_count": 359,
        "regular_bytes": 2523973,
    }:
        raise ValueError("derived snapshot binding mismatch")

    receipt = _mapping_fields(
        binding["receipt"], _WEBSOCKETS_RECEIPT_FIELDS, "transform receipt binding"
    )
    if dict(receipt) != {
        "package_path": "source-transform.json",
        "digest": _WEBSOCKETS_RECEIPT_DIGEST,
        "schema_version": "source-transform-v1",
        "transform_version": "source-projection-v1",
        "projection": "complete-regular-file",
        "complete": True,
        "link_count": 16,
        "unique_target_count": 6,
    }:
        raise ValueError("transform receipt binding mismatch")

    license_binding = _mapping_fields(
        binding["license"], _WEBSOCKETS_LICENSE_FIELDS, "license binding"
    )
    if dict(license_binding) != {
        "package_path": "LICENSE.upstream",
        "raw_member_path": "LICENSE",
        "derived_member_path": "LICENSE",
        "bytes": 1514,
        "digest": "sha256:3d6a0c050d8bec52fabad502e45fb25bd02bcadbd70dea34d447b6a0ff4e6da8",
        "disposition": "BSD-3-Clause",
    }:
        raise ValueError("license binding mismatch")
    for field, value in (
        ("bytes", raw_archive["bytes"]),
        ("bytes", derived_snapshot["bytes"]),
        ("member_count", derived_snapshot["member_count"]),
        ("regular_file_count", derived_snapshot["regular_file_count"]),
        ("regular_bytes", derived_snapshot["regular_bytes"]),
        ("link_count", receipt["link_count"]),
        ("unique_target_count", receipt["unique_target_count"]),
        ("bytes", license_binding["bytes"]),
    ):
        _nonnegative_int(value, f"source binding {field}")
    return binding


def _load_derived_source(
    assets: Mapping[str, bytes],
    source: Mapping[str, Any],
    binding: Mapping[str, Any],
) -> dict[str, bytes]:
    from codequalitybench.source_projection import (
        SourceProjectionBinding,
        verify_source_projection,
    )

    projection_binding = SourceProjectionBinding(
        repository=source["repository"],
        commit=source["commit"],
        archive_prefix=source["archive_prefix"],
        license=source["license"],
        license_path=source["license_path"],
        raw_archive_digest=binding["raw_archive"]["digest"],
    )
    try:
        verified = verify_source_projection(
            assets["upstream.tar.gz"],
            assets["source-snapshot.tar.gz"],
            assets["source-transform.json"],
            projection_binding,
        )
    except (ValueError, TypeError, KeyError) as error:
        raise ValueError("source projection identity verification failed") from error

    try:
        receipt = json.loads(assets["source-transform.json"], object_pairs_hook=_unique)
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as error:
        raise ValueError("source transform receipt is not valid JSON") from error
    if not isinstance(receipt, dict):
        # Invalid package metadata is reported through the loader's ValueError API.
        raise ValueError(  # noqa: TRY004
            "source transform receipt must be an object"
        )
    links = receipt.get("links")
    if not isinstance(links, list) or len(links) != binding["receipt"]["link_count"]:
        raise ValueError("source transform link inventory mismatch")
    if (
        len({link["resolved_path"] for link in links})
        != binding["receipt"]["unique_target_count"]
    ):
        raise ValueError("source transform target inventory mismatch")

    license_content = assets["LICENSE.upstream"]
    license_binding = binding["license"]
    if (
        len(license_content) != license_binding["bytes"]
        or digest(license_content) != license_binding["digest"]
        or receipt["source"]["license_bytes"] != len(license_content)
        or receipt["source"]["license_digest"] != digest(license_content)
    ):
        raise ValueError("raw license identity mismatch")

    try:
        files = inspect_archive(
            assets["source-snapshot.tar.gz"], source["archive_prefix"]
        )
        projected = inspect_archive(verified.archive, source["archive_prefix"])
    except ValueError as error:
        raise ValueError("derived source failed strict inspection") from error
    if files != projected:
        raise ValueError("derived source projection mismatch")
    if files.get(source["license_path"]) != license_content:
        raise ValueError("derived license identity mismatch")
    derived = binding["derived_snapshot"]
    if (
        len(files) != derived["regular_file_count"]
        or sum(map(len, files.values())) != derived["regular_bytes"]
    ):
        raise ValueError("derived source inventory mismatch")
    return files


_TASK_ID = re.compile(r"repo-(simple|medium|hard)-[0-9]{3}-[a-z0-9-]+\Z")
_UPSTREAM_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")


def load_task(
    repository: Path, task_id: str
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Validate exact source provenance and all evaluator/visible asset digests."""
    if task_id not in REPOSITORY_TASK_IDS:
        raise ValueError("unknown repository task")
    catalog = next(item for item in REPOSITORY_TASKS if item["id"] == task_id)
    return validate_package(
        repository / "benchmarks/repository-tasks" / task_id, task_id, catalog
    )


def validate_package(
    root: Path, task_id: str, catalog: Mapping[str, Any] | None
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Validate one package directory.

    ``catalog`` binds a registered task to its reviewed pin and archive identity.
    Without it, only the package's internal consistency is checked; validation
    never registers the package for discovery or execution.
    """
    _real_path(root)
    manifest_path = root / "task.json"
    _real_path(manifest_path)
    if not manifest_path.is_file():
        raise ValueError(
            "repository task assets unavailable: use a complete source checkout"
        )
    if manifest_path.stat().st_size > 1024 * 1024:
        raise ValueError("repository task manifest too large")
    task = json.loads(manifest_path.read_bytes(), object_pairs_hook=_unique)
    if not isinstance(task, dict) or set(task) not in (_BASE_FIELDS, _FIELDS):
        raise ValueError("repository task schema fields mismatch")
    if catalog is None:
        match = _TASK_ID.fullmatch(task_id)
        if match is None:
            raise ValueError("repository task identity/status mismatch")
        difficulty = match.group(1)
    else:
        difficulty = catalog["difficulty"]
    expected = {
        "schema_version": "repository-task-v1",
        "task_id": task_id,
        "difficulty": difficulty,
        "difficulty_basis": "design-uncalibrated",
        "language": "python",
        "stage": "initial",
        "status": "experimental",
        "python_path": ".",
    }
    if any(task.get(key) != value for key, value in expected.items()):
        raise ValueError("repository task identity/status mismatch")
    if not isinstance(task["name"], str) or not task["name"].strip():
        raise ValueError("repository task name missing")
    source = task["upstream"]
    if not isinstance(source, dict) or set(source) != _UPSTREAM_FIELDS:
        raise ValueError("repository upstream schema mismatch")
    source_binding: Mapping[str, Any] | None = None
    if catalog is not None and task_id == _WEBSOCKETS_TASK_ID:
        if "source_binding" not in task:
            raise ValueError("WebSockets source binding is required")
        source_binding = _validate_source_binding(
            task.get("source_binding"), catalog, source
        )
    elif "source_binding" in task:
        raise ValueError("source binding is only supported for its catalog task")
    if catalog is None:
        repo, commit = source["repository"], source["commit"]
        if (
            not isinstance(repo, str)
            or not _UPSTREAM_REPOSITORY.fullmatch(repo)
            or not isinstance(commit, str)
            or not _COMMIT.fullmatch(commit)
        ):
            raise ValueError("repository upstream pin mismatch")
    else:
        repo, commit = catalog["upstream_repository"], catalog["upstream_commit"]
        if source["repository"] != repo or source["commit"] != commit:
            raise ValueError("repository upstream pin mismatch")
    if type(source["stars"]) is not int or source["stars"] < 500:
        raise ValueError("repository requires at least 500 observed stars")
    if not isinstance(source["stars_observed_at"], str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}", source["stars_observed_at"]
    ):
        raise ValueError("repository star observation date missing")
    date.fromisoformat(source["stars_observed_at"])
    if source["metadata_url"] != f"https://api.github.com/repos/{repo}":
        raise ValueError("repository metadata source mismatch")
    if source["archive_url"] != f"https://codeload.github.com/{repo}/tar.gz/{commit}":
        raise ValueError("repository archive must use the immutable source URL")
    if source["archive_prefix"] != f"{repo.split('/')[-1]}-{commit}":
        raise ValueError("repository archive prefix mismatch")
    if source["license"] not in {"MIT", "BSD-3-Clause"}:
        raise ValueError("repository source license is not eligible")
    _relative(source["license_path"])
    checks = task["regression_tests"]
    if (
        not isinstance(checks, list)
        or not checks
        or any(not isinstance(item, str) for item in checks)
    ):
        raise ValueError("repository regression targets missing")
    for target in checks:
        _relative(target.split("::", 1)[0])
        if target.startswith("-"):
            raise ValueError("repository regression targets must not be options")
    digests = task["file_digests"]
    required_files = _REQUIRED_FILES | (_SOURCE_FILES if source_binding else set())
    if not isinstance(digests, dict) or not required_files.issubset(digests):
        raise ValueError("repository task artifact inventory missing")
    if not any(
        name.startswith("negative/") and name.endswith(".patch") for name in digests
    ):
        raise ValueError("repository task negative controls missing")
    actual = set()
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if ".scratch" in relative.parts:
            continue
        if path.is_symlink():
            raise ValueError("repository task asset symlink denied")
        if path.is_file() and str(relative) != "task.json":
            actual.add(relative.as_posix())
    if actual != set(digests):
        raise ValueError("repository task artifact inventory mismatch")
    assets: dict[str, bytes] = {}
    for name, claimed in digests.items():
        _relative(name)
        if name not in required_files and not (
            name.startswith("negative/")
            and name.endswith(".patch")
            or name.startswith("verifier/")
            and name.endswith(".py")
        ):
            raise ValueError("unexpected repository task artifact")
        if not isinstance(claimed, str) or not _DIGEST.fullmatch(claimed):
            raise ValueError("repository task artifact digest missing")
        path = root / name
        if path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise ValueError("repository task asset bound exceeded")
        raw = path.read_bytes()
        if digest(raw) != claimed:
            raise ValueError(f"repository task artifact digest mismatch: {name}")
        assets[name] = raw
    if assets["reference/solution.patch"] == assets["reference/alternative.patch"]:
        raise ValueError("repository task requires two distinct reference solutions")
    if (
        catalog is not None
        and digest(assets["upstream.tar.gz"]) != catalog["upstream_archive_digest"]
    ):
        raise ValueError("repository upstream archive identity mismatch")
    if source_binding is None:
        files = inspect_archive(assets["upstream.tar.gz"], source["archive_prefix"])
        if files.get(source["license_path"]) != assets["LICENSE.upstream"]:
            raise ValueError("repository license does not match pinned source")
    else:
        files = _load_derived_source(assets, source, source_binding)
    for target in checks:
        name = target.split("::", 1)[0]
        if name not in files and not any(path.startswith(name + "/") for path in files):
            raise ValueError("repository regression target not present in source")
    return task, files
