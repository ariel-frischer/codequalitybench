"""Byte-only validation and provisioning of Babel's private evaluator assets."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import stat
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from codequalitybench.repository_tasks import _unique

BABEL_EVALUATOR_ASSETS_SCHEMA = "babel-evaluator-assets-v1"
BABEL_PROVISIONING_SCHEMA = "babel-evaluator-provisioning-v1"
BABEL_SOURCE_ARCHIVE_DIGEST = (
    "sha256:be9e9543c50fdfb52017a4b3ea9f086f73d93e79cbcbaf1f254d6efa833020d2"
)
BABEL_CLDR_INVENTORY_DIGEST = (
    "sha256:3f67dbe5c8fd3097d5ade2e9fd0a0cd0f1fc402a5713765a8df0b25e4fb37c23"
)
BABEL_CLDR_RECEIPT_DIGEST = (
    "sha256:22830c688471a17590b53554418c1e44f1246030b4d9886b36054cef90f43ff7"
)
BABEL_CLDR_FILES = 1123
BABEL_CLDR_BYTES = 32_142_939
_MAX_DESCRIPTOR_BYTES = 64 * 1024
_MAX_WHEEL_BYTES = 4 * 1024 * 1024
_MAX_WHEEL_UNCOMPRESSED_BYTES = 16 * 1024 * 1024
_MAX_CLDR_RECEIPT_BYTES = 8 * 1024 * 1024
_MAX_CLDR_FILES = 10_000
_MAX_CLDR_BYTES = 128 * 1024 * 1024

_WHEEL_EXPECTATIONS: tuple[dict[str, Any], ...] = (
    {
        "filename": "freezegun-1.5.5-py3-none-any.whl",
        "package": "freezegun",
        "version": "1.5.5",
        "size": 19_266,
        "sha256": "sha256:cd557f4a75cf074e84bc374249b9dd491eaeacd61376b9eb3c423282211619d2",
        "metadata_sha256": "e2aee03a14c12a0270834e774be1334a935da61039525ab4cce142cc83ff2b52",
        "entry_count": 11,
    },
    {
        "filename": "python_dateutil-2.9.0.post0-py2.py3-none-any.whl",
        "package": "python-dateutil",
        "version": "2.9.0.post0",
        "size": 229_892,
        "sha256": "sha256:a8b2bc7bffae282281c8140a97d3aa9c14da0b136dfe83f850eea9a5f7470427",
        "metadata_sha256": "a9d436da322be808332f98d88325998e87cb693a678a9969feb4cfad729a6e93",
        "entry_count": 25,
    },
    {
        "filename": "six-1.17.0-py2.py3-none-any.whl",
        "package": "six",
        "version": "1.17.0",
        "size": 11_050,
        "sha256": "sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274",
        "metadata_sha256": "562042078c2752549f6d8a7c86dbc5dd708088a7be6d80672ec7b07100b72468",
        "entry_count": 6,
    },
)

# This is deliberately path-free. It is safe to place in grading.json and in a
# report validator without exposing the descriptor's machine-specific locations.
_PROVISIONING_IDENTITY: dict[str, Any] = {
    "schema_version": BABEL_PROVISIONING_SCHEMA,
    "wheels": [
        {
            "filename": item["filename"],
            "package": item["package"],
            "version": item["version"],
            "size": item["size"],
            "sha256": item["sha256"],
        }
        for item in _WHEEL_EXPECTATIONS
    ],
    "cldr": {
        "files": BABEL_CLDR_FILES,
        "bytes": BABEL_CLDR_BYTES,
        "inventory_digest": BABEL_CLDR_INVENTORY_DIGEST,
        "receipt_digest": BABEL_CLDR_RECEIPT_DIGEST,
    },
}


@dataclass(frozen=True, slots=True)
class ValidatedBabelEvaluatorAssets:
    """Validated bytes kept private to the grading process."""

    wheel_files: tuple[tuple[str, bytes], ...]
    cldr_files: tuple[tuple[str, bytes], ...]

    @property
    def identity(self) -> dict[str, Any]:
        return expected_provisioning_identity()


def expected_provisioning_identity() -> dict[str, Any]:
    """Return the path-free evaluator identity expected in Babel grading output."""
    return copy.deepcopy(_PROVISIONING_IDENTITY)


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _real_path(value: object, *, label: str, directory: bool) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(f"Babel evaluator assets {label} path is invalid")
    path = Path(value)
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError(
            f"Babel evaluator assets {label} path must be absolute and real"
        )
    for ancestor in (path, *path.parents):
        try:
            info = os.lstat(ancestor)
        except OSError as error:
            raise ValueError(
                f"Babel evaluator assets {label} path is unavailable"
            ) from error
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISDIR(info.st_mode)
            and ancestor != path
        ):
            raise ValueError(f"Babel evaluator assets {label} path is unsafe")
    try:
        info = os.lstat(path)
    except OSError as error:
        raise ValueError(
            f"Babel evaluator assets {label} path is unavailable"
        ) from error
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if stat.S_ISLNK(info.st_mode) or not expected(info.st_mode):
        raise ValueError(f"Babel evaluator assets {label} path has wrong type")
    if not directory and info.st_nlink != 1:
        raise ValueError(f"Babel evaluator assets {label} hardlink is denied")
    return path


def _read_regular(path: Path, *, label: str, limit: int) -> bytes:
    fd: int | None = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"Babel evaluator assets {label} must be a regular file")
        if info.st_size > limit:
            raise ValueError(f"Babel evaluator assets {label} exceeds its bound")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError(f"Babel evaluator assets {label} exceeds its bound")
        return raw
    except ValueError:
        raise
    except OSError as error:
        raise ValueError(f"Babel evaluator assets {label} is unavailable") from error
    finally:
        if fd is not None:
            os.close(fd)


def _safe_relative(value: object) -> bool:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        return False
    parsed = PurePosixPath(value)
    return (
        not parsed.is_absolute()
        and ".." not in parsed.parts
        and parsed.as_posix() == value
    )


def _load_json(raw: bytes, *, label: str) -> dict[str, Any]:
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
    except (TypeError, UnicodeDecodeError, ValueError, RecursionError) as error:
        raise ValueError(f"Babel evaluator assets {label} is malformed") from error
    if not isinstance(value, dict):
        raise TypeError(f"Babel evaluator assets {label} must be an object")
    return value


def _descriptor(path: Path) -> tuple[Path, Path, Path]:
    descriptor_raw = _read_regular(
        path, label="descriptor", limit=_MAX_DESCRIPTOR_BYTES
    )
    value = _load_json(descriptor_raw, label="descriptor")
    if set(value) != {
        "schema_version",
        "wheel_directory",
        "cldr_directory",
        "cldr_receipt",
    }:
        raise ValueError("Babel evaluator assets descriptor fields are not exact")
    if value["schema_version"] != BABEL_EVALUATOR_ASSETS_SCHEMA:
        raise ValueError("Babel evaluator assets descriptor schema is unsupported")
    wheels = _real_path(
        value["wheel_directory"], label="wheel directory", directory=True
    )
    cldr = _real_path(value["cldr_directory"], label="CLDR directory", directory=True)
    receipt = _real_path(value["cldr_receipt"], label="CLDR receipt", directory=False)
    return wheels, cldr, receipt


def _directory_files(root: Path, *, label: str, limit: int) -> dict[str, Path]:
    found: dict[str, Path] = {}

    def visit(directory: Path) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            raise ValueError(
                f"Babel evaluator assets {label} cannot be enumerated"
            ) from error
        for entry in entries:
            relative = Path(entry.path).relative_to(root).as_posix()
            if not _safe_relative(relative):
                raise ValueError(f"Babel evaluator assets {label} path is unsafe")
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as error:
                raise ValueError(
                    f"Babel evaluator assets {label} entry is unavailable"
                ) from error
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"Babel evaluator assets {label} symlink is denied")
            if stat.S_ISDIR(info.st_mode):
                visit(Path(entry.path))
            elif stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1 or info.st_size > limit:
                    raise ValueError(f"Babel evaluator assets {label} file is unsafe")
                found[relative] = Path(entry.path)
                if len(found) > _MAX_CLDR_FILES:
                    raise ValueError(
                        f"Babel evaluator assets {label} file bound exceeded"
                    )
            else:
                raise ValueError(
                    f"Babel evaluator assets {label} special file is denied"
                )

    visit(root)
    return found


def _wheel_metadata(raw: bytes, expected: Mapping[str, Any], *, filename: str) -> None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(
            f"Babel evaluator wheel metadata is not UTF-8: {filename}"
        ) from error
    fields: dict[str, str] = {}
    for line in text.splitlines():
        name, separator, value = line.partition(":")
        if separator and name in {"Name", "Version"} and name not in fields:
            fields[name] = value.strip()
    if fields != {"Name": expected["package"], "Version": expected["version"]}:
        raise ValueError(
            f"Babel evaluator wheel metadata identity mismatch: {filename}"
        )


def _wheel_entries(
    path: Path, expected: Mapping[str, Any]
) -> tuple[tuple[str, bytes], ...]:
    raw = _read_regular(
        path, label=f"wheel {expected['filename']}", limit=_MAX_WHEEL_BYTES
    )
    if len(raw) != expected["size"] or _digest(raw) != expected["sha256"]:
        raise ValueError(
            f"Babel evaluator wheel identity mismatch: {expected['filename']}"
        )
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            if len(infos) != expected["entry_count"]:
                raise ValueError(
                    f"Babel evaluator wheel member count mismatch: {expected['filename']}"
                )
            names: set[str] = set()
            entries: list[tuple[str, bytes]] = []
            total = 0
            metadata: bytes | None = None
            for info in infos:
                if not _safe_relative(info.filename) or info.is_dir():
                    raise ValueError(
                        f"Babel evaluator wheel member path is unsafe: {expected['filename']}"
                    )
                if info.filename in names or info.flag_bits & 0x1:
                    raise ValueError(
                        f"Babel evaluator wheel member is unsafe: {expected['filename']}"
                    )
                names.add(info.filename)
                mode = (info.external_attr >> 16) & 0o170000
                if mode not in {0, stat.S_IFREG}:
                    raise ValueError(
                        f"Babel evaluator wheel member type is unsafe: {expected['filename']}"
                    )
                if info.file_size > _MAX_WHEEL_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"Babel evaluator wheel member exceeds its bound: {expected['filename']}"
                    )
                total += info.file_size
                if total > _MAX_WHEEL_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"Babel evaluator wheel exceeds its bound: {expected['filename']}"
                    )
                content = archive.read(info)
                if len(content) != info.file_size:
                    raise ValueError(
                        f"Babel evaluator wheel member size mismatch: {expected['filename']}"
                    )
                entries.append((info.filename, content))
                if info.filename.endswith(".dist-info/METADATA"):
                    if metadata is not None:
                        raise ValueError(
                            f"Babel evaluator wheel metadata is ambiguous: {expected['filename']}"
                        )
                    metadata = content
            if (
                metadata is None
                or hashlib.sha256(metadata).hexdigest() != expected["metadata_sha256"]
            ):
                raise ValueError(
                    f"Babel evaluator wheel metadata digest mismatch: {expected['filename']}"
                )
            _wheel_metadata(metadata, expected, filename=expected["filename"])
            return tuple(entries)
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as error:
        if isinstance(error, ValueError):
            raise
        raise ValueError(
            f"Babel evaluator wheel is unreadable: {expected['filename']}"
        ) from error


def _validate_wheels(directory: Path) -> tuple[tuple[str, bytes], ...]:
    files = _directory_files(directory, label="wheel directory", limit=_MAX_WHEEL_BYTES)
    expected = {item["filename"]: item for item in _WHEEL_EXPECTATIONS}
    if set(files) != set(expected):
        raise ValueError("Babel evaluator wheel inventory is not exact")
    entries: list[tuple[str, bytes]] = []
    for filename in sorted(expected):
        entries.extend(_wheel_entries(files[filename], expected[filename]))
    return tuple(entries)


def _inventory_digest(inventory: Mapping[str, Any]) -> str:
    encoded = (
        json.dumps(inventory, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode()
    return _digest(encoded)


def _validate_cldr(
    directory: Path, receipt_path: Path
) -> tuple[tuple[str, bytes], ...]:
    receipt_raw = _read_regular(
        receipt_path, label="CLDR receipt", limit=_MAX_CLDR_RECEIPT_BYTES
    )
    if _digest(receipt_raw) != BABEL_CLDR_RECEIPT_DIGEST:
        raise ValueError("Babel evaluator CLDR receipt digest mismatch")
    receipt = _load_json(receipt_raw, label="CLDR receipt")
    inventory = receipt.get("inventory")
    if (
        receipt.get("generated_files") != BABEL_CLDR_FILES
        or receipt.get("generated_bytes") != BABEL_CLDR_BYTES
        or receipt.get("source_digest") != BABEL_SOURCE_ARCHIVE_DIGEST
        or not isinstance(inventory, dict)
        or len(inventory) != BABEL_CLDR_FILES
        or _inventory_digest(inventory) != BABEL_CLDR_INVENTORY_DIGEST
    ):
        raise ValueError("Babel evaluator CLDR receipt identity mismatch")
    for relative, record in inventory.items():
        if (
            not _safe_relative(relative)
            or not isinstance(record, dict)
            or set(record) != {"bytes", "digest"}
        ):
            raise ValueError("Babel evaluator CLDR inventory is malformed")
        if (
            type(record["bytes"]) is not int
            or record["bytes"] < 0
            or not isinstance(record["digest"], str)
            or not record["digest"].startswith("sha256:")
        ):
            raise ValueError("Babel evaluator CLDR inventory entry is malformed")
    files = _directory_files(directory, label="CLDR directory", limit=_MAX_CLDR_BYTES)
    if set(files) != set(inventory):
        raise ValueError("Babel evaluator CLDR file set is not exact")
    result: list[tuple[str, bytes]] = []
    total = 0
    for relative in sorted(inventory):
        content = _read_regular(
            files[relative], label=f"CLDR file {relative}", limit=_MAX_CLDR_BYTES
        )
        record = inventory[relative]
        if len(content) != record["bytes"] or _digest(content) != record["digest"]:
            raise ValueError(f"Babel evaluator CLDR file identity mismatch: {relative}")
        total += len(content)
        if total > _MAX_CLDR_BYTES:
            raise ValueError("Babel evaluator CLDR bytes bound exceeded")
        result.append((relative, content))
    if total != BABEL_CLDR_BYTES:
        raise ValueError("Babel evaluator CLDR byte total mismatch")
    return tuple(result)


def validate_evaluator_assets(descriptor: Path) -> ValidatedBabelEvaluatorAssets:
    """Validate a strict descriptor and all pinned evaluator bytes without imports."""
    if not isinstance(descriptor, Path):
        descriptor = Path(descriptor)
    if not descriptor.is_absolute() or descriptor.resolve() != descriptor:
        raise ValueError("Babel evaluator assets descriptor must be absolute and real")
    wheels, cldr, receipt = _descriptor(descriptor)
    return ValidatedBabelEvaluatorAssets(
        wheel_files=_validate_wheels(wheels),
        cldr_files=_validate_cldr(cldr, receipt),
    )


def _ensure_directory(path: Path, *, label: str) -> None:
    try:
        info = os.lstat(path)
    except OSError as error:
        raise ValueError(
            f"Babel evaluator {label} destination is unavailable"
        ) from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"Babel evaluator {label} destination is unsafe")


def _write_new(root: Path, relative: str, content: bytes, *, label: str) -> None:
    if not _safe_relative(relative):
        raise ValueError(f"Babel evaluator {label} output path is unsafe")
    target = root / relative
    parent = root
    for component in PurePosixPath(relative).parts[:-1]:
        parent /= component
        try:
            info = os.lstat(parent)
        except FileNotFoundError:
            try:
                os.mkdir(parent, 0o700)
            except OSError as error:
                raise ValueError(
                    f"Babel evaluator {label} output directory cannot be created"
                ) from error
            continue
        except OSError as error:
            raise ValueError(
                f"Babel evaluator {label} output directory is unavailable"
            ) from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"Babel evaluator {label} output directory is unsafe")
    _ensure_directory(parent, label=label)
    fd: int | None = None
    try:
        fd = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, "wb") as stream:
            fd = None
            stream.write(content)
    except FileExistsError as error:
        raise ValueError(
            f"Babel evaluator {label} output collides with candidate data"
        ) from error
    except OSError as error:
        raise ValueError(f"Babel evaluator {label} output cannot be written") from error
    finally:
        if fd is not None:
            os.close(fd)


def materialize_evaluator_wheels(
    assets: ValidatedBabelEvaluatorAssets, toolchain: Path
) -> None:
    """Copy validated wheel payload bytes into one private grading toolchain."""
    _ensure_directory(toolchain, label="toolchain")
    for relative, content in assets.wheel_files:
        _write_new(toolchain, relative, content, label="wheel")


def materialize_evaluator_cldr(
    assets: ValidatedBabelEvaluatorAssets, workspace: Path
) -> None:
    """Overlay validated CLDR bytes into one fresh grading workspace."""
    _ensure_directory(workspace, label="workspace")
    for relative, content in assets.cldr_files:
        _write_new(workspace, relative, content, label="CLDR")


def materialize_evaluator_assets(
    assets: ValidatedBabelEvaluatorAssets, toolchain: Path, workspace: Path
) -> None:
    """Copy validated bytes into private grader destinations, never solver inputs."""
    materialize_evaluator_wheels(assets, toolchain)
    materialize_evaluator_cldr(assets, workspace)


__all__ = [
    "BABEL_EVALUATOR_ASSETS_SCHEMA",
    "BABEL_PROVISIONING_SCHEMA",
    "ValidatedBabelEvaluatorAssets",
    "expected_provisioning_identity",
    "materialize_evaluator_assets",
    "materialize_evaluator_cldr",
    "materialize_evaluator_wheels",
    "validate_evaluator_assets",
]
