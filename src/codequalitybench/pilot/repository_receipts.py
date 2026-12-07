"""Deterministic identity bindings for contained repository-task evidence."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

_SCHEMA_VERSION = "build-json-file-authoring-evidence-v2"
_BINDING_NAMES = ("task", "patch", "evaluator", "source", "dependency")


def canonical_bytes(value: Mapping[str, Any]) -> bytes:
    """Serialize a mapping deterministically for an identity calculation."""
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def digest_bytes(value: bytes) -> str:
    """Return the repository's qualified SHA-256 representation."""
    return "sha256:" + hashlib.sha256(value).hexdigest()


def identity(value: Mapping[str, Any]) -> str:
    """Identify a JSON mapping by its canonical UTF-8 representation."""
    return digest_bytes(canonical_bytes(value))


def binding_identity(binding: Mapping[str, Any]) -> str:
    """Identify a binding after removing its derived identity field."""
    body = dict(binding)
    body.pop("identity", None)
    return identity(body)


def receipt_identity(receipt: Mapping[str, Any]) -> str:
    """Identify a receipt after removing its derived receipt identity."""
    body = dict(receipt)
    body.pop("receipt_identity", None)
    return identity(body)


def _mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be an object")
    return value


def _digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != len("sha256:") + 64
        or not value.startswith("sha256:")
        or any(char not in "0123456789abcdef" for char in value[7:])
    ):
        raise ValueError(f"{label} must be a qualified SHA-256 digest")
    return value


def validate_receipt(receipt: Mapping[str, Any]) -> None:
    """Fail closed unless a receipt self-binds every required identity."""
    if receipt.get("schema_version") != _SCHEMA_VERSION:
        raise ValueError("unsupported repository evidence receipt schema")
    bindings = _mapping(receipt.get("bindings"), "bindings")
    if set(bindings) != set(_BINDING_NAMES):
        raise ValueError("repository evidence bindings are not closed")

    for name in _BINDING_NAMES:
        binding = _mapping(bindings.get(name), f"{name} binding")
        actual = binding.get("identity")
        if name in {"task", "patch"}:
            raw_digest = binding.get("digest")
            if name == "patch" and raw_digest is None:
                if binding.get("kind") != "baseline" or actual is not None:
                    raise ValueError("baseline patch binding is malformed")
            else:
                expected = _digest(raw_digest, f"{name} digest")
                if actual != expected:
                    raise ValueError(
                        f"{name} binding identity does not match its digest"
                    )
        elif name == "evaluator":
            files = _mapping(binding.get("files"), "evaluator files")
            if not files:
                raise ValueError("evaluator binding must contain files")
            expected = identity({"files": dict(files)})
            if actual != expected:
                raise ValueError(
                    "evaluator binding identity does not match its inventory"
                )
            for path, digest in files.items():
                if not isinstance(path, str):
                    raise TypeError("evaluator binding paths must be strings")
                _digest(digest, f"evaluator digest for {path}")
        else:
            expected = binding_identity(binding)
            if actual != expected:
                raise ValueError(f"{name} binding identity is not reproducible")

        top_level = receipt.get(f"{name}_identity")
        if top_level != actual:
            raise ValueError(f"receipt {name} identity does not match its binding")

    stored_receipt_identity = _digest(
        receipt.get("receipt_identity"), "receipt identity"
    )
    if stored_receipt_identity != receipt_identity(receipt):
        raise ValueError("receipt identity does not match receipt contents")
