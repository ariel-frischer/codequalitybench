from __future__ import annotations

import importlib
import sys

import pytest

from codequalitybench.identity import (
    IdentityError,
    canonical_bytes,
    is_immutable_revision,
    make_identity,
    verify_identity,
)

pytestmark = pytest.mark.maintainer_full


def test_canonical_identity_is_order_independent_and_repeatable() -> None:
    first = {"schema_version": "1.0.0", "nested": {"b": 2, "a": 1}}
    second = {"nested": {"a": 1, "b": 2}, "schema_version": "1.0.0"}

    assert canonical_bytes(first) == canonical_bytes(second)
    assert make_identity("task", first) == make_identity("task", second)


def test_changing_identified_content_changes_identity() -> None:
    original = {"schema_version": "1.0.0", "value": "before"}
    changed = {"schema_version": "1.0.0", "value": "after"}

    assert make_identity("task", original) != make_identity("task", changed)


def test_identity_verification_ignores_only_top_level_id() -> None:
    record = {"schema_version": "1.0.0", "nested": {"id": "meaningful"}}
    record["id"] = make_identity("task", record)

    assert verify_identity(record, expected_kind="task")


def test_non_finite_numbers_are_rejected() -> None:
    with pytest.raises(IdentityError):
        canonical_bytes({"value": float("nan")})


@pytest.mark.parametrize(
    "revision",
    [
        "HEAD",
        "refs/heads/dev",
        "",
    ],
)
def test_mutable_revisions_are_rejected(revision: str) -> None:
    assert not is_immutable_revision(revision)


@pytest.mark.parametrize(
    "revision", ["4b825dc642cb6eb9a060e54bf8d69288fbee4904", "invented:001:v1"]
)
def test_immutable_revisions_are_accepted(revision: str) -> None:
    assert is_immutable_revision(revision)


def test_core_import_has_no_runtime_or_orchestrator_dependency() -> None:
    before = set(sys.modules)
    importlib.reload(importlib.import_module("codequalitybench"))
    imported = set(sys.modules) - before
    forbidden = ("locus", "harbor", "pier", "swebench", "openai", "anthropic")

    assert not any(
        name == item or name.startswith(f"{item}.")
        for name in imported
        for item in forbidden
    )
