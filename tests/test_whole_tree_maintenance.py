"""Direct C01 byte, scope, and adversarial pure patch correspondence checks."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from codequalitybench.evidence import maintenance_tree as mt


def snapshot(files: dict[str, bytes]) -> mt.TreeSnapshot:
    return mt.TreeSnapshot(tuple(mt.SnapshotFile(p, data) for p, data in files.items()))


def scope_for(before: dict[str, bytes], after: dict[str, bytes], *, permissions=None):
    paths = set(before) | set(after)
    changes = tuple(
        (p, "add" if p not in before else "delete" if p not in after else "modify")
        for p in sorted(paths)
        if before.get(p) != after.get(p)
    )
    return mt.TrustedTreeScope.from_paths(
        baseline_paths=before,
        final_paths=after,
        source_paths=paths - {"config/settings.json", "tests/test_main.py"},
        config_paths=paths & {"config/settings.json"},
        test_paths=paths & {"tests/test_main.py"},
        allowed_changes=changes if permissions is None else permissions,
    )


def case():
    before = {
        "src/main.py": b"old\r\n",
        "src/unchanged.py": b"stable\n",
        "config/settings.json": b"{}",
        "tests/test_main.py": b"fixed\n",
        "src/empty.py": b"",
        "src/delete.py": b"gone\n",
    }
    after = before | {"src/main.py": b"new\r\n", "src/helper.py": b"helper"}
    del after["src/delete.py"]
    patch = (
        b"--- a/src/main.py\n+++ b/src/main.py\n@@ -1 +1 @@\n-old\r\n+new\r\n"
        b"--- /dev/null\n+++ b/src/helper.py\n@@ -0,0 +1 @@\n+helper\n"
        b"\\ No newline at end of file\n"
        b"--- a/src/delete.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"
    )
    return before, after, patch


def capability(path: Path, *children: str):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    st = os.fstat(fd)
    return mt.PrivateTreeCapability(fd, st.st_dev, st.st_ino, children)


def test_complete_tree_binds_baseline_patch_final_and_exact_verifier_input(tmp_path):
    before, after, patch = case()
    scope = scope_for(before, after)
    baseline, final = snapshot(before), snapshot(after)
    evidence = mt.build_tree_evidence(baseline, final, scope=scope, patch=patch)
    assert evidence.baseline_manifest_id != evidence.final_manifest_id
    assert evidence.patch_digest == hashlib.sha256(patch).hexdigest()
    assert evidence.verifier_input_id == evidence.final_manifest_id
    for tree, manifest, identity in (
        (before, evidence.baseline_manifest, evidence.baseline_manifest_id),
        (after, evidence.final_manifest, evidence.final_manifest_id),
    ):
        assert {e.path for e in manifest} == set(tree)
        assert all(
            e.digest == hashlib.sha256(tree[e.path]).hexdigest()
            and e.size == len(tree[e.path])
            for e in manifest
        )
        body = {
            "version": "1.0.0",
            "scope_id": scope.identity,
            "entries": [asdict(e) for e in manifest],
        }
        raw = json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
        assert (
            identity
            == hashlib.sha256(
                b"factoryflowbench:maintenance-tree:v1\0" + raw
            ).hexdigest()
        )
    cap = capability(tmp_path, "output")
    try:
        mt.materialize_tree(
            final,
            "output",
            scope=scope,
            owned_parent=cap,
            baseline=baseline,
            patch=patch,
        )
        actual = mt.capture_tree("output", scope, owned_parent=cap)
        assert actual == final
        assert mt.verify_tree_correspondence(
            evidence, baseline, actual, scope=scope, patch=patch
        )
        assert {
            str(p.relative_to(tmp_path / "output")): p.read_bytes()
            for p in (tmp_path / "output").rglob("*")
            if p.is_file()
        } == after
    finally:
        os.close(cap.fd)


@pytest.mark.parametrize(
    "path", ["src/unchanged.py", "config/settings.json", "tests/test_main.py"]
)
def test_omission_extra_tamper_and_rehashed_substitution_rejected(path):
    before, after, patch = case()
    scope = scope_for(before, after)
    baseline, final = snapshot(before), snapshot(after)
    evidence = mt.build_tree_evidence(baseline, final, scope=scope, patch=patch)
    for wrong in (
        {p: d for p, d in after.items() if p != path},
        after | {"extra.py": b"x"},
        after | {path: b"tamper"},
    ):
        with pytest.raises(ValueError):
            mt.verify_tree_correspondence(
                evidence, baseline, snapshot(wrong), scope=scope, patch=patch
            )
    # Attacker replaces unchanged baseline AND final and recomputes all self-hashes.
    forged_before, forged_after = before | {path: b"forged"}, after | {path: b"forged"}
    forged = mt.build_tree_evidence(
        snapshot(forged_before), snapshot(forged_after), scope=scope, patch=patch
    )
    with pytest.raises(ValueError):
        mt.verify_tree_correspondence(
            forged, baseline, snapshot(forged_after), scope=scope, patch=patch
        )
    with pytest.raises(ValueError):
        mt.verify_tree_correspondence(
            replace(evidence, baseline_manifest_id="0" * 64),
            baseline,
            final,
            scope=scope,
            patch=patch,
        )


@pytest.mark.parametrize(
    "bad",
    [
        b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-WRONG\n+new\n",
        b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+WRONG\n",
        b"--- a/x\n+++ b/x\n@@ -1,2 +1 @@\n-old\n+new\n",
        b"--- a/x\n+++ b/x\n@@ -1 +2 @@\n-old\n+new\n",
        b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n@@ -1 +1 @@\n-old\n+new\n",
        b"--- a/x\n+++ b/x\n",
        b"--- a/x\n+++ b/y\n",
        b"diff --git a/x b/x\nrename from x\nrename to y\n",
        b"GIT binary patch\n",
        b"old mode 100644\nnew mode 100755\n",
        b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new",
        b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n\\ No newline at end of file\n",
    ],
)
def test_wrong_rehashed_patch_and_malformed_hunks_rejected(bad):
    before, after = {"x": b"old\n"}, {"x": b"new\n"}
    with pytest.raises(ValueError):
        mt.build_tree_evidence(
            snapshot(before), snapshot(after), scope=scope_for(before, after), patch=bad
        )


def test_duplicate_patch_paths_and_undeclared_noop_rejected():
    before, after, patch = case()
    for bad in (
        patch + patch,
        patch + b"--- a/src/empty.py\n+++ b/src/empty.py\n@@ -0,0 +0,0 @@\n",
    ):
        with pytest.raises(ValueError):
            mt.build_tree_evidence(
                snapshot(before),
                snapshot(after),
                scope=scope_for(before, after),
                patch=bad,
            )


@pytest.mark.parametrize(
    "before,after,patch",
    [
        ({}, {"x": b""}, b"--- /dev/null\n+++ b/x\n"),
        ({"x": b""}, {}, b"--- a/x\n+++ /dev/null\n"),
        (
            {"x": b"old"},
            {"x": b"new"},
            b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file\n",
        ),
        (
            {"x": b"a\r\nb\r\n"},
            {"x": b"a\r\nc\r\n"},
            b"--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\r\n-b\r\n+c\r\n",
        ),
        (
            {},
            {"x": b"new\n"},
            b"diff -ruN /opt/pristine/x /app/x\n--- /opt/pristine/x\t1970\n+++ /app/x\t2026\n@@ -0,0 +1 @@\n+new\n",
        ),
        (
            {"x": b"old\n"},
            {},
            b"diff -ruN /opt/pristine/x /app/x\n--- /opt/pristine/x\t2026\n+++ /app/x\t1970\n@@ -1 +0,0 @@\n-old\n",
        ),
    ],
)
def test_exact_empty_crlf_unterminated_and_run_dialect(before, after, patch):
    scope = scope_for(before, after)
    mt.build_tree_evidence(snapshot(before), snapshot(after), scope=scope, patch=patch)
    with pytest.raises(ValueError):
        mt.build_tree_evidence(
            snapshot(before), snapshot(after), scope=scope, patch=b""
        )


def test_modes_permissions_and_immutable_scope():
    before, after = {"x": b"old\n"}, {"x": b"new\n"}
    patch = b"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n"
    with pytest.raises(ValueError, match="out-of-scope"):
        mt.build_tree_evidence(
            snapshot(before),
            snapshot(after),
            scope=scope_for(before, after, permissions=()),
            patch=patch,
        )
    executable = mt.TreeSnapshot((mt.SnapshotFile("x", before["x"], 0o755),))
    scope = scope_for(before, before)
    mt.build_tree_evidence(executable, executable, scope=scope, patch=b"")
    with pytest.raises(ValueError, match="mode"):
        mt.build_tree_evidence(snapshot(before), executable, scope=scope, patch=b"")
    with pytest.raises(ValueError, match="classification"):
        mt.TrustedTreeScope(("x",), ("x",), (), (), (), ())


def test_patch_bounds(monkeypatch):
    before, after, patch = case()
    scope = scope_for(before, after)
    monkeypatch.setattr(mt, "MAX_PATCH_BYTES", len(patch) - 1)
    with pytest.raises(ValueError, match="patch limit"):
        mt.build_tree_evidence(
            snapshot(before), snapshot(after), scope=scope, patch=patch
        )
    monkeypatch.setattr(mt, "MAX_PATCH_BYTES", len(patch))
    monkeypatch.setattr(mt, "MAX_PATCH_HUNKS", 2)
    with pytest.raises(ValueError, match="hunk limit"):
        mt.build_tree_evidence(
            snapshot(before), snapshot(after), scope=scope, patch=patch
        )


def test_pure_verification_has_no_filesystem_or_execution_effects(monkeypatch):
    before, after, patch = case()
    scope, baseline, final = scope_for(before, after), snapshot(before), snapshot(after)
    evidence = mt.build_tree_evidence(baseline, final, scope=scope, patch=patch)

    def forbidden(*args, **kwargs):
        pytest.fail("pure validator attempted an effect")

    for name in ("open", "read", "write", "mkdir", "system"):
        monkeypatch.setattr(os, name, forbidden)
    assert mt.verify_tree_correspondence(
        evidence, baseline, final, scope=scope, patch=patch
    )


def test_manifest_schema_is_closed_and_requires_bounded_regular_entries():
    from jsonschema import Draft202012Validator

    schema = json.loads(
        (
            Path(__file__).parents[1] / "schemas/maintenance-tree-evidence.schema.json"
        ).read_text()
    )
    Draft202012Validator.check_schema(schema)
    before, after, patch = case()
    evidence = mt.build_tree_evidence(
        snapshot(before), snapshot(after), scope=scope_for(before, after), patch=patch
    )
    record = json.loads(json.dumps(asdict(evidence)))
    validator = Draft202012Validator(schema)
    assert not list(validator.iter_errors(record))
    for field, value in (
        ("type", "symlink"),
        ("role", "other"),
        ("mode", 0o777),
        ("size", 1048577),
        ("path", "a/.git/x"),
        ("path", "a/../x"),
        ("digest", "forged"),
        ("extra", True),
    ):
        forged = json.loads(json.dumps(record))
        forged["final_manifest"][0][field] = value
        assert list(validator.iter_errors(forged))
