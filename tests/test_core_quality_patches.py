from __future__ import annotations

import json
from pathlib import Path

from codequalitybench.quality.patches import compare_patch_to_trees, parse_patch

ROOT = Path(__file__).parents[1]
FIXTURE = ROOT / "tests/fixtures/core-quality/complete/python/artifacts"


def test_fixture_patch_has_exact_geometry_and_matches_trees() -> None:
    geometry = parse_patch((FIXTURE / "model.patch").read_bytes())
    assert geometry.additions == 1
    assert geometry.deletions == 1
    assert geometry.net_change == 0
    assert geometry.files[0].path == "src/widget.py"
    assert geometry.modules == ("src",)

    baseline = json.loads((FIXTURE / "pristine-baseline.json").read_bytes())
    final = json.loads((FIXTURE / "final-workspace.json").read_bytes())
    comparison = compare_patch_to_trees(geometry, baseline, final)
    assert comparison.matches is True
    assert comparison.conflicts == ()


def test_binary_rename_mode_and_no_newline_are_preserved() -> None:
    patch = b"""diff --git a/old.bin b/new.bin
similarity index 100%
rename from old.bin
rename to new.bin
old mode 100644
new mode 100755
Binary files a/old.bin and b/new.bin differ
\\ No newline at end of file
"""
    item = parse_patch(patch).files[0]
    assert item.old_path == "old.bin"
    assert item.path == "new.bin"
    assert item.change_type == "rename"
    assert item.binary is True
    assert item.old_mode == "100644"
    assert item.new_mode == "100755"
    assert item.no_terminal_newline is True


def test_harbor_diff_run_format_is_supported() -> None:
    patch = b"""diff -ruN /opt/pristine/headermap.go /app/headermap.go
--- /opt/pristine/headermap.go\t2026-08-28 00:00:00 +0000
+++ /app/headermap.go\t2026-08-28 00:01:00 +0000
@@ -1,2 +1,3 @@
 package headermap
-func old() {}
+func New() {}
+func Added() {}
"""

    geometry = parse_patch(patch)

    assert len(geometry.files) == 1
    assert geometry.files[0].path == "headermap.go"
    assert geometry.files[0].old_path == "headermap.go"
    assert geometry.additions == 2
    assert geometry.deletions == 1
