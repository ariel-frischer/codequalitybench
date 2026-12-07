from __future__ import annotations

from codequalitybench.quality.classification import analyze_classification
from codequalitybench.quality.patches import parse_patch


def test_classes_ratio_churn_modules_and_scope_are_inspectable() -> None:
    patch = parse_patch(
        b"""diff --git a/src/api.py b/src/api.py
--- a/src/api.py
+++ b/src/api.py
@@ -1 +1,2 @@
 value = 1
+def public_value(): return value
diff --git a/tests/test_api.py b/tests/test_api.py
--- /dev/null
+++ b/tests/test_api.py
@@ -0,0 +1 @@
+def test_value(): assert True
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1 +1 @@
-old==1
+new==2
"""
    )
    result = analyze_classification(
        patch,
        language="python",
        allowed_paths=("src/**", "tests/**"),
        expected_modules=("src", "tests"),
    )
    assert result.counts == {"dependency": 1, "source": 1, "test": 1}
    assert result.test_to_source_ratio == 1.0
    assert result.dependency_churn == ("requirements.txt",)
    assert result.public_api_churn == ("src/api.py",)
    assert result.scope_violations[0].path == "requirements.txt"
    assert all(item.rule_id for item in result.items)


def test_zero_source_denominator_is_explicit_not_zero() -> None:
    patch = parse_patch(
        b"diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b\n"
    )
    result = analyze_classification(patch, language="python")
    assert result.test_to_source_ratio is None
    assert "source changed-line denominator is zero" in result.limitations
