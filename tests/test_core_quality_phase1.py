from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from codequalitybench.identity import make_identity

ROOT = Path(__file__).parents[1]
CONFIGURATION_PATH = ROOT / "calibrations" / "core" / "core-v1.yaml"


def _load_yaml(path: Path) -> dict[str, Any]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def test_core_configuration_has_a_content_bound_identity_and_stable_rule_order() -> (
    None
):
    configuration = _load_yaml(CONFIGURATION_PATH)
    assert configuration["id"] == make_identity(
        "core-analysis-configuration", configuration
    )
    analyzer = configuration["analyzer"]
    assert analyzer["execution_mode"] == "deterministic-retained-artifact-only"
    assert analyzer["network_access"] is False
    assert analyzer["credential_access"] is False
    assert analyzer["workspace_execution"] is False

    rules = configuration["classification_rules"]
    priorities = [rule["priority"] for rule in rules]
    assert priorities == sorted(priorities)
    assert len({rule["id"] for rule in rules}) == len(rules)
    assert rules[-1]["class"] == "unclassified"


def test_core_configuration_abstains_from_uncalibrated_diagnostics() -> None:
    configuration = _load_yaml(CONFIGURATION_PATH)
    diagnostics = configuration["calibrated_diagnostics"]
    assert {(item["language"], item["metric"]) for item in diagnostics} == {
        ("python", "complexity"),
        ("python", "duplication"),
        ("go", "complexity"),
        ("go", "duplication"),
    }
    for item in diagnostics:
        assert item["status"] == "unsupported"
        assert item["supported_contexts"] == []
        assert item["analyzer_identity"] is None
        assert item["anchors"] == []
        assert item["reviewer_provenance"]["status"] == "missing"
        assert item["abstention_conditions"]
        assert item["limitations"]

    assert set(configuration["aggregate_score_policy"].values()) == {"forbidden"}
    assert configuration["raw_loc_profile"]["status"] == "supported"
