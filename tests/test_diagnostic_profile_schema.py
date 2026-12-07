from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]

from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

ROOT = Path(__file__).parents[1]
SCHEMAS = ROOT / "schemas"
PROFILE = yaml.safe_load(
    (ROOT / "calibrations/core/core-diagnostic-ratings-v2.yaml").read_text()
)


def test_v2_profile_is_closed_versioned_noncanonical_and_registered() -> None:
    validate_schema_instance(SCHEMAS, "diagnostic-rating-profile.schema.json", PROFILE)
    assert PROFILE["presentation"] == "non-canonical-diagnostic"
    assert sum(item["weight"] for item in PROFILE["components"]) == 100
    assert any(
        item["role"] == "evidence-integrity" and item["weight"] == 0
        for item in PROFILE["components"]
    )


def test_v2_profile_rejects_unknown_authority_or_aggregate_fields() -> None:
    for field in (
        "winner",
        "ranking",
        "canonical_score",
        "model",
        "judge",
        "provider",
        "execution",
    ):
        invalid = copy.deepcopy(PROFILE)
        invalid[field] = True
        with pytest.raises(SchemaContractError):
            validate_schema_instance(
                SCHEMAS, "diagnostic-rating-profile.schema.json", invalid
            )


def test_v2_profile_rejects_unknown_component_fields_and_duplicate_anchors() -> None:
    invalid_component = copy.deepcopy(PROFILE)
    invalid_component["components"][0]["shortcut"] = True
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS, "diagnostic-rating-profile.schema.json", invalid_component
        )

    invalid_anchors = copy.deepcopy(PROFILE)
    invalid_anchors["anchors"].append(copy.deepcopy(invalid_anchors["anchors"][0]))
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS, "diagnostic-rating-profile.schema.json", invalid_anchors
        )


def test_v2_profile_rejects_out_of_range_coverage_and_missing_limits() -> None:
    invalid_coverage = copy.deepcopy(PROFILE)
    invalid_coverage["normalization"]["minimum_coverage_percent"] = 101
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS, "diagnostic-rating-profile.schema.json", invalid_coverage
        )

    invalid_limits = copy.deepcopy(PROFILE)
    invalid_limits["anchors"][0]["normalization_limits"] = []
    with pytest.raises(SchemaContractError):
        validate_schema_instance(
            SCHEMAS, "diagnostic-rating-profile.schema.json", invalid_limits
        )
