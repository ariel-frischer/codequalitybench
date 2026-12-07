from __future__ import annotations

from pathlib import Path

from codequalitybench.validation.observability import (
    validate_observability,
    validate_observability_repository,
)

ROOT = Path(__file__).parents[1]


def test_named_observability_checks_validate_trusted_smoke_fixture() -> None:
    assert validate_observability(ROOT) == []
    assert validate_observability_repository(ROOT) == []
