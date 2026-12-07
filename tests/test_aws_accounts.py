from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from codequalitybench import aws_accounts


def _write(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_missing_file_gives_placeholders_no_aws_account_can_equal(
    tmp_path: Path,
) -> None:
    target, management = aws_accounts.load(tmp_path / "absent.json")

    assert target != management
    assert not re.fullmatch(r"[0-9]{12}", target)
    assert not re.fullmatch(r"[0-9]{12}", management)


def test_file_supplies_both_account_numbers(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "accounts.json",
        {"target_account_id": "111111111111", "management_account_id": "222222222222"},
    )

    assert aws_accounts.load(path) == ("111111111111", "222222222222")


@pytest.mark.parametrize(
    "value",
    [
        [],
        {"target_account_id": "111111111111"},
        {"target_account_id": "11111111111", "management_account_id": "222222222222"},
        {"target_account_id": 111111111111, "management_account_id": "222222222222"},
        {"target_account_id": "111111111111", "management_account_id": "111111111111"},
    ],
)
def test_malformed_file_is_an_error_not_a_silent_fallback(
    tmp_path: Path, value: object
) -> None:
    with pytest.raises(ValueError):
        aws_accounts.load(_write(tmp_path / "accounts.json", value))
