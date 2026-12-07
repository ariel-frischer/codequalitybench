from __future__ import annotations

import json
from pathlib import Path
from shutil import copytree

import pytest

from codequalitybench.validation.validators import _validate_agent_profiles

pytestmark = pytest.mark.maintainer_full

ROOT = Path(__file__).parents[1]
PROFILES = ROOT / "profiles" / "agents"
PROFILE_PATH = PROFILES / "codex-chatgpt-oauth.json"


def test_codex_chatgpt_oauth_profile_is_disabled_and_credential_free() -> None:
    assert sorted(path.name for path in PROFILES.glob("*.json")) == [
        "codex-chatgpt-oauth.json"
    ]
    profile = json.loads(PROFILE_PATH.read_text())

    assert profile == {
        "schema_version": "1",
        "profile_id": "codex-chatgpt-oauth",
        "status": "future-only-disabled",
        "agent": "codex-cli",
        "auth_mode": "chatgpt-oauth",
        "enabled": False,
        "execution_authorized": False,
        "credential_material": "absent",
        "credential_source": "existing-user-codex-login-at-authorized-runtime",
        "model_policy": "pin-explicitly-before-authorized-run",
        "runner_boundary": "adapter-only",
    }

    serialized = PROFILE_PATH.read_text().lower()
    for forbidden in (
        "api_key",
        "access_token",
        "refresh_token",
        "password",
        "command",
    ):
        assert forbidden not in serialized


def test_profile_validator_rejects_enabled_or_secret_bearing_profiles(
    tmp_path: Path,
) -> None:
    copytree(PROFILES, tmp_path / "profiles" / "agents")
    profile_path = tmp_path / "profiles" / "agents" / PROFILE_PATH.name
    profile = json.loads(profile_path.read_text())
    profile["enabled"] = True
    profile["api_key"] = "not-a-real-key"
    profile_path.write_text(json.dumps(profile))

    diagnostics = _validate_agent_profiles(tmp_path)
    codes = {diagnostic.code for diagnostic in diagnostics}
    assert {"FFB-PROFILE-DISABLED", "FFB-PROFILE-SECRET"} <= codes
