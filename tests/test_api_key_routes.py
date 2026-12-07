from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from codequalitybench import cli
from codequalitybench.pilot.orchestrator import build_controller_environment
from codequalitybench.provider_routes import (
    CredentialError,
    route_credential_file,
)

pytestmark = pytest.mark.maintainer_full

TASK = "simple-001-diagnostic-bag"
MODEL = "gpt-5.6-luna"
# Synthetic, well-formed keys: never real credentials.
KEYS = {
    "openrouter": ("openrouter_api_key", "OPENROUTER_API_KEY", "sk-or-" + "a" * 32),
    "openai": ("openai_api_key", "OPENAI_API_KEY", "sk-proj-" + "b" * 32),
    "anthropic": ("anthropic_api_key", "ANTHROPIC_API_KEY", "sk-ant-api03-" + "c" * 32),
    "opencode-go": ("opencode_api_key", "OPENCODE_API_KEY", "oc_sk_" + "d" * 32),
}
AUTHENTICATION = {
    "openrouter": "openrouter-api-key",
    "openai": "openai-api-key",
    "anthropic": "anthropic-api-key",
    "opencode-go": "opencode-go-subscription",
}


def _private_runtime(tmp_path: Path) -> Path:
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    return runtime


def _run(tmp_path: Path, provider: str, *extra: str) -> int:
    repository = tmp_path / "repository"
    repository.mkdir(exist_ok=True)
    return cli.main(
        [
            "run",
            "--model",
            MODEL,
            "--profile",
            "low",
            "--task",
            TASK,
            "--provider",
            provider,
            "--repository",
            str(repository),
            "--output",
            str(tmp_path / "output"),
            *extra,
            "--execute",
            "--json",
        ]
    )


@pytest.mark.parametrize("provider", sorted(KEYS))
def test_environment_key_reaches_only_a_private_broker_file_that_is_removed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    provider: str,
) -> None:
    field, variable, key = KEYS[provider]
    for _, other, _ in KEYS.values():
        monkeypatch.delenv(other, raising=False)
    monkeypatch.setenv(variable, key)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(_private_runtime(tmp_path)))
    seen: dict[str, object] = {}

    def fake_execute(
        _repository: Path, request: dict[str, object], auth: Path, _output: Path
    ) -> dict[str, object]:
        seen["request"] = request
        seen["auth"] = auth
        seen["document"] = json.loads(auth.read_text(encoding="utf-8"))
        seen["file_mode"] = stat.S_IMODE(auth.stat().st_mode)
        seen["dir_mode"] = stat.S_IMODE(auth.parent.stat().st_mode)
        return {"outcome": "completed", "cleanup_status": "verified"}

    monkeypatch.setattr(cli, "_load_execute_request", lambda: fake_execute)

    assert _run(tmp_path, provider) == 0

    captured = capsys.readouterr()
    assert key not in captured.out + captured.err
    request = seen["request"]
    assert isinstance(request, dict)
    assert (request["provider"], request["authentication"]) == (
        provider,
        AUTHENTICATION[provider],
    )
    assert seen["document"] == {field: key}
    assert (seen["file_mode"], seen["dir_mode"]) == (0o600, 0o700)
    auth = seen["auth"]
    assert isinstance(auth, Path)
    assert auth.is_relative_to(tmp_path / "runtime")
    assert not auth.parent.exists()


def test_environment_key_file_is_removed_when_execution_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = _private_runtime(tmp_path)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("OPENAI_API_KEY", KEYS["openai"][2])
    seen: list[Path] = []

    def failing_execute(_r: Path, _q: object, auth: Path, _o: Path) -> None:
        seen.append(auth)
        raise RuntimeError("synthetic runtime failure")

    monkeypatch.setattr(cli, "_load_execute_request", lambda: failing_execute)

    assert _run(tmp_path, "openai") == 2
    assert len(seen) == 1
    assert not seen[0].exists()
    assert list(runtime.iterdir()) == []


def test_explicit_auth_file_wins_over_environment_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth_file = tmp_path / "auth.json"
    auth_file.write_text(
        json.dumps({"anthropic_api_key": "sk-ant-api03-" + "d" * 32}), encoding="utf-8"
    )
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not a key at all")
    seen: list[Path] = []

    def execute(_r: object, _q: object, auth: Path, _o: object) -> dict[str, str]:
        seen.append(auth)
        return {"outcome": "completed", "cleanup_status": "verified"}

    monkeypatch.setattr(cli, "_load_execute_request", lambda: execute)

    assert _run(tmp_path, "anthropic", "--auth-file", str(auth_file)) == 0
    assert seen == [auth_file]


@pytest.mark.parametrize(
    ("provider", "environment", "message"),
    (
        ("openai", {}, "requires --auth-file ABS or OPENAI_API_KEY"),
        # Subscription OAuth tokens are not API keys and fail closed.
        (
            "anthropic",
            {"ANTHROPIC_API_KEY": "sk-ant-oat01-" + "e" * 40},
            "ANTHROPIC_API_KEY does not hold a well-formed anthropic API key",
        ),
        ("openai-codex", {"OPENAI_API_KEY": "sk-" + "g" * 32}, "requires --auth-file"),
    ),
)
def test_missing_or_malformed_key_fails_before_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    provider: str,
    environment: dict[str, str],
    message: str,
) -> None:
    for _, variable, _ in KEYS.values():
        monkeypatch.delenv(variable, raising=False)
    for variable, value in environment.items():
        monkeypatch.setenv(variable, value)
    monkeypatch.setattr(
        cli, "_load_execute_request", lambda: pytest.fail("runtime must not load")
    )

    assert _run(tmp_path, provider) == 2

    err = capsys.readouterr().err
    assert message in err
    for value in environment.values():
        assert value not in err


@pytest.mark.parametrize(
    "document",
    (
        {"openai_api_key": KEYS["openai"][2]},
        {"openrouter_api_key": "sk-or-short"},
        ["sk-or-" + "a" * 32],
    ),
)
def test_auth_file_without_route_key_fails_closed(
    tmp_path: Path, document: object
) -> None:
    auth_file = tmp_path / "auth.json"
    auth_file.write_text(json.dumps(document), encoding="utf-8")
    with (
        pytest.raises(CredentialError) as raised,
        route_credential_file("openrouter", auth_file, environ={}),
    ):
        pytest.fail("credential must not bind")
    assert "sk-" not in str(raised.value)


def test_untrusted_runtime_directory_falls_back_to_private_temp(
    tmp_path: Path,
) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o777)
    environ = {
        "XDG_RUNTIME_DIR": str(shared),
        "OPENROUTER_API_KEY": KEYS["openrouter"][2],
    }
    with route_credential_file("openrouter", None, environ=environ) as auth:
        assert not auth.is_relative_to(shared)
        assert stat.S_IMODE(auth.parent.stat().st_mode) == 0o700
    assert not auth.parent.exists()


def test_controller_environment_never_inherits_api_keys(tmp_path: Path) -> None:
    source = {"PATH": "/usr/bin", "LANG": "C.UTF-8"}
    source.update({variable: key for _, variable, key in KEYS.values()})
    environment = build_controller_environment(
        source=source,
        run_dir=tmp_path,
        runtime_config=tmp_path / "config.json",
        python_path=tmp_path,
    )
    for _, variable, key in KEYS.values():
        assert variable not in environment
        assert key not in environment.values()
