from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest

_scratch = Path(os.environ.get("JCODE_SCRATCH_DIR", Path.home() / ".cache" / "jcode"))
_config = _scratch / "factoryflowbench-tests" / "mini-swe-empty-config"
_config.mkdir(parents=True, exist_ok=True)
os.environ["MSWEA_GLOBAL_CONFIG_DIR"] = str(_config)
os.environ["MSWEA_SILENT_STARTUP"] = "1"
# An operator's opted-in checkout must never upload test runs to R2.
os.environ["FFB_EVIDENCE_SYNC"] = "off"

# The account numbers the pilot tests are written against come from the private
# infrastructure definition, never from the operator's own file. The public
# copy has no such definition, so there the EC2 paths stay unconfigured.
_accounts = _scratch / "factoryflowbench-tests" / "aws-accounts.json"
_infra = Path(__file__).resolve().parents[1] / "infra/identity-center/variables.tf"
if _infra.is_file():
    _match = re.search(
        r'target_account_id == "([0-9]{12})" &&\s+var\.target_account_id != "([0-9]{12})"',
        _infra.read_text(encoding="utf-8"),
    )
    assert _match is not None, (
        "infra/identity-center/variables.tf lost its account pins"
    )
    _target, _management = _match.groups()
    _pending = _accounts.with_name(f"aws-accounts.{os.getpid()}.json")
    _pending.write_text(
        json.dumps(
            {"target_account_id": _target, "management_account_id": _management}
        ),
        encoding="utf-8",
    )
    _pending.replace(_accounts)
else:
    _accounts = _accounts.with_name("aws-accounts.absent.json")
os.environ["FACTORYFLOWBENCH_AWS_ACCOUNTS_FILE"] = str(_accounts)


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--shard",
        metavar="I/N",
        help="run only part I of N of the suite; a test's part is a hash of its id",
    )


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Keep one part of the suite, so several machines can share one run.

    Tests are split one by one, not file by file: two files hold most of the
    suite's run time. Every test lands in exactly one part.
    """
    value = config.getoption("--shard")
    if value is None:
        return
    try:
        index, count = (int(part) for part in value.split("/"))
    except ValueError:
        index = count = 0
    if not 1 <= index <= count:
        raise pytest.UsageError("--shard wants I/N with 1 <= I <= N")
    kept: list[pytest.Item] = []
    dropped: list[pytest.Item] = []
    for item in items:
        digest = hashlib.sha256(item.nodeid.encode()).digest()
        mine = int.from_bytes(digest[:8], "big") % count == index - 1
        (kept if mine else dropped).append(item)
    config.hook.pytest_deselected(items=dropped)
    items[:] = kept


PROTECTED_ACTIVATION_CAPABILITIES = (
    "credential_access",
    "oauth_access",
    "socket_or_network_egress",
    "subprocess_execution",
    "aws_api",
    "harbor_construction_or_launch",
    "provider_api",
    "model_invocation",
    "coding_agent_invocation",
    "benchmark_execution",
    "attempt_reservation",
    "infrastructure_mutation",
    "paid_activity",
)


@dataclass(slots=True)
class ProtectedBoundarySpies:
    """Independent counters for capabilities forbidden to offline validators."""

    calls: dict[str, int] = field(
        default_factory=lambda: {
            capability: 0 for capability in PROTECTED_ACTIVATION_CAPABILITIES
        }
    )

    def port(self, capability: str) -> Callable[..., None]:
        if capability not in self.calls:
            raise KeyError(f"unknown protected capability: {capability}")

        def record(*_args: object, **_kwargs: object) -> None:
            self.calls[capability] += 1
            raise AssertionError(
                f"offline activation validation crossed {capability} boundary"
            )

        return record

    @property
    def ports(self) -> Mapping[str, Callable[..., None]]:
        return {capability: self.port(capability) for capability in self.calls}

    def count(self, capability: str) -> int:
        return self.calls[capability]

    def assert_zero(self) -> None:
        assert self.calls == {
            capability: 0 for capability in PROTECTED_ACTIVATION_CAPABILITIES
        }


@dataclass(slots=True)
class FakeClock:
    """Deterministic clock seam. It never reads wall or monotonic process time."""

    value: float = 0.0

    def monotonic(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        if seconds < 0:
            raise ValueError("fake time cannot move backwards")
        self.value += seconds


@pytest.fixture
def fake_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def protected_boundary_spies() -> ProtectedBoundarySpies:
    """Provide fail-fast ports and inspectable zero-call counters."""

    return ProtectedBoundarySpies()
