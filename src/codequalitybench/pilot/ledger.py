"""Offline budget and concurrency ledger for private-pilot-v1."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
from dataclasses import asdict, dataclass
from decimal import Decimal
from pathlib import Path
from typing import cast

from codequalitybench.pilot.core import AttemptLedger, AttemptLimitReached
from codequalitybench.pilot.live_policy import LIVE_PILOT_POLICY as PRIVATE_PILOT_POLICY
from codequalitybench.pilot.policy import PilotDenied

CANONICAL_LEDGER_PATH = Path(
    "/var/lib/factoryflowbench/private-pilot-v1/study-budget.json"
)
HISTORICAL_LEDGER_SHA256 = (
    "sha256:36da480921fc27d26c79b114c969a3081ad4f71c3ad26ef81fd4e3819e20843c"
)
HISTORICAL_CELL_DIGEST = (
    "sha256:8e95511cf5308b985045edb76d8edde8837bea445570bb0f5a64a81b00e5a803"
)
REPLICATE_0002_CELL_DIGEST = (
    "sha256:902003a05f5dc3ac121578c55769061268ede702ac64b7b083190696e546a1c9"
)
HISTORICAL_RESERVATION = {"model": "gpt-5.6-luna", "status": "active"}
REQUIRED_HISTORICAL_RESERVATIONS = {
    HISTORICAL_CELL_DIGEST: HISTORICAL_RESERVATION,
    REPLICATE_0002_CELL_DIGEST: HISTORICAL_RESERVATION,
}


def _load_state(path: Path) -> tuple[dict[str, object], bytes]:
    try:
        file_stat = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(file_stat.st_mode):
            raise PilotDenied("shared pilot budget ledger is not a regular file")
        contents = path.read_bytes()
        state = json.loads(contents)
    except FileNotFoundError as exc:
        raise PilotDenied("shared pilot budget ledger is absent") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise PilotDenied("shared pilot budget ledger is malformed") from exc
    if not isinstance(state, dict) or set(state) != {"reserved"}:
        raise PilotDenied("shared pilot budget ledger is malformed")
    reserved = state.get("reserved")
    if not isinstance(reserved, dict):
        raise PilotDenied("shared pilot budget ledger is malformed")
    return state, contents


def _assert_historical_reservation(state: dict[str, object]) -> None:
    reserved = cast(dict[str, object], state["reserved"])
    for digest, expected in REQUIRED_HISTORICAL_RESERVATIONS.items():
        if reserved.get(digest) != expected:
            raise PilotDenied(
                "shared pilot historical reservation is absent or changed"
            )


def validate_historical_ledger(path: Path = CANONICAL_LEDGER_PATH) -> str:
    """Require the retained consumed attempt and return its stable history digest."""

    state, contents = _load_state(path)
    _assert_historical_reservation(state)
    return f"sha256:{hashlib.sha256(contents).hexdigest()}"


def validate_readiness_ledger(path: Path = CANONICAL_LEDGER_PATH) -> str:
    """Require retained history and zero prospective reservations."""

    state, contents = _load_state(path)
    _assert_historical_reservation(state)
    reserved = cast(dict[str, object], state["reserved"])
    prospective = {cell.digest for cell in PRIVATE_PILOT_POLICY.cells}
    if prospective.intersection(reserved):
        raise PilotDenied("readiness ledger baseline contains prospective reservations")
    return f"sha256:{hashlib.sha256(contents).hexdigest()}"


def reconcile_historical_ledger(source: Path) -> str:
    """Copy the one reviewed retained ledger to the fixed path exactly once."""

    try:
        source_stat = source.lstat()
        if source.is_symlink() or not stat.S_ISREG(source_stat.st_mode):
            raise PilotDenied("retained pilot ledger source is not a regular file")
        contents = source.read_bytes()
    except FileNotFoundError as exc:
        raise PilotDenied("retained pilot ledger source is absent") from exc
    digest = f"sha256:{hashlib.sha256(contents).hexdigest()}"
    if digest != HISTORICAL_LEDGER_SHA256:
        raise PilotDenied("retained pilot ledger source digest is unexpected")
    if CANONICAL_LEDGER_PATH.exists() or CANONICAL_LEDGER_PATH.is_symlink():
        raise PilotDenied("canonical pilot ledger is already initialized")
    CANONICAL_LEDGER_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(
        CANONICAL_LEDGER_PATH,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as destination:
            destination.write(contents)
            destination.flush()
            os.fsync(destination.fileno())
        history_digest = validate_historical_ledger(CANONICAL_LEDGER_PATH)
    except Exception:
        CANONICAL_LEDGER_PATH.unlink(missing_ok=True)
        raise
    return history_digest


@dataclass(frozen=True, slots=True)
class Usage:
    provider_requests: int = 0
    mini_swe_steps: int = 0
    total_reported_tokens: int = 0
    output_plus_reasoning_tokens: int = 0
    cumulative_seconds: int = 0
    api_equivalent_cost_usd: Decimal = Decimal(0)
    attempts: int = 0


class BudgetLedger:
    """Monotonic in-memory accounting with no refunding or borrowing."""

    def __init__(self) -> None:
        self._study = Usage()
        self._per_cell: dict[str, Usage] = {}
        self._per_profile: dict[str, Decimal] = {}
        self._active: set[str] = set()
        self._events: list[dict[str, object]] = []

    @property
    def study_usage(self) -> Usage:
        return self._study

    @property
    def profile_cost_usage(self) -> dict[str, Decimal]:
        return dict(self._per_profile)

    @property
    def audit_identity(self) -> str:
        payload = json.dumps(
            self._events,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode()
        return f"sha256:{hashlib.sha256(payload).hexdigest()}"

    def assert_can_reserve(
        self, cell_digest: str, profile_id: str, delta: Usage
    ) -> None:
        self._validate_delta(delta)
        per_cell = dict(PRIVATE_PILOT_POLICY.per_cell_budget)
        study = dict(PRIVATE_PILOT_POLICY.study_budget)
        profile_caps = dict(PRIVATE_PILOT_POLICY.profile_cost_caps)
        policy_cells = {cell.digest: cell for cell in PRIVATE_PILOT_POLICY.cells}
        cell = policy_cells.get(cell_digest)
        if cell is None or cell.profile_id != profile_id:
            raise PilotDenied("cell and profile are not authorized by private-pilot-v1")
        current = self._per_cell.get(cell_digest, Usage())
        if cell_digest in self._active or current.attempts >= 1 or delta.attempts != 1:
            raise PilotDenied("each cell permits exactly one primary attempt")
        if len(self._active) >= PRIVATE_PILOT_POLICY.max_concurrency:
            raise PilotDenied("private-pilot-v1 maximum concurrency is 2")
        checks = (
            (
                current.provider_requests + delta.provider_requests,
                cast(int, per_cell["provider_requests"]),
            ),
            (
                current.mini_swe_steps + delta.mini_swe_steps,
                cast(int, per_cell["mini_swe_steps"]),
            ),
            (
                current.total_reported_tokens + delta.total_reported_tokens,
                cast(int, per_cell["total_reported_tokens"]),
            ),
            (
                current.output_plus_reasoning_tokens
                + delta.output_plus_reasoning_tokens,
                cast(int, per_cell["output_plus_reasoning_tokens"]),
            ),
            (
                current.cumulative_seconds + delta.cumulative_seconds,
                cast(int, per_cell["wall_time_seconds"]),
            ),
            (
                current.api_equivalent_cost_usd + delta.api_equivalent_cost_usd,
                Decimal(str(per_cell["api_equivalent_cost_usd"])),
            ),
            (
                self._study.provider_requests + delta.provider_requests,
                cast(int, study["provider_requests"]),
            ),
            (
                self._study.total_reported_tokens + delta.total_reported_tokens,
                cast(int, study["total_reported_tokens"]),
            ),
            (
                self._study.output_plus_reasoning_tokens
                + delta.output_plus_reasoning_tokens,
                cast(int, study["output_plus_reasoning_tokens"]),
            ),
            (
                self._study.cumulative_seconds + delta.cumulative_seconds,
                cast(int, study["cumulative_wall_time_seconds"]),
            ),
            (
                self._study.api_equivalent_cost_usd + delta.api_equivalent_cost_usd,
                Decimal(str(study["api_equivalent_cost_usd"])),
            ),
            (self._study.attempts + delta.attempts, cast(int, study["attempts"])),
            (
                self._per_profile.get(profile_id, Decimal(0))
                + delta.api_equivalent_cost_usd,
                Decimal(profile_caps[profile_id]),
            ),
        )
        if any(value > limit for value, limit in checks):
            raise PilotDenied("private-pilot-v1 budget would be exceeded")

    def reserve(self, cell_digest: str, profile_id: str, delta: Usage) -> None:
        self.assert_can_reserve(cell_digest, profile_id, delta)
        current = self._per_cell.get(cell_digest, Usage())
        self._per_cell[cell_digest] = _add(current, delta)
        self._study = _add(self._study, delta)
        self._per_profile[profile_id] = (
            self._per_profile.get(profile_id, Decimal(0))
            + delta.api_equivalent_cost_usd
        )
        self._active.add(cell_digest)
        self._events.append(
            {
                "sequence": len(self._events) + 1,
                "action": "reserved",
                "cell_digest": cell_digest,
                "profile_id": profile_id,
                "usage": {
                    name: str(value) if isinstance(value, Decimal) else value
                    for name, value in asdict(delta).items()
                },
            }
        )

    def finish(self, cell_digest: str) -> None:
        if cell_digest not in self._active:
            raise PilotDenied("active cell reservation is absent")
        self._active.discard(cell_digest)
        self._events.append(
            {
                "sequence": len(self._events) + 1,
                "action": "terminal_release",
                "cell_digest": cell_digest,
            }
        )

    @staticmethod
    def _validate_delta(delta: Usage) -> None:
        for value in asdict(delta).values():
            if isinstance(value, Decimal):
                if not value.is_finite():
                    raise PilotDenied("usage cost must be finite")
                if value < 0:
                    raise PilotDenied("usage counters must be nonnegative")
            elif not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise PilotDenied("usage counters must be nonnegative integers")


class SharedBudgetLedger:
    """Process-safe, fail-closed reservation of complete cell envelopes.

    Each live broker reserves the full immutable budget for its cell before it
    creates a socket or invokes a provider. Reserving full envelopes makes the
    ten-cell study and all three profile caps atomic even when two broker
    processes run concurrently. A crashed broker intentionally leaves its cell
    reserved, so an operator must inspect evidence rather than silently retry it.
    """

    def __init__(
        self, path: Path, *, require_historical_reservation: bool = False
    ) -> None:
        self.path = path
        self.require_historical_reservation = require_historical_reservation

    def reserve_cell(self, *, cell_digest: str, model: str) -> None:
        if self.require_historical_reservation:
            validate_historical_ledger(self.path)
        try:
            ledger_file = self.path.open("r+", encoding="utf-8")
        except FileNotFoundError as exc:
            raise PilotDenied("shared pilot budget ledger is absent") from exc
        with ledger_file as ledger:
            fcntl.flock(ledger.fileno(), fcntl.LOCK_EX)
            ledger.seek(0)
            raw = ledger.read().strip()
            try:
                state = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise PilotDenied("shared pilot budget ledger is malformed") from exc
            if not isinstance(state, dict):
                raise PilotDenied("shared pilot budget ledger is malformed")
            reserved = state.get("reserved")
            if not isinstance(reserved, dict):
                raise PilotDenied("shared pilot budget ledger is malformed")
            if self.require_historical_reservation:
                _assert_historical_reservation(state)
            if cell_digest in reserved:
                raise PilotDenied("each cell permits exactly one primary attempt")

            policy_cells = {cell.digest: cell for cell in PRIVATE_PILOT_POLICY.cells}
            cell = policy_cells.get(cell_digest)
            if cell is None or cell.model != model:
                raise PilotDenied("cell is not authorized by private-pilot-v1")
            current_reserved = {
                digest: item
                for digest, item in reserved.items()
                if digest in policy_cells
            }
            if len(current_reserved) >= cast(
                int, dict(PRIVATE_PILOT_POLICY.study_budget)["attempts"]
            ):
                raise PilotDenied("private-pilot-v1 attempt budget is exhausted")
            active_count = sum(
                1
                for item in current_reserved.values()
                if isinstance(item, dict) and item.get("status") == "active"
            )
            if active_count >= PRIVATE_PILOT_POLICY.max_concurrency:
                raise PilotDenied("private-pilot-v1 maximum concurrency is 2")
            profile_count = sum(
                1
                for item in current_reserved.values()
                if isinstance(item, dict) and item.get("profile_id") == cell.profile_id
            )
            profile_cap = Decimal(
                dict(PRIVATE_PILOT_POLICY.profile_cost_caps)[cell.profile_id]
            )
            per_cell_cost = Decimal(
                str(
                    dict(PRIVATE_PILOT_POLICY.per_cell_budget)[
                        "api_equivalent_cost_usd"
                    ]
                )
            )
            profile_attempt_cap = int(profile_cap / per_cell_cost)
            if profile_count >= profile_attempt_cap:
                raise PilotDenied("private-pilot-v1 model-profile budget is exhausted")

            reserved[cell_digest] = {
                "model": model,
                "profile_id": cell.profile_id,
                "status": "active",
            }
            ledger.seek(0)
            ledger.truncate()
            json.dump(state, ledger, sort_keys=True, separators=(",", ":"))
            ledger.write("\n")
            ledger.flush()
            fcntl.flock(ledger.fileno(), fcntl.LOCK_UN)

    def finish_cell(self, *, cell_digest: str) -> None:
        try:
            ledger_file = self.path.open("r+", encoding="utf-8")
        except FileNotFoundError as exc:
            raise PilotDenied("shared pilot budget ledger is absent") from exc
        with ledger_file as ledger:
            fcntl.flock(ledger.fileno(), fcntl.LOCK_EX)
            try:
                state = json.load(ledger)
            except json.JSONDecodeError as exc:
                raise PilotDenied("shared pilot budget ledger is malformed") from exc
            if not isinstance(state, dict):
                raise PilotDenied("shared pilot budget ledger is malformed")
            reserved = state.get("reserved")
            if not isinstance(reserved, dict) or cell_digest not in reserved:
                raise PilotDenied("shared pilot cell reservation is absent")
            if self.require_historical_reservation:
                _assert_historical_reservation(state)
            reservation = reserved[cell_digest]
            if (
                not isinstance(reservation, dict)
                or reservation.get("status") != "active"
            ):
                raise PilotDenied("shared pilot cell reservation is malformed")
            reservation["status"] = "completed"
            ledger.seek(0)
            ledger.truncate()
            json.dump(state, ledger, sort_keys=True, separators=(",", ":"))
            ledger.write("\n")
            ledger.flush()
            fcntl.flock(ledger.fileno(), fcntl.LOCK_UN)


def _add(left: Usage, right: Usage) -> Usage:
    return Usage(
        *(
            getattr(left, field) + getattr(right, field)
            for field in Usage.__dataclass_fields__
        )
    )


__all__ = [
    "CANONICAL_LEDGER_PATH",
    "HISTORICAL_CELL_DIGEST",
    "HISTORICAL_LEDGER_SHA256",
    "HISTORICAL_RESERVATION",
    "REPLICATE_0002_CELL_DIGEST",
    "REQUIRED_HISTORICAL_RESERVATIONS",
    "AttemptLedger",
    "AttemptLimitReached",
    "BudgetLedger",
    "SharedBudgetLedger",
    "Usage",
    "reconcile_historical_ledger",
    "validate_historical_ledger",
]
