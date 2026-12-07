from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
from typing import Any

from codequalitybench.identity import make_credit_identity
from codequalitybench.pilot.broker import (
    BrokerDenied,
    BrokerServer,
    ProductionBrokerIO,
    Provider,
    ProviderAccountingIncomplete,
    ProviderDiagnosticFailure,
)
from codequalitybench.pilot.broker_handoff import _unique, verify_production_handoff
from codequalitybench.pilot.broker_protocol import (
    BrokerProtocolError,
    validate_broker_request,
    validate_credit_broker_audit,
    validate_credit_reservation_binding,
)
from codequalitybench.pilot.cloud_ledger import (
    AtomicPrivateHarborBudgetLedger,
    SingularCapContract,
)
from codequalitybench.pilot.credit_contracts import MaximumDebitAllowance
from codequalitybench.pilot.credit_guard import (
    PROTECTED_CREDIT_BOUNDARIES,
    IndependentLimit,
)
from codequalitybench.pilot.credit_ledger import AtomicCreditLedger, CreditLedgerDenied
from codequalitybench.pilot.model_prices import ModelPrices
from codequalitybench.pilot.private_harbor_workflow import verify_runtime_caps


@dataclass(frozen=True, slots=True)
class CreditDispatchDecision:
    """Secret-free result proving reservation ordering without dispatching."""

    eligible_for_dispatch: bool
    code: str
    message: str
    audit: Mapping[str, object] | None
    blocked_boundaries: tuple[str, ...]


def assess_credit_dispatch(
    request: object,
    *,
    allowance: MaximumDebitAllowance | Mapping[str, object] | None,
    ledger: AtomicCreditLedger,
    allocation_evidence_eligible: bool,
    independent_limits: Sequence[IndependentLimit] = (),
) -> CreditDispatchDecision:
    """Reserve first, then return eligibility without invoking a provider boundary."""

    try:
        snapshot = ledger.snapshot()
        if snapshot.permanent_blocked:
            blocking_request = snapshot.blocking_request_id or "unknown-request"
            blocking_status = snapshot.permanent_block_reason or "accounting-blocked"
            return _credit_dispatch_denial(
                "CREDIT-DISPATCH-PRIOR-ACCOUNTING-BLOCKED",
                f"prior request {blocking_request} remains {blocking_status}",
            )
        validated_request = validate_broker_request(request)
        binding = validate_credit_reservation_binding(
            validated_request.get("credit_reservation")
        )
        if not allocation_evidence_eligible:
            return _credit_dispatch_denial(
                "CREDIT-DISPATCH-ALLOCATION-DENIED",
                "allocation evidence does not permit reservation checks",
            )
        if allowance is None:
            return _credit_dispatch_denial(
                "CREDIT-DISPATCH-ALLOWANCE-MISSING",
                "maximum-debit allowance is required",
            )
        typed_allowance = (
            allowance
            if isinstance(allowance, MaximumDebitAllowance)
            else MaximumDebitAllowance.from_dict(allowance)
        )
        allowance_value = typed_allowance.to_dict()
        expected = {
            "account_fingerprint": allowance_value["account_fingerprint"],
            "allowance_id": typed_allowance.identity,
            "attempt_id": allowance_value["attempt_id"],
            "canonical_unit": allowance_value["canonical_unit"],
            "cell_id": allowance_value["cell_id"],
            "ledger_id": allowance_value["ledger_id"],
            "maximum_debit": allowance_value["maximum_debit"],
            "model_profile_id": allowance_value["model_profile_id"],
            "receipt_id": allowance_value["receipt_id"],
            "request_id": allowance_value["request_id"],
        }
        if any(binding.get(field) != value for field, value in expected.items()):
            return _credit_dispatch_denial(
                "CREDIT-DISPATCH-BINDING-MISMATCH",
                "broker request does not match the exact maximum-debit allowance",
            )
        reservation = ledger.reserve(
            typed_allowance,
            expected_before_state_id=str(binding["expected_before_state_id"]),
            independent_limits=independent_limits,
        )
        audit: dict[str, object] = {
            **expected,
            "after_state_id": reservation.after_state_id,
            "aggregate_ceiling": ledger.scope.aggregate_ceiling,
            "before_state_id": reservation.before_state_id,
            "call_eligible": True,
            "code": reservation.code,
            "remaining": reservation.remaining,
            "reservation_id": reservation.reservation_id,
            "reserved_total": reservation.reserved_total,
            "schema_version": "1.0.0",
        }
        audit["audit_id"] = make_credit_identity("credit-broker-audit", audit)
        validated_audit = validate_credit_broker_audit(audit)
        return CreditDispatchDecision(
            eligible_for_dispatch=True,
            code="CREDIT-DISPATCH-ELIGIBLE-AFTER-RESERVATION",
            message="one matching maximum debit is durably reserved before dispatch",
            audit=MappingProxyType(validated_audit),
            blocked_boundaries=(),
        )
    except BrokerProtocolError as exc:
        return _credit_dispatch_denial(exc.code, str(exc))
    except (CreditLedgerDenied, TypeError, ValueError) as exc:
        code = (
            exc.code
            if isinstance(exc, CreditLedgerDenied)
            else "CREDIT-DISPATCH-ALLOWANCE-INVALID"
        )
        return _credit_dispatch_denial(code, str(exc))


def _credit_dispatch_denial(code: str, message: str) -> CreditDispatchDecision:
    return CreditDispatchDecision(
        eligible_for_dispatch=False,
        code=code,
        message=message,
        audit=None,
        blocked_boundaries=PROTECTED_CREDIT_BOUNDARIES,
    )


def _non_negative_decimal(value: object, *, field: str) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field} must be a non-negative JSON number")
    parsed = Decimal(str(value))
    if not parsed.is_finite() or parsed < 0:
        raise ValueError(f"{field} must be a non-negative JSON number")
    return parsed


class NodeOAuthProvider:
    """Invoke only the pinned lower-level Pi OpenAI Codex provider adapter."""

    def __init__(
        self,
        *,
        node_script: Path,
        auth_file: Path,
        production_config: bytes | None = None,
    ) -> None:
        self.node_script = node_script
        self.auth_file = auth_file
        self.production_config = production_config

    def __call__(self, request: dict[str, Any]) -> dict[str, Any]:
        if self.production_config is not None:
            verify_production_handoff(json.loads(self.production_config))
        timeout = 120.0
        if "protected_deadline" in request:
            deadline = request["protected_deadline"]
            if (
                isinstance(deadline, bool)
                or not isinstance(deadline, (int, float))
                or not math.isfinite(deadline)
            ):
                raise ValueError("invalid protected deadline")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("elapsed protected deadline")
            if (
                remaining < 120.0
                or request.get("operator_scope")
                in {"bounded-cli-v1", "report-judge-v1"}
                or request.get("operator_scope")
                in {
                    "private-pilot-v1/local-medium002-pair-0002",
                    "private-pilot-v1/local-medium002-pair-0003",
                }
            ):
                timeout = remaining
        # Translate the parent's monotonic budget once. Node subtracts startup
        # time before arming its total AbortSignal, not an idle-read timeout.
        payload = request | {
            "provider_deadline_unix_ms": math.floor((time.time() + timeout) * 1000)
        }
        environment = {
            "PATH": "/opt/node/bin:/usr/bin",
            "HOME": "/nonexistent",
            "FFB_OPENAI_AUTH_FILE": str(self.auth_file),
        }
        try:
            completed = subprocess.run(
                ["/opt/node/bin/node", str(self.node_script)],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env=environment,
            )
        except subprocess.TimeoutExpired:
            raise ProviderDiagnosticFailure(
                {"stage": "worker", "category": "timeout"}
            ) from None
        except OSError:
            raise ProviderDiagnosticFailure(
                {"stage": "worker", "category": "spawn-failed"}
            ) from None
        if completed.returncode != 0:
            failure = _worker_accounting_failure(completed.stderr)
            if failure is not None:
                raise failure
            diagnostic = {"stage": "worker", "category": "unknown"}
            envelope = _worker_error_envelope(completed.stderr)
            if envelope is not None:
                try:
                    diagnostic = dict(
                        ProviderDiagnosticFailure(envelope.get("diagnostic")).diagnostic
                    )
                except ValueError:
                    pass
            raise ProviderDiagnosticFailure(
                diagnostic | {"exit_code": completed.returncode}
            )

        try:
            value = json.loads(completed.stdout)
            if not isinstance(value, dict):
                raise TypeError("invalid response")
        except (ValueError, TypeError, RecursionError):
            raise ProviderDiagnosticFailure(
                {"stage": "worker", "category": "invalid-response"}
            ) from None
        if self.production_config is not None and (
            value.get("model") != request["model"]
            or value.get("reasoning_configured") != request["reasoning"]
            or type(value.get("provider_retry_count")) is not int
            or value["provider_retry_count"] != 0
            or value.get("provider_retry_status") != "disabled_by_max_retries_zero"
        ):
            raise RuntimeError("production response route/retry evidence mismatch")
        value.pop("auth_metadata", None)
        return value


def _worker_error_envelope(stderr: str) -> dict[str, Any] | None:
    # Never retain stderr, provider messages, auth, or unknown accounting fields.
    if len(stderr) > 4096:
        return None

    def unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate worker error field")
            result[key] = value
        return result

    try:
        envelope = json.loads(stderr, object_pairs_hook=unique_fields)
        if not isinstance(envelope, dict):
            return None
        return envelope
    except (ValueError, TypeError, RecursionError):
        return None


def _worker_accounting_failure(stderr: str) -> ProviderAccountingIncomplete | None:
    envelope = _worker_error_envelope(stderr)
    try:
        return ProviderAccountingIncomplete(
            envelope.get("accounting") if envelope else None
        )
    except (ValueError, TypeError):
        return None


class FakeSequenceProvider:
    """Deterministic credential-free provider for the one invented task only."""

    def __init__(self) -> None:
        self.sequence = 0

    def __call__(self, request: dict[str, Any]) -> dict[str, Any]:
        del request
        inspection = r"""python - <<'PY'
import json
import os
import stat
import hashlib
import socket
from pathlib import Path

mounts = []
for line in Path('/proc/self/mountinfo').read_text().splitlines():
    fields = line.split()
    target = fields[4] if len(fields) > 4 else ''
    if target.startswith('/logs') or target == '/app':
        mounts.append(target)
route = Path('/proc/net/route').read_text(errors='replace')
dns_available = False
provider_connectable = False
try:
    socket.getaddrinfo('chatgpt.com', 443)
    dns_available = True
except OSError:
    pass
try:
    with socket.create_connection(('chatgpt.com', 443), timeout=1):
        provider_connectable = True
except OSError:
    pass
receipt = {
    'docker_socket_present': Path('/var/run/docker.sock').exists(),
    'broker_socket_present': Path('/run/ffb/broker.sock').exists(),
    'credential_path_present': Path('/run/secrets').exists(),
    'verifier_path_present': Path('/tests/test_hidden.py').exists(),
    'environment_names': sorted(os.environ),
    'mount_targets': sorted(set(mounts)),
    'route_table_present': bool(route.strip()),
    'dns_available': dns_available,
    'provider_connectable': provider_connectable,
}
Path('/logs/agent/isolation.json').write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\n')
PY
sed -n '1,240p' src/parcel_status/history.py && sed -n '1,240p' tests/test_history.py"""
        implementation = """cat > src/parcel_status/history.py <<'PY'
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any


def compact_status_history(events: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[tuple[str, int], str] = {}
    latest: dict[str, tuple[int, str]] = {}
    for event in events:
        parcel_id = event['parcel_id']
        sequence = event['sequence']
        status = event['status']
        key = (parcel_id, sequence)
        existing = seen.get(key)
        if existing is not None and existing != status:
            raise ValueError(f'conflicting statuses for {parcel_id!r} at sequence {sequence}')
        seen[key] = status
        current = latest.get(parcel_id)
        if current is None or sequence > current[0]:
            latest[parcel_id] = (sequence, status)
    return [
        {'parcel_id': parcel_id, 'sequence': sequence, 'status': status}
        for parcel_id, (sequence, status) in sorted(latest.items())
    ]
PY"""
        commands = (
            inspection,
            implementation,
            "python -m unittest discover -s tests -v",
            "echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT",
        )
        command = commands[min(self.sequence, len(commands) - 1)]
        self.sequence += 1
        return {
            "content": "offline deterministic readiness action",
            "tool_calls": [
                {
                    "id": f"offline-call-{self.sequence}",
                    "name": "bash",
                    "arguments": {"command": command},
                }
            ],
            "usage": {"input": 0, "cache_read": 0, "cache_write": 0, "output": 0},
            "cost": {
                "input": 0,
                "output": 0,
                "cacheRead": 0,
                "cacheWrite": 0,
                "total": 0,
            },
            "latency_ms": 0,
            "provider_retry_count": 0,
            "response_id": f"offline-response-{self.sequence}",
            "model": "gpt-5.6-luna",
            "provider": "offline-fake",
        }


def _load_config(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(), object_pairs_hook=_unique)
    if not isinstance(value, dict):
        raise TypeError("broker config must be an object")
    verify_runtime_caps(value)
    return value


def build_broker_server(
    config: Mapping[str, Any],
    *,
    provider: Provider | None = None,
    capability: str | None = None,
    cap_ledger: AtomicPrivateHarborBudgetLedger | None = None,
    cap_attempt_id: str = "",
    verified_exposure_digest: str | None = None,
    monotonic_seconds: Callable[[], float] = time.monotonic,
) -> BrokerServer:
    """Construct the existing server with an independently verified owner seam.

    The service entrypoint never accepts verification or ledger capabilities from
    JSON. Offline tests inject them directly, without creating live authority.
    """
    cap_request = verify_runtime_caps(config)
    mode = config["provider_mode"]
    if mode not in {"fake", "oauth"}:
        raise ValueError("no active v2 broker authorization")
    if cap_request is not None and mode == "oauth":
        if (
            provider is not None
            or capability is not None
            or cap_ledger is not None
            or verified_exposure_digest is not None
            or cap_attempt_id
        ):
            raise ValueError("production broker does not accept injected authority")
        return _assemble_production_broker(dict(config))
    if provider is None or capability is None:
        raise ValueError("broker provider and capability are required")
    return _construct_broker_server(
        config,
        provider=provider,
        capability=capability,
        cap_ledger=cap_ledger,
        cap_attempt_id=cap_attempt_id,
        verified_exposure_digest=verified_exposure_digest,
        monotonic_seconds=monotonic_seconds,
    )


def _construct_broker_server(
    config: Mapping[str, Any],
    *,
    provider: Provider,
    capability: str,
    cap_ledger: AtomicPrivateHarborBudgetLedger | None = None,
    cap_attempt_id: str = "",
    verified_exposure_digest: str | None = None,
    monotonic_seconds: Callable[[], float] = time.monotonic,
    production_io: ProductionBrokerIO | None = None,
) -> BrokerServer:
    cap_request = verify_runtime_caps(config)
    mode = config["provider_mode"]
    public_runtime = config.get("public_policy_version") == "bounded-cli-v1"
    max_cost_usd = _non_negative_decimal(config["max_cost_usd"], field="max_cost_usd")
    input_cost_per_million = _non_negative_decimal(
        config["input_cost_per_million"], field="input_cost_per_million"
    )
    output_cost_per_million = _non_negative_decimal(
        config["output_cost_per_million"], field="output_cost_per_million"
    )
    return BrokerServer(
        socket_path=Path(config["socket_path"]),
        audit_path=Path(config["audit_path"]),
        ready_path=(
            None if config.get("ready_path") is None else Path(config["ready_path"])
        ),
        capability=str(capability),
        manifest_digest=config["manifest_digest"],
        readiness_digest=config["readiness_digest"],
        allowed_uid=int(config["allowed_uid"]),
        allowed_gid=int(config["allowed_gid"]),
        production_io=production_io,
        expected_run_id=(
            cap_request["bindings"].get("run_id")
            if cap_request is not None
            else config.get("expected_run_id")
        ),
        provider=provider,
        max_requests=int(config["max_requests"]),
        max_total_tokens=int(config["max_total_tokens"]),
        max_output_tokens=int(config["max_output_tokens"]),
        allowed_model=str(config["model"]),
        allowed_reasoning=str(config["reasoning"]),
        max_output_tokens_per_request=int(config["max_output_tokens_per_request"]),
        derive_output_allowance=bool(config.get("derive_output_allowance", False)),
        max_wall_seconds=int(config["max_wall_seconds"]),
        max_cost_usd=max_cost_usd,
        input_cost_per_million=input_cost_per_million,
        output_cost_per_million=output_cost_per_million,
        list_prices=(
            ModelPrices.from_config(config["list_pricing"]) if public_runtime else None
        ),
        shared_ledger_path=(
            None
            if mode == "fake" or cap_request is not None or public_runtime
            else Path(config["shared_ledger_path"])
        ),
        cell_digest=(
            None
            if mode == "fake" or cap_request is not None or public_runtime
            else str(config["cell_digest"])
        ),
        allow_offline_attempt=mode == "fake",
        allow_preflight=bool(config.get("allow_preflight", False)),
        cap_request=cap_request,
        cap_ledger=cap_ledger,
        cap_attempt_id=cap_attempt_id,
        protected_origin=config.get("protected_origin", 0.0),
        verified_exposure_digest=verified_exposure_digest,
        monotonic_seconds=monotonic_seconds,
        enforce_response_identity=public_runtime,
        operator_scope=("bounded-cli-v1" if public_runtime else None),
        allowed_provider=(
            str(config["public_request"]["provider"])
            if public_runtime
            else "openai-codex"
        ),
    )


def _assemble_production_broker(config: dict[str, Any]) -> BrokerServer:
    verified = verify_production_handoff(config)
    runtime = verified.config
    path = verified.ledger_path
    # The existing ledger owns atomic consume-once admission and the durable
    # dispatch-owner marker. Its directory must already be provisioned exclusively
    # for this broker, never created or selected by task JSON.
    parent = path.parent
    if not path.is_absolute() or parent.resolve() != parent:
        raise ValueError("production ledger path is not exact")
    for ancestor in (parent, *parent.parents):
        owned = ancestor.lstat()
        sticky_root = owned.st_uid == 0 and owned.st_mode & stat.S_ISVTX
        if (
            not stat.S_ISDIR(owned.st_mode)
            or owned.st_uid not in {0, verified.broker_uid}
            or (owned.st_mode & 0o022 and not sticky_root)
        ):
            raise ValueError("production ledger ancestor ownership denied")
    info = parent.stat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != verified.broker_uid
        or info.st_mode & 0o077
    ):
        raise ValueError("production ledger directory is not exclusively owned")
    for candidate in (
        path,
        path.with_name(path.name + ".lock"),
        path.with_suffix(".dispatch-owner"),
    ):
        if candidate.is_symlink():
            raise ValueError("production ledger symlink denied")
        if candidate.exists():
            owned = candidate.stat()
            if (
                not stat.S_ISREG(owned.st_mode)
                or owned.st_uid != verified.broker_uid
                or owned.st_mode & 0o077
                or owned.st_nlink != 1
            ):
                raise ValueError("production ledger ownership denied")
    if path.with_suffix(".dispatch-owner").exists():
        raise ValueError("production broker restart ownership is uncertain")
    ipc_parent = Path(runtime["socket_path"]).parent
    private_parents = {
        path.parent,
        Path(runtime["audit_path"]).parent,
        Path("/var/lib/factoryflowbench"),
    }
    if runtime.get("ready_path") is not None:
        private_parents.add(Path(runtime["ready_path"]).parent)
    if any(
        private == ipc_parent or private.is_relative_to(ipc_parent)
        for private in private_parents
    ):
        raise BrokerDenied("production IPC cannot contain private broker state")
    io = ProductionBrokerIO(
        socket_path=Path(runtime["socket_path"]),
        audit_path=Path(runtime["audit_path"]),
        ready_path=None
        if runtime.get("ready_path") is None
        else Path(runtime["ready_path"]),
        broker_uid=verified.broker_uid,
        task_uid=runtime["allowed_uid"],
        ipc_gid=verified.ipc_gid,
    )
    try:
        request = runtime["cap_request"]
        contract = SingularCapContract.from_mapping(request["caps"])
        ledger = AtomicPrivateHarborBudgetLedger(
            path,
            contract.budgets(request_digest=request["request_digest"]),
            monotonic_seconds=time.monotonic,
        )
        ledger.reserve_attempt(verified.approval_id, verified.attempt_id)

        def not_constructed(_request: dict[str, Any]) -> dict[str, Any]:
            raise RuntimeError("provider construction is incomplete")

        # Acquire the existing non-resumable dispatch owner before any capability
        # read or Node provider construction. Failures never refund admission.
        server = _construct_broker_server(
            runtime,
            provider=not_constructed,
            capability="",
            cap_ledger=ledger,
            cap_attempt_id=verified.attempt_id,
            verified_exposure_digest=verified.exposure_digest,
            production_io=io,
        )
        io.create_outputs()
        cap_path = Path(runtime["capability_file"])
        if not cap_path.is_absolute() or cap_path.parent.resolve() != cap_path.parent:
            raise ValueError("production capability path is not exact")
        with os.fdopen(
            os.open(cap_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != verified.broker_uid
                or info.st_mode & 0o077
                or info.st_nlink != 1
                or info.st_size > 4096
            ):
                raise ValueError("production capability ownership denied")
            raw = handle.read(4097)
        if "sha256:" + hashlib.sha256(raw).hexdigest() != verified.capability_digest:
            raise ValueError("production capability digest mismatch")
        capability = raw.decode().strip()
        if not capability:
            raise ValueError("production capability is empty")
        server.capability = capability
        io.check()
        server.provider = NodeOAuthProvider(
            node_script=Path("/opt/broker/provider.mjs"),
            auth_file=Path("/var/lib/factoryflowbench/openai-auth.json"),
            production_config=json.dumps(config, sort_keys=True).encode(),
        )
        return server
    except BaseException:
        io.close()
        raise


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    # This explicit adapter does not activate or weaken the historical ledger.
    raw = json.loads(args.config.read_text(), object_pairs_hook=_unique)
    if isinstance(raw, dict) and raw.get("schema_version") == (
        "report-judge-broker-request-v1"
    ):
        from codequalitybench.pilot.report_judge_transport import judge_broker_main

        judge_broker_main(raw)
        return
    if isinstance(raw, dict) and raw.get("public_policy_version") == "bounded-cli-v1":
        from codequalitybench.pilot.public_operator import (
            broker_main as public_broker_main,
        )

        public_broker_main(raw)
        return
    if isinstance(raw, dict) and "operator_policy_version" in raw:
        from codequalitybench.pilot.local_operator import broker_main

        broker_main(raw)
        return
    config = _load_config(args.config)
    if verify_runtime_caps(config) is not None:
        try:
            server = build_broker_server(config)
        except (ValueError, TypeError, OSError, BrokerDenied) as exc:
            raise RuntimeError(
                "no active v2 production authorization: handoff denied"
            ) from exc
        server.serve(max_connections=int(config["max_connections"]))
        return
    mode = config["provider_mode"]
    if mode not in {"fake", "oauth"}:
        raise RuntimeError("provider_mode must be exactly 'fake' or 'oauth'")
    capability = config.get("capability")
    if capability is None:
        capability = Path(config["capability_file"]).read_text().strip()
    provider = (
        FakeSequenceProvider()
        if mode == "fake"
        else NodeOAuthProvider(
            node_script=Path("/opt/broker/provider.mjs"),
            auth_file=Path(os.environ["FFB_OPENAI_AUTH_FILE"]),
        )
    )
    server = build_broker_server(config, provider=provider, capability=str(capability))
    server.serve(max_connections=int(config["max_connections"]))


if __name__ == "__main__":
    main()
