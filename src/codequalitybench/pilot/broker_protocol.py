from __future__ import annotations

import json
import re
import socket
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from codequalitybench.pilot.credit_contracts import MaximumDebitAllowance

_BASE_REQUEST_FIELDS = frozenset(
    {"conversation_messages", "model_route_id", "request_budget_id"}
)
_REQUEST_FIELDS = _BASE_REQUEST_FIELDS | {"credit_reservation"}
_RESPONSE_FIELDS = frozenset(
    {"assistant_message", "request_count", "token_usage", "stop_reason"}
)
_MESSAGE_FIELDS = frozenset({"role", "content"})
_MESSAGE_ROLES = frozenset({"system", "user", "assistant", "tool"})
_TOKEN_USAGE_FIELDS = frozenset(
    {"input", "cache_read", "cache_write", "output", "reasoning"}
)
_BUDGET_ID = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
_IDENTITY = re.compile(r"^ffb:[a-z0-9-]+(?::[a-z0-9-]+)*:sha256:[0-9a-f]{64}$")
_CREDIT_RESERVATION_FIELDS = frozenset(
    {
        "account_fingerprint",
        "allowance_id",
        "attempt_id",
        "canonical_unit",
        "cell_id",
        "expected_before_state_id",
        "ledger_id",
        "maximum_debit",
        "model_profile_id",
        "receipt_id",
        "request_id",
    }
)
_CREDIT_AUDIT_FIELDS = frozenset(
    {
        "account_fingerprint",
        "aggregate_ceiling",
        "allowance_id",
        "attempt_id",
        "audit_id",
        "before_state_id",
        "after_state_id",
        "call_eligible",
        "canonical_unit",
        "cell_id",
        "code",
        "ledger_id",
        "maximum_debit",
        "model_profile_id",
        "receipt_id",
        "remaining",
        "request_id",
        "reservation_id",
        "reserved_total",
        "schema_version",
    }
)


class BrokerProtocolError(ValueError):
    """Fail-closed protocol error containing only a stable sanitized rule."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def _closed_mapping(
    value: object, fields: frozenset[str], *, code: str, message: str
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise BrokerProtocolError(code, message)
    return value


def _non_negative_integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def validate_credit_reservation_binding(value: object) -> dict[str, Any]:
    """Validate only the non-secret identities needed before one reservation."""

    binding = _closed_mapping(
        value,
        _CREDIT_RESERVATION_FIELDS,
        code="BROKER-PROTOCOL-CREDIT-FIELDS",
        message="credit reservation binding contains a forbidden field",
    )
    identity_fields = _CREDIT_RESERVATION_FIELDS - {
        "account_fingerprint",
        "canonical_unit",
        "maximum_debit",
    }
    if any(
        not isinstance(binding.get(field), str)
        or _IDENTITY.fullmatch(str(binding.get(field))) is None
        for field in identity_fields
    ):
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-CREDIT-SHAPE",
            "credit reservation binding shape is invalid",
        )
    if (
        not isinstance(binding.get("account_fingerprint"), str)
        or not str(binding["account_fingerprint"]).startswith("acct-fp:")
        or not isinstance(binding.get("canonical_unit"), str)
        or not binding["canonical_unit"]
        or not _non_negative_integer(binding.get("maximum_debit"))
        or binding["maximum_debit"] == 0
    ):
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-CREDIT-SHAPE",
            "credit reservation binding shape is invalid",
        )
    return json.loads(json.dumps(binding, sort_keys=True))


def build_credit_reservation_binding(
    allowance: MaximumDebitAllowance, *, expected_before_state_id: str
) -> dict[str, Any]:
    """Project one allowance onto the minimal controller-to-broker binding."""

    value = allowance.to_dict()
    return validate_credit_reservation_binding(
        {
            "account_fingerprint": value["account_fingerprint"],
            "allowance_id": allowance.identity,
            "attempt_id": value["attempt_id"],
            "canonical_unit": value["canonical_unit"],
            "cell_id": value["cell_id"],
            "expected_before_state_id": expected_before_state_id,
            "ledger_id": value["ledger_id"],
            "maximum_debit": value["maximum_debit"],
            "model_profile_id": value["model_profile_id"],
            "receipt_id": value["receipt_id"],
            "request_id": value["request_id"],
        }
    )


def validate_credit_broker_audit(value: object) -> dict[str, Any]:
    """Validate the deterministic, credential-free reserve-before-dispatch audit."""

    audit = _closed_mapping(
        value,
        _CREDIT_AUDIT_FIELDS,
        code="BROKER-PROTOCOL-CREDIT-AUDIT-FIELDS",
        message="credit broker audit contains a forbidden field",
    )
    identity_fields = {
        field
        for field in _CREDIT_AUDIT_FIELDS
        if field.endswith("_id") and field not in {"code"}
    }
    if any(
        not isinstance(audit.get(field), str)
        or _IDENTITY.fullmatch(str(audit.get(field))) is None
        for field in identity_fields
    ):
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-CREDIT-AUDIT-SHAPE",
            "credit broker audit shape is invalid",
        )
    if (
        audit.get("schema_version") != "1.0.0"
        or audit.get("call_eligible") is not True
        or audit.get("code") != "CREDIT-RESERVATION-COMMITTED"
        or not isinstance(audit.get("account_fingerprint"), str)
        or not isinstance(audit.get("canonical_unit"), str)
        or any(
            not _non_negative_integer(audit.get(field))
            for field in (
                "aggregate_ceiling",
                "maximum_debit",
                "remaining",
                "reserved_total",
            )
        )
        or audit["reserved_total"] + audit["remaining"] != audit["aggregate_ceiling"]
    ):
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-CREDIT-AUDIT-SHAPE",
            "credit broker audit shape is invalid",
        )
    return json.loads(json.dumps(dict(audit), sort_keys=True))


def validate_broker_request(value: object) -> dict[str, Any]:
    """Validate the minimal non-secret controller-to-broker request contract."""

    if (
        not isinstance(value, Mapping)
        or not _BASE_REQUEST_FIELDS <= set(value)
        or not set(value) <= _REQUEST_FIELDS
    ):
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-REQUEST-FIELDS",
            "broker request contains a forbidden field",
        )
    request = value
    messages = request.get("conversation_messages")
    if not isinstance(messages, list) or not messages:
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-REQUEST-SHAPE", "broker request shape is invalid"
        )
    for item in messages:
        message = _closed_mapping(
            item,
            _MESSAGE_FIELDS,
            code="BROKER-PROTOCOL-REQUEST-SHAPE",
            message="broker request shape is invalid",
        )
        if message.get("role") not in _MESSAGE_ROLES or not isinstance(
            message.get("content"), str
        ):
            raise BrokerProtocolError(
                "BROKER-PROTOCOL-REQUEST-SHAPE", "broker request shape is invalid"
            )
    route = request.get("model_route_id")
    budget_id = request.get("request_budget_id")
    if (
        not isinstance(route, str)
        or not route
        or len(route) > 200
        or not isinstance(budget_id, str)
        or _BUDGET_ID.fullmatch(budget_id) is None
    ):
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-REQUEST-SHAPE", "broker request shape is invalid"
        )
    if "credit_reservation" in request:
        validate_credit_reservation_binding(request["credit_reservation"])
    return json.loads(json.dumps(request, sort_keys=True))


def validate_broker_response(value: object) -> dict[str, Any]:
    """Validate the minimal non-secret broker-to-controller response contract."""

    response = _closed_mapping(
        value,
        _RESPONSE_FIELDS,
        code="BROKER-PROTOCOL-RESPONSE-FIELDS",
        message="broker response contains a forbidden field",
    )
    usage = response.get("token_usage")
    if not isinstance(usage, Mapping) or not set(usage) <= _TOKEN_USAGE_FIELDS:
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-RESPONSE-SHAPE", "broker response shape is invalid"
        )
    if not usage or any(not _non_negative_integer(item) for item in usage.values()):
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-RESPONSE-SHAPE", "broker response shape is invalid"
        )
    if (
        not isinstance(response.get("assistant_message"), str)
        or not _non_negative_integer(response.get("request_count"))
        or not isinstance(response.get("stop_reason"), str)
        or not response.get("stop_reason")
    ):
        raise BrokerProtocolError(
            "BROKER-PROTOCOL-RESPONSE-SHAPE", "broker response shape is invalid"
        )
    return json.loads(json.dumps(response, sort_keys=True))


def serialize_broker_request(value: object) -> str:
    """Return deterministic JSON only after validating the closed request."""

    return json.dumps(
        validate_broker_request(value), sort_keys=True, separators=(",", ":")
    )


def serialize_broker_response(value: object) -> str:
    """Return deterministic JSON only after validating the closed response."""

    return json.dumps(
        validate_broker_response(value), sort_keys=True, separators=(",", ":")
    )


@dataclass(frozen=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int


def peer_credentials(sock: socket.socket) -> PeerCredentials:
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", raw)
    return PeerCredentials(pid=pid, uid=uid, gid=gid)


__all__ = [
    "BrokerProtocolError",
    "PeerCredentials",
    "build_credit_reservation_binding",
    "peer_credentials",
    "serialize_broker_request",
    "serialize_broker_response",
    "validate_broker_request",
    "validate_broker_response",
    "validate_credit_broker_audit",
    "validate_credit_reservation_binding",
]
