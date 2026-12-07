"""Frozen, side-effect-free models for canonical signed-credit contracts.

This module validates only local serialized data. Importing or constructing these
records performs no network, credential, cloud, provider, runner, model, agent,
benchmark, storage, or paid-service action.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, ClassVar, Self

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from codequalitybench.identity import (
    canonical_bytes,
    make_credit_identity,
    make_identity,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)

_SCHEMA_ROOT = Path(__file__).resolve().parents[3] / "schemas"


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _freeze(item) for key, item in value.items()}
        )
    if isinstance(value, list | tuple):
        return tuple(_freeze(item) for item in value)
    if value is None or isinstance(value, bool | int | str):
        return value
    raise TypeError(
        f"credit contract values must be JSON-compatible, got {type(value).__name__}"
    )


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _schema_document(name: str) -> dict[str, Any]:
    value = json.loads((_SCHEMA_ROOT / name).read_text())
    if not isinstance(value, dict):  # pragma: no cover - repository invariant
        raise TypeError(f"{name} must contain a JSON object")
    return value


@dataclass(frozen=True, slots=True)
class _CreditContract:
    """Immutable, schema-validated top-level credit contract."""

    _value: Mapping[str, Any]

    identity_kind: ClassVar[str]
    record_kind: ClassVar[str]
    schema_name: ClassVar[str]

    def __post_init__(self) -> None:
        if not isinstance(self._value, Mapping):
            raise TypeError("credit contract input must be a mapping")
        value = _thaw(self._value)
        if value.get("record_kind") != self.record_kind:
            raise ValueError(f"record_kind must be exact value {self.record_kind}")
        try:
            validate_schema_instance(_SCHEMA_ROOT, self.schema_name, value)
        except SchemaContractError as exc:
            raise ValueError(
                f"schema validation failed for {type(self).__name__}"
            ) from exc
        expected = make_credit_identity(self.identity_kind, value)
        if value.get("id") != expected:
            raise ValueError(f"identity mismatch for {type(self).__name__}")
        object.__setattr__(self, "_value", _freeze(value))

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Self:
        if not isinstance(value, Mapping):
            raise TypeError("credit contract input must be a mapping")
        return cls(_freeze(value))

    @property
    def identity(self) -> str:
        value = self._value["id"]
        if not isinstance(value, str):  # pragma: no cover - schema-enforced
            raise TypeError("credit contract identity must be a string")
        return value

    @property
    def schema_version(self) -> str:
        value = self._value["schema_version"]
        if not isinstance(value, str):  # pragma: no cover - schema-enforced
            raise TypeError("schema_version must be a string")
        return value

    def to_dict(self) -> dict[str, Any]:
        return _thaw(self._value)

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())

    def __hash__(self) -> int:
        return hash((type(self), self.canonical_bytes()))

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        try:
            return self._value[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


@dataclass(frozen=True, slots=True)
class _NestedCreditContract:
    """Immutable view validated against one closed nested schema definition."""

    _value: Mapping[str, Any]

    identity_field: ClassVar[str | None] = "id"
    identity_kind: ClassVar[str | None] = None
    record_kind: ClassVar[str | None] = None
    schema_def: ClassVar[str]
    schema_name: ClassVar[str]

    def __post_init__(self) -> None:
        if not isinstance(self._value, Mapping):
            raise TypeError("nested credit contract input must be a mapping")
        value = _thaw(self._value)
        if self.record_kind is not None and value.get("kind") != self.record_kind:
            raise ValueError(f"kind must be exact value {self.record_kind}")
        document = _schema_document(self.schema_name)
        validator = Draft202012Validator(
            {"$defs": document["$defs"], "$ref": f"#/$defs/{self.schema_def}"}
        )
        try:
            validator.validate(value)
        except ValidationError as exc:
            raise ValueError(
                f"schema validation failed for {type(self).__name__}"
            ) from exc
        if self.identity_field is not None and self.identity_kind is not None:
            identity_input = {
                key: item for key, item in value.items() if key != self.identity_field
            }
            expected = make_identity(self.identity_kind, identity_input)
            if value.get(self.identity_field) != expected:
                raise ValueError(f"identity mismatch for {type(self).__name__}")
        object.__setattr__(self, "_value", _freeze(value))

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Self:
        if not isinstance(value, Mapping):
            raise TypeError("nested credit contract input must be a mapping")
        return cls(_freeze(value))

    @property
    def identity(self) -> str:
        if self.identity_field is None:
            raise AttributeError("this typed value has no standalone identity")
        value = self._value[self.identity_field]
        if not isinstance(value, str):  # pragma: no cover - schema-enforced
            raise TypeError("nested credit identity must be a string")
        return value

    @property
    def schema_version(self) -> str:
        return "1.0.0"

    def to_dict(self) -> dict[str, Any]:
        return _thaw(self._value)

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())

    def __hash__(self) -> int:
        return hash((type(self), self.canonical_bytes()))


@dataclass(frozen=True, slots=True, eq=False)
class AllocationReceipt(_CreditContract):
    identity_kind: ClassVar[str] = "credit-allocation-receipt"
    record_kind: ClassVar[str] = "credit-allocation-receipt"
    schema_name: ClassVar[str] = "credit-allocation-receipt.schema.json"


@dataclass(frozen=True, slots=True, eq=False)
class MaximumDebitAllowance(_CreditContract):
    identity_kind: ClassVar[str] = "credit-maximum-debit-allowance"
    record_kind: ClassVar[str] = "credit-maximum-debit-allowance"
    schema_name: ClassVar[str] = "credit-maximum-debit-allowance.schema.json"


@dataclass(frozen=True, slots=True, eq=False)
class CreditLedgerSnapshot(_CreditContract):
    identity_kind: ClassVar[str] = "credit-ledger"
    record_kind: ClassVar[str] = "credit-ledger"
    schema_name: ClassVar[str] = "credit-ledger.schema.json"


@dataclass(frozen=True, slots=True, eq=False)
class ReservationRecord(_NestedCreditContract):
    identity_kind: ClassVar[str] = "credit-reservation"
    record_kind: ClassVar[str] = "reservation"
    schema_def: ClassVar[str] = "record"
    schema_name: ClassVar[str] = "credit-ledger.schema.json"


@dataclass(frozen=True, slots=True, eq=False)
class DebitObservation(_NestedCreditContract):
    identity_kind: ClassVar[str] = "credit-debit-observation"
    record_kind: ClassVar[str] = "debit"
    schema_def: ClassVar[str] = "record"
    schema_name: ClassVar[str] = "credit-ledger.schema.json"


@dataclass(frozen=True, slots=True, eq=False)
class TypedMissingness(_NestedCreditContract):
    identity_kind: ClassVar[str] = "credit-missingness"
    record_kind: ClassVar[str] = "missing"
    schema_def: ClassVar[str] = "record"
    schema_name: ClassVar[str] = "credit-ledger.schema.json"


@dataclass(frozen=True, slots=True, eq=False)
class AccountingDiscrepancy(_NestedCreditContract):
    identity_kind: ClassVar[str] = "credit-accounting-discrepancy"
    record_kind: ClassVar[str] = "discrepancy"
    schema_def: ClassVar[str] = "record"
    schema_name: ClassVar[str] = "credit-ledger.schema.json"


Discrepancy = AccountingDiscrepancy
Missingness = TypedMissingness


@dataclass(frozen=True, slots=True, eq=False)
class BrokerAudit(_NestedCreditContract):
    identity_field: ClassVar[str] = "audit_ref"
    identity_kind: ClassVar[str] = "credit-broker-audit"
    schema_def: ClassVar[str] = "brokerAudit"
    schema_name: ClassVar[str] = "credit-accounting-evidence.schema.json"


@dataclass(frozen=True, slots=True, eq=False)
class AccountingIdentityGraph(_CreditContract):
    identity_kind: ClassVar[str] = "credit-accounting-graph"
    record_kind: ClassVar[str] = "credit-accounting-graph"
    schema_name: ClassVar[str] = "credit-accounting-evidence.schema.json"


__all__ = [
    "AccountingDiscrepancy",
    "AccountingIdentityGraph",
    "AllocationReceipt",
    "BrokerAudit",
    "CreditLedgerSnapshot",
    "DebitObservation",
    "Discrepancy",
    "MaximumDebitAllowance",
    "Missingness",
    "ReservationRecord",
    "TypedMissingness",
]
