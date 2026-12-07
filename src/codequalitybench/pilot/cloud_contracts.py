"""Frozen, side-effect-free contracts for the non-canonical cloud-runner layer.

The records in this module parse only closed local JSON contracts and derive
content-bound identities. They never access credentials, networks, cloud APIs,
containers, providers, models, agents, benchmark workloads, or billing surfaces.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import Path
from types import MappingProxyType
from typing import Any, ClassVar, Self

from codequalitybench.identity import canonical_bytes, make_identity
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
        f"cloud contract values must be JSON-compatible, got {type(value).__name__}"
    )


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class _CloudContract:
    """Immutable schema-validated JSON value with a content-bound identity."""

    _value: Mapping[str, Any]
    _schema_root: Path = dataclass_field(
        default=_SCHEMA_ROOT, repr=False, compare=False
    )

    record_kind: ClassVar[str]
    identity_kind: ClassVar[str]
    schema_name: ClassVar[str]

    def __post_init__(self) -> None:
        if not isinstance(self._value, Mapping):
            raise TypeError("cloud contract input must be a mapping")
        value = _thaw(self._value)
        if value.get("record_kind") != self.record_kind:
            raise ValueError(f"record_kind must be exact value {self.record_kind}")
        try:
            validate_schema_instance(self._schema_root, self.schema_name, value)
        except SchemaContractError as exc:
            raise ValueError(
                f"schema validation failed for {self.record_kind}"
            ) from exc
        observed = value.get("id")
        expected = make_identity(self.identity_kind, value)
        if observed != expected:
            raise ValueError(
                f"identity mismatch for {self.record_kind}: expected content-bound identity"
            )
        self._validate_relationships(value)
        object.__setattr__(self, "_value", _freeze(value))

    @classmethod
    def _validate_relationships(cls, value: Mapping[str, Any]) -> None:
        """Check cross-record constraints not expressible in JSON Schema."""

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any], *, schema_root: Path | None = None
    ) -> Self:
        """Parse ``value``; ``schema_root`` selects the checkout whose schemas apply."""
        if not isinstance(value, Mapping):
            raise TypeError("cloud contract input must be a mapping")
        return cls(_freeze(value), schema_root or _SCHEMA_ROOT)

    @property
    def identity(self) -> str:
        value = self._value["id"]
        if not isinstance(value, str):  # pragma: no cover - schema-enforced guard
            raise TypeError("cloud contract identity must be a string")
        return value

    @property
    def schema_version(self) -> str:
        value = self._value["schema_version"]
        if not isinstance(value, str):  # pragma: no cover - schema-enforced guard
            raise TypeError("schema_version must be a string")
        return value

    def to_dict(self) -> dict[str, Any]:
        return _thaw(self._value)

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())

    def __hash__(self) -> int:
        return hash((type(self), self.canonical_bytes()))


@dataclass(frozen=True, slots=True)
class TrustedBrokerTopology(_CloudContract):
    record_kind: ClassVar[str] = "trusted-broker-topology"
    identity_kind: ClassVar[str] = "trusted-broker-topology"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"

    @property
    def allowed_request_fields(self) -> tuple[str, ...]:
        return tuple(self._value["allowed_request_fields"])

    @property
    def allowed_response_fields(self) -> tuple[str, ...]:
        return tuple(self._value["allowed_response_fields"])


@dataclass(frozen=True, slots=True)
class EC2BaseEnvironmentIdentity(_CloudContract):
    record_kind: ClassVar[str] = "ec2-base-environment"
    identity_kind: ClassVar[str] = "ec2-base-environment"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"

    @property
    def provider(self) -> str:
        value = self._value["provider"]
        assert isinstance(value, str)
        return value


@dataclass(frozen=True, slots=True)
class AggregateBudgetLedgerBinding(_CloudContract):
    record_kind: ClassVar[str] = "aggregate-budget-ledger-binding"
    identity_kind: ClassVar[str] = "aggregate-budget-ledger-binding"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"

    @property
    def max_concurrency(self) -> int:
        value = self._value["max_concurrency"]
        assert isinstance(value, int) and not isinstance(value, bool)
        return value


@dataclass(frozen=True, slots=True)
class CloudRunnerPolicy(_CloudContract):
    record_kind: ClassVar[str] = "cloud-runner-policy"
    identity_kind: ClassVar[str] = "cloud-runner-policy"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"

    @property
    def auth_mode(self) -> str:
        value = self._value["auth_mode"]
        assert isinstance(value, str)
        return value

    @property
    def api_billing_allowed(self) -> bool:
        value = self._value["api_billing_allowed"]
        assert isinstance(value, bool)
        return value


@dataclass(frozen=True, slots=True)
class HarborControllerProposal(_CloudContract):
    record_kind: ClassVar[str] = "harbor-controller-proposal"
    identity_kind: ClassVar[str] = "harbor-controller-proposal"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"

    @property
    def credential_inputs(self) -> tuple[object, ...]:
        value = self._value["credential_inputs"]
        assert isinstance(value, Sequence)
        return tuple(value)


@dataclass(frozen=True, slots=True)
class SignedAdmission(_CloudContract):
    record_kind: ClassVar[str] = "cloud-runner-admission"
    identity_kind: ClassVar[str] = "cloud-runner-admission"
    schema_name: ClassVar[str] = "cloud-runner-admission.schema.json"


@dataclass(frozen=True, slots=True)
class LaterUserApproval(_CloudContract):
    record_kind: ClassVar[str] = "cloud-runner-user-approval"
    identity_kind: ClassVar[str] = "cloud-runner-user-approval"
    schema_name: ClassVar[str] = "cloud-runner-admission.schema.json"


@dataclass(frozen=True, slots=True)
class RedactedTerminalArtifact(_CloudContract):
    record_kind: ClassVar[str] = "cloud-runner-terminal-artifact"
    identity_kind: ClassVar[str] = "cloud-runner-terminal-artifact"
    schema_name: ClassVar[str] = "cloud-runner-artifact.schema.json"

    @property
    def terminal_disposition(self) -> str:
        value = self._value["terminal_disposition"]
        assert isinstance(value, str)
        return value


@dataclass(frozen=True, slots=True)
class SmokePilotPolicyProposal(_CloudContract):
    record_kind: ClassVar[str] = "smoke-pilot-policy-proposal"
    identity_kind: ClassVar[str] = "smoke-pilot-policy-proposal"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"


@dataclass(frozen=True, slots=True)
class ImmutableEC2Environment(_CloudContract):
    record_kind: ClassVar[str] = "immutable-ec2-environment"
    identity_kind: ClassVar[str] = "immutable-ec2-environment"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"


@dataclass(frozen=True, slots=True)
class CoordinatorPrincipalBinding(_CloudContract):
    record_kind: ClassVar[str] = "coordinator-principal-binding"
    identity_kind: ClassVar[str] = "coordinator-principal-binding"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"


@dataclass(frozen=True, slots=True)
class CreditGuardBinding(_CloudContract):
    record_kind: ClassVar[str] = "credit-guard-binding"
    identity_kind: ClassVar[str] = "credit-guard-binding"
    schema_name: ClassVar[str] = "cloud-runner-policy.schema.json"


@dataclass(frozen=True, slots=True)
class ReadinessEnvelope(_CloudContract):
    record_kind: ClassVar[str] = "readiness-envelope"
    identity_kind: ClassVar[str] = "readiness-envelope"
    schema_name: ClassVar[str] = "cloud-runner-admission.schema.json"

    @classmethod
    def _validate_relationships(cls, value: Mapping[str, Any]) -> None:
        bindings = value["bindings"]
        environment = value["environment"]
        if environment["environment_id"] != bindings["environment_id"]:
            raise ValueError("relationship mismatch: readiness environment binding")
        expected = {
            "proposal_id": "smoke-pilot-policy-proposal",
            "principal_binding_id": "coordinator-principal-binding",
            "broker_topology_id": "trusted-broker-topology",
            "reaper_binding_id": "reaper-binding",
            "credit_receipt_id": "credit-allocation-receipt",
            "model_ceiling_id": "credit-maximum-debit-allowance",
            "infrastructure_ledger_id": "credit-ledger",
            "cell_id": "cell",
            "lifecycle_id": "coordinator-lifecycle",
            "evidence_obligation_id": "evidence-manifest",
            "environment_id": "immutable-ec2-environment",
        }
        for field, kind in expected.items():
            if not bindings[field].startswith(f"ffb:{kind}:"):
                raise ValueError(f"relationship mismatch: {field}")


@dataclass(frozen=True, slots=True)
class CoordinatorLifecycle(_CloudContract):
    record_kind: ClassVar[str] = "coordinator-lifecycle"
    identity_kind: ClassVar[str] = "coordinator-lifecycle"
    schema_name: ClassVar[str] = "cloud-runner-artifact.schema.json"


@dataclass(frozen=True, slots=True)
class ReaperLifecycle(_CloudContract):
    record_kind: ClassVar[str] = "reaper-lifecycle"
    identity_kind: ClassVar[str] = "reaper-lifecycle"
    schema_name: ClassVar[str] = "cloud-runner-artifact.schema.json"


@dataclass(frozen=True, slots=True)
class ResourceAbsenceReceipt(_CloudContract):
    record_kind: ClassVar[str] = "resource-absence-receipt"
    identity_kind: ClassVar[str] = "resource-absence-receipt"
    schema_name: ClassVar[str] = "cloud-runner-artifact.schema.json"


@dataclass(frozen=True, slots=True)
class TerminalEvidenceManifest(_CloudContract):
    record_kind: ClassVar[str] = "terminal-evidence-manifest"
    identity_kind: ClassVar[str] = "terminal-evidence-manifest"
    schema_name: ClassVar[str] = "cloud-runner-artifact.schema.json"

    @classmethod
    def _validate_relationships(cls, value: Mapping[str, Any]) -> None:
        if any(item is None for item in value["evidence"].values()):
            raise ValueError("relationship mismatch: mandatory evidence cannot be null")


__all__ = [
    "AggregateBudgetLedgerBinding",
    "CloudRunnerPolicy",
    "CoordinatorLifecycle",
    "CoordinatorPrincipalBinding",
    "CreditGuardBinding",
    "EC2BaseEnvironmentIdentity",
    "HarborControllerProposal",
    "ImmutableEC2Environment",
    "LaterUserApproval",
    "ReadinessEnvelope",
    "ReaperLifecycle",
    "RedactedTerminalArtifact",
    "ResourceAbsenceReceipt",
    "SignedAdmission",
    "SmokePilotPolicyProposal",
    "TerminalEvidenceManifest",
    "TrustedBrokerTopology",
]
