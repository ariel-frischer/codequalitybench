"""Pure allowlisted reducers for immutable offline observability evidence.

Reducers in this module consume only explicitly supplied immutable values. They do
not discover plugins, read files, inspect the environment, use clocks or
randomness, or invoke any live capability. Numeric inputs use :class:`Decimal`
and receipts serialize numeric results as canonical decimal strings.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any, Final

from codequalitybench.identity import make_observability_identity
from codequalitybench.observability.models import (
    EligibilityDecision,
    EligibilityState,
    MissingnessDisposition,
    MissingnessState,
    ReceiptSourceKind,
)

_IDENTITY_RE: Final = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
_SEMVER_RE: Final = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


class ReducerError(ValueError):
    """Raised when a reduction request is unsupported or internally inconsistent."""


@dataclass(frozen=True, slots=True)
class MetricDefinition:
    metric_id: str
    reducer_id: str
    reducer_version: str
    units: str
    decimal_places: int
    output_definition: str


METRIC_DEFINITIONS: Final[Mapping[str, MetricDefinition]] = MappingProxyType(
    {
        definition.metric_id: definition
        for definition in (
            MetricDefinition(
                metric_id="active_time_seconds",
                reducer_id="arithmetic_mean",
                reducer_version="1.0.0",
                units="s",
                decimal_places=3,
                output_definition="arithmetic mean of all declared eligible observations",
            ),
            MetricDefinition(
                metric_id="cost_usd",
                reducer_id="arithmetic_mean",
                reducer_version="1.0.0",
                units="USD",
                decimal_places=6,
                output_definition="arithmetic mean of all declared eligible observations",
            ),
            MetricDefinition(
                metric_id="token_count",
                reducer_id="sum",
                reducer_version="1.0.0",
                units="token",
                decimal_places=0,
                output_definition="sum of all declared eligible observations",
            ),
            MetricDefinition(
                metric_id="validation_count",
                reducer_id="sum",
                reducer_version="1.0.0",
                units="count",
                decimal_places=0,
                output_definition="sum of all declared eligible observations",
            ),
            MetricDefinition(
                metric_id="wall_time_seconds",
                reducer_id="arithmetic_mean",
                reducer_version="1.0.0",
                units="s",
                decimal_places=3,
                output_definition="arithmetic mean of all declared eligible observations",
            ),
        )
    }
)


@dataclass(frozen=True, slots=True)
class MetricInput:
    """One exact source observation selected by a predeclared reducer."""

    source_id: str
    value: Decimal | None
    units: str
    eligibility: EligibilityDecision
    missingness: MissingnessDisposition

    def __post_init__(self) -> None:
        if _IDENTITY_RE.fullmatch(self.source_id) is None:
            raise ReducerError(
                "source_id must be an immutable FactoryFlowBench identity"
            )
        if not self.units:
            raise ReducerError("input units must not be empty")
        if self.value is not None:
            if not isinstance(self.value, Decimal):
                raise TypeError("metric values must use Decimal, not float or integer")
            if not self.value.is_finite():
                raise ReducerError("Decimal metric values must be finite")
        observed = self.missingness.state is MissingnessState.OBSERVED
        if observed != (self.value is not None):
            raise ReducerError(
                "missingness must be observed exactly when a metric value is present"
            )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "source_id": self.source_id,
            "units": self.units,
            "eligibility": self.eligibility.to_dict(),
            "missingness": {
                "state": self.missingness.state.value,
                "reason": self.missingness.reason,
            },
        }
        if self.value is not None:
            result["value"] = _plain_decimal(self.value)
        return result


@dataclass(frozen=True, slots=True)
class ReducerRequest:
    """Complete immutable invocation of one allowlisted reducer definition."""

    study_id: str
    analysis_plan_id: str
    metric_id: str
    reducer_id: str
    reducer_version: str
    inputs: tuple[MetricInput, ...]
    parameters: Mapping[str, str | int | bool]
    predeclared: bool = True

    def __post_init__(self) -> None:
        if not self.study_id.startswith(
            "ffb:study:sha256:"
        ) or not _IDENTITY_RE.fullmatch(self.study_id):
            raise ReducerError("study_id must be an immutable study identity")
        if not self.analysis_plan_id.startswith(
            "ffb:analysis-plan:sha256:"
        ) or not _IDENTITY_RE.fullmatch(self.analysis_plan_id):
            raise ReducerError(
                "analysis_plan_id must be an immutable analysis-plan identity"
            )
        if not _SEMVER_RE.fullmatch(self.reducer_version):
            raise ReducerError("reducer version must be semantic")
        object.__setattr__(self, "inputs", tuple(self.inputs))
        if not self.inputs:
            raise ReducerError("a reducer request requires at least one declared input")
        normalized_parameters: dict[str, str | int | bool] = {}
        for key, value in sorted(self.parameters.items()):
            if not isinstance(key, str) or not key:
                raise ReducerError("reducer parameter names must be nonempty strings")
            if not isinstance(value, str | int | bool):
                raise ReducerError("reducer parameters must be canonical scalar values")
            normalized_parameters[key] = value
        object.__setattr__(self, "parameters", MappingProxyType(normalized_parameters))


@dataclass(frozen=True, slots=True)
class _ResolvedRequest:
    definition: MetricDefinition
    inputs: tuple[MetricInput, ...]
    decimal_places: int


def _plain_decimal(value: Decimal) -> str:
    """Return a non-exponential canonical decimal string without negative zero."""

    if value.is_zero():
        value = abs(value)
    rendered = format(value, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered or "0"


def _fixed_decimal(value: Decimal, decimal_places: int) -> str:
    quantum = Decimal(1).scaleb(-decimal_places)
    rounded = value.quantize(quantum, rounding=ROUND_HALF_UP)
    if rounded.is_zero():
        rounded = abs(rounded)
    return format(rounded, f".{decimal_places}f")


def _resolve(request: ReducerRequest) -> _ResolvedRequest:
    definition = METRIC_DEFINITIONS.get(request.metric_id)
    if definition is None:
        raise ReducerError(f"unsupported metric: {request.metric_id}")
    if not request.predeclared:
        raise ReducerError("metric reduction must be predeclared in the analysis plan")
    if request.reducer_id != definition.reducer_id:
        raise ReducerError(
            f"unsupported reducer {request.reducer_id!r} for metric {request.metric_id!r}"
        )
    if request.reducer_version != definition.reducer_version:
        raise ReducerError(
            f"unsupported reducer version {request.reducer_version!r} for "
            f"{request.reducer_id!r}"
        )

    unknown_parameters = set(request.parameters) - {"decimal_places"}
    if unknown_parameters:
        raise ReducerError(
            "unsupported reducer parameters: " + ", ".join(sorted(unknown_parameters))
        )
    raw_places = request.parameters.get("decimal_places", definition.decimal_places)
    try:
        decimal_places = int(raw_places)
    except (TypeError, ValueError) as exc:
        raise ReducerError(
            "decimal_places must be an integer from 0 through 12"
        ) from exc
    if isinstance(raw_places, bool) or not 0 <= decimal_places <= 12:
        raise ReducerError("decimal_places must be an integer from 0 through 12")

    inputs = tuple(sorted(request.inputs, key=lambda item: item.source_id))
    source_ids = [item.source_id for item in inputs]
    if len(source_ids) != len(set(source_ids)):
        raise ReducerError("duplicate source identities are not permitted")
    wrong_units = sorted(
        {item.units for item in inputs if item.units != definition.units}
    )
    if wrong_units:
        raise ReducerError(
            f"input units must be {definition.units!r}; received "
            + ", ".join(repr(item) for item in wrong_units)
        )
    return _ResolvedRequest(definition, inputs, decimal_places)


def _overall_eligibility(inputs: tuple[MetricInput, ...]) -> dict[str, Any]:
    correctness = all(item.eligibility.correctness for item in inputs)
    safety = all(item.eligibility.safety for item in inputs)
    eligible = correctness and safety
    return {
        "correctness": correctness,
        "safety": safety,
        "state": (
            EligibilityState.ELIGIBLE.value
            if eligible
            else EligibilityState.INELIGIBLE.value
        ),
        "eligible": eligible,
        "reason": (
            "all source observations passed both hard gates"
            if eligible
            else "one or more source observations failed a hard gate"
        ),
    }


def _missing_result(
    state: MissingnessState, reason: str, units: str
) -> dict[str, object]:
    return {
        "missingness": {"state": state.value, "reason": reason},
        "units": units,
    }


def _result(
    resolved: _ResolvedRequest, eligibility: Mapping[str, Any]
) -> dict[str, Any]:
    if not eligibility["eligible"]:
        return _missing_result(
            MissingnessState.NOT_APPLICABLE,
            "failed hard gates prohibit a scoring-eligible metric value",
            resolved.definition.units,
        )

    states = {item.missingness.state for item in resolved.inputs}
    if states != {MissingnessState.OBSERVED}:
        if len(states) != 1 or MissingnessState.OBSERVED in states:
            raise ReducerError(
                "unsupported mixed missingness pattern; no input may be silently discarded"
            )
        state = next(iter(states))
        reasons = sorted({item.missingness.reason for item in resolved.inputs})
        return _missing_result(state, " | ".join(reasons), resolved.definition.units)

    values = tuple(item.value for item in resolved.inputs)
    if any(value is None for value in values):
        raise ReducerError("observed inputs must contain Decimal values")
    exact_values = tuple(value for value in values if value is not None)
    try:
        if resolved.definition.reducer_id == "arithmetic_mean":
            reduced = sum(exact_values, Decimal(0)) / Decimal(len(exact_values))
        elif resolved.definition.reducer_id == "sum":
            reduced = sum(exact_values, Decimal(0))
        else:  # The registry is static, so reaching this branch is an implementation defect.
            raise ReducerError(
                f"unsupported reducer implementation: {resolved.definition.reducer_id}"
            )
    except (InvalidOperation, ZeroDivisionError) as exc:
        raise ReducerError("exact Decimal reduction failed") from exc

    if len(exact_values) == 1:
        reason = "one eligible observation reduced"
    elif len(exact_values) == 2:
        reason = "two eligible observations reduced"
    else:
        reason = f"{len(exact_values)} eligible observations reduced"
    return {
        "missingness": {
            "state": MissingnessState.OBSERVED.value,
            "reason": reason,
        },
        "value": _fixed_decimal(reduced, resolved.decimal_places),
        "units": resolved.definition.units,
    }


def reduce_metric(request: ReducerRequest) -> dict[str, Any]:
    """Reduce a predeclared metric and return a new frozen canonical receipt."""

    resolved = _resolve(request)
    eligibility = _overall_eligibility(resolved.inputs)
    result = _result(resolved, eligibility)
    receipt: dict[str, Any] = {
        "schema_version": "1.0.0",
        "record_kind": "metric-receipt",
        "study_id": request.study_id,
        "metric_id": request.metric_id,
        "source_kind": ReceiptSourceKind.DETERMINISTIC_ANALYZER.value,
        "source_references": [item.source_id for item in resolved.inputs],
        "inputs": [item.to_dict() for item in resolved.inputs],
        "method_contract": {
            "method_id": resolved.definition.reducer_id,
            "method_version": resolved.definition.reducer_version,
            "analysis_plan_id": request.analysis_plan_id,
            "predeclared": True,
            "configuration": {
                "decimal_places": str(resolved.decimal_places),
            },
            "input_selection": "all_declared_inputs",
            "input_order": "source_identity_ascending",
            "rounding": "decimal-round-half-up",
            "output_definition": resolved.definition.output_definition,
            "applicability": {
                "status": "applicable",
                "languages": ["language-neutral"],
                "domains": ["declared-observability-metric"],
            },
            "baseline": {
                "kind": "source_population",
                "description": "all immutable observations declared by the analysis plan",
            },
            "limitations": [
                "descriptive analyzer output cannot establish correctness or safety",
                "output applies only to the declared metric population and units",
            ],
        },
        "eligibility": eligibility,
        "result": result,
        "uncertainty_contribution": {
            "status": "not_computed",
            "reason": "uncertainty is computed by a separately predeclared aggregate reducer",
        },
    }
    receipt["id"] = make_observability_identity("metric-receipt", receipt)
    return receipt


def freeze_receipt(request: ReducerRequest) -> bytes:
    """Serialize the complete receipt, including identity, to deterministic UTF-8 bytes."""

    return json.dumps(
        reduce_metric(request),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


__all__ = (
    "METRIC_DEFINITIONS",
    "MetricDefinition",
    "MetricInput",
    "ReducerError",
    "ReducerRequest",
    "freeze_receipt",
    "reduce_metric",
)
