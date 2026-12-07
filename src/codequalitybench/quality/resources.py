"""Source-specific retained resource observations without hidden aggregation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ResourceObservation:
    source: str
    value: dict[str, int | float] | None
    status: str
    units: dict[str, str]
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ResourceAnalysis:
    observations: tuple[ResourceObservation, ...]
    disagreements: tuple[str, ...]
    limitations: tuple[str, ...]


def _observe(source: str, document: dict[str, Any] | None) -> ResourceObservation:
    if not isinstance(document, dict):
        return ResourceObservation(
            source, None, "unavailable", {}, ("source evidence unavailable",)
        )
    values = {
        key: value
        for key, value in sorted(document.items())
        if key != "outcome_id"
        and isinstance(value, int | float)
        and not isinstance(value, bool)
    }
    units = {
        key: (
            "seconds"
            if key.endswith("seconds")
            else "bytes"
            if key.endswith("bytes")
            else "count"
        )
        for key in values
    }
    return ResourceObservation(source, values, "observed", units)


def analyze_resources(
    *,
    model: dict[str, Any] | None,
    controller: dict[str, Any] | None,
    broker: dict[str, Any] | None,
    runtime: dict[str, Any] | None,
) -> ResourceAnalysis:
    observations = tuple(
        _observe(name, document)
        for name, document in sorted(
            (
                ("model", model),
                ("controller", controller),
                ("broker", broker),
                ("runtime", runtime),
            )
        )
    )
    disagreements: list[str] = []
    observed = {item.source: item.value or {} for item in observations}
    controller_requests = observed["controller"].get("requests")
    broker_requests = observed["broker"].get("provider_requests_observed")
    if (
        controller_requests is not None
        and broker_requests is not None
        and controller_requests != broker_requests
    ):
        disagreements.append(
            f"controller requests={controller_requests} differs from broker requests={broker_requests}"
        )
    limitations = ("resource sources are not summed or silently reconciled",)
    return ResourceAnalysis(observations, tuple(disagreements), limitations)
