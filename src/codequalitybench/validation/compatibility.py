from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from codequalitybench.identity import IDENTITY_RE, verify_identity


class CompatibilityContractError(ValueError):
    """Raised when the compatibility matrix or translation evidence is invalid."""


@dataclass(frozen=True)
class CompatibilityDecision:
    accepted: bool
    translation: str | None = None
    diagnostic_code: str | None = None
    reason: str | None = None
    warnings: tuple[str, ...] = ()
    unconsumed_optional_diagnostics: tuple[str, ...] = ()


def _pairs(matrix: Mapping[str, Any], disposition: str) -> list[Mapping[str, Any]]:
    value = matrix.get(disposition)
    if not isinstance(value, list) or not all(
        isinstance(item, Mapping) for item in value
    ):
        raise CompatibilityContractError(f"{disposition} must be a list of objects")
    return value


def validate_compatibility_matrix(matrix: Mapping[str, Any]) -> None:
    """Validate that every compatibility decision is explicit and unambiguous."""

    if matrix.get("mixed_version_default") != "reject_unless_explicitly_listed":
        raise CompatibilityContractError("mixed versions must fail closed by default")
    code = matrix.get("deterministic_failure_code")
    if not isinstance(code, str) or not code:
        raise CompatibilityContractError("deterministic_failure_code is required")

    seen: set[tuple[str, str]] = set()
    for disposition in ("supported", "rejected"):
        for pair in _pairs(matrix, disposition):
            producer = pair.get("producer")
            consumer = pair.get("consumer")
            if not isinstance(producer, str) or not isinstance(consumer, str):
                raise CompatibilityContractError(
                    f"{disposition} pairs require producer and consumer strings"
                )
            key = (producer, consumer)
            if key in seen:
                raise CompatibilityContractError(
                    f"duplicate compatibility pair: {producer} -> {consumer}"
                )
            seen.add(key)
            if disposition == "rejected" and not isinstance(pair.get("reason"), str):
                raise CompatibilityContractError("rejected pairs require a reason")
            translation = pair.get("translation")
            if translation is not None and (
                disposition != "supported" or not isinstance(translation, str)
            ):
                raise CompatibilityContractError(
                    "translations must be named strings on supported pairs"
                )


def _validate_translation_provenance(
    provenance: Mapping[str, Any] | None, translation: str
) -> None:
    if provenance is None:
        raise CompatibilityContractError(
            "governed translation requires immutable translation provenance"
        )
    source_id = provenance.get("source_id")
    target_id = provenance.get("target_id")
    if (
        not isinstance(source_id, str)
        or IDENTITY_RE.fullmatch(source_id) is None
        or not isinstance(target_id, str)
        or IDENTITY_RE.fullmatch(target_id) is None
        or provenance.get("translation") != translation
        or not verify_identity(provenance, expected_kind="schema-translation")
    ):
        raise CompatibilityContractError(
            "translation provenance must bind immutable source and target identities"
        )


def evaluate_compatibility(
    matrix: Mapping[str, Any],
    *,
    producer: str,
    consumer: str,
    translation_provenance: Mapping[str, Any] | None = None,
) -> CompatibilityDecision:
    """Return one deterministic compatibility decision from the canonical matrix."""

    validate_compatibility_matrix(matrix)
    for pair in _pairs(matrix, "supported"):
        if pair["producer"] == producer and pair["consumer"] == consumer:
            translation = pair.get("translation")
            if isinstance(translation, str):
                _validate_translation_provenance(translation_provenance, translation)
            return CompatibilityDecision(accepted=True, translation=translation)
    for pair in _pairs(matrix, "rejected"):
        if pair["producer"] == producer and pair["consumer"] == consumer:
            return CompatibilityDecision(
                accepted=False,
                diagnostic_code=str(matrix["deterministic_failure_code"]),
                reason=str(pair["reason"]),
            )
    return CompatibilityDecision(
        accepted=False,
        diagnostic_code=str(matrix["deterministic_failure_code"]),
        reason=str(matrix["mixed_version_default"]),
    )


_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_OBSERVABILITY_COMPONENTS = (
    "producer",
    "consumer",
    "schema",
    "reducer",
    "receipt",
    "report",
    "profile",
    "bundle",
    "adapter",
)
_OBSERVABILITY_DISPOSITIONS = {
    "supported",
    "lossy",
    "restricted_reference",
    "ambiguous",
    "unknown",
    "rejected",
    "unsupported",
    "metadata_only",
}


def validate_observability_compatibility_matrix(
    matrix: Mapping[str, Any],
) -> None:
    """Validate the explicit, versioned observability compatibility policy."""

    if matrix.get("mixed_version_default") != "reject_unless_explicitly_listed":
        raise CompatibilityContractError(
            "observability mixed versions must fail closed by default"
        )
    failure_code = matrix.get("deterministic_failure_code")
    if not isinstance(failure_code, str) or not failure_code:
        raise CompatibilityContractError(
            "observability deterministic_failure_code is required"
        )

    required = matrix.get("required_components")
    if (
        not isinstance(required, list)
        or not required
        or not all(isinstance(item, str) and item for item in required)
        or len(set(required)) != len(required)
    ):
        raise CompatibilityContractError(
            "observability required_components must be unique strings"
        )
    if tuple(required) != _OBSERVABILITY_COMPONENTS:
        raise CompatibilityContractError(
            "observability required_components must include producer, consumer, "
            "schema, reducer, receipt, report, profile, bundle, and adapter in order"
        )
    version = matrix.get("version")
    if not isinstance(version, str) or _SEMVER_RE.fullmatch(version) is None:
        raise CompatibilityContractError(
            "observability compatibility matrix version must be semantic"
        )
    if matrix.get("adapter_receipt_kind") != "pilot-adapter-receipt":
        raise CompatibilityContractError(
            "observability adapter_receipt_kind must be pilot-adapter-receipt"
        )
    supported_versions = matrix.get("supported_versions")
    if not isinstance(supported_versions, Mapping):
        raise CompatibilityContractError(
            "observability supported_versions must be an object"
        )
    if set(supported_versions) != set(required):
        raise CompatibilityContractError(
            "observability supported_versions must exactly cover required_components"
        )
    for component in required:
        versions = supported_versions.get(component)
        if (
            not isinstance(versions, list)
            or not versions
            or not all(
                isinstance(version, str) and _SEMVER_RE.fullmatch(version)
                for version in versions
            )
            or len(set(versions)) != len(versions)
        ):
            raise CompatibilityContractError(
                f"observability supported versions are invalid for {component}"
            )

    optional = matrix.get("optional_diagnostics", [])
    if not isinstance(optional, list) or not all(
        isinstance(item, str) and item for item in optional
    ):
        raise CompatibilityContractError(
            "observability optional_diagnostics must be strings"
        )

    mixed = matrix.get("explicit_mixed_versions", [])
    if not isinstance(mixed, list) or not all(
        isinstance(item, Mapping) for item in mixed
    ):
        raise CompatibilityContractError(
            "observability explicit_mixed_versions must be a list of objects"
        )
    for entry in mixed:
        if not all(
            isinstance(entry.get(key), str)
            for key in ("component", "producer", "consumer")
        ):
            raise CompatibilityContractError(
                "observability mixed-version entries require component versions"
            )
        if entry["component"] not in required:
            raise CompatibilityContractError(
                "observability mixed-version component must be required"
            )
        if not _SEMVER_RE.fullmatch(entry["producer"]) or not _SEMVER_RE.fullmatch(
            entry["consumer"]
        ):
            raise CompatibilityContractError(
                "observability mixed-version entries require semantic versions"
            )


def _observability_failure(
    matrix: Mapping[str, Any], reason: str
) -> CompatibilityDecision:
    return CompatibilityDecision(
        accepted=False,
        diagnostic_code=str(matrix["deterministic_failure_code"]),
        reason=reason,
    )


def _validate_adapter_receipt(receipt: Mapping[str, Any]) -> str | None:
    """Return a safe failure reason for an adapted-evidence receipt."""

    if not verify_identity(receipt, expected_kind="pilot-adapter-receipt"):
        return "adapted evidence requires a valid adapter receipt identity"
    if receipt.get("record_kind") != "pilot-adapter-receipt":
        return "adapted evidence requires a pilot adapter receipt"
    if receipt.get("schema_version") != "1.0.0":
        return "adapted evidence uses an unsupported receipt schema version"
    disposition = receipt.get("disposition")
    if disposition not in _OBSERVABILITY_DISPOSITIONS:
        return "adapted evidence has an unsupported adapter disposition"

    adapted_view_id = receipt.get("adapted_view_id")
    if adapted_view_id is None:
        return "adapted evidence requires an adapted view identity"
    if not isinstance(adapted_view_id, str):
        return "adapted evidence requires a valid adapted view identity"
    match = IDENTITY_RE.fullmatch(adapted_view_id)
    if match is None:
        return "adapted evidence requires a valid adapted view identity"
    if match.group("kind") != "pilot-adapted-view":
        return "adapted evidence cannot use a native record identity"
    source = receipt.get("source")
    if not isinstance(source, Mapping):
        return "adapted evidence requires immutable legacy source metadata"
    if not isinstance(source.get("path"), str) or not isinstance(
        source.get("checksum"), str
    ):
        return "adapted evidence requires immutable legacy source metadata"
    return None


def evaluate_observability_compatibility(
    matrix: Mapping[str, Any],
    *,
    producer_versions: Mapping[str, str],
    consumer_versions: Mapping[str, str],
    unknown_required_semantics: Iterable[str] = (),
    optional_diagnostics: Iterable[str] = (),
    adapted: bool = False,
    adapter_receipt: Mapping[str, Any] | None = None,
) -> CompatibilityDecision:
    """Evaluate observability component versions without inferring missing evidence.

    Every required component must be present on both sides and use an explicitly
    supported version. Mixed versions are rejected unless the matrix explicitly
    lists that exact component pair. Adapted legacy evidence additionally needs a
    content-addressed adapter receipt and a distinct adapted-view identity.
    """

    validate_observability_compatibility_matrix(matrix)
    required = tuple(matrix["required_components"])
    unknown = tuple(unknown_required_semantics)
    if unknown:
        return _observability_failure(
            matrix,
            "unknown required semantics: " + ", ".join(unknown),
        )

    supported_versions = matrix["supported_versions"]
    for component in required:
        producer = producer_versions.get(component)
        consumer = consumer_versions.get(component)
        if producer is None or consumer is None:
            return _observability_failure(
                matrix, f"missing required version: {component}"
            )
        if not isinstance(producer, str) or not _SEMVER_RE.fullmatch(producer):
            return _observability_failure(
                matrix, f"invalid producer version for {component}"
            )
        if not isinstance(consumer, str) or not _SEMVER_RE.fullmatch(consumer):
            return _observability_failure(
                matrix, f"invalid consumer version for {component}"
            )
        supported = supported_versions[component]
        if producer not in supported:
            return _observability_failure(
                matrix, f"unsupported producer version for {component}: {producer}"
            )
        if consumer not in supported:
            return _observability_failure(
                matrix, f"unsupported consumer version for {component}: {consumer}"
            )
        if producer == consumer:
            continue

        explicitly_listed = any(
            entry["component"] == component
            and entry["producer"] == producer
            and entry["consumer"] == consumer
            for entry in matrix.get("explicit_mixed_versions", [])
        )
        if not explicitly_listed:
            return _observability_failure(
                matrix,
                f"incompatible {component} versions: {producer} -> {consumer}",
            )

    warnings: list[str] = []
    optional_names = tuple(optional_diagnostics)
    known_optional = set(matrix.get("optional_diagnostics", ()))
    unconsumed = tuple(name for name in optional_names if name not in known_optional)
    warnings.extend(f"unconsumed optional diagnostic: {name}" for name in unconsumed)

    if adapted:
        if adapter_receipt is None:
            return _observability_failure(
                matrix, "adapted evidence requires a valid adapter receipt"
            )
        failure = _validate_adapter_receipt(adapter_receipt)
        if failure is not None:
            return _observability_failure(matrix, failure)
        if adapter_receipt.get("adapter_version") != producer_versions.get("adapter"):
            return _observability_failure(
                matrix,
                "adapter receipt version does not match producer adapter version",
            )
        if adapter_receipt.get("disposition") not in {"supported", "lossy"}:
            return _observability_failure(
                matrix,
                "adapter disposition does not provide an adapted view",
            )

    return CompatibilityDecision(
        accepted=True,
        warnings=tuple(warnings),
        unconsumed_optional_diagnostics=unconsumed,
    )
