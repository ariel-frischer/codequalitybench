"""Independent idempotent reaper for exact expired Harbor EC2 ownership bindings."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from codequalitybench.aws_accounts import TARGET_ACCOUNT_ID
from codequalitybench.identity import make_identity

ATTEMPT_RESOURCE_TYPES = frozenset({"instance", "volume", "network-interface"})


class ReaperDenied(ValueError):
    """Raised when ownership or expiry observations are ambiguous."""


@dataclass(frozen=True, slots=True)
class OwnershipBinding:
    reaper_id: str
    permission_set_id: str
    account_id: str
    region: str
    owner: str
    study_id: str
    cell_id: str
    policy_id: str
    revision: str
    lifecycle_id: str
    cleanup_id: str

    def __post_init__(self) -> None:
        values = (
            self.reaper_id,
            self.permission_set_id,
            self.account_id,
            self.region,
            self.owner,
            self.study_id,
            self.cell_id,
            self.policy_id,
            self.revision,
            self.lifecycle_id,
            self.cleanup_id,
        )
        if any(not value for value in values):
            raise ReaperDenied(
                "every reaper ownership and permission binding is required"
            )
        if "*" in self.permission_set_id or self.owner == "*":
            raise ReaperDenied("wildcard reaper authority is prohibited")

    @property
    def required_tags(self) -> tuple[tuple[str, str], ...]:
        return (
            ("owner", self.owner),
            ("study", self.study_id),
            ("cell", self.cell_id),
            ("policy", self.policy_id),
            ("revision", self.revision),
            ("lifecycle", self.lifecycle_id),
            ("cleanup", self.cleanup_id),
        )


@dataclass(frozen=True, slots=True)
class ResourceObservation:
    resource_id: str
    account_id: str
    region: str
    expires_at: datetime
    resource_types: tuple[str, ...]
    tags: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if self.expires_at.tzinfo is None:
            raise ReaperDenied("resource expiry must be timezone-aware")
        if not self.resource_id or not self.resource_types:
            raise ReaperDenied("resource identity and resource classes are required")
        if len(set(self.resource_types)) != len(self.resource_types):
            raise ReaperDenied("resource classes must be unique")


@dataclass(frozen=True, slots=True)
class ReaperOutcome:
    reaper_id: str
    selected: tuple[str, ...]
    reaped: tuple[str, ...]
    skipped: tuple[str, ...]
    failures: tuple[tuple[str, str], ...]
    absence_receipts: tuple[tuple[str, str], ...]

    @property
    def identity(self) -> str:
        return make_identity(
            "reaper-outcome",
            {
                "reaper_id": self.reaper_id,
                "selected": list(self.selected),
                "reaped": list(self.reaped),
                "skipped": list(self.skipped),
                "failures": [list(item) for item in self.failures],
                "absence_receipts": [list(item) for item in self.absence_receipts],
            },
        )


def select_expired_owned(
    resources: Sequence[ResourceObservation],
    *,
    binding: OwnershipBinding,
    now: datetime,
) -> tuple[tuple[ResourceObservation, ...], tuple[str, ...]]:
    """Select only exact expired owned resources without broadening the query."""

    if now.tzinfo is None:
        raise ReaperDenied("reaper observation time must be timezone-aware")
    required = dict(binding.required_tags)
    selected: list[ResourceObservation] = []
    skipped: list[str] = []
    seen_ids: set[str] = set()
    for resource in resources:
        if resource.resource_id in seen_ids:
            raise ReaperDenied("duplicate resource observations are ambiguous")
        seen_ids.add(resource.resource_id)
        if (
            resource.account_id != binding.account_id
            or resource.region != binding.region
        ):
            skipped.append(resource.resource_id)
            continue
        if frozenset(resource.resource_types) != ATTEMPT_RESOURCE_TYPES:
            skipped.append(resource.resource_id)
            continue
        tag_map = dict(resource.tags)
        if len(tag_map) != len(resource.tags):
            raise ReaperDenied("duplicate ownership tags are ambiguous")
        matching = sum(tag_map.get(key) == value for key, value in required.items())
        if matching == 0:
            skipped.append(resource.resource_id)
            continue
        if tag_map != required:
            raise ReaperDenied("partially matching ownership tags fail closed")
        if resource.expires_at > now:
            skipped.append(resource.resource_id)
            continue
        selected.append(resource)
    selected.sort(key=lambda item: item.resource_id)
    skipped.sort()
    return tuple(selected), tuple(skipped)


@dataclass(frozen=True, slots=True)
class ReaperPorts:
    terminate: Callable[[ResourceObservation], bool]
    cleanup: Callable[[ResourceObservation], bool]
    observe_absence: Callable[[ResourceObservation], str | None]

    @classmethod
    def from_object(cls, value: object) -> ReaperPorts:
        methods: dict[str, Callable[..., object]] = {}
        for name in ("terminate", "cleanup", "observe_absence"):
            method = getattr(value, name, None)
            if not callable(method):
                raise ReaperDenied(f"missing reaper port: {name}")
            methods[name] = method
        return cls(
            terminate=methods["terminate"],  # type: ignore[arg-type]
            cleanup=methods["cleanup"],  # type: ignore[arg-type]
            observe_absence=methods["observe_absence"],  # type: ignore[arg-type]
        )


def run_reaper(
    *,
    resources: Sequence[ResourceObservation],
    binding: OwnershipBinding,
    now: datetime,
    ports: ReaperPorts,
    already_reaped: frozenset[str],
) -> ReaperOutcome:
    """Terminate, clean, and prove absence for exact selected resources once."""

    selected, initially_skipped = select_expired_owned(
        resources, binding=binding, now=now
    )
    reaped: list[str] = []
    skipped = list(initially_skipped)
    failures: list[tuple[str, str]] = []
    receipts: list[tuple[str, str]] = []
    for resource in selected:
        if resource.resource_id in already_reaped:
            skipped.append(resource.resource_id)
            continue
        if ports.terminate(resource) is not True:
            failures.append((resource.resource_id, "termination-failed"))
            continue
        if ports.cleanup(resource) is not True:
            failures.append((resource.resource_id, "cleanup-failed"))
            continue
        receipt = ports.observe_absence(resource)
        if not isinstance(receipt, str) or not receipt:
            failures.append((resource.resource_id, "absence-unverified"))
            continue
        reaped.append(resource.resource_id)
        receipts.append((resource.resource_id, receipt))
    return ReaperOutcome(
        reaper_id=binding.reaper_id,
        selected=tuple(item.resource_id for item in selected),
        reaped=tuple(sorted(reaped)),
        skipped=tuple(sorted(skipped)),
        failures=tuple(sorted(failures)),
        absence_receipts=tuple(sorted(receipts)),
    )


__all__ = [
    "ATTEMPT_RESOURCE_TYPES",
    "OwnershipBinding",
    "ReaperDenied",
    "ReaperOutcome",
    "ReaperPorts",
    "ResourceObservation",
    "run_reaper",
    "select_expired_owned",
]


PUBLIC_REAPER_RESOURCE_CLASSES = (
    "instance",
    "volume",
    "network-interface",
    "ephemeral-key",
    "security-group",
)
_PUBLIC_REAPER_RESOURCE_SET = frozenset(PUBLIC_REAPER_RESOURCE_CLASSES)
_PUBLIC_RESOURCE_PREFIXES = {
    "instance": "i-",
    "volume": "vol-",
    "network-interface": "eni-",
    "ephemeral-key": "key-",
    "security-group": "sg-",
}
_PUBLIC_REAPER_ORDER = {
    resource_class: index
    for index, resource_class in enumerate(PUBLIC_REAPER_RESOURCE_CLASSES)
}
_PUBLIC_EXPIRY_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class PublicReaperDenied(ValueError):
    """Raised when a public resource is ambiguous or outside exact scope."""


@dataclass(frozen=True, slots=True)
class PublicReaperBinding:
    """Immutable exact scope for one public smoke resource set."""

    reaper_id: str
    binding_id: str
    resource_set_id: str
    account_id: str
    region: str
    revision: str
    ownership_tags: tuple[tuple[str, str], ...]
    resource_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if any(
            not isinstance(value, str) or not value
            for value in (
                self.reaper_id,
                self.binding_id,
                self.resource_set_id,
                self.account_id,
                self.region,
                self.revision,
            )
        ):
            raise PublicReaperDenied("all public reaper bindings are required")
        if self.account_id != TARGET_ACCOUNT_ID or self.region != "us-east-1":
            raise PublicReaperDenied("public reaper scope is account and region bound")
        if len(self.revision) != 40 or any(
            char not in "0123456789abcdef" for char in self.revision
        ):
            raise PublicReaperDenied("public reaper revision must be immutable")
        if not self.resource_ids or len(set(self.resource_ids)) != len(
            self.resource_ids
        ):
            raise PublicReaperDenied("public resource identifiers must be unique")
        if len(dict(self.ownership_tags)) != len(self.ownership_tags):
            raise PublicReaperDenied("duplicate ownership tags are ambiguous")
        if set(dict(self.ownership_tags)) != {
            "FactoryFlowBenchOwner",
            "FactoryFlowBenchPurpose",
            "FactoryFlowBenchExpiresAt",
        }:
            raise PublicReaperDenied(
                "the complete owner-purpose-expiry tuple is required"
            )
        if any(
            not isinstance(key, str) or not isinstance(value, str) or not value
            for key, value in self.ownership_tags
        ):
            raise PublicReaperDenied("ownership tags must be exact strings")
        try:
            datetime.strptime(
                dict(self.ownership_tags)["FactoryFlowBenchExpiresAt"],
                _PUBLIC_EXPIRY_FORMAT,
            ).replace(tzinfo=UTC)
        except ValueError as exc:
            raise PublicReaperDenied(
                "expiry ownership tag must be UTC RFC3339"
            ) from exc

    @property
    def expires_at(self) -> datetime:
        return datetime.strptime(
            dict(self.ownership_tags)["FactoryFlowBenchExpiresAt"],
            _PUBLIC_EXPIRY_FORMAT,
        ).replace(tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class PublicResourceObservation:
    """One exact-scope observation with attachment provenance."""

    resource_id: str
    resource_class: str
    binding_id: str
    account_id: str
    region: str
    expires_at: datetime
    tags: tuple[tuple[str, str], ...]
    attached_resource_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if any(
            not isinstance(value, str) or not value
            for value in (
                self.resource_id,
                self.resource_class,
                self.binding_id,
                self.account_id,
                self.region,
            )
        ):
            raise PublicReaperDenied("public resource identity is required")
        if self.expires_at.tzinfo is None:
            raise PublicReaperDenied("public resource expiry must be timezone-aware")
        if not isinstance(self.attached_resource_ids, tuple) or len(
            set(self.attached_resource_ids)
        ) != len(self.attached_resource_ids):
            raise PublicReaperDenied("attachment provenance must be unique")

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> PublicResourceObservation:
        required = {
            "resource_id",
            "resource_class",
            "binding_id",
            "account_id",
            "region",
            "expires_at",
            "tags",
        }
        if not required <= set(value):
            raise PublicReaperDenied("public resource observation is incomplete")
        expiry = value["expires_at"]
        if isinstance(expiry, str):
            try:
                expiry = datetime.fromisoformat(expiry)
            except ValueError as exc:
                raise PublicReaperDenied("public resource expiry is invalid") from exc
        tags = value["tags"]
        if isinstance(tags, Mapping):
            tags = tuple(sorted((str(key), str(item)) for key, item in tags.items()))
        attached = value.get("attached_resource_ids", ())
        if isinstance(attached, list):
            attached = tuple(attached)
        if not isinstance(tags, tuple) or not isinstance(attached, tuple):
            raise PublicReaperDenied("public resource observation arrays are invalid")
        return cls(
            resource_id=str(value["resource_id"]),
            resource_class=str(value["resource_class"]),
            binding_id=str(value["binding_id"]),
            account_id=str(value["account_id"]),
            region=str(value["region"]),
            expires_at=expiry,  # type: ignore[arg-type]
            tags=tags,  # type: ignore[arg-type]
            attached_resource_ids=attached,  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class PublicReaperOutcome:
    reaper_id: str
    selected: tuple[str, ...]
    reaped: tuple[str, ...]
    skipped: tuple[str, ...]
    failures: tuple[tuple[str, str], ...]
    absence_receipts: tuple[tuple[str, str], ...]

    @property
    def identity(self) -> str:
        return make_identity(
            "public-smoke-reaper-outcome",
            {
                "reaper_id": self.reaper_id,
                "selected": list(self.selected),
                "reaped": list(self.reaped),
                "skipped": list(self.skipped),
                "failures": [list(item) for item in self.failures],
                "absence_receipts": [list(item) for item in self.absence_receipts],
            },
        )


def _public_resource_is_ambiguous(
    resource: PublicResourceObservation,
    *,
    binding: PublicReaperBinding,
) -> bool:
    required = dict(binding.ownership_tags)
    observed = dict(resource.tags)
    matching = sum(observed.get(key) == value for key, value in required.items())
    if matching == 0:
        return False
    if observed != required:
        raise PublicReaperDenied("partial or conflicting ownership tags fail closed")
    if resource.binding_id != binding.binding_id:
        raise PublicReaperDenied("ownership binding mismatch is ambiguous")
    if resource.expires_at != binding.expires_at:
        raise PublicReaperDenied("resource expiry does not match the immutable tag")
    expected_prefix = _PUBLIC_RESOURCE_PREFIXES.get(resource.resource_class)
    if expected_prefix is None:
        return True
    if not resource.resource_id.startswith(expected_prefix):
        raise PublicReaperDenied("resource class and identifier disagree")
    instance_ids = tuple(
        resource_id
        for resource_id in binding.resource_ids
        if resource_id.startswith("i-")
    )
    if len(instance_ids) != 1:
        raise PublicReaperDenied("public resource set must have one exact instance")
    if resource.resource_class in {"volume", "network-interface"} and (
        resource.attached_resource_ids != instance_ids
    ):
        raise PublicReaperDenied("attached dependency provenance is ambiguous")
    if (
        resource.resource_class in {"instance", "ephemeral-key", "security-group"}
        and resource.attached_resource_ids
    ):
        raise PublicReaperDenied("unexpected attachment provenance is ambiguous")
    return False


def select_expired_public_resources(
    resources: Sequence[PublicResourceObservation | Mapping[str, object]],
    *,
    binding: PublicReaperBinding,
    now: datetime,
) -> tuple[tuple[PublicResourceObservation, ...], tuple[str, ...]]:
    """Select only the exact expired five-class public resource set."""

    if now.tzinfo is None:
        raise PublicReaperDenied("public reaper observation time must be aware")
    normalized = tuple(
        resource
        if isinstance(resource, PublicResourceObservation)
        else PublicResourceObservation.from_dict(resource)
        for resource in resources
    )
    seen: set[str] = set()
    selected: list[PublicResourceObservation] = []
    skipped: list[str] = []
    permitted = set(binding.resource_ids)
    for resource in normalized:
        if resource.resource_id in seen:
            raise PublicReaperDenied(
                "duplicate public resource observations are ambiguous"
            )
        seen.add(resource.resource_id)
        if (
            resource.account_id != binding.account_id
            or resource.region != binding.region
        ):
            skipped.append(resource.resource_id)
            continue
        if resource.resource_id not in permitted:
            skipped.append(resource.resource_id)
            continue
        if resource.resource_class not in _PUBLIC_REAPER_RESOURCE_SET:
            skipped.append(resource.resource_id)
            continue
        if _public_resource_is_ambiguous(resource, binding=binding):
            skipped.append(resource.resource_id)
            continue
        required = dict(binding.ownership_tags)
        observed = dict(resource.tags)
        if observed != required:
            if not any(key in observed for key in required):
                skipped.append(resource.resource_id)
                continue
            raise PublicReaperDenied("ownership tuple is incomplete")
        if resource.expires_at > now:
            skipped.append(resource.resource_id)
            continue
        selected.append(resource)
    selected.sort(
        key=lambda item: (_PUBLIC_REAPER_ORDER[item.resource_class], item.resource_id)
    )
    skipped.sort()
    return tuple(selected), tuple(skipped)


@dataclass(frozen=True, slots=True)
class PublicReaperPorts:
    terminate: Callable[[PublicResourceObservation], bool]
    cleanup: Callable[[PublicResourceObservation], bool]
    observe_absence: Callable[[PublicResourceObservation], str | None]

    @classmethod
    def from_object(cls, value: object) -> PublicReaperPorts:
        methods: dict[str, Callable[..., object]] = {}
        for name in ("terminate", "cleanup", "observe_absence"):
            method = getattr(value, name, None)
            if not callable(method):
                raise PublicReaperDenied(f"missing public reaper port: {name}")
            methods[name] = method
        return cls(
            terminate=methods["terminate"],  # type: ignore[arg-type]
            cleanup=methods["cleanup"],  # type: ignore[arg-type]
            observe_absence=methods["observe_absence"],  # type: ignore[arg-type]
        )


def run_public_reaper(
    *,
    resources: Sequence[PublicResourceObservation | Mapping[str, object]],
    binding: PublicReaperBinding,
    now: datetime,
    ports: PublicReaperPorts,
    already_reaped: frozenset[str],
) -> PublicReaperOutcome:
    """Reap exact expired resources once, preserving residual failures."""

    selected, initially_skipped = select_expired_public_resources(
        resources, binding=binding, now=now
    )
    reaped: list[str] = []
    skipped = list(initially_skipped)
    failures: list[tuple[str, str]] = []
    receipts: list[tuple[str, str]] = []
    for resource in selected:
        if resource.resource_id in already_reaped:
            skipped.append(resource.resource_id)
            continue
        try:
            if (
                resource.resource_class == "instance"
                and ports.terminate(resource) is not True
            ):
                failures.append((resource.resource_id, "termination-failed"))
                continue
            if ports.cleanup(resource) is not True:
                failures.append((resource.resource_id, "cleanup-failed"))
                continue
            receipt = ports.observe_absence(resource)
        except Exception:  # noqa: BLE001 - a port defect is typed residual evidence
            failures.append((resource.resource_id, "port-failed"))
            continue
        if not isinstance(receipt, str) or not receipt:
            failures.append((resource.resource_id, "absence-unverified"))
            continue
        reaped.append(resource.resource_id)
        receipts.append((resource.resource_id, receipt))
    return PublicReaperOutcome(
        reaper_id=binding.reaper_id,
        selected=tuple(item.resource_id for item in selected),
        reaped=tuple(sorted(reaped)),
        skipped=tuple(sorted(skipped)),
        failures=tuple(sorted(failures)),
        absence_receipts=tuple(sorted(receipts)),
    )


select_expired_owned_public = select_expired_public_resources
run_reaper_public = run_public_reaper
PublicSmokeReaperBinding = PublicReaperBinding
PublicSmokeResourceObservation = PublicResourceObservation
select_exact_public_resources = select_expired_public_resources
run_exact_public_reaper = run_public_reaper

__all__ += [
    "PUBLIC_REAPER_RESOURCE_CLASSES",
    "PublicReaperBinding",
    "PublicReaperDenied",
    "PublicReaperOutcome",
    "PublicReaperPorts",
    "PublicResourceObservation",
    "PublicSmokeReaperBinding",
    "PublicSmokeResourceObservation",
    "run_exact_public_reaper",
    "run_public_reaper",
    "run_reaper_public",
    "select_exact_public_resources",
    "select_expired_owned_public",
    "select_expired_public_resources",
]
