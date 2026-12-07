"""List API prices (USD per million tokens) from the installed pi-ai catalog.

The pi-ai model catalog is the single price source for every cost recorded at
list price: the agent broker's per-request accounting, repricing of retained
runs recorded before list pricing, and the report judge's cost guard. A request
is priced like pi-ai's ``calculateCost``: the tier is chosen by the request's
whole prompt (uncached input + cache reads + cache writes) and each token class
is billed at its own rate. Output tokens already include reasoning tokens.
Codex models newer than the installed catalog come from the broker's
``codex-published.json`` overlay, the same entries the broker prices with.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final

CODEX_CATALOG: Final = Path(
    "pilot/broker/node_modules/@earendil-works/pi-ai/dist/providers/data/"
    "openai-codex.json"
)
# Entries absent from the installed catalog: each names a ``catalogBase`` entry
# and overrides its id, name, window, maximum and price.
CODEX_PUBLISHED: Final = Path("pilot/broker/codex-published.json")
CODEX_CATALOG_API: Final = "openai-codex-responses"
CODEX_PROVIDER: Final = "openai-codex"
LIST_PRICING_BASIS: Final = "pi-ai-catalog-list"
_MILLION: Final = Decimal(1_000_000)
_CATALOG_FIELDS: Final = (
    ("input", "input_per_million"),
    ("output", "output_per_million"),
    ("cacheRead", "cache_read_per_million"),
    ("cacheWrite", "cache_write_per_million"),
)


class PriceUnavailable(ValueError):
    """The catalog has no complete list price for the model."""


@dataclass(frozen=True, slots=True)
class Rates:
    """One pricing tier, applied when the prompt exceeds ``above`` tokens."""

    above: int
    input: Decimal
    output: Decimal
    cache_read: Decimal
    cache_write: Decimal


@dataclass(frozen=True, slots=True)
class ModelPrices:
    """A model's list rates: the base tier (``above == 0``) and larger tiers."""

    tiers: tuple[Rates, ...]

    @classmethod
    def from_catalog_cost(cls, cost: object) -> ModelPrices:
        """Parse a pi-ai catalog ``cost`` object, including its ``tiers``."""
        if not isinstance(cost, Mapping):
            raise PriceUnavailable("catalog cost is missing")
        tiers = cost.get("tiers", [])
        if not isinstance(tiers, list):
            raise PriceUnavailable("catalog cost tiers are invalid")
        rows = [(0, cost)]
        for tier in tiers:
            above = tier.get("inputTokensAbove") if isinstance(tier, Mapping) else None
            if type(above) is not int or above <= 0:
                raise PriceUnavailable("catalog cost tier threshold is invalid")
            rows.append((above, tier))
        return cls._build(
            (above, *(row.get(field) for field, _ in _CATALOG_FIELDS))
            for above, row in rows
        )

    @classmethod
    def from_config(cls, value: object) -> ModelPrices:
        """Parse the ``list_pricing`` object recorded in a broker config."""
        if (
            not isinstance(value, Mapping)
            or set(value) != {"basis", "tiers"}
            or value["basis"] != LIST_PRICING_BASIS
            or not isinstance(value["tiers"], list)
        ):
            raise PriceUnavailable("recorded list pricing is invalid")
        keys = {"input_tokens_above", *(key for _, key in _CATALOG_FIELDS)}
        rows = []
        for tier in value["tiers"]:
            if not isinstance(tier, Mapping) or set(tier) != keys:
                raise PriceUnavailable("recorded list pricing tier is invalid")
            rows.append(
                (
                    tier["input_tokens_above"],
                    *(tier[key] for _, key in _CATALOG_FIELDS),
                )
            )
        return cls._build(rows)

    @classmethod
    def _build(cls, rows: Any) -> ModelPrices:
        tiers = []
        for above, *values in rows:
            if type(above) is not int or above < 0:
                raise PriceUnavailable("list price tier threshold is invalid")
            rates = []
            for value in values:
                if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                    raise PriceUnavailable("list price rate is missing")
                try:
                    rate = Decimal(str(value))
                except InvalidOperation:
                    raise PriceUnavailable("list price rate is invalid") from None
                if not rate.is_finite() or rate < 0:
                    raise PriceUnavailable("list price rate is invalid")
                rates.append(rate)
            tiers.append(Rates(above, *rates))
        tiers.sort(key=lambda item: item.above)
        if (
            not tiers
            or tiers[0].above != 0
            or len({t.above for t in tiers}) != len(tiers)
        ):
            raise PriceUnavailable("list price tiers are invalid")
        return cls(tuple(tiers))

    def to_config(self) -> dict[str, Any]:
        """The canonical ``list_pricing`` object recorded in broker configs."""
        return {
            "basis": LIST_PRICING_BASIS,
            "tiers": [
                {
                    "input_tokens_above": tier.above,
                    "input_per_million": format(tier.input, "f"),
                    "output_per_million": format(tier.output, "f"),
                    "cache_read_per_million": format(tier.cache_read, "f"),
                    "cache_write_per_million": format(tier.cache_write, "f"),
                }
                for tier in self.tiers
            ],
        }

    def tier(self, prompt_tokens: int) -> Rates:
        """The highest tier whose threshold the whole prompt exceeds."""
        return [t for t in self.tiers if t.above == 0 or prompt_tokens > t.above][-1]

    def request_cost(
        self,
        *,
        input_tokens: int,
        cached_input_tokens: int,
        cache_write_tokens: int,
        output_tokens: int,
    ) -> Decimal:
        """List cost of one request; ``input_tokens`` excludes both cache classes."""
        counts = (input_tokens, cached_input_tokens, cache_write_tokens, output_tokens)
        if any(type(count) is not int or count < 0 for count in counts):
            raise ValueError("request token counts must be non-negative integers")
        rates = self.tier(input_tokens + cached_input_tokens + cache_write_tokens)
        return (
            input_tokens * rates.input
            + cached_input_tokens * rates.cache_read
            + cache_write_tokens * rates.cache_write
            + output_tokens * rates.output
        ) / _MILLION


def repository_root() -> Path:
    return Path(__file__).resolve().parents[3]


def load_catalog_entry(model: str, repository: Path | None = None) -> Mapping[str, Any]:
    """The Codex catalog entry for ``model``, overlay entries included."""
    root = repository or repository_root()
    try:
        published = json.loads((root / CODEX_PUBLISHED).read_text(encoding="utf-8"))[
            "models"
        ].get(model)
        catalog = json.loads((root / CODEX_CATALOG).read_text(encoding="utf-8"))[
            CODEX_CATALOG_API
        ]
        if published is None:
            entry = catalog[f"chat:{model}"]
        else:
            overrides = dict(published)
            entry = {**catalog[f"chat:{overrides.pop('catalogBase')}"], **overrides}
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        raise PriceUnavailable(f"no catalog entry for model {model}") from error
    if not isinstance(entry, Mapping):
        raise PriceUnavailable(f"no catalog entry for model {model}")
    return entry


def load_model_prices(model: str, repository: Path | None = None) -> ModelPrices:
    """List rates of a Codex-route model from the installed pi-ai catalog."""
    return ModelPrices.from_catalog_cost(load_catalog_entry(model, repository)["cost"])


__all__ = [
    "CODEX_CATALOG",
    "CODEX_CATALOG_API",
    "CODEX_PROVIDER",
    "CODEX_PUBLISHED",
    "LIST_PRICING_BASIS",
    "ModelPrices",
    "PriceUnavailable",
    "Rates",
    "load_catalog_entry",
    "load_model_prices",
    "repository_root",
]
