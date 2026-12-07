"""Agent cost of one retained repository run, read from its own broker accounting.

A retained report input names each executed stage's evidence root in its
manifest (``evidence_links[].evidence.content.stages[].evidence_root``). The
broker writes ``broker-private/accounting-summary.json`` there with the stage
attempt's API-equivalent ``cost_usd``. The run's agent cost is the sum over
every executed stage. Judge cost is separate and never included.

A broker config that records ``list_pricing`` billed each request at the model's
catalog list price, so its ``cost_usd`` is used as recorded. Older brokers billed
every input token (cache reads included) at the conservative maximum-tier rate;
those stages are repriced at list from the audited per-request token counts
(``broker.audit.jsonl``) and the configured model's catalog rates, and the
result is marked ``repriced-at-list``.

Missing, incomplete, mismatched or out-of-root accounting makes the cost
unavailable with a reason; it never becomes zero. So do a missing model or
catalog price and an audit that disagrees with the summary's token totals. A
stage retried within the run is also unavailable, because only the final
attempt's accounting is linked.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Final

from codequalitybench.pilot.model_prices import (
    CODEX_PROVIDER,
    ModelPrices,
    PriceUnavailable,
    load_model_prices,
)

_PRIVATE = Path("broker-private")
_SUMMARY = _PRIVATE / "accounting-summary.json"
_CONFIG = _PRIVATE / "broker-config.json"
_AUDIT = _PRIVATE / "broker.audit.jsonl"
_MAX_SUMMARY_BYTES = 65_536
_MAX_AUDIT_BYTES = 64 * 1024 * 1024
RECORDED: Final = "recorded"
REPRICED: Final = "repriced-at-list"
# Audit token field -> accounting-summary usage field.
_TOKENS: Final = (
    "input_tokens",
    "cached_input_tokens",
    "cache_write_tokens",
    "output_tokens",
)


def _unavailable(reason: str) -> dict[str, Any]:
    return {"usd": None, "reason": reason, "basis": None}


def _evidence_roots(document: Mapping[str, Any]) -> dict[str, str] | None:
    """Stage ID to evidence root, or ``None`` when the input links no stages."""
    manifest = document.get("manifest")
    links = manifest.get("evidence_links") if isinstance(manifest, Mapping) else None
    roots: dict[str, str] = {}
    for link in links if isinstance(links, list) else []:
        evidence = link.get("evidence") if isinstance(link, Mapping) else None
        content = evidence.get("content") if isinstance(evidence, Mapping) else None
        stages = content.get("stages") if isinstance(content, Mapping) else None
        for stage in stages if isinstance(stages, list) else []:
            if not isinstance(stage, Mapping):
                continue
            stage_id, root = stage.get("stage_id"), stage.get("evidence_root")
            if (
                isinstance(stage_id, str)
                and isinstance(root, str)
                and roots.setdefault(stage_id, root) != root
            ):
                return None  # One stage cannot name two evidence roots.
    return roots or None


def _executed_stages(
    document: Mapping[str, Any],
) -> tuple[set[str], dict[str, str], bool]:
    """Attempted stages, each stage's final recorded run ID, and any retry."""
    outcome = document.get("outcome")
    stages = outcome.get("stages") if isinstance(outcome, Mapping) else None
    executed: set[str] = set()
    run_ids: dict[str, str] = {}
    retried = False
    for stage in stages if isinstance(stages, list) else []:
        if not isinstance(stage, Mapping) or not isinstance(stage.get("stage_id"), str):
            continue
        attempts = stage.get("stage_attempts")
        if not isinstance(attempts, Mapping):
            continue
        count = attempts.get("count")
        if isinstance(count, int) and count > 0:
            executed.add(stage["stage_id"])
            retried = retried or count > 1
        recorded = attempts.get("attempts")
        ids = [
            item["run_id"]
            for item in (recorded if isinstance(recorded, list) else [])
            if isinstance(item, Mapping) and isinstance(item.get("run_id"), str)
        ]
        if ids:
            run_ids[stage["stage_id"]] = ids[-1]
    return executed, run_ids, retried


def _same_run(summary_run: object, expected: str | None, run_id: str) -> bool:
    """A stage's accounting must name that stage's recorded run.

    Older inputs record no per-stage run; their accounting is then bound by the
    input's own evidence root and must at least name the same policy and task.
    """
    if not isinstance(summary_run, str):
        return False
    if expected is not None:
        return summary_run == expected
    return summary_run == run_id or (
        summary_run.rsplit("/", 1)[0] == run_id.rsplit("/", 1)[0] and "/" in run_id
    )


def _contained_file(path: Path, roots: Sequence[Path]) -> Path | None:
    if not path.is_absolute():
        return None
    current = Path(path.anchor)
    for component in path.parts[1:]:
        current /= component
        if current.is_symlink():
            return None
    if not path.is_file():
        return None
    resolved = path.resolve()
    if not any(resolved.is_relative_to(root.resolve()) for root in roots):
        return None
    return resolved


def _read_json(path: Path | None) -> Mapping[str, Any] | None:
    if path is None:
        return None
    try:
        if path.stat().st_size > _MAX_SUMMARY_BYTES:
            return None
        value = json.loads(path.read_bytes())
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, Mapping) else None


def _repriced(
    path: Path, config: Mapping[str, Any], summary: Mapping[str, Any]
) -> Decimal | str:
    """List cost of a stage recorded before list pricing, from its audit."""
    model = config.get("model")
    request = config.get("public_request")
    provider = request.get("provider") if isinstance(request, Mapping) else None
    if not isinstance(model, str) or not model:
        return "Agent model unrecorded"
    # Private-pilot configs predate the provider field; they used Codex OAuth.
    if provider not in (None, CODEX_PROVIDER):
        return "No list price for the agent's provider"
    try:
        prices = load_model_prices(model)
    except PriceUnavailable:
        return f"No list price for {model}"
    try:
        if path.stat().st_size > _MAX_AUDIT_BYTES:
            return "Agent audit unreadable"
        lines = path.read_bytes().splitlines()
    except OSError:
        return "Agent audit missing"
    totals = dict.fromkeys(_TOKENS, 0)
    cost = Decimal(0)
    for line in lines:
        try:
            event = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            return "Agent audit unreadable"
        if not isinstance(event, Mapping) or "input_tokens" not in event:
            continue
        values = [event.get(field) for field in _TOKENS]
        counts = [value for value in values if type(value) is int and value >= 0]
        if len(counts) != len(_TOKENS):
            return "Agent audit token counts missing"
        if event.get("response_model") != model:
            return "Agent audit names another model"
        for field, count in zip(_TOKENS, counts, strict=True):
            totals[field] += count
        cost += prices.request_cost(
            input_tokens=counts[0],
            cached_input_tokens=counts[1],
            cache_write_tokens=counts[2],
            output_tokens=counts[3],
        )
    usage = summary.get("usage")
    if not isinstance(usage, Mapping) or any(
        usage.get(field) != totals[field] for field in _TOKENS
    ):
        return "Agent audit disagrees with its accounting"
    return cost


def _stage_cost(
    root: str, run_id: str, expected: str | None, roots: Sequence[Path]
) -> tuple[Decimal, str] | str:
    """A stage's cost and its basis (recorded or repriced), else a reason."""
    path = _contained_file(Path(root) / _SUMMARY, roots)
    if path is None:
        return "Agent accounting missing or outside the served roots"
    summary = _read_json(path)
    if summary is None:
        return "Agent accounting unreadable"
    if not _same_run(summary.get("run_id"), expected, run_id):
        return "Agent accounting belongs to another run"
    if summary.get("accounting_status") != "complete":
        return "Agent accounting incomplete"
    try:
        cost = Decimal(str(summary.get("cost_usd")))
    except InvalidOperation:
        return "Agent cost missing"
    if not cost.is_finite() or cost < 0:
        return "Agent cost missing"
    config = _read_json(_contained_file(path.parent.parent / _CONFIG, roots))
    if config is None:
        return "Agent pricing record missing"
    if "list_pricing" in config:
        try:
            ModelPrices.from_config(config["list_pricing"])
        except PriceUnavailable:
            return "Agent pricing record invalid"
        return cost, RECORDED
    audit = _contained_file(path.parent.parent / _AUDIT, roots)
    if audit is None:
        return "Agent audit missing or outside the served roots"
    repriced = _repriced(audit, config, summary)
    return repriced if isinstance(repriced, str) else (repriced, REPRICED)


def retained_agent_cost(
    document: Mapping[str, Any], *, run_id: object, allowed_roots: Sequence[Path]
) -> dict[str, Any]:
    """API-equivalent agent cost (USD) of one run: ``{"usd", "reason", "basis"}``.

    ``document`` is the digest-verified saved report input; ``run_id`` is the
    registered run identity. Each stage's accounting must name the run ID the
    input records for that stage. ``basis`` is ``repriced-at-list`` when any
    stage was repriced from its audit, else ``recorded``.
    """
    if not isinstance(run_id, str) or not run_id:
        return _unavailable("Run identity unavailable")
    roots = _evidence_roots(document)
    if roots is None:
        return _unavailable("No retained agent accounting")
    executed, stage_runs, retried = _executed_stages(document)
    if retried:
        return _unavailable("A stage was retried; earlier attempts are not accounted")
    if not executed.issubset(roots):
        return _unavailable("Agent accounting missing for an executed stage")
    total = Decimal(0)
    basis = RECORDED
    for stage_id in sorted(roots):
        cost = _stage_cost(
            roots[stage_id], run_id, stage_runs.get(stage_id), allowed_roots
        )
        if isinstance(cost, str):
            return _unavailable(cost)
        total += cost[0]
        if cost[1] == REPRICED:
            basis = REPRICED
    return {"usd": float(total), "reason": "", "basis": basis}


__all__ = ["RECORDED", "REPRICED", "retained_agent_cost"]
