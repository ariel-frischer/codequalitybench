"""Normalize a Claude Code ``stream-json`` transcript into an ATIF trajectory.

mini-SWE-agent runs retain a native trajectory and its ATIF form. A Claude Code
stage retains its native ``claude-code.stream.jsonl``; this module derives the
same ATIF ``trajectory.json`` from it, so both harnesses can be read with one
tool. The native stream stays the record; the ATIF file is a reading aid.

One model response arrives as several ``assistant`` events sharing a message
id, one per content block. They become one agent step. Tool results arrive as
``user`` events and are attached to the step that made the call.
"""

from __future__ import annotations

import json
from typing import Any

from harbor.models.trajectories import (  # type: ignore[import-untyped]
    Agent,
    FinalMetrics,
    Metrics,
    Observation,
    ObservationResult,
    Step,
    ToolCall,
    Trajectory,
)

from codequalitybench.harnesses import CLAUDE_CODE

ATIF_VERSION = "ATIF-v1.5"


def _events(stdout: str) -> tuple[list[dict[str, Any]], int]:
    events: list[dict[str, Any]] = []
    skipped = 0
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        if isinstance(event, dict):
            events.append(event)
        else:
            skipped += 1
    return events, skipped


def _text(content: object) -> str:
    """Flatten a tool result's content (string or content blocks) to text."""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return "" if content is None else json.dumps(content, sort_keys=True)
    parts = []
    for block in content:
        if isinstance(block, dict) and isinstance(block.get("text"), str):
            parts.append(block["text"])
        else:
            parts.append(json.dumps(block, sort_keys=True))
    return "\n".join(parts)


def _count(usage: dict[str, Any], key: str) -> int:
    value = usage.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


class _AgentStep:
    """One model response under construction."""

    def __init__(self, message_id: object, model: object, parent: object) -> None:
        self.message_id = message_id
        self.model = model if isinstance(model, str) else None
        self.parent = parent if isinstance(parent, str) else None
        self.text: list[str] = []
        self.reasoning: list[str] = []
        self.calls: list[ToolCall] = []
        self.results: list[ObservationResult] = []
        self.usage: dict[str, Any] = {}

    def add(self, message: dict[str, Any]) -> None:
        usage = message.get("usage")
        if isinstance(usage, dict):
            # Repeated on every block of the same response; keep the last.
            self.usage = usage
        content = message.get("content")
        for block in content if isinstance(content, list) else ():
            if not isinstance(block, dict):
                continue
            kind = block.get("type")
            if kind == "text" and isinstance(block.get("text"), str):
                self.text.append(block["text"])
            elif kind == "thinking" and isinstance(block.get("thinking"), str):
                self.reasoning.append(block["thinking"])
            elif kind == "tool_use" and isinstance(block.get("id"), str):
                arguments = block.get("input")
                self.calls.append(
                    ToolCall(
                        tool_call_id=block["id"],
                        function_name=str(block.get("name")),
                        arguments=arguments if isinstance(arguments, dict) else {},
                    )
                )

    def step(self, step_id: int) -> Step:
        prompt = (
            _count(self.usage, "input_tokens")
            + _count(self.usage, "cache_read_input_tokens")
            + _count(self.usage, "cache_creation_input_tokens")
        )
        return Step(
            step_id=step_id,
            source="agent",
            model_name=self.model,
            message="\n".join(self.text),
            reasoning_content="\n".join(self.reasoning) or None,
            tool_calls=self.calls or None,
            observation=Observation(results=self.results) if self.results else None,
            metrics=Metrics(
                prompt_tokens=prompt,
                completion_tokens=_count(self.usage, "output_tokens"),
                cached_tokens=_count(self.usage, "cache_read_input_tokens"),
            )
            if self.usage
            else None,
            extra={"parent_tool_use_id": self.parent} if self.parent else None,
        )


def stream_to_atif(
    stdout: str, *, instruction: str, session_id: str, harness_version: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The ATIF trajectory of a stream-json transcript, and what it left out.

    Returns the trajectory as a JSON-ready mapping and a losslessness record.
    A transcript with no model response still yields the instruction step.
    """
    events, skipped = _events(stdout)
    model: str | None = None
    version = harness_version
    pending: list[_AgentStep] = []
    by_call: dict[str, _AgentStep] = {}
    unmatched_results = 0
    result: dict[str, Any] | None = None
    for event in events:
        kind = event.get("type")
        if kind == "system" and event.get("subtype") == "init":
            if isinstance(event.get("model"), str):
                model = event["model"]
            if isinstance(event.get("claude_code_version"), str):
                version = event["claude_code_version"]
        elif kind == "assistant" and isinstance(event.get("message"), dict):
            message = event["message"]
            message_id = message.get("id")
            current = pending[-1] if pending else None
            if (
                current is None
                or message_id is None
                or current.message_id != message_id
            ):
                current = _AgentStep(
                    message_id, message.get("model"), event.get("parent_tool_use_id")
                )
                pending.append(current)
            current.add(message)
            for call in current.calls:
                by_call.setdefault(call.tool_call_id, current)
        elif kind == "user" and isinstance(event.get("message"), dict):
            content = event["message"].get("content")
            for block in content if isinstance(content, list) else ():
                if not isinstance(block, dict) or block.get("type") != "tool_result":
                    continue
                owner = by_call.get(str(block.get("tool_use_id")))
                if owner is None:
                    unmatched_results += 1
                    continue
                owner.results.append(
                    ObservationResult(
                        source_call_id=str(block["tool_use_id"]),
                        content=_text(block.get("content")),
                        extra={"is_error": True} if block.get("is_error") else None,
                    )
                )
        elif kind == "result":
            result = event

    steps = [Step(step_id=1, source="user", message=instruction)]
    steps.extend(item.step(index) for index, item in enumerate(pending, start=2))
    metrics = [step.metrics for step in steps if step.metrics is not None]
    cost = None if result is None else result.get("total_cost_usd")
    trajectory = Trajectory(
        schema_version=ATIF_VERSION,
        session_id=session_id,
        agent=Agent(name=CLAUDE_CODE, version=version, model_name=model),
        steps=steps,
        final_metrics=FinalMetrics(
            total_prompt_tokens=sum(item.prompt_tokens or 0 for item in metrics),
            total_completion_tokens=sum(
                item.completion_tokens or 0 for item in metrics
            ),
            total_cached_tokens=sum(item.cached_tokens or 0 for item in metrics),
            total_cost_usd=float(cost)
            if isinstance(cost, int | float) and not isinstance(cost, bool)
            else None,
            total_steps=len(steps),
        ),
    )
    losslessness = {
        "format": "ATIF",
        "native": "claude-code.stream.jsonl",
        "native_retained_byte_for_byte": True,
        "normalizer": "factoryflowbench claude_code_trajectory",
        "unparsed_lines": skipped,
        "tool_results_without_a_call": unmatched_results,
        "not_carried": [
            "system and rate-limit events",
            "cache-write token counts (folded into prompt tokens)",
            "the final result event (see controller-summary.json)",
        ],
        "cost": "API-equivalent as reported by Claude Code; the gateway's own "
        "accounting in controller-summary.json is authoritative",
    }
    return trajectory.model_dump(mode="json", exclude_none=True), losslessness
