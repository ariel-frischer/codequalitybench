from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from codequalitybench.pilot.evidence import Usage


@dataclass(frozen=True)
class BrokerModelConfig:
    model_name: str = "gpt-5.6-luna"
    reasoning_effort: str = "max"
    provider: str = "openai-codex"
    broker_library: str = "@earendil-works/pi-ai@0.84.3"


class OAuthBrokerModel:
    """mini-SWE v2 Model protocol backed only by the local trusted broker."""

    def __init__(
        self,
        *,
        client: Any,
        model_name: str = "gpt-5.6-luna",
        reasoning_effort: str = "max",
        provider: str = "openai-codex",
    ) -> None:
        self.client = client
        self.config = BrokerModelConfig(
            model_name=model_name,
            reasoning_effort=reasoning_effort,
            provider=provider,
        )
        self.usage = Usage(input=0, cache_read=0, cache_write=0, output=0, reasoning=0)
        self._reasoning_statuses: set[str] = set()

    def query(self, messages: list[dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
        del kwargs
        prepared = [
            {key: value for key, value in message.items() if key != "extra"}
            for message in messages
        ]
        response = self.client.complete(prepared)
        status = response.get("reasoning_status")
        self._reasoning_statuses.add(
            status
            if status in ("reported_in_raw_terminal_usage", "reported_by_pi_ai_0.84.3")
            else "unavailable"
        )
        tool_calls = [
            {
                "id": call["id"],
                "type": "function",
                "function": {
                    "name": call["name"],
                    "arguments": call["arguments"],
                },
            }
            for call in response.get("tool_calls", [])
        ]
        actions = [call["arguments"] for call in response.get("tool_calls", [])]
        current = response.get("usage") or {}
        self.usage = Usage(
            input=self.usage.input + int(current.get("input", 0)),
            cache_read=self.usage.cache_read + int(current.get("cache_read", 0)),
            cache_write=self.usage.cache_write + int(current.get("cache_write", 0)),
            output=self.usage.output + int(current.get("output", 0)),
            reasoning=self.usage.reasoning + int(current.get("reasoning", 0)),
        )
        safe_response = {
            key: response.get(key)
            for key in (
                "response_id",
                "usage",
                "latency_ms",
                "provider_retry_count",
            )
        }
        return {
            "role": "assistant",
            "content": response.get("content", ""),
            "tool_calls": tool_calls,
            "extra": {
                "actions": actions,
                "response": safe_response,
                "usage": current,
                "cost": float((response.get("cost") or {}).get("total", 0.0)),
                "timestamp": time.time(),
            },
        }

    def format_message(self, **kwargs: Any) -> dict[str, Any]:
        return dict(kwargs)

    def format_observation_messages(
        self,
        message: dict[str, Any],
        outputs: list[dict[str, Any]],
        template_vars: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        del template_vars
        calls = message.get("tool_calls", [])
        if not calls and not outputs:
            return [
                {
                    "role": "user",
                    "content": (
                        "No bash action was supplied. A text-only summary does not submit "
                        "the task. Continue using the bash tool, or, if finished, call bash "
                        "with the exact standalone command "
                        "`echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT`. "
                        "Do not combine that command with tests or other output."
                    ),
                }
            ]
        observations: list[dict[str, Any]] = []
        for call, output in zip(calls, outputs, strict=True):
            content = (
                f"<returncode>{output['returncode']}</returncode>\n"
                f"<output>\n{output['output']}</output>"
            )
            observations.append(
                {
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "name": call["function"]["name"],
                    "content": content,
                }
            )
        return observations

    def get_template_vars(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "model_name": self.config.model_name,
            "reasoning_effort": self.config.reasoning_effort,
        } | kwargs

    def serialize(self) -> dict[str, Any]:
        reasoning_status = "unavailable"
        if len(self._reasoning_statuses) == 1:
            reasoning_status = next(iter(self._reasoning_statuses))
        elif len(self._reasoning_statuses) > 1:
            reasoning_status = "mixed_or_missing"
        return {
            "info": {
                "config": {
                    "model": {
                        "model_name": self.config.model_name,
                        "reasoning_effort": self.config.reasoning_effort,
                        "provider": self.config.provider,
                        "broker_library": self.config.broker_library,
                    },
                    "model_type": "codequalitybench.pilot.model.BrokerModel",
                },
                "usage": {
                    "input": self.usage.input,
                    "cache_read": self.usage.cache_read,
                    "cache_write": self.usage.cache_write,
                    "output": self.usage.output,
                    "reasoning": self.usage.reasoning,
                    "reasoning_status": reasoning_status,
                },
            }
        }
