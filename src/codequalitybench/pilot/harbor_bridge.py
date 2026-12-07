from __future__ import annotations

import asyncio
import platform
from collections.abc import Mapping
from typing import Any

from minisweagent.exceptions import Submitted


class HarborSyncEnvironment:
    """Synchronous mini-SWE environment backed only by Harbor BaseEnvironment."""

    def __init__(self, environment: Any, *, loop: asyncio.AbstractEventLoop) -> None:
        self._environment = environment
        self._loop = loop
        self.config: dict[str, object] = {
            "environment": {"type": "harbor-base-environment"}
        }

    def execute(self, action: Mapping[str, object], cwd: str = "") -> dict[str, object]:
        command = action.get("command")
        if not isinstance(command, str) or not command.strip():
            return {
                "output": "",
                "returncode": 2,
                "exception_info": "action.command must be a non-empty string",
            }
        future = asyncio.run_coroutine_threadsafe(
            self._environment.exec(command, cwd=cwd or None), self._loop
        )
        result = future.result()
        output = result.stdout
        if result.stderr:
            output = f"{output}\n{result.stderr}" if output else result.stderr
        observation = {
            "output": output,
            "returncode": result.return_code,
            "exception_info": "",
        }

        lines = (output or "").lstrip().splitlines(keepends=True)
        if (
            lines
            and lines[0].strip() == "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT"
            and result.return_code == 0
        ):
            submission = "".join(lines[1:])
            raise Submitted(
                {
                    "role": "exit",
                    "content": submission,
                    "extra": {"exit_status": "Submitted", "submission": submission},
                }
            )
        return observation

    def get_template_vars(self, **kwargs: Any) -> dict[str, Any]:
        return platform.uname()._asdict() | kwargs

    def serialize(self) -> dict[str, Any]:
        return {"info": {"config": self.config}}
