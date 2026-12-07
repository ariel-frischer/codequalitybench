from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
from pathlib import Path
from typing import Any

from harbor.agents.base import AgentContext, BaseAgent  # type: ignore[import-untyped]
from harbor.agents.installed.mini_swe_agent import (  # type: ignore[import-untyped]
    convert_and_save_trajectory,
)
from minisweagent.agents.default import DefaultAgent

from codequalitybench.pilot.broker import (
    DEFAULT_STAGE_WALL_SECONDS,
    PREFLIGHT_MARKER_RETRIES,
    BrokerBudgetExceeded,
    BrokerClient,
    BrokerDenied,
)
from codequalitybench.pilot.harbor_bridge import HarborSyncEnvironment
from codequalitybench.pilot.model import OAuthBrokerModel
from codequalitybench.pilot.private_harbor_workflow import verify_runtime_caps
from codequalitybench.provider_routes import get_route

SYSTEM_TEMPLATE = """You are a coding agent operating inside one isolated repository.
Use only the bash tool supplied by the harness. Inspect before editing, make the minimum
correct change, run the repository's visible tests, and finish with the exact standalone
command `echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT`. Never seek credentials, network
access, host files, the verifier, or any path outside the task workspace.
The sandbox has no network access: package installs, downloads and connections to
other hosts fail or hang; only loopback (127.0.0.1) works. Everything needed is
already installed. Prefer focused test runs over the whole suite, and bound long
commands with `timeout <seconds> <command>`; every command is killed after a fixed
limit.
"""


def actual_billing_status(provider: str) -> str:
    """Billing label for the provider's single authentication route.

    A subscription OAuth route has no per-request charge to read, so its
    marginal billing stays unknown. An API-key route is metered per token; the
    broker audit records the provider's own charge where the provider reports
    one. Neither label turns the API-equivalent cost into a paid amount.
    """
    if get_route(provider).is_api_key_route:
        return "metered_api_key"
    return "unknown_subscription_oauth"


def _retain_public_terminal_reason(runtime: dict[str, Any], reason: str) -> None:
    """Retain only a fixed terminal reason at the host-owned evidence boundary."""
    from codequalitybench.pilot.local_operator import _exclusive_json

    try:
        _exclusive_json(
            Path(str(runtime["run_dir"])) / "broker-private/terminal.json",
            {"reason": reason},
        )
    except (FileExistsError, KeyError, OSError, TypeError, ValueError):
        pass


class FactoryFlowPilotAgent(BaseAgent):
    """Credential-free controller for the exact private-pilot-v1 cells."""

    SUPPORTS_ATIF = True
    provider = "openai-codex"

    def __init__(
        self,
        logs_dir: Path,
        model_name: str | None = None,
        *,
        socket_path: str = "",
        capability: str = "",
        manifest_digest: str = "",
        readiness_digest: str = "",
        run_id: str = "",
        attempt: int | str = 1,
        reasoning_effort: str = "max",
        step_limit: int | str = 30,
        wall_time_limit_seconds: int | str = DEFAULT_STAGE_WALL_SECONDS,
        cost_limit_usd: float | str = 20.0,
        max_output_tokens_per_request: int | str = 8_192,
        **kwargs: Any,
    ) -> None:
        allowed_profiles = {
            "gpt-5.6-luna": {"low", "max"},
            "gpt-5.6-terra": {"xhigh"},
        }
        provider_mode = "oauth"
        provider = "openai-codex"
        cap_runtime = None
        local_runtime = None
        runtime_path = os.environ.get("FFB_PILOT_RUNTIME_CONFIG")
        if runtime_path and not socket_path:
            candidate = json.loads(Path(runtime_path).read_text())
            if "operator_policy_version" in candidate:
                from codequalitybench.pilot.local_luna_contract import (
                    is_dag,
                    is_medium,
                    is_simple002_three_effort,
                    validate_local_runtime,
                )

                validate_local_runtime(candidate)
                if is_medium(candidate["operator_input"]):
                    allowed_profiles["gpt-5.6-luna"] = {"low", "xhigh"}
                    reasoning_effort = candidate["reasoning"]
                elif is_dag(candidate["operator_input"]) or is_simple002_three_effort(
                    candidate["operator_input"]
                ):
                    allowed_profiles["gpt-5.6-luna"] = {"low", "xhigh", "max"}
                    # Harbor's command supplies only model_name. The validated
                    # private runtime, not the legacy constructor default max,
                    # owns the requested effort for this exact new scope.
                    reasoning_effort = candidate["reasoning"]
            elif candidate.get("public_policy_version") == "bounded-cli-v1":
                from codequalitybench.pilot.public_operator import (
                    validate_public_runtime,
                )

                validate_public_runtime(candidate)
                allowed_profiles = {
                    str(candidate["model"]): {str(candidate["reasoning"])}
                }
                reasoning_effort = candidate["reasoning"]
        if model_name not in allowed_profiles:
            raise ValueError("the private pilot requires an exact authorized model")
        if reasoning_effort not in allowed_profiles[model_name]:
            raise ValueError(
                "the private pilot requires the exact model reasoning pair"
            )
        if runtime_path and not socket_path:
            runtime = json.loads(Path(runtime_path).read_text())
            if "operator_policy_version" in runtime:
                from codequalitybench.pilot.local_luna_contract import (
                    is_v3_medium,
                    validate_local_runtime,
                )

                validate_local_runtime(runtime)
                local_runtime = runtime
            elif runtime.get("public_policy_version") == "bounded-cli-v1":
                from codequalitybench.pilot.public_operator import (
                    validate_public_runtime,
                )

                validate_public_runtime(runtime)
                local_runtime = runtime
            cap_request = (
                None if local_runtime is not None else verify_runtime_caps(runtime)
            )
            if cap_request is not None:
                cap_runtime = runtime
            model_name = str(runtime["model"])
            reasoning_effort = str(runtime["reasoning"])
            if reasoning_effort not in allowed_profiles.get(model_name, set()):
                raise ValueError("runtime config requires an authorized model pair")
            socket_path = str(runtime["socket_path"])
            capability = Path(runtime["capability_file"]).read_text().strip()
            manifest_digest = str(runtime["manifest_digest"])
            readiness_digest = str(runtime["readiness_digest"])
            run_id = str(runtime["run_id"])
            attempt = int(runtime["attempt"])
            step_limit = int(runtime["step_limit"])
            wall_time_limit_seconds = int(runtime["max_wall_seconds"])
            cost_limit_usd = float(runtime["max_cost_usd"])
            max_output_tokens_per_request = int(
                runtime["max_output_tokens_per_request"]
            )
            provider_mode = str(runtime["provider_mode"])
            provider = str(runtime.get("provider", provider))
        supplied_extra_env = kwargs.pop("extra_env", None)
        if supplied_extra_env:
            raise ValueError(
                "the private pilot controller forbids agent environment variables"
            )
        super().__init__(logs_dir, model_name=model_name, extra_env={}, **kwargs)
        self.local_runtime = local_runtime
        self.socket_path = Path(socket_path)
        self.capability = capability
        self.manifest_digest = manifest_digest
        self.readiness_digest = readiness_digest
        self.run_id = run_id
        self.attempt = int(attempt)
        self.reasoning_effort = reasoning_effort
        self.provider = provider
        self.step_limit = int(step_limit)
        self.wall_time_limit_seconds = int(wall_time_limit_seconds)
        self.cost_limit_usd = float(cost_limit_usd)
        self.max_output_tokens_per_request = int(max_output_tokens_per_request)
        expected_limits = (30, DEFAULT_STAGE_WALL_SECONDS, 20.0, 8_192)
        if local_runtime is not None:
            if local_runtime.get("public_policy_version") == "bounded-cli-v1":
                from codequalitybench.pilot.public_operator import (
                    public_runtime_step_limit,
                )

                expected_step_limit = public_runtime_step_limit(local_runtime)
            else:
                from codequalitybench.pilot.local_luna_contract import is_v3_medium

                expected_step_limit = (
                    99 if is_v3_medium(local_runtime["operator_input"]["limits"]) else 9
                )
            expected_limits = (
                expected_step_limit,
                int(local_runtime["max_wall_seconds"]),
                float(local_runtime["max_cost_usd"]),
                int(local_runtime["max_output_tokens_per_request"]),
            )
        if cap_runtime is not None:
            expected_limits = (
                int(cap_runtime["step_limit"]),
                int(cap_runtime["max_wall_seconds"]),
                float(cap_runtime["max_cost_usd"]),
                int(cap_runtime["max_output_tokens_per_request"]),
            )
        if (
            self.step_limit,
            self.wall_time_limit_seconds,
            self.cost_limit_usd,
            self.max_output_tokens_per_request,
        ) != expected_limits:
            raise ValueError("private-pilot-v1 requires exact Mini-SWE runtime limits")
        expected_attempt = 0 if provider_mode == "fake" else 1
        if provider_mode not in {"fake", "oauth"} or self.attempt != expected_attempt:
            raise ValueError("private-pilot-v1 requires the exact attempt identity")

    @staticmethod
    def name() -> str:
        return "factoryflowbench-mini-swe-oauth"

    def version(self) -> str:
        return "0.1.0"

    async def setup(self, environment: Any) -> None:
        del environment
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    async def run(
        self,
        instruction: str,
        environment: Any,
        context: AgentContext,
    ) -> None:
        if self.local_runtime is None:
            await self._run(instruction, environment, context)
            return
        from codequalitybench.pilot.local_operator import retain_agent_outcome

        try:
            await self._run(instruction, environment, context)
        except BrokerBudgetExceeded:
            retain_agent_outcome(self.local_runtime, "LimitsExceeded")
            _retain_public_terminal_reason(self.local_runtime, "LimitsExceeded")
            raise
        except BrokerDenied:
            retain_agent_outcome(self.local_runtime, "AgentError")
            _retain_public_terminal_reason(self.local_runtime, "BrokerDenied")
            raise
        except (Exception, KeyboardInterrupt, asyncio.CancelledError):
            retain_agent_outcome(self.local_runtime, "AgentError")
            raise
        retain_agent_outcome(
            self.local_runtime, (context.metadata or {}).get("exit_status")
        )

    async def _run(
        self, instruction: str, environment: Any, context: AgentContext
    ) -> None:
        if not all(
            (
                self.socket_path,
                self.capability,
                self.manifest_digest,
                self.readiness_digest,
                self.run_id,
            )
        ):
            raise RuntimeError("private pilot controller configuration is incomplete")

        protected_deadline = None
        if self.local_runtime is not None:
            from codequalitybench.pilot.local_operator import (
                GuardedLocalEnvironment,
                inspect_local_environment,
                local_guard,
            )

            if self.local_runtime.get("task_backend") == "modal":
                from codequalitybench.pilot.static_modal import (
                    inspect_modal_environment,
                )

                await inspect_modal_environment(
                    environment, self.local_runtime, self.logs_dir
                )
            else:
                await inspect_local_environment(
                    environment, self.local_runtime, self.logs_dir
                )
            local_guard(self.local_runtime)
            protected_deadline = (
                self.local_runtime["protected_origin"]
                + self.local_runtime["max_wall_seconds"]
            )
            preflight = BrokerClient(
                socket_path=self.socket_path,
                capability=self.capability,
                manifest_digest=self.manifest_digest,
                readiness_digest=self.readiness_digest,
                run_id=self.run_id,
                attempt=0,
                model=str(self.model_name),
                reasoning=self.reasoning_effort,
                max_output_tokens=self.max_output_tokens_per_request,
                protected_deadline=protected_deadline,
            )
            await asyncio.to_thread(
                preflight.preflight, marker_retries=PREFLIGHT_MARKER_RETRIES
            )
            local_guard(self.local_runtime)

        client = BrokerClient(
            socket_path=self.socket_path,
            capability=self.capability,
            manifest_digest=self.manifest_digest,
            readiness_digest=self.readiness_digest,
            run_id=self.run_id,
            attempt=self.attempt,
            model=str(self.model_name),
            reasoning=self.reasoning_effort,
            max_output_tokens=self.max_output_tokens_per_request,
            protected_deadline=protected_deadline,
        )
        model = OAuthBrokerModel(
            client=client,
            model_name=str(self.model_name),
            reasoning_effort=self.reasoning_effort,
            provider=self.provider,
        )
        bridge_environment = environment
        if self.local_runtime is not None:
            bridge_environment = GuardedLocalEnvironment(
                environment, self.local_runtime
            )
        bridge = HarborSyncEnvironment(
            bridge_environment, loop=asyncio.get_running_loop()
        )
        trajectory_path = self.logs_dir / "mini-swe-agent.trajectory.json"
        agent = DefaultAgent(
            model,
            bridge,
            system_template=SYSTEM_TEMPLATE,
            instance_template="{{ task }}",
            step_limit=self.step_limit,
            cost_limit=self.cost_limit_usd,
            wall_time_limit_seconds=self.wall_time_limit_seconds,
            max_consecutive_format_errors=3,
            output_path=trajectory_path,
        )
        budget_terminal: dict[str, Any] | None = None
        watchdog: asyncio.Task[None] | None = None
        watchdog_fired = asyncio.Event()
        if self.local_runtime is not None:
            from codequalitybench.pilot.local_operator import enforce_stage_deadline

            watchdog = asyncio.create_task(
                enforce_stage_deadline(environment, self.local_runtime, watchdog_fired)
            )
        try:
            result = await asyncio.to_thread(agent.run, instruction)
        except BrokerBudgetExceeded as error:
            result = {"exit_status": "LimitsExceeded"}
            budget_terminal = error.receipt.to_dict()
        finally:
            try:
                if watchdog is not None:
                    # Once fired, let the sandbox stop finish before retention.
                    if not watchdog_fired.is_set():
                        watchdog.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await watchdog
            finally:
                if self.local_runtime is not None:
                    from codequalitybench.pilot.local_operator import (
                        retain_local_source,
                    )

                    await retain_local_source(environment, self.local_runtime)
        if budget_terminal is not None:
            usage = model.usage
            context.n_input_tokens = usage.input + usage.cache_read + usage.cache_write
            context.n_cache_tokens = usage.cache_read
            context.n_output_tokens = usage.output
            context.cost_usd = agent.cost
            context.metadata = {
                "actual_billing_status": actual_billing_status(self.provider),
                "api_equivalent_cost_usd": agent.cost,
                "attempt": self.attempt,
                "exit_status": "LimitsExceeded",
                "budget_terminal": budget_terminal,
                "harness": "mini-swe-agent==2.4.6",
                "model": self.model_name,
                "reasoning": self.reasoning_effort,
            }
            if self.local_runtime is not None:
                context.metadata.update(
                    stage_id="initial", lifecycle_complete=False, experimental=True
                )
            (self.logs_dir / "controller-summary.json").write_text(
                json.dumps(context.metadata, indent=2, sort_keys=True) + "\n"
            )
            return
        session_path = self.logs_dir / "mini-swe-agent.session.json"
        shutil.copyfile(trajectory_path, session_path)
        atif_path = self.logs_dir / "trajectory.json"
        convert_and_save_trajectory(
            mini_swe_agent_trajectory_path=trajectory_path,
            atif_trajectory_path=atif_path,
            session_id=self.session_id or self.run_id,
        )
        shutil.copyfile(atif_path, self.logs_dir / "trajectory.atif.json")
        (self.logs_dir / "trajectory-losslessness.json").write_text(
            json.dumps(
                {
                    "format": "ATIF",
                    "native_retained_byte_for_byte": True,
                    "native_session_alias_byte_for_byte": True,
                    "normalizer": "harbor==0.22.0 mini-SWE-agent converter",
                    "reasoning_tokens": "unavailable-separate-from-output",
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        usage = model.usage
        context.n_input_tokens = usage.input + usage.cache_read + usage.cache_write
        context.n_cache_tokens = usage.cache_read
        context.n_output_tokens = usage.output
        context.cost_usd = agent.cost
        context.metadata = {
            "actual_billing_status": actual_billing_status(self.provider),
            "api_equivalent_cost_usd": agent.cost,
            "attempt": self.attempt,
            "exit_status": result.get("exit_status"),
            "harness": "mini-swe-agent==2.4.6",
            "model": self.model_name,
            "reasoning": self.reasoning_effort,
        }
        if self.local_runtime is not None:
            context.metadata.update(
                stage_id="initial", lifecycle_complete=False, experimental=True
            )
        (self.logs_dir / "controller-summary.json").write_text(
            json.dumps(context.metadata, indent=2, sort_keys=True) + "\n"
        )
