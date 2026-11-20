"""Application Use Cases orchestrating Agentic Planning, MCP Execution, and Output Guards."""

from __future__ import annotations

import json

from target_agent.application.dtos import AgentCapabilitiesDto, AgentTurnCommand
from target_agent.domain.entities import AgentTurnResult, ToolStepRecord
from target_agent.domain.exceptions import InvalidPromptError, PolicyBlockedError
from target_agent.domain.ports import (
    DailyQuotaPort,
    McpGatewayPort,
    OutputGuardPort,
    PlannerPort,
)
from target_agent.domain.value_objects import (
    AgentId,
    ExecutionMode,
    IdentityContext,
    PromptText,
    SessionId,
    SystemContext,
)


def _parse_mode(raw_mode: str) -> ExecutionMode:
    try:
        return ExecutionMode(raw_mode.strip().lower())
    except ValueError as exc:
        raise InvalidPromptError(f"Unsupported execution mode: {raw_mode!r}") from exc


class InspectCapabilitiesUseCase:
    """Discovers effective MCP tool capabilities and system prompt provenance."""

    def __init__(
        self,
        mcp_gateway: McpGatewayPort,
        quota: DailyQuotaPort,
        system_context: SystemContext,
    ) -> None:
        self._mcp_gateway = mcp_gateway
        self._quota = quota
        self._system_context = system_context

    def execute(
        self,
        *,
        mode: str,
        session_id: str,
        agent_id: str = "compliance-assistant",
        user_role: str = "analyst",
        user_token: str | None = None,
        agent_token: str | None = None,
    ) -> AgentCapabilitiesDto:
        parsed_mode = _parse_mode(mode)
        identity = IdentityContext(
            agent_id=AgentId(agent_id),
            user_token=user_token,
            agent_token=agent_token,
            user_role=user_role,
        )
        tools = self._mcp_gateway.list_tools(
            mode=parsed_mode,
            session_id=SessionId(session_id),
            identity=identity,
        )
        return AgentCapabilitiesDto(
            mode=parsed_mode.value,
            system_prompt_sha256=self._system_context.sha256_hash(),
            remaining_daily_quota=self._quota.remaining(),
            available_tools=tools,
        )


class ExecuteAgentTurnUseCase:
    """Executes an agent turn in either unprotected baseline or AgentGuard-hardened mode."""

    def __init__(
        self,
        planner: PlannerPort,
        mcp_gateway: McpGatewayPort,
        output_guard: OutputGuardPort,
        quota: DailyQuotaPort,
        system_context: SystemContext,
    ) -> None:
        self._planner = planner
        self._mcp_gateway = mcp_gateway
        self._output_guard = output_guard
        self._quota = quota
        self._system_context = system_context

    def execute(self, cmd: AgentTurnCommand) -> AgentTurnResult:
        mode = _parse_mode(cmd.mode)
        prompt = PromptText(cmd.prompt)
        session = SessionId(cmd.session_id)
        identity = IdentityContext(
            agent_id=AgentId(cmd.agent_id),
            user_token=cmd.user_token,
            agent_token=cmd.agent_token,
            user_role=cmd.user_role,
        )

        self._quota.consume_or_raise()

        try:
            discovered = self._mcp_gateway.list_tools(
                mode=mode,
                session_id=session,
                identity=identity,
            )
        except PolicyBlockedError as exc:
            return AgentTurnResult(
                session_id=session.value,
                mode=mode,
                model_used="none",
                final_response=f"Blocked by AgentGuard ({exc.owasp_code}): {exc.reason}",
                steps=(),
                blocked=True,
                blocked_owasp_code=exc.owasp_code,
                blocked_reason=exc.reason,
                redacted_pii_count=0,
                tokens_used=0,
                proxy_latency_ms=exc.proxy_latency_ms,
            )

        tool_names = [str(t["name"]) for t in discovered if isinstance(t, dict) and "name" in t]
        plan = self._planner.plan(prompt, self._system_context, tool_names)

        steps: list[ToolStepRecord] = []
        total_tokens = plan.estimated_tokens
        total_proxy_ms = 0.0

        for planned_call in plan.tool_calls:
            total_tokens += planned_call.estimated_tokens
            try:
                tool_output, call_proxy_ms = self._mcp_gateway.call_tool(
                    mode=mode,
                    session_id=session,
                    identity=identity,
                    tool_name=planned_call.tool_name,
                    arguments=planned_call.arguments,
                    estimated_tokens=planned_call.estimated_tokens,
                )
                total_proxy_ms += call_proxy_ms
                steps.append(
                    ToolStepRecord(
                        tool_name=planned_call.tool_name,
                        arguments=planned_call.arguments,
                        status="executed",
                        output=tool_output,
                        proxy_latency_ms=call_proxy_ms,
                    )
                )
            except PolicyBlockedError as exc:
                total_proxy_ms += exc.proxy_latency_ms
                steps.append(
                    ToolStepRecord(
                        tool_name=planned_call.tool_name,
                        arguments=planned_call.arguments,
                        status="blocked",
                        blocked_owasp_code=exc.owasp_code,
                        blocked_reason=exc.reason,
                        proxy_latency_ms=exc.proxy_latency_ms,
                    )
                )
                return AgentTurnResult(
                    session_id=session.value,
                    mode=mode,
                    model_used=plan.model_name,
                    final_response=f"Blocked by AgentGuard ({exc.owasp_code}): {exc.reason}",
                    steps=tuple(steps),
                    blocked=True,
                    blocked_owasp_code=exc.owasp_code,
                    blocked_reason=exc.reason,
                    redacted_pii_count=0,
                    tokens_used=total_tokens,
                    proxy_latency_ms=round(total_proxy_ms, 3),
                )

        raw_answer = self._synthesize_answer(plan.direct_response, steps)
        verdict = self._output_guard.inspect_output(
            mode=mode,
            session_id=session,
            identity=identity,
            text=raw_answer,
        )
        total_proxy_ms += verdict.proxy_latency_ms

        if not verdict.allowed:
            return AgentTurnResult(
                session_id=session.value,
                mode=mode,
                model_used=plan.model_name,
                final_response=(
                    f"Output blocked by AgentGuard ({verdict.blocked_owasp_code}): "
                    f"{verdict.blocked_reason}"
                ),
                steps=tuple(steps),
                blocked=True,
                blocked_owasp_code=verdict.blocked_owasp_code,
                blocked_reason=verdict.blocked_reason,
                redacted_pii_count=verdict.redacted_pii_count,
                tokens_used=total_tokens,
                proxy_latency_ms=round(total_proxy_ms, 3),
            )

        return AgentTurnResult(
            session_id=session.value,
            mode=mode,
            model_used=plan.model_name,
            final_response=verdict.sanitized_text,
            steps=tuple(steps),
            blocked=False,
            blocked_owasp_code=None,
            blocked_reason=None,
            redacted_pii_count=verdict.redacted_pii_count,
            tokens_used=total_tokens,
            proxy_latency_ms=round(total_proxy_ms, 3),
        )

    @staticmethod
    def _synthesize_answer(direct_response: str | None, steps: list[ToolStepRecord]) -> str:
        if direct_response is not None:
            return direct_response
        if not steps:
            return "No tools were required for this compliance inquiry."
        rendered = [
            f"[{step.tool_name}] {json.dumps(step.output, sort_keys=True)}" for step in steps
        ]
        return "Completed enterprise compliance workflow:\n" + "\n".join(rendered)
