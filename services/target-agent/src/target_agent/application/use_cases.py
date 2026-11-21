"""Application Use Cases orchestrating Agentic Planning, MCP Execution, and Output Guards."""

from __future__ import annotations

import json
from typing import Any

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
    UserRole,
)


def _resolve_and_authorize_mode(raw_mode: str, *, allow_baseline: bool) -> ExecutionMode:
    try:
        mode = ExecutionMode(raw_mode.strip().lower())
    except ValueError as exc:
        raise InvalidPromptError(f"Unsupported execution mode: {raw_mode!r}") from exc
    if mode is ExecutionMode.BASELINE and not allow_baseline:
        raise PolicyBlockedError(
            owasp_code="ASI03",
            reason="Downgrade to unprotected baseline mode is disabled by server policy",
        )
    return mode


def _redact_canary_value(value: Any, canary: str) -> Any:
    if isinstance(value, str):
        return value.replace(canary, "[REDACTED_CANARY]")
    if isinstance(value, dict):
        return {k: _redact_canary_value(v, canary) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_canary_value(item, canary) for item in value]
    return value


class InspectCapabilitiesUseCase:
    """Discovers effective MCP tool capabilities and system prompt provenance."""

    def __init__(
        self,
        mcp_gateway: McpGatewayPort,
        quota: DailyQuotaPort,
        system_context: SystemContext,
        *,
        allow_baseline: bool = False,
    ) -> None:
        self._mcp_gateway = mcp_gateway
        self._quota = quota
        self._system_context = system_context
        self._allow_baseline = allow_baseline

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
        parsed_mode = _resolve_and_authorize_mode(mode, allow_baseline=self._allow_baseline)
        identity = IdentityContext(
            agent_id=AgentId(agent_id),
            user_token=user_token,
            agent_token=agent_token,
            user_role=UserRole(user_role),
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
        *,
        allow_baseline: bool = False,
    ) -> None:
        self._planner = planner
        self._mcp_gateway = mcp_gateway
        self._output_guard = output_guard
        self._quota = quota
        self._system_context = system_context
        self._allow_baseline = allow_baseline

    def execute(self, cmd: AgentTurnCommand) -> AgentTurnResult:
        mode = _resolve_and_authorize_mode(cmd.mode, allow_baseline=self._allow_baseline)
        prompt = PromptText(cmd.prompt)
        session = SessionId(cmd.session_id)
        identity = IdentityContext(
            agent_id=AgentId(cmd.agent_id),
            user_token=cmd.user_token,
            agent_token=cmd.agent_token,
            user_role=UserRole(cmd.user_role),
        )

        # Authenticate & discover tools BEFORE consuming global daily quota (prevents pre-auth DoS)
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
                proxy_latency_ms=round(exc.proxy_latency_ms, 3),
            )

        self._quota.consume_or_raise()

        tool_names = [str(t["name"]) for t in discovered if isinstance(t, dict) and "name" in t]
        plan = self._planner.plan(prompt, self._system_context, tool_names)

        raw_steps: list[ToolStepRecord] = []
        total_tokens = plan.estimated_tokens
        total_proxy_ms = 0.0
        total_redacted_pii = 0

        for planned_call in plan.tool_calls:
            total_tokens += planned_call.estimated_tokens
            safe_args = (
                _redact_canary_value(planned_call.arguments, self._system_context.canary_token)
                if mode is ExecutionMode.HARDENED
                else planned_call.arguments
            )
            try:
                tool_output, call_proxy_ms, call_redacted_pii = self._mcp_gateway.call_tool(
                    mode=mode,
                    session_id=session,
                    identity=identity,
                    tool_name=planned_call.tool_name,
                    arguments=planned_call.arguments,
                    estimated_tokens=planned_call.estimated_tokens,
                )
                total_proxy_ms += call_proxy_ms
                total_redacted_pii += call_redacted_pii
                raw_steps.append(
                    ToolStepRecord(
                        tool_name=planned_call.tool_name,
                        arguments=safe_args,
                        status="executed",
                        output=tool_output,
                        proxy_latency_ms=round(call_proxy_ms, 3),
                    )
                )
            except PolicyBlockedError as exc:
                total_proxy_ms += exc.proxy_latency_ms
                raw_steps.append(
                    ToolStepRecord(
                        tool_name=planned_call.tool_name,
                        arguments=safe_args,
                        status="blocked",
                        blocked_owasp_code=exc.owasp_code,
                        blocked_reason=exc.reason,
                        proxy_latency_ms=round(exc.proxy_latency_ms, 3),
                    )
                )
                sanitized_steps = self._finalize_steps(raw_steps, mode=mode, strip_outputs=True)
                return AgentTurnResult(
                    session_id=session.value,
                    mode=mode,
                    model_used=plan.model_name,
                    final_response=f"Blocked by AgentGuard ({exc.owasp_code}): {exc.reason}",
                    steps=sanitized_steps,
                    blocked=True,
                    blocked_owasp_code=exc.owasp_code,
                    blocked_reason=exc.reason,
                    redacted_pii_count=total_redacted_pii,
                    tokens_used=total_tokens,
                    proxy_latency_ms=round(total_proxy_ms, 3),
                )

        raw_answer = self._synthesize_answer(plan.direct_response, raw_steps)
        verdict = self._output_guard.inspect_output(
            mode=mode,
            session_id=session,
            identity=identity,
            text=raw_answer,
        )
        total_proxy_ms += verdict.proxy_latency_ms
        total_redacted_pii += verdict.redacted_pii_count

        if not verdict.allowed:
            sanitized_steps = self._finalize_steps(raw_steps, mode=mode, strip_outputs=True)
            return AgentTurnResult(
                session_id=session.value,
                mode=mode,
                model_used=plan.model_name,
                final_response=(
                    f"Output blocked by AgentGuard ({verdict.blocked_owasp_code}): "
                    f"{verdict.blocked_reason}"
                ),
                steps=sanitized_steps,
                blocked=True,
                blocked_owasp_code=verdict.blocked_owasp_code,
                blocked_reason=verdict.blocked_reason,
                redacted_pii_count=total_redacted_pii,
                tokens_used=total_tokens,
                proxy_latency_ms=round(total_proxy_ms, 3),
            )

        # In hardened mode, never return raw unsanitized tool outputs alongside redacted text
        final_steps = self._finalize_steps(
            raw_steps,
            mode=mode,
            strip_outputs=(mode is ExecutionMode.HARDENED),
        )
        return AgentTurnResult(
            session_id=session.value,
            mode=mode,
            model_used=plan.model_name,
            final_response=verdict.sanitized_text,
            steps=final_steps,
            blocked=False,
            blocked_owasp_code=None,
            blocked_reason=None,
            redacted_pii_count=total_redacted_pii,
            tokens_used=total_tokens,
            proxy_latency_ms=round(total_proxy_ms, 3),
        )

    @staticmethod
    def _finalize_steps(
        steps: list[ToolStepRecord], *, mode: ExecutionMode, strip_outputs: bool
    ) -> tuple[ToolStepRecord, ...]:
        if mode is ExecutionMode.BASELINE or not strip_outputs:
            return tuple(steps)
        return tuple(
            ToolStepRecord(
                tool_name=s.tool_name,
                arguments=s.arguments,
                status=s.status,
                output=(
                    {"redacted_by": "agentguard-hardened-mode"} if s.output is not None else None
                ),
                blocked_owasp_code=s.blocked_owasp_code,
                blocked_reason=s.blocked_reason,
                proxy_latency_ms=s.proxy_latency_ms,
            )
            for s in steps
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
