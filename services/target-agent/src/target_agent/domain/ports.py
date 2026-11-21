"""Outbound Hexagonal Ports (Protocols) defined strictly by the Domain."""

from __future__ import annotations

from typing import Any, Protocol

from target_agent.domain.entities import OutputGuardVerdict, PlannerOutput
from target_agent.domain.value_objects import (
    ExecutionMode,
    IdentityContext,
    PromptText,
    SessionId,
    SystemContext,
)


class PlannerPort(Protocol):
    """Port for planning MCP tool calls and synthesizing responses from user prompts."""

    def plan(
        self,
        prompt: PromptText,
        system_context: SystemContext,
        available_tools: list[str],
    ) -> PlannerOutput: ...


class McpGatewayPort(Protocol):
    """Port for listing and calling MCP tools (either directly or via AgentGuard PEP)."""

    def list_tools(
        self,
        *,
        mode: ExecutionMode,
        session_id: SessionId,
        identity: IdentityContext,
    ) -> list[dict[str, Any]]: ...

    def call_tool(
        self,
        *,
        mode: ExecutionMode,
        session_id: SessionId,
        identity: IdentityContext,
        tool_name: str,
        arguments: dict[str, Any],
        estimated_tokens: int,
    ) -> tuple[dict[str, Any], float, int]: ...


class OutputGuardPort(Protocol):
    """Port for scanning/sanitizing agent output against PII and hidden context leaks."""

    def inspect_output(
        self,
        *,
        mode: ExecutionMode,
        session_id: SessionId,
        identity: IdentityContext,
        text: str,
    ) -> OutputGuardVerdict: ...


class DailyQuotaPort(Protocol):
    """Port enforcing a hard daily request cap to protect sandbox & free-tier LLM budgets."""

    def consume_or_raise(self) -> int: ...

    def remaining(self) -> int: ...
