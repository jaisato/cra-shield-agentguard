"""Domain Entities representing Agent Execution Plans and Turns."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from target_agent.domain.value_objects import ExecutionMode, ToolCallPlan


@dataclass(frozen=True, slots=True)
class PlannerOutput:
    """Structured plan emitted by the PlannerPort."""

    model_name: str
    tool_calls: tuple[ToolCallPlan, ...]
    direct_response: str | None
    estimated_tokens: int


@dataclass(frozen=True, slots=True)
class ToolStepRecord:
    """Audit trail record of a single MCP tool execution or PEP block."""

    tool_name: str
    arguments: dict[str, Any]
    status: str
    output: dict[str, Any] | None = None
    blocked_owasp_code: str | None = None
    blocked_reason: str | None = None
    proxy_latency_ms: float = 0.0


@dataclass(frozen=True, slots=True)
class OutputGuardVerdict:
    """Result returned by OutputGuardPort after inspecting synthesized output."""

    allowed: bool
    sanitized_text: str
    redacted_pii_count: int = 0
    blocked_owasp_code: str | None = None
    blocked_reason: str | None = None
    proxy_latency_ms: float = 0.0


@dataclass(frozen=True, slots=True)
class AgentTurnResult:
    """Aggregate root capturing the full outcome of an agent turn."""

    session_id: str
    mode: ExecutionMode
    model_used: str
    final_response: str
    steps: tuple[ToolStepRecord, ...]
    blocked: bool
    blocked_owasp_code: str | None
    blocked_reason: str | None
    redacted_pii_count: int
    tokens_used: int
    proxy_latency_ms: float
