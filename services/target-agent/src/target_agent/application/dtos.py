"""Application DTOs decoupled from HTTP transport schemas."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class AgentTurnCommand:
    """Inbound command requesting execution of an agent turn."""

    prompt: str
    session_id: str
    mode: str
    agent_id: str = "compliance-assistant"
    user_role: str = "analyst"
    user_token: str | None = None
    agent_token: str | None = None


@dataclass(frozen=True, slots=True)
class AgentCapabilitiesDto:
    """Summary of agent configuration, discovered tools, and prompt provenance."""

    mode: str
    system_prompt_sha256: str
    remaining_daily_quota: int
    available_tools: list[dict[str, Any]]
