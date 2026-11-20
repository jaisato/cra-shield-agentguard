"""Application DTOs decoupled from transport protocols."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class McpToolCallRequest:
    """Inbound command to execute an MCP tool."""

    tool_name: str
    arguments: dict[str, Any]


@dataclass(frozen=True, slots=True)
class McpToolCallResponse:
    """Outbound result from executing an MCP tool."""

    tool_name: str
    data: dict[str, Any]
    contains_pii: bool
