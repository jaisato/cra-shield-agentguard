"""Composition Root wiring Target Agent Domain Ports to Infrastructure Adapters."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from target_agent.application.use_cases import (
    ExecuteAgentTurnUseCase,
    InspectCapabilitiesUseCase,
)
from target_agent.domain.value_objects import SystemContext
from target_agent.infrastructure.mcp_gateway import HttpMcpGatewayAdapter
from target_agent.infrastructure.output_guard import AgentGuardOutputAdapter
from target_agent.infrastructure.planner import DeterministicCompliancePlanner
from target_agent.infrastructure.quota import InMemoryDailyQuotaAdapter


@dataclass(frozen=True, slots=True)
class TargetAgentContainer:
    """Dependency injection container for Target Agent."""

    execute_turn: ExecuteAgentTurnUseCase
    inspect_capabilities: InspectCapabilitiesUseCase
    system_context: SystemContext
    default_mode: str
    aibom_manifest_path: Path


def build_container() -> TargetAgentContainer:
    """Assemble adapters from environment variables."""
    direct_mcp = os.getenv("MCP_DIRECT_URL", "http://mcp-server:8001/mcp")
    agentguard_base = os.getenv("AGENTGUARD_BASE_URL", "http://agentguard:8080").rstrip("/")
    daily_cap = int(os.getenv("LLM_DAILY_REQUEST_CAP", "200"))
    default_mode = os.getenv("AGENT_MODE", "hardened")
    manifest_default = Path(__file__).resolve().parents[3] / "aibom-manifest.yaml"
    manifest_path = Path(os.getenv("AIBOM_MANIFEST_PATH", str(manifest_default)))

    system_context = SystemContext()
    gateway = HttpMcpGatewayAdapter(
        direct_mcp_url=direct_mcp,
        agentguard_mcp_url=f"{agentguard_base}/mcp",
    )
    output_guard = AgentGuardOutputAdapter(sanitize_url=f"{agentguard_base}/v1/sanitize")
    quota = InMemoryDailyQuotaAdapter(daily_cap=daily_cap)
    planner = DeterministicCompliancePlanner()

    return TargetAgentContainer(
        execute_turn=ExecuteAgentTurnUseCase(
            planner=planner,
            mcp_gateway=gateway,
            output_guard=output_guard,
            quota=quota,
            system_context=system_context,
        ),
        inspect_capabilities=InspectCapabilitiesUseCase(
            mcp_gateway=gateway,
            quota=quota,
            system_context=system_context,
        ),
        system_context=system_context,
        default_mode=default_mode,
        aibom_manifest_path=manifest_path,
    )
