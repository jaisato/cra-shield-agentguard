"""Composition Root wiring Target Agent Domain Ports to Infrastructure Adapters."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from target_agent.application.use_cases import (
    ExecuteAgentTurnUseCase,
    InspectCapabilitiesUseCase,
)
from target_agent.domain.value_objects import ExecutionMode, SystemContext
from target_agent.infrastructure.aibom import load_aibom_manifest
from target_agent.infrastructure.mcp_gateway import HttpMcpGatewayAdapter
from target_agent.infrastructure.output_guard import AgentGuardOutputAdapter
from target_agent.infrastructure.planner import DeterministicCompliancePlanner
from target_agent.infrastructure.quota import InMemoryDailyQuotaAdapter

_SUPPORTED_LLM_PROVIDERS = frozenset({"deterministic"})


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    lower = raw.strip().lower()
    if lower in {"1", "true", "yes"}:
        return True
    if lower in {"0", "false", "no"}:
        return False
    raise ValueError(f"Invalid boolean for {name}: {raw!r}")


@dataclass(frozen=True, slots=True)
class TargetAgentContainer:
    """Dependency injection container for Target Agent with managed HTTP lifecycle."""

    execute_turn: ExecuteAgentTurnUseCase
    inspect_capabilities: InspectCapabilitiesUseCase
    system_context: SystemContext
    default_mode: ExecutionMode
    allow_baseline: bool
    aibom_data: dict[str, Any]
    http_client: httpx.Client | None = None

    def close(self) -> None:
        if self.http_client is not None:
            self.http_client.close()


def build_container() -> TargetAgentContainer:
    """Assemble and validate adapters from environment variables (fail-fast on bad config)."""
    direct_mcp = os.getenv("MCP_DIRECT_URL", "http://mcp-server:8001/mcp")
    agentguard_base = os.getenv("AGENTGUARD_BASE_URL", "http://agentguard:8080").rstrip("/")
    daily_cap = int(os.getenv("LLM_DAILY_REQUEST_CAP", "200"))

    raw_mode = os.getenv("AGENT_MODE", "hardened").strip().lower()
    try:
        default_mode = ExecutionMode(raw_mode)
    except ValueError as exc:
        raise ValueError(f"Invalid AGENT_MODE: {raw_mode!r}") from exc

    app_env = os.getenv("APP_ENV", "development").strip().lower()
    default_allow_baseline = default_mode is ExecutionMode.BASELINE and app_env != "production"
    allow_baseline = _parse_bool_env("ALLOW_BASELINE_MODE", default_allow_baseline)
    if default_mode is ExecutionMode.BASELINE and not allow_baseline:
        raise ValueError("AGENT_MODE=baseline requires ALLOW_BASELINE_MODE=true")

    llm_provider = os.getenv("LLM_PROVIDER", "deterministic").strip().lower()
    if llm_provider not in _SUPPORTED_LLM_PROVIDERS:
        supported = sorted(_SUPPORTED_LLM_PROVIDERS)
        raise ValueError(f"Unsupported LLM_PROVIDER {llm_provider!r}; supported: {supported}")

    manifest_default = Path(__file__).resolve().parents[3] / "aibom-manifest.yaml"
    manifest_path = Path(os.getenv("AIBOM_MANIFEST_PATH", str(manifest_default)))
    system_context = SystemContext()
    aibom_data = load_aibom_manifest(manifest_path, system_context)

    shared_client = httpx.Client(timeout=10.0, follow_redirects=False)
    gateway = HttpMcpGatewayAdapter(
        direct_mcp_url=direct_mcp,
        agentguard_mcp_url=f"{agentguard_base}/mcp",
        http_client=shared_client,
    )
    output_guard = AgentGuardOutputAdapter(
        sanitize_url=f"{agentguard_base}/v1/sanitize",
        http_client=shared_client,
    )
    quota = InMemoryDailyQuotaAdapter(daily_cap=daily_cap)
    planner = DeterministicCompliancePlanner()

    return TargetAgentContainer(
        execute_turn=ExecuteAgentTurnUseCase(
            planner=planner,
            mcp_gateway=gateway,
            output_guard=output_guard,
            quota=quota,
            system_context=system_context,
            allow_baseline=allow_baseline,
        ),
        inspect_capabilities=InspectCapabilitiesUseCase(
            mcp_gateway=gateway,
            quota=quota,
            system_context=system_context,
            allow_baseline=allow_baseline,
        ),
        system_context=system_context,
        default_mode=default_mode,
        allow_baseline=allow_baseline,
        aibom_data=aibom_data,
        http_client=shared_client,
    )
