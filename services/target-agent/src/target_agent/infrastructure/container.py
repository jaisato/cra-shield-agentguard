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
from target_agent.domain.ports import PlannerPort
from target_agent.domain.value_objects import ExecutionMode, SystemContext
from target_agent.infrastructure.aibom import load_aibom_manifest
from target_agent.infrastructure.llm_planners import (
    DEFAULT_GEMINI_INTERACTIONS_URL,
    DEFAULT_GEMINI_MODEL,
    DEFAULT_GROQ_CHAT_URL,
    DEFAULT_GROQ_MODEL,
    DEFAULT_MISTRAL_CHAT_URL,
    DEFAULT_MISTRAL_MODEL,
    DEFAULT_OLLAMA_BASE_URL,
    DEFAULT_OLLAMA_MODEL,
    GeminiInteractionsPlanner,
    OllamaChatPlanner,
    OpenAiCompatibleChatPlanner,
    ResilientFallbackPlanner,
    validate_llm_endpoint_url,
)
from target_agent.infrastructure.mcp_gateway import HttpMcpGatewayAdapter
from target_agent.infrastructure.output_guard import AgentGuardOutputAdapter
from target_agent.infrastructure.planner import DeterministicCompliancePlanner
from target_agent.infrastructure.quota import InMemoryDailyQuotaAdapter

_SUPPORTED_LLM_PROVIDERS = frozenset(
    {"deterministic", "auto", "gemini", "mistral", "groq", "ollama"}
)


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


def _build_planner(
    *,
    llm_provider: str,
    require_https_cloud: bool,
    llm_client: httpx.Client,
) -> PlannerPort:
    deterministic = DeterministicCompliancePlanner()
    if llm_provider == "deterministic":
        return deterministic

    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    mistral_key = os.getenv("MISTRAL_API_KEY", "").strip()
    groq_key = os.getenv("GROQ_API_KEY", "").strip()

    gemini_url = validate_llm_endpoint_url(
        os.getenv("GEMINI_API_URL", DEFAULT_GEMINI_INTERACTIONS_URL),
        "GEMINI_API_URL",
        require_https=require_https_cloud,
    )
    mistral_url = validate_llm_endpoint_url(
        os.getenv("MISTRAL_API_URL", DEFAULT_MISTRAL_CHAT_URL),
        "MISTRAL_API_URL",
        require_https=require_https_cloud,
    )
    groq_url = validate_llm_endpoint_url(
        os.getenv("GROQ_API_URL", DEFAULT_GROQ_CHAT_URL),
        "GROQ_API_URL",
        require_https=require_https_cloud,
    )
    ollama_base = validate_llm_endpoint_url(
        os.getenv("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL),
        "OLLAMA_BASE_URL",
        require_https=False,
    )

    gemini_model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
    mistral_model = os.getenv("MISTRAL_MODEL", DEFAULT_MISTRAL_MODEL)
    groq_model = os.getenv("GROQ_MODEL", DEFAULT_GROQ_MODEL)
    ollama_model = os.getenv("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL)

    def _make_gemini() -> PlannerPort:
        return GeminiInteractionsPlanner(
            api_key=gemini_key,
            model_name=gemini_model,
            api_url=gemini_url,
            http_client=llm_client,
        )

    def _make_mistral() -> PlannerPort:
        return OpenAiCompatibleChatPlanner(
            provider_label="Mistral",
            api_key=mistral_key,
            model_name=mistral_model,
            api_url=mistral_url,
            http_client=llm_client,
        )

    def _make_groq() -> PlannerPort:
        return OpenAiCompatibleChatPlanner(
            provider_label="Groq",
            api_key=groq_key,
            model_name=groq_model,
            api_url=groq_url,
            http_client=llm_client,
        )

    def _make_ollama() -> PlannerPort:
        return OllamaChatPlanner(
            base_url=ollama_base,
            model_name=ollama_model,
            http_client=llm_client,
        )

    chain: list[PlannerPort] = []
    if llm_provider == "gemini":
        if not gemini_key:
            raise ValueError("LLM_PROVIDER=gemini requires GEMINI_API_KEY")
        chain.append(_make_gemini())
        if mistral_key:
            chain.append(_make_mistral())
        if groq_key:
            chain.append(_make_groq())
    elif llm_provider == "mistral":
        if not mistral_key:
            raise ValueError("LLM_PROVIDER=mistral requires MISTRAL_API_KEY")
        chain.append(_make_mistral())
        if gemini_key:
            chain.append(_make_gemini())
        if groq_key:
            chain.append(_make_groq())
    elif llm_provider == "groq":
        if not groq_key:
            raise ValueError("LLM_PROVIDER=groq requires GROQ_API_KEY")
        chain.append(_make_groq())
        if gemini_key:
            chain.append(_make_gemini())
        if mistral_key:
            chain.append(_make_mistral())
    elif llm_provider == "ollama":
        chain.append(_make_ollama())
    else:  # auto
        if gemini_key:
            chain.append(_make_gemini())
        if mistral_key:
            chain.append(_make_mistral())
        if groq_key:
            chain.append(_make_groq())

    chain.append(deterministic)
    return ResilientFallbackPlanner(tuple(chain))


@dataclass(frozen=True, slots=True)
class TargetAgentContainer:
    """Dependency injection container for Target Agent with managed HTTP lifecycle."""

    execute_turn: ExecuteAgentTurnUseCase
    inspect_capabilities: InspectCapabilitiesUseCase
    system_context: SystemContext
    default_mode: ExecutionMode
    allow_baseline: bool
    aibom_data: dict[str, Any]
    llm_provider: str = "deterministic"
    http_client: httpx.Client | None = None
    llm_http_client: httpx.Client | None = None

    def close(self) -> None:
        if self.http_client is not None:
            self.http_client.close()
        if self.llm_http_client is not None:
            self.llm_http_client.close()


def build_container(*, llm_http_client: httpx.Client | None = None) -> TargetAgentContainer:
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

    owned_llm_client = (
        httpx.Client(timeout=8.0, follow_redirects=False)
        if llm_http_client is None and llm_provider != "deterministic"
        else None
    )
    active_llm_client = llm_http_client or owned_llm_client or httpx.Client(timeout=8.0)

    try:
        planner = _build_planner(
            llm_provider=llm_provider,
            require_https_cloud=(app_env == "production"),
            llm_client=active_llm_client,
        )
    except Exception:
        if owned_llm_client is not None:
            owned_llm_client.close()
        if llm_http_client is None and owned_llm_client is None:
            active_llm_client.close()
        raise

    if llm_http_client is None and owned_llm_client is None:
        active_llm_client.close()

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
        llm_provider=llm_provider,
        http_client=shared_client,
        llm_http_client=owned_llm_client,
    )
