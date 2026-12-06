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


def _env_or_default(name: str, default: str) -> str:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip()


def _build_live_planner(
    *,
    llm_provider: str,
    require_https_cloud: bool,
    llm_client: httpx.Client,
) -> PlannerPort:
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    mistral_key = os.getenv("MISTRAL_API_KEY", "").strip()
    groq_key = os.getenv("GROQ_API_KEY", "").strip()

    gemini_url = validate_llm_endpoint_url(
        _env_or_default("GEMINI_API_URL", DEFAULT_GEMINI_INTERACTIONS_URL),
        "GEMINI_API_URL",
        require_https=require_https_cloud,
    )
    mistral_url = validate_llm_endpoint_url(
        _env_or_default("MISTRAL_API_URL", DEFAULT_MISTRAL_CHAT_URL),
        "MISTRAL_API_URL",
        require_https=require_https_cloud,
    )
    groq_url = validate_llm_endpoint_url(
        _env_or_default("GROQ_API_URL", DEFAULT_GROQ_CHAT_URL),
        "GROQ_API_URL",
        require_https=require_https_cloud,
    )
    ollama_base = validate_llm_endpoint_url(
        _env_or_default("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL),
        "OLLAMA_BASE_URL",
        require_https=False,
    )

    gemini_model = _env_or_default("GEMINI_MODEL", DEFAULT_GEMINI_MODEL)
    mistral_model = _env_or_default("MISTRAL_MODEL", DEFAULT_MISTRAL_MODEL)
    groq_model = _env_or_default("GROQ_MODEL", DEFAULT_GROQ_MODEL)
    ollama_model = _env_or_default("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL)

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

    required_keys = {
        "gemini": ("GEMINI_API_KEY", gemini_key),
        "mistral": ("MISTRAL_API_KEY", mistral_key),
        "groq": ("GROQ_API_KEY", groq_key),
    }
    if llm_provider in required_keys:
        env_key_name, key_val = required_keys[llm_provider]
        if not key_val:
            raise ValueError(f"LLM_PROVIDER={llm_provider} requires {env_key_name}")

    chain: list[PlannerPort] = []
    if llm_provider == "ollama":
        chain.append(_make_ollama())
    else:
        ordered_cloud = {
            "gemini": ("gemini", "mistral", "groq"),
            "mistral": ("mistral", "gemini", "groq"),
            "groq": ("groq", "gemini", "mistral"),
            "auto": ("gemini", "mistral", "groq"),
        }[llm_provider]
        builders = {
            "gemini": (bool(gemini_key), _make_gemini),
            "mistral": (bool(mistral_key), _make_mistral),
            "groq": (bool(groq_key), _make_groq),
        }
        for name in ordered_cloud:
            enabled, factory = builders[name]
            if enabled:
                chain.append(factory())

    chain.append(DeterministicCompliancePlanner())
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
    quota = InMemoryDailyQuotaAdapter(daily_cap=daily_cap)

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

    owned_llm_client: httpx.Client | None = None
    if llm_provider == "deterministic":
        planner: PlannerPort = DeterministicCompliancePlanner()
    else:
        if llm_http_client is None:
            owned_llm_client = httpx.Client(timeout=8.0, follow_redirects=False)
            active_llm_client = owned_llm_client
        else:
            active_llm_client = llm_http_client
        try:
            planner = _build_live_planner(
                llm_provider=llm_provider,
                require_https_cloud=(app_env == "production"),
                llm_client=active_llm_client,
            )
        except Exception:
            if owned_llm_client is not None:
                owned_llm_client.close()
            raise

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
