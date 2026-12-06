"""Tests for live HTTP LLM Planner Adapters, Failover Chain, and Container Wiring."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from target_agent.application import ExecuteAgentTurnUseCase, InspectCapabilitiesUseCase
from target_agent.domain import ExecutionMode, LlmProviderError, PromptText, SystemContext
from target_agent.infrastructure.aibom import load_aibom_manifest
from target_agent.infrastructure.container import TargetAgentContainer, build_container
from target_agent.infrastructure.http_app import create_app
from target_agent.infrastructure.llm_planners import (
    GeminiInteractionsPlanner,
    OllamaChatPlanner,
    OpenAiCompatibleChatPlanner,
    ResilientFallbackPlanner,
    parse_llm_plan_json,
    validate_llm_endpoint_url,
)
from target_agent.infrastructure.mcp_gateway import HttpMcpGatewayAdapter
from target_agent.infrastructure.output_guard import AgentGuardOutputAdapter
from target_agent.infrastructure.planner import DeterministicCompliancePlanner
from target_agent.infrastructure.quota import InMemoryDailyQuotaAdapter


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_validate_llm_endpoint_url_enforces_scheme_and_never_reflects_secrets() -> None:
    assert (
        validate_llm_endpoint_url(
            " https://generativelanguage.googleapis.com/v1beta/interactions ",
            "GEMINI_API_URL",
            require_https=True,
        )
        == "https://generativelanguage.googleapis.com/v1beta/interactions"
    )
    assert (
        validate_llm_endpoint_url(
            "http://host.docker.internal:11434", "OLLAMA_BASE_URL", require_https=False
        )
        == "http://host.docker.internal:11434"
    )
    # Secret in http:// query string under require_https=True MUST NOT leak in ValueError message
    with pytest.raises(ValueError, match="forbidden") as exc_q:
        validate_llm_endpoint_url(
            "http://generativelanguage.googleapis.com/v1beta?key=SUPER_SECRET_KEY_123",
            "GEMINI_API_URL",
            require_https=True,
        )
    assert "SUPER_SECRET_KEY_123" not in str(exc_q.value)

    # Raw pasted API key (missing scheme/host) MUST NOT be reflected in ValueError message
    with pytest.raises(ValueError, match="Invalid URL scheme") as exc_raw:
        validate_llm_endpoint_url("AIzaSyRawPastedSecret999", "GEMINI_API_URL", require_https=True)
    assert "AIzaSyRawPastedSecret999" not in str(exc_raw.value)

    with pytest.raises(ValueError, match="Invalid URL scheme"):
        validate_llm_endpoint_url(
            "http://insecure.example/v1", "GEMINI_API_URL", require_https=True
        )
    with pytest.raises(ValueError, match="missing hostname"):
        validate_llm_endpoint_url("https://", "GEMINI_API_URL", require_https=True)
    for bad_comp in (
        "https://user:pass@api.mistral.ai/v1/chat/completions",
        "https://api.mistral.ai/v1/chat/completions;param=1",
        "https://api.mistral.ai/v1/chat/completions#frag",
    ):
        with pytest.raises(ValueError, match="forbidden"):
            validate_llm_endpoint_url(bad_comp, "MISTRAL_API_URL", require_https=True)


def test_parse_llm_plan_json_fences_bounds_and_strict_argument_types() -> None:
    fenced = '```json\n{"tool_calls": [], "direct_response": "CRA Art. 14 summary"}\n```'
    out = parse_llm_plan_json(fenced, model_name="gemini-3.8-flash", total_tokens=0, prompt_len=60)
    assert out.model_name == "gemini-3.8-flash"
    assert out.tool_calls == ()
    assert out.direct_response == "CRA Art. 14 summary"
    assert out.estimated_tokens == 120

    empty_direct = parse_llm_plan_json(
        '{"tool_calls": [], "direct_response": "   "}',
        model_name="m",
        total_tokens=210,
        prompt_len=10,
    )
    assert empty_direct.direct_response == "No tools were required for this compliance inquiry."
    assert empty_direct.estimated_tokens == 210

    # Supports dict arguments, stringified JSON arguments, null arguments, and omitted arguments
    many = {
        "tool_calls": [
            {"tool_name": "search_kb_docs", "arguments": {"query": "CRA"}}
            if i % 3 == 0
            else {"tool_name": "search_kb_docs", "arguments": '{"query": "NIS2"}'}
            if i % 3 == 1
            else {"tool_name": "get_public_policy", "arguments": None}
            for i in range(18)
        ],
        "direct_response": "ignored because tool_calls non-empty",
    }
    many_out = parse_llm_plan_json(
        json.dumps(many), model_name="m", total_tokens=300, prompt_len=20
    )
    assert len(many_out.tool_calls) == 15
    assert many_out.tool_calls[0].estimated_tokens == 1500
    assert many_out.tool_calls[0].arguments == {"query": "CRA"}
    assert many_out.tool_calls[1].arguments == {"query": "NIS2"}
    assert many_out.tool_calls[2].arguments == {}
    assert many_out.direct_response is None

    # Empty arguments_json string defaults to {}
    empty_arg_json = parse_llm_plan_json(
        '{"tool_calls": [{"tool_name": "search_kb_docs", "arguments_json": "  "}], '
        '"direct_response": ""}',
        model_name="m",
        total_tokens=150,
        prompt_len=10,
    )
    assert empty_arg_json.tool_calls[0].arguments == {}
    assert empty_arg_json.tool_calls[0].estimated_tokens == 250

    # Error branches including tool_name: null, non-dict arguments, and non-str arguments_json
    for bad_raw in (
        "{broken",
        '["not-an-object"]',
        '{"tool_calls": "not-a-list"}',
        '{"tool_calls": ["not-a-dict"]}',
        '{"tool_calls": [{"tool_name": null}]}',
        '{"tool_calls": [{"tool_name": 123}]}',
        '{"tool_calls": [{"tool_name": "  "}]}',
        '{"tool_calls": [{"tool_name": "x", "arguments": [1, 2]}]}',
        '{"tool_calls": [{"tool_name": "x", "arguments": "{bad"}]}',
        '{"tool_calls": [{"tool_name": "x", "arguments": "[1, 2]"}]}',
        '{"tool_calls": [{"tool_name": "x", "arguments_json": 123}]}',
        '{"tool_calls": [{"tool_name": "x", "arguments_json": "{bad"}]}',
        '{"tool_calls": [{"tool_name": "x", "arguments_json": "[1,2]"}]}',
    ):
        with pytest.raises(LlmProviderError):
            parse_llm_plan_json(bad_raw, model_name="m", total_tokens=10, prompt_len=10)


def test_gemini_interactions_planner_success_and_error_paths() -> None:
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        GeminiInteractionsPlanner(
            api_key="  ", http_client=_mock_client(lambda _: httpx.Response(200))
        )

    sys_ctx = SystemContext()

    def _ok_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["x-goog-api-key"] == "gem-test-key"
        assert "key=" not in str(req.url)
        payload = json.loads(req.content)
        assert payload["store"] is False
        assert payload["model"] == "gemini-3.8-flash"
        return httpx.Response(
            200,
            json={
                "steps": [
                    {"type": "thought", "signature": "sig"},
                    "non-dict-step-ignored",
                    {"type": "model_output", "content": "non-list-ignored"},
                    {
                        "type": "model_output",
                        "content": [
                            {"type": "image"},
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {
                                        "tool_calls": [
                                            {
                                                "tool_name": "search_kb_docs",
                                                "arguments_json": '{"query":"CRA","limit":2}',
                                            }
                                        ],
                                        "direct_response": "",
                                    }
                                ),
                            },
                        ],
                    },
                ],
                "usage": {"total_tokens": 245},
            },
        )

    planner = GeminiInteractionsPlanner(
        api_key="gem-test-key", model_name="  ", http_client=_mock_client(_ok_handler)
    )
    res = planner.plan(PromptText("Summarize CRA"), sys_ctx, ["search_kb_docs"])
    assert res.model_name == "gemini-3.8-flash"
    assert res.estimated_tokens == 245
    assert len(res.tool_calls) == 1
    assert res.tool_calls[0].arguments == {"query": "CRA", "limit": 2}

    for handler in (
        lambda _: (_ for _ in ()).throw(httpx.ConnectError("down")),
        lambda _: httpx.Response(429, json={"error": "quota"}),
        lambda _: httpx.Response(200, text="not-json"),
        lambda _: httpx.Response(200, json=["not-dict"]),
        lambda _: httpx.Response(200, json={"steps": "not-list"}),
        lambda _: httpx.Response(200, json={"steps": [{"type": "thought"}]}),
    ):
        bad_p = GeminiInteractionsPlanner(api_key="k", http_client=_mock_client(handler))
        with pytest.raises(LlmProviderError):
            bad_p.plan(PromptText("CRA"), sys_ctx, [])


def test_openai_compatible_and_ollama_planners_success_and_errors() -> None:
    sys_ctx = SystemContext()
    with pytest.raises(ValueError, match="API key"):
        OpenAiCompatibleChatPlanner(
            provider_label="Mistral",
            api_key="",
            model_name="mistral-small-latest",
            api_url="https://api.mistral.ai/v1/chat/completions",
            http_client=_mock_client(lambda _: httpx.Response(200)),
        )
    with pytest.raises(ValueError, match="Model name"):
        OpenAiCompatibleChatPlanner(
            provider_label="Mistral",
            api_key="mis-key",
            model_name="   ",
            api_url="https://api.mistral.ai/v1/chat/completions",
            http_client=_mock_client(lambda _: httpx.Response(200)),
        )

    def _mistral_ok(req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"] == "Bearer mis-key"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "tool_calls": [
                                        {
                                            "tool_name": "get_public_policy",
                                            "arguments": {"policy_id": "POL-CRA-014"},
                                        }
                                    ],
                                    "direct_response": "",
                                }
                            )
                        }
                    }
                ],
                "usage": {"total_tokens": 180},
            },
        )

    mistral = OpenAiCompatibleChatPlanner(
        provider_label="Mistral",
        api_key="mis-key",
        model_name="mistral-small-latest",
        api_url="https://api.mistral.ai/v1/chat/completions",
        http_client=_mock_client(_mistral_ok),
    )
    m_out = mistral.plan(PromptText("Fetch policy POL-CRA-014"), sys_ctx, [])
    assert m_out.model_name == "mistral-small-latest"
    assert m_out.tool_calls[0].arguments == {"policy_id": "POL-CRA-014"}
    assert m_out.estimated_tokens == 180

    for bad_h in (
        lambda _: (_ for _ in ()).throw(httpx.ReadTimeout("timeout")),
        lambda _: httpx.Response(402, text="Payment Required"),
        lambda _: httpx.Response(200, text="{bad"),
        lambda _: httpx.Response(200, json={"choices": []}),
        lambda _: httpx.Response(200, json={"choices": [{"message": {"content": "  "}}]}),
    ):
        bad_m = OpenAiCompatibleChatPlanner(
            provider_label="Mistral",
            api_key="k",
            model_name="mistral-small-latest",
            api_url="https://api.mistral.ai/v1/chat/completions",
            http_client=_mock_client(bad_h),
        )
        with pytest.raises(LlmProviderError):
            bad_m.plan(PromptText("Hi"), sys_ctx, [])

    # Ollama planner verifies options.temperature == 0.0
    def _ollama_ok(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == "http://ollama.local:11434/api/chat"
        assert json.loads(req.content)["options"] == {"temperature": 0.0}
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": '{"tool_calls": [], "direct_response": "Local Ollama answer"}'
                },
                "prompt_eval_count": 90,
                "eval_count": 40,
            },
        )

    ollama = OllamaChatPlanner(
        base_url="http://ollama.local:11434/",
        model_name="  ",
        http_client=_mock_client(_ollama_ok),
    )
    o_out = ollama.plan(PromptText("Explain NIS2"), sys_ctx, ["search_kb_docs"])
    assert o_out.model_name == "qwen2.5:7b"
    assert o_out.direct_response == "Local Ollama answer"
    assert o_out.estimated_tokens == 130

    for bad_oh in (
        lambda _: (_ for _ in ()).throw(httpx.ConnectError("no ollama")),
        lambda _: httpx.Response(500),
        lambda _: httpx.Response(200, text="not-json"),
        lambda _: httpx.Response(200, json={"message": {"content": ""}}),
    ):
        bad_o = OllamaChatPlanner(http_client=_mock_client(bad_oh))
        with pytest.raises(LlmProviderError):
            bad_o.plan(PromptText("Hi"), sys_ctx, [])


def test_resilient_fallback_planner_and_container_provider_modes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValueError, match="at least one"):
        ResilientFallbackPlanner(())

    failing_gemini = GeminiInteractionsPlanner(
        api_key="k", http_client=_mock_client(lambda _: httpx.Response(503))
    )
    failing_mistral = OpenAiCompatibleChatPlanner(
        provider_label="Mistral",
        api_key="k",
        model_name="mistral-small-latest",
        api_url="https://api.mistral.ai/v1/chat/completions",
        http_client=_mock_client(lambda _: httpx.Response(402)),
    )
    all_fail = ResilientFallbackPlanner((failing_gemini, failing_mistral))
    with pytest.raises(LlmProviderError, match="All configured LLM planners failed"):
        all_fail.plan(PromptText("CRA"), SystemContext(), [])

    chain = ResilientFallbackPlanner(
        (failing_gemini, failing_mistral, DeterministicCompliancePlanner())
    )
    assert len(chain.planners) == 3
    recovered = chain.plan(PromptText("Summarize CRA"), SystemContext(), ["search_kb_docs"])
    assert recovered.model_name == "deterministic-compliance-planner-v1"

    # Invalid daily_cap fails BEFORE allocating any HTTP client
    monkeypatch.setenv("LLM_DAILY_REQUEST_CAP", "0")
    with pytest.raises(ValueError, match="daily_cap"):
        build_container()
    monkeypatch.setenv("LLM_DAILY_REQUEST_CAP", "200")

    monkeypatch.setenv("AGENT_MODE", "hardened")
    monkeypatch.setenv("ALLOW_BASELINE_MODE", "false")
    monkeypatch.setenv("GEMINI_API_URL", "   ")
    monkeypatch.setenv("GEMINI_MODEL", "   ")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    for prov in ("gemini", "mistral", "groq"):
        monkeypatch.setenv("LLM_PROVIDER", prov)
        with pytest.raises(ValueError, match="requires"):
            build_container()

    # Bad URL cleans up owned llm_http_client without leaking
    monkeypatch.setenv("LLM_PROVIDER", "auto")
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("GEMINI_API_URL", "http://not-https.example/v1")
    with pytest.raises(ValueError, match="Invalid URL scheme"):
        build_container()
    monkeypatch.delenv("GEMINI_API_URL", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    monkeypatch.setenv("APP_ENV", "development")

    # Populate all 3 keys and verify chain construction for gemini, mistral, groq, ollama, auto
    monkeypatch.setenv("GEMINI_API_KEY", "g-key")
    monkeypatch.setenv("MISTRAL_API_KEY", "m-key")
    monkeypatch.setenv("GROQ_API_KEY", "q-key")
    for prov in ("gemini", "mistral", "groq", "ollama", "auto"):
        monkeypatch.setenv("LLM_PROVIDER", prov)
        c = build_container()
        try:
            assert c.llm_provider == prov
            assert c.llm_http_client is not None
        finally:
            c.close()
        assert c.llm_http_client is not None and c.llm_http_client.is_closed

    # Injected llm_http_client is not closed by build_container
    ext_client = _mock_client(lambda _: httpx.Response(503))
    monkeypatch.setenv("LLM_PROVIDER", "auto")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    c_ext = build_container(llm_http_client=ext_client)
    c_ext.close()
    assert not ext_client.is_closed
    ext_client.close()


def test_http_app_surfaces_502_when_non_fallback_llm_planner_errors() -> None:
    gw = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=_mock_client(
            lambda _: httpx.Response(200, json={"result": {"tools": [{"name": "search_kb_docs"}]}})
        ),
    )
    guard = AgentGuardOutputAdapter(
        sanitize_url="http://ag.local/v1/sanitize",
        http_client=_mock_client(
            lambda _: httpx.Response(200, json={"allowed": True, "sanitized_text": "ok"})
        ),
    )
    sys_ctx = SystemContext()
    aibom_data = load_aibom_manifest(
        Path(__file__).resolve().parents[1] / "aibom-manifest.yaml", sys_ctx
    )
    failing_only = GeminiInteractionsPlanner(
        api_key="k", http_client=_mock_client(lambda _: httpx.Response(503))
    )
    ctx = TargetAgentContainer(
        execute_turn=ExecuteAgentTurnUseCase(
            planner=failing_only,
            mcp_gateway=gw,
            output_guard=guard,
            quota=InMemoryDailyQuotaAdapter(5),
            system_context=sys_ctx,
            allow_baseline=False,
        ),
        inspect_capabilities=InspectCapabilitiesUseCase(
            gw, InMemoryDailyQuotaAdapter(5), sys_ctx, allow_baseline=False
        ),
        system_context=sys_ctx,
        default_mode=ExecutionMode.HARDENED,
        allow_baseline=False,
        aibom_data=aibom_data,
        llm_provider="gemini",
    )
    with TestClient(create_app(ctx)) as client:
        assert client.get("/healthz").json()["llm_provider"] == "gemini"
        resp = client.post("/v1/agent/turn", json={"prompt": "CRA", "session_id": "s-llm-502"})
        assert resp.status_code == 502
