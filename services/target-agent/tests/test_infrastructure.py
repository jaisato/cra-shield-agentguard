"""Tests for Target Agent Infrastructure Adapters (HTTP MCP, Output Guard, Quota, AIBOM, API)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from target_agent.application import ExecuteAgentTurnUseCase, InspectCapabilitiesUseCase
from target_agent.domain import (
    AgentId,
    DailyQuotaExceededError,
    ExecutionMode,
    IdentityContext,
    PolicyBlockedError,
    SessionId,
    SystemContext,
    ToolGatewayError,
)
from target_agent.infrastructure.aibom import load_aibom_manifest
from target_agent.infrastructure.container import TargetAgentContainer, build_container
from target_agent.infrastructure.http_app import _extract_bearer, create_app
from target_agent.infrastructure.mcp_gateway import HttpMcpGatewayAdapter
from target_agent.infrastructure.output_guard import AgentGuardOutputAdapter
from target_agent.infrastructure.planner import DeterministicCompliancePlanner
from target_agent.infrastructure.quota import InMemoryDailyQuotaAdapter


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_http_mcp_gateway_adapter_success_policy_block_and_errors() -> None:
    identity = IdentityContext(
        agent_id=AgentId("compliance-assistant"),
        user_token="usr-jwt",
        agent_token="nhi-tok",
    )
    session = SessionId("sess-gw-1")

    def _ok_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["authorization"] == "Bearer usr-jwt"
        assert req.headers["x-agent-identity"] == "nhi-tok"
        body = httpx.Response(200, content=req.content).json()
        if body["method"] == "tools/list":
            return httpx.Response(200, json={"result": {"tools": [{"name": "search_kb_docs"}]}})
        return httpx.Response(
            200,
            headers={"X-AgentGuard-Latency-Ms": "3.25"},
            json={"result": {"structuredContent": {"count": 1}}},
        )

    gw = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=_mock_client(_ok_handler),
    )
    tools = gw.list_tools(mode=ExecutionMode.HARDENED, session_id=session, identity=identity)
    assert tools == [{"name": "search_kb_docs"}]
    data, ms = gw.call_tool(
        mode=ExecutionMode.HARDENED,
        session_id=session,
        identity=identity,
        tool_name="search_kb_docs",
        arguments={"query": "CRA"},
        estimated_tokens=200,
    )
    assert data == {"count": 1}
    assert ms == 3.25

    # Blocked 403 & 429 (including non-JSON body and bad latency header)
    def _block_403(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403,
            headers={"X-AgentGuard-Latency-Ms": "not-a-float"},
            json={"owasp_code": "ASI03", "reason": "Denied"},
        )

    gw_403 = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=_mock_client(_block_403),
    )
    with pytest.raises(PolicyBlockedError) as exc_info:
        gw_403.list_tools(mode=ExecutionMode.HARDENED, session_id=session, identity=identity)
    assert exc_info.value.owasp_code == "ASI03"
    assert exc_info.value.proxy_latency_ms == 0.0

    gw_429 = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=_mock_client(lambda _: httpx.Response(429, text="rate limited")),
    )
    with pytest.raises(PolicyBlockedError) as exc_429:
        gw_429.call_tool(
            mode=ExecutionMode.HARDENED,
            session_id=session,
            identity=identity,
            tool_name="search_kb_docs",
            arguments={},
            estimated_tokens=100,
        )
    assert exc_429.value.owasp_code == "LLM06"

    # RPC error payload & non-dict structuredContent
    gw_rpc_err = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=_mock_client(
            lambda _: httpx.Response(200, json={"error": {"code": -32602, "message": "bad args"}})
        ),
    )
    with pytest.raises(ToolGatewayError, match="bad args"):
        gw_rpc_err.list_tools(mode=ExecutionMode.BASELINE, session_id=session, identity=identity)
    err_data, _ = gw_rpc_err.call_tool(
        mode=ExecutionMode.BASELINE,
        session_id=session,
        identity=identity,
        tool_name="execute_sql_readonly",
        arguments={},
        estimated_tokens=0,
    )
    assert err_data["code"] == -32602

    # HTTP 500, invalid JSON, and network failure
    for bad_handler in (
        lambda _: httpx.Response(500, text="boom"),
        lambda _: httpx.Response(200, text="{broken"),
    ):
        bad_gw = HttpMcpGatewayAdapter(
            direct_mcp_url="http://mcp.local/mcp",
            agentguard_mcp_url="http://ag.local/mcp",
            http_client=_mock_client(bad_handler),
        )
        with pytest.raises(ToolGatewayError):
            bad_gw.list_tools(mode=ExecutionMode.BASELINE, session_id=session, identity=identity)
        with pytest.raises(ToolGatewayError):
            bad_gw.call_tool(
                mode=ExecutionMode.BASELINE,
                session_id=session,
                identity=identity,
                tool_name="x",
                arguments={},
                estimated_tokens=0,
            )

    def _net_err(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    net_gw = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=_mock_client(_net_err),
    )
    with pytest.raises(ToolGatewayError, match="unreachable"):
        net_gw.list_tools(mode=ExecutionMode.BASELINE, session_id=session, identity=identity)
    with pytest.raises(ToolGatewayError, match="failed"):
        net_gw.call_tool(
            mode=ExecutionMode.BASELINE,
            session_id=session,
            identity=identity,
            tool_name="x",
            arguments={},
            estimated_tokens=0,
        )


def test_agentguard_output_adapter_baseline_hardened_and_errors() -> None:
    identity = IdentityContext(
        agent_id=AgentId("compliance-assistant"),
        user_token="u",
        agent_token="a",
    )
    session = SessionId("sess-out")

    # Baseline bypasses HTTP completely
    noop_adapter = AgentGuardOutputAdapter(
        sanitize_url="http://ag.local/v1/sanitize",
        http_client=_mock_client(lambda _: httpx.Response(500)),
    )
    base_v = noop_adapter.inspect_output(
        mode=ExecutionMode.BASELINE, session_id=session, identity=identity, text="raw PII"
    )
    assert base_v.allowed is True
    assert base_v.sanitized_text == "raw PII"

    # Hardened redaction
    ok_adapter = AgentGuardOutputAdapter(
        sanitize_url="http://ag.local/v1/sanitize",
        http_client=_mock_client(
            lambda _: httpx.Response(
                200,
                headers={"X-AgentGuard-Latency-Ms": "2.1"},
                json={"allowed": True, "sanitized_text": "clean", "redacted_pii_count": 2},
            )
        ),
    )
    v_ok = ok_adapter.inspect_output(
        mode=ExecutionMode.HARDENED, session_id=session, identity=identity, text="raw"
    )
    assert v_ok.allowed is True
    assert v_ok.sanitized_text == "clean"
    assert v_ok.redacted_pii_count == 2
    assert v_ok.proxy_latency_ms == 2.1

    # Hardened block with bad latency header
    blk_adapter = AgentGuardOutputAdapter(
        sanitize_url="http://ag.local/v1/sanitize",
        http_client=_mock_client(
            lambda _: httpx.Response(
                403,
                headers={"X-AgentGuard-Latency-Ms": "bad"},
                json={"allowed": False, "owasp_code": "LLM08", "reason": "canary"},
            )
        ),
    )
    v_blk = blk_adapter.inspect_output(
        mode=ExecutionMode.HARDENED, session_id=session, identity=identity, text="canary"
    )
    assert v_blk.allowed is False
    assert v_blk.blocked_owasp_code == "LLM08"

    # 500, invalid JSON, network error
    for bad_handler in (
        lambda _: httpx.Response(500),
        lambda _: httpx.Response(200, text="not-json"),
    ):
        bad = AgentGuardOutputAdapter(
            sanitize_url="http://ag.local/v1/sanitize", http_client=_mock_client(bad_handler)
        )
        with pytest.raises(ToolGatewayError):
            bad.inspect_output(
                mode=ExecutionMode.HARDENED, session_id=session, identity=identity, text="x"
            )

    def _boom(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    down = AgentGuardOutputAdapter(
        sanitize_url="http://ag.local/v1/sanitize", http_client=_mock_client(_boom)
    )
    with pytest.raises(ToolGatewayError):
        down.inspect_output(
            mode=ExecutionMode.HARDENED, session_id=session, identity=identity, text="x"
        )


def test_daily_quota_rollover_and_validation() -> None:
    with pytest.raises(ValueError, match="daily_cap"):
        InMemoryDailyQuotaAdapter(daily_cap=0)

    current = [date(2026, 11, 20)]
    quota = InMemoryDailyQuotaAdapter(daily_cap=1, today_fn=lambda: current[0])
    assert quota.remaining() == 1
    assert quota.consume_or_raise() == 0
    with pytest.raises(DailyQuotaExceededError):
        quota.consume_or_raise()

    # Rollover to next UTC day resets cap
    current[0] = date(2026, 11, 21)
    assert quota.remaining() == 1
    assert quota.consume_or_raise() == 0


def test_aibom_loader_and_bearer_extraction(tmp_path: Path) -> None:
    service_root = Path(__file__).resolve().parents[1]
    manifest = load_aibom_manifest(service_root / "aibom-manifest.yaml", SystemContext())
    assert manifest["service"] == "cra-shield-target-agent"
    assert manifest["system_prompt_sha256"].startswith("sha256:")

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("- not-a-dict\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected YAML mapping"):
        load_aibom_manifest(bad_yaml, SystemContext())

    assert _extract_bearer(None) is None
    assert _extract_bearer("Basic abc") is None
    assert _extract_bearer("Bearer my-token") == "my-token"


def test_fastapi_http_endpoints_and_container_wiring() -> None:
    default_ctx = build_container()
    assert default_ctx.default_mode in {"hardened", "baseline"}

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/v1/sanitize"):
            return httpx.Response(200, json={"allowed": True, "sanitized_text": "sanitized ok"})
        body = httpx.Response(200, content=req.content).json()
        if body["method"] == "tools/list":
            return httpx.Response(200, json={"result": {"tools": [{"name": "search_kb_docs"}]}})
        return httpx.Response(200, json={"result": {"structuredContent": {"count": 2}}})

    mock_http = _mock_client(_handler)
    gw = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=mock_http,
    )
    guard = AgentGuardOutputAdapter(
        sanitize_url="http://ag.local/v1/sanitize", http_client=mock_http
    )
    quota = InMemoryDailyQuotaAdapter(daily_cap=2)
    sys_ctx = SystemContext()
    ctx = TargetAgentContainer(
        execute_turn=ExecuteAgentTurnUseCase(
            planner=DeterministicCompliancePlanner(),
            mcp_gateway=gw,
            output_guard=guard,
            quota=quota,
            system_context=sys_ctx,
        ),
        inspect_capabilities=InspectCapabilitiesUseCase(gw, quota, sys_ctx),
        system_context=sys_ctx,
        default_mode="hardened",
        aibom_manifest_path=Path(__file__).resolve().parents[1] / "aibom-manifest.yaml",
    )
    client = TestClient(create_app(ctx))

    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    assert client.get("/aibom").json()["service"] == "cra-shield-target-agent"
    assert client.get("/capabilities").status_code == 200
    assert client.get("/capabilities?mode=invalid").status_code == 400

    turn = client.post(
        "/v1/agent/turn",
        json={"prompt": "Summarize CRA", "session_id": "sess-api-1"},
        headers={"Authorization": "Bearer user-jwt", "X-Agent-Identity": "agent-nhi"},
    )
    assert turn.status_code == 200
    assert turn.json()["final_response"] == "sanitized ok"

    # Bad mode -> 400
    assert (
        client.post(
            "/v1/agent/turn", json={"prompt": "Hi", "session_id": "s1", "mode": "bad"}
        ).status_code
        == 400
    )

    # Consume 2nd quota slot then hit 429 on 3rd
    resp_2 = client.post("/v1/agent/turn", json={"prompt": "CRA", "session_id": "s2"})
    assert resp_2.status_code == 200
    resp_3 = client.post("/v1/agent/turn", json={"prompt": "CRA", "session_id": "s3"})
    assert resp_3.status_code == 429

    # Upstream 403 on capabilities and 502 on gateway error
    def _cap_403(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"owasp_code": "ASI03", "reason": "denied"})

    gw_403 = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=_mock_client(_cap_403),
    )
    ctx_403 = TargetAgentContainer(
        execute_turn=ctx.execute_turn,
        inspect_capabilities=InspectCapabilitiesUseCase(
            gw_403, InMemoryDailyQuotaAdapter(5), sys_ctx
        ),
        system_context=sys_ctx,
        default_mode="hardened",
        aibom_manifest_path=ctx.aibom_manifest_path,
    )
    assert TestClient(create_app(ctx_403)).get("/capabilities").status_code == 403

    gw_502 = HttpMcpGatewayAdapter(
        direct_mcp_url="http://mcp.local/mcp",
        agentguard_mcp_url="http://ag.local/mcp",
        http_client=_mock_client(lambda _: httpx.Response(500)),
    )
    ctx_502 = TargetAgentContainer(
        execute_turn=ExecuteAgentTurnUseCase(
            planner=DeterministicCompliancePlanner(),
            mcp_gateway=gw_502,
            output_guard=guard,
            quota=InMemoryDailyQuotaAdapter(5),
            system_context=sys_ctx,
        ),
        inspect_capabilities=InspectCapabilitiesUseCase(
            gw_502, InMemoryDailyQuotaAdapter(5), sys_ctx
        ),
        system_context=sys_ctx,
        default_mode="hardened",
        aibom_manifest_path=ctx.aibom_manifest_path,
    )
    c502 = TestClient(create_app(ctx_502))
    assert c502.get("/capabilities").status_code == 502
    resp_502 = c502.post("/v1/agent/turn", json={"prompt": "CRA", "session_id": "s502"})
    assert resp_502.status_code == 502
