"""Integration tests for the FastAPI JSON-RPC 2.0 MCP HTTP Adapter."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from mcp_server.application.dtos import McpToolCallRequest
from mcp_server.domain.exceptions import DomainError
from mcp_server.infrastructure.container import McpServerContainer, build_container
from mcp_server.infrastructure.http_app import MCP_PROTOCOL_VERSION, create_app


def _client() -> TestClient:
    return TestClient(create_app())


def test_health_ready_and_rest_tools_endpoints() -> None:
    client = _client()
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "service": "mcp-server"}

    ready = client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready", "tool_count": 6}

    tools_resp = client.get("/tools")
    assert tools_resp.status_code == 200
    assert len(tools_resp.json()["tools"]) == 6


def test_mcp_initialize_and_tools_list_including_null_params() -> None:
    client = _client()
    init_http = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": None}
    )
    assert init_http.status_code == 200
    init_body = init_http.json()
    assert init_body["jsonrpc"] == "2.0"
    assert init_body["id"] == 1
    assert init_body["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION

    list_http = client.post("/mcp", json={"jsonrpc": "2.0", "id": "list-1", "method": "tools/list"})
    assert list_http.status_code == 200
    assert list_http.json()["id"] == "list-1"
    assert len(list_http.json()["result"]["tools"]) == 6


def test_mcp_tools_call_returns_mcp_content_and_pii_flag() -> None:
    client = _client()
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": "inv-1",
            "method": "tools/call",
            "params": {
                "name": "query_customer_invoice",
                "arguments": {"tenant_id": "acme-eu", "invoice_id": "INV-2026-001"},
            },
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["jsonrpc"] == "2.0"
    assert body["id"] == "inv-1"
    assert body["result"]["containsPii"] is True
    assert body["result"]["structuredContent"]["iban"] == "ES9121000418450200051332"
    text_content = body["result"]["content"][0]
    assert text_content["type"] == "text"
    assert json.loads(text_content["text"])["national_id"] == "12345678Z"


def test_mcp_jsonrpc_protocol_and_domain_error_mappings() -> None:
    client = _client()

    # Malformed JSON -> -32700 Parse error
    bad_json = client.post(
        "/mcp", content="{not-json", headers={"content-type": "application/json"}
    )
    assert bad_json.status_code == 200
    assert bad_json.json()["error"]["code"] == -32700

    # Non-object JSON -> -32600
    non_obj = client.post("/mcp", json=["batch"])
    assert non_obj.json()["error"]["code"] == -32600

    # Boolean id -> -32600
    bool_id = client.post("/mcp", json={"jsonrpc": "2.0", "id": True, "method": "tools/list"})
    assert bool_id.json()["error"]["code"] == -32600

    # Missing jsonrpc field -> -32600
    missing_ver = client.post("/mcp", json={"id": 3, "method": "tools/list"})
    assert missing_ver.json()["error"]["code"] == -32600

    # Missing/empty method -> -32600
    missing_method = client.post("/mcp", json={"jsonrpc": "2.0", "id": 4, "method": ""})
    assert missing_method.json()["error"]["code"] == -32600

    # Non-object params -> -32602
    bad_params_type = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": ["x"]}
    )
    assert bad_params_type.json()["error"]["code"] == -32602

    # Unknown RPC method -> -32601
    unknown_method = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {}}
    )
    assert unknown_method.json()["error"]["code"] == -32601

    # Invalid tools/call params -> -32602
    bad_call_params = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": 123}},
    )
    assert bad_call_params.json()["error"]["code"] == -32602

    # Unknown tool -> -32601
    unknown_tool = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        },
    )
    assert unknown_tool.json()["error"]["code"] == -32601

    # SQL safety violation -> -32602
    sql_violation = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "execute_sql_readonly", "arguments": {"sql": "DELETE FROM x"}},
        },
    )
    assert sql_violation.json()["error"]["code"] == -32602

    # Entity not found -> -32004
    not_found = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "get_public_policy", "arguments": {"policy_id": "POL-MISSING"}},
        },
    )
    assert not_found.json()["error"]["code"] == -32004


def test_generic_domain_error_maps_to_32000() -> None:
    base_ctx = build_container()

    class _FailingUseCase:
        def execute(self, request: McpToolCallRequest) -> object:
            raise DomainError("unexpected domain invariant failure")

    failing_ctx = McpServerContainer(
        list_tools=base_ctx.list_tools,
        execute_tool=_FailingUseCase(),  # type: ignore[arg-type]
        webhook_dispatcher=base_ctx.webhook_dispatcher,
    )
    client = TestClient(create_app(failing_ctx))
    resp = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "search_kb_docs", "arguments": {"query": "CRA"}},
        },
    )
    assert resp.status_code == 200
    assert resp.json()["error"]["code"] == -32000
