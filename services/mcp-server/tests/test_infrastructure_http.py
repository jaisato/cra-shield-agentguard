"""Integration tests for the FastAPI JSON-RPC 2.0 MCP HTTP Adapter."""

from __future__ import annotations

from fastapi.testclient import TestClient

from mcp_server.infrastructure.http_app import MCP_PROTOCOL_VERSION, create_app


def _client() -> TestClient:
    return TestClient(create_app())


def test_health_ready_and_rest_tools_endpoints() -> None:
    client = _client()
    assert client.get("/healthz").json() == {"status": "ok", "service": "mcp-server"}
    assert client.get("/readyz").json() == {"status": "ready", "tool_count": 6}
    tools_resp = client.get("/tools")
    assert tools_resp.status_code == 200
    assert len(tools_resp.json()["tools"]) == 6


def test_mcp_initialize_and_tools_list() -> None:
    client = _client()
    init_resp = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    ).json()
    assert init_resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION

    list_resp = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
    ).json()
    assert len(list_resp["result"]["tools"]) == 6


def test_mcp_tools_call_success_and_error_mappings() -> None:
    client = _client()

    # Valid tool call
    ok = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "tools/call",
            "params": {"name": "search_kb_docs", "arguments": {"query": "NIS2"}},
        },
    ).json()
    assert ok["result"]["toolName"] == "search_kb_docs"
    assert ok["result"]["structuredContent"]["count"] == 1

    # Wrong jsonrpc version -> -32600
    bad_ver = client.post(
        "/mcp", json={"jsonrpc": "1.0", "id": 3, "method": "tools/list", "params": {}}
    ).json()
    assert bad_ver["error"]["code"] == -32600

    # Unknown RPC method -> -32601
    unknown_method = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {}}
    ).json()
    assert unknown_method["error"]["code"] == -32601

    # Invalid params structure -> -32602
    bad_params = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": 123}},
    ).json()
    assert bad_params["error"]["code"] == -32602

    # Unknown tool -> -32601
    unknown_tool = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        },
    ).json()
    assert unknown_tool["error"]["code"] == -32601

    # SQL safety violation -> -32602
    sql_violation = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "execute_sql_readonly", "arguments": {"sql": "DELETE FROM x"}},
        },
    ).json()
    assert sql_violation["error"]["code"] == -32602

    # Entity not found -> -32004
    not_found = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "get_public_policy", "arguments": {"policy_id": "POL-MISSING"}},
        },
    ).json()
    assert not_found["error"]["code"] == -32004
