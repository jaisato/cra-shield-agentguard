"""Inbound HTTP / JSON-RPC 2.0 MCP Adapter powered by FastAPI."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

from mcp_server.application.dtos import McpToolCallRequest
from mcp_server.domain.exceptions import (
    DomainError,
    EntityNotFoundError,
    InvalidInputError,
    SqlSafetyViolationError,
    UnsupportedToolError,
)
from mcp_server.infrastructure.container import McpServerContainer, build_container

MCP_PROTOCOL_VERSION = "2025-03-26"


class JsonRpcRequest(BaseModel):
    """JSON-RPC 2.0 envelope for Model Context Protocol invocations."""

    jsonrpc: str = Field(default="2.0")
    id: str | int | None = None
    method: str
    params: dict[str, Any] = Field(default_factory=dict)


def _rpc_error(req_id: str | int | None, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _rpc_result(req_id: str | int | None, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def create_app(container: McpServerContainer | None = None) -> FastAPI:
    """Build the FastAPI application bound to the given composition root."""
    ctx = container or build_container()
    app = FastAPI(
        title="CRA-Shield Enterprise MCP Server",
        version="0.1.0",
        docs_url="/docs",
    )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "mcp-server"}

    @app.get("/readyz")
    def readyz() -> dict[str, Any]:
        return {"status": "ready", "tool_count": len(ctx.list_tools.execute())}

    @app.get("/tools")
    def list_tools_rest() -> dict[str, Any]:
        tools = ctx.list_tools.execute()
        return {
            "tools": [
                {
                    "name": t.name.value,
                    "description": t.description,
                    "risk_level": t.risk_level.value,
                    "inputSchema": t.input_schema,
                }
                for t in tools
            ]
        }

    @app.post("/mcp")
    def handle_mcp(rpc: JsonRpcRequest) -> dict[str, Any]:
        if rpc.jsonrpc != "2.0":
            return _rpc_error(rpc.id, -32600, "Invalid Request: jsonrpc must be '2.0'")

        if rpc.method == "initialize":
            return _rpc_result(
                rpc.id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": "cra-shield-mcp-server", "version": "0.1.0"},
                    "capabilities": {"tools": {"listChanged": False}},
                },
            )

        if rpc.method == "tools/list":
            tools = ctx.list_tools.execute()
            return _rpc_result(
                rpc.id,
                {
                    "tools": [
                        {
                            "name": t.name.value,
                            "description": t.description,
                            "riskLevel": t.risk_level.value,
                            "inputSchema": t.input_schema,
                        }
                        for t in tools
                    ]
                },
            )

        if rpc.method == "tools/call":
            raw_name = rpc.params.get("name")
            raw_args = rpc.params.get("arguments", {})
            if not isinstance(raw_name, str) or not isinstance(raw_args, dict):
                return _rpc_error(
                    rpc.id,
                    -32602,
                    "Invalid params: 'name' (str) and 'arguments' (object) are required",
                )
            try:
                outcome = ctx.execute_tool.execute(
                    McpToolCallRequest(tool_name=raw_name, arguments=raw_args)
                )
            except UnsupportedToolError as exc:
                return _rpc_error(rpc.id, -32601, str(exc))
            except (InvalidInputError, SqlSafetyViolationError) as exc:
                return _rpc_error(rpc.id, -32602, str(exc))
            except (EntityNotFoundError, DomainError) as exc:
                return _rpc_error(rpc.id, -32004, str(exc))

            return _rpc_result(
                rpc.id,
                {
                    "toolName": outcome.tool_name,
                    "containsPii": outcome.contains_pii,
                    "structuredContent": outcome.data,
                    "isError": False,
                },
            )

        return _rpc_error(rpc.id, -32601, f"Method not found: {rpc.method}")

    return app
