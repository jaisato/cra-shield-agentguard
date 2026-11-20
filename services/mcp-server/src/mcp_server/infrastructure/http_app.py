"""Inbound HTTP / JSON-RPC 2.0 MCP Adapter powered by FastAPI."""

from __future__ import annotations

import json
from typing import Any

from fastapi import FastAPI, Request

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


def _rpc_error(req_id: str | int | None, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _rpc_result(req_id: str | int | None, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _validate_rpc_id(raw_id: Any) -> bool:
    return raw_id is None or (isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool))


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
    async def handle_mcp(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except (json.JSONDecodeError, ValueError):
            return _rpc_error(None, -32700, "Parse error: invalid JSON payload")

        if not isinstance(body, dict):
            return _rpc_error(None, -32600, "Invalid Request: JSON-RPC payload must be an object")

        raw_id = body.get("id")
        if not _validate_rpc_id(raw_id):
            return _rpc_error(
                None, -32600, "Invalid Request: 'id' must be string, integer, or null"
            )

        if body.get("jsonrpc") != "2.0":
            return _rpc_error(raw_id, -32600, "Invalid Request: jsonrpc must be '2.0'")

        method = body.get("method")
        if not isinstance(method, str) or not method:
            return _rpc_error(
                raw_id, -32600, "Invalid Request: 'method' must be a non-empty string"
            )

        raw_params = body.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return _rpc_error(raw_id, -32602, "Invalid params: 'params' must be an object or null")

        if method == "initialize":
            return _rpc_result(
                raw_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": "cra-shield-mcp-server", "version": "0.1.0"},
                    "capabilities": {"tools": {"listChanged": False}},
                },
            )

        if method == "tools/list":
            tools = ctx.list_tools.execute()
            return _rpc_result(
                raw_id,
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

        if method == "tools/call":
            raw_name = params.get("name")
            raw_args = params.get("arguments", {})
            if not isinstance(raw_name, str) or not isinstance(raw_args, dict):
                return _rpc_error(
                    raw_id,
                    -32602,
                    "Invalid params: 'name' (str) and 'arguments' (object) are required",
                )
            try:
                outcome = ctx.execute_tool.execute(
                    McpToolCallRequest(tool_name=raw_name, arguments=raw_args)
                )
            except UnsupportedToolError as exc:
                return _rpc_error(raw_id, -32601, str(exc))
            except (InvalidInputError, SqlSafetyViolationError) as exc:
                return _rpc_error(raw_id, -32602, str(exc))
            except EntityNotFoundError as exc:
                return _rpc_error(raw_id, -32004, str(exc))
            except DomainError as exc:
                return _rpc_error(raw_id, -32000, str(exc))

            return _rpc_result(
                raw_id,
                {
                    "toolName": outcome.tool_name,
                    "containsPii": outcome.contains_pii,
                    "content": [{"type": "text", "text": json.dumps(outcome.data, sort_keys=True)}],
                    "structuredContent": outcome.data,
                    "isError": False,
                },
            )

        return _rpc_error(raw_id, -32601, f"Method not found: {method}")

    return app
