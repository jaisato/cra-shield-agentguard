"""Outbound HTTP JSON-RPC 2.0 MCP Gateway Adapter routing Baseline vs AgentGuard PEP."""

from __future__ import annotations

from typing import Any

import httpx

from target_agent.domain.exceptions import PolicyBlockedError, ToolGatewayError
from target_agent.domain.value_objects import ExecutionMode, IdentityContext, SessionId


def _extract_proxy_latency(headers: httpx.Headers) -> float:
    raw = headers.get("x-agentguard-latency-ms")
    if not raw:
        return 0.0
    try:
        return float(raw)
    except ValueError:
        return 0.0


def _raise_if_policy_blocked(resp: httpx.Response) -> None:
    if resp.status_code not in {403, 429}:
        return
    latency_ms = _extract_proxy_latency(resp.headers)
    try:
        payload = resp.json()
    except ValueError:
        payload = {}
    owasp_code = str(payload.get("owasp_code") or ("LLM06" if resp.status_code == 429 else "LLM03"))
    reason = str(payload.get("reason") or payload.get("detail") or "Blocked by AgentGuard PEP")
    raise PolicyBlockedError(
        owasp_code=owasp_code,
        reason=reason,
        proxy_latency_ms=latency_ms,
    )


class HttpMcpGatewayAdapter:
    """Routes MCP JSON-RPC requests directly (baseline) or via AgentGuard PEP (hardened)."""

    def __init__(
        self,
        *,
        direct_mcp_url: str,
        agentguard_mcp_url: str,
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._direct_url = direct_mcp_url.rstrip("/")
        self._hardened_url = agentguard_mcp_url.rstrip("/")
        self._client = http_client or httpx.Client(timeout=timeout_seconds)

    def _endpoint(self, mode: ExecutionMode) -> str:
        return self._hardened_url if mode is ExecutionMode.HARDENED else self._direct_url

    @staticmethod
    def _build_headers(
        *,
        session_id: SessionId,
        identity: IdentityContext,
        estimated_tokens: int = 0,
    ) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "X-Session-Id": session_id.value,
            "X-Agent-Id": identity.agent_id.value,
            "X-User-Role": identity.user_role,
        }
        if identity.user_token:
            headers["Authorization"] = f"Bearer {identity.user_token}"
        if identity.agent_token:
            headers["X-Agent-Identity"] = identity.agent_token
        if estimated_tokens > 0:
            headers["X-Tokens-Estimate"] = str(estimated_tokens)
        return headers

    def list_tools(
        self,
        *,
        mode: ExecutionMode,
        session_id: SessionId,
        identity: IdentityContext,
    ) -> list[dict[str, Any]]:
        payload = {"jsonrpc": "2.0", "id": f"{session_id.value}:list", "method": "tools/list"}
        try:
            resp = self._client.post(
                self._endpoint(mode),
                json=payload,
                headers=self._build_headers(session_id=session_id, identity=identity),
            )
        except httpx.HTTPError as exc:
            raise ToolGatewayError(f"MCP gateway unreachable: {exc}") from exc

        _raise_if_policy_blocked(resp)
        if resp.status_code >= 400:
            raise ToolGatewayError(f"MCP gateway HTTP error {resp.status_code}")

        try:
            body = resp.json()
        except ValueError as exc:
            raise ToolGatewayError("MCP gateway returned invalid JSON") from exc
        if "error" in body:
            raise ToolGatewayError(str(body["error"].get("message", "MCP error")))
        tools = body.get("result", {}).get("tools", [])
        return tools if isinstance(tools, list) else []

    def call_tool(
        self,
        *,
        mode: ExecutionMode,
        session_id: SessionId,
        identity: IdentityContext,
        tool_name: str,
        arguments: dict[str, Any],
        estimated_tokens: int,
    ) -> tuple[dict[str, Any], float]:
        payload = {
            "jsonrpc": "2.0",
            "id": f"{session_id.value}:{tool_name}",
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        try:
            resp = self._client.post(
                self._endpoint(mode),
                json=payload,
                headers=self._build_headers(
                    session_id=session_id,
                    identity=identity,
                    estimated_tokens=estimated_tokens,
                ),
            )
        except httpx.HTTPError as exc:
            raise ToolGatewayError(f"MCP tool call failed: {exc}") from exc

        _raise_if_policy_blocked(resp)
        if resp.status_code >= 400:
            raise ToolGatewayError(f"MCP tool HTTP error {resp.status_code}")

        latency_ms = _extract_proxy_latency(resp.headers)
        try:
            body = resp.json()
        except ValueError as exc:
            raise ToolGatewayError("MCP tool returned invalid JSON") from exc
        if "error" in body:
            err = body["error"]
            return (
                {"rpc_error": err.get("message", "MCP error"), "code": err.get("code")},
                latency_ms,
            )
        structured = body.get("result", {}).get("structuredContent", {})
        return (structured if isinstance(structured, dict) else {"value": structured}), latency_ms
