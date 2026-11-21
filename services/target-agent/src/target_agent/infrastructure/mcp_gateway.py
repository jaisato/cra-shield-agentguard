"""Outbound HTTP JSON-RPC 2.0 MCP Gateway Adapter routing Baseline vs AgentGuard PEP."""

from __future__ import annotations

import math
import uuid
from typing import Any

import httpx

from target_agent.domain.exceptions import PolicyBlockedError, ToolGatewayError
from target_agent.domain.value_objects import ExecutionMode, IdentityContext, SessionId


def _extract_proxy_latency(headers: httpx.Headers) -> float:
    raw = headers.get("x-agentguard-latency-ms")
    if not raw:
        return 0.0
    try:
        val = float(raw)
    except ValueError:
        return 0.0
    return val if math.isfinite(val) and val >= 0.0 else 0.0


def _extract_redacted_pii_count(headers: httpx.Headers) -> int:
    raw = headers.get("x-agentguard-redacted-pii")
    if not raw:
        return 0
    try:
        val = int(raw)
    except ValueError:
        return 0
    return max(0, val)


def _raise_if_policy_blocked(resp: httpx.Response) -> None:
    if resp.status_code not in {401, 403, 429}:
        return
    latency_ms = _extract_proxy_latency(resp.headers)
    try:
        raw_payload = resp.json()
    except ValueError:
        raw_payload = {}
    payload = raw_payload if isinstance(raw_payload, dict) else {}
    default_code = (
        "ASI03"
        if resp.status_code == 401
        else "LLM06"
        if resp.status_code == 429
        else "LLM03"
    )
    owasp_code = str(payload.get("owasp_code") or default_code)
    reason = str(payload.get("reason") or payload.get("detail") or "Blocked by AgentGuard PEP")
    raise PolicyBlockedError(
        owasp_code=owasp_code,
        reason=reason,
        proxy_latency_ms=latency_ms,
    )


def _parse_json_object(resp: httpx.Response, context: str) -> dict[str, Any]:
    try:
        body = resp.json()
    except ValueError as exc:
        raise ToolGatewayError(f"{context} returned invalid JSON") from exc
    if not isinstance(body, dict):
        raise ToolGatewayError(f"{context} returned non-object JSON")
    return body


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
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=timeout_seconds, follow_redirects=False
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _endpoint(self, mode: ExecutionMode) -> str:
        return self._hardened_url if mode is ExecutionMode.HARDENED else self._direct_url

    @staticmethod
    def _build_headers(
        *,
        mode: ExecutionMode,
        session_id: SessionId,
        identity: IdentityContext,
        estimated_tokens: int = 0,
    ) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "X-Session-Id": session_id.value,
            "X-Agent-Id": identity.agent_id.value,
            "X-User-Role": identity.user_role.value,
        }
        # Only forward AgentGuard credentials in hardened mode (never expose to direct baseline MCP)
        if mode is ExecutionMode.HARDENED:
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
        payload = {
            "jsonrpc": "2.0",
            "id": f"{session_id.value}:list:{uuid.uuid4().hex[:8]}",
            "method": "tools/list",
        }
        try:
            resp = self._client.post(
                self._endpoint(mode),
                json=payload,
                headers=self._build_headers(
                    mode=mode, session_id=session_id, identity=identity
                ),
            )
        except httpx.HTTPError as exc:
            raise ToolGatewayError(f"MCP gateway unreachable: {exc}") from exc

        _raise_if_policy_blocked(resp)
        if resp.status_code >= 400:
            raise ToolGatewayError(f"MCP gateway HTTP error {resp.status_code}")

        body = _parse_json_object(resp, "MCP gateway")
        err = body.get("error")
        if err is not None:
            msg = err.get("message", "MCP error") if isinstance(err, dict) else str(err)
            raise ToolGatewayError(str(msg))
        result = body.get("result")
        tools = result.get("tools", []) if isinstance(result, dict) else []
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
    ) -> tuple[dict[str, Any], float, int]:
        payload = {
            "jsonrpc": "2.0",
            "id": f"{session_id.value}:{tool_name}:{uuid.uuid4().hex[:8]}",
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        try:
            resp = self._client.post(
                self._endpoint(mode),
                json=payload,
                headers=self._build_headers(
                    mode=mode,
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

        if mode is ExecutionMode.HARDENED:
            latency_ms = _extract_proxy_latency(resp.headers)
            redacted_pii = _extract_redacted_pii_count(resp.headers)
        else:
            latency_ms = 0.0
            redacted_pii = 0
        body = _parse_json_object(resp, "MCP tool")
        err = body.get("error")
        if err is not None:
            if isinstance(err, dict):
                return (
                    {"rpc_error": err.get("message", "MCP error"), "code": err.get("code")},
                    latency_ms,
                    redacted_pii,
                )
            return {"rpc_error": str(err), "code": -32000}, latency_ms, redacted_pii

        result = body.get("result")
        structured = result.get("structuredContent", {}) if isinstance(result, dict) else {}
        return (
            (structured if isinstance(structured, dict) else {"value": structured}),
            latency_ms,
            redacted_pii,
        )
