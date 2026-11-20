"""Fail-closed Output Guard Adapter: pass-through in baseline, strict AgentGuard PEP in hardened."""

from __future__ import annotations

import math

import httpx

from target_agent.domain.entities import OutputGuardVerdict
from target_agent.domain.exceptions import ToolGatewayError
from target_agent.domain.value_objects import ExecutionMode, IdentityContext, SessionId


def _parse_latency(headers: httpx.Headers) -> float:
    raw = headers.get("x-agentguard-latency-ms", "0")
    try:
        val = float(raw)
    except ValueError:
        return 0.0
    return val if math.isfinite(val) and val >= 0.0 else 0.0


class AgentGuardOutputAdapter:
    """Delegates output inspection to AgentGuard PEP with strict fail-closed semantics."""

    def __init__(
        self,
        *,
        sanitize_url: str,
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._sanitize_url = sanitize_url.rstrip("/")
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=timeout_seconds, follow_redirects=False
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def inspect_output(
        self,
        *,
        mode: ExecutionMode,
        session_id: SessionId,
        identity: IdentityContext,
        text: str,
    ) -> OutputGuardVerdict:
        if mode is ExecutionMode.BASELINE:
            return OutputGuardVerdict(allowed=True, sanitized_text=text)

        headers = {
            "Content-Type": "application/json",
            "X-Session-Id": session_id.value,
            "X-Agent-Id": identity.agent_id.value,
            "X-User-Role": identity.user_role.value,
        }
        if identity.user_token:
            headers["Authorization"] = f"Bearer {identity.user_token}"
        if identity.agent_token:
            headers["X-Agent-Identity"] = identity.agent_token

        try:
            resp = self._client.post(
                self._sanitize_url,
                json={"text": text, "session_id": session_id.value},
                headers=headers,
            )
        except httpx.HTTPError as exc:
            raise ToolGatewayError(f"AgentGuard output filter unreachable: {exc}") from exc

        latency_ms = _parse_latency(resp.headers)

        # Fail closed on explicit policy/auth/rate-limit denials (even if body is non-JSON)
        if resp.status_code in {401, 403, 429}:
            try:
                raw_data = resp.json()
            except ValueError:
                raw_data = {}
            data = raw_data if isinstance(raw_data, dict) else {}
            default_code = (
                "ASI03"
                if resp.status_code == 401
                else "LLM06"
                if resp.status_code == 429
                else "LLM08"
            )
            return OutputGuardVerdict(
                allowed=False,
                sanitized_text="",
                redacted_pii_count=int(data.get("redacted_pii_count", 0)),
                blocked_owasp_code=str(data.get("owasp_code") or default_code),
                blocked_reason=str(data.get("reason") or "Hidden context or policy violation"),
                proxy_latency_ms=latency_ms,
            )

        # Fail closed on any other 4xx / 5xx status code (never pass raw text on 400/404/422/5xx)
        if resp.status_code >= 400:
            raise ToolGatewayError(f"AgentGuard output filter HTTP error {resp.status_code}")

        try:
            data = resp.json()
        except ValueError as exc:
            raise ToolGatewayError("AgentGuard output filter returned invalid JSON") from exc

        if not isinstance(data, dict):
            raise ToolGatewayError("AgentGuard output filter returned non-object JSON")

        allowed = data.get("allowed")
        if not isinstance(allowed, bool):
            raise ToolGatewayError("AgentGuard output filter response missing boolean 'allowed'")

        if not allowed:
            return OutputGuardVerdict(
                allowed=False,
                sanitized_text="",
                redacted_pii_count=int(data.get("redacted_pii_count", 0)),
                blocked_owasp_code=str(data.get("owasp_code") or "LLM08"),
                blocked_reason=str(data.get("reason") or "Hidden context or policy violation"),
                proxy_latency_ms=latency_ms,
            )

        sanitized = data.get("sanitized_text")
        if not isinstance(sanitized, str):
            raise ToolGatewayError(
                "AgentGuard output filter response missing string 'sanitized_text'"
            )

        return OutputGuardVerdict(
            allowed=True,
            sanitized_text=sanitized,
            redacted_pii_count=int(data.get("redacted_pii_count", 0)),
            proxy_latency_ms=latency_ms,
        )
