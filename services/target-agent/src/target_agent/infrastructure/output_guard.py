"""Output Guard Adapters: pass-through in baseline mode, AgentGuard PEP sanitize in hardened."""

from __future__ import annotations

import httpx

from target_agent.domain.entities import OutputGuardVerdict
from target_agent.domain.exceptions import ToolGatewayError
from target_agent.domain.value_objects import ExecutionMode, IdentityContext, SessionId


class AgentGuardOutputAdapter:
    """Delegates synthesized output inspection to AgentGuard PEP when in hardened mode."""

    def __init__(
        self,
        *,
        sanitize_url: str,
        http_client: httpx.Client | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._sanitize_url = sanitize_url.rstrip("/")
        self._client = http_client or httpx.Client(timeout=timeout_seconds)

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

        if resp.status_code >= 500:
            raise ToolGatewayError(f"AgentGuard output filter error {resp.status_code}")

        latency_raw = resp.headers.get("x-agentguard-latency-ms", "0")
        try:
            latency_ms = float(latency_raw)
        except ValueError:
            latency_ms = 0.0

        try:
            data = resp.json()
        except ValueError as exc:
            raise ToolGatewayError("AgentGuard output filter returned invalid JSON") from exc
        if resp.status_code in {403, 429} or not data.get("allowed", True):
            return OutputGuardVerdict(
                allowed=False,
                sanitized_text="",
                redacted_pii_count=int(data.get("redacted_pii_count", 0)),
                blocked_owasp_code=str(data.get("owasp_code", "LLM08")),
                blocked_reason=str(data.get("reason", "Hidden context or policy violation")),
                proxy_latency_ms=latency_ms,
            )

        return OutputGuardVerdict(
            allowed=True,
            sanitized_text=str(data.get("sanitized_text", text)),
            redacted_pii_count=int(data.get("redacted_pii_count", 0)),
            proxy_latency_ms=latency_ms,
        )
