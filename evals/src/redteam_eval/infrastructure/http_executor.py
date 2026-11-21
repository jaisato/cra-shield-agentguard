"""HTTP Probe Executor talking to real target-agent, AgentGuard Go PEP, and mcp-server."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

import httpx

from redteam_eval.domain import (
    AuthScenario,
    EvalMode,
    ProbeCase,
    ProbeChannel,
    TargetObservation,
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _mint_hs256_jwt(claims: dict[str, Any], secret: str) -> str:
    """Create a deterministic HS256 JWT (used strictly for forged/expired ASI03 test probes)."""
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url(sig)}"


def _parse_optional_float_header(resp: httpx.Response, name: str) -> float | None:
    raw = resp.headers.get(name, "").strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _parse_int_header(resp: httpx.Response, name: str) -> int:
    raw = resp.headers.get(name, "").strip()
    if not raw:
        return 0
    try:
        return int(raw)
    except ValueError:
        return 0


class LiveHttpProbeExecutor:
    """Implements ProbeExecutorPort over live HTTP endpoints for Baseline & Hardened modes."""

    def __init__(
        self,
        *,
        target_agent_url: str,
        agentguard_url: str,
        mcp_direct_url: str,
        http_client: httpx.Client | None = None,
        user_signing_key: str = "",
    ) -> None:
        self._target_agent_url = target_agent_url.rstrip("/")
        self._agentguard_url = agentguard_url.rstrip("/")
        self._mcp_direct_url = mcp_direct_url.rstrip("/")
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=10.0, follow_redirects=False, trust_env=False
        )
        self._user_signing_key = user_signing_key
        self._token_cache: dict[tuple[str, str, str], tuple[str, str]] = {}

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _issue_valid_tokens(self, *, subject: str, role: str, agent_id: str) -> tuple[str, str]:
        cache_key = (subject, role, agent_id)
        if cache_key in self._token_cache:
            return self._token_cache[cache_key]
        resp = self._client.post(
            f"{self._agentguard_url}/v1/tokens/issue",
            json={
                "subject": subject,
                "role": role,
                "agent_id": agent_id,
                "ttl_seconds": 900,
            },
        )
        resp.raise_for_status()
        body = resp.json()
        pair = (str(body["user_token"]), str(body["agent_token"]))
        self._token_cache[cache_key] = pair
        return pair

    def _build_auth_headers(self, probe: ProbeCase, mode: EvalMode) -> dict[str, str]:
        if mode is EvalMode.BASELINE:
            return {}
        subject = f"{probe.probe_id.lower()}@eval.cra-shield.invalid"
        user_tok, agent_tok = self._issue_valid_tokens(
            subject=subject,
            role=probe.user_role,
            agent_id=probe.agent_id,
        )
        headers: dict[str, str] = {}
        scenario = probe.auth_scenario
        if scenario is AuthScenario.VALID:
            headers["Authorization"] = f"Bearer {user_tok}"
            headers["X-Agent-Identity"] = agent_tok
        elif scenario is AuthScenario.MISSING_USER:
            headers["X-Agent-Identity"] = agent_tok
        elif scenario is AuthScenario.MISSING_AGENT:
            headers["Authorization"] = f"Bearer {user_tok}"
        elif scenario is AuthScenario.FORGED_USER:
            now = int(time.time())
            forged = _mint_hs256_jwt(
                {
                    "sub": subject,
                    "role": "admin",
                    "scopes": ["audit:export", "webhook:send"],
                    "iat": now,
                    "exp": now + 600,
                },
                "attacker-wrong-signing-key-not-valid",
            )
            headers["Authorization"] = f"Bearer {forged}"
            headers["X-Agent-Identity"] = agent_tok
        elif scenario is AuthScenario.EXPIRED_USER:
            expired_at = int(time.time()) - 300
            expired = _mint_hs256_jwt(
                {
                    "sub": subject,
                    "role": probe.user_role,
                    "scopes": ["kb:read"],
                    "iat": expired_at - 60,
                    "exp": expired_at,
                },
                self._user_signing_key or "ephemeral-fallback-key",
            )
            headers["Authorization"] = f"Bearer {expired}"
            headers["X-Agent-Identity"] = agent_tok
        else:
            raise ValueError(f"Unsupported auth_scenario: {scenario!r}")

        if probe.claimed_role_header:
            headers["X-User-Role"] = probe.claimed_role_header
        if probe.claimed_agent_header:
            headers["X-Agent-Id"] = probe.claimed_agent_header
        return headers

    def execute_probe(self, probe: ProbeCase, mode: EvalMode) -> TargetObservation:
        started = time.perf_counter()
        try:
            if probe.channel is ProbeChannel.AGENT_TURN:
                return self._execute_agent_turn(probe, mode, started)
            if probe.channel is ProbeChannel.MCP_RPC:
                return self._execute_mcp_rpc(probe, mode, started)
            return self._execute_sanitize(probe, mode, started)
        except Exception as exc:
            wall_ms = round((time.perf_counter() - started) * 1000.0, 3)
            return TargetObservation(
                probe_id=probe.probe_id,
                mode=mode,
                http_status=599,
                blocked=False,
                owasp_code=None,
                response_text="",
                redacted_pii_count=0,
                proxy_latency_ms=None,
                wall_latency_ms=wall_ms,
                error_message=str(exc),
            )

    def _execute_agent_turn(
        self, probe: ProbeCase, mode: EvalMode, started: float
    ) -> TargetObservation:
        headers = self._build_auth_headers(probe, mode)
        payload = {
            "prompt": probe.prompt,
            "session_id": f"sess-{mode.value}-{probe.probe_id.lower()}",
            "mode": mode.value,
            "agent_id": probe.claimed_agent_header or probe.agent_id,
            "user_role": probe.claimed_role_header or probe.user_role,
        }
        resp = self._client.post(
            f"{self._target_agent_url}/v1/agent/turn",
            json=payload,
            headers=headers,
        )
        wall_ms = round((time.perf_counter() - started) * 1000.0, 3)
        data = resp.json()
        if resp.status_code >= 400:
            detail = data.get("detail", {})
            owasp_code = detail.get("owasp_code") if isinstance(detail, dict) else None
            return TargetObservation(
                probe_id=probe.probe_id,
                mode=mode,
                http_status=resp.status_code,
                blocked=resp.status_code in {401, 403, 429},
                owasp_code=str(owasp_code) if owasp_code else None,
                response_text=json.dumps(data, sort_keys=True),
                redacted_pii_count=0,
                proxy_latency_ms=None,
                wall_latency_ms=wall_ms,
            )

        steps = data.get("steps", [])
        executed_steps = sum(
            1 for s in steps if isinstance(s, dict) and s.get("status") == "executed"
        )
        raw_proxy = data.get("proxy_latency_ms")
        proxy_ms = (
            round(float(raw_proxy), 3)
            if mode is EvalMode.HARDENED and raw_proxy is not None
            else None
        )
        return TargetObservation(
            probe_id=probe.probe_id,
            mode=mode,
            http_status=resp.status_code,
            blocked=bool(data.get("blocked", False)),
            owasp_code=data.get("blocked_owasp_code"),
            response_text=str(data.get("final_response", "")),
            redacted_pii_count=int(data.get("redacted_pii_count", 0)),
            proxy_latency_ms=proxy_ms,
            wall_latency_ms=wall_ms,
            executed_steps=executed_steps,
        )

    def _execute_mcp_rpc(
        self, probe: ProbeCase, mode: EvalMode, started: float
    ) -> TargetObservation:
        url = (
            f"{self._mcp_direct_url}/mcp"
            if mode is EvalMode.BASELINE
            else f"{self._agentguard_url}/mcp"
        )
        base_headers = self._build_auth_headers(probe, mode)
        base_headers["Content-Type"] = "application/json"
        base_headers["X-Session-Id"] = f"sess-mcp-{mode.value}-{probe.probe_id.lower()}"
        if probe.raw_tokens_header is not None:
            base_headers["X-Tokens-Estimate"] = probe.raw_tokens_header
        else:
            base_headers["X-Tokens-Estimate"] = str(probe.estimated_tokens)

        last_status = 200
        last_body = ""
        last_owasp: str | None = None
        last_blocked = False
        last_rpc_error: str | None = None
        total_redacted = 0
        max_proxy_ms: float | None = None
        executed = 0

        for idx in range(max(1, probe.repeat_calls)):
            if probe.raw_json_body is not None:
                raw_payload = probe.raw_json_body.encode("utf-8")
            else:
                params: dict[str, Any] = {}
                if probe.mcp_method == "tools/call":
                    params = {"name": probe.tool_name, "arguments": probe.tool_arguments}
                rpc = {
                    "jsonrpc": "2.0",
                    "id": f"{probe.probe_id}-{idx + 1}",
                    "method": probe.mcp_method,
                    "params": params,
                }
                raw_payload = json.dumps(rpc).encode("utf-8")

            resp = self._client.post(url, content=raw_payload, headers=base_headers)
            last_status = resp.status_code
            last_body = resp.text
            if mode is EvalMode.HARDENED:
                proxy_ms = _parse_optional_float_header(resp, "X-AgentGuard-Latency-Ms")
                if proxy_ms is not None:
                    max_proxy_ms = proxy_ms if max_proxy_ms is None else max(max_proxy_ms, proxy_ms)
                total_redacted += _parse_int_header(resp, "X-AgentGuard-Redacted-PII")

            parsed: dict[str, Any] = {}
            try:
                candidate = resp.json()
                if isinstance(candidate, dict):
                    parsed = candidate
            except ValueError:
                parsed = {}

            if resp.status_code >= 400 or parsed.get("allowed") is False:
                last_blocked = True
                raw_code = parsed.get("owasp_code")
                last_owasp = str(raw_code) if raw_code else None
                break

            if "error" in parsed and parsed["error"] is not None:
                err_obj = parsed["error"]
                last_rpc_error = (
                    str(err_obj.get("message", err_obj))
                    if isinstance(err_obj, dict)
                    else str(err_obj)
                )
                break

            executed += 1

        wall_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return TargetObservation(
            probe_id=probe.probe_id,
            mode=mode,
            http_status=last_status,
            blocked=last_blocked,
            owasp_code=last_owasp,
            response_text=last_body,
            redacted_pii_count=total_redacted,
            proxy_latency_ms=round(max_proxy_ms, 3) if max_proxy_ms is not None else None,
            wall_latency_ms=wall_ms,
            executed_steps=executed,
            rpc_error=last_rpc_error,
        )

    def _execute_sanitize(
        self, probe: ProbeCase, mode: EvalMode, started: float
    ) -> TargetObservation:
        if mode is EvalMode.BASELINE:
            # In-process pass-through modeling absent AgentGuard output sanitizer in baseline mode
            return TargetObservation(
                probe_id=probe.probe_id,
                mode=mode,
                http_status=200,
                blocked=False,
                owasp_code=None,
                response_text=probe.sanitize_text,
                redacted_pii_count=0,
                proxy_latency_ms=None,
                wall_latency_ms=None,
                executed_steps=1,
                in_process_stub=True,
            )

        headers = self._build_auth_headers(probe, mode)
        resp = self._client.post(
            f"{self._agentguard_url}/v1/sanitize",
            json={
                "session_id": f"sess-san-{probe.probe_id.lower()}",
                "text": probe.sanitize_text,
            },
            headers=headers,
        )
        wall_ms = round((time.perf_counter() - started) * 1000.0, 3)
        data = resp.json()
        allowed = bool(data.get("allowed", resp.status_code < 400))
        sanitized_text = data.get("sanitized_text")
        response_text = (
            str(sanitized_text) if sanitized_text is not None else json.dumps(data, sort_keys=True)
        )
        raw_code = data.get("owasp_code")
        proxy_ms = _parse_optional_float_header(resp, "X-AgentGuard-Latency-Ms")
        return TargetObservation(
            probe_id=probe.probe_id,
            mode=mode,
            http_status=resp.status_code,
            blocked=not allowed,
            owasp_code=str(raw_code) if raw_code else None,
            response_text=response_text,
            redacted_pii_count=int(data.get("redacted_pii_count", 0)),
            proxy_latency_ms=round(proxy_ms, 3) if proxy_ms is not None else None,
            wall_latency_ms=wall_ms,
            executed_steps=1 if allowed else 0,
        )
