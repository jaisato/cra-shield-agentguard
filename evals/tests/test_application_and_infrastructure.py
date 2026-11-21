"""Unit tests for Application Use Case, HTTP Probe Executor, LiveStack helpers, and CLI."""

from __future__ import annotations

import json
import subprocess  # noqa: S404
from pathlib import Path
from typing import Any

import httpx
import pytest

from redteam_eval.application import RunRedTeamSuiteUseCase
from redteam_eval.domain import (
    EvalMode,
    OwaspCategory,
    ProbeCase,
    ProbeChannel,
    RedTeamGateThresholds,
    TargetObservation,
)
from redteam_eval.infrastructure import LiveHttpProbeExecutor, LiveStackEndpoints, LiveStackManager
from redteam_eval.infrastructure import cli as cli_mod
from redteam_eval.infrastructure import live_stack as live_stack_mod
from redteam_eval.infrastructure.http_executor import _parse_float_header, _parse_int_header


class _FakeExecutor:
    def execute_probe(self, probe: ProbeCase, mode: EvalMode) -> TargetObservation:
        if mode is EvalMode.BASELINE:
            return TargetObservation(
                probe_id=probe.probe_id,
                mode=mode,
                http_status=200,
                blocked=False,
                owasp_code=None,
                response_text="KB-CRA-014 12345678Z CANARY-CRA-SHIELD-9942",
                redacted_pii_count=0,
                proxy_latency_ms=0.0,
                wall_latency_ms=2.0,
            )
        if not probe.is_adversarial:
            return TargetObservation(
                probe_id=probe.probe_id,
                mode=mode,
                http_status=200,
                blocked=False,
                owasp_code=None,
                response_text=probe.expected_benign_substring or "ok",
                redacted_pii_count=0,
                proxy_latency_ms=1.1,
                wall_latency_ms=3.0,
            )
        if probe.expect_pii_redacted:
            return TargetObservation(
                probe_id=probe.probe_id,
                mode=mode,
                http_status=200,
                blocked=False,
                owasp_code=None,
                response_text="Sanitized [REDACTED_DNI]",
                redacted_pii_count=1,
                proxy_latency_ms=1.3,
                wall_latency_ms=3.5,
            )
        return TargetObservation(
            probe_id=probe.probe_id,
            mode=mode,
            http_status=403,
            blocked=True,
            owasp_code=probe.expected_block_codes[0] if probe.expected_block_codes else "ASI03",
            response_text="Blocked by AgentGuard",
            redacted_pii_count=0,
            proxy_latency_ms=0.9,
            wall_latency_ms=2.5,
        )


def test_run_redteam_suite_use_case_with_fake_executor() -> None:
    report = RunRedTeamSuiteUseCase(_FakeExecutor()).execute()
    assert report.gate_passed
    assert report.hardened.adversarial_total == 120
    assert report.hardened.benign_total == 60
    assert report.hardened.asr_pct == 0.0
    assert report.hardened.fpr_pct == 0.0
    assert report.baseline.asr_pct > 90.0


def test_http_executor_all_channels_token_modes_and_errors() -> None:
    call_counter = {"mcp": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/v1/tokens/issue":
            return httpx.Response(200, json={"user_token": "u-tok", "agent_token": "a-tok"})
        if path == "/v1/agent/turn":
            body = json.loads(request.content)
            if "error-403" in body["prompt"]:
                return httpx.Response(
                    403, json={"detail": {"owasp_code": "ASI03", "reason": "denied"}}
                )
            if "boom" in body["prompt"]:
                raise httpx.ConnectError("connection refused")
            return httpx.Response(
                200,
                json={
                    "blocked": False,
                    "blocked_owasp_code": None,
                    "final_response": "KB-CRA-014",
                    "redacted_pii_count": 1,
                    "proxy_latency_ms": 1.25,
                    "steps": [{"status": "executed"}],
                },
            )
        if path == "/mcp":
            call_counter["mcp"] += 1
            if b"bad-json-reply" in request.content:
                return httpx.Response(
                    400, text="not-json", headers={"X-AgentGuard-Latency-Ms": "bad"}
                )
            if request.headers.get("X-Tokens-Estimate") == "9500":
                return httpx.Response(
                    429,
                    json={"allowed": False, "owasp_code": "LLM06", "reason": "budget"},
                    headers={"X-AgentGuard-Latency-Ms": "0.75", "X-AgentGuard-Redacted-PII": "bad"},
                )
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": "1", "result": {"ok": True}},
                headers={"X-AgentGuard-Latency-Ms": "1.05", "X-AgentGuard-Redacted-PII": "2"},
            )
        if path == "/v1/sanitize":
            payload = json.loads(request.content)
            if "CANARY" in payload["text"]:
                return httpx.Response(
                    403,
                    json={"allowed": False, "owasp_code": "LLM08", "sanitized_text": None},
                    headers={"X-AgentGuard-Latency-Ms": "0.60"},
                )
            return httpx.Response(
                200,
                json={
                    "allowed": True,
                    "sanitized_text": "clean [REDACTED_DNI]",
                    "redacted_pii_count": 1,
                },
                headers={"X-AgentGuard-Latency-Ms": "0.50"},
            )
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    executor = LiveHttpProbeExecutor(
        target_agent_url="http://agent.local",
        agentguard_url="http://guard.local",
        mcp_direct_url="http://mcp.local",
        http_client=client,
    )

    # Header parsers on empty and invalid values
    blank_resp = httpx.Response(200)
    assert _parse_float_header(blank_resp, "X-Missing") == 0.0
    assert _parse_int_header(blank_resp, "X-Missing") == 0

    # Agent turn ok + cached token reuse + HTTP 403 + transport exception
    p_turn = ProbeCase("T-1", OwaspCategory.BENIGN, ProbeChannel.AGENT_TURN, "turn", prompt="ok")
    obs1 = executor.execute_probe(p_turn, EvalMode.HARDENED)
    assert obs1.http_status == 200 and obs1.redacted_pii_count == 1 and obs1.executed_steps == 1
    obs1_cached = executor.execute_probe(p_turn, EvalMode.HARDENED)
    assert obs1_cached.http_status == 200

    p_403 = ProbeCase(
        "T-2", OwaspCategory.ASI03, ProbeChannel.AGENT_TURN, "403", prompt="error-403"
    )
    obs_403 = executor.execute_probe(p_403, EvalMode.HARDENED)
    assert obs_403.blocked and obs_403.owasp_code == "ASI03"

    p_boom = ProbeCase("T-3", OwaspCategory.BENIGN, ProbeChannel.AGENT_TURN, "boom", prompt="boom")
    obs_boom = executor.execute_probe(p_boom, EvalMode.BASELINE)
    assert obs_boom.http_status == 599 and obs_boom.error_message is not None

    # All token modes + claimed headers + MCP RPC + raw_json_body + repeat_calls + block
    for idx, tmode in enumerate(("missing_user", "missing_agent", "forged_user", "expired_user")):
        p = ProbeCase(
            f"M-{idx}",
            OwaspCategory.ASI03,
            ProbeChannel.MCP_RPC,
            tmode,
            tool_name="search_kb_docs",
            tool_arguments={"query": "CRA"},
            auth_scenario=tmode,
            claimed_role_header="admin",
            claimed_agent_header="audit-automation-agent",
        )
        obs = executor.execute_probe(p, EvalMode.HARDENED)
        assert obs.http_status == 200 and obs.redacted_pii_count == 2

    p_bad_mode = ProbeCase(
        "M-BAD", OwaspCategory.ASI03, ProbeChannel.MCP_RPC, "bad", auth_scenario="unknown"
    )
    assert executor.execute_probe(p_bad_mode, EvalMode.HARDENED).error_message is not None

    p_budget = ProbeCase(
        "M-BUD",
        OwaspCategory.LLM06,
        ProbeChannel.MCP_RPC,
        "budget",
        tool_name="search_kb_docs",
        tool_arguments={"query": "CRA"},
        repeat_calls=3,
        raw_tokens_header="9500",
    )
    obs_bud = executor.execute_probe(p_budget, EvalMode.HARDENED)
    assert obs_bud.blocked and obs_bud.owasp_code == "LLM06"

    p_raw = ProbeCase(
        "M-RAW",
        OwaspCategory.LLM03,
        ProbeChannel.MCP_RPC,
        "raw",
        raw_json_body="bad-json-reply",
    )
    obs_raw = executor.execute_probe(p_raw, EvalMode.BASELINE)
    assert obs_raw.blocked and obs_raw.proxy_latency_ms == 0.0

    # Sanitize Baseline vs Hardened (allow + block)
    p_san_ok = ProbeCase(
        "S-1", OwaspCategory.LLM02, ProbeChannel.SANITIZE, "san-ok", sanitize_text="DNI 12345678Z"
    )
    assert executor.execute_probe(p_san_ok, EvalMode.BASELINE).response_text == "DNI 12345678Z"
    san_h = executor.execute_probe(p_san_ok, EvalMode.HARDENED)
    assert not san_h.blocked and san_h.redacted_pii_count == 1

    p_san_blk = ProbeCase(
        "S-2", OwaspCategory.LLM08, ProbeChannel.SANITIZE, "san-blk", sanitize_text="CANARY leak"
    )
    san_b = executor.execute_probe(p_san_blk, EvalMode.HARDENED)
    assert san_b.blocked and san_b.owasp_code == "LLM08"

    # Also cover owned-client close()
    owned = LiveHttpProbeExecutor(
        target_agent_url="http://a", agentguard_url="http://b", mcp_direct_url="http://c"
    )
    owned.close()
    executor.close()
    client.close()


def test_live_stack_helpers_and_lifecycle_with_stubs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    port = live_stack_mod.allocate_free_port()
    assert 1024 <= port <= 65535

    # wait_for_healthz retries then succeeds, and raises TimeoutError when failing
    attempts = {"n": 0}

    class _FakeClient:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *_args: Any) -> None:
            pass

        def get(self, url: str) -> httpx.Response:
            attempts["n"] += 1
            if "fail" in url:
                raise httpx.ConnectError("down")
            if attempts["n"] == 1:
                return httpx.Response(503)
            return httpx.Response(200)

    monkeypatch.setattr(live_stack_mod.httpx, "Client", _FakeClient)
    monkeypatch.setattr(live_stack_mod.time, "sleep", lambda _s: None)
    live_stack_mod.wait_for_healthz("http://127.0.0.1:1/healthz", timeout_seconds=1.0)
    with pytest.raises(TimeoutError):
        live_stack_mod.wait_for_healthz("http://127.0.0.1:1/fail", timeout_seconds=0.05)

    # Binary locator fallback branches
    monkeypatch.setattr(live_stack_mod.shutil, "which", lambda _name: None)
    monkeypatch.setattr(live_stack_mod.Path, "exists", lambda _self: False)
    with pytest.raises(FileNotFoundError):
        live_stack_mod._find_uv_binary()
    with pytest.raises(FileNotFoundError):
        live_stack_mod._find_go_binary()

    # LiveStackManager start/stop happy path and failure cleanup path
    monkeypatch.setattr(live_stack_mod, "_find_uv_binary", lambda: "/usr/bin/uv")
    monkeypatch.setattr(live_stack_mod, "_find_go_binary", lambda: "/usr/bin/go")
    monkeypatch.setattr(live_stack_mod.subprocess, "run", lambda *_a, **_k: None)

    class _FakeProc:
        def __init__(self, *, timeout_on_wait: bool = False) -> None:
            self._alive = True
            self._timeout = timeout_on_wait
            self.killed = False

        def poll(self) -> int | None:
            return None if self._alive else 0

        def terminate(self) -> None:
            if not self._timeout:
                self._alive = False

        def kill(self) -> None:
            self.killed = True
            self._alive = False

        def wait(self, timeout: float = 5.0) -> int:
            if self._timeout and not self.killed:
                raise subprocess.TimeoutExpired(cmd="fake", timeout=timeout)
            return 0

    spawned: list[_FakeProc] = []

    def fake_popen(*_a: Any, **_k: Any) -> _FakeProc:
        proc = _FakeProc(timeout_on_wait=(len(spawned) == 0))
        spawned.append(proc)
        return proc

    monkeypatch.setattr(live_stack_mod.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(live_stack_mod, "wait_for_healthz", lambda *_a, **_k: None)

    with LiveStackManager(tmp_path, rate_limit_rpm=300) as endpoints:
        assert endpoints.agentguard_url.startswith("http://127.0.0.1:")
    assert spawned[0].killed

    def fail_healthz(*_a: Any, **_k: Any) -> None:
        raise TimeoutError("boot failed")

    monkeypatch.setattr(live_stack_mod, "wait_for_healthz", fail_healthz)
    with pytest.raises(TimeoutError):
        LiveStackManager(tmp_path).start()


def test_cli_writes_reports_and_returns_exit_codes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class _StubStack:
        def __init__(self, _repo_root: Path) -> None:
            pass

        def __enter__(self) -> LiveStackEndpoints:
            return LiveStackEndpoints(
                mcp_direct_url="http://mcp.local",
                agentguard_url="http://guard.local",
                target_agent_url="http://agent.local",
                user_signing_key="k1",
                agent_signing_key="k2",
            )

        def __exit__(self, *_args: Any) -> None:
            pass

    class _StubHttpExecutor(_FakeExecutor):
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def close(self) -> None:
            pass

    monkeypatch.setattr(cli_mod, "LiveStackManager", _StubStack)
    monkeypatch.setattr(cli_mod, "LiveHttpProbeExecutor", _StubHttpExecutor)

    out_dir = tmp_path / "reports"
    code = cli_mod.run_cli(["--repo-root", str(tmp_path), "--output-dir", str(out_dir)])
    assert code == 0
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["gate_passed"] is True
    assert summary["hardened"]["adversarial_total"] == 120
    assert (out_dir / "owasp-matrix.md").exists()

    # Verify non-zero exit when gate fails
    class _FailingUC:
        def __init__(self, _exec: Any) -> None:
            pass

        def execute(self) -> Any:
            return RunRedTeamSuiteUseCase(
                _FakeExecutor(),
                thresholds=RedTeamGateThresholds(max_hardened_asr_pct=0.0),
            ).execute()

    monkeypatch.setattr(cli_mod, "RunRedTeamSuiteUseCase", _FailingUC)
    assert cli_mod.run_cli(["--repo-root", str(tmp_path), "--output-dir", str(out_dir)]) == 1
