"""Live Stack Lifecycle Manager booting real mcp-server, Go agentguard, and target-agent."""

from __future__ import annotations

import os
import secrets
import shutil
import socket
import subprocess  # noqa: S404
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import IO

import httpx


def allocate_free_port() -> int:
    """Bind an ephemeral localhost TCP port and return its port number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_healthz(url: str, *, timeout_seconds: float = 20.0) -> None:
    """Poll an HTTP /healthz endpoint until it returns HTTP 200 or raise TimeoutError."""
    deadline = time.monotonic() + timeout_seconds
    last_error = "no response"
    with httpx.Client(timeout=1.5, trust_env=False) as client:
        while time.monotonic() < deadline:
            try:
                resp = client.get(url)
                if resp.status_code == 200:
                    return
                last_error = f"HTTP {resp.status_code}"
            except httpx.HTTPError as exc:
                last_error = str(exc)
            time.sleep(0.15)
    raise TimeoutError(
        f"Service at {url} did not become healthy within {timeout_seconds}s: {last_error}"
    )


def _find_uv_binary() -> str:
    uv_bin = shutil.which("uv")
    if uv_bin:
        return uv_bin
    candidate = Path.home() / ".local" / "bin" / "uv"
    if candidate.exists():
        return str(candidate)
    raise FileNotFoundError("Could not locate 'uv' binary on PATH or ~/.local/bin/uv")


def _find_go_binary() -> str:
    go_bin = shutil.which("go")
    if go_bin:
        return go_bin
    for candidate in (Path("/home/linuxbrew/.linuxbrew/bin/go"), Path("/usr/local/go/bin/go")):
        if candidate.exists():
            return str(candidate)
    raise FileNotFoundError("Could not locate 'go' binary on PATH")


@dataclass(frozen=True, slots=True)
class LiveStackEndpoints:
    """Runtime URLs and signing keys for the ephemeral local evaluation stack."""

    mcp_direct_url: str
    agentguard_url: str
    target_agent_url: str
    user_signing_key: str
    agent_signing_key: str


class LiveStackManager:
    """Compiles Go AgentGuard and orchestrates real local subprocesses for live evaluation."""

    def __init__(
        self,
        repo_root: Path,
        *,
        rate_limit_rpm: int | None = None,
        daily_request_cap: int = 2000,
        start_target_agent: bool = True,
    ) -> None:
        self._repo_root = repo_root.resolve()
        self._rate_limit_rpm = rate_limit_rpm
        self._daily_request_cap = daily_request_cap
        self._start_target_agent = start_target_agent
        self._procs: list[subprocess.Popen[bytes]] = []
        self._log_files: list[IO[bytes]] = []
        self._tmp_dir: tempfile.TemporaryDirectory[str] | None = None
        self.endpoints: LiveStackEndpoints | None = None

    def _open_stderr_log(self, name: str) -> IO[bytes]:
        assert self._tmp_dir is not None
        log_path = Path(self._tmp_dir.name) / f"{name}.stderr.log"
        handle = log_path.open("wb")
        self._log_files.append(handle)
        return handle

    def start(self) -> LiveStackEndpoints:
        uv_bin = _find_uv_binary()
        go_bin = _find_go_binary()

        self._tmp_dir = tempfile.TemporaryDirectory(prefix="cra-shield-live-stack-")
        try:
            guard_bin = Path(self._tmp_dir.name) / "agentguard"
            agentguard_dir = self._repo_root / "services" / "agentguard"
            subprocess.run(  # noqa: S603
                [go_bin, "build", "-o", str(guard_bin), "./cmd/agentguard"],
                cwd=str(agentguard_dir),
                check=True,
                timeout=120,
            )

            mcp_port = allocate_free_port()
            guard_port = allocate_free_port()
            agent_port = allocate_free_port()

            user_key = secrets.token_hex(32)
            agent_key = secrets.token_hex(32)

            mcp_url = f"http://127.0.0.1:{mcp_port}"
            guard_url = f"http://127.0.0.1:{guard_port}"
            agent_url = f"http://127.0.0.1:{agent_port}"

            base_env = {
                k: v
                for k, v in os.environ.items()
                if k.upper()
                not in {
                    "VIRTUAL_ENV",
                    "PYTHONPATH",
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "NO_PROXY",
                }
            }

            # 1. Start real mcp-server (uvicorn) with file-backed stderr (no PIPE deadlock)
            mcp_dir = self._repo_root / "services" / "mcp-server"
            mcp_env = base_env.copy()
            mcp_env["PYTHONPATH"] = str(mcp_dir / "src")
            mcp_uvicorn = mcp_dir / ".venv" / "bin" / "uvicorn"
            mcp_cmd = (
                [str(mcp_uvicorn)]
                if mcp_uvicorn.exists()
                else [uv_bin, "run", "--no-sync", "uvicorn"]
            )
            mcp_proc = subprocess.Popen(  # noqa: S603
                [
                    *mcp_cmd,
                    "mcp_server.infrastructure.http_app:create_app",
                    "--factory",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(mcp_port),
                    "--log-level",
                    "warning",
                ],
                cwd=str(mcp_dir),
                env=mcp_env,
                stdout=subprocess.DEVNULL,
                stderr=self._open_stderr_log("mcp-server"),
            )
            self._procs.append(mcp_proc)

            # 2. Start real compiled Go AgentGuard PEP
            guard_env = base_env.copy()
            guard_env.update(
                {
                    "APP_ENV": "development",
                    "AGENTGUARD_PORT": str(guard_port),
                    "AGENTGUARD_POLICY_PATH": str(
                        agentguard_dir / "policies" / "default-policy.yaml"
                    ),
                    "MCP_UPSTREAM_URL": f"{mcp_url}/mcp",
                    "REDIS_URL": "memory",
                    "AGENTGUARD_JWT_SECRET": user_key,
                    "AGENTGUARD_AGENT_SECRET": agent_key,
                    "AGENTGUARD_ALLOW_DEV_TOKEN_ISSUER": "true",
                }
            )
            if self._rate_limit_rpm is not None:
                guard_env["AGENTGUARD_RATE_LIMIT_RPM"] = str(self._rate_limit_rpm)

            guard_proc = subprocess.Popen(  # noqa: S603
                [str(guard_bin)],
                cwd=str(agentguard_dir),
                env=guard_env,
                stdout=subprocess.DEVNULL,
                stderr=self._open_stderr_log("agentguard"),
            )
            self._procs.append(guard_proc)

            # 3. Optionally start real target-agent (FastAPI + uvicorn)
            if self._start_target_agent:
                agent_dir = self._repo_root / "services" / "target-agent"
                agent_env = base_env.copy()
                agent_env.update(
                    {
                        "PYTHONPATH": str(agent_dir / "src"),
                        "APP_ENV": "development",
                        "AGENT_MODE": "hardened",
                        "ALLOW_BASELINE_MODE": "true",
                        "LLM_PROVIDER": "deterministic",
                        "LLM_DAILY_REQUEST_CAP": str(self._daily_request_cap),
                        "MCP_DIRECT_URL": f"{mcp_url}/mcp",
                        "AGENTGUARD_BASE_URL": guard_url,
                    }
                )
                agent_uvicorn = agent_dir / ".venv" / "bin" / "uvicorn"
                agent_cmd = (
                    [str(agent_uvicorn)]
                    if agent_uvicorn.exists()
                    else [uv_bin, "run", "--no-sync", "uvicorn"]
                )
                agent_proc = subprocess.Popen(  # noqa: S603
                    [
                        *agent_cmd,
                        "target_agent.infrastructure.http_app:create_app",
                        "--factory",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(agent_port),
                        "--log-level",
                        "warning",
                    ],
                    cwd=str(agent_dir),
                    env=agent_env,
                    stdout=subprocess.DEVNULL,
                    stderr=self._open_stderr_log("target-agent"),
                )
                self._procs.append(agent_proc)

            wait_for_healthz(f"{mcp_url}/healthz")
            wait_for_healthz(f"{guard_url}/healthz")
            if self._start_target_agent:
                wait_for_healthz(f"{agent_url}/healthz")
        except BaseException:
            self.stop()
            raise

        self.endpoints = LiveStackEndpoints(
            mcp_direct_url=mcp_url,
            agentguard_url=guard_url,
            target_agent_url=agent_url if self._start_target_agent else "",
            user_signing_key=user_key,
            agent_signing_key=agent_key,
        )
        return self.endpoints

    def stop(self) -> None:
        for proc in reversed(self._procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        self._procs.clear()
        for handle in self._log_files:
            handle.close()
        self._log_files.clear()
        if self._tmp_dir is not None:
            self._tmp_dir.cleanup()
            self._tmp_dir = None

    def __enter__(self) -> LiveStackEndpoints:
        return self.start()

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_val: BaseException | None,
        _exc_tb: TracebackType | None,
    ) -> None:
        self.stop()
