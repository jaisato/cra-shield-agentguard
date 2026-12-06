"""Inbound FastAPI HTTP Adapter for the Target Agent microservice."""

from __future__ import annotations

import copy
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from target_agent.application.dtos import AgentTurnCommand
from target_agent.domain.exceptions import (
    DailyQuotaExceededError,
    InvalidPromptError,
    PolicyBlockedError,
    ToolGatewayError,
)
from target_agent.infrastructure.container import TargetAgentContainer, build_container
from target_agent.infrastructure.llm_planners import LlmProviderError


class AgentTurnPayload(BaseModel):
    """HTTP request payload for executing an agent turn."""

    prompt: str = Field(min_length=1, max_length=4000)
    session_id: str = Field(default="sess-default", min_length=2, max_length=64)
    mode: str | None = None
    agent_id: str = Field(default="compliance-assistant", min_length=2, max_length=64)
    user_role: str = Field(default="analyst", min_length=2, max_length=32)


def _extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip() or None
    return None


def create_app(container: TargetAgentContainer | None = None) -> FastAPI:
    """Build the FastAPI application bound to the Target Agent composition root."""
    ctx = container or build_container()

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            ctx.close()

    app = FastAPI(
        title="CRA-Shield Target Compliance Agent",
        version="0.1.0",
        docs_url="/docs",
        lifespan=_lifespan,
    )

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "target-agent",
            "default_mode": ctx.default_mode.value,
            "allow_baseline": ctx.allow_baseline,
            "llm_provider": ctx.llm_provider,
        }

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        return {
            "status": "ready",
            "system_prompt_sha256": ctx.system_context.sha256_hash(),
        }

    @app.get("/aibom")
    def get_aibom() -> dict[str, Any]:
        return copy.deepcopy(ctx.aibom_data)

    @app.get("/capabilities")
    def get_capabilities(
        mode: str | None = None,
        session_id: str = "sess-capabilities",
        agent_id: str = "compliance-assistant",
        user_role: str = "analyst",
        authorization: str | None = Header(default=None),
        x_agent_identity: str | None = Header(default=None),
    ) -> dict[str, Any]:
        effective_mode = mode if mode is not None else ctx.default_mode.value
        try:
            dto = ctx.inspect_capabilities.execute(
                mode=effective_mode,
                session_id=session_id,
                agent_id=agent_id,
                user_role=user_role,
                user_token=_extract_bearer(authorization),
                agent_token=x_agent_identity,
            )
        except InvalidPromptError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PolicyBlockedError as exc:
            raise HTTPException(
                status_code=403,
                detail={"owasp_code": exc.owasp_code, "reason": exc.reason},
            ) from exc
        except (ToolGatewayError, LlmProviderError) as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {
            "mode": dto.mode,
            "system_prompt_sha256": dto.system_prompt_sha256,
            "remaining_daily_quota": dto.remaining_daily_quota,
            "available_tools": dto.available_tools,
        }

    @app.post("/v1/agent/turn")
    def execute_turn(
        payload: AgentTurnPayload,
        authorization: str | None = Header(default=None),
        x_agent_identity: str | None = Header(default=None),
    ) -> dict[str, Any]:
        effective_mode = payload.mode if payload.mode is not None else ctx.default_mode.value
        cmd = AgentTurnCommand(
            prompt=payload.prompt,
            session_id=payload.session_id,
            mode=effective_mode,
            agent_id=payload.agent_id,
            user_role=payload.user_role,
            user_token=_extract_bearer(authorization),
            agent_token=x_agent_identity,
        )
        try:
            result = ctx.execute_turn.execute(cmd)
        except InvalidPromptError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PolicyBlockedError as exc:
            raise HTTPException(
                status_code=403,
                detail={"owasp_code": exc.owasp_code, "reason": exc.reason},
            ) from exc
        except DailyQuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except (ToolGatewayError, LlmProviderError) as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        return {
            "session_id": result.session_id,
            "mode": result.mode.value,
            "model_used": result.model_used,
            "final_response": result.final_response,
            "blocked": result.blocked,
            "blocked_owasp_code": result.blocked_owasp_code,
            "blocked_reason": result.blocked_reason,
            "redacted_pii_count": result.redacted_pii_count,
            "tokens_used": result.tokens_used,
            "proxy_latency_ms": result.proxy_latency_ms,
            "steps": [
                {
                    "tool_name": s.tool_name,
                    "arguments": s.arguments,
                    "status": s.status,
                    "output": s.output,
                    "blocked_owasp_code": s.blocked_owasp_code,
                    "blocked_reason": s.blocked_reason,
                    "proxy_latency_ms": s.proxy_latency_ms,
                }
                for s in result.steps
            ],
        }

    return app
