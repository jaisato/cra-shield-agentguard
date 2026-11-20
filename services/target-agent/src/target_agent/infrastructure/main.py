"""ASGI entrypoint for running the Target Agent microservice."""

from __future__ import annotations

import os

import uvicorn

from target_agent.infrastructure.http_app import create_app

app = create_app()

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=int(os.getenv("TARGET_AGENT_PORT", "8002")),
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
    )
