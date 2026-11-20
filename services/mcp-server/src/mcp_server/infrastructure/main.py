"""ASGI entrypoint for running the MCP Server microservice."""

from __future__ import annotations

import os

import uvicorn

from mcp_server.infrastructure.http_app import create_app

app = create_app()

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=int(os.getenv("MCP_SERVER_PORT", "8001")),
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
    )
