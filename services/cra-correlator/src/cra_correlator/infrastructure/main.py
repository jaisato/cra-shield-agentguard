"""ASGI entrypoint for running the CRA Correlator microservice."""

from __future__ import annotations

import os

import uvicorn

from cra_correlator.infrastructure.http_app import create_app

app = create_app()

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=int(os.getenv("CRA_CORRELATOR_PORT", "8003")),
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
    )
