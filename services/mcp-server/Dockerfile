# syntax=docker/dockerfile:1.7
# Hardened multi-stage, non-root container compatible with WSL2 Ubuntu Linux (amd64/arm64)

FROM python:3.12.9-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:0.13.7 /uv /uvx /bin/

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev

COPY src ./src

FROM python:3.12.9-slim-bookworm AS runtime

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PATH="/app/.venv/bin:$PATH"

RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --no-create-home appuser

# Keep application code and virtualenv root-owned (read-only for UID 10001)
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/src /app/src

USER 10001:10001
EXPOSE 8001

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import os, urllib.request; p = os.getenv('MCP_SERVER_PORT', '8001'); urllib.request.urlopen(f'http://127.0.0.1:{p}/healthz', timeout=2)"

CMD ["python", "-m", "mcp_server.infrastructure.main"]
