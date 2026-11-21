# Multi-stage hardened container for CRA-Shield & AgentGuard Posture Console
FROM node:22.14-alpine AS builder

WORKDIR /build
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json vite.config.ts index.html ./
COPY src ./src
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime

USER 101
COPY --chown=0:101 nginx.conf /etc/nginx/nginx.conf
COPY --chown=0:101 security-headers.conf /etc/nginx/security-headers.conf
COPY --from=builder --chown=0:101 /build/dist /usr/share/nginx/html

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO /dev/null -T 2 http://127.0.0.1:8080/healthz || exit 1
