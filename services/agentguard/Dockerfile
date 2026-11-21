# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM golang:1.24.2-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY policies/default-policy.yaml ./policies/default-policy.yaml

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/agentguard ./cmd/agentguard \
    && install -d -m 0755 /out/policies \
    && install -m 0444 policies/default-policy.yaml /out/policies/default-policy.yaml \
    && chmod 0555 /out/agentguard

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=builder --chown=root:root /out/agentguard /app/agentguard
COPY --from=builder --chown=root:root /out/policies /app/policies

USER nonroot:nonroot
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=3s --retries=3 \
  CMD ["/app/agentguard", "-healthcheck"]

ENTRYPOINT ["/app/agentguard"]
