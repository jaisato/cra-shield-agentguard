# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM golang:1.24.2-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/agentguard ./cmd/agentguard

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=builder --chown=root:root --chmod=0555 /out/agentguard /app/agentguard
COPY --chown=root:root --chmod=0444 policies/default-policy.yaml /app/policies/default-policy.yaml

USER nonroot:nonroot
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=3s --retries=3 \
  CMD ["/app/agentguard", "-healthcheck"]

ENTRYPOINT ["/app/agentguard"]
