package domain

import (
	"context"
	"time"
)

// TokenVerifierPort verifies human JWT and non-human agent NHI tokens (ASI03).
type TokenVerifierPort interface {
	VerifyUserToken(token string, now time.Time) (UserClaims, error)
	VerifyAgentToken(token string, now time.Time) (AgentClaims, error)
}

// CircuitCheckRequest carries per-call session telemetry for OWASP LLM06 breakers.
type CircuitCheckRequest struct {
	SessionID       string
	UserSubject     string
	ToolName        string
	CallFingerprint string
	EstimatedTokens int
	Limits          CircuitBreakersConfig
	Now             time.Time
}

// CircuitBreakerStorePort enforces rate limits, token budgets, turn caps, and loop breakers.
type CircuitBreakerStorePort interface {
	CheckAndRecord(ctx context.Context, req CircuitCheckRequest) (*PolicyVerdict, error)
	Ping(ctx context.Context) error
}

// McpUpstreamPort forwards authorized MCP JSON-RPC 2.0 requests to the upstream MCP server.
type McpUpstreamPort interface {
	Forward(ctx context.Context, payload []byte) (body []byte, statusCode int, err error)
}

// AuditLogPort stores recent privacy-safe enforcement audit events.
type AuditLogPort interface {
	Record(event AuditEvent)
	ListRecent(limit int) []AuditEvent
}

// MetricsPort records Prometheus-compatible runtime security & latency metrics.
type MetricsPort interface {
	ObserveDecision(decision Decision, owasp OwaspCode, tool string, latencyMs float64, redactedPII int)
	RenderPrometheus() string
}

// ClockPort supplies current UTC time for deterministic testing.
type ClockPort interface {
	Now() time.Time
}
