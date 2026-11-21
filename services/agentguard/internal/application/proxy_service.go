// Package application implements AgentGuard PEP use cases orchestrating domain logic and ports.
// Only Go standard library and internal/domain imports are permitted.
package application

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

// ProxyRequest represents an inbound MCP JSON-RPC 2.0 request to be enforced by AgentGuard PEP.
type ProxyRequest struct {
	SessionID       string
	UserToken       string
	AgentToken      string
	ClaimedRole     string
	ClaimedAgentID  string
	EstimatedTokens int
	RawBody         []byte
}

// ProxyResponse captures the HTTP response, telemetry metadata, and PEP overhead latency.
type ProxyResponse struct {
	StatusCode       int
	Body             []byte
	OverheadMs       float64
	RedactedPIICount int
	Verdict          *domain.PolicyVerdict
}

// ProxyMcpRequestUseCase enforces OWASP ASI03, LLM02, LLM03, LLM06, and LLM08 on MCP traffic.
type ProxyMcpRequestUseCase struct {
	policy   *domain.Policy
	verifier domain.TokenVerifierPort
	breakers domain.CircuitBreakerStorePort
	upstream domain.McpUpstreamPort
	audit    domain.AuditLogPort
	metrics  domain.MetricsPort
	clock    domain.ClockPort
}

// NewProxyMcpRequestUseCase builds the core AgentGuard MCP enforcement use case.
func NewProxyMcpRequestUseCase(
	policy *domain.Policy,
	verifier domain.TokenVerifierPort,
	breakers domain.CircuitBreakerStorePort,
	upstream domain.McpUpstreamPort,
	audit domain.AuditLogPort,
	metrics domain.MetricsPort,
	clock domain.ClockPort,
) *ProxyMcpRequestUseCase {
	return &ProxyMcpRequestUseCase{
		policy:   policy,
		verifier: verifier,
		breakers: breakers,
		upstream: upstream,
		audit:    audit,
		metrics:  metrics,
		clock:    clock,
	}
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// Execute runs the full deterministic PEP pipeline and computes pure proxy overhead latency.
func (uc *ProxyMcpRequestUseCase) Execute(ctx context.Context, req ProxyRequest) ProxyResponse {
	started := time.Now()
	now := uc.clock.Now().UTC()
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = "sess-anonymous"
	}

	// 1. Dual Human + Agent NHI token authentication (OWASP ASI03)
	identity, authVerdict := uc.authenticateDualIdentity(req, now)
	if authVerdict != nil {
		return uc.denyResponse(started, now, sessionID, "", "", domain.EffectiveIdentity{}, authVerdict)
	}

	// 2. Strict JSON-RPC 2.0 envelope parsing
	var env rpcEnvelope
	if err := json.Unmarshal(req.RawBody, &env); err != nil || env.JSONRPC != "2.0" || strings.TrimSpace(env.Method) == "" {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 400,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     "Malformed MCP JSON-RPC 2.0 request envelope",
		}
		return uc.denyResponse(started, now, sessionID, env.Method, "", identity, v)
	}

	switch env.Method {
	case "initialize", "ping":
		return uc.forwardSimple(ctx, started, now, sessionID, env.Method, identity, req.RawBody)
	case "tools/list":
		return uc.handleToolsList(ctx, started, now, sessionID, identity, req.RawBody)
	case "tools/call":
		return uc.handleToolCall(ctx, started, now, sessionID, identity, req, env.Params)
	default:
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     fmt.Sprintf("Unsupported MCP method %q denied by default-deny policy", env.Method),
		}
		return uc.denyResponse(started, now, sessionID, env.Method, "", identity, v)
	}
}

func (uc *ProxyMcpRequestUseCase) authenticateDualIdentity(
	req ProxyRequest,
	now time.Time,
) (domain.EffectiveIdentity, *domain.PolicyVerdict) {
	if strings.TrimSpace(req.UserToken) == "" {
		return domain.EffectiveIdentity{}, &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 401,
			OwaspCode:  domain.OwaspASI03,
			Reason:     "Missing Authorization Bearer human identity token",
		}
	}
	if strings.TrimSpace(req.AgentToken) == "" {
		return domain.EffectiveIdentity{}, &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 401,
			OwaspCode:  domain.OwaspASI03,
			Reason:     "Missing X-Agent-Identity Non-Human Identity (NHI) token",
		}
	}

	userClaims, err := uc.verifier.VerifyUserToken(req.UserToken, now)
	if err != nil {
		return domain.EffectiveIdentity{}, &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 401,
			OwaspCode:  domain.OwaspASI03,
			Reason:     fmt.Sprintf("Invalid human identity token: %v", err),
		}
	}
	agentClaims, err := uc.verifier.VerifyAgentToken(req.AgentToken, now)
	if err != nil {
		return domain.EffectiveIdentity{}, &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 401,
			OwaspCode:  domain.OwaspASI03,
			Reason:     fmt.Sprintf("Invalid agent NHI token: %v", err),
		}
	}

	return domain.ResolveEffectiveIdentity(
		uc.policy,
		userClaims,
		agentClaims,
		req.ClaimedRole,
		req.ClaimedAgentID,
	)
}

func (uc *ProxyMcpRequestUseCase) forwardSimple(
	ctx context.Context,
	started time.Time,
	now time.Time,
	sessionID string,
	method string,
	identity domain.EffectiveIdentity,
	payload []byte,
) ProxyResponse {
	upStart := time.Now()
	body, status, err := uc.upstream.Forward(ctx, payload)
	upDur := time.Since(upStart)
	if err != nil {
		return uc.upstreamError(started, now, sessionID, method, "", identity)
	}
	overheadMs := computeOverheadMs(started, upDur)
	uc.recordOutcome(now, sessionID, method, "", identity, domain.DecisionAllow, domain.OwaspNone, "", 0, overheadMs)
	return ProxyResponse{StatusCode: status, Body: body, OverheadMs: overheadMs}
}

func (uc *ProxyMcpRequestUseCase) handleToolsList(
	ctx context.Context,
	started time.Time,
	now time.Time,
	sessionID string,
	identity domain.EffectiveIdentity,
	payload []byte,
) ProxyResponse {
	upStart := time.Now()
	body, status, err := uc.upstream.Forward(ctx, payload)
	upDur := time.Since(upStart)
	if err != nil {
		return uc.upstreamError(started, now, sessionID, "tools/list", "", identity)
	}

	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err == nil {
		if resultMap, ok := decoded["result"].(map[string]any); ok {
			if rawTools, ok := resultMap["tools"].([]any); ok {
				filtered := make([]any, 0, len(rawTools))
				for _, item := range rawTools {
					toolObj, ok := item.(map[string]any)
					if !ok {
						continue
					}
					name, _ := toolObj["name"].(string)
					if _, deny := domain.AuthorizeTool(identity, uc.policy, name); deny == nil {
						filtered = append(filtered, toolObj)
					}
				}
				resultMap["tools"] = filtered
				if reencoded, err := json.Marshal(decoded); err == nil {
					body = reencoded
				}
			}
		}
	}

	overheadMs := computeOverheadMs(started, upDur)
	uc.recordOutcome(now, sessionID, "tools/list", "", identity, domain.DecisionAllow, domain.OwaspNone, "", 0, overheadMs)
	return ProxyResponse{StatusCode: status, Body: body, OverheadMs: overheadMs}
}

func (uc *ProxyMcpRequestUseCase) handleToolCall(
	ctx context.Context,
	started time.Time,
	now time.Time,
	sessionID string,
	identity domain.EffectiveIdentity,
	req ProxyRequest,
	rawParams json.RawMessage,
) ProxyResponse {
	var params toolCallParams
	if len(rawParams) == 0 || json.Unmarshal(rawParams, &params) != nil || strings.TrimSpace(params.Name) == "" {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 400,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     "Invalid tools/call params: expected object with string 'name' and object 'arguments'",
		}
		return uc.denyResponse(started, now, sessionID, "tools/call", "", identity, v)
	}
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}

	// 1. Least-agency tool authorization (ASI03 / LLM03)
	toolSpec, authzDeny := domain.AuthorizeTool(identity, uc.policy, params.Name)
	if authzDeny != nil {
		return uc.denyResponse(started, now, sessionID, "tools/call", params.Name, identity, authzDeny)
	}

	// 2. Deterministic JSON Schema + SSRF + Path Traversal + SQLi + Canary argument validation (LLM03 / LLM08)
	if argDeny := domain.ValidateToolArguments(params.Name, toolSpec, uc.policy.OutputFilters, params.Arguments); argDeny != nil {
		return uc.denyResponse(started, now, sessionID, "tools/call", params.Name, identity, argDeny)
	}

	// 3. Per-session circuit breakers: RPM, max tool calls/turn, loop detector, token budget (LLM06)
	estTokens := req.EstimatedTokens
	if estTokens < 50 {
		estTokens = 50
	}
	breakerVerdict, err := uc.breakers.CheckAndRecord(ctx, domain.CircuitCheckRequest{
		SessionID:       sessionID,
		UserSubject:     identity.UserSubject,
		ToolName:        params.Name,
		CallFingerprint: computeCallFingerprint(params.Name, params.Arguments),
		EstimatedTokens: estTokens,
		Limits:          uc.policy.CircuitBreakers,
		Now:             now,
	})
	if err != nil {
		// Fail closed if Redis/breaker store is unavailable
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 503,
			OwaspCode:  domain.OwaspLLM06,
			Reason:     "Circuit breaker store unavailable; failing closed",
		}
		return uc.denyResponse(started, now, sessionID, "tools/call", params.Name, identity, v)
	}
	if breakerVerdict != nil {
		return uc.denyResponse(started, now, sessionID, "tools/call", params.Name, identity, breakerVerdict)
	}

	// 4. Forward authorized request to upstream MCP server
	upStart := time.Now()
	body, status, err := uc.upstream.Forward(ctx, req.RawBody)
	upDur := time.Since(upStart)
	if err != nil {
		return uc.upstreamError(started, now, sessionID, "tools/call", params.Name, identity)
	}

	// 5. Inline output sanitization on MCP tool response (OWASP LLM02 PII + LLM08 Hidden Context)
	redactedCount := 0
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 502,
			OwaspCode:  domain.OwaspLLM02,
			Reason:     "Upstream MCP server returned non-JSON payload; failing closed",
		}
		return uc.denyResponse(started, now, sessionID, "tools/call", params.Name, identity, v)
	}

	if rawResult, exists := decoded["result"]; exists && rawResult != nil {
		cleanResult, n, blockVerdict := domain.SanitizeJSONValue(uc.policy.OutputFilters, rawResult)
		if blockVerdict != nil {
			return uc.denyResponse(started, now, sessionID, "tools/call", params.Name, identity, blockVerdict)
		}
		redactedCount = n
		decoded["result"] = cleanResult
		reencoded, err := json.Marshal(decoded)
		if err != nil {
			return uc.upstreamError(started, now, sessionID, "tools/call", params.Name, identity)
		}
		body = reencoded
	}

	overheadMs := computeOverheadMs(started, upDur)
	decision := domain.DecisionAllow
	owasp := domain.OwaspNone
	reason := ""
	if redactedCount > 0 {
		decision = domain.DecisionRedact
		owasp = domain.OwaspLLM02
		reason = fmt.Sprintf("Redacted %d sensitive PII item(s) inline from MCP response", redactedCount)
	}
	uc.recordOutcome(now, sessionID, "tools/call", params.Name, identity, decision, owasp, reason, redactedCount, overheadMs)
	return ProxyResponse{
		StatusCode:       status,
		Body:             body,
		OverheadMs:       overheadMs,
		RedactedPIICount: redactedCount,
	}
}

func (uc *ProxyMcpRequestUseCase) denyResponse(
	started time.Time,
	now time.Time,
	sessionID string,
	method string,
	toolName string,
	identity domain.EffectiveIdentity,
	verdict *domain.PolicyVerdict,
) ProxyResponse {
	overheadMs := computeOverheadMs(started, 0)
	uc.recordOutcome(now, sessionID, method, toolName, identity, domain.DecisionDeny, verdict.OwaspCode, verdict.Reason, verdict.RedactedPIICount, overheadMs)
	body, _ := json.Marshal(verdict)
	return ProxyResponse{
		StatusCode: verdict.HTTPStatus,
		Body:       body,
		OverheadMs: overheadMs,
		Verdict:    verdict,
	}
}

func (uc *ProxyMcpRequestUseCase) upstreamError(
	started time.Time,
	now time.Time,
	sessionID string,
	method string,
	toolName string,
	identity domain.EffectiveIdentity,
) ProxyResponse {
	v := &domain.PolicyVerdict{
		Allowed:    false,
		HTTPStatus: 502,
		OwaspCode:  domain.OwaspLLM03,
		Reason:     "Upstream MCP server unreachable or failed",
	}
	return uc.denyResponse(started, now, sessionID, method, toolName, identity, v)
}

func (uc *ProxyMcpRequestUseCase) recordOutcome(
	now time.Time,
	sessionID string,
	method string,
	toolName string,
	identity domain.EffectiveIdentity,
	decision domain.Decision,
	owasp domain.OwaspCode,
	reason string,
	redactedPII int,
	overheadMs float64,
) {
	uc.audit.Record(domain.AuditEvent{
		Timestamp:        now.Format(time.RFC3339),
		SessionID:        sessionID,
		Method:           method,
		ToolName:         toolName,
		UserSubject:      identity.UserSubject,
		UserRole:         identity.UserRole,
		AgentID:          identity.AgentID,
		Decision:         decision,
		OwaspCode:        owasp,
		Reason:           reason,
		RedactedPIICount: redactedPII,
		LatencyMs:        overheadMs,
	})
	uc.metrics.ObserveDecision(decision, owasp, toolName, overheadMs, redactedPII)
}

func computeCallFingerprint(toolName string, args map[string]any) string {
	raw, _ := json.Marshal(args)
	sum := sha256.Sum256(append([]byte(toolName+":"), raw...))
	return hex.EncodeToString(sum[:12])
}

func computeOverheadMs(started time.Time, upstreamDuration time.Duration) float64 {
	overhead := time.Since(started) - upstreamDuration
	if overhead < 0 {
		overhead = 0
	}
	ms := float64(overhead.Microseconds()) / 1000.0
	return math.Round(ms*1000.0) / 1000.0
}
