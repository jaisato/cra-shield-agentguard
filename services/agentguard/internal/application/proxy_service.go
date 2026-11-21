// Package application implements AgentGuard PEP use cases orchestrating domain logic and ports.
// Only Go standard library and internal/domain imports are permitted.
package application

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

type canonicalRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type canonicalToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// Execute runs the full deterministic PEP pipeline and forwards ONLY re-marshaled canonical JSON.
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

	// 2. Strict case-sensitive, duplicate-free JSON-RPC 2.0 parsing (prevents parser differentials!)
	envMap, err := parseStrictJSONObject(req.RawBody)
	if err != nil {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 400,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     "Malformed or ambiguous MCP JSON-RPC 2.0 request envelope",
		}
		return uc.denyResponse(started, now, sessionID, "", "", identity, v)
	}

	canonicalEnv, err := validateRPCEnvelope(envMap)
	if err != nil {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 400,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     err.Error(),
		}
		return uc.denyResponse(started, now, sessionID, "", "", identity, v)
	}

	switch canonicalEnv.Method {
	case "initialize", "ping":
		if v := uc.checkRPMOnly(ctx, identity, now); v != nil {
			return uc.denyResponse(started, now, sessionID, canonicalEnv.Method, "", identity, v)
		}
		return uc.forwardSimple(ctx, started, now, sessionID, canonicalEnv, identity)
	case "tools/list":
		if v := uc.checkRPMOnly(ctx, identity, now); v != nil {
			return uc.denyResponse(started, now, sessionID, "tools/list", "", identity, v)
		}
		return uc.handleToolsList(ctx, started, now, sessionID, canonicalEnv, identity)
	case "tools/call":
		return uc.handleToolCall(ctx, started, now, sessionID, identity, req, canonicalEnv)
	default:
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 403,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     "Unsupported MCP method denied by default-deny policy",
		}
		return uc.denyResponse(started, now, sessionID, canonicalEnv.Method, "", identity, v)
	}
}

func (uc *ProxyMcpRequestUseCase) checkRPMOnly(
	ctx context.Context,
	identity domain.EffectiveIdentity,
	now time.Time,
) *domain.PolicyVerdict {
	verdict, err := uc.breakers.CheckRateLimitOnly(
		ctx,
		identity.UserSubject,
		uc.policy.CircuitBreakers.RateLimitRPM,
		now,
	)
	if err != nil {
		return &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 503,
			OwaspCode:  domain.OwaspLLM06,
			Reason:     "Circuit breaker store unavailable; failing closed",
		}
	}
	return verdict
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
	env canonicalRPCRequest,
	identity domain.EffectiveIdentity,
) ProxyResponse {
	canonicalBytes, _ := json.Marshal(canonicalRPCRequest{
		JSONRPC: "2.0",
		ID:      env.ID,
		Method:  env.Method,
	})
	upStart := time.Now()
	body, status, err := uc.upstream.Forward(ctx, canonicalBytes)
	upDur := time.Since(upStart)
	if err != nil {
		return uc.upstreamError(started, now, sessionID, env.Method, "", identity)
	}
	cleanBody, redactedCount, blockVerdict := uc.sanitizeUpstreamJSON(body)
	if blockVerdict != nil {
		return uc.denyResponse(started, now, sessionID, env.Method, "", identity, blockVerdict)
	}
	overheadMs := computeOverheadMs(started, upDur)
	uc.recordOutcome(now, sessionID, env.Method, "", identity, domain.DecisionAllow, domain.OwaspNone, "", redactedCount, overheadMs)
	return ProxyResponse{StatusCode: status, Body: cleanBody, OverheadMs: overheadMs, RedactedPIICount: redactedCount}
}

func (uc *ProxyMcpRequestUseCase) handleToolsList(
	ctx context.Context,
	started time.Time,
	now time.Time,
	sessionID string,
	env canonicalRPCRequest,
	identity domain.EffectiveIdentity,
) ProxyResponse {
	canonicalBytes, _ := json.Marshal(canonicalRPCRequest{
		JSONRPC: "2.0",
		ID:      env.ID,
		Method:  "tools/list",
	})
	upStart := time.Now()
	body, status, err := uc.upstream.Forward(ctx, canonicalBytes)
	upDur := time.Since(upStart)
	if err != nil {
		return uc.upstreamError(started, now, sessionID, "tools/list", "", identity)
	}

	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 502,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     "Upstream MCP server returned non-JSON payload for tools/list; failing closed",
		}
		return uc.denyResponse(started, now, sessionID, "tools/list", "", identity, v)
	}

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
		}
	}

	cleanBody, redactedCount, blockVerdict := uc.sanitizeDecodedResponse(decoded)
	if blockVerdict != nil {
		return uc.denyResponse(started, now, sessionID, "tools/list", "", identity, blockVerdict)
	}

	overheadMs := computeOverheadMs(started, upDur)
	uc.recordOutcome(now, sessionID, "tools/list", "", identity, domain.DecisionAllow, domain.OwaspNone, "", redactedCount, overheadMs)
	return ProxyResponse{StatusCode: status, Body: cleanBody, OverheadMs: overheadMs, RedactedPIICount: redactedCount}
}

func (uc *ProxyMcpRequestUseCase) handleToolCall(
	ctx context.Context,
	started time.Time,
	now time.Time,
	sessionID string,
	identity domain.EffectiveIdentity,
	req ProxyRequest,
	env canonicalRPCRequest,
) ProxyResponse {
	paramsMap, ok := env.Params.(map[string]any)
	if !ok {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 400,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     "Invalid tools/call params: expected JSON object",
		}
		return uc.denyResponse(started, now, sessionID, "tools/call", "", identity, v)
	}

	callParams, err := validateToolCallParams(paramsMap)
	if err != nil {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 400,
			OwaspCode:  domain.OwaspLLM03,
			Reason:     err.Error(),
		}
		return uc.denyResponse(started, now, sessionID, "tools/call", "", identity, v)
	}

	// 1. Least-agency tool authorization (ASI03 / LLM03)
	toolSpec, authzDeny := domain.AuthorizeTool(identity, uc.policy, callParams.Name)
	if authzDeny != nil {
		return uc.denyResponse(started, now, sessionID, "tools/call", callParams.Name, identity, authzDeny)
	}

	// 2. Deterministic JSON Schema + SSRF + Path Traversal + SQLi + Canary argument guards (LLM03 / LLM08)
	if argDeny := domain.ValidateToolArguments(callParams.Name, toolSpec, uc.policy.OutputFilters, callParams.Arguments); argDeny != nil {
		return uc.denyResponse(started, now, sessionID, "tools/call", callParams.Name, identity, argDeny)
	}

	// 3. Overflow-safe token estimation with payload-size floor & upper cap (OWASP LLM06)
	if req.EstimatedTokens < 0 {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 400,
			OwaspCode:  domain.OwaspLLM06,
			Reason:     "Invalid negative X-Tokens-Estimate header",
		}
		return uc.denyResponse(started, now, sessionID, "tools/call", callParams.Name, identity, v)
	}
	payloadFloor := len(req.RawBody) / 4
	if payloadFloor < 50 {
		payloadFloor = 50
	}
	estTokens := req.EstimatedTokens
	if estTokens < payloadFloor {
		estTokens = payloadFloor
	}
	maxCap := uc.policy.CircuitBreakers.MaxTokensPerSession + 1
	if estTokens > maxCap {
		estTokens = maxCap
	}

	breakerVerdict, err := uc.breakers.CheckAndRecord(ctx, domain.CircuitCheckRequest{
		SessionID:       sessionID,
		UserSubject:     identity.UserSubject,
		ToolName:        callParams.Name,
		CallFingerprint: computeCallFingerprint(callParams.Name, callParams.Arguments),
		EstimatedTokens: estTokens,
		Limits:          uc.policy.CircuitBreakers,
		Now:             now,
	})
	if err != nil {
		v := &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 503,
			OwaspCode:  domain.OwaspLLM06,
			Reason:     "Circuit breaker store unavailable; failing closed",
		}
		return uc.denyResponse(started, now, sessionID, "tools/call", callParams.Name, identity, v)
	}
	if breakerVerdict != nil {
		return uc.denyResponse(started, now, sessionID, "tools/call", callParams.Name, identity, breakerVerdict)
	}

	// 4. ALWAYS re-marshal canonical JSON-RPC payload (NEVER forward raw untrusted bytes)
	canonicalBytes, err := json.Marshal(canonicalRPCRequest{
		JSONRPC: "2.0",
		ID:      env.ID,
		Method:  "tools/call",
		Params:  callParams,
	})
	if err != nil {
		return uc.upstreamError(started, now, sessionID, "tools/call", callParams.Name, identity)
	}

	upStart := time.Now()
	body, status, err := uc.upstream.Forward(ctx, canonicalBytes)
	upDur := time.Since(upStart)
	if err != nil {
		return uc.upstreamError(started, now, sessionID, "tools/call", callParams.Name, identity)
	}

	// 5. Inline output sanitization on BOTH result AND error objects (OWASP LLM02 & LLM08)
	cleanBody, redactedCount, blockVerdict := uc.sanitizeUpstreamJSON(body)
	if blockVerdict != nil {
		return uc.denyResponse(started, now, sessionID, "tools/call", callParams.Name, identity, blockVerdict)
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
	uc.recordOutcome(now, sessionID, "tools/call", callParams.Name, identity, decision, owasp, reason, redactedCount, overheadMs)
	return ProxyResponse{
		StatusCode:       status,
		Body:             cleanBody,
		OverheadMs:       overheadMs,
		RedactedPIICount: redactedCount,
	}
}

func (uc *ProxyMcpRequestUseCase) sanitizeUpstreamJSON(body []byte) ([]byte, int, *domain.PolicyVerdict) {
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, 0, &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 502,
			OwaspCode:  domain.OwaspLLM02,
			Reason:     "Upstream MCP server returned non-JSON payload; failing closed",
		}
	}
	return uc.sanitizeDecodedResponse(decoded)
}

func (uc *ProxyMcpRequestUseCase) sanitizeDecodedResponse(decoded map[string]any) ([]byte, int, *domain.PolicyVerdict) {
	totalRedacted := 0
	for _, field := range []string{"result", "error"} {
		if rawVal, exists := decoded[field]; exists && rawVal != nil {
			cleanVal, n, blockVerdict := domain.SanitizeJSONValue(uc.policy.OutputFilters, rawVal)
			if blockVerdict != nil {
				return nil, 0, blockVerdict
			}
			decoded[field] = cleanVal
			totalRedacted += n
		}
	}
	reencoded, err := json.Marshal(decoded)
	if err != nil {
		return nil, 0, &domain.PolicyVerdict{
			Allowed:    false,
			HTTPStatus: 502,
			OwaspCode:  domain.OwaspLLM02,
			Reason:     "Failed serializing sanitized MCP response",
		}
	}
	return reencoded, totalRedacted, nil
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

func (uc *ProxyMcpRequestUseCase) metricToolLabel(toolName string) string {
	if toolName == "" {
		return "none"
	}
	if _, ok := uc.policy.Tools[toolName]; ok {
		return toolName
	}
	return "__unknown__"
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
	safeTool := uc.metricToolLabel(toolName)
	uc.audit.Record(domain.AuditEvent{
		Timestamp:        now.Format(time.RFC3339),
		SessionID:        sessionID,
		Method:           method,
		ToolName:         safeTool,
		UserSubject:      identity.UserSubject,
		UserRole:         identity.UserRole,
		AgentID:          identity.AgentID,
		Decision:         decision,
		OwaspCode:        owasp,
		Reason:           reason,
		RedactedPIICount: redactedPII,
		LatencyMs:        overheadMs,
	})
	uc.metrics.ObserveDecision(decision, owasp, safeTool, overheadMs, redactedPII)
}

// parseStrictJSONObject parses a JSON object while rejecting case-insensitive duplicate keys
// at every nesting depth and trailing tokens (eliminates Go/Python parser differentials).
func parseStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	val, err := decodeStrictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("root JSON must be an object")
	}
	return obj, nil
}

func decodeStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		seenFold := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, errors.New("object key must be string")
			}
			fold := strings.ToLower(key)
			if _, dup := seenFold[fold]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			seenFold[fold] = struct{}{}
			val, err := decodeStrictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil { // closing '}'
			return nil, err
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			item, err := decodeStrictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, item)
		}
		if _, err := dec.Token(); err != nil { // closing ']'
			return nil, err
		}
		if arr == nil {
			arr = []any{}
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

func validateRPCEnvelope(m map[string]any) (canonicalRPCRequest, error) {
	for k := range m {
		switch k {
		case "jsonrpc", "id", "method", "params":
		default:
			return canonicalRPCRequest{}, errors.New("unexpected or non-canonical JSON-RPC envelope key")
		}
	}
	ver, ok := m["jsonrpc"].(string)
	if !ok || ver != "2.0" {
		return canonicalRPCRequest{}, errors.New("jsonrpc must be '2.0'")
	}
	method, ok := m["method"].(string)
	if !ok || strings.TrimSpace(method) == "" {
		return canonicalRPCRequest{}, errors.New("method must be a non-empty string")
	}
	idVal, hasID := m["id"]
	if hasID && idVal != nil {
		switch typed := idVal.(type) {
		case string:
		case float64:
			if math.Trunc(typed) != typed || math.IsNaN(typed) || math.IsInf(typed, 0) {
				return canonicalRPCRequest{}, errors.New("jsonrpc id must be string, integer, or null")
			}
		default:
			return canonicalRPCRequest{}, errors.New("jsonrpc id must be string, integer, or null")
		}
	}
	return canonicalRPCRequest{
		JSONRPC: "2.0",
		ID:      idVal,
		Method:  method,
		Params:  m["params"],
	}, nil
}

func validateToolCallParams(m map[string]any) (canonicalToolCallParams, error) {
	for k := range m {
		switch k {
		case "name", "arguments":
		default:
			return canonicalToolCallParams{}, errors.New("unexpected or non-canonical tools/call param key")
		}
	}
	name, ok := m["name"].(string)
	if !ok || strings.TrimSpace(name) == "" {
		return canonicalToolCallParams{}, errors.New("tools/call params requires non-empty string 'name'")
	}
	args := map[string]any{}
	if rawArgs, exists := m["arguments"]; exists && rawArgs != nil {
		obj, ok := rawArgs.(map[string]any)
		if !ok {
			return canonicalToolCallParams{}, errors.New("tools/call params 'arguments' must be a JSON object")
		}
		args = obj
	}
	return canonicalToolCallParams{Name: name, Arguments: args}, nil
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
