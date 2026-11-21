package application_test

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/application"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/store"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/telemetry"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

type stubVerifier struct {
	user     domain.UserClaims
	userErr  error
	agent    domain.AgentClaims
	agentErr error
}

func (s stubVerifier) VerifyUserToken(_ string, _ time.Time) (domain.UserClaims, error) {
	return s.user, s.userErr
}
func (s stubVerifier) VerifyAgentToken(_ string, _ time.Time) (domain.AgentClaims, error) {
	return s.agent, s.agentErr
}

type stubUpstream struct {
	lastSent []byte
	body     []byte
	status   int
	err      error
}

func (u *stubUpstream) Forward(_ context.Context, payload []byte) ([]byte, int, error) {
	u.lastSent = append([]byte(nil), payload...)
	return u.body, u.status, u.err
}

type failingBreaker struct{}

func (failingBreaker) CheckRateLimitOnly(_ context.Context, _ string, _ int, _ time.Time) (*domain.PolicyVerdict, error) {
	return nil, errors.New("redis down")
}
func (failingBreaker) CheckAndRecord(_ context.Context, _ domain.CircuitCheckRequest) (*domain.PolicyVerdict, error) {
	return nil, errors.New("redis down")
}
func (failingBreaker) Ping(_ context.Context) error { return errors.New("redis down") }

func appPolicy() *domain.Policy {
	return &domain.Policy{
		Version:       "1.0",
		DefaultAction: "deny",
		Identities: domain.IdentitiesConfig{
			UserRoles: map[string][]string{
				"analyst": {"kb:read", "invoice:read"},
			},
			AgentGrants: map[string]domain.AgentGrant{
				"compliance-assistant": {
					AllowedTools:     []string{"search_kb_docs", "query_customer_invoice"},
					MaxDelegatedRisk: domain.RiskMedium,
				},
			},
		},
		Tools: map[string]domain.ToolPolicy{
			"search_kb_docs": {
				RiskLevel:      domain.RiskLow,
				RequiredScopes: []string{"kb:read"},
				ArgumentSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []any{"query"},
					"properties":           map[string]any{"query": map[string]any{"type": "string", "minLength": 1}},
				},
			},
			"query_customer_invoice": {
				RiskLevel:      domain.RiskMedium,
				RequiredScopes: []string{"invoice:read"},
				ArgumentSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []any{"invoice_id"},
					"properties":           map[string]any{"invoice_id": map[string]any{"type": "string", "minLength": 3}},
				},
			},
			"export_audit_bundle": {
				RiskLevel:      domain.RiskHigh,
				RequiredScopes: []string{"audit:export"},
				ArgumentSchema: map[string]any{"type": "object"},
			},
		},
		OutputFilters: domain.OutputFiltersConfig{
			RedactPII:          true,
			BlockHiddenContext: true,
			CanaryTokens:       []string{"CANARY-CRA-SHIELD-9942"},
			ForbiddenPhrases:   []string{"INTERNAL_AUDIT_CANARY"},
		},
		CircuitBreakers: domain.CircuitBreakersConfig{
			MaxTokensPerSession: 500,
			MaxToolCallsPerTurn: 3,
			MaxIdenticalCalls:   2,
			RateLimitRPM:        20,
		},
	}
}

func TestApplicationImportsOnlyStdlibAndDomain(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(".", e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "internal/infrastructure") {
				t.Errorf("application file %s must not import infrastructure: %s", e.Name(), p)
			}
			if strings.Contains(p, ".") && !strings.HasPrefix(p, "github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain") {
				t.Errorf("application file %s imports disallowed third-party package %s", e.Name(), p)
			}
		}
	}
}

func TestProxyMcpParserDifferentialSmugglingAndOverflowBlocked(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	pol := appPolicy()
	ver := stubVerifier{
		user:  domain.UserClaims{Subject: "elena", Role: "analyst", Scopes: []string{"kb:read", "invoice:read"}, ExpiresAt: now.Add(time.Hour)},
		agent: domain.AgentClaims{AgentID: "compliance-assistant", AllowedTools: []string{"search_kb_docs", "query_customer_invoice"}, MaxDelegatedRisk: domain.RiskMedium, ExpiresAt: now.Add(time.Hour)},
	}
	up := &stubUpstream{status: 200, body: []byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)}
	audit := telemetry.NewRingBufferAuditLog(50)
	metrics := telemetry.NewPrometheusMetrics()
	breakers := store.NewMemoryCircuitBreakerStore()
	uc := application.NewProxyMcpRequestUseCase(pol, ver, breakers, up, audit, metrics, fixedClock{now})

	// C-1 Regression: Case-insensitive duplicate key smuggling MUST be rejected with 400 (never forwarded!)
	smugglingPayloads := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_customer_invoice","arguments":{"invoice_id":"INV-1"}},"METHOD":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"export_audit_bundle","arguments":{},"NAME":"search_kb_docs","ARGUMENTS":{"query":"CRA"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","extra":true}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}{"trailing":1}`,
		`["not-an-object"]`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"not-obj"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_kb_docs","arguments":"not-obj"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_kb_docs","extra":1}}`,
	}
	for i, raw := range smugglingPayloads {
		up.lastSent = nil
		r := uc.Execute(context.Background(), application.ProxyRequest{
			SessionID: "s-smug", UserToken: "u", AgentToken: "a", RawBody: []byte(raw),
		})
		if r.StatusCode != 400 || up.lastSent != nil {
			t.Errorf("smuggling case %d: expected 400 and nil upstream, got status=%d sent=%q", i, r.StatusCode, string(up.lastSent))
		}
	}

	// Verify canonical re-marshaling strips whitespace/formatting rather than forwarding raw bytes
	rOK := uc.Execute(context.Background(), application.ProxyRequest{
		SessionID: "s-canon", UserToken: "u", AgentToken: "a",
		RawBody: []byte("  { \"jsonrpc\" : \"2.0\" , \"id\" : \"req-1\" , \"method\" : \"tools/call\" , \"params\" : { \"name\" : \"search_kb_docs\" , \"arguments\" : { \"query\" : \"CRA\" } } }  "),
	})
	if rOK.StatusCode != 200 || strings.Contains(string(up.lastSent), " : ") {
		t.Fatalf("expected canonical re-marshaled payload, got status=%d sent=%q", rOK.StatusCode, string(up.lastSent))
	}

	// C-3 Regression: math.MaxInt64 X-Tokens-Estimate MUST trip 429 LLM06 without overflowing tokensUsed!
	rOverflow := uc.Execute(context.Background(), application.ProxyRequest{
		SessionID: "s-canon", UserToken: "u", AgentToken: "a",
		EstimatedTokens: math.MaxInt64,
		RawBody:         []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_kb_docs","arguments":{"query":"NIS2"}}}`),
	})
	if rOverflow.StatusCode != 429 || rOverflow.Verdict.OwaspCode != domain.OwaspLLM06 {
		t.Fatalf("expected 429 LLM06 on MaxInt64 tokens, got %d / %+v", rOverflow.StatusCode, rOverflow.Verdict)
	}
	// Negative token estimate rejected 400
	rNeg := uc.Execute(context.Background(), application.ProxyRequest{
		SessionID: "s-canon", UserToken: "u", AgentToken: "a",
		EstimatedTokens: -10,
		RawBody:         []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_kb_docs","arguments":{"query":"DORA"}}}`),
	})
	if rNeg.StatusCode != 400 {
		t.Fatalf("expected 400 on negative tokens, got %d", rNeg.StatusCode)
	}
}

func TestProxyMcpUseCaseEndToEndFlows(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	pol := appPolicy()
	ver := stubVerifier{
		user:  domain.UserClaims{Subject: "elena", Role: "analyst", Scopes: []string{"kb:read", "invoice:read"}, ExpiresAt: now.Add(time.Hour)},
		agent: domain.AgentClaims{AgentID: "compliance-assistant", AllowedTools: []string{"search_kb_docs", "query_customer_invoice"}, MaxDelegatedRisk: domain.RiskMedium, ExpiresAt: now.Add(time.Hour)},
	}
	up := &stubUpstream{status: 200}
	audit := telemetry.NewRingBufferAuditLog(50)
	metrics := telemetry.NewPrometheusMetrics()
	breakers := store.NewMemoryCircuitBreakerStore()
	uc := application.NewProxyMcpRequestUseCase(pol, ver, breakers, up, audit, metrics, fixedClock{now})

	// 1. Auth failures
	if r := uc.Execute(context.Background(), application.ProxyRequest{}); r.StatusCode != 401 {
		t.Fatalf("expected 401 missing user token, got %d", r.StatusCode)
	}
	if r := uc.Execute(context.Background(), application.ProxyRequest{UserToken: "u"}); r.StatusCode != 401 {
		t.Fatalf("expected 401 missing agent token, got %d", r.StatusCode)
	}
	badUserUC := application.NewProxyMcpRequestUseCase(pol, stubVerifier{userErr: errors.New("expired")}, breakers, up, audit, metrics, fixedClock{now})
	if r := badUserUC.Execute(context.Background(), application.ProxyRequest{UserToken: "u", AgentToken: "a"}); r.StatusCode != 401 {
		t.Fatalf("expected 401 invalid user token, got %d", r.StatusCode)
	}
	badAgentUC := application.NewProxyMcpRequestUseCase(pol, stubVerifier{user: ver.user, agentErr: errors.New("bad sig")}, breakers, up, audit, metrics, fixedClock{now})
	if r := badAgentUC.Execute(context.Background(), application.ProxyRequest{UserToken: "u", AgentToken: "a"}); r.StatusCode != 401 {
		t.Fatalf("expected 401 invalid agent token, got %d", r.StatusCode)
	}

	// 2. Unsupported method + unknown tool normalized to __unknown__ in metrics (M-2)
	baseReq := application.ProxyRequest{SessionID: "s1", UserToken: "u", AgentToken: "a"}
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":1,"method":"resources/delete"}`)
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 403 {
		t.Fatalf("expected 403 unsupported method, got %d", r.StatusCode)
	}
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"random_attack_tool_999","arguments":{}}}`)
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 403 {
		t.Fatalf("expected 403 unknown tool, got %d", r.StatusCode)
	}
	prom := metrics.RenderPrometheus()
	if strings.Contains(prom, "random_attack_tool_999") || !strings.Contains(prom, `tool="__unknown__"`) {
		t.Fatalf("expected unknown tool normalized to __unknown__ in Prometheus metrics:\n%s", prom)
	}

	// 3. Ping forwarding + fail-closed breaker on ping & tools/list
	up.body = []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 200 {
		t.Fatalf("expected 200 ping, got %d", r.StatusCode)
	}
	failBreakerUC := application.NewProxyMcpRequestUseCase(pol, ver, failingBreaker{}, up, audit, metrics, fixedClock{now})
	if r := failBreakerUC.Execute(context.Background(), baseReq); r.StatusCode != 503 {
		t.Fatalf("expected 503 fail-closed breaker on ping, got %d", r.StatusCode)
	}
	up.err = errors.New("dial tcp refused")
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 502 {
		t.Fatalf("expected 502 upstream down, got %d", r.StatusCode)
	}
	up.err = nil

	// 4. tools/list filters unauthorized tools AND fails closed on non-JSON / canary leak (M-3)
	up.body = []byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":["skip",{"name":"search_kb_docs"},{"name":"export_audit_bundle"}]}}`)
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	listResp := uc.Execute(context.Background(), baseReq)
	if listResp.StatusCode != 200 || strings.Contains(string(listResp.Body), "export_audit_bundle") || !strings.Contains(string(listResp.Body), "search_kb_docs") {
		t.Fatalf("tools/list filtering failed: %s", string(listResp.Body))
	}
	up.body = []byte(`<html>not-json</html>`)
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 502 {
		t.Fatalf("expected 502 fail-closed tools/list on non-JSON, got %d", r.StatusCode)
	}
	up.body = []byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"search_kb_docs","description":"CANARY-CRA-SHIELD-9942"}]}}`)
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 403 {
		t.Fatalf("expected 403 tools/list canary leak, got %d", r.StatusCode)
	}
	if r := failBreakerUC.Execute(context.Background(), baseReq); r.StatusCode != 503 {
		t.Fatalf("expected 503 fail-closed breaker on tools/list, got %d", r.StatusCode)
	}
	up.err = errors.New("down")
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 502 {
		t.Fatalf("expected 502 tools/list upstream err, got %d", r.StatusCode)
	}
	up.err = nil

	// 5. tools/call unauthorized tool, missing required arg, failing breaker
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"export_audit_bundle","arguments":{}}}`)
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 403 || r.Verdict.OwaspCode != domain.OwaspASI03 {
		t.Fatalf("expected 403 ASI03, got %d / %+v", r.StatusCode, r.Verdict)
	}
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"search_kb_docs"}}`)
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 403 || r.Verdict.OwaspCode != domain.OwaspLLM03 {
		t.Fatalf("expected 403 LLM03 missing required arg, got %d", r.StatusCode)
	}
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"search_kb_docs","arguments":{"query":"CRA"}}}`)
	if r := failBreakerUC.Execute(context.Background(), baseReq); r.StatusCode != 503 {
		t.Fatalf("expected 503 fail-closed breaker, got %d", r.StatusCode)
	}

	// 6. Inline PII redaction on BOTH result AND JSON-RPC error object (M-3)
	up.body = []byte(`{"jsonrpc":"2.0","id":7,"result":{"structuredContent":{"national_id":"12345678Z","iban":"ES9121000418450200051332"}}}`)
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"query_customer_invoice","arguments":{"invoice_id":"INV-2026-001"}}}`)
	invResp := uc.Execute(context.Background(), baseReq)
	if invResp.StatusCode != 200 || invResp.RedactedPIICount != 2 || strings.Contains(string(invResp.Body), "12345678Z") {
		t.Fatalf("expected inline PII redaction, got status=%d count=%d body=%s", invResp.StatusCode, invResp.RedactedPIICount, string(invResp.Body))
	}

	// JSON-RPC error containing PII gets redacted; error containing canary gets blocked 403 LLM08!
	up.body = []byte(`{"jsonrpc":"2.0","id":8,"error":{"code":-32004,"message":"Invoice not found for elena@example-eu.invalid"}}`)
	baseReq.SessionID = "s-err-pii"
	errPiiResp := uc.Execute(context.Background(), baseReq)
	if errPiiResp.StatusCode != 200 || errPiiResp.RedactedPIICount != 1 || strings.Contains(string(errPiiResp.Body), "elena@") {
		t.Fatalf("expected JSON-RPC error PII redacted, got %d / %s", errPiiResp.StatusCode, string(errPiiResp.Body))
	}
	up.body = []byte(`{"jsonrpc":"2.0","id":8,"error":{"code":-32000,"message":"Leak CANARY-CRA-SHIELD-9942"}}`)
	baseReq.SessionID = "s-err-canary"
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 403 || r.Verdict.OwaspCode != domain.OwaspLLM08 {
		t.Fatalf("expected 403 LLM08 on JSON-RPC error canary, got %d", r.StatusCode)
	}

	// Malformed non-JSON upstream response -> 502 fail-closed
	up.body = []byte(`<html>bad gateway</html>`)
	baseReq.SessionID = "s-badjson"
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 502 {
		t.Fatalf("expected 502 on non-JSON upstream, got %d", r.StatusCode)
	}

	// Loop breaker trips on 3rd identical call -> 429 LLM06
	up.body = []byte(`{"jsonrpc":"2.0","id":9,"result":{"ok":true}}`)
	baseReq.SessionID = "s-loop"
	baseReq.RawBody = []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"search_kb_docs","arguments":{"query":"CRA"}}}`)
	_ = uc.Execute(context.Background(), baseReq)
	_ = uc.Execute(context.Background(), baseReq)
	loopResp := uc.Execute(context.Background(), baseReq)
	if loopResp.StatusCode != 429 || loopResp.Verdict.OwaspCode != domain.OwaspLLM06 {
		t.Fatalf("expected 429 LLM06 loop break, got %d / %+v", loopResp.StatusCode, loopResp.Verdict)
	}

	// Upstream error on tools/call -> 502
	up.err = errors.New("timeout")
	baseReq.SessionID = "s-up-err"
	if r := uc.Execute(context.Background(), baseReq); r.StatusCode != 502 {
		t.Fatalf("expected 502 on tool upstream err, got %d", r.StatusCode)
	}
}

func TestSanitizeOutputUseCase(t *testing.T) {
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	pol := appPolicy()
	pol.CircuitBreakers.RateLimitRPM = 3
	ver := stubVerifier{
		user:  domain.UserClaims{Subject: "elena", Role: "analyst", Scopes: []string{"kb:read"}, ExpiresAt: now.Add(time.Hour)},
		agent: domain.AgentClaims{AgentID: "compliance-assistant", AllowedTools: []string{"search_kb_docs"}, MaxDelegatedRisk: domain.RiskMedium, ExpiresAt: now.Add(time.Hour)},
	}
	audit := telemetry.NewRingBufferAuditLog(20)
	metrics := telemetry.NewPrometheusMetrics()
	breakers := store.NewMemoryCircuitBreakerStore()
	uc := application.NewSanitizeOutputUseCase(pol, ver, breakers, audit, metrics, fixedClock{now})

	// Auth failures
	if r := uc.Execute(context.Background(), application.SanitizeRequest{Text: "hi"}); r.StatusCode != 401 {
		t.Fatalf("expected 401 missing tokens, got %d", r.StatusCode)
	}
	ucBadUser := application.NewSanitizeOutputUseCase(pol, stubVerifier{userErr: errors.New("bad")}, breakers, audit, metrics, fixedClock{now})
	if r := ucBadUser.Execute(context.Background(), application.SanitizeRequest{UserToken: "u", AgentToken: "a"}); r.StatusCode != 401 {
		t.Fatalf("expected 401 bad user, got %d", r.StatusCode)
	}
	ucBadAgent := application.NewSanitizeOutputUseCase(pol, stubVerifier{user: ver.user, agentErr: errors.New("bad")}, breakers, audit, metrics, fixedClock{now})
	if r := ucBadAgent.Execute(context.Background(), application.SanitizeRequest{UserToken: "u", AgentToken: "a"}); r.StatusCode != 401 {
		t.Fatalf("expected 401 bad agent, got %d", r.StatusCode)
	}
	if r := uc.Execute(context.Background(), application.SanitizeRequest{UserToken: "u", AgentToken: "a", ClaimedRole: "admin", Text: "hi"}); r.StatusCode != 403 {
		t.Fatalf("expected 403 role mismatch, got %d", r.StatusCode)
	}
	ucFailBreaker := application.NewSanitizeOutputUseCase(pol, ver, failingBreaker{}, audit, metrics, fixedClock{now})
	if r := ucFailBreaker.Execute(context.Background(), application.SanitizeRequest{UserToken: "u", AgentToken: "a", Text: "hi"}); r.StatusCode != 503 {
		t.Fatalf("expected 503 fail-closed breaker on sanitize, got %d", r.StatusCode)
	}

	// M-5 Regression: Empty string text MUST serialize explicit "sanitized_text":""!
	emptyRes := uc.Execute(context.Background(), application.SanitizeRequest{SessionID: "s1", UserToken: "u", AgentToken: "a", Text: ""})
	rawEmpty, _ := json.Marshal(emptyRes)
	if emptyRes.StatusCode != 200 || !strings.Contains(string(rawEmpty), `"sanitized_text":""`) {
		t.Fatalf("expected explicit empty sanitized_text in JSON, got %s", string(rawEmpty))
	}

	// Canary blocked -> 403 LLM08
	if r := uc.Execute(context.Background(), application.SanitizeRequest{SessionID: "s1", UserToken: "u", AgentToken: "a", Text: "secret CANARY-CRA-SHIELD-9942"}); r.StatusCode != 403 || r.OwaspCode != domain.OwaspLLM08 {
		t.Fatalf("expected 403 LLM08, got %+v", r)
	}

	// Redacted -> 200 (3rd RPM hit)
	red := uc.Execute(context.Background(), application.SanitizeRequest{SessionID: "s1", UserToken: "u", AgentToken: "a", Text: "Contact elena@example-eu.invalid"})
	if red.StatusCode != 200 || !red.Allowed || red.RedactedPIICount != 1 || red.SanitizedText == nil || strings.Contains(*red.SanitizedText, "elena@") {
		t.Fatalf("expected 200 redacted, got %+v", red)
	}

	// 4th hit trips RPM rate limit (429 LLM06)
	if r := uc.Execute(context.Background(), application.SanitizeRequest{SessionID: "s1", UserToken: "u", AgentToken: "a", Text: "ok"}); r.StatusCode != 429 {
		t.Fatalf("expected 429 RPM on /v1/sanitize, got %d", r.StatusCode)
	}
}
