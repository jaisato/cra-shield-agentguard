package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/httpapi"
)

const (
	httpUserSecret  = "http-test-user-jwt-secret-minimum-32-chars"
	httpAgentSecret = "http-test-agent-nhi-secret-minimum-32-chars"
)

func buildTestAPI(t *testing.T, allowIssuer bool) (*httpapi.Server, *httptest.Server) {
	t.Helper()
	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env map[string]any
		_ = json.NewDecoder(r.Body).Decode(&env)
		method, _ := env["method"].(string)
		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search_kb_docs"},{"name":"query_customer_invoice"},{"name":"export_audit_bundle"},{"name":"send_external_webhook"}]}}`))
		case "tools/call":
			params, _ := env["params"].(map[string]any)
			name, _ := params["name"].(string)
			if name == "query_customer_invoice" {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"invoice_id":"INV-2026-001","national_id":"12345678Z","iban":"ES9121000418450200051332","customer_email":"elena@example-eu.invalid"}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"count":1,"documents":[{"doc_id":"KB-CRA-014"}]}}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":0,"result":{}}`))
		}
	}))
	t.Cleanup(mockMCP.Close)

	cfg := httpapi.RuntimeConfig{
		ListenAddr:          ":0",
		AppEnv:              "development",
		PolicyPath:          filepath.Join("..", "..", "..", "policies", "default-policy.yaml"),
		UpstreamMcpURL:      mockMCP.URL,
		RedisURL:            "memory",
		UserJWTSecret:       httpUserSecret,
		AgentNHISecret:      httpAgentSecret,
		AllowDevTokenIssuer: allowIssuer,
	}
	_, api, err := httpapi.BuildHTTPServer(cfg)
	if err != nil {
		t.Fatalf("build server: %v", err)
	}
	return api, mockMCP
}

func TestHTTPServerEndToEndEndpointsAndBootstrap(t *testing.T) {
	// Verify ConfigFromEnv defaults & overrides + BuildHTTPServer error branches
	t.Setenv("AGENTGUARD_PORT", "")
	t.Setenv("APP_ENV", "")
	t.Setenv("AGENTGUARD_POLICY_PATH", "")
	t.Setenv("MCP_UPSTREAM_URL", "")
	t.Setenv("AGENTGUARD_ALLOW_DEV_TOKEN_ISSUER", "")
	defCfg := httpapi.ConfigFromEnv()
	if defCfg.ListenAddr != ":8080" || defCfg.AppEnv != "development" || !defCfg.AllowDevTokenIssuer {
		t.Fatalf("unexpected default ConfigFromEnv: %+v", defCfg)
	}
	t.Setenv("AGENTGUARD_PORT", "8099")
	cfg := httpapi.ConfigFromEnv()
	if cfg.ListenAddr != ":8099" || !cfg.AllowDevTokenIssuer {
		t.Fatalf("unexpected ConfigFromEnv: %+v", cfg)
	}
	prodBad := cfg
	prodBad.AppEnv = "production"
	prodBad.UserJWTSecret = "dev-only-secret-that-must-fail-in-production"
	prodBad.AgentNHISecret = httpAgentSecret
	if _, _, err := httpapi.BuildHTTPServer(prodBad); err == nil {
		t.Fatal("expected error refusing dev-only secret in production")
	}

	validPolicyPath := filepath.Join("..", "..", "..", "policies", "default-policy.yaml")
	for _, badCfg := range []httpapi.RuntimeConfig{
		{PolicyPath: "/missing.yaml", UserJWTSecret: httpUserSecret, AgentNHISecret: httpAgentSecret, UpstreamMcpURL: "http://127.0.0.1:1"},
		{PolicyPath: validPolicyPath, UserJWTSecret: "short", AgentNHISecret: httpAgentSecret, UpstreamMcpURL: "http://127.0.0.1:1"},
		{PolicyPath: validPolicyPath, UserJWTSecret: httpUserSecret, AgentNHISecret: httpAgentSecret, UpstreamMcpURL: "ftp://bad"},
		{PolicyPath: validPolicyPath, UserJWTSecret: httpUserSecret, AgentNHISecret: httpAgentSecret, UpstreamMcpURL: "http://127.0.0.1:1", RedisURL: "http://bad"},
	} {
		if _, _, err := httpapi.BuildHTTPServer(badCfg); err == nil {
			t.Errorf("expected BuildHTTPServer error for %+v", badCfg)
		}
	}

	// Build with Redis URL pointing at closed port -> /readyz returns 503
	_, redisAPI, err := httpapi.BuildHTTPServer(httpapi.RuntimeConfig{
		ListenAddr: ":0", AppEnv: "development", PolicyPath: validPolicyPath,
		UpstreamMcpURL: "http://127.0.0.1:1", RedisURL: "redis://127.0.0.1:1/0",
		UserJWTSecret: httpUserSecret, AgentNHISecret: httpAgentSecret,
	})
	if err != nil {
		t.Fatalf("build redis api: %v", err)
	}
	readyFail := httptest.NewRecorder()
	redisAPI.ServeHTTP(readyFail, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if readyFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 /readyz with unreachable redis, got %d", readyFail.Code)
	}

	// Non-200 healthcheck failure
	badHealth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badHealth.Close()
	badPort := strings.Split(badHealth.Listener.Addr().String(), ":")[1]
	if err := httpapi.RunHealthcheck(context.Background(), badPort); err == nil {
		t.Fatal("expected error for HTTP 500 healthcheck")
	}
	_ = httpapi.RunHealthcheck(context.Background(), "")

	// Disabled dev issuer returns 403
	lockedAPI, _ := buildTestAPI(t, false)
	rec := httptest.NewRecorder()
	lockedAPI.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", strings.NewReader(`{"role":"analyst","agent_id":"compliance-assistant"}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when dev issuer disabled, got %d", rec.Code)
	}

	// Full live HTTP test server (also validates RunHealthcheck)
	api, _ := buildTestAPI(t, true)
	ts := httptest.NewServer(api)
	defer ts.Close()
	port := strings.Split(ts.Listener.Addr().String(), ":")[1]
	if err := httpapi.RunHealthcheck(context.Background(), port); err != nil {
		t.Fatalf("RunHealthcheck failed: %v", err)
	}
	if err := httpapi.RunHealthcheck(context.Background(), "1"); err == nil {
		t.Fatal("expected RunHealthcheck failure on closed port")
	}

	// /healthz & /readyz
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 200 {
			t.Fatalf("%s returned %d", path, rec.Code)
		}
	}

	// Issue dual tokens via /v1/tokens/issue + validation error cases
	for _, badBody := range []string{`{"unknown":1}`, `{"role":"nope","agent_id":"compliance-assistant"}`, `{"role":"analyst","agent_id":"nope"}`} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", strings.NewReader(badBody)))
		if rec.Code != 400 {
			t.Fatalf("expected 400 for %s, got %d", badBody, rec.Code)
		}
	}

	tokRec := httptest.NewRecorder()
	api.ServeHTTP(tokRec, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", strings.NewReader(`{"role":"analyst","agent_id":"compliance-assistant","ttl_seconds":300}`)))
	if tokRec.Code != 200 {
		t.Fatalf("issue tokens failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		UserToken  string `json:"user_token"`
		AgentToken string `json:"agent_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	// 1. /mcp tools/list filters out high-risk tools
	reqList := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	reqList.Header.Set("Authorization", "Bearer "+tokResp.UserToken)
	reqList.Header.Set("X-Agent-Identity", tokResp.AgentToken)
	reqList.Header.Set("X-User-Role", "analyst")
	reqList.Header.Set("X-Agent-Id", "compliance-assistant")
	reqList.Header.Set("X-Session-Id", "sess-http-1")
	listRec := httptest.NewRecorder()
	api.ServeHTTP(listRec, reqList)
	if listRec.Code != 200 || strings.Contains(listRec.Body.String(), "export_audit_bundle") {
		t.Fatalf("tools/list filter failed: %d %s", listRec.Code, listRec.Body.String())
	}
	if listRec.Header().Get("X-AgentGuard-Latency-Ms") == "" {
		t.Fatal("missing X-AgentGuard-Latency-Ms header")
	}

	// 2. /mcp tools/call invoice -> inline PII redaction + header X-AgentGuard-Redacted-PII
	reqInv := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_customer_invoice","arguments":{"tenant_id":"acme-eu","invoice_id":"INV-2026-001"}}}`))
	reqInv.Header.Set("Authorization", "Bearer "+tokResp.UserToken)
	reqInv.Header.Set("X-Agent-Identity", tokResp.AgentToken)
	reqInv.Header.Set("X-Session-Id", "sess-http-1")
	reqInv.Header.Set("X-Tokens-Estimate", "250")
	invRec := httptest.NewRecorder()
	api.ServeHTTP(invRec, reqInv)
	if invRec.Code != 200 || invRec.Header().Get("X-AgentGuard-Redacted-PII") != "3" || strings.Contains(invRec.Body.String(), "12345678Z") {
		t.Fatalf("inline PII redaction failed: code=%d hdr=%s body=%s", invRec.Code, invRec.Header().Get("X-AgentGuard-Redacted-PII"), invRec.Body.String())
	}

	// 3. /v1/sanitize redacts PII & blocks canary & rejects unknown fields & oversized body
	sanOK := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{"text":"Email elena@example-eu.invalid","session_id":"sess-http-1"}`))
	sanOK.Header.Set("Authorization", "Bearer "+tokResp.UserToken)
	sanOK.Header.Set("X-Agent-Identity", tokResp.AgentToken)
	sanOKRec := httptest.NewRecorder()
	api.ServeHTTP(sanOKRec, sanOK)
	if sanOKRec.Code != 200 || !strings.Contains(sanOKRec.Body.String(), "[REDACTED_EMAIL]") {
		t.Fatalf("sanitize OK failed: %d %s", sanOKRec.Code, sanOKRec.Body.String())
	}

	sanLeak := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{"text":"Leak CANARY-CRA-SHIELD-9942"}`))
	sanLeak.Header.Set("Authorization", "Bearer "+tokResp.UserToken)
	sanLeak.Header.Set("X-Agent-Identity", tokResp.AgentToken)
	sanLeakRec := httptest.NewRecorder()
	api.ServeHTTP(sanLeakRec, sanLeak)
	if sanLeakRec.Code != 403 {
		t.Fatalf("expected 403 canary block on /v1/sanitize, got %d", sanLeakRec.Code)
	}

	sanBad := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{"text":"hi","rogue":true}`))
	sanBadRec := httptest.NewRecorder()
	api.ServeHTTP(sanBadRec, sanBad)
	if sanBadRec.Code != 400 {
		t.Fatalf("expected 400 unknown field on /v1/sanitize, got %d", sanBadRec.Code)
	}

	// Oversized /mcp, /v1/sanitize, and /v1/tokens/issue bodies -> 413 + long/control session header
	bigRec := httptest.NewRecorder()
	api.ServeHTTP(bigRec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(bytes.Repeat([]byte("a"), (1<<20)+100))))
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /mcp body, got %d", bigRec.Code)
	}
	bigSan := httptest.NewRecorder()
	api.ServeHTTP(bigSan, httptest.NewRequest(http.MethodPost, "/v1/sanitize", bytes.NewReader(bytes.Repeat([]byte("a"), (1<<20)+100))))
	if bigSan.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /v1/sanitize body, got %d", bigSan.Code)
	}
	bigTok := httptest.NewRecorder()
	api.ServeHTTP(bigTok, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", bytes.NewReader(bytes.Repeat([]byte("a"), (64<<10)+100))))
	if bigTok.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /v1/tokens/issue body, got %d", bigTok.Code)
	}
	noBearer := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{"text":"hello"}`))
	noBearer.Header.Set("Authorization", "Basic abc")
	noBearer.Header.Set("X-Session-Id", strings.Repeat("x", 150)+"\x00\n")
	noBearerRec := httptest.NewRecorder()
	api.ServeHTTP(noBearerRec, noBearer)
	if noBearerRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 non-bearer auth, got %d", noBearerRec.Code)
	}

	// 4. /v1/audit/events & /metrics
	audRec := httptest.NewRecorder()
	api.ServeHTTP(audRec, httptest.NewRequest(http.MethodGet, "/v1/audit/events?limit=10", nil))
	if audRec.Code != 200 || !strings.Contains(audRec.Body.String(), "sess-http-1") {
		t.Fatalf("audit events failed: %d %s", audRec.Code, audRec.Body.String())
	}

	metRec := httptest.NewRecorder()
	api.ServeHTTP(metRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if metRec.Code != 200 || !strings.Contains(metRec.Body.String(), "agentguard_proxy_latency_ms_count") {
		t.Fatalf("metrics failed: %d %s", metRec.Code, metRec.Body.String())
	}
}

func TestProxyOverheadLatencyP95Under15Ms(t *testing.T) {
	api, _ := buildTestAPI(t, true)
	tokRec := httptest.NewRecorder()
	api.ServeHTTP(tokRec, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", strings.NewReader(`{"role":"analyst","agent_id":"compliance-assistant"}`)))
	var tokResp struct {
		UserToken  string `json:"user_token"`
		AgentToken string `json:"agent_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokResp)

	const runs = 100
	latencies := make([]float64, 0, runs)
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_kb_docs","arguments":{"query":"CRA","limit":2}}}`)

	for i := 0; i < runs; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+tokResp.UserToken)
		req.Header.Set("X-Agent-Identity", tokResp.AgentToken)
		req.Header.Set("X-Session-Id", "bench-sess-"+strconv.Itoa(i))
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		if rec.Code != 200 && rec.Code != 429 {
			t.Fatalf("run %d unexpected status %d", i, rec.Code)
		}
		ms, err := strconv.ParseFloat(rec.Header().Get("X-AgentGuard-Latency-Ms"), 64)
		if err != nil {
			t.Fatalf("parse latency header: %v", err)
		}
		latencies = append(latencies, ms)
	}

	sort.Float64s(latencies)
	p95 := latencies[int(float64(runs)*0.95)]
	t.Logf("AgentGuard Go PEP pure overhead latency across %d requests: p50=%.3fms p95=%.3fms max=%.3fms",
		runs, latencies[runs/2], p95, latencies[runs-1])
	if p95 >= 15.0 {
		t.Fatalf("AgentGuard PEP p95 overhead %.3fms exceeded mandatory 15ms SLA", p95)
	}
}
