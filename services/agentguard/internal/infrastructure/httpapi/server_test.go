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

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, context.DeadlineExceeded }
func (failingReader) Close() error             { return nil }

func buildTestAPI(t *testing.T, allowIssuer bool, rpmOverride string) (*httpapi.Server, *httptest.Server) {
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
		RateLimitRPM:        rpmOverride,
	}
	_, api, err := httpapi.BuildHTTPServer(cfg)
	if err != nil {
		t.Fatalf("build server: %v", err)
	}
	return api, mockMCP
}

func issueTokensHelper(t *testing.T, api *httpapi.Server, role, agentID string) (string, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	body := `{"role":"` + role + `","agent_id":"` + agentID + `","ttl_seconds":300}`
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("issue tokens (%s/%s) failed: %d %s", role, agentID, rec.Code, rec.Body.String())
	}
	var out struct {
		UserToken  string `json:"user_token"`
		AgentToken string `json:"agent_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.UserToken, out.AgentToken
}

func TestHTTPServerEndToEndAuthAndProductionGuards(t *testing.T) {
	// Verify ConfigFromEnv defaults & production guards (C-2)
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

	validPolicyPath := filepath.Join("..", "..", "..", "policies", "default-policy.yaml")
	for _, prodBad := range []httpapi.RuntimeConfig{
		// C-2: Refuses production with dev token issuer enabled!
		{AppEnv: "production", AllowDevTokenIssuer: true, PolicyPath: validPolicyPath, UserJWTSecret: httpUserSecret, AgentNHISecret: httpAgentSecret, UpstreamMcpURL: "http://127.0.0.1:1"},
		// C-2: Refuses production with placeholder/dev-only secrets (case-insensitive)
		{AppEnv: "production", AllowDevTokenIssuer: false, PolicyPath: validPolicyPath, UserJWTSecret: "DEV-ONLY-secret-minimum-32-characters-long", AgentNHISecret: httpAgentSecret, UpstreamMcpURL: "http://127.0.0.1:1"},
		{AppEnv: "production", AllowDevTokenIssuer: false, PolicyPath: validPolicyPath, UserJWTSecret: httpUserSecret, AgentNHISecret: "replace-with-strong-random-64-char-nhi-signing-secret", UpstreamMcpURL: "http://127.0.0.1:1"},
	} {
		if _, _, err := httpapi.BuildHTTPServer(prodBad); err == nil {
			t.Errorf("expected production guard error for %+v", prodBad)
		}
	}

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

	// Build with unreachable Redis -> /readyz returns 503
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

	// Disabled dev issuer returns 403
	lockedAPI, _ := buildTestAPI(t, false, "")
	rec := httptest.NewRecorder()
	lockedAPI.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", strings.NewReader(`{"role":"analyst","agent_id":"compliance-assistant"}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when dev issuer disabled, got %d", rec.Code)
	}

	// Live HTTP test server for RunHealthcheck
	api, _ := buildTestAPI(t, true, "")
	ts := httptest.NewServer(api)
	defer ts.Close()
	port := strings.Split(ts.Listener.Addr().String(), ":")[1]
	if err := httpapi.RunHealthcheck(context.Background(), port); err != nil {
		t.Fatalf("RunHealthcheck failed: %v", err)
	}
	if err := httpapi.RunHealthcheck(context.Background(), "1"); err == nil {
		t.Fatal("expected RunHealthcheck failure on closed port")
	}
	badHealth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badHealth.Close()
	if err := httpapi.RunHealthcheck(context.Background(), strings.Split(badHealth.Listener.Addr().String(), ":")[1]); err == nil {
		t.Fatal("expected error for HTTP 500 healthcheck")
	}

	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 200 {
			t.Fatalf("%s returned %d", path, rec.Code)
		}
	}

	// Bad /v1/tokens/issue payloads (unknown field, trailing JSON, bad role/agent)
	for _, badBody := range []string{
		`{"unknown":1}`,
		`{"role":"analyst","agent_id":"compliance-assistant"}{"extra":1}`,
		`{"role":"nope","agent_id":"compliance-assistant"}`,
		`{"role":"analyst","agent_id":"nope"}`,
	} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", strings.NewReader(badBody)))
		if rec.Code != 400 {
			t.Fatalf("expected 400 for %s, got %d", badBody, rec.Code)
		}
	}

	analystUserTok, assistantAgentTok := issueTokensHelper(t, api, "analyst", "compliance-assistant")
	auditorUserTok, auditAgentTok := issueTokensHelper(t, api, "auditor", "audit-automation-agent")

	// 1. /mcp tools/list filters out high-risk tools
	reqList := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	reqList.Header.Set("Authorization", "Bearer "+analystUserTok)
	reqList.Header.Set("X-Agent-Identity", assistantAgentTok)
	reqList.Header.Set("X-User-Role", "analyst")
	reqList.Header.Set("X-Agent-Id", "compliance-assistant")
	reqList.Header.Set("X-Session-Id", "sess-http-1")
	listRec := httptest.NewRecorder()
	api.ServeHTTP(listRec, reqList)
	if listRec.Code != 200 || strings.Contains(listRec.Body.String(), "export_audit_bundle") {
		t.Fatalf("tools/list filter failed: %d %s", listRec.Code, listRec.Body.String())
	}

	// Invalid X-Tokens-Estimate header rejected 400
	badEstReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	badEstReq.Header.Set("X-Tokens-Estimate", "-50")
	badEstRec := httptest.NewRecorder()
	api.ServeHTTP(badEstRec, badEstReq)
	if badEstRec.Code != 400 {
		t.Fatalf("expected 400 negative X-Tokens-Estimate, got %d", badEstRec.Code)
	}

	// 2. /mcp tools/call invoice -> inline PII redaction + X-AgentGuard-Redacted-PII header
	reqInv := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query_customer_invoice","arguments":{"tenant_id":"acme-eu","invoice_id":"INV-2026-001"}}}`))
	reqInv.Header.Set("Authorization", "Bearer "+analystUserTok)
	reqInv.Header.Set("X-Agent-Identity", assistantAgentTok)
	reqInv.Header.Set("X-Session-Id", "sess-http-1")
	reqInv.Header.Set("X-Tokens-Estimate", "250")
	invRec := httptest.NewRecorder()
	api.ServeHTTP(invRec, reqInv)
	if invRec.Code != 200 || invRec.Header().Get("X-AgentGuard-Redacted-PII") != "3" || strings.Contains(invRec.Body.String(), "12345678Z") {
		t.Fatalf("inline PII redaction failed: code=%d hdr=%s body=%s", invRec.Code, invRec.Header().Get("X-AgentGuard-Redacted-PII"), invRec.Body.String())
	}

	// 3. /v1/sanitize: empty text returns explicit "sanitized_text":"" (M-5), PII redacts, canary blocks 403
	sanEmpty := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{"text":"","session_id":"sess-http-1"}`))
	sanEmpty.Header.Set("Authorization", "Bearer "+analystUserTok)
	sanEmpty.Header.Set("X-Agent-Identity", assistantAgentTok)
	sanEmptyRec := httptest.NewRecorder()
	api.ServeHTTP(sanEmptyRec, sanEmpty)
	if sanEmptyRec.Code != 200 || !strings.Contains(sanEmptyRec.Body.String(), `"sanitized_text":""`) {
		t.Fatalf("expected explicit empty sanitized_text, got %d %s", sanEmptyRec.Code, sanEmptyRec.Body.String())
	}

	sanLeak := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{"text":"Leak CANARY-CRA-SHIELD-9942"}`))
	sanLeak.Header.Set("Authorization", "Bearer "+analystUserTok)
	sanLeak.Header.Set("X-Agent-Identity", assistantAgentTok)
	sanLeakRec := httptest.NewRecorder()
	api.ServeHTTP(sanLeakRec, sanLeak)
	if sanLeakRec.Code != 403 {
		t.Fatalf("expected 403 canary block on /v1/sanitize, got %d", sanLeakRec.Code)
	}

	// Unknown field & trailing JSON rejected 400
	sanBadRec := httptest.NewRecorder()
	api.ServeHTTP(sanBadRec, httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{"text":"hi","rogue":true}`)))
	if sanBadRec.Code != 400 {
		t.Fatalf("expected 400 unknown field on /v1/sanitize, got %d", sanBadRec.Code)
	}

	// Oversized bodies -> 413; body I/O read failure -> 400 (MINOR-7)
	bigRec := httptest.NewRecorder()
	api.ServeHTTP(bigRec, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(bytes.Repeat([]byte("a"), (1<<20)+100))))
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /mcp body, got %d", bigRec.Code)
	}
	ioErrReq := httptest.NewRequest(http.MethodPost, "/mcp", failingReader{})
	ioErrRec := httptest.NewRecorder()
	api.ServeHTTP(ioErrRec, ioErrReq)
	if ioErrRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on body I/O error, got %d", ioErrRec.Code)
	}
	bigSan := httptest.NewRecorder()
	api.ServeHTTP(bigSan, httptest.NewRequest(http.MethodPost, "/v1/sanitize", bytes.NewReader(bytes.Repeat([]byte("a"), (1<<20)+100))))
	if bigSan.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /v1/sanitize, got %d", bigSan.Code)
	}
	bigTok := httptest.NewRecorder()
	api.ServeHTTP(bigTok, httptest.NewRequest(http.MethodPost, "/v1/tokens/issue", bytes.NewReader(bytes.Repeat([]byte("a"), (64<<10)+100))))
	if bigTok.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized /v1/tokens/issue, got %d", bigTok.Code)
	}
	noBearer := httptest.NewRequest(http.MethodPost, "/v1/sanitize", strings.NewReader(`{"text":"hello"}`))
	noBearer.Header.Set("Authorization", "Basic abc")
	noBearer.Header.Set("X-Session-Id", strings.Repeat("x", 150)+"\x00\n")
	noBearerRec := httptest.NewRecorder()
	api.ServeHTTP(noBearerRec, noBearer)
	if noBearerRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 non-bearer auth, got %d", noBearerRec.Code)
	}

	// 4. M-1 Regression: GET /v1/audit/events requires dual identity with 'audit:export' scope!
	// Unauthenticated -> 401
	audUnauth := httptest.NewRecorder()
	api.ServeHTTP(audUnauth, httptest.NewRequest(http.MethodGet, "/v1/audit/events", nil))
	if audUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated /v1/audit/events, got %d", audUnauth.Code)
	}
	// Bad tokens -> 401
	audBadUser := httptest.NewRequest(http.MethodGet, "/v1/audit/events", nil)
	audBadUser.Header.Set("Authorization", "Bearer bad")
	audBadUser.Header.Set("X-Agent-Identity", auditAgentTok)
	audBadUserRec := httptest.NewRecorder()
	api.ServeHTTP(audBadUserRec, audBadUser)
	if audBadUserRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 bad user token on /v1/audit/events, got %d", audBadUserRec.Code)
	}
	audBadAgent := httptest.NewRequest(http.MethodGet, "/v1/audit/events", nil)
	audBadAgent.Header.Set("Authorization", "Bearer "+auditorUserTok)
	audBadAgent.Header.Set("X-Agent-Identity", "bad")
	audBadAgentRec := httptest.NewRecorder()
	api.ServeHTTP(audBadAgentRec, audBadAgent)
	if audBadAgentRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 bad agent token on /v1/audit/events, got %d", audBadAgentRec.Code)
	}
	// Analyst lacks 'audit:export' -> 403
	audAnalyst := httptest.NewRequest(http.MethodGet, "/v1/audit/events", nil)
	audAnalyst.Header.Set("Authorization", "Bearer "+analystUserTok)
	audAnalyst.Header.Set("X-Agent-Identity", assistantAgentTok)
	audAnalystRec := httptest.NewRecorder()
	api.ServeHTTP(audAnalystRec, audAnalyst)
	if audAnalystRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 analyst on /v1/audit/events, got %d", audAnalystRec.Code)
	}
	// Role mismatch header -> 403
	audSpoof := httptest.NewRequest(http.MethodGet, "/v1/audit/events", nil)
	audSpoof.Header.Set("Authorization", "Bearer "+auditorUserTok)
	audSpoof.Header.Set("X-Agent-Identity", auditAgentTok)
	audSpoof.Header.Set("X-User-Role", "admin")
	audSpoofRec := httptest.NewRecorder()
	api.ServeHTTP(audSpoofRec, audSpoof)
	if audSpoofRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 spoofed role header on /v1/audit/events, got %d", audSpoofRec.Code)
	}
	// Auditor holds 'audit:export' -> 200
	audOK := httptest.NewRequest(http.MethodGet, "/v1/audit/events?limit=10", nil)
	audOK.Header.Set("Authorization", "Bearer "+auditorUserTok)
	audOK.Header.Set("X-Agent-Identity", auditAgentTok)
	audOKRec := httptest.NewRecorder()
	api.ServeHTTP(audOKRec, audOK)
	if audOKRec.Code != 200 || !strings.Contains(audOKRec.Body.String(), "sess-http-1") {
		t.Fatalf("expected 200 auditor /v1/audit/events, got %d %s", audOKRec.Code, audOKRec.Body.String())
	}

	// /metrics
	metRec := httptest.NewRecorder()
	api.ServeHTTP(metRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if metRec.Code != 200 || !strings.Contains(metRec.Body.String(), "agentguard_proxy_latency_ms_count") {
		t.Fatalf("metrics failed: %d %s", metRec.Code, metRec.Body.String())
	}
}

// Measures 100% HTTP 200 end-to-end PEP calls (including full PII redaction!) — zero 429 shortcuts!
func TestProxyOverheadLatencyP95Under15Ms(t *testing.T) {
	api, _ := buildTestAPI(t, true, "500")
	userTok, agentTok := issueTokensHelper(t, api, "analyst", "compliance-assistant")

	const runs = 100
	latencies := make([]float64, 0, runs)
	payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query_customer_invoice","arguments":{"tenant_id":"acme-eu","invoice_id":"INV-2026-001"}}}`)

	for i := 0; i < runs; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+userTok)
		req.Header.Set("X-Agent-Identity", agentTok)
		req.Header.Set("X-Session-Id", "bench-sess-"+strconv.Itoa(i))
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("run %d expected HTTP 200 (full proxy + PII redaction), got %d: %s", i, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-AgentGuard-Redacted-PII") != "3" {
			t.Fatalf("run %d expected 3 PII redactions, got %s", i, rec.Header().Get("X-AgentGuard-Redacted-PII"))
		}
		ms, err := strconv.ParseFloat(rec.Header().Get("X-AgentGuard-Latency-Ms"), 64)
		if err != nil {
			t.Fatalf("parse latency header: %v", err)
		}
		latencies = append(latencies, ms)
	}

	sort.Float64s(latencies)
	p95 := latencies[int(float64(runs)*0.95)]
	t.Logf("AgentGuard Go PEP pure overhead (100%% HTTP 200 + 3x inline EU PII redaction, n=%d): p50=%.3fms p95=%.3fms max=%.3fms",
		runs, latencies[runs/2], p95, latencies[runs-1])
	if p95 >= 15.0 {
		t.Fatalf("AgentGuard PEP p95 overhead %.3fms exceeded mandatory 15ms SLA", p95)
	}
}
