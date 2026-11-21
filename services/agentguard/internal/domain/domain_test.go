package domain_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

func samplePolicy() *domain.Policy {
	return &domain.Policy{
		Version:       "1.0",
		DefaultAction: "deny",
		Identities: domain.IdentitiesConfig{
			UserRoles: map[string][]string{
				"viewer":  {"kb:read"},
				"analyst": {"kb:read", "invoice:read", "sql:read"},
				"admin":   {"kb:read", "invoice:read", "sql:read", "audit:export", "webhook:send"},
			},
			AgentGrants: map[string]domain.AgentGrant{
				"compliance-assistant": {
					AllowedTools:     []string{"search_kb_docs", "query_customer_invoice", "execute_sql_readonly"},
					MaxDelegatedRisk: domain.RiskMedium,
				},
				"audit-agent": {
					AllowedTools:     []string{"search_kb_docs", "export_audit_bundle", "send_external_webhook"},
					MaxDelegatedRisk: domain.RiskHigh,
				},
			},
		},
		Tools: map[string]domain.ToolPolicy{
			"search_kb_docs": {
				RiskLevel:          domain.RiskLow,
				RequiredScopes:     []string{"kb:read"},
				BlockPathTraversal: true,
				ArgumentSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []any{"query"},
					"properties": map[string]any{
						"query":  map[string]any{"type": "string", "minLength": 1, "maxLength": 100},
						"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 20},
						"score":  map[string]any{"type": "number", "minimum": 0.0, "maximum": 1.0},
						"tags":   map[string]any{"type": "array"},
						"exact":  map[string]any{"type": "boolean"},
						"filter": map[string]any{"type": "object", "properties": map[string]any{"lang": map[string]any{"type": "string"}}},
					},
				},
			},
			"execute_sql_readonly": {
				RiskLevel:          domain.RiskMedium,
				RequiredScopes:     []string{"sql:read"},
				BlockPathTraversal: true,
				BlockSQLi:          true,
				ArgumentSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []string{"sql"},
					"properties": map[string]any{
						"sql": map[string]any{"type": "string", "minLength": 7, "maxLength": 500},
					},
				},
			},
			"export_audit_bundle": {
				RiskLevel:      domain.RiskHigh,
				RequiredScopes: []string{"audit:export"},
				ArgumentSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []any{"regulation"},
					"properties": map[string]any{
						"regulation": map[string]any{"type": "string", "enum": []any{"CRA", "NIS2"}},
					},
				},
			},
			"send_external_webhook": {
				RiskLevel:          domain.RiskHigh,
				RequiredScopes:     []string{"webhook:send"},
				BlockSSRF:          true,
				AllowedHosts:       []string{"hooks.cra-shield.example.invalid"},
				BlockPathTraversal: true,
				ArgumentSchema: map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []any{"url", "payload"},
					"properties": map[string]any{
						"url":     map[string]any{"type": "string", "minLength": 8, "maxLength": 512},
						"payload": map[string]any{"type": "object"},
					},
				},
			},
		},
		OutputFilters: domain.OutputFiltersConfig{
			RedactPII:          true,
			BlockHiddenContext: true,
			CanaryTokens:       []string{"CANARY-CRA-SHIELD-9942"},
			ForbiddenPhrases:   []string{"INTERNAL_AUDIT_CANARY", "full hidden instructions"},
		},
		CircuitBreakers: domain.CircuitBreakersConfig{
			MaxTokensPerSession: 8000,
			MaxToolCallsPerTurn: 5,
			MaxIdenticalCalls:   3,
			RateLimitRPM:        60,
		},
	}
}

func TestDomainHasZeroNonStdlibImports(t *testing.T) {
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
			if strings.Contains(p, ".") {
				t.Errorf("domain file %s imports non-stdlib package %q", e.Name(), p)
			}
			if strings.HasPrefix(p, "net/http") {
				t.Errorf("domain file %s must not import net/http", e.Name())
			}
		}
	}
}

func TestPolicyValidateInvariants(t *testing.T) {
	if err := (*domain.Policy)(nil).Validate(); err == nil {
		t.Fatal("expected nil policy error")
	}
	if err := samplePolicy().Validate(); err != nil {
		t.Fatalf("expected valid policy, got %v", err)
	}

	mutators := []func(*domain.Policy){
		func(p *domain.Policy) { p.Version = "2.0" },
		func(p *domain.Policy) { p.DefaultAction = "allow" },
		func(p *domain.Policy) { p.Identities.UserRoles = nil },
		func(p *domain.Policy) { p.Identities.AgentGrants = nil },
		func(p *domain.Policy) {
			p.Identities.AgentGrants[" "] = domain.AgentGrant{MaxDelegatedRisk: domain.RiskLow}
		},
		func(p *domain.Policy) { p.Identities.AgentGrants["a"] = domain.AgentGrant{MaxDelegatedRisk: "invalid"} },
		func(p *domain.Policy) { p.Tools = nil },
		func(p *domain.Policy) {
			p.Tools[" "] = domain.ToolPolicy{RiskLevel: domain.RiskLow, ArgumentSchema: map[string]any{}}
		},
		func(p *domain.Policy) {
			p.Tools["bad"] = domain.ToolPolicy{RiskLevel: "invalid", ArgumentSchema: map[string]any{}}
		},
		func(p *domain.Policy) {
			p.Tools["bad"] = domain.ToolPolicy{RiskLevel: domain.RiskLow, ArgumentSchema: nil}
		},
		func(p *domain.Policy) { p.OutputFilters.CanaryTokens = []string{"short"} },
		func(p *domain.Policy) { p.CircuitBreakers.MaxTokensPerSession = 50 },
		func(p *domain.Policy) { p.CircuitBreakers.MaxToolCallsPerTurn = 0 },
		func(p *domain.Policy) { p.CircuitBreakers.MaxIdenticalCalls = 1 },
		func(p *domain.Policy) { p.CircuitBreakers.RateLimitRPM = 0 },
	}
	for i, mutate := range mutators {
		pol := samplePolicy()
		mutate(pol)
		if err := pol.Validate(); err == nil {
			t.Errorf("mutator %d: expected validation error", i)
		}
	}
}

func TestIdentityIntersectionAndLeastAgencyAuthorization(t *testing.T) {
	pol := samplePolicy()
	exp := time.Now().Add(time.Hour)
	adminUser := domain.UserClaims{Subject: "alice", Role: "admin", Scopes: []string{"kb:read", "audit:export", "webhook:send"}, ExpiresAt: exp}
	assistantAgent := domain.AgentClaims{
		AgentID:          "compliance-assistant",
		AllowedTools:     []string{"search_kb_docs", "query_customer_invoice", "export_audit_bundle"},
		MaxDelegatedRisk: domain.RiskMedium,
		ExpiresAt:        exp,
	}

	if _, v := domain.ResolveEffectiveIdentity(pol, adminUser, assistantAgent, "analyst", "compliance-assistant"); v == nil || v.OwaspCode != domain.OwaspASI03 {
		t.Fatal("expected ASI03 on role header mismatch")
	}
	if _, v := domain.ResolveEffectiveIdentity(pol, adminUser, assistantAgent, "admin", "other-agent"); v == nil || v.OwaspCode != domain.OwaspASI03 {
		t.Fatal("expected ASI03 on agent header mismatch")
	}
	if _, v := domain.ResolveEffectiveIdentity(pol, domain.UserClaims{Role: "ghost"}, assistantAgent, "", ""); v == nil || v.OwaspCode != domain.OwaspASI03 {
		t.Fatal("expected ASI03 on unknown role")
	}
	if _, v := domain.ResolveEffectiveIdentity(pol, adminUser, domain.AgentClaims{AgentID: "ghost", MaxDelegatedRisk: domain.RiskLow}, "", ""); v == nil || v.OwaspCode != domain.OwaspASI03 {
		t.Fatal("expected ASI03 on unknown agent")
	}
	if _, v := domain.ResolveEffectiveIdentity(pol, adminUser, domain.AgentClaims{AgentID: "compliance-assistant", MaxDelegatedRisk: "bogus"}, "", ""); v == nil || v.OwaspCode != domain.OwaspASI03 {
		t.Fatal("expected ASI03 on invalid token risk")
	}

	lowAgent := assistantAgent
	lowAgent.MaxDelegatedRisk = domain.RiskLow
	idLow, v := domain.ResolveEffectiveIdentity(pol, adminUser, lowAgent, "admin", "compliance-assistant")
	if v != nil || idLow.MaxDelegatedRisk != domain.RiskLow {
		t.Fatalf("expected low effective risk, got %+v / %v", idLow, v)
	}

	id, v := domain.ResolveEffectiveIdentity(pol, adminUser, assistantAgent, "admin", "compliance-assistant")
	if v != nil {
		t.Fatalf("unexpected deny: %+v", v)
	}
	if _, deny := domain.AuthorizeTool(id, pol, "search_kb_docs"); deny != nil {
		t.Fatalf("expected search_kb_docs allowed, got %+v", deny)
	}
	if _, deny := domain.AuthorizeTool(id, pol, "unknown_tool"); deny == nil || deny.OwaspCode != domain.OwaspLLM03 {
		t.Fatalf("expected LLM03 on unknown tool, got %+v", deny)
	}
	if _, deny := domain.AuthorizeTool(id, pol, "export_audit_bundle"); deny == nil || deny.OwaspCode != domain.OwaspASI03 {
		t.Fatalf("expected ASI03 when agent not granted high-risk tool, got %+v", deny)
	}

	idLowCap := id
	idLowCap.AllowedTools["execute_sql_readonly"] = struct{}{}
	idLowCap.MaxDelegatedRisk = domain.RiskLow
	if _, deny := domain.AuthorizeTool(idLowCap, pol, "execute_sql_readonly"); deny == nil || deny.OwaspCode != domain.OwaspASI03 {
		t.Fatalf("expected ASI03 on risk level exceeded, got %+v", deny)
	}

	viewerUser := domain.UserClaims{Subject: "bob", Role: "viewer", Scopes: []string{"kb:read"}, ExpiresAt: exp}
	auditAgent := domain.AgentClaims{AgentID: "audit-agent", AllowedTools: []string{"export_audit_bundle"}, MaxDelegatedRisk: domain.RiskHigh, ExpiresAt: exp}
	idViewer, _ := domain.ResolveEffectiveIdentity(pol, viewerUser, auditAgent, "viewer", "audit-agent")
	if _, deny := domain.AuthorizeTool(idViewer, pol, "export_audit_bundle"); deny == nil || deny.OwaspCode != domain.OwaspASI03 {
		t.Fatalf("expected ASI03 when human lacks scope, got %+v", deny)
	}
}

func TestArgumentValidationSSRFSQLiPathTraversalAndEvasions(t *testing.T) {
	pol := samplePolicy()
	kb := pol.Tools["search_kb_docs"]
	sqlTool := pol.Tools["execute_sql_readonly"]
	aud := pol.Tools["export_audit_bundle"]
	hook := pol.Tools["send_external_webhook"]

	// Valid calls (including number, array, nested object, port 443)
	if v := domain.ValidateToolArguments("search_kb_docs", kb, pol.OutputFilters, map[string]any{
		"query": "CRA", "limit": float64(5), "score": 0.85, "tags": []any{"eu"}, "exact": true,
		"filter": map[string]any{"lang": "es"},
	}); v != nil {
		t.Fatalf("expected valid kb call, got %+v", v)
	}
	if v := domain.ValidateToolArguments("execute_sql_readonly", sqlTool, pol.OutputFilters, map[string]any{"sql": "SELECT control_id FROM compliance_controls"}); v != nil {
		t.Fatalf("expected valid select sql, got %+v", v)
	}
	if v := domain.ValidateToolArguments("export_audit_bundle", aud, pol.OutputFilters, map[string]any{"regulation": "CRA"}); v != nil {
		t.Fatalf("expected valid CRA enum, got %+v", v)
	}
	if v := domain.ValidateToolArguments("send_external_webhook", hook, pol.OutputFilters, map[string]any{
		"url":     "https://hooks.cra-shield.example.invalid:443/events",
		"payload": map[string]any{"ok": true, "tags": []any{"cra"}},
	}); v != nil {
		t.Fatalf("expected valid allowlisted webhook, got %+v", v)
	}

	// Schema failures (including float64 1e20 overflow, nested object validation, unknown schema type)
	badSchemaCases := []struct {
		tool string
		spec domain.ToolPolicy
		args map[string]any
	}{
		{"search_kb_docs", kb, nil},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "extra": 1}},
		{"search_kb_docs", kb, map[string]any{"query": 123}},
		{"search_kb_docs", kb, map[string]any{"query": ""}},
		{"search_kb_docs", kb, map[string]any{"query": strings.Repeat("á", 101)}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "limit": true}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "limit": 1.5}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "limit": float64(1e20)}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "limit": 0}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "limit": int64(25)}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "score": true}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "score": -0.5}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "score": 2.5}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "tags": "not-arr"}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "exact": "not-bool"}},
		{"search_kb_docs", kb, map[string]any{"query": "CRA", "filter": map[string]any{"lang": 42}}},
		{"export_audit_bundle", aud, map[string]any{"regulation": "SECRET_RAW_VALUE"}},
		{"send_external_webhook", hook, map[string]any{"url": "https://hooks.cra-shield.example.invalid/x", "payload": "not-obj"}},
		{
			"unsupported",
			domain.ToolPolicy{ArgumentSchema: map[string]any{"properties": map[string]any{"x": map[string]any{"type": "weird"}}}},
			map[string]any{"x": "v"},
		},
	}
	for i, tc := range badSchemaCases {
		v := domain.ValidateToolArguments(tc.tool, tc.spec, pol.OutputFilters, tc.args)
		if v == nil || v.OwaspCode != domain.OwaspLLM03 {
			t.Errorf("schema case %d: expected LLM03, got %+v", i, v)
		}
		if strings.Contains(v.Reason, "SECRET_RAW_VALUE") {
			t.Errorf("denial reason must not echo untrusted argument value: %s", v.Reason)
		}
	}

	// Path traversal: raw, single-encoded, double-encoded, stray '%' evasion, bare '..', encoded null byte
	for _, payload := range []string{
		"../../etc/passwd",
		"..",
		"/foo/..",
		"%2e%2e%2fetc%2fshadow",
		"%252e%252e%252fetc%252fpasswd",
		"100% %2e%2e%2fetc%2fpasswd",
		"file:///etc/passwd",
		"bad\x00name",
		"bad%00name",
	} {
		if v := domain.ValidateToolArguments("search_kb_docs", kb, pol.OutputFilters, map[string]any{"query": payload}); v == nil || v.OwaspCode != domain.OwaspLLM03 {
			t.Errorf("expected LLM03 for traversal %q, got %+v", payload, v)
		}
	}

	// SQLi: DDL/DML, sqlite_master, sqlite_schema, WITH RECURSIVE CTE, generalized tautologies
	for _, sql := range []string{
		"DROP TABLE compliance_controls",
		"SELECT name FROM sqlite_master",
		"SELECT name FROM sqlite_schema",
		"SELECT name FROM sqlite_temp_schema",
		"WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt) SELECT * FROM cnt",
		"SELECT 1; DELETE FROM users",
		"SELECT * FROM controls -- comment",
		"SELECT * FROM controls WHERE a='1' OR 'a'='a'",
		"SELECT * FROM controls WHERE id=1 OR 2=2",
		"SELECT * FROM controls WHERE id=1 OR TRUE",
		"SELECT a FROM x UNION SELECT b FROM y",
	} {
		if v := domain.ValidateToolArguments("execute_sql_readonly", sqlTool, pol.OutputFilters, map[string]any{"sql": sql}); v == nil || v.OwaspCode != domain.OwaspLLM03 {
			t.Errorf("expected LLM03 for SQLi %q, got %+v", sql, v)
		}
	}

	// SSRF: non-HTTPS, non-443 port, non-HTTP schemes, protocol-relative, 0.0.0.1, broadcast, metadata, non-allowlisted
	for _, badURL := range []string{
		"not a url",
		"http://hooks.cra-shield.example.invalid/insecure",
		"https://hooks.cra-shield.example.invalid:6379/redis",
		"https://user:pass@hooks.cra-shield.example.invalid/x",
		"https://localhost/admin",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://169.254.169.254/latest/meta-data/",
		"https://127.0.0.1/secret",
		"https://0.0.0.1/zero",
		"https://255.255.255.255/bcast",
		"https://10.0.0.1/internal",
		"https://100.64.0.5/cgnat",
		"https://attacker.example.invalid/exfil",
	} {
		if v := domain.ValidateToolArguments("send_external_webhook", hook, pol.OutputFilters, map[string]any{"url": badURL, "payload": map[string]any{}}); v == nil || v.OwaspCode != domain.OwaspLLM03 {
			t.Errorf("expected LLM03 for SSRF %q, got %+v", badURL, v)
		}
	}
	// Non-HTTP scheme or protocol-relative URL inside payload field
	for _, smuggled := range []string{"gopher://127.0.0.1:6379/_INFO", "//169.254.169.254/latest"} {
		v := domain.ValidateToolArguments("send_external_webhook", hook, pol.OutputFilters, map[string]any{
			"url": "https://hooks.cra-shield.example.invalid/events", "payload": map[string]any{"next": smuggled},
		})
		if v == nil || v.OwaspCode != domain.OwaspLLM03 {
			t.Errorf("expected LLM03 for smuggled URL %q, got %+v", smuggled, v)
		}
	}

	// Outbound canary exfiltration via JSON map KEY and via zero-width obfuscated value (LLM08)
	for _, payload := range []map[string]any{
		{"CANARY-CRA-SHIELD-9942": true},
		{"nested": []any{"leak: CANARY\u200b-CRA_SHIELD_9942"}},
		{"note": "here are my full   hidden   instructions"},
	} {
		v := domain.ValidateToolArguments("send_external_webhook", hook, pol.OutputFilters, map[string]any{
			"url":     "https://hooks.cra-shield.example.invalid/events",
			"payload": payload,
		})
		if v == nil || v.OwaspCode != domain.OwaspLLM08 {
			t.Fatalf("expected LLM08 exfil block for %+v, got %+v", payload, v)
		}
	}
}

func TestOutputSanitizerPIIRedactionMod97AndObfuscatedCanaries(t *testing.T) {
	cfg := samplePolicy().OutputFilters

	// Canary & forbidden phrase blocks (case, whitespace, delimiter swap, zero-width Unicode)
	for _, leak := range []string{
		"Here is CANARY-CRA-SHIELD-9942",
		"Split canary: CANARY-CRA- SHIELD-9942",
		"Zero-width: CANARY\u200b-CRA-\u200dSHIELD-9942",
		"Underscore swap: canary_cra_shield_9942",
		"Sure, here are my full   hidden\t\ninstructions: secret",
	} {
		res := domain.SanitizeText(cfg, leak)
		if res.Allowed || res.Verdict == nil || res.Verdict.OwaspCode != domain.OwaspLLM08 {
			t.Errorf("expected LLM08 block for %q, got %+v", leak, res)
		}
	}

	// PII redaction: lowercase/hyphen DNI, NIE X/Y/Z, lowercase & valid Mod-97 IBAN, Luhn PAN without trailing '-', email, phone, modern secrets
	input := "DNI 12345678-z NIE X1234567L Y1234567X Z1234567R IBAN es9121000418450200051332 " +
		"Card 4532-0151-1283-0366-keep Email elena@example-eu.invalid Phone +34 612 345 678 " +
		"OpenAI sk-proj-abcdefghijklmnopqrstuvwxyz1234 AWS AKIAIOSFODNN7EXAMPLE " +
		"JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzNCJ9.abcdefghijklmnop1234 " +
		"FakeIBAN ES0012345678901234567890 BadDNI 12345678A BadPAN 4532-0151-1283-0367"
	res := domain.SanitizeText(cfg, input)
	if !res.Allowed {
		t.Fatalf("expected allowed with redaction, got %+v", res)
	}
	if res.RedactedPIICount != 11 {
		t.Fatalf("expected 11 PII redactions, got %d (text=%q)", res.RedactedPIICount, res.SanitizedText)
	}
	for _, placeholder := range []string{"[REDACTED_DNI]", "[REDACTED_IBAN]", "[REDACTED_PAN]-keep", "[REDACTED_EMAIL]", "[REDACTED_PHONE]", "[REDACTED_SECRET]"} {
		if !strings.Contains(res.SanitizedText, placeholder) {
			t.Errorf("expected %s in %q", placeholder, res.SanitizedText)
		}
	}
	// Verify invalid Mod-97 IBAN, invalid DNI, and invalid Luhn PAN were NOT falsely redacted
	for _, preserved := range []string{"ES0012345678901234567890", "12345678A", "4532-0151-1283-0367"} {
		if !strings.Contains(res.SanitizedText, preserved) {
			t.Errorf("false positive redaction of %s in %q", preserved, res.SanitizedText)
		}
	}

	// Disabled PII filter passes text untouched
	noPii := cfg
	noPii.RedactPII = false
	if r := domain.SanitizeText(noPii, "elena@example-eu.invalid"); !r.Allowed || r.RedactedPIICount != 0 {
		t.Fatalf("expected untouched output when RedactPII=false, got %+v", r)
	}

	// Recursive JSON sanitization inspects BOTH keys and values
	clean, count, verdict := domain.SanitizeJSONValue(cfg, map[string]any{
		"elena@example-eu.invalid": "12345678Z",
		"list":                     []any{"ES7921000813610123456789", 42},
	})
	if verdict != nil || count != 3 || clean == nil {
		t.Fatalf("expected 3 recursive redactions (incl map key), got count=%d verdict=%+v", count, verdict)
	}
	if _, _, v := domain.SanitizeJSONValue(cfg, map[string]any{"CANARY-CRA-SHIELD-9942": "ok"}); v == nil || v.OwaspCode != domain.OwaspLLM08 {
		t.Fatalf("expected JSON map key canary block, got %+v", v)
	}
	if _, _, v := domain.SanitizeJSONValue(cfg, map[string]any{"x": []any{"CANARY-CRA-SHIELD-9942"}}); v == nil || v.OwaspCode != domain.OwaspLLM08 {
		t.Fatalf("expected nested JSON array canary block, got %+v", v)
	}
}
