package jwtauth_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/jwtauth"
)

const (
	testUserSecret  = "unit-test-user-jwt-secret-minimum-32-chars"
	testAgentSecret = "unit-test-agent-nhi-secret-minimum-32-chars"
)

func signRawHeaderAndPayload(t *testing.T, secret, headerJSON, payloadJSON string) string {
	t.Helper()
	enc := base64.RawURLEncoding
	h := enc.EncodeToString([]byte(headerJSON))
	p := enc.EncodeToString([]byte(payloadJSON))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + enc.EncodeToString(mac.Sum(nil))
}

func signRaw(t *testing.T, secret, payloadJSON string) string {
	return signRawHeaderAndPayload(t, secret, `{"alg":"HS256","typ":"JWT"}`, payloadJSON)
}

func TestHS256VerifierConstructionAndTokenLifecycle(t *testing.T) {
	if _, err := jwtauth.NewHS256Verifier("short", testAgentSecret); err == nil {
		t.Fatal("expected short user secret error")
	}
	if _, err := jwtauth.NewHS256Verifier(testUserSecret, "short"); err == nil {
		t.Fatal("expected short agent secret error")
	}
	if _, err := jwtauth.NewHS256Verifier(testUserSecret, testUserSecret); err == nil {
		t.Fatal("expected distinct secrets error")
	}

	v, err := jwtauth.NewHS256Verifier(testUserSecret, testAgentSecret)
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)

	if _, err := v.IssueUserToken(domain.UserClaims{}, now); err == nil {
		t.Fatal("expected missing subject/role error")
	}
	if _, err := v.IssueUserToken(domain.UserClaims{Subject: "a", Role: "analyst", ExpiresAt: now.Add(-time.Second)}, now); err == nil {
		t.Fatal("expected past expiration error")
	}
	if _, err := v.IssueAgentToken(domain.AgentClaims{}, now); err == nil {
		t.Fatal("expected missing agent_id error")
	}
	if _, err := v.IssueAgentToken(domain.AgentClaims{AgentID: "a", ExpiresAt: now}, now); err == nil {
		t.Fatal("expected non-future agent expiration error")
	}

	uTok, err := v.IssueUserToken(domain.UserClaims{
		Subject:   "elena@acme.eu",
		Role:      "Analyst",
		Scopes:    []string{"kb:read"},
		ExpiresAt: now.Add(10 * time.Minute),
	}, now)
	if err != nil {
		t.Fatalf("issue user: %v", err)
	}
	aTok, err := v.IssueAgentToken(domain.AgentClaims{
		AgentID:          "compliance-assistant",
		AllowedTools:     []string{"search_kb_docs"},
		MaxDelegatedRisk: domain.RiskMedium,
		ExpiresAt:        now.Add(10 * time.Minute),
	}, now)
	if err != nil {
		t.Fatalf("issue agent: %v", err)
	}

	uClaims, err := v.VerifyUserToken(uTok, now.Add(time.Minute))
	if err != nil || uClaims.Role != "analyst" || uClaims.Subject != "elena@acme.eu" {
		t.Fatalf("verify user failed: %+v / %v", uClaims, err)
	}
	aClaims, err := v.VerifyAgentToken(aTok, now.Add(time.Minute))
	if err != nil || aClaims.AgentID != "compliance-assistant" || aClaims.MaxDelegatedRisk != domain.RiskMedium {
		t.Fatalf("verify agent failed: %+v / %v", aClaims, err)
	}

	// Cross-domain replay blocked
	if _, err := v.VerifyAgentToken(uTok, now); err == nil {
		t.Fatal("user token must not verify as agent token")
	}
	if _, err := v.VerifyUserToken(aTok, now); err == nil {
		t.Fatal("agent token must not verify as user token")
	}

	// Expired tokens rejected
	if _, err := v.VerifyUserToken(uTok, now.Add(20*time.Minute)); err == nil {
		t.Fatal("expected expired user token error")
	}
	if _, err := v.VerifyAgentToken(aTok, now.Add(20*time.Minute)); err == nil {
		t.Fatal("expected expired agent token error")
	}

	// Alg:none, crit header extension, and malformed segments rejected
	algNoneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	parts := strings.Split(uTok, ".")
	critTok := signRawHeaderAndPayload(t, testUserSecret, `{"alg":"HS256","typ":"JWT","crit":["exp"]}`, `{"iss":"cra-shield-auth","token_use":"user","sub":"x","role":"analyst","iat":1700000000,"exp":4102444800}`)
	for _, bad := range []string{
		"not-a-jwt",
		"!!!." + parts[1] + "." + parts[2],
		algNoneHdr + "." + parts[1] + "." + parts[2],
		parts[0] + "." + parts[1] + ".!!!",
		parts[0] + "." + parts[1] + ".AAAA",
		critTok,
	} {
		if _, err := v.VerifyUserToken(bad, now); err == nil {
			t.Errorf("expected error for malformed/crit token %q", bad)
		}
	}

	// Validly signed tokens with invalid temporal/identity claims (missing iat, future iat, future nbf, exp<=iat)
	nowU := now.Unix()
	userInvalidPayloads := []string{
		`{"iss":"cra-shield-auth","token_use":"user","sub":"","role":"analyst","iat":1700000000,"exp":4102444800}`,
		`{"iss":"evil","token_use":"user","sub":"x","role":"analyst","iat":1700000000,"exp":4102444800}`,
		`{not-json`,
		`{"iss":"cra-shield-auth","token_use":"user","sub":"x","role":"analyst","exp":4102444800}`,
		`{"iss":"cra-shield-auth","token_use":"user","sub":"x","role":"analyst","iat":4102444800,"exp":4102445800}`,
		`{"iss":"cra-shield-auth","token_use":"user","sub":"x","role":"analyst","iat":1700000000,"nbf":4102444800,"exp":4102445800}`,
		`{"iss":"cra-shield-auth","token_use":"user","sub":"x","role":"analyst","iat":1700000000,"exp":1700000000}`,
	}
	for _, p := range userInvalidPayloads {
		if _, err := v.VerifyUserToken(signRaw(t, testUserSecret, p), time.Unix(nowU, 0)); err == nil {
			t.Errorf("expected user claim error for %s", p)
		}
	}

	agentInvalidPayloads := []string{
		`{"iss":"cra-shield-nhi","token_use":"agent","agent_id":"","iat":1700000000,"exp":4102444800}`,
		`{"iss":"evil","token_use":"agent","agent_id":"x","iat":1700000000,"exp":4102444800}`,
		`{not-json`,
		`{"iss":"cra-shield-nhi","token_use":"agent","agent_id":"x","iat":1700000000,"nbf":4102444800,"exp":4102445800}`,
	}
	for _, p := range agentInvalidPayloads {
		if _, err := v.VerifyAgentToken(signRaw(t, testAgentSecret, p), time.Unix(nowU, 0)); err == nil {
			t.Errorf("expected agent claim error for %s", p)
		}
	}
}
