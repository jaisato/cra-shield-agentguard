package policy_test

import (
	"path/filepath"
	"testing"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/policy"
)

func TestLoadDefaultPolicyStrictKnownFieldsAndOverrides(t *testing.T) {
	policyPath := filepath.Join("..", "..", "..", "policies", "default-policy.yaml")
	pol, err := policy.LoadFromFile(policyPath, policy.EnvOverrides{
		RateLimitRPM:        "30",
		MaxTokensPerSession: "4000",
		MaxToolCallsPerTurn: "4",
	})
	if err != nil {
		t.Fatalf("load default policy: %v", err)
	}
	if pol.CircuitBreakers.RateLimitRPM != 30 ||
		pol.CircuitBreakers.MaxTokensPerSession != 4000 ||
		pol.CircuitBreakers.MaxToolCallsPerTurn != 4 {
		t.Fatalf("overrides not applied: %+v", pol.CircuitBreakers)
	}
	if len(pol.Tools) != 6 {
		t.Fatalf("expected 6 canonical tools, got %d", len(pol.Tools))
	}

	// Typo in security control key (block_ssfr instead of block_ssrf) MUST fail closed!
	typoYAML := []byte("version: '1.0'\ndefault_action: deny\ntools:\n  x:\n    block_ssfr: true\n")
	if _, err := policy.ParseBytes(typoYAML, policy.EnvOverrides{}); err == nil {
		t.Fatal("expected KnownFields(true) error on unknown YAML key")
	}

	if _, err := policy.LoadFromFile("/nonexistent/policy.yaml", policy.EnvOverrides{}); err == nil {
		t.Fatal("expected missing file error")
	}
	if _, err := policy.ParseBytes([]byte(":\tbad-yaml"), policy.EnvOverrides{}); err == nil {
		t.Fatal("expected YAML parse error")
	}
	if _, err := policy.ParseBytes([]byte("version: '1.0'\ndefault_action: allow\n"), policy.EnvOverrides{}); err == nil {
		t.Fatal("expected policy validation error")
	}

	for _, badOv := range []policy.EnvOverrides{
		{RateLimitRPM: "abc"},
		{MaxTokensPerSession: "abc"},
		{MaxToolCallsPerTurn: "abc"},
	} {
		if _, err := policy.LoadFromFile(policyPath, badOv); err == nil {
			t.Errorf("expected error for bad override %+v", badOv)
		}
	}
}
