// Package policy loads and strictly validates declarative YAML AgentGuard PEP policies.
package policy

import (
	"bytes"
	"fmt"
	"os"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

// EnvOverrides allows runtime environment variables to tighten circuit breaker bounds.
type EnvOverrides struct {
	RateLimitRPM        string
	MaxTokensPerSession string
	MaxToolCallsPerTurn string
}

// LoadFromFile reads, strictly decodes (rejecting unknown keys), applies overrides, and validates.
func LoadFromFile(path string, overrides EnvOverrides) (*domain.Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed reading policy file %q: %w", path, err)
	}
	return ParseBytes(raw, overrides)
}

// ParseBytes unmarshals YAML policy bytes with KnownFields(true) and enforces Policy.Validate().
func ParseBytes(raw []byte, overrides EnvOverrides) (*domain.Policy, error) {
	var pol domain.Policy
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&pol); err != nil {
		return nil, fmt.Errorf("failed parsing policy YAML: %w", err)
	}
	if err := applyOverrides(&pol, overrides); err != nil {
		return nil, err
	}
	if err := pol.Validate(); err != nil {
		return nil, fmt.Errorf("invalid AgentGuard policy: %w", err)
	}
	return &pol, nil
}

func applyOverrides(pol *domain.Policy, ov EnvOverrides) error {
	if ov.RateLimitRPM != "" {
		v, err := strconv.Atoi(ov.RateLimitRPM)
		if err != nil {
			return fmt.Errorf("invalid AGENTGUARD_RATE_LIMIT_RPM %q: %w", ov.RateLimitRPM, err)
		}
		pol.CircuitBreakers.RateLimitRPM = v
	}
	if ov.MaxTokensPerSession != "" {
		v, err := strconv.Atoi(ov.MaxTokensPerSession)
		if err != nil {
			return fmt.Errorf("invalid AGENTGUARD_MAX_TOKENS_SESSION %q: %w", ov.MaxTokensPerSession, err)
		}
		pol.CircuitBreakers.MaxTokensPerSession = v
	}
	if ov.MaxToolCallsPerTurn != "" {
		v, err := strconv.Atoi(ov.MaxToolCallsPerTurn)
		if err != nil {
			return fmt.Errorf("invalid AGENTGUARD_MAX_TOOL_CALLS_TURN %q: %w", ov.MaxToolCallsPerTurn, err)
		}
		pol.CircuitBreakers.MaxToolCallsPerTurn = v
	}
	return nil
}
