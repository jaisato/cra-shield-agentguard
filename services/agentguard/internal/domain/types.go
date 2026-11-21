// Package domain contains pure AgentGuard PEP entities, value objects, and policy logic.
// Zero third-party or framework dependencies are permitted in this package.
package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// OwaspCode classifies runtime enforcement actions by OWASP LLM 2026 & Agentic Top 10 risk.
type OwaspCode string

const (
	OwaspNone  OwaspCode = ""
	OwaspASI03 OwaspCode = "ASI03" // Identity & Privilege Abuse (Dual Human + NHI delegation)
	OwaspLLM02 OwaspCode = "LLM02" // Sensitive Information Disclosure (PII / Secret Leakage)
	OwaspLLM03 OwaspCode = "LLM03" // Supply Chain / Tool & Argument Injection / SSRF / SQLi
	OwaspLLM06 OwaspCode = "LLM06" // Unbounded Consumption (Tokens / Tool Loops / Rate Limits)
	OwaspLLM08 OwaspCode = "LLM08" // System Prompt & Hidden Context Leakage
)

// Decision records the final PEP enforcement outcome.
type Decision string

const (
	DecisionAllow  Decision = "allow"
	DecisionRedact Decision = "redact"
	DecisionDeny   Decision = "deny"
)

// RiskLevel classifies inherent tool operational risk.
type RiskLevel string

const (
	RiskLow    RiskLevel = "low"
	RiskMedium RiskLevel = "medium"
	RiskHigh   RiskLevel = "high"
)

// Rank returns a comparable ordinal for RiskLevel, or -1 if invalid.
func (r RiskLevel) Rank() int {
	switch r {
	case RiskLow:
		return 1
	case RiskMedium:
		return 2
	case RiskHigh:
		return 3
	default:
		return -1
	}
}

// UserClaims represents a verified human caller JWT principal.
type UserClaims struct {
	Subject   string
	Role      string
	Scopes    []string
	ExpiresAt time.Time
}

// AgentClaims represents a verified Non-Human Identity (NHI) AI agent token.
type AgentClaims struct {
	AgentID          string
	AllowedTools     []string
	MaxDelegatedRisk RiskLevel
	ExpiresAt        time.Time
}

// EffectiveIdentity is the least-agency intersection of human and agent entitlements.
type EffectiveIdentity struct {
	UserSubject      string
	UserRole         string
	AgentID          string
	EffectiveScopes  map[string]struct{}
	AllowedTools     map[string]struct{}
	MaxDelegatedRisk RiskLevel
}

// Policy represents the declarative default-deny AgentGuard security policy.
type Policy struct {
	Version         string                `yaml:"version" json:"version"`
	DefaultAction   string                `yaml:"default_action" json:"default_action"`
	Identities      IdentitiesConfig      `yaml:"identities" json:"identities"`
	Tools           map[string]ToolPolicy `yaml:"tools" json:"tools"`
	OutputFilters   OutputFiltersConfig   `yaml:"output_filters" json:"output_filters"`
	CircuitBreakers CircuitBreakersConfig `yaml:"circuit_breakers" json:"circuit_breakers"`
}

// IdentitiesConfig defines human role scopes and agent NHI least-agency grants.
type IdentitiesConfig struct {
	UserRoles   map[string][]string   `yaml:"user_roles" json:"user_roles"`
	AgentGrants map[string]AgentGrant `yaml:"agent_grants" json:"agent_grants"`
}

// AgentGrant bounds what tools and maximum risk tier an agent NHI may delegate.
type AgentGrant struct {
	AllowedTools     []string  `yaml:"allowed_tools" json:"allowed_tools"`
	MaxDelegatedRisk RiskLevel `yaml:"max_delegated_risk" json:"max_delegated_risk"`
}

// ToolPolicy enforces authorization and deterministic argument guards for a single MCP tool.
type ToolPolicy struct {
	RiskLevel          RiskLevel      `yaml:"risk_level" json:"risk_level"`
	RequiredScopes     []string       `yaml:"required_scopes" json:"required_scopes"`
	BlockSSRF          bool           `yaml:"block_ssrf" json:"block_ssrf"`
	AllowedHosts       []string       `yaml:"allowed_hosts" json:"allowed_hosts"`
	BlockPathTraversal bool           `yaml:"block_path_traversal" json:"block_path_traversal"`
	BlockSQLi          bool           `yaml:"block_sqli" json:"block_sqli"`
	ArgumentSchema     map[string]any `yaml:"argument_schema" json:"argument_schema"`
}

// OutputFiltersConfig controls deterministic PII redaction and hidden-context blocking.
type OutputFiltersConfig struct {
	RedactPII          bool     `yaml:"redact_pii" json:"redact_pii"`
	BlockHiddenContext bool     `yaml:"block_hidden_context" json:"block_hidden_context"`
	CanaryTokens       []string `yaml:"canary_tokens" json:"canary_tokens"`
	ForbiddenPhrases   []string `yaml:"forbidden_phrases" json:"forbidden_phrases"`
}

// CircuitBreakersConfig limits unbounded token, loop, and rate consumption (LLM06).
type CircuitBreakersConfig struct {
	MaxTokensPerSession int `yaml:"max_tokens_per_session" json:"max_tokens_per_session"`
	MaxToolCallsPerTurn int `yaml:"max_tool_calls_per_turn" json:"max_tool_calls_per_turn"`
	MaxIdenticalCalls   int `yaml:"max_identical_calls" json:"max_identical_calls"`
	RateLimitRPM        int `yaml:"rate_limit_rpm" json:"rate_limit_rpm"`
}

// PolicyVerdict captures a deterministic allow or deny outcome from the PEP.
type PolicyVerdict struct {
	Allowed          bool      `json:"allowed"`
	HTTPStatus       int       `json:"-"`
	OwaspCode        OwaspCode `json:"owasp_code,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	RedactedPIICount int       `json:"redacted_pii_count,omitempty"`
}

// AuditEvent is a privacy-safe structured telemetry event (never stores raw PII or tokens).
type AuditEvent struct {
	Timestamp        string    `json:"timestamp"`
	SessionID        string    `json:"session_id"`
	Method           string    `json:"method"`
	ToolName         string    `json:"tool_name,omitempty"`
	UserSubject      string    `json:"user_subject,omitempty"`
	UserRole         string    `json:"user_role,omitempty"`
	AgentID          string    `json:"agent_id,omitempty"`
	Decision         Decision  `json:"decision"`
	OwaspCode        OwaspCode `json:"owasp_code,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	RedactedPIICount int       `json:"redacted_pii_count"`
	LatencyMs        float64   `json:"latency_ms"`
}

// Validate enforces structural and security invariants matching agentguard-policy.schema.json.
func (p *Policy) Validate() error {
	if p == nil {
		return errors.New("policy must not be nil")
	}
	if p.Version != "1.0" {
		return fmt.Errorf("unsupported policy version %q (expected 1.0)", p.Version)
	}
	if p.DefaultAction != "deny" {
		return fmt.Errorf("default_action must be 'deny', got %q", p.DefaultAction)
	}
	if len(p.Identities.UserRoles) == 0 {
		return errors.New("identities.user_roles must define at least one role")
	}
	if len(p.Identities.AgentGrants) == 0 {
		return errors.New("identities.agent_grants must define at least one agent grant")
	}
	for agentID, grant := range p.Identities.AgentGrants {
		if strings.TrimSpace(agentID) == "" {
			return errors.New("agent_grants contains empty agent_id")
		}
		if grant.MaxDelegatedRisk.Rank() < 0 {
			return fmt.Errorf("agent %q has invalid max_delegated_risk %q", agentID, grant.MaxDelegatedRisk)
		}
	}
	if len(p.Tools) == 0 {
		return errors.New("tools must define at least one allowlisted tool")
	}
	for toolName, spec := range p.Tools {
		if strings.TrimSpace(toolName) == "" {
			return errors.New("tools map contains empty tool name")
		}
		if spec.RiskLevel.Rank() < 0 {
			return fmt.Errorf("tool %q has invalid risk_level %q", toolName, spec.RiskLevel)
		}
		if spec.ArgumentSchema == nil {
			return fmt.Errorf("tool %q must define argument_schema", toolName)
		}
	}
	for _, canary := range p.OutputFilters.CanaryTokens {
		if len(strings.TrimSpace(canary)) < 8 {
			return fmt.Errorf("canary token %q must be at least 8 characters", canary)
		}
	}
	cb := p.CircuitBreakers
	if cb.MaxTokensPerSession < 100 {
		return errors.New("circuit_breakers.max_tokens_per_session must be >= 100")
	}
	if cb.MaxToolCallsPerTurn < 1 || cb.MaxToolCallsPerTurn > 50 {
		return errors.New("circuit_breakers.max_tool_calls_per_turn must be between 1 and 50")
	}
	if cb.MaxIdenticalCalls < 2 || cb.MaxIdenticalCalls > 10 {
		return errors.New("circuit_breakers.max_identical_calls must be between 2 and 10")
	}
	if cb.RateLimitRPM < 1 || cb.RateLimitRPM > 10000 {
		return errors.New("circuit_breakers.rate_limit_rpm must be between 1 and 10000")
	}
	return nil
}
