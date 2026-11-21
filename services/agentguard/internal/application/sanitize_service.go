package application

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

// SanitizeRequest carries synthesized agent output for fail-closed inspection (OWASP LLM02/LLM08).
type SanitizeRequest struct {
	SessionID      string
	UserToken      string
	AgentToken     string
	ClaimedRole    string
	ClaimedAgentID string
	Text           string
}

// SanitizeResponse is returned by POST /v1/sanitize matching Target Agent's OutputGuardPort contract.
// SanitizedText is a pointer so Allowed=true ALWAYS serializes "sanitized_text" (even when "").
type SanitizeResponse struct {
	StatusCode       int              `json:"-"`
	Allowed          bool             `json:"allowed"`
	SanitizedText    *string          `json:"sanitized_text,omitempty"`
	RedactedPIICount int              `json:"redacted_pii_count"`
	OwaspCode        domain.OwaspCode `json:"owasp_code,omitempty"`
	Reason           string           `json:"reason,omitempty"`
	OverheadMs       float64          `json:"-"`
}

// SanitizeOutputUseCase authenticates dual identity, enforces RPM limits, and filters PII/canaries.
type SanitizeOutputUseCase struct {
	policy   *domain.Policy
	verifier domain.TokenVerifierPort
	breakers domain.CircuitBreakerStorePort
	audit    domain.AuditLogPort
	metrics  domain.MetricsPort
	clock    domain.ClockPort
}

// NewSanitizeOutputUseCase constructs the output sanitization use case.
func NewSanitizeOutputUseCase(
	policy *domain.Policy,
	verifier domain.TokenVerifierPort,
	breakers domain.CircuitBreakerStorePort,
	audit domain.AuditLogPort,
	metrics domain.MetricsPort,
	clock domain.ClockPort,
) *SanitizeOutputUseCase {
	return &SanitizeOutputUseCase{
		policy:   policy,
		verifier: verifier,
		breakers: breakers,
		audit:    audit,
		metrics:  metrics,
		clock:    clock,
	}
}

// Execute inspects synthesized output text, blocking hidden-context leaks and redacting EU PII.
func (uc *SanitizeOutputUseCase) Execute(ctx context.Context, req SanitizeRequest) SanitizeResponse {
	started := time.Now()
	now := uc.clock.Now().UTC()
	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = "sess-anonymous"
	}

	if strings.TrimSpace(req.UserToken) == "" || strings.TrimSpace(req.AgentToken) == "" {
		return uc.recordDeny(started, now, sessionID, domain.EffectiveIdentity{}, 401, domain.OwaspASI03, "Dual human + agent NHI tokens are required for /v1/sanitize")
	}
	userClaims, err := uc.verifier.VerifyUserToken(req.UserToken, now)
	if err != nil {
		return uc.recordDeny(started, now, sessionID, domain.EffectiveIdentity{}, 401, domain.OwaspASI03, fmt.Sprintf("Invalid human token: %v", err))
	}
	agentClaims, err := uc.verifier.VerifyAgentToken(req.AgentToken, now)
	if err != nil {
		return uc.recordDeny(started, now, sessionID, domain.EffectiveIdentity{}, 401, domain.OwaspASI03, fmt.Sprintf("Invalid agent NHI token: %v", err))
	}
	identity, idDeny := domain.ResolveEffectiveIdentity(uc.policy, userClaims, agentClaims, req.ClaimedRole, req.ClaimedAgentID)
	if idDeny != nil {
		return uc.recordDeny(started, now, sessionID, domain.EffectiveIdentity{}, idDeny.HTTPStatus, idDeny.OwaspCode, idDeny.Reason)
	}

	// Enforce per-caller RPM rate limit on /v1/sanitize to prevent regex CPU DoS
	if uc.breakers != nil {
		rpmDeny, err := uc.breakers.CheckRateLimitOnly(ctx, identity.UserSubject, uc.policy.CircuitBreakers.RateLimitRPM, now)
		if err != nil {
			return uc.recordDeny(started, now, sessionID, identity, 503, domain.OwaspLLM06, "Circuit breaker store unavailable; failing closed")
		}
		if rpmDeny != nil {
			return uc.recordDeny(started, now, sessionID, identity, rpmDeny.HTTPStatus, rpmDeny.OwaspCode, rpmDeny.Reason)
		}
	}

	res := domain.SanitizeText(uc.policy.OutputFilters, req.Text)
	if !res.Allowed {
		return uc.recordDeny(started, now, sessionID, identity, res.Verdict.HTTPStatus, res.Verdict.OwaspCode, res.Verdict.Reason)
	}

	overheadMs := computeOverheadMs(started, 0)
	decision := domain.DecisionAllow
	owasp := domain.OwaspNone
	reason := ""
	if res.RedactedPIICount > 0 {
		decision = domain.DecisionRedact
		owasp = domain.OwaspLLM02
		reason = fmt.Sprintf("Redacted %d PII item(s) in final agent output", res.RedactedPIICount)
	}
	uc.audit.Record(domain.AuditEvent{
		Timestamp:        now.Format(time.RFC3339),
		SessionID:        sessionID,
		Method:           "output/sanitize",
		UserSubject:      identity.UserSubject,
		UserRole:         identity.UserRole,
		AgentID:          identity.AgentID,
		Decision:         decision,
		OwaspCode:        owasp,
		Reason:           reason,
		RedactedPIICount: res.RedactedPIICount,
		LatencyMs:        overheadMs,
	})
	uc.metrics.ObserveDecision(decision, owasp, "output_sanitize", overheadMs, res.RedactedPIICount)

	sanitized := res.SanitizedText
	return SanitizeResponse{
		StatusCode:       200,
		Allowed:          true,
		SanitizedText:    &sanitized,
		RedactedPIICount: res.RedactedPIICount,
		OverheadMs:       overheadMs,
	}
}

func (uc *SanitizeOutputUseCase) recordDeny(
	started time.Time,
	now time.Time,
	sessionID string,
	identity domain.EffectiveIdentity,
	status int,
	code domain.OwaspCode,
	reason string,
) SanitizeResponse {
	overheadMs := computeOverheadMs(started, 0)
	uc.audit.Record(domain.AuditEvent{
		Timestamp:   now.Format(time.RFC3339),
		SessionID:   sessionID,
		Method:      "output/sanitize",
		UserSubject: identity.UserSubject,
		UserRole:    identity.UserRole,
		AgentID:     identity.AgentID,
		Decision:    domain.DecisionDeny,
		OwaspCode:   code,
		Reason:      reason,
		LatencyMs:   overheadMs,
	})
	uc.metrics.ObserveDecision(domain.DecisionDeny, code, "output_sanitize", overheadMs, 0)
	return SanitizeResponse{
		StatusCode: status,
		Allowed:    false,
		OwaspCode:  code,
		Reason:     reason,
		OverheadMs: overheadMs,
	}
}
