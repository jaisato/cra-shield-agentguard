// Package httpapi provides the inbound net/http PEP router and composition root for AgentGuard.
package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/application"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

const (
	maxBodyBytes      = 1 << 20 // 1 MiB max inbound request payload
	maxDevTokenTTLSec = 900     // 15 minutes cap for development token issuer
)

var errBodyTooLarge = errors.New("request body exceeded limit")

// Server exposes the AgentGuard HTTP PEP surface.
type Server struct {
	policy              *domain.Policy
	proxyUC             *application.ProxyMcpRequestUseCase
	sanitizeUC          *application.SanitizeOutputUseCase
	verifier            domain.TokenVerifierPort
	breakers            domain.CircuitBreakerStorePort
	audit               domain.AuditLogPort
	metrics             domain.MetricsPort
	tokenIssuer         domain.TokenIssuerPort
	allowDevTokenIssuer bool
	clock               domain.ClockPort
	mux                 *http.ServeMux
}

// ServerDeps groups all wired Hexagonal dependencies for the HTTP adapter.
type ServerDeps struct {
	Policy              *domain.Policy
	ProxyUC             *application.ProxyMcpRequestUseCase
	SanitizeUC          *application.SanitizeOutputUseCase
	Verifier            domain.TokenVerifierPort
	Breakers            domain.CircuitBreakerStorePort
	Audit               domain.AuditLogPort
	Metrics             domain.MetricsPort
	TokenIssuer         domain.TokenIssuerPort
	AllowDevTokenIssuer bool
	Clock               domain.ClockPort
}

// NewServer registers all AgentGuard endpoints on an isolated ServeMux.
func NewServer(deps ServerDeps) *Server {
	s := &Server{
		policy:              deps.Policy,
		proxyUC:             deps.ProxyUC,
		sanitizeUC:          deps.SanitizeUC,
		verifier:            deps.Verifier,
		breakers:            deps.Breakers,
		audit:               deps.Audit,
		metrics:             deps.Metrics,
		tokenIssuer:         deps.TokenIssuer,
		allowDevTokenIssuer: deps.AllowDevTokenIssuer,
		clock:               deps.Clock,
		mux:                 http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("POST /mcp", s.handleMcpProxy)
	s.mux.HandleFunc("POST /v1/sanitize", s.handleSanitize)
	s.mux.HandleFunc("GET /v1/audit/events", s.handleAuditEvents)
	s.mux.HandleFunc("POST /v1/tokens/issue", s.handleIssueDevTokens)
	return s
}

// ServeHTTP dispatches HTTP requests through the configured router.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"service":        "agentguard",
		"policy_version": s.policy.Version,
		"default_action": s.policy.DefaultAction,
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if err := s.breakers.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status": "not_ready",
			"store":  "unavailable",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ready",
		"store":  "ok",
		"tools":  len(s.policy.Tools),
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, s.metrics.RenderPrometheus())
}

func (s *Server) handleMcpProxy(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	body, err := readBoundedBody(w, r, maxBodyBytes)
	if err != nil {
		w.Header().Set("X-AgentGuard-Latency-Ms", fmt.Sprintf("%.3f", float64(time.Since(started).Microseconds())/1000.0))
		writeBodyReadError(w, err)
		return
	}

	estTokens := 0
	if rawEst := strings.TrimSpace(r.Header.Get("X-Tokens-Estimate")); rawEst != "" {
		parsed, err := strconv.Atoi(rawEst)
		if err != nil || parsed < 0 {
			w.Header().Set("X-AgentGuard-Latency-Ms", fmt.Sprintf("%.3f", float64(time.Since(started).Microseconds())/1000.0))
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"allowed":    false,
				"owasp_code": domain.OwaspLLM06,
				"reason":     "Invalid X-Tokens-Estimate header (must be non-negative integer)",
			})
			return
		}
		estTokens = parsed
	}

	res := s.proxyUC.Execute(r.Context(), application.ProxyRequest{
		SessionID:       sanitizeHeaderID(r.Header.Get("X-Session-Id")),
		UserToken:       extractBearer(r.Header.Get("Authorization")),
		AgentToken:      strings.TrimSpace(r.Header.Get("X-Agent-Identity")),
		ClaimedRole:     strings.TrimSpace(r.Header.Get("X-User-Role")),
		ClaimedAgentID:  strings.TrimSpace(r.Header.Get("X-Agent-Id")),
		EstimatedTokens: estTokens,
		RawBody:         body,
	})

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-AgentGuard-Latency-Ms", fmt.Sprintf("%.3f", res.OverheadMs))
	if res.RedactedPIICount > 0 {
		w.Header().Set("X-AgentGuard-Redacted-PII", strconv.Itoa(res.RedactedPIICount))
	}
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(res.Body)
}

type sanitizePayload struct {
	Text      string `json:"text"`
	SessionID string `json:"session_id"`
}

func (s *Server) handleSanitize(w http.ResponseWriter, r *http.Request) {
	body, err := readBoundedBody(w, r, maxBodyBytes)
	if err != nil {
		writeBodyReadError(w, err)
		return
	}

	var payload sanitizePayload
	if err := decodeStrictJSON(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"allowed":    false,
			"owasp_code": domain.OwaspLLM03,
			"reason":     "Malformed sanitize request payload",
		})
		return
	}

	sessionID := sanitizeHeaderID(payload.SessionID)
	if sessionID == "" {
		sessionID = sanitizeHeaderID(r.Header.Get("X-Session-Id"))
	}

	res := s.sanitizeUC.Execute(r.Context(), application.SanitizeRequest{
		SessionID:      sessionID,
		UserToken:      extractBearer(r.Header.Get("Authorization")),
		AgentToken:     strings.TrimSpace(r.Header.Get("X-Agent-Identity")),
		ClaimedRole:    strings.TrimSpace(r.Header.Get("X-User-Role")),
		ClaimedAgentID: strings.TrimSpace(r.Header.Get("X-Agent-Id")),
		Text:           payload.Text,
	})

	w.Header().Set("X-AgentGuard-Latency-Ms", fmt.Sprintf("%.3f", res.OverheadMs))
	writeJSON(w, res.StatusCode, res)
}

// handleAuditEvents requires verified dual identity with 'audit:export' scope (OWASP ASI03/LLM02).
func (s *Server) handleAuditEvents(w http.ResponseWriter, r *http.Request) {
	userTok := extractBearer(r.Header.Get("Authorization"))
	agentTok := strings.TrimSpace(r.Header.Get("X-Agent-Identity"))
	if userTok == "" || agentTok == "" || s.verifier == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"allowed":    false,
			"owasp_code": domain.OwaspASI03,
			"reason":     "Dual identity tokens with 'audit:export' scope required for /v1/audit/events",
		})
		return
	}
	now := s.clock.Now().UTC()
	uClaims, err := s.verifier.VerifyUserToken(userTok, now)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"allowed":    false,
			"owasp_code": domain.OwaspASI03,
			"reason":     "Invalid human identity token",
		})
		return
	}
	aClaims, err := s.verifier.VerifyAgentToken(agentTok, now)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"allowed":    false,
			"owasp_code": domain.OwaspASI03,
			"reason":     "Invalid agent NHI token",
		})
		return
	}
	identity, deny := domain.ResolveEffectiveIdentity(
		s.policy, uClaims, aClaims, r.Header.Get("X-User-Role"), r.Header.Get("X-Agent-Id"),
	)
	if deny != nil {
		writeJSON(w, deny.HTTPStatus, deny)
		return
	}
	if _, hasAuditScope := identity.EffectiveScopes["audit:export"]; !hasAuditScope {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"allowed":    false,
			"owasp_code": domain.OwaspASI03,
			"reason":     "Caller lacks 'audit:export' scope for /v1/audit/events",
		})
		return
	}

	limit := 50
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if parsed, err := strconv.Atoi(rawLimit); err == nil && parsed > 0 && parsed <= 200 {
			limit = parsed
		}
	}
	events := s.audit.ListRecent(limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"count":  len(events),
		"events": events,
	})
}

type issueTokenPayload struct {
	Subject    string `json:"subject"`
	Role       string `json:"role"`
	AgentID    string `json:"agent_id"`
	TTLSeconds int    `json:"ttl_seconds"`
}

func (s *Server) handleIssueDevTokens(w http.ResponseWriter, r *http.Request) {
	if !s.allowDevTokenIssuer || s.tokenIssuer == nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"allowed":    false,
			"owasp_code": domain.OwaspASI03,
			"reason":     "Dev/sandbox token issuer is disabled by server configuration",
		})
		return
	}
	body, err := readBoundedBody(w, r, 64<<10)
	if err != nil {
		writeBodyReadError(w, err)
		return
	}

	var req issueTokenPayload
	if err := decodeStrictJSON(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid token issue payload"})
		return
	}

	role := strings.ToLower(strings.TrimSpace(req.Role))
	agentID := strings.TrimSpace(req.AgentID)
	subject := strings.TrimSpace(req.Subject)
	if subject == "" {
		subject = "sandbox-user@jasato.com"
	}

	roleScopes, ok := s.policy.Identities.UserRoles[role]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown role"})
		return
	}
	agentGrant, ok := s.policy.Identities.AgentGrants[agentID]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown agent_id"})
		return
	}

	ttl := req.TTLSeconds
	if ttl <= 0 || ttl > maxDevTokenTTLSec {
		ttl = maxDevTokenTTLSec
	}
	now := s.clock.Now().UTC()
	exp := now.Add(time.Duration(ttl) * time.Second)

	userTok, err := s.tokenIssuer.IssueUserToken(domain.UserClaims{
		Subject:   subject,
		Role:      role,
		Scopes:    roleScopes,
		ExpiresAt: exp,
	}, now)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed issuing user token"})
		return
	}
	agentTok, err := s.tokenIssuer.IssueAgentToken(domain.AgentClaims{
		AgentID:          agentID,
		AllowedTools:     agentGrant.AllowedTools,
		MaxDelegatedRisk: agentGrant.MaxDelegatedRisk,
		ExpiresAt:        exp,
	}, now)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed issuing agent token"})
		return
	}

	s.audit.Record(domain.AuditEvent{
		Timestamp:   now.Format(time.RFC3339),
		SessionID:   "dev-token-issuer",
		Method:      "tokens/issue",
		UserSubject: subject,
		UserRole:    role,
		AgentID:     agentID,
		Decision:    domain.DecisionAllow,
		Reason:      "Issued short-lived development dual identity tokens",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"user_token":  userTok,
		"agent_token": agentTok,
		"role":        role,
		"agent_id":    agentID,
		"expires_at":  exp.Format(time.RFC3339),
	})
}

func decodeStrictJSON(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func extractBearer(header string) string {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}

func sanitizeHeaderID(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if len(cleaned) > 128 {
		cleaned = cleaned[:128]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, cleaned)
}

func readBoundedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, errBodyTooLarge
		}
		return nil, err
	}
	return data, nil
}

func writeBodyReadError(w http.ResponseWriter, err error) {
	if errors.Is(err, errBodyTooLarge) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
			"allowed":    false,
			"owasp_code": domain.OwaspLLM06,
			"reason":     "Request payload exceeds safety size limit",
		})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"allowed":    false,
		"owasp_code": domain.OwaspLLM03,
		"reason":     "Failed reading HTTP request body",
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
