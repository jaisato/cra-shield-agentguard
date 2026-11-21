package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/application"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/jwtauth"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/policy"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/store"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/telemetry"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/upstream"
)

var weakProdSecretMarkers = []string{"dev-only", "replace-with", "change-me", "placeholder"}

// SystemClock implements domain.ClockPort returning time.Now().UTC().
type SystemClock struct{}

// Now returns the current UTC timestamp.
func (SystemClock) Now() time.Time { return time.Now().UTC() }

// RuntimeConfig holds environment-driven settings for the AgentGuard PEP microservice.
type RuntimeConfig struct {
	ListenAddr          string
	AppEnv              string
	PolicyPath          string
	UpstreamMcpURL      string
	RedisURL            string
	UserJWTSecret       string
	AgentNHISecret      string
	AllowDevTokenIssuer bool
	RateLimitRPM        string
	MaxTokensPerSession string
	MaxToolCallsPerTurn string
}

// ConfigFromEnv populates RuntimeConfig from standard environment variables.
func ConfigFromEnv() RuntimeConfig {
	port := strings.TrimSpace(os.Getenv("AGENTGUARD_PORT"))
	if port == "" {
		port = "8080"
	}
	appEnv := strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV")))
	if appEnv == "" {
		appEnv = "development"
	}
	policyPath := strings.TrimSpace(os.Getenv("AGENTGUARD_POLICY_PATH"))
	if policyPath == "" {
		policyPath = "./policies/default-policy.yaml"
	}
	upstreamURL := strings.TrimSpace(os.Getenv("MCP_UPSTREAM_URL"))
	if upstreamURL == "" {
		upstreamURL = "http://mcp-server:8001/mcp"
	}

	rawAllowIssuer := strings.ToLower(strings.TrimSpace(os.Getenv("AGENTGUARD_ALLOW_DEV_TOKEN_ISSUER")))
	allowIssuer := rawAllowIssuer == "true" || (rawAllowIssuer == "" && appEnv != "production")

	return RuntimeConfig{
		ListenAddr:          ":" + port,
		AppEnv:              appEnv,
		PolicyPath:          policyPath,
		UpstreamMcpURL:      upstreamURL,
		RedisURL:            strings.TrimSpace(os.Getenv("REDIS_URL")),
		UserJWTSecret:       strings.TrimSpace(os.Getenv("AGENTGUARD_JWT_SECRET")),
		AgentNHISecret:      strings.TrimSpace(os.Getenv("AGENTGUARD_AGENT_SECRET")),
		AllowDevTokenIssuer: allowIssuer,
		RateLimitRPM:        strings.TrimSpace(os.Getenv("AGENTGUARD_RATE_LIMIT_RPM")),
		MaxTokensPerSession: strings.TrimSpace(os.Getenv("AGENTGUARD_MAX_TOKENS_SESSION")),
		MaxToolCallsPerTurn: strings.TrimSpace(os.Getenv("AGENTGUARD_MAX_TOOL_CALLS_TURN")),
	}
}

func containsWeakSecretMarker(secret string) bool {
	lower := strings.ToLower(secret)
	for _, marker := range weakProdSecretMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// BuildHTTPServer wires all Hexagonal adapters and returns a hardened *http.Server.
func BuildHTTPServer(cfg RuntimeConfig) (*http.Server, *Server, error) {
	if strings.EqualFold(cfg.AppEnv, "production") {
		if cfg.AllowDevTokenIssuer {
			return nil, nil, errors.New("refusing to start in production with AGENTGUARD_ALLOW_DEV_TOKEN_ISSUER=true")
		}
		if containsWeakSecretMarker(cfg.UserJWTSecret) || containsWeakSecretMarker(cfg.AgentNHISecret) {
			return nil, nil, errors.New("refusing to start in production with weak/placeholder signing secrets")
		}
	}

	pol, err := policy.LoadFromFile(cfg.PolicyPath, policy.EnvOverrides{
		RateLimitRPM:        cfg.RateLimitRPM,
		MaxTokensPerSession: cfg.MaxTokensPerSession,
		MaxToolCallsPerTurn: cfg.MaxToolCallsPerTurn,
	})
	if err != nil {
		return nil, nil, err
	}

	verifier, err := jwtauth.NewHS256Verifier(cfg.UserJWTSecret, cfg.AgentNHISecret)
	if err != nil {
		return nil, nil, err
	}

	mcpClient, err := upstream.NewHttpMcpClient(cfg.UpstreamMcpURL, 10*time.Second)
	if err != nil {
		return nil, nil, err
	}

	var breakerStore domain.CircuitBreakerStorePort
	if cfg.RedisURL != "" && !strings.EqualFold(cfg.RedisURL, "memory") {
		rs, err := store.NewRedisCircuitBreakerStore(cfg.RedisURL, 2*time.Second)
		if err != nil {
			return nil, nil, err
		}
		breakerStore = rs
	} else {
		breakerStore = store.NewMemoryCircuitBreakerStore()
	}

	auditLog := telemetry.NewRingBufferAuditLog(200)
	metrics := telemetry.NewPrometheusMetrics()
	clock := SystemClock{}

	proxyUC := application.NewProxyMcpRequestUseCase(pol, verifier, breakerStore, mcpClient, auditLog, metrics, clock)
	sanitizeUC := application.NewSanitizeOutputUseCase(pol, verifier, breakerStore, auditLog, metrics, clock)

	api := NewServer(ServerDeps{
		Policy:              pol,
		ProxyUC:             proxyUC,
		SanitizeUC:          sanitizeUC,
		Verifier:            verifier,
		Breakers:            breakerStore,
		Audit:               auditLog,
		Metrics:             metrics,
		TokenIssuer:         verifier,
		AllowDevTokenIssuer: cfg.AllowDevTokenIssuer,
		Clock:               clock,
	})

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           api,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return httpSrv, api, nil
}

// RunHealthcheck probes a local AgentGuard /healthz endpoint (for distroless Docker HEALTHCHECK).
func RunHealthcheck(ctx context.Context, port string) error {
	if port == "" {
		port = "8080"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%s/healthz", port), nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned HTTP %d", resp.StatusCode)
	}
	return nil
}
