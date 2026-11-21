// Package jwtauth provides zero-dependency RFC 7519 HS256 JWT verification and dev token issuance
// using distinct cryptographic signing keys for human principals and Non-Human Identity (NHI) agents.
package jwtauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

const (
	minSecretLen = 32
	maxClockSkew = int64(5) // 5-second clock skew tolerance for iat/nbf
	userIssuer   = "cra-shield-auth"
	agentIssuer  = "cra-shield-nhi"
)

type jwtHeader struct {
	Alg  string   `json:"alg"`
	Typ  string   `json:"typ"`
	Crit []string `json:"crit,omitempty"`
}

type userTokenPayload struct {
	Iss    string   `json:"iss"`
	Typ    string   `json:"token_use"`
	Sub    string   `json:"sub"`
	Role   string   `json:"role"`
	Scopes []string `json:"scopes"`
	Iat    int64    `json:"iat"`
	Nbf    int64    `json:"nbf,omitempty"`
	Exp    int64    `json:"exp"`
}

type agentTokenPayload struct {
	Iss              string           `json:"iss"`
	Typ              string           `json:"token_use"`
	AgentID          string           `json:"agent_id"`
	AllowedTools     []string         `json:"allowed_tools"`
	MaxDelegatedRisk domain.RiskLevel `json:"max_delegated_risk"`
	Iat              int64            `json:"iat"`
	Nbf              int64            `json:"nbf,omitempty"`
	Exp              int64            `json:"exp"`
}

// HS256Verifier implements TokenVerifierPort and TokenIssuerPort with separate human & NHI keys.
type HS256Verifier struct {
	userSecret  []byte
	agentSecret []byte
}

// NewHS256Verifier validates secret length (>=32 bytes) and domain separation (userSecret != agentSecret).
func NewHS256Verifier(userSecret, agentSecret string) (*HS256Verifier, error) {
	if len(userSecret) < minSecretLen {
		return nil, fmt.Errorf("user JWT secret must be at least %d characters", minSecretLen)
	}
	if len(agentSecret) < minSecretLen {
		return nil, fmt.Errorf("agent NHI secret must be at least %d characters", minSecretLen)
	}
	if userSecret == agentSecret {
		return nil, errors.New("user JWT secret and agent NHI secret must be distinct")
	}
	return &HS256Verifier{
		userSecret:  []byte(userSecret),
		agentSecret: []byte(agentSecret),
	}, nil
}

// IssueUserToken signs a short-lived human caller JWT (used by tests and gated dev issuer).
func (v *HS256Verifier) IssueUserToken(claims domain.UserClaims, now time.Time) (string, error) {
	if strings.TrimSpace(claims.Subject) == "" || strings.TrimSpace(claims.Role) == "" {
		return "", errors.New("subject and role are required")
	}
	if !claims.ExpiresAt.After(now) {
		return "", errors.New("token expiration must be in the future")
	}
	iat := now.UTC().Unix()
	payload := userTokenPayload{
		Iss:    userIssuer,
		Typ:    "user",
		Sub:    claims.Subject,
		Role:   strings.ToLower(strings.TrimSpace(claims.Role)),
		Scopes: claims.Scopes,
		Iat:    iat,
		Nbf:    iat,
		Exp:    claims.ExpiresAt.UTC().Unix(),
	}
	return signHS256(payload, v.userSecret)
}

// IssueAgentToken signs a short-lived Non-Human Identity (NHI) agent token.
func (v *HS256Verifier) IssueAgentToken(claims domain.AgentClaims, now time.Time) (string, error) {
	if strings.TrimSpace(claims.AgentID) == "" {
		return "", errors.New("agent_id is required")
	}
	if !claims.ExpiresAt.After(now) {
		return "", errors.New("token expiration must be in the future")
	}
	iat := now.UTC().Unix()
	payload := agentTokenPayload{
		Iss:              agentIssuer,
		Typ:              "agent",
		AgentID:          strings.TrimSpace(claims.AgentID),
		AllowedTools:     claims.AllowedTools,
		MaxDelegatedRisk: claims.MaxDelegatedRisk,
		Iat:              iat,
		Nbf:              iat,
		Exp:              claims.ExpiresAt.UTC().Unix(),
	}
	return signHS256(payload, v.agentSecret)
}

// VerifyUserToken verifies signature, algorithm HS256, issuer, token_use, iat, nbf, and expiry.
func (v *HS256Verifier) VerifyUserToken(token string, now time.Time) (domain.UserClaims, error) {
	payloadBytes, err := verifyHS256(token, v.userSecret)
	if err != nil {
		return domain.UserClaims{}, err
	}
	var p userTokenPayload
	if err := json.Unmarshal(payloadBytes, &p); err != nil {
		return domain.UserClaims{}, errors.New("malformed user token claims")
	}
	if p.Iss != userIssuer || p.Typ != "user" {
		return domain.UserClaims{}, errors.New("invalid user token issuer or token_use")
	}
	if strings.TrimSpace(p.Sub) == "" || strings.TrimSpace(p.Role) == "" {
		return domain.UserClaims{}, errors.New("missing subject or role in user token")
	}
	if err := validateTemporalClaims(p.Iat, p.Nbf, p.Exp, now.UTC().Unix()); err != nil {
		return domain.UserClaims{}, err
	}
	return domain.UserClaims{
		Subject:   p.Sub,
		Role:      p.Role,
		Scopes:    p.Scopes,
		ExpiresAt: time.Unix(p.Exp, 0).UTC(),
	}, nil
}

// VerifyAgentToken verifies signature, algorithm HS256, NHI issuer, token_use, iat, nbf, and expiry.
func (v *HS256Verifier) VerifyAgentToken(token string, now time.Time) (domain.AgentClaims, error) {
	payloadBytes, err := verifyHS256(token, v.agentSecret)
	if err != nil {
		return domain.AgentClaims{}, err
	}
	var p agentTokenPayload
	if err := json.Unmarshal(payloadBytes, &p); err != nil {
		return domain.AgentClaims{}, errors.New("malformed agent NHI token claims")
	}
	if p.Iss != agentIssuer || p.Typ != "agent" {
		return domain.AgentClaims{}, errors.New("invalid agent NHI token issuer or token_use")
	}
	if strings.TrimSpace(p.AgentID) == "" {
		return domain.AgentClaims{}, errors.New("missing agent_id in NHI token")
	}
	if err := validateTemporalClaims(p.Iat, p.Nbf, p.Exp, now.UTC().Unix()); err != nil {
		return domain.AgentClaims{}, err
	}
	return domain.AgentClaims{
		AgentID:          p.AgentID,
		AllowedTools:     p.AllowedTools,
		MaxDelegatedRisk: p.MaxDelegatedRisk,
		ExpiresAt:        time.Unix(p.Exp, 0).UTC(),
	}, nil
}

func validateTemporalClaims(iat, nbf, exp, nowUnix int64) error {
	if iat <= 0 {
		return errors.New("missing or invalid iat claim")
	}
	if iat > nowUnix+maxClockSkew {
		return errors.New("token issued in the future")
	}
	if nbf > 0 && nbf > nowUnix+maxClockSkew {
		return errors.New("token not yet valid (nbf)")
	}
	if exp <= iat {
		return errors.New("token exp must be after iat")
	}
	if exp <= nowUnix {
		return errors.New("token expired")
	}
	return nil
}

func signHS256(payload any, secret []byte) (string, error) {
	headerBytes, _ := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerBytes) + "." + enc.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	sig := enc.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

func verifyHS256(token string, secret []byte) ([]byte, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid JWT segment count")
	}
	enc := base64.RawURLEncoding
	headerBytes, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid JWT header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil || hdr.Alg != "HS256" {
		return nil, errors.New("unsupported or invalid JWT algorithm (only HS256 permitted)")
	}
	if len(hdr.Crit) > 0 {
		return nil, errors.New("unsupported critical JWT header extensions (crit)")
	}
	providedSig, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid JWT signature encoding")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expectedSig := mac.Sum(nil)
	if !hmac.Equal(providedSig, expectedSig) {
		return nil, errors.New("JWT signature verification failed")
	}
	payloadBytes, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid JWT payload encoding")
	}
	return payloadBytes, nil
}
