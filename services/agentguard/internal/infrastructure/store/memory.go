// Package store implements OWASP LLM06 circuit breakers in-memory and over Redis RESP2.
package store

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

const (
	rpmWindow     = 60 * time.Second
	turnWindow    = 10 * time.Second
	loopWindow    = 30 * time.Second
	sessionTTL    = 60 * time.Minute
	maxMemoryKeys = 4096
)

type sessionState struct {
	tokensUsed     int
	turnTimestamps []time.Time
	loopHits       map[string][]time.Time
	lastSeen       time.Time
}

// MemoryCircuitBreakerStore is a bounded, thread-safe in-memory CircuitBreakerStorePort.
type MemoryCircuitBreakerStore struct {
	mu          sync.Mutex
	maxKeys     int
	rateBuckets map[string][]time.Time
	sessions    map[string]*sessionState
}

// NewMemoryCircuitBreakerStore initializes an empty bounded in-memory breaker store.
func NewMemoryCircuitBreakerStore() *MemoryCircuitBreakerStore {
	return NewMemoryCircuitBreakerStoreWithLimit(maxMemoryKeys)
}

// NewMemoryCircuitBreakerStoreWithLimit creates a bounded store with a configurable session cap.
func NewMemoryCircuitBreakerStoreWithLimit(maxKeys int) *MemoryCircuitBreakerStore {
	if maxKeys <= 0 {
		maxKeys = maxMemoryKeys
	}
	return &MemoryCircuitBreakerStore{
		maxKeys:     maxKeys,
		rateBuckets: make(map[string][]time.Time),
		sessions:    make(map[string]*sessionState),
	}
}

// Ping always succeeds for the local in-memory store.
func (s *MemoryCircuitBreakerStore) Ping(_ context.Context) error {
	return nil
}

// CheckAndRecord enforces RPM rate limit, max tool calls per turn, identical-call loop detection,
// and per-session token budget (OWASP LLM06).
func (s *MemoryCircuitBreakerStore) CheckAndRecord(
	_ context.Context,
	req domain.CircuitCheckRequest,
) (*domain.PolicyVerdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := req.Now.UTC()
	s.evictExpiredLocked(now)

	// 1. Sliding-window RPM per human caller
	rateKey := req.UserSubject
	if rateKey == "" {
		rateKey = req.SessionID
	}
	hits := pruneTimestamps(s.rateBuckets[rateKey], now.Add(-rpmWindow))
	if len(hits) >= req.Limits.RateLimitRPM {
		s.rateBuckets[rateKey] = hits
		return denyLLM06(fmt.Sprintf("Rate limit exceeded (%d requests/min)", req.Limits.RateLimitRPM)), nil
	}
	s.rateBuckets[rateKey] = append(hits, now)

	sess, exists := s.sessions[req.SessionID]
	if !exists {
		if len(s.sessions) >= s.maxKeys {
			s.evictOldestSessionLocked()
		}
		sess = &sessionState{loopHits: make(map[string][]time.Time)}
		s.sessions[req.SessionID] = sess
	}
	sess.lastSeen = now

	// 2. Repeated identical tool-call loop detector
	fpHits := pruneTimestamps(sess.loopHits[req.CallFingerprint], now.Add(-loopWindow))
	if len(fpHits) >= req.Limits.MaxIdenticalCalls {
		sess.loopHits[req.CallFingerprint] = fpHits
		return denyLLM06(fmt.Sprintf("Repeated identical tool call loop detected (>%d identical calls to %q)", req.Limits.MaxIdenticalCalls, req.ToolName)), nil
	}

	// 3. Max tool calls per turn window
	turnHits := pruneTimestamps(sess.turnTimestamps, now.Add(-turnWindow))
	if len(turnHits) >= req.Limits.MaxToolCallsPerTurn {
		sess.turnTimestamps = turnHits
		return denyLLM06(fmt.Sprintf("Max tool calls per turn exceeded (%d calls)", req.Limits.MaxToolCallsPerTurn)), nil
	}

	// 4. Per-session token budget
	if sess.tokensUsed+req.EstimatedTokens > req.Limits.MaxTokensPerSession {
		return denyLLM06(fmt.Sprintf("Session token budget exceeded (%d/%d tokens)", sess.tokensUsed+req.EstimatedTokens, req.Limits.MaxTokensPerSession)), nil
	}

	// Commit updated counters only when all checks pass
	sess.loopHits[req.CallFingerprint] = append(fpHits, now)
	sess.turnTimestamps = append(turnHits, now)
	sess.tokensUsed += req.EstimatedTokens
	return nil, nil
}

func (s *MemoryCircuitBreakerStore) evictExpiredLocked(now time.Time) {
	cutoff := now.Add(-sessionTTL)
	for id, st := range s.sessions {
		if st.lastSeen.Before(cutoff) {
			delete(s.sessions, id)
		}
	}
	if len(s.rateBuckets) > s.maxKeys {
		rpmCutoff := now.Add(-rpmWindow)
		for k, ts := range s.rateBuckets {
			pruned := pruneTimestamps(ts, rpmCutoff)
			if len(pruned) == 0 {
				delete(s.rateBuckets, k)
			} else {
				s.rateBuckets[k] = pruned
			}
		}
	}
}

func (s *MemoryCircuitBreakerStore) evictOldestSessionLocked() {
	var oldestKey string
	var oldestTime time.Time
	for k, v := range s.sessions {
		if oldestKey == "" || v.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.lastSeen
		}
	}
	if oldestKey != "" {
		delete(s.sessions, oldestKey)
	}
}

func pruneTimestamps(ts []time.Time, cutoff time.Time) []time.Time {
	idx := 0
	for idx < len(ts) && ts[idx].Before(cutoff) {
		idx++
	}
	if idx == 0 {
		return ts
	}
	remaining := make([]time.Time, len(ts)-idx)
	copy(remaining, ts[idx:])
	return remaining
}

func denyLLM06(reason string) *domain.PolicyVerdict {
	return &domain.PolicyVerdict{
		Allowed:    false,
		HTTPStatus: 429,
		OwaspCode:  domain.OwaspLLM06,
		Reason:     reason,
	}
}
