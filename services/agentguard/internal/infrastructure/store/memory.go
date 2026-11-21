// Package store implements OWASP LLM06 circuit breakers in-memory and over atomic Redis Lua.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// NewMemoryCircuitBreakerStoreWithLimit creates a bounded store with a configurable key cap.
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

// CheckRateLimitOnly enforces sliding-window RPM for non-tool endpoints (tools/list, /v1/sanitize).
func (s *MemoryCircuitBreakerStore) CheckRateLimitOnly(
	_ context.Context,
	userSubject string,
	rpm int,
	now time.Time,
) (*domain.PolicyVerdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nowUTC := now.UTC()
	s.evictExpiredLocked(nowUTC)
	return s.checkAndCommitRPMLocked(userSubject, rpm, nowUTC), nil
}

// CheckAndRecord enforces RPM, identical-call loop breaker, turn cap, and overflow-safe token budget.
func (s *MemoryCircuitBreakerStore) CheckAndRecord(
	_ context.Context,
	req domain.CircuitCheckRequest,
) (*domain.PolicyVerdict, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := req.Now.UTC()
	s.evictExpiredLocked(now)

	rateKey := req.UserSubject
	if rateKey == "" {
		rateKey = req.SessionID
	}
	rpmHits := pruneTimestamps(s.rateBuckets[rateKey], now.Add(-rpmWindow))
	if len(rpmHits) >= req.Limits.RateLimitRPM {
		s.rateBuckets[rateKey] = rpmHits
		return denyLLM06(fmt.Sprintf("Rate limit exceeded (%d requests/min)", req.Limits.RateLimitRPM)), nil
	}

	// Scope session state by (userSubject, sessionID) to prevent cross-user session DoS
	sessKey := scopedSessionKey(req.UserSubject, req.SessionID)
	sess, exists := s.sessions[sessKey]
	if !exists {
		if len(s.sessions) >= s.maxKeys {
			s.evictOldestSessionLocked()
		}
		sess = &sessionState{loopHits: make(map[string][]time.Time)}
		s.sessions[sessKey] = sess
	}
	sess.lastSeen = now

	// Prune stale loop fingerprints so active long-lived sessions never accumulate unbounded keys
	loopCutoff := now.Add(-loopWindow)
	for fp, ts := range sess.loopHits {
		pruned := pruneTimestamps(ts, loopCutoff)
		if len(pruned) == 0 {
			delete(sess.loopHits, fp)
		} else {
			sess.loopHits[fp] = pruned
		}
	}

	// 2. Repeated identical tool-call loop detector
	fpHits := sess.loopHits[req.CallFingerprint]
	if len(fpHits) >= req.Limits.MaxIdenticalCalls {
		return denyLLM06(fmt.Sprintf("Repeated identical tool call loop detected (>%d identical calls to %q)", req.Limits.MaxIdenticalCalls, req.ToolName)), nil
	}

	// 3. Max tool calls per turn window
	turnHits := pruneTimestamps(sess.turnTimestamps, now.Add(-turnWindow))
	if len(turnHits) >= req.Limits.MaxToolCallsPerTurn {
		sess.turnTimestamps = turnHits
		return denyLLM06(fmt.Sprintf("Max tool calls per turn exceeded (%d calls)", req.Limits.MaxToolCallsPerTurn)), nil
	}

	// 4. Overflow-safe per-session token budget check (subtraction prevents int64 wrap-around!)
	if req.EstimatedTokens < 0 || req.EstimatedTokens > req.Limits.MaxTokensPerSession-sess.tokensUsed {
		return denyLLM06(fmt.Sprintf("Session token budget exceeded (limit %d tokens)", req.Limits.MaxTokensPerSession)), nil
	}

	// Commit all counters atomically only after ALL checks succeed
	if _, existed := s.rateBuckets[rateKey]; !existed && len(s.rateBuckets) >= s.maxKeys {
		s.evictOldestRateBucketLocked()
	}
	s.rateBuckets[rateKey] = append(rpmHits, now)
	sess.loopHits[req.CallFingerprint] = append(fpHits, now)
	sess.turnTimestamps = append(turnHits, now)
	sess.tokensUsed += req.EstimatedTokens
	return nil, nil
}

func (s *MemoryCircuitBreakerStore) checkAndCommitRPMLocked(rateKey string, rpm int, now time.Time) *domain.PolicyVerdict {
	if rateKey == "" {
		rateKey = "anonymous"
	}
	hits := pruneTimestamps(s.rateBuckets[rateKey], now.Add(-rpmWindow))
	if len(hits) >= rpm {
		s.rateBuckets[rateKey] = hits
		return denyLLM06(fmt.Sprintf("Rate limit exceeded (%d requests/min)", rpm))
	}
	if _, existed := s.rateBuckets[rateKey]; !existed && len(s.rateBuckets) >= s.maxKeys {
		s.evictOldestRateBucketLocked()
	}
	s.rateBuckets[rateKey] = append(hits, now)
	return nil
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

func (s *MemoryCircuitBreakerStore) evictOldestRateBucketLocked() {
	var oldestKey string
	var oldestTime time.Time
	for k, ts := range s.rateBuckets {
		var latest time.Time
		if len(ts) > 0 {
			latest = ts[len(ts)-1]
		}
		if oldestKey == "" || latest.Before(oldestTime) {
			oldestKey = k
			oldestTime = latest
		}
	}
	if oldestKey != "" {
		delete(s.rateBuckets, oldestKey)
	}
}

func scopedSessionKey(userSubject, sessionID string) string {
	sum := sha256.Sum256([]byte(userSubject + "\x00" + sessionID))
	return hex.EncodeToString(sum[:12])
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
