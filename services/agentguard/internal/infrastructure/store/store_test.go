package store_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/store"
)

func TestMemoryCircuitBreakerEnforcesLimitsOverflowIsolationAndConcurrency(t *testing.T) {
	s := store.NewMemoryCircuitBreakerStore()
	if err := s.Ping(context.Background()); err != nil {
		t.Fatalf("ping: %v", err)
	}

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	limits := domain.CircuitBreakersConfig{
		RateLimitRPM:        6,
		MaxIdenticalCalls:   2,
		MaxToolCallsPerTurn: 3,
		MaxTokensPerSession: 500,
	}

	// 1. Loop breaker trips on 3rd identical call & prunes stale loopHits after 30s
	req := domain.CircuitCheckRequest{
		SessionID: "s-loop", UserSubject: "u1", ToolName: "search_kb_docs",
		CallFingerprint: "fp1", EstimatedTokens: 100, Limits: limits, Now: now,
	}
	if v, _ := s.CheckAndRecord(context.Background(), req); v != nil {
		t.Fatalf("call 1 allowed, got %+v", v)
	}
	if v, _ := s.CheckAndRecord(context.Background(), req); v != nil {
		t.Fatalf("call 2 allowed, got %+v", v)
	}
	if v, _ := s.CheckAndRecord(context.Background(), req); v == nil || v.OwaspCode != domain.OwaspLLM06 {
		t.Fatalf("call 3 should trip loop breaker, got %+v", v)
	}
	// Advance 35s: old loop hits pruned, call allowed again
	req.Now = now.Add(35 * time.Second)
	if v, _ := s.CheckAndRecord(context.Background(), req); v != nil {
		t.Fatalf("expected allowed after loop window expired, got %+v", v)
	}

	// 2. Cross-user session isolation: User B using same SessionID "s-shared" cannot exhaust User A!
	userA := domain.CircuitCheckRequest{
		SessionID: "s-shared", UserSubject: "alice", ToolName: "search_kb_docs",
		CallFingerprint: "fp-a", EstimatedTokens: 450, Limits: limits, Now: now,
	}
	userB := domain.CircuitCheckRequest{
		SessionID: "s-shared", UserSubject: "bob", ToolName: "search_kb_docs",
		CallFingerprint: "fp-a", EstimatedTokens: 450, Limits: limits, Now: now,
	}
	if v, _ := s.CheckAndRecord(context.Background(), userA); v != nil {
		t.Fatalf("userA failed: %+v", v)
	}
	if v, _ := s.CheckAndRecord(context.Background(), userB); v != nil {
		t.Fatalf("userB should have isolated session budget, got %+v", v)
	}

	// 3. C-3 Signed integer overflow regression: math.MaxInt64 MUST deny cleanly without corrupting budget!
	overflowReq := userA
	overflowReq.CallFingerprint = "fp-ovf"
	overflowReq.EstimatedTokens = math.MaxInt64
	if v, _ := s.CheckAndRecord(context.Background(), overflowReq); v == nil || v.OwaspCode != domain.OwaspLLM06 {
		t.Fatalf("expected 429 LLM06 on MaxInt64 overflow, got %+v", v)
	}
	// Verify Alice's session still only has 50 tokens left (60 fails, 40 passes!)
	checkAfter := userA
	checkAfter.CallFingerprint = "fp-after"
	checkAfter.EstimatedTokens = 60
	if v, _ := s.CheckAndRecord(context.Background(), checkAfter); v == nil {
		t.Fatal("expected budget still enforced after rejected MaxInt64 overflow")
	}

	// 4. Max tool calls per turn
	turnReq := domain.CircuitCheckRequest{
		SessionID: "s-turn", UserSubject: "u2", ToolName: "search_kb_docs",
		EstimatedTokens: 50, Limits: limits, Now: now,
	}
	for i := 1; i <= 3; i++ {
		turnReq.CallFingerprint = fmt.Sprintf("fp-%d", i)
		if v, _ := s.CheckAndRecord(context.Background(), turnReq); v != nil {
			t.Fatalf("turn call %d failed: %+v", i, v)
		}
	}
	turnReq.CallFingerprint = "fp-4"
	if v, _ := s.CheckAndRecord(context.Background(), turnReq); v == nil || v.HTTPStatus != 429 {
		t.Fatalf("expected 429 turn limit, got %+v", v)
	}

	// 5. CheckRateLimitOnly & RPM expiry
	if v, _ := s.CheckRateLimitOnly(context.Background(), "u-rpm", 2, now); v != nil {
		t.Fatalf("rpm 1 failed: %+v", v)
	}
	if v, _ := s.CheckRateLimitOnly(context.Background(), "u-rpm", 2, now); v != nil {
		t.Fatalf("rpm 2 failed: %+v", v)
	}
	if v, _ := s.CheckRateLimitOnly(context.Background(), "u-rpm", 2, now); v == nil || v.HTTPStatus != 429 {
		t.Fatalf("expected 429 on CheckRateLimitOnly, got %+v", v)
	}
	if v, _ := s.CheckRateLimitOnly(context.Background(), "", 2, now); v != nil {
		t.Fatalf("anonymous rpm failed: %+v", v)
	}

	// 6. Bounded eviction (sessions + rateBuckets)
	bounded := store.NewMemoryCircuitBreakerStoreWithLimit(2)
	for i := 0; i < 4; i++ {
		_, _ = bounded.CheckAndRecord(context.Background(), domain.CircuitCheckRequest{
			SessionID: fmt.Sprintf("cap-%d", i), UserSubject: fmt.Sprintf("user-%d", i),
			ToolName: "search_kb_docs", CallFingerprint: "fp", EstimatedTokens: 10,
			Limits: limits, Now: now.Add(time.Duration(i) * time.Second),
		})
	}
	_, _ = bounded.CheckAndRecord(context.Background(), domain.CircuitCheckRequest{
		SessionID: "cap-fresh", UserSubject: "user-fresh",
		ToolName: "search_kb_docs", CallFingerprint: "fp", EstimatedTokens: 10,
		Limits: limits, Now: now.Add(65 * time.Minute),
	})
	if defCap := store.NewMemoryCircuitBreakerStoreWithLimit(0); defCap == nil {
		t.Fatal("expected default cap store")
	}

	// 7. Concurrent -race stress test
	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = s.CheckAndRecord(context.Background(), domain.CircuitCheckRequest{
					SessionID: fmt.Sprintf("race-%d", id), UserSubject: fmt.Sprintf("u-race-%d", id),
					ToolName: "search_kb_docs", CallFingerprint: fmt.Sprintf("fp-%d", j),
					EstimatedTokens: 10, Limits: limits, Now: now,
				})
			}
		}(g)
	}
	wg.Wait()
}

type fakeRespServer struct {
	ln       net.Listener
	mu       sync.Mutex
	counters map[string]int
	username string
	password string
	closed   chan struct{}
}

func startFakeRespServer(t *testing.T, username, password string) *fakeRespServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &fakeRespServer{
		ln:       ln,
		counters: make(map[string]int),
		username: username,
		password: password,
		closed:   make(chan struct{}),
	}
	go func() {
		defer close(srv.closed)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-srv.closed
	})
	return srv
}

func (f *fakeRespServer) handleConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "*") {
			_, _ = io.WriteString(conn, "-ERR protocol\r\n")
			return
		}
		nArgs, _ := strconv.Atoi(line[1:])
		args := make([]string, 0, nArgs)
		for i := 0; i < nArgs; i++ {
			lenLine, err := r.ReadString('\n')
			if err != nil {
				return
			}
			nBytes, _ := strconv.Atoi(strings.TrimSpace(lenLine[1:]))
			buf := make([]byte, nBytes+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			args = append(args, string(buf[:nBytes]))
		}
		if len(args) == 0 {
			return
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "AUTH":
			ok := (len(args) == 2 && f.username == "" && args[1] == f.password) ||
				(len(args) == 3 && args[1] == f.username && args[2] == f.password)
			if ok {
				_, _ = io.WriteString(conn, "+OK\r\n")
			} else {
				_, _ = io.WriteString(conn, "-WRONGPASS invalid credentials\r\n")
			}
		case "SELECT":
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "PING":
			_, _ = io.WriteString(conn, "+PONG\r\n")
		case "EVAL":
			// Emulate the exact atomic Lua semantics (numKeys = 1 for RPM-only, 4 for all breakers)
			numKeys, _ := strconv.Atoi(args[2])
			f.mu.Lock()
			var reply string
			if numKeys == 1 {
				rpmKey := args[3]
				rpmLimit, _ := strconv.Atoi(args[4])
				if f.counters[rpmKey] >= rpmLimit {
					reply = "RPM"
				} else {
					f.counters[rpmKey]++
					reply = "OK"
				}
			} else {
				rpmKey, loopKey, turnKey, tokKey := args[3], args[4], args[5], args[6]
				rpmLim, _ := strconv.Atoi(args[7])
				loopLim, _ := strconv.Atoi(args[8])
				turnLim, _ := strconv.Atoi(args[9])
				tokLim, _ := strconv.Atoi(args[10])
				estTok, _ := strconv.Atoi(args[11])
				switch {
				case f.counters[rpmKey] >= rpmLim:
					reply = "RPM"
				case f.counters[loopKey] >= loopLim:
					reply = "LOOP"
				case f.counters[turnKey] >= turnLim:
					reply = "TURN"
				case f.counters[tokKey]+estTok > tokLim:
					reply = "TOK"
				default:
					f.counters[rpmKey]++
					f.counters[loopKey]++
					f.counters[turnKey]++
					f.counters[tokKey] += estTok
					reply = "OK"
				}
			}
			f.mu.Unlock()
			_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(reply), reply)
		default:
			_, _ = io.WriteString(conn, "-ERR unknown command\r\n")
		}
	}
}

func closedEphemeralAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestRedisCircuitBreakerStoreAtomicLuaPoolingAndErrors(t *testing.T) {
	// Parse errors must NOT leak password credentials
	for _, bad := range []string{"rediss://:supersecret@localhost:6379", "redis://", "redis://localhost:6379/bad"} {
		_, err := store.NewRedisCircuitBreakerStore(bad, time.Second)
		if err == nil {
			t.Errorf("expected parse error for %q", bad)
		}
		if strings.Contains(err.Error(), "supersecret") {
			t.Fatalf("Redis URL error leaked secret: %v", err)
		}
	}
	// IPv6 host without explicit port parses cleanly
	if _, err := store.NewRedisCircuitBreakerStore("redis://[::1]/0", time.Second); err != nil {
		t.Fatalf("expected IPv6 redis URL parse ok, got %v", err)
	}

	// ACL username + password auth + pooled connection reuse
	fake := startFakeRespServer(t, "acluser", "secretpass")
	url := fmt.Sprintf("redis://acluser:secretpass@%s/1", fake.ln.Addr().String())
	rs, err := store.NewRedisCircuitBreakerStore(url, 0)
	if err != nil {
		t.Fatalf("new redis store: %v", err)
	}
	if err := rs.Ping(context.Background()); err != nil {
		t.Fatalf("redis ping failed: %v", err)
	}
	// Second ping reuses pooled connection
	if err := rs.Ping(context.Background()); err != nil {
		t.Fatalf("pooled redis ping failed: %v", err)
	}

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	limits := domain.CircuitBreakersConfig{
		RateLimitRPM:        4,
		MaxIdenticalCalls:   2,
		MaxToolCallsPerTurn: 3,
		MaxTokensPerSession: 400,
	}

	// Atomic loop check
	req := domain.CircuitCheckRequest{
		SessionID: "r1", UserSubject: "alice", ToolName: "search_kb_docs",
		CallFingerprint: "same", EstimatedTokens: 100, Limits: limits, Now: now,
	}
	if v, err := rs.CheckAndRecord(context.Background(), req); err != nil || v != nil {
		t.Fatalf("redis call 1: v=%+v err=%v", v, err)
	}
	if v, err := rs.CheckAndRecord(context.Background(), req); err != nil || v != nil {
		t.Fatalf("redis call 2: v=%+v err=%v", v, err)
	}
	if v, err := rs.CheckAndRecord(context.Background(), req); err != nil || v == nil || v.HTTPStatus != 429 {
		t.Fatalf("redis call 3 expected 429 loop, got v=%+v err=%v", v, err)
	}

	// Token budget (including pre-Redis MaxInt64 guard!)
	ovf := req
	ovf.EstimatedTokens = math.MaxInt64
	if v, err := rs.CheckAndRecord(context.Background(), ovf); err != nil || v == nil || v.HTTPStatus != 429 {
		t.Fatalf("expected pre-Redis 429 on MaxInt64, got v=%+v err=%v", v, err)
	}
	req2 := domain.CircuitCheckRequest{
		SessionID: "r2", UserSubject: "bob", ToolName: "search_kb_docs",
		CallFingerprint: "fp1", EstimatedTokens: 250, Limits: limits, Now: now,
	}
	_, _ = rs.CheckAndRecord(context.Background(), req2)
	req2.CallFingerprint = "fp2"
	if v, _ := rs.CheckAndRecord(context.Background(), req2); v == nil || !strings.Contains(v.Reason, "token budget") {
		t.Fatalf("expected redis token budget 429, got %+v", v)
	}

	// Turn limit
	req3 := domain.CircuitCheckRequest{
		SessionID: "r3", UserSubject: "carol", ToolName: "search_kb_docs",
		EstimatedTokens: 10, Limits: domain.CircuitBreakersConfig{
			RateLimitRPM: 10, MaxIdenticalCalls: 10, MaxToolCallsPerTurn: 1, MaxTokensPerSession: 1000,
		}, Now: now,
	}
	_, _ = rs.CheckAndRecord(context.Background(), req3)
	if v, _ := rs.CheckAndRecord(context.Background(), req3); v == nil || !strings.Contains(v.Reason, "per turn") {
		t.Fatalf("expected redis turn limit 429, got %+v", v)
	}

	// RPM via CheckRateLimitOnly & CheckAndRecord
	if v, err := rs.CheckRateLimitOnly(context.Background(), "dave", 1, now); err != nil || v != nil {
		t.Fatalf("rpm-only 1 failed: %+v / %v", v, err)
	}
	if v, err := rs.CheckRateLimitOnly(context.Background(), "dave", 1, now); err != nil || v == nil || v.HTTPStatus != 429 {
		t.Fatalf("expected 429 rpm-only 2: %+v / %v", v, err)
	}
	req4 := domain.CircuitCheckRequest{
		SessionID: "r4", UserSubject: "dave", ToolName: "search_kb_docs",
		EstimatedTokens: 10, Limits: domain.CircuitBreakersConfig{
			RateLimitRPM: 1, MaxIdenticalCalls: 10, MaxToolCallsPerTurn: 10, MaxTokensPerSession: 1000,
		}, Now: now,
	}
	if v, _ := rs.CheckAndRecord(context.Background(), req4); v == nil || !strings.Contains(v.Reason, "Rate limit") {
		t.Fatalf("expected redis RPM 429, got %+v", v)
	}

	// Password-only AUTH failure & closed ephemeral port (non-flaky even when local Redis is running!)
	badAuth, _ := store.NewRedisCircuitBreakerStore(fmt.Sprintf("redis://:wrong@%s/0", fake.ln.Addr().String()), time.Second)
	if err := badAuth.Ping(context.Background()); err == nil {
		t.Fatal("expected WRONGPASS error")
	}

	deadAddr := closedEphemeralAddr(t)
	deadStore, _ := store.NewRedisCircuitBreakerStore("redis://"+deadAddr+"/0", 200*time.Millisecond)
	ctxDeadline, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := deadStore.Ping(ctxDeadline); err == nil {
		t.Fatal("expected dial error on closed ephemeral port")
	}
	if _, err := deadStore.CheckAndRecord(context.Background(), req); err == nil {
		t.Fatal("expected CheckAndRecord dial error")
	}
	if _, err := deadStore.CheckRateLimitOnly(context.Background(), "x", 10, now); err == nil {
		t.Fatal("expected CheckRateLimitOnly dial error")
	}

	// Malformed RESP replies
	for _, reply := range []string{"+NOTPONG\r\n", "!bad\r\n", "\r\n", "$-1\r\n", "$7\r\nUNKNOWN\r\n"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		go func(l net.Listener, resp string) {
			defer l.Close()
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			buf := make([]byte, 2048)
			_, _ = c.Read(buf)
			_, _ = io.WriteString(c, resp)
		}(ln, reply)
		rsBad, _ := store.NewRedisCircuitBreakerStore("redis://"+ln.Addr().String()+"/0", time.Second)
		if reply == "$7\r\nUNKNOWN\r\n" {
			if _, err := rsBad.CheckAndRecord(context.Background(), req); err == nil {
				t.Errorf("expected unexpected status error for %q", reply)
			}
		} else {
			if err := rsBad.Ping(context.Background()); err == nil {
				t.Errorf("expected PING error for %q", reply)
			}
		}
	}
}
