package store_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/store"
)

func TestMemoryCircuitBreakerEnforcesAllFourLimits(t *testing.T) {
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

	// 1. Identical-call loop breaker trips on 3rd identical call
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

	// 2. Max tool calls per turn (distinct fingerprints)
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

	// 3. Token budget exceeded
	tokReq := domain.CircuitCheckRequest{
		SessionID: "s-tok", UserSubject: "u3", ToolName: "search_kb_docs",
		CallFingerprint: "fp-a", EstimatedTokens: 400, Limits: limits, Now: now,
	}
	if v, _ := s.CheckAndRecord(context.Background(), tokReq); v != nil {
		t.Fatalf("first tok call failed: %+v", v)
	}
	tokReq.CallFingerprint = "fp-b"
	tokReq.EstimatedTokens = 200
	if v, _ := s.CheckAndRecord(context.Background(), tokReq); v == nil || !strings.Contains(v.Reason, "token budget") {
		t.Fatalf("expected token budget deny, got %+v", v)
	}

	// 4. Rate limit RPM exceeded + sliding window expiry after >60s
	rpmReq := domain.CircuitCheckRequest{
		SessionID: "s-rpm", UserSubject: "", ToolName: "search_kb_docs",
		EstimatedTokens: 10, Limits: domain.CircuitBreakersConfig{
			RateLimitRPM: 2, MaxIdenticalCalls: 10, MaxToolCallsPerTurn: 10, MaxTokensPerSession: 1000,
		},
		Now: now,
	}
	_, _ = s.CheckAndRecord(context.Background(), rpmReq)
	_, _ = s.CheckAndRecord(context.Background(), rpmReq)
	if v, _ := s.CheckAndRecord(context.Background(), rpmReq); v == nil || !strings.Contains(v.Reason, "Rate limit") {
		t.Fatalf("expected RPM deny, got %+v", v)
	}
	// Advance past 60s window & 60m session eviction
	rpmReq.Now = now.Add(65 * time.Minute)
	if v, _ := s.CheckAndRecord(context.Background(), rpmReq); v != nil {
		t.Fatalf("expected allowed after window expiration, got %+v", v)
	}

	// Bounded memory eviction (oldest session + rate bucket cleanup)
	bounded := store.NewMemoryCircuitBreakerStoreWithLimit(2)
	for i := 0; i < 4; i++ {
		_, _ = bounded.CheckAndRecord(context.Background(), domain.CircuitCheckRequest{
			SessionID: fmt.Sprintf("cap-%d", i), UserSubject: fmt.Sprintf("user-%d", i),
			ToolName: "search_kb_docs", CallFingerprint: "fp", EstimatedTokens: 10,
			Limits: limits, Now: now.Add(time.Duration(i) * time.Second),
		})
	}
	// Trigger expired rate-bucket pruning (>60s later)
	_, _ = bounded.CheckAndRecord(context.Background(), domain.CircuitCheckRequest{
		SessionID: "cap-fresh", UserSubject: "user-fresh",
		ToolName: "search_kb_docs", CallFingerprint: "fp", EstimatedTokens: 10,
		Limits: limits, Now: now.Add(2 * time.Minute),
	})
	if defCap := store.NewMemoryCircuitBreakerStoreWithLimit(0); defCap == nil {
		t.Fatal("expected default cap store")
	}
}

type fakeRespServer struct {
	ln       net.Listener
	mu       sync.Mutex
	counters map[string]int
	password string
	closed   chan struct{}
}

func startFakeRespServer(t *testing.T, password string) *fakeRespServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &fakeRespServer{
		ln:       ln,
		counters: make(map[string]int),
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
			_, _ = r.ReadString('\n') // $len
			argLine, _ := r.ReadString('\n')
			args = append(args, strings.TrimRight(argLine, "\r\n"))
		}
		if len(args) == 0 {
			return
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "AUTH":
			if len(args) == 2 && args[1] == f.password {
				_, _ = io.WriteString(conn, "+OK\r\n")
			} else {
				_, _ = io.WriteString(conn, "-WRONGPASS invalid password\r\n")
			}
		case "SELECT":
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "PING":
			_, _ = io.WriteString(conn, "+PONG\r\n")
		case "INCRBY":
			delta, _ := strconv.Atoi(args[2])
			f.mu.Lock()
			f.counters[args[1]] += delta
			val := f.counters[args[1]]
			f.mu.Unlock()
			_, _ = fmt.Fprintf(conn, ":%d\r\n", val)
		case "EXPIRE":
			_, _ = io.WriteString(conn, ":1\r\n")
		default:
			_, _ = io.WriteString(conn, "-ERR unknown command\r\n")
		}
	}
}

func TestRedisCircuitBreakerStoreAgainstFakeRESP2Server(t *testing.T) {
	for _, bad := range []string{"http://localhost:6379", "redis://", "redis://localhost:6379/notanumber"} {
		if _, err := store.NewRedisCircuitBreakerStore(bad, time.Second); err == nil {
			t.Errorf("expected parse error for %q", bad)
		}
	}

	fake := startFakeRespServer(t, "secretpass")
	url := fmt.Sprintf("redis://:secretpass@%s/1", fake.ln.Addr().String())
	rs, err := store.NewRedisCircuitBreakerStore(url, 0)
	if err != nil {
		t.Fatalf("new redis store: %v", err)
	}
	if err := rs.Ping(context.Background()); err != nil {
		t.Fatalf("redis ping failed: %v", err)
	}

	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	limits := domain.CircuitBreakersConfig{
		RateLimitRPM:        4,
		MaxIdenticalCalls:   2,
		MaxToolCallsPerTurn: 3,
		MaxTokensPerSession: 400,
	}

	// Calls 1 & 2 succeed, Call 3 trips loop breaker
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

	// Token budget & turn limit & RPM limit checks
	req2 := domain.CircuitCheckRequest{
		SessionID: "r2", UserSubject: "bob", ToolName: "search_kb_docs",
		CallFingerprint: "fp1", EstimatedTokens: 250, Limits: limits, Now: now,
	}
	_, _ = rs.CheckAndRecord(context.Background(), req2)
	req2.CallFingerprint = "fp2"
	if v, _ := rs.CheckAndRecord(context.Background(), req2); v == nil || !strings.Contains(v.Reason, "token budget") {
		t.Fatalf("expected redis token budget 429, got %+v", v)
	}

	// Turn limit on fresh session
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

	// RPM limit on fresh user
	req4 := domain.CircuitCheckRequest{
		SessionID: "r4", UserSubject: "dave", ToolName: "search_kb_docs",
		EstimatedTokens: 10, Limits: domain.CircuitBreakersConfig{
			RateLimitRPM: 1, MaxIdenticalCalls: 10, MaxToolCallsPerTurn: 10, MaxTokensPerSession: 1000,
		}, Now: now,
	}
	_, _ = rs.CheckAndRecord(context.Background(), req4)
	if v, _ := rs.CheckAndRecord(context.Background(), req4); v == nil || !strings.Contains(v.Reason, "Rate limit") {
		t.Fatalf("expected redis RPM limit 429, got %+v", v)
	}

	// Bad auth password returns error
	badAuth, _ := store.NewRedisCircuitBreakerStore(fmt.Sprintf("redis://:wrong@%s/0", fake.ln.Addr().String()), time.Second)
	if err := badAuth.Ping(context.Background()); err == nil {
		t.Fatal("expected WRONGPASS error")
	}

	// Unreachable port returns dial error + default port URL parsing
	deadStore, err := store.NewRedisCircuitBreakerStore("redis://127.0.0.1", 200*time.Millisecond)
	if err != nil {
		t.Fatalf("expected default port redis parse ok, got %v", err)
	}
	if err := deadStore.Ping(context.Background()); err == nil {
		t.Fatal("expected connection error on closed port")
	}
	if _, err := deadStore.CheckAndRecord(context.Background(), req); err == nil {
		t.Fatal("expected CheckAndRecord dial error")
	}

	// Malformed RESP responses: non-PONG, bad prefix, non-integer INCRBY, SELECT error
	for _, reply := range []string{"+NOTPONG\r\n", "$3\r\nfoo\r\n", "\r\n", ":notint\r\n"} {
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
			buf := make([]byte, 256)
			_, _ = c.Read(buf)
			_, _ = io.WriteString(c, resp)
		}(ln, reply)
		rsBad, _ := store.NewRedisCircuitBreakerStore("redis://"+ln.Addr().String()+"/0", time.Second)
		if reply == ":notint\r\n" {
			if _, err := rsBad.CheckAndRecord(context.Background(), req); err == nil {
				t.Errorf("expected INCRBY parse error for %q", reply)
			}
		} else {
			if err := rsBad.Ping(context.Background()); err == nil {
				t.Errorf("expected PING error for %q", reply)
			}
		}
	}
}
