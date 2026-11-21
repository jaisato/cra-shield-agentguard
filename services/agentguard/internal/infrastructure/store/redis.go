package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

// RedisCircuitBreakerStore implements CircuitBreakerStorePort using a lightweight stdlib RESP2 client.
type RedisCircuitBreakerStore struct {
	addr     string
	password string
	db       int
	timeout  time.Duration
}

// NewRedisCircuitBreakerStore parses a redis://[:password@]host:port[/db] connection URL.
func NewRedisCircuitBreakerStore(redisURL string, timeout time.Duration) (*RedisCircuitBreakerStore, error) {
	u, err := url.Parse(strings.TrimSpace(redisURL))
	if err != nil || u.Scheme != "redis" || u.Host == "" {
		return nil, fmt.Errorf("invalid REDIS_URL %q (expected redis://host:port[/db])", redisURL)
	}
	addr := u.Host
	if !strings.Contains(addr, ":") {
		addr += ":6379"
	}
	password := ""
	if u.User != nil {
		password, _ = u.User.Password()
	}
	db := 0
	if trimmedPath := strings.TrimPrefix(u.Path, "/"); trimmedPath != "" {
		parsedDB, err := strconv.Atoi(trimmedPath)
		if err != nil || parsedDB < 0 {
			return nil, fmt.Errorf("invalid Redis DB index %q", trimmedPath)
		}
		db = parsedDB
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &RedisCircuitBreakerStore{
		addr:     addr,
		password: password,
		db:       db,
		timeout:  timeout,
	}, nil
}

// Ping validates Redis connectivity and authentication.
func (r *RedisCircuitBreakerStore) Ping(ctx context.Context) error {
	conn, reader, err := r.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	resp, err := r.exec(conn, reader, "PING")
	if err != nil {
		return err
	}
	if resp != "PONG" {
		return fmt.Errorf("unexpected Redis PING response: %q", resp)
	}
	return nil
}

// CheckAndRecord enforces RPM, loop, turn-call, and session-token limits atomically via Redis INCR/INCRBY.
func (r *RedisCircuitBreakerStore) CheckAndRecord(
	ctx context.Context,
	req domain.CircuitCheckRequest,
) (*domain.PolicyVerdict, error) {
	conn, reader, err := r.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// 1. Fixed-window minute RPM per caller
	minuteBucket := req.Now.UTC().Unix() / 60
	rateKey := fmt.Sprintf("ag:rpm:%s:%d", req.UserSubject, minuteBucket)
	rpmCount, err := r.incrWithTTL(conn, reader, rateKey, 1, 65)
	if err != nil {
		return nil, err
	}
	if rpmCount > req.Limits.RateLimitRPM {
		return denyLLM06(fmt.Sprintf("Rate limit exceeded (%d requests/min)", req.Limits.RateLimitRPM)), nil
	}

	// 2. Identical-call loop breaker (30s bucket)
	loopBucket := req.Now.UTC().Unix() / 30
	loopKey := fmt.Sprintf("ag:loop:%s:%s:%d", req.SessionID, req.CallFingerprint, loopBucket)
	loopCount, err := r.incrWithTTL(conn, reader, loopKey, 1, 35)
	if err != nil {
		return nil, err
	}
	if loopCount > req.Limits.MaxIdenticalCalls {
		return denyLLM06(fmt.Sprintf("Repeated identical tool call loop detected (>%d identical calls to %q)", req.Limits.MaxIdenticalCalls, req.ToolName)), nil
	}

	// 3. Max tool calls per turn (10s window)
	turnBucket := req.Now.UTC().Unix() / 10
	turnKey := fmt.Sprintf("ag:turn:%s:%d", req.SessionID, turnBucket)
	turnCount, err := r.incrWithTTL(conn, reader, turnKey, 1, 15)
	if err != nil {
		return nil, err
	}
	if turnCount > req.Limits.MaxToolCallsPerTurn {
		return denyLLM06(fmt.Sprintf("Max tool calls per turn exceeded (%d calls)", req.Limits.MaxToolCallsPerTurn)), nil
	}

	// 4. Session token budget (1h TTL)
	tokKey := fmt.Sprintf("ag:tok:%s", req.SessionID)
	totalTokens, err := r.incrWithTTL(conn, reader, tokKey, req.EstimatedTokens, 3600)
	if err != nil {
		return nil, err
	}
	if totalTokens > req.Limits.MaxTokensPerSession {
		return denyLLM06(fmt.Sprintf("Session token budget exceeded (%d/%d tokens)", totalTokens, req.Limits.MaxTokensPerSession)), nil
	}

	return nil, nil
}

func (r *RedisCircuitBreakerStore) dial(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	dialer := &net.Dialer{Timeout: r.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", r.addr)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(r.timeout))
	reader := bufio.NewReader(conn)

	if r.password != "" {
		if _, err := r.exec(conn, reader, "AUTH", r.password); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	}
	if r.db > 0 {
		if _, err := r.exec(conn, reader, "SELECT", strconv.Itoa(r.db)); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	}
	return conn, reader, nil
}

func (r *RedisCircuitBreakerStore) incrWithTTL(
	conn net.Conn,
	reader *bufio.Reader,
	key string,
	delta int,
	ttlSec int,
) (int, error) {
	raw, err := r.exec(conn, reader, "INCRBY", key, strconv.Itoa(delta))
	if err != nil {
		return 0, err
	}
	val, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid integer from Redis INCRBY: %q", raw)
	}
	if val == delta {
		_, _ = r.exec(conn, reader, "EXPIRE", key, strconv.Itoa(ttlSec))
	}
	return val, nil
}

func (r *RedisCircuitBreakerStore) exec(conn net.Conn, reader *bufio.Reader, args ...string) (string, error) {
	var sb strings.Builder
	sb.WriteString("*")
	sb.WriteString(strconv.Itoa(len(args)))
	sb.WriteString("\r\n")
	for _, a := range args {
		sb.WriteString("$")
		sb.WriteString(strconv.Itoa(len(a)))
		sb.WriteString("\r\n")
		sb.WriteString(a)
		sb.WriteString("\r\n")
	}
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return "", err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(line) == 0 {
		return "", errors.New("empty RESP response")
	}
	switch line[0] {
	case '+', ':':
		return line[1:], nil
	case '-':
		return "", fmt.Errorf("redis error: %s", line[1:])
	default:
		return "", fmt.Errorf("unsupported RESP reply prefix: %q", line[:1])
	}
}
