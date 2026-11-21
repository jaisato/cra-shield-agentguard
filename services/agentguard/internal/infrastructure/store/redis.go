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

const (
	redisPoolSize    = 8
	maxRespLineBytes = 4096
)

// Atomic single-RTT Lua script: validates all 4 OWASP LLM06 thresholds BEFORE mutating any counter,
// and ensures TTL is always set even after a prior partial failure.
const luaCheckAllBreakers = `
local rpm  = tonumber(redis.call('GET', KEYS[1]) or '0')
if rpm >= tonumber(ARGV[1]) then return 'RPM' end
local loop = tonumber(redis.call('GET', KEYS[2]) or '0')
if loop >= tonumber(ARGV[2]) then return 'LOOP' end
local turn = tonumber(redis.call('GET', KEYS[3]) or '0')
if turn >= tonumber(ARGV[3]) then return 'TURN' end
local tok  = tonumber(redis.call('GET', KEYS[4]) or '0')
local est  = tonumber(ARGV[5])
if tok + est > tonumber(ARGV[4]) then return 'TOK' end

redis.call('INCR', KEYS[1])
if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[6])) end
redis.call('INCR', KEYS[2])
if redis.call('TTL', KEYS[2]) < 0 then redis.call('EXPIRE', KEYS[2], tonumber(ARGV[7])) end
redis.call('INCR', KEYS[3])
if redis.call('TTL', KEYS[3]) < 0 then redis.call('EXPIRE', KEYS[3], tonumber(ARGV[8])) end
redis.call('INCRBY', KEYS[4], est)
if redis.call('TTL', KEYS[4]) < 0 then redis.call('EXPIRE', KEYS[4], tonumber(ARGV[9])) end
return 'OK'
`

const luaCheckRPMOnly = `
local rpm = tonumber(redis.call('GET', KEYS[1]) or '0')
if rpm >= tonumber(ARGV[1]) then return 'RPM' end
redis.call('INCR', KEYS[1])
if redis.call('TTL', KEYS[1]) < 0 then redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2])) end
return 'OK'
`

type pooledConn struct {
	conn   net.Conn
	reader *bufio.Reader
}

// RedisCircuitBreakerStore implements CircuitBreakerStorePort using a pooled, zero-dependency
// RESP2 client executing atomic 1-RTT Lua scripts.
type RedisCircuitBreakerStore struct {
	addr     string
	username string
	password string
	db       int
	timeout  time.Duration
	pool     chan *pooledConn
}

// NewRedisCircuitBreakerStore parses redis://[[user]:password@]host[:port][/db] without leaking credentials.
func NewRedisCircuitBreakerStore(redisURL string, timeout time.Duration) (*RedisCircuitBreakerStore, error) {
	u, err := url.Parse(strings.TrimSpace(redisURL))
	if err != nil || u.Scheme != "redis" || u.Hostname() == "" {
		return nil, errors.New("invalid REDIS_URL (expected redis://host:port[/db])")
	}
	port := u.Port()
	if port == "" {
		port = "6379"
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	username := ""
	password := ""
	if u.User != nil {
		username = u.User.Username()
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
		username: username,
		password: password,
		db:       db,
		timeout:  timeout,
		pool:     make(chan *pooledConn, redisPoolSize),
	}, nil
}

// Ping validates Redis connectivity and authentication.
func (r *RedisCircuitBreakerStore) Ping(ctx context.Context) error {
	resp, err := r.runCommand(ctx, "PING")
	if err != nil {
		return err
	}
	if resp != "PONG" {
		return fmt.Errorf("unexpected Redis PING response: %q", resp)
	}
	return nil
}

// CheckRateLimitOnly atomically checks and increments per-user RPM in 1 RTT.
func (r *RedisCircuitBreakerStore) CheckRateLimitOnly(
	ctx context.Context,
	userSubject string,
	rpm int,
	now time.Time,
) (*domain.PolicyVerdict, error) {
	minuteBucket := now.UTC().Unix() / 60
	rateKey := fmt.Sprintf("ag:rpm:%s:%d", scopedSessionKey(userSubject, "rpm"), minuteBucket)
	res, err := r.runCommand(ctx, "EVAL", luaCheckRPMOnly, "1", rateKey, strconv.Itoa(rpm), "65")
	if err != nil {
		return nil, err
	}
	if res == "RPM" {
		return denyLLM06(fmt.Sprintf("Rate limit exceeded (%d requests/min)", rpm)), nil
	}
	return nil, nil
}

// CheckAndRecord enforces all 4 OWASP LLM06 limits atomically in a single Redis Lua EVAL RTT.
func (r *RedisCircuitBreakerStore) CheckAndRecord(
	ctx context.Context,
	req domain.CircuitCheckRequest,
) (*domain.PolicyVerdict, error) {
	// Pre-validate bounds before touching Redis so int64 overflow can never poison Redis INCRBY
	if req.EstimatedTokens < 0 || req.EstimatedTokens > req.Limits.MaxTokensPerSession {
		return denyLLM06(fmt.Sprintf("Session token budget exceeded (limit %d tokens)", req.Limits.MaxTokensPerSession)), nil
	}

	nowUnix := req.Now.UTC().Unix()
	scopedSess := scopedSessionKey(req.UserSubject, req.SessionID)
	rateKey := fmt.Sprintf("ag:rpm:%s:%d", scopedSessionKey(req.UserSubject, "rpm"), nowUnix/60)
	loopKey := fmt.Sprintf("ag:loop:%s:%s:%d", scopedSess, req.CallFingerprint, nowUnix/30)
	turnKey := fmt.Sprintf("ag:turn:%s:%d", scopedSess, nowUnix/10)
	tokKey := fmt.Sprintf("ag:tok:%s", scopedSess)

	res, err := r.runCommand(
		ctx,
		"EVAL",
		luaCheckAllBreakers,
		"4",
		rateKey, loopKey, turnKey, tokKey,
		strconv.Itoa(req.Limits.RateLimitRPM),
		strconv.Itoa(req.Limits.MaxIdenticalCalls),
		strconv.Itoa(req.Limits.MaxToolCallsPerTurn),
		strconv.Itoa(req.Limits.MaxTokensPerSession),
		strconv.Itoa(req.EstimatedTokens),
		"65", "35", "15", "3600",
	)
	if err != nil {
		return nil, err
	}

	switch res {
	case "OK":
		return nil, nil
	case "RPM":
		return denyLLM06(fmt.Sprintf("Rate limit exceeded (%d requests/min)", req.Limits.RateLimitRPM)), nil
	case "LOOP":
		return denyLLM06(fmt.Sprintf("Repeated identical tool call loop detected (>%d identical calls to %q)", req.Limits.MaxIdenticalCalls, req.ToolName)), nil
	case "TURN":
		return denyLLM06(fmt.Sprintf("Max tool calls per turn exceeded (%d calls)", req.Limits.MaxToolCallsPerTurn)), nil
	case "TOK":
		return denyLLM06(fmt.Sprintf("Session token budget exceeded (limit %d tokens)", req.Limits.MaxTokensPerSession)), nil
	default:
		return nil, fmt.Errorf("unexpected Redis circuit breaker status: %q", res)
	}
}

func (r *RedisCircuitBreakerStore) runCommand(ctx context.Context, args ...string) (string, error) {
	// Try a pooled connection first; if stale, fall back to a fresh dial once.
	if pc := r.borrowConn(); pc != nil {
		resp, err := r.execWithDeadline(ctx, pc, args...)
		if err == nil {
			r.returnConn(pc)
			return resp, nil
		}
		_ = pc.conn.Close()
	}

	pc, err := r.dial(ctx)
	if err != nil {
		return "", err
	}
	resp, err := r.execWithDeadline(ctx, pc, args...)
	if err != nil {
		_ = pc.conn.Close()
		return "", err
	}
	r.returnConn(pc)
	return resp, nil
}

func (r *RedisCircuitBreakerStore) borrowConn() *pooledConn {
	select {
	case pc := <-r.pool:
		return pc
	default:
		return nil
	}
}

func (r *RedisCircuitBreakerStore) returnConn(pc *pooledConn) {
	select {
	case r.pool <- pc:
	default:
		_ = pc.conn.Close()
	}
}

func (r *RedisCircuitBreakerStore) computeDeadline(ctx context.Context) time.Time {
	d := time.Now().Add(r.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(d) {
		return ctxDeadline
	}
	return d
}

func (r *RedisCircuitBreakerStore) dial(ctx context.Context) (*pooledConn, error) {
	dialer := &net.Dialer{Timeout: r.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", r.addr)
	if err != nil {
		return nil, err
	}
	pc := &pooledConn{conn: conn, reader: bufio.NewReaderSize(conn, 4096)}

	if r.password != "" {
		var authErr error
		if r.username != "" {
			_, authErr = r.execWithDeadline(ctx, pc, "AUTH", r.username, r.password)
		} else {
			_, authErr = r.execWithDeadline(ctx, pc, "AUTH", r.password)
		}
		if authErr != nil {
			_ = conn.Close()
			return nil, authErr
		}
	}
	if r.db > 0 {
		if _, err := r.execWithDeadline(ctx, pc, "SELECT", strconv.Itoa(r.db)); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return pc, nil
}

func (r *RedisCircuitBreakerStore) execWithDeadline(ctx context.Context, pc *pooledConn, args ...string) (string, error) {
	_ = pc.conn.SetDeadline(r.computeDeadline(ctx))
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
	if _, err := io.WriteString(pc.conn, sb.String()); err != nil {
		return "", err
	}
	return readRESPReply(pc.reader)
}

func readRESPReply(reader *bufio.Reader) (string, error) {
	line, err := readBoundedLine(reader)
	if err != nil {
		return "", err
	}
	if len(line) == 0 {
		return "", errors.New("empty RESP response")
	}
	switch line[0] {
	case '+', ':':
		return line[1:], nil
	case '-':
		return "", fmt.Errorf("redis error: %s", line[1:])
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 || n > maxRespLineBytes {
			return "", errors.New("invalid RESP bulk string length")
		}
		buf := make([]byte, n+2) // payload + CRLF
		if _, err := io.ReadFull(reader, buf); err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	default:
		return "", fmt.Errorf("unsupported RESP reply prefix: %q", line[:1])
	}
}

func readBoundedLine(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return "", err
		}
		buf = append(buf, frag...)
		if len(buf) > maxRespLineBytes {
			return "", errors.New("RESP reply line exceeded safety bound")
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}
