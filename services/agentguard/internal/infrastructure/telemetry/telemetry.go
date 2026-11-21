// Package telemetry provides bounded audit ring-buffer storage and Prometheus metrics exposition.
package telemetry

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
)

var latencyBucketsMs = []float64{0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 25.0, 50.0, 100.0}

// RingBufferAuditLog stores up to capacity recent privacy-safe AuditEvents in FIFO order.
type RingBufferAuditLog struct {
	mu       sync.RWMutex
	capacity int
	events   []domain.AuditEvent
}

// NewRingBufferAuditLog creates a bounded thread-safe audit log.
func NewRingBufferAuditLog(capacity int) *RingBufferAuditLog {
	if capacity <= 0 {
		capacity = 200
	}
	return &RingBufferAuditLog{
		capacity: capacity,
		events:   make([]domain.AuditEvent, 0, capacity),
	}
}

// Record appends an AuditEvent, evicting the oldest entry if full.
func (a *RingBufferAuditLog) Record(event domain.AuditEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.events) >= a.capacity {
		copy(a.events, a.events[1:])
		a.events[len(a.events)-1] = event
		return
	}
	a.events = append(a.events, event)
}

// ListRecent returns up to limit most recent events (newest first).
func (a *RingBufferAuditLog) ListRecent(limit int) []domain.AuditEvent {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if limit <= 0 || limit > len(a.events) {
		limit = len(a.events)
	}
	out := make([]domain.AuditEvent, 0, limit)
	for i := len(a.events) - 1; i >= len(a.events)-limit; i-- {
		out = append(out, a.events[i])
	}
	return out
}

type metricKey struct {
	decision string
	owasp    string
	tool     string
}

// PrometheusMetrics tracks AgentGuard decisions, PII redactions, and proxy latency histograms.
type PrometheusMetrics struct {
	mu           sync.RWMutex
	requests     map[metricKey]int64
	piiRedacted  int64
	latencyCount int64
	latencySumMs float64
	bucketCounts []int64
}

// NewPrometheusMetrics initializes zeroed Prometheus metric counters and latency histogram buckets.
func NewPrometheusMetrics() *PrometheusMetrics {
	return &PrometheusMetrics{
		requests:     make(map[metricKey]int64),
		bucketCounts: make([]int64, len(latencyBucketsMs)),
	}
}

// ObserveDecision records a single PEP enforcement outcome and pure proxy overhead latency.
func (m *PrometheusMetrics) ObserveDecision(
	decision domain.Decision,
	owasp domain.OwaspCode,
	tool string,
	latencyMs float64,
	redactedPII int,
) {
	m.mu.Lock()
	defer m.mu.Unlock()

	owaspLabel := string(owasp)
	if owaspLabel == "" {
		owaspLabel = "NONE"
	}
	toolLabel := tool
	if toolLabel == "" {
		toolLabel = "none"
	}
	k := metricKey{decision: string(decision), owasp: owaspLabel, tool: toolLabel}
	m.requests[k]++
	m.piiRedacted += int64(redactedPII)
	m.latencyCount++
	m.latencySumMs += latencyMs
	for i, bound := range latencyBucketsMs {
		if latencyMs <= bound {
			m.bucketCounts[i]++
		}
	}
}

// RenderPrometheus renders metrics in standard Prometheus text exposition format 0.0.4.
func (m *PrometheusMetrics) RenderPrometheus() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var sb strings.Builder
	sb.WriteString("# HELP agentguard_requests_total Total requests evaluated by AgentGuard PEP.\n")
	sb.WriteString("# TYPE agentguard_requests_total counter\n")
	keys := make([]metricKey, 0, len(m.requests))
	for k := range m.requests {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].decision != keys[j].decision {
			return keys[i].decision < keys[j].decision
		}
		if keys[i].owasp != keys[j].owasp {
			return keys[i].owasp < keys[j].owasp
		}
		return keys[i].tool < keys[j].tool
	})
	for _, k := range keys {
		fmt.Fprintf(
			&sb,
			"agentguard_requests_total{decision=%q,owasp_code=%q,tool=%q} %d\n",
			k.decision, k.owasp, k.tool, m.requests[k],
		)
	}

	sb.WriteString("# HELP agentguard_pii_redactions_total Total sensitive PII tokens deterministically redacted.\n")
	sb.WriteString("# TYPE agentguard_pii_redactions_total counter\n")
	fmt.Fprintf(&sb, "agentguard_pii_redactions_total %d\n", m.piiRedacted)

	sb.WriteString("# HELP agentguard_proxy_latency_ms Pure AgentGuard PEP processing overhead in milliseconds.\n")
	sb.WriteString("# TYPE agentguard_proxy_latency_ms histogram\n")
	for i, bound := range latencyBucketsMs {
		fmt.Fprintf(&sb, "agentguard_proxy_latency_ms_bucket{le=\"%.1f\"} %d\n", bound, m.bucketCounts[i])
	}
	fmt.Fprintf(&sb, "agentguard_proxy_latency_ms_bucket{le=\"+Inf\"} %d\n", m.latencyCount)
	fmt.Fprintf(&sb, "agentguard_proxy_latency_ms_sum %.3f\n", m.latencySumMs)
	fmt.Fprintf(&sb, "agentguard_proxy_latency_ms_count %d\n", m.latencyCount)
	return sb.String()
}
