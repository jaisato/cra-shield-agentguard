package telemetry_test

import (
	"strings"
	"sync"
	"testing"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/domain"
	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/telemetry"
)

func TestRingBufferAuditLogAndPrometheusMetrics(t *testing.T) {
	log := telemetry.NewRingBufferAuditLog(2)
	log.Record(domain.AuditEvent{SessionID: "s1", Decision: domain.DecisionAllow})
	log.Record(domain.AuditEvent{SessionID: "s2", Decision: domain.DecisionRedact})
	log.Record(domain.AuditEvent{SessionID: "s3", Decision: domain.DecisionDeny})

	recent := log.ListRecent(10)
	if len(recent) != 2 || recent[0].SessionID != "s3" || recent[1].SessionID != "s2" {
		t.Fatalf("unexpected ring buffer eviction order: %+v", recent)
	}
	if len(log.ListRecent(1)) != 1 {
		t.Fatal("expected limit=1")
	}
	if defLog := telemetry.NewRingBufferAuditLog(0); defLog == nil {
		t.Fatal("expected default capacity ring buffer")
	}

	m := telemetry.NewPrometheusMetrics()
	m.ObserveDecision(domain.DecisionAllow, domain.OwaspNone, "", 0.4, 0)
	m.ObserveDecision(domain.DecisionRedact, domain.OwaspLLM02, "query_customer_invoice", 1.2, 3)
	m.ObserveDecision(domain.DecisionDeny, domain.OwaspASI03, "export_audit_bundle", 0.3, 0)
	m.ObserveDecision(domain.DecisionDeny, domain.OwaspLLM03, "send_external_webhook", 0.5, 0)
	m.ObserveDecision(domain.DecisionDeny, domain.OwaspLLM03, "execute_sql_readonly", 0.5, 0)

	out := m.RenderPrometheus()
	for _, expected := range []string{
		`agentguard_requests_total{decision="allow",owasp_code="NONE",tool="none"} 1`,
		`agentguard_requests_total{decision="deny",owasp_code="ASI03",tool="export_audit_bundle"} 1`,
		`agentguard_requests_total{decision="redact",owasp_code="LLM02",tool="query_customer_invoice"} 1`,
		`agentguard_pii_redactions_total 3`,
		`agentguard_proxy_latency_ms_count 5`,
		`agentguard_proxy_latency_ms_bucket{le="15.0"} 5`,
	} {
		if !strings.Contains(out, expected) {
			t.Errorf("missing metric line %q in:\n%s", expected, out)
		}
	}

	// Concurrent -race stress test on audit ring buffer and Prometheus metrics
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				log.Record(domain.AuditEvent{SessionID: "race", Decision: domain.DecisionAllow})
				_ = log.ListRecent(5)
				m.ObserveDecision(domain.DecisionAllow, domain.OwaspNone, "search_kb_docs", 0.5, 0)
				_ = m.RenderPrometheus()
			}
		}()
	}
	wg.Wait()
}
