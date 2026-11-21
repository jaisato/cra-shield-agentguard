package upstream_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/upstream"
)

func TestHttpMcpClientForwardNoRedirectsAndSizeCap(t *testing.T) {
	if _, err := upstream.NewHttpMcpClient("ftp://invalid", time.Second); err == nil {
		t.Fatal("expected invalid scheme error")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/huge":
			_, _ = w.Write([]byte(strings.Repeat("x", (2<<20)+10)))
		}
	}))
	defer srv.Close()

	client, err := upstream.NewHttpMcpClient(srv.URL+"/ok", 0)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	body, status, err := client.Forward(context.Background(), []byte(`{"jsonrpc":"2.0","method":"ping"}`))
	if err != nil || status != 200 || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("forward ok failed: status=%d err=%v body=%s", status, err, string(body))
	}

	// Does NOT follow redirects
	redirClient, _ := upstream.NewHttpMcpClient(srv.URL+"/redirect", time.Second)
	_, status, err = redirClient.Forward(context.Background(), []byte(`{}`))
	if err != nil || status != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got %d err=%v", status, err)
	}

	// Rejects responses exceeding 2 MiB & unreachable host error
	hugeClient, _ := upstream.NewHttpMcpClient(srv.URL+"/huge", time.Second)
	if _, _, err := hugeClient.Forward(context.Background(), []byte(`{}`)); err == nil {
		t.Fatal("expected oversized response error")
	}
	deadClient, _ := upstream.NewHttpMcpClient("http://127.0.0.1:1/mcp", 200*time.Millisecond)
	if _, _, err := deadClient.Forward(context.Background(), []byte(`{}`)); err == nil {
		t.Fatal("expected dial error on closed port")
	}
}
