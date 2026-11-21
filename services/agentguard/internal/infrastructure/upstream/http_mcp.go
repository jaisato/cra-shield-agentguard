// Package upstream forwards authorized MCP JSON-RPC 2.0 calls to the internal MCP server.
package upstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxResponseBytes = 2 << 20 // 2 MiB bounded upstream response

// HttpMcpClient implements domain.McpUpstreamPort over HTTP without following redirects.
type HttpMcpClient struct {
	targetURL string
	client    *http.Client
}

// NewHttpMcpClient creates a hardened HTTP forwarder targeting the internal MCP server endpoint.
func NewHttpMcpClient(targetURL string, timeout time.Duration) (*HttpMcpClient, error) {
	cleaned := strings.TrimSpace(targetURL)
	if !strings.HasPrefix(cleaned, "http://") && !strings.HasPrefix(cleaned, "https://") {
		return nil, fmt.Errorf("invalid upstream MCP URL %q", targetURL)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &HttpMcpClient{
		targetURL: cleaned,
		client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Forward transmits a validated JSON-RPC 2.0 payload to the upstream MCP server.
func (c *HttpMcpClient) Forward(ctx context.Context, payload []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, 0, err
	}
	if len(body) > maxResponseBytes {
		return nil, 0, errors.New("upstream MCP response exceeded 2 MiB safety cap")
	}
	return body, resp.StatusCode, nil
}
