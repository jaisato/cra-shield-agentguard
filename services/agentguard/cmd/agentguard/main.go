package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jaisato/cra-shield-agentguard/services/agentguard/internal/infrastructure/httpapi"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe local /healthz endpoint and exit")
	flag.Parse()

	if *healthcheck {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := httpapi.RunHealthcheck(ctx, os.Getenv("AGENTGUARD_PORT")); err != nil {
			log.Printf("healthcheck failed: %v", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	cfg := httpapi.ConfigFromEnv()
	srv, _, err := httpapi.BuildHTTPServer(cfg)
	if err != nil {
		log.Fatalf("agentguard startup error: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("AgentGuard PEP listening on %s (env=%s)", srv.Addr, cfg.AppEnv)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down gracefully", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Fatalf("graceful shutdown failed: %v", err)
		}
	case err := <-errCh:
		log.Fatalf("server error: %v", err)
	}
}
