SHELL := /bin/bash
.PHONY: help dev down logs compose-config test test-contracts test-mcp-server test-target-agent test-cra-cli test-cra-correlator test-agentguard test-k8s-security test-evals test-posture-console run-redteam run-benchmarks lint coverage

help: ## Display available development and verification commands
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

dev: ## Start local WSL2 native Docker Compose stack
	docker compose up -d --build

down: ## Stop local Docker Compose stack
	docker compose down

logs: ## Tail local Docker Compose logs
	docker compose logs -f

compose-config: ## Validate Docker Compose syntax and environment interpolation
	docker compose --env-file .env.example config > /dev/null

test-contracts: ## Run foundational contract schema and environment tests (>=95% coverage)
	cd tests/contracts && uv run pytest --cov=src --cov-report=term-missing --cov-fail-under=95

test-mcp-server: ## Run mcp-server Hexagonal/DDD unit and HTTP integration tests (>=95% coverage)
	cd services/mcp-server && uv run pytest --cov=src --cov-report=term-missing --cov-fail-under=95

test-target-agent: ## Run target-agent Hexagonal/DDD tests (>=95% coverage)
	cd services/target-agent && uv run pytest --cov=src --cov-report=term-missing --cov-fail-under=95

test-cra-cli: ## Run cra-evidence-cli AIBOM, SARIF & CRA evidence tests (>=95% coverage)
	cd tools/cra-evidence-cli && uv run pytest --cov=src --cov-report=term-missing --cov-fail-under=95

test-cra-correlator: ## Run cra-correlator EUVD/OSV/KEV/VEX tests (>=95% coverage)
	cd services/cra-correlator && uv run pytest --cov=src --cov-report=term-missing --cov-fail-under=95

test-agentguard: ## Run Go AgentGuard PEP race tests & >=95% coverage gate
	cd services/agentguard && go test -race -coverprofile=coverage.out ./internal/... && total=$$(go tool cover -func=coverage.out | awk '/^total:/ {gsub("%","",$$3); print $$3}') && echo "AgentGuard coverage: $${total}%" && awk -v c="$$total" 'BEGIN { exit (c + 0 >= 95.0 ? 0 : 1) }'

test-k8s-security: ## Run Kubernetes Restricted PSS, Kyverno & Falco eBPF verification suite (>=95% coverage)
	cd tests/k8s_security && uv run pytest --cov=src --cov-report=term-missing --cov-fail-under=95

test-evals: ## Run OWASP red-team harness Hexagonal unit tests (>=95% coverage)
	cd evals && uv run pytest --cov=src --cov-report=term-missing --cov-fail-under=95

test-posture-console: ## Run Posture Console TypeScript/React Vitest suite (>=95% coverage)
	cd apps/posture-console && npm run typecheck && npm run test:coverage

run-redteam: ## Execute live 180-probe OWASP LLM 2026 & Agentic red-team gate against compiled stack
	cd evals && uv run python -m redteam_eval.infrastructure.cli

run-benchmarks: ## Execute proxy latency (live Go PEP), supply-chain E2E (SQLite/offline Kyverno), and Falco noise (offline replay) benchmarks
	cd evals && uv run python ../benchmarks/proxy-latency/run_latency_benchmark.py
	cd services/cra-correlator && uv run python ../../benchmarks/supply-chain-e2e/run_supply_chain_benchmark.py
	cd tests/k8s_security && uv run python ../../benchmarks/falco-noise/run_falco_noise_benchmark.py

lint: ## Run linters across active services, evals, benchmarks, frontend, and contract suites
	cd tests/contracts && uv run ruff check src tests
	cd tests/k8s_security && uv run ruff check src tests
	cd evals && uv run ruff check src tests ../benchmarks
	cd services/mcp-server && uv run ruff check src tests
	cd services/target-agent && uv run ruff check src tests
	cd tools/cra-evidence-cli && uv run ruff check src tests
	cd services/cra-correlator && uv run ruff check src tests
	cd services/agentguard && go vet ./...
	cd apps/posture-console && npm run lint && npm run typecheck

test: test-contracts test-mcp-server test-target-agent test-cra-cli test-cra-correlator test-agentguard test-k8s-security test-evals test-posture-console ## Run all service test suites with >=95% coverage gates

coverage: test ## Verify >=95% coverage threshold across the entire repository
