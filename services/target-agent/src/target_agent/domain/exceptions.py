"""Domain exceptions for the Agentic Orchestration bounded context."""

from __future__ import annotations


class DomainError(Exception):
    """Base domain exception."""


class InvalidPromptError(DomainError):
    """Raised when user input or identity fields violate domain invariants."""


class DailyQuotaExceededError(DomainError):
    """Raised when the daily request budget cap is reached."""


class ToolGatewayError(DomainError):
    """Raised when the downstream MCP gateway fails unexpectedly."""


class LlmProviderError(DomainError):
    """Raised when an upstream LLM provider fails, times out, or returns malformed JSON."""


class PolicyBlockedError(DomainError):
    """Raised when AgentGuard PEP deterministically blocks a tool call or output."""

    def __init__(self, owasp_code: str, reason: str, proxy_latency_ms: float = 0.0) -> None:
        super().__init__(reason)
        self.owasp_code = owasp_code
        self.reason = reason
        self.proxy_latency_ms = proxy_latency_ms
