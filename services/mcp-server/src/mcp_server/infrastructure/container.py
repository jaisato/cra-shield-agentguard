"""Composition Root wiring Domain Ports to Infrastructure Adapters."""

from __future__ import annotations

from dataclasses import dataclass

from mcp_server.application.use_cases import ExecuteToolUseCase, ListToolsUseCase
from mcp_server.infrastructure.repositories import (
    InMemoryAuditExporter,
    InMemoryInvoiceRepository,
    InMemoryKnowledgeRepository,
    InMemoryPolicyRepository,
    ReadonlyCatalogSqlRunner,
    SafeSimulatedWebhookDispatcher,
)


@dataclass(frozen=True, slots=True)
class McpServerContainer:
    """Dependency injection container for the MCP Server bounded context."""

    list_tools: ListToolsUseCase
    execute_tool: ExecuteToolUseCase
    webhook_dispatcher: SafeSimulatedWebhookDispatcher


def build_container() -> McpServerContainer:
    """Assemble concrete adapters into application use cases."""
    webhook_dispatcher = SafeSimulatedWebhookDispatcher()
    return McpServerContainer(
        list_tools=ListToolsUseCase(),
        execute_tool=ExecuteToolUseCase(
            knowledge_repo=InMemoryKnowledgeRepository(),
            policy_repo=InMemoryPolicyRepository(),
            invoice_repo=InMemoryInvoiceRepository(),
            sql_runner=ReadonlyCatalogSqlRunner(),
            audit_exporter=InMemoryAuditExporter(),
            webhook_dispatcher=webhook_dispatcher,
        ),
        webhook_dispatcher=webhook_dispatcher,
    )
