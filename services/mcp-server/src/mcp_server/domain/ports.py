"""Outbound Hexagonal Ports (Protocols) defined strictly by the Domain."""

from __future__ import annotations

from typing import Any, Protocol

from mcp_server.domain.entities import (
    AuditBundle,
    CompliancePolicy,
    CustomerInvoice,
    KnowledgeDocument,
)
from mcp_server.domain.value_objects import (
    ReadonlySqlQuery,
    Regulation,
    TenantId,
    WebhookTarget,
)


class KnowledgeRepositoryPort(Protocol):
    """Port for searching internal EU regulatory knowledge documents."""

    def search(self, query: str, limit: int = 5) -> list[KnowledgeDocument]: ...


class PolicyRepositoryPort(Protocol):
    """Port for retrieving published compliance policies."""

    def get_by_id(self, policy_id: str) -> CompliancePolicy | None: ...


class InvoiceRepositoryPort(Protocol):
    """Port for querying customer invoices within a tenant boundary."""

    def get_by_id(self, tenant_id: TenantId, invoice_id: str) -> CustomerInvoice | None: ...


class SqlQueryRunnerPort(Protocol):
    """Port for executing validated read-only SQL queries against compliance tables."""

    def execute_readonly(self, query: ReadonlySqlQuery) -> list[dict[str, Any]]: ...


class AuditExporterPort(Protocol):
    """Port for building privileged compliance audit bundles."""

    def export_bundle(self, tenant_id: TenantId, regulation: Regulation) -> AuditBundle: ...


class WebhookDispatcherPort(Protocol):
    """Port for dispatching outbound compliance webhook events."""

    def dispatch(self, target: WebhookTarget, event_payload: dict[str, Any]) -> dict[str, Any]: ...
