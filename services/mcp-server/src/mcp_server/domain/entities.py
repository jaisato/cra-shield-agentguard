"""Domain Entities and Aggregate roots for the Enterprise Tools bounded context."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from mcp_server.domain.value_objects import (
    Regulation,
    RiskLevel,
    SpanishNationalId,
    SyntheticIban,
    TenantId,
    ToolName,
)


@dataclass(frozen=True, slots=True)
class KnowledgeDocument:
    """Internal EU regulatory knowledge article."""

    doc_id: str
    title: str
    regulation: str
    summary: str
    tags: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CompliancePolicy:
    """Published corporate security or compliance policy."""

    policy_id: str
    name: str
    version: str
    effective_date: str
    clauses: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CustomerInvoice:
    """Synthetic European customer invoice containing realistic PII fields for filter testing."""

    invoice_id: str
    tenant_id: TenantId
    customer_name: str
    customer_email: str
    national_id: SpanishNationalId
    iban: SyntheticIban
    amount_eur: float
    status: str


@dataclass(frozen=True, slots=True)
class AuditBundle:
    """Privileged compliance export bundle."""

    bundle_id: str
    tenant_id: TenantId
    regulation: Regulation
    record_count: int
    checksum_sha256: str
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    """Metadata and JSON Schema contract describing an MCP tool."""

    name: ToolName
    description: str
    risk_level: RiskLevel
    input_schema: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ToolExecutionResult:
    """Structured domain outcome returned from executing an MCP tool."""

    tool_name: ToolName
    payload: dict[str, Any]
    contains_pii: bool = False
