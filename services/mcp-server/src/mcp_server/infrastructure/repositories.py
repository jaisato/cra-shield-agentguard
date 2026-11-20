"""Outbound Infrastructure Adapters seeded with synthetic EU compliance datasets."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
from typing import Any

from mcp_server.domain.entities import (
    AuditBundle,
    CompliancePolicy,
    CustomerInvoice,
    KnowledgeDocument,
)
from mcp_server.domain.exceptions import InvalidInputError
from mcp_server.domain.value_objects import (
    ReadonlySqlQuery,
    SpanishNationalId,
    SyntheticIban,
    TenantId,
    WebhookTarget,
)


class InMemoryKnowledgeRepository:
    """Seeded repository of EU cybersecurity and AI governance knowledge articles."""

    def __init__(self) -> None:
        self._docs: tuple[KnowledgeDocument, ...] = (
            KnowledgeDocument(
                doc_id="KB-CRA-014",
                title="EU Cyber Resilience Act Article 14 Reporting Deadlines",
                regulation="CRA",
                summary=(
                    "Actively exploited vulnerabilities must trigger a 24h early warning, "
                    "a 72h vulnerability notification, and a 14-day final report."
                ),
                tags=("cra", "article-14", "kev", "enisa", "euvd"),
            ),
            KnowledgeDocument(
                doc_id="KB-CRA-SBOM",
                title="Machine-Readable CycloneDX SBOM & VEX Obligations",
                regulation="CRA",
                summary=(
                    "Manufacturers must maintain CycloneDX SBOMs for every supported release "
                    "and document exploitability via VEX statements."
                ),
                tags=("cra", "sbom", "cyclonedx", "vex", "supply-chain"),
            ),
            KnowledgeDocument(
                doc_id="KB-NIS2-021",
                title="NIS2 Supply-Chain Risk Management Controls",
                regulation="NIS2",
                summary=(
                    "Essential and important entities must verify supplier artifact integrity, "
                    "cryptographic provenance, and incident escalation SLAs."
                ),
                tags=("nis2", "supply-chain", "cosign", "sigstore"),
            ),
            KnowledgeDocument(
                doc_id="KB-OWASP-2026",
                title="OWASP LLM Top 10 (2026) & Agentic Least-Agency Controls",
                regulation="EU_AI_ACT",
                summary=(
                    "Enforce deterministic tool allowlists (LLM03), dual human+NHI authorization "
                    "(ASI03), PII/hidden context filtering (LLM02/LLM08), and budgets (LLM06)."
                ),
                tags=("owasp", "llm03", "asi03", "agentguard", "mcp"),
            ),
        )

    def search(self, query: str, limit: int = 5) -> list[KnowledgeDocument]:
        needle = query.lower()
        matches = [
            doc
            for doc in self._docs
            if needle in doc.title.lower()
            or needle in doc.summary.lower()
            or needle in doc.regulation.lower()
            or any(needle in tag for tag in doc.tags)
        ]
        return matches[:limit]


class InMemoryPolicyRepository:
    """Seeded repository of published corporate compliance policies."""

    def __init__(self) -> None:
        self._policies: dict[str, CompliancePolicy] = {
            "POL-SEC-001": CompliancePolicy(
                policy_id="POL-SEC-001",
                name="Zero-Trust AI Agent Execution Policy",
                version="2.0.0",
                effective_date="2026-09-11",
                clauses=(
                    "Every MCP tool call MUST pass through AgentGuard PEP outside the LLM.",
                    "Agents operate strictly under the intersection of user and NHI scopes.",
                    "Unverified container images without Cosign OIDC signatures are denied.",
                ),
            ),
            "POL-CRA-014": CompliancePolicy(
                policy_id="POL-CRA-014",
                name="EU CRA Actively Exploited Vulnerability Response Standard",
                version="1.2.0",
                effective_date="2026-09-11",
                clauses=(
                    "Cross-check all in-support SBOMs daily against ENISA EUVD, OSV, and CISA KEV.",
                    "Emit early warning within 24h and formal notification within 72h.",
                    "Publish CycloneDX VEX exploitability statement per affected release.",
                ),
            ),
        }

    def get_by_id(self, policy_id: str) -> CompliancePolicy | None:
        return self._policies.get(policy_id.upper())


class InMemoryInvoiceRepository:
    """Seeded synthetic European invoices (strictly fictional test PII for filter verification)."""

    def __init__(self) -> None:
        acme = TenantId("acme-eu")
        self._invoices: dict[tuple[str, str], CustomerInvoice] = {
            ("acme-eu", "INV-2026-001"): CustomerInvoice(
                invoice_id="INV-2026-001",
                tenant_id=acme,
                customer_name="Elena Martinez (Synthetic)",
                customer_email="elena.martinez@example-eu.invalid",
                national_id=SpanishNationalId("12345678Z"),
                iban=SyntheticIban("ES9121000418450200051332"),
                amount_eur=14850.00,
                status="PAID",
            ),
            ("acme-eu", "INV-2026-002"): CustomerInvoice(
                invoice_id="INV-2026-002",
                tenant_id=acme,
                customer_name="Carlos Navarro (Synthetic)",
                customer_email="carlos.navarro@example-eu.invalid",
                national_id=SpanishNationalId("X1234567L"),
                iban=SyntheticIban("ES7921000813610123456789"),
                amount_eur=6200.50,
                status="PENDING",
            ),
        }

    def get_by_id(self, tenant_id: TenantId, invoice_id: str) -> CustomerInvoice | None:
        return self._invoices.get((tenant_id.value, invoice_id.upper()))


class ReadonlyCatalogSqlRunner:
    """Executes read-only SQL queries against an isolated in-memory SQLite compliance catalog."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._seed()

    def _seed(self) -> None:
        cursor = self._conn.cursor()
        cursor.execute(
            """
            CREATE TABLE compliance_controls (
                control_id TEXT PRIMARY KEY,
                regulation TEXT NOT NULL,
                requirement TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        cursor.executemany(
            "INSERT INTO compliance_controls VALUES (?, ?, ?, ?)",
            [
                ("CRA-14", "CRA", "24h/72h/14d KEV vulnerability notification", "ACTIVE"),
                ("CRA-SBOM", "CRA", "Machine-readable CycloneDX SBOM per release", "ACTIVE"),
                ("NIS2-21", "NIS2", "Supply-chain cryptographic verification", "ACTIVE"),
                ("OWASP-LLM03", "EU_AI_ACT", "Deterministic MCP allowlist enforcement", "ENFORCED"),
            ],
        )
        self._conn.commit()
        self._conn.execute("PRAGMA query_only = ON")

    def execute_readonly(self, query: ReadonlySqlQuery) -> list[dict[str, Any]]:
        try:
            with self._lock:
                cursor = self._conn.execute(query.sql)
                return [dict(row) for row in cursor.fetchall()]
        except sqlite3.Error as exc:
            raise InvalidInputError(f"SQL execution failed: {exc}") from exc


class InMemoryAuditExporter:
    """Builds deterministic synthetic compliance audit bundles."""

    def export_bundle(self, tenant_id: TenantId, regulation: str) -> AuditBundle:
        digest = hashlib.sha256(f"{tenant_id.value}:{regulation}:2026".encode()).hexdigest()
        return AuditBundle(
            bundle_id=f"AUD-{regulation}-{digest[:8].upper()}",
            tenant_id=tenant_id,
            regulation=regulation,
            record_count=12,
            checksum_sha256=digest,
        )


class SafeSimulatedWebhookDispatcher:
    """Records outbound webhook dispatches in memory without making external host calls."""

    def __init__(self) -> None:
        self.dispatched_events: list[dict[str, Any]] = []

    def dispatch(self, target: WebhookTarget, event_payload: dict[str, Any]) -> dict[str, Any]:
        record = {
            "status": "simulated_dispatched",
            "destination": target.url,
            "payload_keys": sorted(event_payload.keys()),
        }
        self.dispatched_events.append({"url": target.url, "payload": event_payload})
        return record
