"""Outbound Infrastructure Adapters seeded with synthetic EU compliance datasets."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections import deque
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
    Regulation,
    SpanishNationalId,
    SyntheticIban,
    TenantId,
    WebhookTarget,
)

_ALLOWED_SQLITE_FUNCTIONS = frozenset({"count", "lower", "upper", "length", "substr", "coalesce"})
_MAX_SQL_ROWS = 100
_SQL_VM_STEP_LIMIT = 5_000
_MAX_WEBHOOK_HISTORY = 100
_MAX_WEBHOOK_PAYLOAD_BYTES = 16_384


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


def _sqlite_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    _db_name: str | None,
    _trigger_name: str | None,
) -> int:
    """Strict SQLite authorizer allowing only SELECT reads on compliance_controls."""
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and arg1 == "compliance_controls":
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in _ALLOWED_SQLITE_FUNCTIONS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


class ReadonlyCatalogSqlRunner:
    """Executes hardened read-only SQL queries against an isolated SQLite compliance catalog."""

    def __init__(self, *, vm_step_limit: int = _SQL_VM_STEP_LIMIT) -> None:
        self._lock = threading.Lock()
        self._vm_step_limit = vm_step_limit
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
        self._conn.set_authorizer(_sqlite_authorizer)

    def execute_readonly(self, query: ReadonlySqlQuery) -> list[dict[str, Any]]:
        steps = 0

        def _progress() -> int:
            nonlocal steps
            steps += 1
            return 1 if steps > 1 else 0

        try:
            with self._lock:
                self._conn.set_progress_handler(_progress, self._vm_step_limit)
                try:
                    cursor = self._conn.execute(query.sql)
                    rows = cursor.fetchmany(_MAX_SQL_ROWS)
                    return [dict(row) for row in rows]
                finally:
                    self._conn.set_progress_handler(None, 0)
        except sqlite3.Error as exc:
            raise InvalidInputError(f"SQL execution failed: {exc}") from exc


class InMemoryAuditExporter:
    """Builds deterministic synthetic compliance audit bundles."""

    def export_bundle(self, tenant_id: TenantId, regulation: Regulation) -> AuditBundle:
        digest = hashlib.sha256(f"{tenant_id.value}:{regulation.value}:2026".encode()).hexdigest()
        return AuditBundle(
            bundle_id=f"AUD-{regulation.value}-{digest[:8].upper()}",
            tenant_id=tenant_id,
            regulation=regulation,
            record_count=12,
            checksum_sha256=digest,
        )


class SafeSimulatedWebhookDispatcher:
    """Thread-safe bounded in-memory webhook recorder (zero external host network egress)."""

    def __init__(self, *, max_history: int = _MAX_WEBHOOK_HISTORY) -> None:
        self._lock = threading.Lock()
        self._events: deque[dict[str, Any]] = deque(maxlen=max_history)

    @property
    def dispatched_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)

    def dispatch(self, target: WebhookTarget, event_payload: dict[str, Any]) -> dict[str, Any]:
        serialized = json.dumps(event_payload, sort_keys=True)
        if len(serialized.encode("utf-8")) > _MAX_WEBHOOK_PAYLOAD_BYTES:
            raise InvalidInputError(
                f"Webhook payload exceeds {_MAX_WEBHOOK_PAYLOAD_BYTES} bytes"
            )
        record = {
            "status": "simulated_dispatched",
            "destination": target.url,
            "payload_keys": sorted(event_payload.keys()),
        }
        with self._lock:
            self._events.append({"url": target.url, "payload": event_payload})
        return record
