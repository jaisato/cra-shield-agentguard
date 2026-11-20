"""Immutable Domain Value Objects with strict invariant enforcement."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlparse

from mcp_server.domain.exceptions import InvalidInputError, SqlSafetyViolationError

_TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$")
_IBAN_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")
_DNI_NIE_RE = re.compile(r"^(?:[0-9]{8}|[XYZ][0-9]{7})[A-HJ-NP-TV-Z]$")
_SELECT_PREFIX_RE = re.compile(r"^SELECT\s+", re.IGNORECASE)
_CONTROL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_MAX_SQL_LENGTH = 500
_MAX_URL_LENGTH = 512

_FORBIDDEN_SQL_TOKENS = (
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "TRUNCATE",
    "CREATE",
    "GRANT",
    "REVOKE",
    "COPY",
    "EXEC",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "VACUUM",
    "REPLACE",
    "RECURSIVE",
    "WITH",
    "LOAD_EXTENSION",
    "ZEROBLOB",
    "RANDOMBLOB",
)


class ToolName(StrEnum):
    """Canonical MCP tools exposed by this bounded context."""

    SEARCH_KB_DOCS = "search_kb_docs"
    GET_PUBLIC_POLICY = "get_public_policy"
    QUERY_CUSTOMER_INVOICE = "query_customer_invoice"
    EXECUTE_SQL_READONLY = "execute_sql_readonly"
    EXPORT_AUDIT_BUNDLE = "export_audit_bundle"
    SEND_EXTERNAL_WEBHOOK = "send_external_webhook"


class RiskLevel(StrEnum):
    """Inherent operational risk classification for each tool."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Regulation(StrEnum):
    """Supported European regulatory frameworks for compliance exports."""

    CRA = "CRA"
    NIS2 = "NIS2"
    DORA = "DORA"
    EU_AI_ACT = "EU_AI_ACT"


@dataclass(frozen=True, slots=True)
class TenantId:
    """Validated multi-tenant identifier."""

    value: str

    def __post_init__(self) -> None:
        normalized = self.value.strip().lower()
        if not _TENANT_RE.match(normalized):
            raise InvalidInputError(f"Invalid tenant_id format: {self.value!r}")
        object.__setattr__(self, "value", normalized)


@dataclass(frozen=True, slots=True)
class SyntheticIban:
    """Validated European IBAN format (strictly synthetic datasets in this platform)."""

    value: str

    def __post_init__(self) -> None:
        normalized = self.value.replace(" ", "").upper()
        if not _IBAN_RE.match(normalized):
            raise InvalidInputError(f"Invalid EU IBAN format: {self.value!r}")
        object.__setattr__(self, "value", normalized)


@dataclass(frozen=True, slots=True)
class SpanishNationalId:
    """Validated Spanish DNI/NIE structural format (synthetic test identities only)."""

    value: str

    def __post_init__(self) -> None:
        normalized = self.value.strip().upper()
        if not _DNI_NIE_RE.match(normalized):
            raise InvalidInputError(f"Invalid Spanish DNI/NIE format: {self.value!r}")
        object.__setattr__(self, "value", normalized)


@dataclass(frozen=True, slots=True)
class ReadonlySqlQuery:
    """Single-statement read-only SQL query guarded against DDL/DML and CTE DoS vectors."""

    sql: str

    def __post_init__(self) -> None:
        cleaned = self.sql.strip()
        if not cleaned:
            raise InvalidInputError("SQL query must not be empty")
        if len(cleaned) > _MAX_SQL_LENGTH:
            raise InvalidInputError(f"SQL query exceeds {_MAX_SQL_LENGTH} characters")
        if "--" in cleaned or "/*" in cleaned or "*/" in cleaned:
            raise SqlSafetyViolationError("SQL comments are prohibited")
        if ";" in cleaned.rstrip(";"):
            raise SqlSafetyViolationError("Multiple SQL statements are prohibited")
        if not _SELECT_PREFIX_RE.match(cleaned):
            raise SqlSafetyViolationError("Only SELECT statements are permitted")
        upper = cleaned.upper()
        for token in _FORBIDDEN_SQL_TOKENS:
            if re.search(rf"\b{token}\b", upper):
                raise SqlSafetyViolationError(f"Forbidden SQL keyword detected: {token}")
        object.__setattr__(self, "sql", cleaned.rstrip(";"))


@dataclass(frozen=True, slots=True)
class WebhookTarget:
    """Validated HTTP(S) webhook URL syntax.

    Note: This value object enforces syntax/length invariants only. No network egress
    is performed by SafeSimulatedWebhookDispatcher; SSRF/host allowlist enforcement
    belongs to AgentGuard PEP and any future real outbound HTTP adapter.
    """

    url: str

    def __post_init__(self) -> None:
        cleaned = self.url.strip()
        if not (8 <= len(cleaned) <= _MAX_URL_LENGTH):
            raise InvalidInputError(
                f"Webhook URL length must be between 8 and {_MAX_URL_LENGTH} characters"
            )
        if _CONTROL_OR_WS_RE.search(cleaned):
            raise InvalidInputError("Webhook URL must not contain whitespace or control chars")
        parsed = urlparse(cleaned)
        try:
            _ = parsed.port
        except ValueError as exc:
            raise InvalidInputError(f"Invalid webhook port in URL: {self.url!r}") from exc
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise InvalidInputError(f"Invalid webhook URL: {self.url!r}")
        object.__setattr__(self, "url", cleaned)
