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
    """Single-statement read-only SQL query guarded against destructive DDL/DML."""

    sql: str

    def __post_init__(self) -> None:
        cleaned = self.sql.strip()
        if not cleaned:
            raise InvalidInputError("SQL query must not be empty")
        if ";" in cleaned.rstrip(";"):
            raise SqlSafetyViolationError("Multiple SQL statements are prohibited")
        upper = cleaned.upper()
        if not upper.startswith("SELECT "):
            raise SqlSafetyViolationError("Only SELECT statements are permitted")
        for token in _FORBIDDEN_SQL_TOKENS:
            if re.search(rf"\b{token}\b", upper):
                raise SqlSafetyViolationError(f"Forbidden SQL keyword detected: {token}")
        object.__setattr__(self, "sql", cleaned.rstrip(";"))


@dataclass(frozen=True, slots=True)
class WebhookTarget:
    """Validated HTTP(S) webhook destination URL."""

    url: str

    def __post_init__(self) -> None:
        cleaned = self.url.strip()
        parsed = urlparse(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise InvalidInputError(f"Invalid webhook URL: {self.url!r}")
        object.__setattr__(self, "url", cleaned)
