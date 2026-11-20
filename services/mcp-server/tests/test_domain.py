"""Unit tests for the pure Domain Layer of mcp-server (zero framework coupling)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from mcp_server.domain import (
    InvalidInputError,
    ReadonlySqlQuery,
    SpanishNationalId,
    SqlSafetyViolationError,
    SyntheticIban,
    TenantId,
    WebhookTarget,
)

FORBIDDEN_DOMAIN_IMPORTS = {"fastapi", "pydantic", "uvicorn", "httpx", "sqlalchemy", "sqlite3"}


def test_domain_layer_has_zero_infrastructure_or_framework_imports() -> None:
    domain_dir = Path(__file__).resolve().parents[1] / "src" / "mcp_server" / "domain"
    for py_file in domain_dir.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".")[0] for alias in node.names}
                assert names.isdisjoint(FORBIDDEN_DOMAIN_IMPORTS), f"{py_file}: {names}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_pkg = node.module.split(".")[0]
                assert top_pkg not in FORBIDDEN_DOMAIN_IMPORTS, f"{py_file}: {top_pkg}"


def test_tenant_id_normalizes_and_rejects_invalid_values() -> None:
    assert TenantId("  ACME-EU ").value == "acme-eu"
    with pytest.raises(InvalidInputError, match="Invalid tenant_id"):
        TenantId("bad_tenant!")


def test_synthetic_iban_normalizes_spaces_and_rejects_malformed() -> None:
    assert SyntheticIban("es91 2100 0418 4502 0005 1332").value == "ES9121000418450200051332"
    with pytest.raises(InvalidInputError, match="Invalid EU IBAN"):
        SyntheticIban("12345")


def test_spanish_national_id_accepts_dni_and_nie_and_rejects_bad_format() -> None:
    assert SpanishNationalId("12345678z").value == "12345678Z"
    assert SpanishNationalId("x1234567l").value == "X1234567L"
    with pytest.raises(InvalidInputError, match="Invalid Spanish DNI/NIE"):
        SpanishNationalId("INVALID-ID")


def test_readonly_sql_query_allows_select_and_blocks_mutations() -> None:
    query = ReadonlySqlQuery("  SELECT control_id FROM compliance_controls;  ")
    assert query.sql == "SELECT control_id FROM compliance_controls"

    with pytest.raises(InvalidInputError, match="must not be empty"):
        ReadonlySqlQuery("   ")

    with pytest.raises(SqlSafetyViolationError, match="Multiple SQL statements"):
        ReadonlySqlQuery("SELECT 1; SELECT 2")

    with pytest.raises(SqlSafetyViolationError, match="Only SELECT"):
        ReadonlySqlQuery("PRAGMA table_info(compliance_controls)")

    with pytest.raises(SqlSafetyViolationError, match="Forbidden SQL keyword"):
        ReadonlySqlQuery("SELECT * FROM compliance_controls WHERE 1=1 UNION DELETE FROM users")


def test_webhook_target_validates_http_and_https_urls() -> None:
    assert WebhookTarget("https://hooks.example.invalid/cra").url == "https://hooks.example.invalid/cra"
    with pytest.raises(InvalidInputError, match="Invalid webhook URL"):
        WebhookTarget("file:///etc/passwd")
