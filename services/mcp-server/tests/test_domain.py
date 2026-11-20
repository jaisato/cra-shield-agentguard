"""Unit tests for the pure Domain Layer & Hexagonal Architecture import boundaries."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from mcp_server.domain import (
    InvalidInputError,
    ReadonlySqlQuery,
    Regulation,
    SpanishNationalId,
    SqlSafetyViolationError,
    SyntheticIban,
    TenantId,
    WebhookTarget,
)

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "mcp_server"
FORBIDDEN_FRAMEWORK_PKGS = {"fastapi", "pydantic", "uvicorn", "httpx", "sqlalchemy", "sqlite3"}


def _collect_imports(directory: Path) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    for py_file in directory.glob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.append((py_file, alias.name))
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.append((py_file, node.module))
    return found


def test_domain_layer_respects_hexagonal_dependency_rule() -> None:
    for py_file, module in _collect_imports(SRC_ROOT / "domain"):
        top_pkg = module.split(".")[0]
        assert top_pkg not in FORBIDDEN_FRAMEWORK_PKGS, f"{py_file}: forbidden import {module}"
        assert not module.startswith("mcp_server.application"), f"{py_file}: imports application"
        assert not module.startswith(
            "mcp_server.infrastructure"
        ), f"{py_file}: imports infrastructure"


def test_application_layer_respects_hexagonal_dependency_rule() -> None:
    for py_file, module in _collect_imports(SRC_ROOT / "application"):
        top_pkg = module.split(".")[0]
        assert top_pkg not in FORBIDDEN_FRAMEWORK_PKGS, f"{py_file}: forbidden import {module}"
        assert not module.startswith(
            "mcp_server.infrastructure"
        ), f"{py_file}: imports infrastructure"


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


def test_regulation_enum_members() -> None:
    assert {r.value for r in Regulation} == {"CRA", "NIS2", "DORA", "EU_AI_ACT"}


def test_readonly_sql_query_allows_multiline_select_and_blocks_dos_and_mutations() -> None:
    query = ReadonlySqlQuery("  SELECT\n  control_id FROM compliance_controls;  ")
    assert query.sql == "SELECT\n  control_id FROM compliance_controls"

    with pytest.raises(InvalidInputError, match="must not be empty"):
        ReadonlySqlQuery("   ")

    with pytest.raises(InvalidInputError, match="exceeds 500"):
        ReadonlySqlQuery("SELECT " + "a" * 500)

    with pytest.raises(SqlSafetyViolationError, match="comments are prohibited"):
        ReadonlySqlQuery("SELECT 1 -- comment")

    with pytest.raises(SqlSafetyViolationError, match="comments are prohibited"):
        ReadonlySqlQuery("SELECT /* hidden */ 1")

    with pytest.raises(SqlSafetyViolationError, match="Multiple SQL statements"):
        ReadonlySqlQuery("SELECT 1; SELECT 2")

    with pytest.raises(SqlSafetyViolationError, match="Only SELECT"):
        ReadonlySqlQuery("PRAGMA table_info(compliance_controls)")

    for payload in (
        "SELECT * FROM (WITH RECURSIVE c(x) AS (SELECT 1) SELECT x FROM c)",
        "SELECT hex(zeroblob(1000))",
        "SELECT * FROM compliance_controls WHERE 1=1 UNION DELETE FROM users",
    ):
        with pytest.raises(SqlSafetyViolationError, match="Forbidden SQL keyword"):
            ReadonlySqlQuery(payload)


def test_webhook_target_validates_syntax_port_length_and_control_chars() -> None:
    assert (
        WebhookTarget("https://hooks.example.invalid:8443/cra").url
        == "https://hooks.example.invalid:8443/cra"
    )
    for bad_url in (
        "short",
        "https://hooks.example.invalid/" + "a" * 512,
        "https://hooks.example.invalid/a\r\nb",
        "https://hooks.example.invalid/with space",
        "http://:80",
        "http://example.invalid:99999/hook",
        "file:///etc/passwd",
    ):
        with pytest.raises(InvalidInputError):
            WebhookTarget(bad_url)
