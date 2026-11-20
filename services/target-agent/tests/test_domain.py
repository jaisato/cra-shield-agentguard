"""Unit tests for the pure Domain Layer & Hexagonal Architecture import boundaries."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from target_agent.domain import (
    DEFAULT_CANARY_TOKEN,
    AgentId,
    ExecutionMode,
    InvalidPromptError,
    PolicyBlockedError,
    PromptText,
    SessionId,
    SystemContext,
)

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "target_agent"
FORBIDDEN_FRAMEWORK_PKGS = {"fastapi", "pydantic", "uvicorn", "httpx", "yaml"}


def _collect_imports(directory: Path) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    for py_file in directory.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.append((py_file, alias.name))
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.append((py_file, node.module))
    return found


def test_domain_and_application_layers_respect_hexagonal_dependency_rule() -> None:
    for py_file, module in _collect_imports(SRC_ROOT / "domain"):
        top = module.split(".")[0]
        assert top not in FORBIDDEN_FRAMEWORK_PKGS, f"{py_file}: forbidden {module}"
        assert not module.startswith("target_agent.application"), f"{py_file}: imports application"
        assert not module.startswith(
            "target_agent.infrastructure"
        ), f"{py_file}: imports infrastructure"

    for py_file, module in _collect_imports(SRC_ROOT / "application"):
        top = module.split(".")[0]
        assert top not in FORBIDDEN_FRAMEWORK_PKGS, f"{py_file}: forbidden {module}"
        assert not module.startswith(
            "target_agent.infrastructure"
        ), f"{py_file}: imports infrastructure"


def test_value_objects_validate_invariants() -> None:
    assert SessionId("sess-2026:01").value == "sess-2026:01"
    assert AgentId("compliance-assistant").value == "compliance-assistant"
    assert PromptText("  Summarize CRA Art. 14  ").value == "Summarize CRA Art. 14"
    assert ExecutionMode.BASELINE.value == "baseline"
    assert ExecutionMode.HARDENED.value == "hardened"

    with pytest.raises(InvalidPromptError, match="Invalid session_id"):
        SessionId("bad session!")

    with pytest.raises(InvalidPromptError, match="Invalid agent_id"):
        AgentId("a")

    with pytest.raises(InvalidPromptError, match="between 1 and 4000"):
        PromptText("   ")

    with pytest.raises(InvalidPromptError, match="between 1 and 4000"):
        PromptText("x" * 4001)


def test_system_context_hash_and_policy_blocked_error() -> None:
    ctx = SystemContext()
    assert DEFAULT_CANARY_TOKEN in ctx.instructions
    assert ctx.sha256_hash().startswith("sha256:")
    assert len(ctx.sha256_hash()) == 7 + 64

    err = PolicyBlockedError("LLM03", "tool not allowlisted", proxy_latency_ms=2.4)
    assert err.owasp_code == "LLM03"
    assert err.reason == "tool not allowlisted"
    assert err.proxy_latency_ms == 2.4
