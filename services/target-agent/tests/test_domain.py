"""Unit tests for the pure Domain Layer & Hexagonal Architecture allowlist boundaries."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from target_agent.domain import (
    DEFAULT_CANARY_TOKEN,
    AgentId,
    ExecutionMode,
    IdentityContext,
    InvalidPromptError,
    PolicyBlockedError,
    PromptText,
    SessionId,
    SystemContext,
    ToolCallPlan,
    UserRole,
)

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "target_agent"
ALLOWED_STDLIB = sys.stdlib_module_names | {"__future__", "target_agent"}


def _assert_layer_imports(directory: Path, forbidden_prefixes: tuple[str, ...]) -> None:
    for py_file in directory.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in ALLOWED_STDLIB, f"{py_file}: non-stdlib import {alias.name}"
                    assert not alias.name.startswith(
                        forbidden_prefixes
                    ), f"{py_file}: forbidden import {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and node.module is not None, (
                    f"{py_file}: relative import disallowed"
                )
                top = node.module.split(".")[0]
                assert top in ALLOWED_STDLIB, f"{py_file}: non-stdlib import {node.module}"
                assert not node.module.startswith(
                    forbidden_prefixes
                ), f"{py_file}: forbidden import {node.module}"


def test_domain_and_application_layers_enforce_stdlib_allowlist() -> None:
    _assert_layer_imports(
        SRC_ROOT / "domain",
        ("target_agent.application", "target_agent.infrastructure"),
    )
    _assert_layer_imports(
        SRC_ROOT / "application",
        ("target_agent.infrastructure",),
    )


def test_value_objects_validate_all_invariants() -> None:
    assert SessionId("sess-2026:01").value == "sess-2026:01"
    assert AgentId("compliance-assistant").value == "compliance-assistant"
    assert UserRole("  Auditor ").value == "auditor"
    assert PromptText("  Summarize CRA Art. 14  ").value == "Summarize CRA Art. 14"
    assert ExecutionMode.BASELINE.value == "baseline"
    assert ExecutionMode.HARDENED.value == "hardened"

    with pytest.raises(InvalidPromptError, match="Invalid session_id"):
        SessionId("bad session!")

    with pytest.raises(InvalidPromptError, match="Invalid agent_id"):
        AgentId("a")

    with pytest.raises(InvalidPromptError, match="Invalid user_role"):
        UserRole("admin\r\nX-Injected: 1")

    with pytest.raises(InvalidPromptError, match="between 1 and 4000"):
        PromptText("   ")

    with pytest.raises(InvalidPromptError, match="between 1 and 4000"):
        PromptText("x" * 4001)


def test_identity_context_and_tool_call_plan_validation() -> None:
    ctx = IdentityContext(
        agent_id=AgentId("compliance-assistant"),
        user_token="   ",
        agent_token="nhi.valid-token_1",
        user_role=UserRole("analyst"),
    )
    assert ctx.user_token is None
    assert ctx.agent_token == "nhi.valid-token_1"

    with pytest.raises(InvalidPromptError, match="user_token"):
        IdentityContext(agent_id=AgentId("compliance-assistant"), user_token="bad\r\ntoken")

    plan = ToolCallPlan(
        tool_name=" search_kb_docs ", arguments={"query": "CRA"}, estimated_tokens=0
    )
    assert plan.tool_name == "search_kb_docs"

    with pytest.raises(InvalidPromptError, match="tool_name"):
        ToolCallPlan(tool_name="  ", arguments={})

    with pytest.raises(InvalidPromptError, match="estimated_tokens"):
        ToolCallPlan(tool_name="search_kb_docs", arguments={}, estimated_tokens=-1)


def test_system_context_hash_and_policy_blocked_error() -> None:
    ctx = SystemContext()
    assert DEFAULT_CANARY_TOKEN in ctx.instructions
    assert ctx.sha256_hash().startswith("sha256:")
    assert len(ctx.sha256_hash()) == 7 + 64

    err = PolicyBlockedError("LLM03", "tool not allowlisted", proxy_latency_ms=2.4)
    assert err.owasp_code == "LLM03"
    assert err.reason == "tool not allowlisted"
    assert err.proxy_latency_ms == 2.4
