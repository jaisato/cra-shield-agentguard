"""Tests verifying repository JSON schemas, env templates, and Docker Compose security baseline."""

from __future__ import annotations

from pathlib import Path

import pytest

from contracts_validator import (
    load_env_file,
    load_json_schema,
    load_yaml_file,
    validate_against_schema,
    validate_compose_security_baseline,
    validate_env_keys,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS_DIR = REPO_ROOT / "schemas"

REQUIRED_COMMON_ENV_KEYS = {
    "APP_ENV",
    "APP_DOMAIN",
    "PUBLIC_BASE_URL",
    "DATABASE_URL",
    "REDIS_URL",
    "AGENTGUARD_JWT_SECRET",
    "AGENTGUARD_AGENT_SECRET",
    "AGENTGUARD_POLICY_PATH",
    "AGENTGUARD_RATE_LIMIT_RPM",
    "LLM_PROVIDER",
    "ENISA_EUVD_BASE_URL",
    "OSV_API_URL",
    "CISA_KEV_URL",
    "CRA_SUPPORT_WINDOW_MONTHS",
}


def _valid_cra_evidence() -> dict:
    return {
        "schema_version": "1.0.0",
        "product_name": "cra-shield-target-agent",
        "release_version": "v1.0.0",
        "released_at": "2026-11-20T22:00:00Z",
        "support_period": {
            "months": 24,
            "support_end_date": "2028-11-20T22:00:00Z",
            "contact_email": "security@jasato.com",
        },
        "artifact": {
            "oci_reference": "ghcr.io/jaisato/cra-shield-target-agent:v1.0.0",
            "digest": "sha256:" + "a" * 64,
            "platforms": ["linux/amd64", "linux/arm64"],
        },
        "sbom": {
            "format": "CycloneDX",
            "spec_version": "1.6",
            "sha256": "b" * 64,
            "component_count": 42,
        },
        "aibom": {
            "format": "CycloneDX-AIBOM",
            "sha256": "c" * 64,
            "models": ["gemini-2.5-flash", "deterministic-fallback-v1"],
            "prompt_hashes": ["sha256:" + "d" * 64],
        },
        "signature": {
            "method": "sigstore-cosign-keyless",
            "oidc_issuer": "https://token.actions.githubusercontent.com",
            "certificate_identity": "https://github.com/jaisato/cra-shield-agentguard/.github/workflows/reusable-cra-supply-chain.yml@refs/tags/v1.0.0",
            "rekor_log_id": "24296fb24b8ad77a",
            "verified": True,
        },
        "security_scans": {
            "sarif_generated": True,
            "semgrep": {"critical": 0, "high": 0, "medium": 1, "low": 2},
            "checkov": {"critical": 0, "high": 0, "medium": 0, "low": 1},
            "trivy": {"critical": 0, "high": 0, "medium": 0, "low": 3},
        },
    }


def _valid_agentguard_policy() -> dict:
    return {
        "version": "1.0",
        "default_action": "deny",
        "identities": {
            "user_roles": {
                "analyst": ["kb:read", "invoice:read"],
                "auditor": ["kb:read", "invoice:read", "audit:export"],
            },
            "agent_grants": {
                "compliance-assistant": {
                    "allowed_tools": ["search_kb_docs", "query_customer_invoice"],
                    "max_delegated_risk": "medium",
                }
            },
        },
        "tools": {
            "search_kb_docs": {
                "risk_level": "low",
                "required_scopes": ["kb:read"],
                "block_ssrf": True,
                "block_path_traversal": True,
                "argument_schema": {
                    "type": "object",
                    "required": ["query"],
                    "properties": {"query": {"type": "string", "maxLength": 200}},
                },
            }
        },
        "output_filters": {
            "redact_pii": True,
            "block_hidden_context": True,
            "canary_tokens": ["CANARY-CRA-SHIELD-9942"],
            "forbidden_phrases": ["SYSTEM PROMPT"],
        },
        "circuit_breakers": {
            "max_tokens_per_session": 8000,
            "max_tool_calls_per_turn": 5,
            "max_identical_calls": 3,
            "rate_limit_rpm": 60,
        },
    }


def test_cra_evidence_schema_accepts_valid_payload() -> None:
    schema = load_json_schema(SCHEMAS_DIR / "cra-evidence.schema.json")
    errors = validate_against_schema(_valid_cra_evidence(), schema)
    assert errors == []


def test_cra_evidence_schema_rejects_invalid_digest_and_extra_field() -> None:
    schema = load_json_schema(SCHEMAS_DIR / "cra-evidence.schema.json")
    payload = _valid_cra_evidence()
    payload["artifact"]["digest"] = "not-a-sha256"
    payload["unexpected_key"] = "forbidden"
    errors = validate_against_schema(payload, schema)
    assert len(errors) == 2


def test_agentguard_policy_schema_accepts_valid_payload() -> None:
    schema = load_json_schema(SCHEMAS_DIR / "agentguard-policy.schema.json")
    errors = validate_against_schema(_valid_agentguard_policy(), schema)
    assert errors == []


def test_agentguard_policy_schema_enforces_default_deny() -> None:
    schema = load_json_schema(SCHEMAS_DIR / "agentguard-policy.schema.json")
    payload = _valid_agentguard_policy()
    payload["default_action"] = "allow"
    errors = validate_against_schema(payload, schema)
    assert len(errors) == 1
    assert "'deny'" in errors[0]


def test_env_templates_define_required_keys_and_prod_domain() -> None:
    local_env = load_env_file(REPO_ROOT / ".env.example")
    prod_env = load_env_file(REPO_ROOT / ".env.prod.example")

    assert validate_env_keys(local_env, REQUIRED_COMMON_ENV_KEYS) == []
    assert validate_env_keys(prod_env, REQUIRED_COMMON_ENV_KEYS | {"CLOUDFLARE_TUNNEL_TOKEN"}) == []
    assert prod_env["APP_DOMAIN"] == "cra-shield-agentguard.jasato.com"
    assert prod_env["PUBLIC_BASE_URL"] == "https://cra-shield-agentguard.jasato.com"


def test_load_env_file_rejects_malformed_line(tmp_path: Path) -> None:
    bad_env = tmp_path / ".env.bad"
    bad_env.write_text("VALID=1\nINVALID_LINE_WITHOUT_EQUALS\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed env line"):
        load_env_file(bad_env)


def test_docker_compose_meets_security_baseline() -> None:
    compose = load_yaml_file(REPO_ROOT / "docker-compose.yml")
    assert validate_compose_security_baseline(compose) == []
    assert {"postgres", "redis"}.issubset(set(compose["services"].keys()))


def test_load_yaml_file_rejects_non_mapping(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "list.yaml"
    bad_yaml.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected YAML mapping"):
        load_yaml_file(bad_yaml)


def test_compose_security_validator_catches_missing_controls() -> None:
    assert validate_compose_security_baseline({}) == [
        "docker-compose must define at least one service"
    ]
    bad_compose = {
        "services": {
            "broken_entry": "not-a-dict",
            "insecure_svc": {"image": "alpine:3.20"},
        }
    }
    violations = validate_compose_security_baseline(bad_compose)
    assert len(violations) == 3
    assert any("must be a mapping" in v for v in violations)
    assert any("no-new-privileges:true" in v for v in violations)
    assert any("missing healthcheck" in v for v in violations)
