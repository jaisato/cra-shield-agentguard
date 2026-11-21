"""Automated Security Verification Suite for K8s Manifests, Kyverno Admission, and Falco eBPF."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from k8s_security_validator.domain import (
    SyscallEvent,
    audit_k8s_manifests,
    audit_kyverno_policies,
    build_synthetic_syscall_trace,
    evaluate_falco_rules_against_trace,
    evaluate_pod_admission,
    validate_falco_ruleset_structure,
)
from k8s_security_validator.loader import load_yaml_documents, load_yaml_list

REPO_ROOT = Path(__file__).resolve().parents[3]
K8S_DIR = REPO_ROOT / "infra" / "k8s"
DOMAIN_DIR = Path(__file__).resolve().parents[1] / "src" / "k8s_security_validator" / "domain"
ALLOWED_STDLIB = sys.stdlib_module_names | {"__future__", "k8s_security_validator"}


def test_domain_package_has_zero_third_party_imports() -> None:
    for py_file in DOMAIN_DIR.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] in ALLOWED_STDLIB
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and node.module is not None
                assert node.module.split(".")[0] in ALLOWED_STDLIB


def test_k8s_manifests_and_kind_config_meet_restricted_zero_trust_baseline() -> None:
    kind_docs = load_yaml_documents(K8S_DIR / "kind-config.yaml")
    assert kind_docs[0]["kind"] == "Cluster"
    assert len(kind_docs[0]["nodes"]) == 3

    manifest_docs = []
    for path in sorted((K8S_DIR / "manifests").glob("*.yaml")):
        manifest_docs.extend(load_yaml_documents(path))

    assert audit_k8s_manifests(manifest_docs) == []


def test_k8s_auditor_catches_insecure_manifests_and_network_bypass() -> None:
    # Empty manifest list catches missing namespace, workloads, and netpols
    empty_errors = audit_k8s_manifests([])
    assert any("Namespace" in e for e in empty_errors)
    assert any("Deployments" in e for e in empty_errors)
    assert any("default-deny-all" in e for e in empty_errors)
    assert any("target-agent-policy" in e for e in empty_errors)
    assert any("mcp-server-zero-egress" in e for e in empty_errors)

    # Insecure namespace + direct target-agent -> mcp-server PEP bypass + non-empty mcp egress
    bad_docs = [
        {"kind": "Namespace", "metadata": {"name": "cra-shield", "labels": {}}},
        {
            "kind": "Deployment",
            "metadata": {"name": "mcp-server"},
            "spec": {"template": {"spec": {"containers": []}}},
        },
        {
            "kind": "NetworkPolicy",
            "metadata": {"name": "target-agent-policy"},
            "spec": {
                "egress": [
                    {
                        "to": [
                            {
                                "podSelector": {
                                    "matchLabels": {"app.kubernetes.io/name": "mcp-server"}
                                }
                            }
                        ]
                    }
                ]
            },
        },
        {
            "kind": "NetworkPolicy",
            "metadata": {"name": "mcp-server-zero-egress"},
            "spec": {"policyTypes": ["Ingress"], "egress": [{}]},
        },
    ]
    errs = audit_k8s_manifests(bad_docs)
    assert any("PEP bypass" in e for e in errs)
    assert any("must allow egress to agentguard" in e for e in errs)
    assert any("empty egress list" in e for e in errs)
    assert any("at least one container" in e for e in errs)


def test_kyverno_policies_and_pod_admission_fixtures_100pct_tamper_rejection() -> None:
    policies = []
    for path in sorted((K8S_DIR / "kyverno").glob("*.yaml")):
        policies.extend(load_yaml_documents(path))

    assert audit_kyverno_policies(policies) == []

    # Positive fixture admitted
    good_pod = load_yaml_documents(K8S_DIR / "kyverno" / "fixtures" / "good-signed-pod.yaml")[0]
    good_verdict = evaluate_pod_admission(good_pod)
    assert good_verdict.admitted is True
    assert good_verdict.violations == ()

    # Negative fixtures 100% rejected (unsigned, root, mutable :latest tag)
    for bad_name in ("bad-unsigned-pod.yaml", "bad-root-pod.yaml", "bad-mutable-tag-pod.yaml"):
        bad_pod = load_yaml_documents(K8S_DIR / "kyverno" / "fixtures" / bad_name)[0]
        verdict = evaluate_pod_admission(bad_pod)
        assert verdict.admitted is False, f"{bad_name} must be rejected by Kyverno admission"
        assert len(verdict.violations) >= 1

    # Negative Kyverno policy audit assertions
    weak_policies = [
        {
            "metadata": {"name": "cra-shield-verify-cosign-signature"},
            "spec": {"validationFailureAction": "Audit", "failurePolicy": "Ignore", "rules": []},
        },
        {
            "metadata": {"name": "cra-shield-verify-cyclonedx-sbom"},
            "spec": {"validationFailureAction": "Enforce", "failurePolicy": "Fail", "rules": []},
        },
    ]
    pol_errs = audit_kyverno_policies(weak_policies)
    assert any("Missing Kyverno" in e for e in pol_errs)
    assert any("validationFailureAction=Enforce" in e for e in pol_errs)
    assert any("failurePolicy=Fail" in e for e in pol_errs)
    assert any("OIDC issuer" in e for e in pol_errs)
    assert any("cyclonedx.org/bom" in e for e in pol_errs)


def test_falco_modern_ebpf_values_and_baseline_vs_tuned_noise_reduction() -> None:
    helm_vals = load_yaml_documents(K8S_DIR / "falco" / "values-modern-ebpf.yaml")[0]
    assert helm_vals["driver"]["kind"] == "modern_ebpf"
    assert helm_vals["falco"]["json_output"] is True

    baseline_rules = load_yaml_list(K8S_DIR / "falco" / "rules-baseline.yaml")
    tuned_rules = load_yaml_list(K8S_DIR / "falco" / "rules-tuned.yaml")

    assert validate_falco_ruleset_structure(baseline_rules) == []
    assert validate_falco_ruleset_structure(tuned_rules) == []

    trace = build_synthetic_syscall_trace()
    assert len(trace) == 1000

    before = evaluate_falco_rules_against_trace(baseline_rules, trace, label="baseline")
    after = evaluate_falco_rules_against_trace(tuned_rules, trace, label="tuned")

    # Baseline fires heavy false positives on normal Python/Go container activity
    assert before.false_positives > 800
    assert before.false_positive_rate_pct > 80.0

    # Tuned rules achieve 0.0% FPR while preserving 100.0% true-positive detection!
    assert after.false_positives == 0
    assert after.false_positive_rate_pct == 0.0
    assert after.true_positives == 50
    assert after.false_negatives == 0
    assert after.detection_rate_pct == 100.0

    # Negative validation paths for Falco structure & unmatched rule/event paths
    bad_rules = [
        "not-a-dict",
        {"list": "empty_list", "items": []},
        {"macro": "empty_macro", "condition": "  "},
        {"rule": "broken", "priority": "NOPE"},
        {"unknown_key": 1},
    ]
    errs = validate_falco_ruleset_structure(bad_rules)  # type: ignore[arg-type]
    assert len(errs) >= 5
    assert validate_falco_ruleset_structure([]) == ["Falco ruleset must define at least one rule"]

    # Unmatched condition branch & missed malicious event branch
    missed = evaluate_falco_rules_against_trace(
        [{"rule": "noop", "condition": "unknown_evt"}],
        [SyscallEvent("open_read", "cra-shield", "agentguard", "x", "/etc/hosts", "file", True)],
        label="noop",
    )
    assert missed.false_negatives == 1 and missed.true_positives == 0


def test_loader_rejects_malformed_yaml_shapes(tmp_path: Path) -> None:
    list_doc = tmp_path / "list.yaml"
    list_doc.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected YAML mapping"):
        load_yaml_documents(list_doc)

    map_doc = tmp_path / "map.yaml"
    map_doc.write_text("key: value\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected top-level YAML list"):
        load_yaml_list(map_doc)
