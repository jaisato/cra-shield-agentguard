"""Automated Security Verification Suite for K8s Manifests, Kyverno Admission, and Falco eBPF."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from k8s_security_validator.application import (
    AuditClusterSecurityUseCase,
    BenchmarkFalcoTuningUseCase,
    EvaluateAdmissionFixtureUseCase,
)
from k8s_security_validator.domain import (
    SyscallEvent,
    audit_k8s_manifests,
    audit_kyverno_policies,
    evaluate_falco_rules_against_trace,
    validate_falco_ruleset_structure,
)
from k8s_security_validator.infrastructure import (
    FilesystemManifestRepository,
    InMemoryAttestationRegistry,
    load_yaml_documents,
    load_yaml_list,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
K8S_DIR = REPO_ROOT / "infra" / "k8s"
SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "k8s_security_validator"
ALLOWED_STDLIB = sys.stdlib_module_names | {"__future__", "k8s_security_validator"}
SIGNED_TARGET_IMAGE = (
    "ghcr.io/jaisato/cra-shield-target-agent:v0.1.0"
    "@sha256:3333333333333333333333333333333333333333333333333333333333333333"
)


def _assert_layer_imports(directory: Path, forbidden_prefixes: tuple[str, ...]) -> None:
    for py_file in directory.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] in ALLOWED_STDLIB
                    assert not alias.name.startswith(forbidden_prefixes)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and node.module is not None
                assert node.module.split(".")[0] in ALLOWED_STDLIB
                assert not node.module.startswith(forbidden_prefixes)


def test_hexagonal_layer_boundaries_enforced() -> None:
    _assert_layer_imports(
        SRC_ROOT / "domain",
        ("k8s_security_validator.application", "k8s_security_validator.infrastructure"),
    )
    _assert_layer_imports(
        SRC_ROOT / "application",
        ("k8s_security_validator.infrastructure",),
    )


def test_cluster_manifests_kyverno_and_kind_pass_full_security_audit() -> None:
    kind_docs = load_yaml_documents(K8S_DIR / "kind-config.yaml")
    assert kind_docs[0]["kind"] == "Cluster"
    assert len(kind_docs[0]["nodes"]) == 3

    repo = FilesystemManifestRepository(K8S_DIR)
    assert AuditClusterSecurityUseCase(repo).execute() == []


def test_k8s_auditor_catches_overrides_split_redis_and_network_gaps() -> None:
    empty_errors = audit_k8s_manifests([])
    assert any("Namespace" in e for e in empty_errors)
    assert any("ServiceAccount" in e for e in empty_errors)
    assert any("Deployments" in e for e in empty_errors)
    assert any("default-deny-all" in e for e in empty_errors)
    assert any("redis-policy" in e for e in empty_errors)
    assert any("postgres-policy" in e for e in empty_errors)

    bad_docs = [
        {"kind": "Namespace", "metadata": {"name": "cra-shield", "labels": {}}},
        {
            "kind": "ServiceAccount",
            "metadata": {"name": "sa-agentguard"},
            "automountServiceAccountToken": True,
        },
        {
            "kind": "Deployment",
            "metadata": {"name": "agentguard"},
            "spec": {
                "replicas": 2,
                "template": {
                    "spec": {
                        "hostNetwork": True,
                        "volumes": [{"name": "h", "hostPath": {"path": "/"}}],
                        "securityContext": {
                            "runAsNonRoot": True,
                            "runAsUser": 65532,
                            "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "containers": [
                            {
                                "name": "agentguard",
                                "image": SIGNED_TARGET_IMAGE,
                                "securityContext": {
                                    "runAsNonRoot": False,
                                    "runAsUser": 0,
                                    "privileged": True,
                                    "procMount": "Unmasked",
                                    "seccompProfile": {"type": "Unconfined"},
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {
                                        "drop": ["ALL"],
                                        "add": ["NET_BIND_SERVICE"],
                                    },
                                },
                            }
                        ],
                    }
                },
            },
        },
        {
            "kind": "Deployment",
            "metadata": {"name": "mcp-server"},
            "spec": {"template": {"spec": {"containers": []}}},
        },
        {
            "kind": "NetworkPolicy",
            "metadata": {"name": "default-deny-all"},
            "spec": {"podSelector": {"matchLabels": {"a": "b"}}, "policyTypes": ["Ingress"]},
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
            "spec": {"policyTypes": ["Ingress"], "egress": [{}], "ingress": []},
        },
        {
            "kind": "NetworkPolicy",
            "metadata": {"name": "cra-correlator-policy"},
            "spec": {"egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": []}}]}]},
        },
    ]
    errs = audit_k8s_manifests(bad_docs)
    for expected in (
        "automountServiceAccountToken=false",
        "REDIS_URL",
        "AGENTGUARD_POLICY_PATH",
        "hostNetwork",
        "hostPath",
        "runAsNonRoot override",
        "runAsUser override",
        "privileged",
        "procMount",
        "seccompProfile override",
        "capabilities.add",
        "ephemeral-storage",
        "livenessProbe",
        "PEP bypass",
        "kube-dns",
        "100.64.0.0/10",
    ):
        assert any(expected in e for e in errs), (
            f"Missing expected violation '{expected}' in {errs}"
        )


def test_kyverno_policies_and_real_fixture_admission_evaluation() -> None:
    repo = FilesystemManifestRepository(K8S_DIR)
    attestations = InMemoryAttestationRegistry(
        signed_images={SIGNED_TARGET_IMAGE},
        attested_images={SIGNED_TARGET_IMAGE},
    )
    admit_uc = EvaluateAdmissionFixtureUseCase(repo, attestations)

    # Positive signed fixture admitted with zero synthetic annotations
    good = admit_uc.execute("good-signed-pod.yaml")
    assert good.admitted is True and good.violations == ()

    # Unsigned GHCR fixture (passes policy 03, directly caught by policies 01 + 02!)
    unsigned_ghcr = admit_uc.execute("bad-unsigned-ghcr-pod.yaml")
    assert unsigned_ghcr.admitted is False
    assert any("cra-shield-verify-cosign-signature" in v for v in unsigned_ghcr.violations)
    assert any("cra-shield-verify-cyclonedx-sbom" in v for v in unsigned_ghcr.violations)

    # Foreign unsigned image ALSO caught by 01 + 02 (imageReferences: ["*"]) + 03
    foreign = admit_uc.execute("bad-unsigned-pod.yaml")
    assert foreign.admitted is False
    assert any("cra-shield-verify-cosign-signature" in v for v in foreign.violations)
    assert any("cra-shield-enforce-restricted-security" in v for v in foreign.violations)

    # Root, container-override bypass, and mutable :latest fixtures 100% rejected
    for bad_fixture in (
        "bad-root-pod.yaml",
        "bad-container-override-pod.yaml",
        "bad-mutable-tag-pod.yaml",
    ):
        res = admit_uc.execute(bad_fixture)
        assert res.admitted is False, f"{bad_fixture} must be rejected"

    # Negative Kyverno policy structure audit
    weak_policies = [
        {
            "metadata": {"name": "cra-shield-verify-cosign-signature"},
            "spec": {"validationFailureAction": "Audit", "failurePolicy": "Ignore", "rules": []},
        },
        {
            "metadata": {"name": "cra-shield-verify-cyclonedx-sbom"},
            "spec": {
                "validationFailureAction": "Enforce",
                "failurePolicy": "Fail",
                "rules": [
                    {
                        "verifyImages": [
                            {
                                "imageReferences": ["ghcr.io/only/*"],
                                "attestations": [{"type": "https://cyclonedx.org/bom"}],
                            }
                        ]
                    }
                ],
            },
        },
        {
            "metadata": {"name": "cra-shield-enforce-restricted-security"},
            "spec": {
                "validationFailureAction": "Enforce",
                "failurePolicy": "Fail",
                "rules": [
                    {
                        "name": "require-hardened-containers-no-override",
                        "validate": {
                            "pattern": {"spec": {"containers": [{"securityContext": {}}]}}
                        },
                    }
                ],
            },
        },
    ]
    pol_errs = audit_kyverno_policies(weak_policies)
    for expected in (
        "imageReferences must include '*'",
        "OIDC attestor",
        "anti-override",
        "X(add)",
    ):
        assert any(expected in e for e in pol_errs), f"Expected '{expected}' in {pol_errs}"


def test_falco_modern_ebpf_values_and_offline_noise_reduction_benchmark() -> None:
    helm_vals = load_yaml_documents(K8S_DIR / "falco" / "values-modern-ebpf.yaml")[0]
    assert helm_vals["driver"]["kind"] == "modern_ebpf"
    assert helm_vals["falco"]["json_output"] is True
    assert helm_vals["falco"]["priority"] == "informational"

    repo = FilesystemManifestRepository(K8S_DIR)
    errors, cmp = BenchmarkFalcoTuningUseCase(repo).execute()
    assert errors == []

    # Baseline fires massive false positives AND misses EROFS/EACCES/RFC1918 attacks!
    assert cmp.baseline.false_positive_rate_pct > 80.0
    assert cmp.baseline.false_negatives > 0

    # Tuned rules achieve 0.0% FPR AND 100.0% TPR including EROFS/EACCES/EPERM/RFC1918/LOLBin!
    assert cmp.tuned.false_positives == 0
    assert cmp.tuned.false_positive_rate_pct == 0.0
    assert cmp.tuned.true_positives == 60
    assert cmp.tuned.false_negatives == 0
    assert cmp.tuned.detection_rate_pct == 100.0

    # Negative validation paths for Falco structure & unmatched rules
    bad_rules = [
        "not-a-dict",
        {"list": "empty_list", "items": []},
        {"macro": "empty_macro", "condition": "  "},
        {"rule": "broken", "priority": "NOPE"},
        {"unknown_key": 1},
    ]
    assert len(validate_falco_ruleset_structure(bad_rules)) >= 5  # type: ignore[arg-type]
    assert validate_falco_ruleset_structure([]) == ["Falco ruleset must define at least one rule"]

    missed = evaluate_falco_rules_against_trace(
        [
            {"rule": "noop", "condition": "unknown_evt"},
            # Rule relying only on fs.path.name misses EACCES/EROFS failed syscalls in libsinsp
            {
                "rule": "fs_only_read",
                "condition": (
                    "cra_read_attempt and fs.path.name in (cra_sensitive_credential_paths)"
                ),
            },
            {
                "rule": "fs_only_write",
                "condition": (
                    "cra_write_or_tamper_intent and fs.path.name pmatch"
                    " (cra_immutable_app_prefixes)"
                ),
            },
        ],
        [
            SyscallEvent(
                "open_read",
                "cra-shield",
                "agentguard",
                "agentguard",
                "x",
                "/x",
                "",
                "/etc/shadow",
                "file",
                False,
                False,
                True,
            ),
            SyscallEvent(
                "open_write",
                "cra-shield",
                "agentguard",
                "agentguard",
                "x",
                "/x",
                "",
                "/app/policies/default-policy.yaml",
                "file",
                False,
                False,
                True,
            ),
        ],
        label="fs_only",
    )
    assert missed.false_negatives == 2 and missed.true_positives == 0


def test_yaml_loaders_reject_malformed_shapes(tmp_path: Path) -> None:
    list_doc = tmp_path / "list.yaml"
    list_doc.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected YAML mapping"):
        load_yaml_documents(list_doc)

    map_doc = tmp_path / "map.yaml"
    map_doc.write_text("key: value\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected top-level YAML list"):
        load_yaml_list(map_doc)
