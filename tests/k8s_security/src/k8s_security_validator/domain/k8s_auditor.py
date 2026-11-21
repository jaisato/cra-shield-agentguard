"""Pure Domain Auditor for Kubernetes Manifests, Zero-Trust NetworkPolicies, and Kyverno Rules."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

_IMMUTABLE_GHCR_RE = re.compile(
    r"^ghcr\.io/jaisato/cra-shield-[a-z0-9-]+(?::[A-Za-z0-9._-]+)?@sha256:[a-f0-9]{64}\Z"
)
_EXPECTED_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
_EXPECTED_REKOR_URL = "https://rekor.sigstore.dev"


@dataclass(frozen=True, slots=True)
class AdmissionVerdict:
    """Outcome of evaluating a Pod fixture against Kyverno supply-chain & PSS Restricted rules."""

    pod_name: str
    admitted: bool
    violations: tuple[str, ...]


def audit_k8s_manifests(documents: list[dict[str, Any]]) -> list[str]:
    """Verify Namespace PSS Restricted, hardened Deployments, and Zero-Trust NetworkPolicies."""
    violations: list[str] = []
    namespaces: dict[str, dict[str, Any]] = {}
    deployments: dict[str, dict[str, Any]] = {}
    netpols: dict[str, dict[str, Any]] = {}

    for doc in documents:
        kind = doc.get("kind")
        name = str((doc.get("metadata") or {}).get("name", ""))
        if kind == "Namespace":
            namespaces[name] = doc
        elif kind == "Deployment":
            deployments[name] = doc
        elif kind == "NetworkPolicy":
            netpols[name] = doc

    ns = namespaces.get("cra-shield")
    if ns is None:
        violations.append("Missing Namespace 'cra-shield'")
    else:
        labels = (ns.get("metadata") or {}).get("labels") or {}
        for mode in ("enforce", "audit", "warn"):
            key = f"pod-security.kubernetes.io/{mode}"
            if labels.get(key) != "restricted":
                violations.append(f"Namespace 'cra-shield' missing {key}=restricted")

    required_workloads = {"mcp-server", "agentguard", "target-agent", "cra-correlator"}
    missing_workloads = sorted(required_workloads - set(deployments.keys()))
    if missing_workloads:
        violations.append(f"Missing Deployments: {', '.join(missing_workloads)}")

    for dep_name, dep in sorted(deployments.items()):
        pod_spec = (((dep.get("spec") or {}).get("template") or {}).get("spec")) or {}
        violations.extend(_audit_pod_spec(f"Deployment/{dep_name}", pod_spec))

    # Zero-Trust NetworkPolicy checks
    if "default-deny-all" not in netpols:
        violations.append("Missing default-deny-all NetworkPolicy")

    ta_pol = netpols.get("target-agent-policy")
    if ta_pol is None:
        violations.append("Missing target-agent-policy NetworkPolicy")
    else:
        egress_targets = _extract_egress_app_targets(ta_pol)
        if "agentguard" not in egress_targets:
            violations.append("target-agent-policy must allow egress to agentguard")
        if "mcp-server" in egress_targets:
            violations.append(
                "target-agent-policy must NOT allow direct egress to mcp-server (PEP bypass)"
            )

    mcp_pol = netpols.get("mcp-server-zero-egress")
    if mcp_pol is None:
        violations.append("Missing mcp-server-zero-egress NetworkPolicy")
    else:
        spec = mcp_pol.get("spec") or {}
        if "Egress" not in (spec.get("policyTypes") or []) or spec.get("egress") != []:
            violations.append("mcp-server-zero-egress must enforce empty egress list")

    return violations


def audit_kyverno_policies(policies: list[dict[str, Any]]) -> list[str]:
    """Verify all 3 Kyverno ClusterPolicies run in Enforce/Fail mode with pinned OIDC/SBOM rules."""
    violations: list[str] = []
    by_name = {str((p.get("metadata") or {}).get("name", "")): p for p in policies}

    expected = {
        "cra-shield-verify-cosign-signature",
        "cra-shield-verify-cyclonedx-sbom",
        "cra-shield-enforce-restricted-security",
    }
    missing = sorted(expected - set(by_name.keys()))
    if missing:
        violations.append(f"Missing Kyverno ClusterPolicies: {', '.join(missing)}")

    for name, pol in sorted(by_name.items()):
        spec = pol.get("spec") or {}
        if spec.get("validationFailureAction") != "Enforce":
            violations.append(f"Kyverno {name} must set validationFailureAction=Enforce")
        if spec.get("failurePolicy") != "Fail":
            violations.append(f"Kyverno {name} must set failurePolicy=Fail (fail-closed)")

    cosign_pol = by_name.get("cra-shield-verify-cosign-signature")
    if cosign_pol is not None:
        rules = (cosign_pol.get("spec") or {}).get("rules") or []
        verify_imgs = rules[0].get("verifyImages", []) if rules else []
        keyless = _extract_keyless_entry(verify_imgs)
        if not keyless or keyless.get("issuer") != _EXPECTED_OIDC_ISSUER:
            violations.append("Cosign policy missing pinned GitHub OIDC issuer")
        if not keyless or "reusable-cra-supply-chain" not in str(keyless.get("subjectRegExp", "")):
            violations.append("Cosign policy missing exact reusable-cra-supply-chain subjectRegExp")
        if not keyless or (keyless.get("rekor") or {}).get("url") != _EXPECTED_REKOR_URL:
            violations.append("Cosign policy missing Rekor transparency log verification")

    sbom_pol = by_name.get("cra-shield-verify-cyclonedx-sbom")
    if sbom_pol is not None:
        rules = (sbom_pol.get("spec") or {}).get("rules") or []
        verify_imgs = rules[0].get("verifyImages", []) if rules else []
        atts = verify_imgs[0].get("attestations", []) if verify_imgs else []
        if not atts or atts[0].get("type") != "https://cyclonedx.org/bom":
            violations.append("SBOM policy must verify https://cyclonedx.org/bom attestation type")

    return violations


def evaluate_pod_admission(pod: dict[str, Any]) -> AdmissionVerdict:
    """Deterministically simulate Kyverno 01/02/03 admission checks on a Pod fixture."""
    meta = pod.get("metadata") or {}
    pod_name = str(meta.get("name", "unnamed-pod"))
    annotations = meta.get("annotations") or {}
    spec = pod.get("spec") or {}

    violations = _audit_pod_spec(f"Pod/{pod_name}", spec)

    # Simulate Kyverno 01 (Cosign OIDC signature) & 02 (CycloneDX SBOM attestation)
    if annotations.get("cra-shield.jasato.com/fixture-signature-verified") != "true":
        violations.append(f"Pod/{pod_name}: Cosign keyless OIDC signature verification failed")
    if annotations.get("cra-shield.jasato.com/fixture-sbom-attested") != "true":
        violations.append(f"Pod/{pod_name}: Signed CycloneDX 1.6 SBOM attestation missing")

    return AdmissionVerdict(
        pod_name=pod_name,
        admitted=len(violations) == 0,
        violations=tuple(violations),
    )


def _audit_pod_spec(label: str, pod_spec: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if pod_spec.get("automountServiceAccountToken") is not False:
        violations.append(f"{label}: automountServiceAccountToken must be false")

    sec = pod_spec.get("securityContext") or {}
    if sec.get("runAsNonRoot") is not True:
        violations.append(f"{label}: securityContext.runAsNonRoot must be true")
    run_as_user = sec.get("runAsUser")
    if not isinstance(run_as_user, int) or isinstance(run_as_user, bool) or run_as_user <= 0:
        violations.append(f"{label}: securityContext.runAsUser must be a positive integer")
    if (sec.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        violations.append(f"{label}: securityContext.seccompProfile.type must be RuntimeDefault")

    containers: list[dict[str, Any]] = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        raw = pod_spec.get(key)
        if isinstance(raw, list):
            containers.extend(c for c in raw if isinstance(c, dict))

    if not containers:
        violations.append(f"{label}: must define at least one container")
        return violations

    for c in containers:
        cname = str(c.get("name", "unnamed"))
        image = str(c.get("image", ""))
        if not _IMMUTABLE_GHCR_RE.match(image):
            violations.append(
                f"{label}/{cname}: image {image!r} must use immutable ghcr.io @sha256 digest"
            )
        csec = c.get("securityContext") or {}
        if csec.get("allowPrivilegeEscalation") is not False:
            violations.append(f"{label}/{cname}: allowPrivilegeEscalation must be false")
        if csec.get("readOnlyRootFilesystem") is not True:
            violations.append(f"{label}/{cname}: readOnlyRootFilesystem must be true")
        dropped = (csec.get("capabilities") or {}).get("drop") or []
        if "ALL" not in dropped:
            violations.append(f"{label}/{cname}: capabilities.drop must include 'ALL'")

    return violations


def _extract_egress_app_targets(netpol: dict[str, Any]) -> set[str]:
    targets: set[str] = set()
    for rule in (netpol.get("spec") or {}).get("egress") or []:
        for dest in rule.get("to") or []:
            labels = (dest.get("podSelector") or {}).get("matchLabels") or {}
            app = labels.get("app.kubernetes.io/name")
            if isinstance(app, str):
                targets.add(app)
    return targets


def _extract_keyless_entry(verify_imgs: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not verify_imgs:
        return None
    attestors = verify_imgs[0].get("attestors") or []
    if not attestors:
        return None
    entries = attestors[0].get("entries") or []
    if not entries:
        return None
    return entries[0].get("keyless")
