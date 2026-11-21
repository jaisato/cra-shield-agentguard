"""Pure Domain Auditor for Kubernetes Manifests, Zero-Trust NetworkPolicies, and Kyverno Rules."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any

from k8s_security_validator.domain.ports import SignatureAttestationPort

_IMMUTABLE_GHCR_RE = re.compile(
    r"^ghcr\.io/jaisato/cra-shield-[a-z0-9-]+(?::[A-Za-z0-9._-]+)?@sha256:[a-f0-9]{64}\Z"
)
_EXPECTED_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
_EXPECTED_REKOR_URL = "https://rekor.sigstore.dev"
_REQUIRED_CIDR_EXCEPTS = frozenset(
    {
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
    }
)


@dataclass(frozen=True, slots=True)
class AdmissionVerdict:
    """Outcome of evaluating a Pod fixture against actual Kyverno policies & attestation state."""

    pod_name: str
    admitted: bool
    violations: tuple[str, ...]


def audit_k8s_manifests(documents: list[dict[str, Any]]) -> list[str]:
    """Verify Namespace PSS Restricted, ServiceAccounts, Deployments, and NetworkPolicies."""
    violations: list[str] = []
    namespaces: dict[str, dict[str, Any]] = {}
    service_accounts: dict[str, dict[str, Any]] = {}
    deployments: dict[str, dict[str, Any]] = {}
    netpols: dict[str, dict[str, Any]] = {}

    for doc in documents:
        kind = doc.get("kind")
        name = str((doc.get("metadata") or {}).get("name", ""))
        if kind == "Namespace":
            namespaces[name] = doc
        elif kind == "ServiceAccount":
            service_accounts[name] = doc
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
    for svc in sorted(required_workloads):
        sa = service_accounts.get(f"sa-{svc}")
        if sa is None:
            violations.append(f"Missing dedicated ServiceAccount 'sa-{svc}'")
        elif sa.get("automountServiceAccountToken") is not False:
            violations.append(
                f"ServiceAccount 'sa-{svc}' must set automountServiceAccountToken=false"
            )

    missing_workloads = sorted(required_workloads - set(deployments.keys()))
    if missing_workloads:
        violations.append(f"Missing Deployments: {', '.join(missing_workloads)}")

    for dep_name, dep in sorted(deployments.items()):
        dep_spec = dep.get("spec") or {}
        pod_spec = ((dep_spec.get("template") or {}).get("spec")) or {}
        violations.extend(_audit_pod_spec(f"Deployment/{dep_name}", pod_spec, require_ops=True))
        if dep_name == "agentguard" and int(dep_spec.get("replicas", 1)) > 1:
            env_names = _extract_env_names(pod_spec)
            if "REDIS_URL" not in env_names:
                violations.append(
                    "Multi-replica Deployment/agentguard must configure REDIS_URL for shared LLM06"
                )
            if "AGENTGUARD_POLICY_PATH" not in env_names:
                violations.append(
                    "Deployment/agentguard must explicitly set AGENTGUARD_POLICY_PATH"
                )

    violations.extend(_audit_network_policies(netpols))
    return violations


def _audit_network_policies(netpols: dict[str, dict[str, Any]]) -> list[str]:
    violations: list[str] = []
    deny_all = netpols.get("default-deny-all")
    if deny_all is None:
        violations.append("Missing default-deny-all NetworkPolicy")
    else:
        spec = deny_all.get("spec") or {}
        if (
            spec.get("podSelector") != {}
            or set(spec.get("policyTypes") or []) != {"Ingress", "Egress"}
            or spec.get("ingress")
            or spec.get("egress")
        ):
            violations.append(
                "default-deny-all must select {} for Ingress/Egress with no allow rules"
            )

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
        if not _has_scoped_kube_dns_egress(ta_pol):
            violations.append(
                "target-agent-policy DNS egress must scope podSelector k8s-app=kube-dns"
            )

    for zero_egress_name, allowed_caller in (
        ("mcp-server-zero-egress", "agentguard"),
        ("redis-policy", "agentguard"),
        ("postgres-policy", "cra-correlator"),
    ):
        pol = netpols.get(zero_egress_name)
        if pol is None:
            violations.append(f"Missing {zero_egress_name} NetworkPolicy")
            continue
        spec = pol.get("spec") or {}
        if "Egress" not in (spec.get("policyTypes") or []) or spec.get("egress") != []:
            violations.append(f"{zero_egress_name} must enforce empty egress list")
        ingress_callers = _extract_ingress_app_callers(pol)
        if ingress_callers != {allowed_caller}:
            violations.append(
                f"{zero_egress_name} must permit ingress exclusively from {allowed_caller}"
            )

    corr_pol = netpols.get("cra-correlator-policy")
    if corr_pol is None:
        violations.append("Missing cra-correlator-policy NetworkPolicy")
    else:
        excepts = _extract_ipblock_excepts(corr_pol)
        missing_cidrs = sorted(_REQUIRED_CIDR_EXCEPTS - excepts)
        if missing_cidrs:
            violations.append(
                f"cra-correlator-policy ipBlock.except missing: {', '.join(missing_cidrs)}"
            )
        if not _has_scoped_kube_dns_egress(corr_pol):
            violations.append(
                "cra-correlator-policy DNS egress must scope podSelector k8s-app=kube-dns"
            )

    return violations


def audit_kyverno_policies(policies: list[dict[str, Any]]) -> list[str]:
    """Audit all 3 Kyverno policies for Enforce/Fail, wildcard refs, & anti-override."""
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
        refs = verify_imgs[0].get("imageReferences", []) if verify_imgs else []
        if "*" not in refs:
            violations.append("Cosign policy imageReferences must include '*' (no registry bypass)")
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
        refs = verify_imgs[0].get("imageReferences", []) if verify_imgs else []
        if "*" not in refs:
            violations.append("SBOM policy imageReferences must include '*' (no registry bypass)")
        atts = verify_imgs[0].get("attestations", []) if verify_imgs else []
        if not atts or atts[0].get("type") != "https://cyclonedx.org/bom":
            violations.append("SBOM policy must verify https://cyclonedx.org/bom attestation type")
        else:
            att_keyless = _extract_keyless_entry(atts)
            if not att_keyless or att_keyless.get("issuer") != _EXPECTED_OIDC_ISSUER:
                violations.append("SBOM policy missing pinned GitHub OIDC attestor")

    sec_pol = by_name.get("cra-shield-enforce-restricted-security")
    if sec_pol is not None:
        rules = (sec_pol.get("spec") or {}).get("rules") or []
        rule_by_name = {str(r.get("name", "")): r for r in rules}
        cont_rule = rule_by_name.get("require-hardened-containers-no-override")
        if cont_rule is None:
            violations.append("Restricted policy missing require-hardened-containers-no-override")
        else:
            pat_spec = ((cont_rule.get("validate") or {}).get("pattern") or {}).get("spec") or {}
            c_list = pat_spec.get("containers") or [{}]
            c_sec = c_list[0].get("securityContext") or {}
            for key in ("=(runAsNonRoot)", "=(runAsUser)", "=(privileged)", "=(seccompProfile)"):
                if key not in c_sec:
                    violations.append(
                        f"Restricted policy missing container anti-override key {key}"
                    )
            if "X(add)" not in (c_sec.get("capabilities") or {}):
                violations.append("Restricted policy must forbid capabilities.add via X(add)")

    return violations


def evaluate_pod_against_kyverno(
    pod: dict[str, Any],
    policies: list[dict[str, Any]],
    attestations: SignatureAttestationPort,
) -> AdmissionVerdict:
    """Evaluate a Pod fixture against the actual loaded Kyverno policies & attestation port."""
    meta = pod.get("metadata") or {}
    pod_name = str(meta.get("name", "unnamed-pod"))
    spec = pod.get("spec") or {}
    violations: list[str] = []

    images = [
        str(c.get("image", ""))
        for key in ("containers", "initContainers", "ephemeralContainers")
        for c in (spec.get(key) or [])
        if isinstance(c, dict)
    ]

    for pol in policies:
        pname = str((pol.get("metadata") or {}).get("name", ""))
        for rule in (pol.get("spec") or {}).get("rules") or []:
            for vimg in rule.get("verifyImages") or []:
                refs = vimg.get("imageReferences") or []
                for img in images:
                    if not any(fnmatch.fnmatch(img, ref) for ref in refs):
                        continue
                    if vimg.get("attestors") and not attestations.is_cosign_verified(img):
                        violations.append(
                            f"{pname}: Cosign OIDC signature verification failed for {img}"
                        )
                    if vimg.get("attestations") and not attestations.has_cyclonedx_sbom_attestation(
                        img
                    ):
                        violations.append(
                            f"{pname}: CycloneDX 1.6 SBOM attestation missing for {img}"
                        )
            if (
                rule.get("validate") is not None
                and pname == "cra-shield-enforce-restricted-security"
            ):
                for issue in _audit_pod_spec(f"Pod/{pod_name}", spec, require_ops=False):
                    if f"{pname}: {issue}" not in violations:
                        violations.append(f"{pname}: {issue}")

    return AdmissionVerdict(
        pod_name=pod_name,
        admitted=len(violations) == 0,
        violations=tuple(violations),
    )


def _audit_pod_spec(label: str, pod_spec: dict[str, Any], *, require_ops: bool) -> list[str]:
    violations: list[str] = []
    if pod_spec.get("automountServiceAccountToken") is not False:
        violations.append(f"{label}: automountServiceAccountToken must be false")
    for host_flag in ("hostNetwork", "hostPID", "hostIPC"):
        if pod_spec.get(host_flag) is True:
            violations.append(f"{label}: {host_flag} must not be true")
    for vol in pod_spec.get("volumes") or []:
        if isinstance(vol, dict) and "hostPath" in vol:
            violations.append(f"{label}: hostPath volumes are prohibited")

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
        if csec.get("runAsNonRoot") is False:
            violations.append(
                f"{label}/{cname}: container runAsNonRoot override to false forbidden"
            )
        c_uid = csec.get("runAsUser")
        if c_uid is not None and (
            isinstance(c_uid, bool) or not isinstance(c_uid, int) or c_uid <= 0
        ):
            violations.append(f"{label}/{cname}: container runAsUser override to <=0 forbidden")
        if csec.get("privileged") is True:
            violations.append(f"{label}/{cname}: privileged containers are forbidden")
        if csec.get("procMount") not in (None, "Default"):
            violations.append(f"{label}/{cname}: non-Default procMount is forbidden")
        c_seccomp = csec.get("seccompProfile")
        if c_seccomp is not None and c_seccomp.get("type") != "RuntimeDefault":
            violations.append(f"{label}/{cname}: container seccompProfile override forbidden")
        if csec.get("allowPrivilegeEscalation") is not False:
            violations.append(f"{label}/{cname}: allowPrivilegeEscalation must be false")
        if csec.get("readOnlyRootFilesystem") is not True:
            violations.append(f"{label}/{cname}: readOnlyRootFilesystem must be true")
        caps = csec.get("capabilities") or {}
        if "ALL" not in (caps.get("drop") or []):
            violations.append(f"{label}/{cname}: capabilities.drop must include 'ALL'")
        if caps.get("add"):
            violations.append(f"{label}/{cname}: capabilities.add must be empty")
        if require_ops:
            res = c.get("resources") or {}
            if not (res.get("limits") or {}).get("memory") or not (res.get("limits") or {}).get(
                "ephemeral-storage"
            ):
                violations.append(f"{label}/{cname}: missing memory/ephemeral-storage limits")
            if not c.get("livenessProbe") or not c.get("readinessProbe"):
                violations.append(f"{label}/{cname}: missing livenessProbe or readinessProbe")

    return violations


def _extract_env_names(pod_spec: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for c in pod_spec.get("containers") or []:
        for item in c.get("env") or []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                names.add(item["name"])
    return names


def _extract_egress_app_targets(netpol: dict[str, Any]) -> set[str]:
    targets: set[str] = set()
    for rule in (netpol.get("spec") or {}).get("egress") or []:
        for dest in rule.get("to") or []:
            labels = (dest.get("podSelector") or {}).get("matchLabels") or {}
            app = labels.get("app.kubernetes.io/name")
            if isinstance(app, str):
                targets.add(app)
    return targets


def _extract_ingress_app_callers(netpol: dict[str, Any]) -> set[str]:
    callers: set[str] = set()
    for rule in (netpol.get("spec") or {}).get("ingress") or []:
        for src in rule.get("from") or []:
            labels = (src.get("podSelector") or {}).get("matchLabels") or {}
            app = labels.get("app.kubernetes.io/name")
            if isinstance(app, str):
                callers.add(app)
    return callers


def _has_scoped_kube_dns_egress(netpol: dict[str, Any]) -> bool:
    for rule in (netpol.get("spec") or {}).get("egress") or []:
        for dest in rule.get("to") or []:
            ns_labels = (dest.get("namespaceSelector") or {}).get("matchLabels") or {}
            pod_labels = (dest.get("podSelector") or {}).get("matchLabels") or {}
            if (
                ns_labels.get("kubernetes.io/metadata.name") == "kube-system"
                and pod_labels.get("k8s-app") == "kube-dns"
            ):
                return True
    return False


def _extract_ipblock_excepts(netpol: dict[str, Any]) -> set[str]:
    excepts: set[str] = set()
    for rule in (netpol.get("spec") or {}).get("egress") or []:
        for dest in rule.get("to") or []:
            block = dest.get("ipBlock") or {}
            for cidr in block.get("except") or []:
                if isinstance(cidr, str):
                    excepts.add(cidr)
    return excepts


def _extract_keyless_entry(items: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not items:
        return None
    attestors = items[0].get("attestors") or []
    if not attestors:
        return None
    entries = attestors[0].get("entries") or []
    if not entries:
        return None
    return entries[0].get("keyless")
