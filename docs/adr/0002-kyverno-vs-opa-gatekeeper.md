# ADR-0002: Kyverno Over OPA Gatekeeper for Kubernetes Cosign & SBOM Admission Control

- **Status**: Accepted
- **Date**: 2026-11-21
- **Deciders**: Principal Security Architect (CRA-Shield & AgentGuard)
- **Technical Story**: Fail-closed Kubernetes admission control verifying Sigstore Cosign keyless OIDC signatures, CycloneDX 1.6 SBOM attestations, and Restricted Pod Security Standards (`infra/k8s/kyverno/`).

## Context and Problem Statement

Shipping cryptographically signed multi-arch OCI images and CycloneDX SBOM attestations in CI is meaningless unless the Kubernetes cluster rejects unsigned, tampered, root, or mutable-tag (`:latest`) workloads at admission time. We evaluated **Kyverno** (`v1.14.4` / Helm chart `3.4.4`, patching CVE-2025-29778) against **OPA Gatekeeper + Ratify** for enforcing supply-chain integrity and container hardening in `cra-shield`.

## Decision Drivers

- **Native OCI Signature & Attestation Verification**: Built-in `verifyImages` rules verifying Sigstore Fulcio keyless OIDC certificates (`https://token.actions.githubusercontent.com`), Rekor transparency logs (`https://rekor.sigstore.dev`), and CycloneDX in-toto attestations without deploying a separate external verifier sidecar.
- **Kubernetes-Native Declarative YAML**: Policies are auditable by platform/SecOps engineers without maintaining Rego policy bundles and ExternalData providers.
- **Anti-Override Pod Security Hardening**: Ability to enforce non-root UID, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and immutable `@sha256:` digests across `containers`, `initContainers`, and `ephemeralContainers` (`Pod/ephemeralcontainers`).

## Considered Options

1. **Kyverno (`3.4.4` / `v1.14.4`) (Chosen)**
2. **OPA Gatekeeper + Ratify (ExternalData)**
3. **Kubernetes Native ValidatingAdmissionPolicy (CEL) Only**

## Decision Outcome

**Chosen option: Kyverno `v1.14.4` (paired with Kubernetes Namespace PSS `restricted:v1.31`).**

### Consequences

- **Positive**:
  - Three concise, version-controlled ClusterPolicies (`01-verify-cosign-signature.yaml`, `02-verify-sbom-attestation.yaml`, `03-enforce-non-root-restricted.yaml`) enforce full cryptographic provenance and container hardening with zero custom Rego runtime or Ratify broker.
  - Wildcard `imageReferences: ["*"]` eliminates registry-prefix bypasses where an attacker deploys an unsigned `docker.io/library/alpine` pod alongside signed `ghcr.io` images.
  - Offline policy auditing (`tests/k8s_security/`, 97.53% branch coverage) validates all 3 ClusterPolicies and all 6 Pod admission fixtures deterministically in PR CI (**100.0% rejection** of all 5 adverse fixtures; **100.0% admission** of `good-signed-pod.yaml`).
- **Negative / Trade-offs**:
  - Kyverno's `verifyImages` webhook runs as a MutatingWebhook (resolving mutable tags to digests if enabled); operators must sequence or audit validation rules carefully (documented in `infra/k8s/deploy-local-k8s.sh`) and keep Kyverno patched against admission bypass CVEs (explicitly pinned to Helm chart `3.4.4` to remediate CVE-2025-29778 `subjectRegExp` bypass).
  - Pure CEL `ValidatingAdmissionPolicy` lacks built-in Cosign/Rekor/OCI attestation verification, though it could supplement Policy `03` in future Kubernetes 1.32+ clusters.
