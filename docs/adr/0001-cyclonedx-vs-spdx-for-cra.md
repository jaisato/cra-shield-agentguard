# ADR-0001: CycloneDX 1.6 Over SPDX for EU CRA SBOM, AIBOM, and VEX Compliance

- **Status**: Accepted
- **Date**: 2026-11-21
- **Deciders**: Principal Security Architect (CRA-Shield & AgentGuard)
- **Technical Story**: EU Cyber Resilience Act (CRA) Annex I/II machine-readable SBOM & VEX obligations, plus AI Bill of Materials (AIBOM) provenance for `target-agent`.

## Context and Problem Statement

The EU Cyber Resilience Act (Regulation (EU) 2024/2847) mandates that manufacturers generate machine-readable Software Bills of Materials (SBOMs) covering top-level and transitive dependencies, track actively exploited vulnerabilities under Article 14 (24h/72h/14d reporting SLAs), and document non-exploitability decisions cleanly for auditors and downstream enterprise customers. Additionally, because `CRA-Shield & AgentGuard` ships an AI agent microservice (`target-agent`), we need a unified schema capable of recording model versions, system-prompt SHA-256 hashes, and MCP tool manifests alongside OS/library dependencies.

We evaluated **CycloneDX 1.6** (ECMA-424) against **SPDX 2.3 / 3.0** (ISO/IEC 5962).

## Decision Drivers

- **Unified SBOM + VEX + AIBOM**: A single JSON schema supporting software packages (PURLs), Vulnerability Exploitability eXchange (VEX) analysis states (`in_triage`, `exploitable`, `not_affected`, `resolved` + standardized justifications), and AI/ML model components (`type: "machine-learning-model"`).
- **Zero-Friction Tooling Integration**: Native output from Syft (`syft -o cyclonedx-json`), Sigstore Cosign (`cosign attest --type cyclonedx`), Kyverno (`verifyImages[].attestations[].predicateType: cyclonedx`), and OSV PURL batch querying.
- **Deterministic Compliance Governance**: Strict validation of `not_affected` justifications (`code_not_present`, `code_not_reachable`, `protected_at_runtime`, etc.) without bolting on an external CSAF or OpenVEX document format.

## Considered Options

1. **CycloneDX 1.6 (Chosen)**
2. **SPDX 2.3 + OpenVEX / CSAF**
3. **SPDX 3.0 (Security + AI Profiles)**

## Decision Outcome

**Chosen option: CycloneDX 1.6 (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`).**

### Consequences

- **Positive**:
  - One canonical format serves CI SBOM generation (`reusable-cra-supply-chain.yml`), `target-agent` AIBOM provenance (`tools/cra-evidence-cli`), Cosign OCI attestations, Kyverno admission verification (`infra/k8s/kyverno/02-verify-sbom-attestation.yaml`), and `cra-correlator` VEX export (`GET /v1/incidents/{id}/vex`).
  - CycloneDX VEX natively enforces structured exploitability states and justifications inside `services/cra-correlator/src/cra_correlator/domain/services.py` (`build_cyclonedx_vex`).
  - PURL (`pkg:pypi/...`, `pkg:golang/...`, `pkg:npm/...`) extraction maps 1:1 to OSV `/v1/querybatch`.
- **Negative / Trade-offs**:
  - SPDX 2.3 remains slightly more common in pure open-source license-compliance legal workflows (e.g., Yocto/Linux kernel licensing). If a downstream enterprise customer requires SPDX for legal license review, Syft can emit a secondary SPDX artifact from the same OCI digest without changing our core VEX/AIBOM pipeline.
- **Verification**:
  - Validated end-to-end by `tools/cra-evidence-cli` (98.90% branch coverage), `services/cra-correlator` (99.75% branch coverage), and `benchmarks/supply-chain-e2e/results.json` (CycloneDX 1.6 VEX emitted in **46.302 ms**).
