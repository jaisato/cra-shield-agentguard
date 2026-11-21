"""Outbound Ports for Kubernetes, Kyverno, and Falco Security Verification."""

from __future__ import annotations

from typing import Any, Protocol


class ManifestRepositoryPort(Protocol):
    """Loads YAML Kubernetes manifests, Kyverno policies, Pod fixtures, and Falco rulesets."""

    def load_k8s_manifests(self) -> list[dict[str, Any]]: ...

    def load_kyverno_policies(self) -> list[dict[str, Any]]: ...

    def load_pod_fixture(self, filename: str) -> dict[str, Any]: ...

    def load_falco_ruleset(self, filename: str) -> list[dict[str, Any]]: ...


class SignatureAttestationPort(Protocol):
    """Resolves whether an OCI image digest holds a valid Cosign OIDC signature & CycloneDX SBOM."""

    def is_cosign_verified(self, image_ref: str) -> bool: ...

    def has_cyclonedx_sbom_attestation(self, image_ref: str) -> bool: ...
