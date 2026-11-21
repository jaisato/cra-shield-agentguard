"""Infrastructure YAML Filesystem Adapter implementing ManifestRepositoryPort."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


def load_yaml_documents(path: Path) -> list[dict[str, Any]]:
    """Load a single- or multi-document Kubernetes/Kyverno YAML file."""
    raw = path.read_text(encoding="utf-8")
    docs = [doc for doc in yaml.safe_load_all(raw) if doc is not None]
    for doc in docs:
        if not isinstance(doc, dict):
            raise ValueError(f"Expected YAML mapping document in {path}")
    return docs


def load_yaml_list(path: Path) -> list[dict[str, Any]]:
    """Load a Falco YAML ruleset file (top-level list of list/macro/rule mappings)."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"Expected top-level YAML list in {path}")
    return data


class FilesystemManifestRepository:
    """Reads real K8s manifests, Kyverno policies, Pod fixtures, and Falco rules from disk."""

    def __init__(self, k8s_root: Path) -> None:
        self._root = k8s_root

    def load_k8s_manifests(self) -> list[dict[str, Any]]:
        docs: list[dict[str, Any]] = []
        for path in sorted((self._root / "manifests").glob("*.yaml")):
            docs.extend(load_yaml_documents(path))
        return docs

    def load_kyverno_policies(self) -> list[dict[str, Any]]:
        docs: list[dict[str, Any]] = []
        for path in sorted((self._root / "kyverno").glob("*.yaml")):
            docs.extend(load_yaml_documents(path))
        return docs

    def load_pod_fixture(self, filename: str) -> dict[str, Any]:
        return load_yaml_documents(self._root / "kyverno" / "fixtures" / filename)[0]

    def load_falco_ruleset(self, filename: str) -> list[dict[str, Any]]:
        return load_yaml_list(self._root / "falco" / filename)


class InMemoryAttestationRegistry:
    """Test double implementing SignatureAttestationPort for signed vs unsigned OCI digests."""

    def __init__(self, *, signed_images: set[str], attested_images: set[str]) -> None:
        self._signed = signed_images
        self._attested = attested_images

    def is_cosign_verified(self, image_ref: str) -> bool:
        return image_ref in self._signed

    def has_cyclonedx_sbom_attestation(self, image_ref: str) -> bool:
        return image_ref in self._attested
