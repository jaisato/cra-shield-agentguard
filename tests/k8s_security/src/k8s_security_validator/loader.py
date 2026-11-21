"""Infrastructure YAML Loader Adapter for Kubernetes, Kyverno, and Falco artifacts."""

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
