"""Loader for the declarative AIBOM manifest consumed by the CRA supply-chain pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from target_agent.domain.value_objects import SystemContext


def load_aibom_manifest(manifest_path: Path, system_context: SystemContext) -> dict[str, Any]:
    """Load aibom-manifest.yaml once and enrich with SHA-256 prompt_hashes (CRA schema aligned)."""
    raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected YAML mapping in {manifest_path}")
    prompt_hash = system_context.sha256_hash()
    enriched = dict(raw)
    enriched["system_prompt_sha256"] = prompt_hash
    enriched["prompt_hashes"] = [prompt_hash]
    return enriched
