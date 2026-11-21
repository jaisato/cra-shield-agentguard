"""Application Use Cases for CycloneDX AIBOM generation, SARIF aggregation, and CRA evidence."""

from __future__ import annotations

import hashlib
import json
import math
from datetime import UTC, datetime
from typing import Any

from cra_evidence_cli.domain import (
    AibomMetadata,
    CraEvidenceBundle,
    SbomMetadata,
    ScanSummary,
    SchemaValidatorPort,
)


def _parse_finite_float(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _classify_sarif_severity(
    result: dict[str, Any],
    rule_severities: dict[str, float],
    rule_levels: dict[str, str],
) -> str:
    """Map SARIF 2.1.0 security-severity or level (with rule defaultConfiguration fallback)."""
    props = result.get("properties")
    score = _parse_finite_float(props.get("security-severity")) if isinstance(props, dict) else None

    rule_id = result.get("ruleId")
    if score is None and isinstance(rule_id, str) and rule_id in rule_severities:
        score = rule_severities[rule_id]

    if score is not None:
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"

    raw_level = result.get("level")
    if not isinstance(raw_level, str) and isinstance(rule_id, str):
        raw_level = rule_levels.get(rule_id, "warning")
    level = str(raw_level or "warning").lower()
    if level == "error":
        return "high"
    if level == "warning":
        return "medium"
    return "low"


class ParseSarifSummaryUseCase:
    """Aggregates normalized severity counts from a SARIF 2.1.0 document."""

    def execute(self, sarif_doc: dict[str, Any]) -> ScanSummary:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        runs = sarif_doc.get("runs", [])
        if not isinstance(runs, list):
            return ScanSummary()

        for run in runs:
            if not isinstance(run, dict):
                continue
            rule_severities, rule_levels = self._extract_rule_metadata(run)
            results = run.get("results", [])
            if not isinstance(results, list):
                continue
            for res in results:
                if isinstance(res, dict):
                    bucket = _classify_sarif_severity(res, rule_severities, rule_levels)
                    counts[bucket] += 1
        return ScanSummary(**counts)

    @staticmethod
    def _extract_rule_metadata(run: dict[str, Any]) -> tuple[dict[str, float], dict[str, str]]:
        severities: dict[str, float] = {}
        levels: dict[str, str] = {}
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        rules = driver.get("rules") if isinstance(driver, dict) else None
        if not isinstance(rules, list):
            return severities, levels
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            rule_id = rule.get("id")
            if not isinstance(rule_id, str):
                continue
            props = rule.get("properties")
            if isinstance(props, dict):
                score = _parse_finite_float(props.get("security-severity"))
                if score is not None:
                    severities[rule_id] = score
            default_cfg = rule.get("defaultConfiguration")
            if isinstance(default_cfg, dict) and isinstance(default_cfg.get("level"), str):
                levels[rule_id] = default_cfg["level"]
        return severities, levels


class BuildAibomUseCase:
    """Converts a declarative aibom-manifest mapping into a CycloneDX 1.6 AIBOM JSON document."""

    def execute(
        self,
        manifest: dict[str, Any],
        *,
        release_version: str,
        prompt_hashes: list[str] | None = None,
        timestamp: datetime | None = None,
    ) -> dict[str, Any]:
        service = str(manifest.get("service", "unknown-ai-service"))
        tier = str(manifest.get("eu_ai_act_transparency_tier", "limited-risk-article-50"))
        models = manifest.get("models")
        ml_libs = manifest.get("ml_libraries")
        prompts = manifest.get("prompts")

        components: list[dict[str, Any]] = []
        if isinstance(models, list):
            for model in models:
                if isinstance(model, dict) and model.get("name"):
                    components.append(
                        {
                            "type": "machine-learning-model",
                            "name": str(model["name"]),
                            "supplier": {"name": str(model.get("provider", "unknown"))},
                            "description": str(model.get("purpose", "")),
                            "licenses": [
                                {"license": {"name": str(model.get("license", "UNKNOWN"))}}
                            ],
                        }
                    )
        if isinstance(ml_libs, list):
            for lib in ml_libs:
                if isinstance(lib, str) and lib.strip():
                    components.append({"type": "library", "name": lib.strip()})

        effective_hashes = list(prompt_hashes or [])
        if not effective_hashes and isinstance(prompts, list):
            for p in prompts:
                if isinstance(p, dict):
                    digest = hashlib.sha256(
                        json.dumps(p, sort_keys=True).encode("utf-8")
                    ).hexdigest()
                    effective_hashes.append(f"sha256:{digest}")

        now = (timestamp or datetime.now(UTC)).astimezone(UTC)
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "component": {
                    "type": "application",
                    "name": service,
                    "version": release_version,
                },
                "properties": [
                    {"name": "eu.ai_act.transparency_tier", "value": tier},
                    *[
                        {"name": "ai.prompt.sha256", "value": ph}
                        for ph in dict.fromkeys(effective_hashes)
                    ],
                ],
            },
            "components": components,
        }


class GenerateCraEvidenceUseCase:
    """Assembles and schema-validates cra-evidence.json from SBOM, AIBOM, and SARIF inputs."""

    def __init__(self, validator: SchemaValidatorPort) -> None:
        self._validator = validator

    def execute(
        self,
        *,
        product_name: str,
        release_version: str,
        support_months: int,
        contact_email: str,
        oci_reference: str,
        digest: str,
        platforms: list[str],
        sbom_bytes: bytes,
        aibom_bytes: bytes | None,
        oidc_issuer: str,
        certificate_identity: str,
        rekor_log_id: str | None,
        signature_verified: bool,
        semgrep_sarif: dict[str, Any] | None,
        checkov_sarif: dict[str, Any] | None,
        trivy_sarif: dict[str, Any] | None,
        released_at: datetime | None = None,
    ) -> dict[str, Any]:
        sbom_doc = json.loads(sbom_bytes.decode("utf-8"))
        if not isinstance(sbom_doc, dict) or sbom_doc.get("bomFormat") != "CycloneDX":
            raise ValueError("SBOM document must be a JSON object with bomFormat == 'CycloneDX'")
        raw_components = sbom_doc.get("components")
        if raw_components is None:
            components_list: list[Any] = []
        elif isinstance(raw_components, list):
            components_list = raw_components
        else:
            raise ValueError("SBOM 'components' field must be a JSON array or null")

        spec_ver = str(sbom_doc.get("specVersion", ""))
        sbom_meta = SbomMetadata(
            spec_version=spec_ver,
            sha256=hashlib.sha256(sbom_bytes).hexdigest(),
            component_count=len(components_list),
        )

        aibom_meta: AibomMetadata | None = None
        if aibom_bytes is not None:
            aibom_doc = json.loads(aibom_bytes.decode("utf-8"))
            if not isinstance(aibom_doc, dict) or aibom_doc.get("bomFormat") != "CycloneDX":
                raise ValueError("AIBOM must be a JSON object with bomFormat == 'CycloneDX'")
            ai_components = aibom_doc.get("components")
            models = tuple(
                str(c["name"])
                for c in (ai_components if isinstance(ai_components, list) else [])
                if isinstance(c, dict)
                and c.get("type") == "machine-learning-model"
                and isinstance(c.get("name"), str)
                and c["name"].strip()
            )
            metadata = aibom_doc.get("metadata")
            props = metadata.get("properties") if isinstance(metadata, dict) else None
            prompt_hashes = tuple(
                str(p["value"])
                for p in (props if isinstance(props, list) else [])
                if isinstance(p, dict)
                and p.get("name") == "ai.prompt.sha256"
                and isinstance(p.get("value"), str)
            )
            aibom_meta = AibomMetadata(
                sha256=hashlib.sha256(aibom_bytes).hexdigest(),
                models=models,
                prompt_hashes=prompt_hashes,
            )

        sarif_parser = ParseSarifSummaryUseCase()
        sarif_generated = all(
            doc is not None for doc in (semgrep_sarif, checkov_sarif, trivy_sarif)
        )
        bundle = CraEvidenceBundle(
            product_name=product_name,
            release_version=release_version,
            released_at=released_at or datetime.now(UTC),
            support_months=support_months,
            contact_email=contact_email,
            oci_reference=oci_reference,
            digest=digest,
            platforms=tuple(platforms),
            sbom=sbom_meta,
            aibom=aibom_meta,
            oidc_issuer=oidc_issuer,
            certificate_identity=certificate_identity,
            rekor_log_id=rekor_log_id,
            signature_verified=signature_verified,
            sarif_generated=sarif_generated,
            semgrep=sarif_parser.execute(semgrep_sarif or {"runs": []}),
            checkov=sarif_parser.execute(checkov_sarif or {"runs": []}),
            trivy=sarif_parser.execute(trivy_sarif or {"runs": []}),
        )
        evidence = bundle.to_dict()
        errors = self._validator.validate(evidence)
        if errors:
            raise ValueError(f"Generated cra-evidence.json failed schema validation: {errors}")
        return evidence
