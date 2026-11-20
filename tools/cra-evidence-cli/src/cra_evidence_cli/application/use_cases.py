"""Application Use Cases for CycloneDX AIBOM generation, SARIF aggregation, and CRA evidence."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Protocol

from cra_evidence_cli.domain import (
    AibomMetadata,
    CraEvidenceBundle,
    SbomMetadata,
    ScanSummary,
)


class SchemaValidatorPort(Protocol):
    """Port validating generated cra-evidence.json against the JSON Schema contract."""

    def validate(self, payload: dict[str, Any]) -> list[str]: ...


def _classify_sarif_severity(
    result: dict[str, Any], rule_severities: dict[str, float]
) -> str:
    """Map SARIF result properties/rule security-severity or level into critical/high/medium/low."""
    props = result.get("properties")
    score: float | None = None
    if isinstance(props, dict):
        raw_score = props.get("security-severity")
        if raw_score is not None:
            try:
                score = float(raw_score)
            except (TypeError, ValueError):
                score = None

    if score is None:
        rule_id = result.get("ruleId")
        if isinstance(rule_id, str) and rule_id in rule_severities:
            score = rule_severities[rule_id]

    if score is not None:
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"

    level = str(result.get("level", "warning")).lower()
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
            rule_severities = self._extract_rule_severities(run)
            results = run.get("results", [])
            if not isinstance(results, list):
                continue
            for res in results:
                if isinstance(res, dict):
                    bucket = _classify_sarif_severity(res, rule_severities)
                    counts[bucket] += 1
        return ScanSummary(**counts)

    @staticmethod
    def _extract_rule_severities(run: dict[str, Any]) -> dict[str, float]:
        out: dict[str, float] = {}
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        rules = driver.get("rules") if isinstance(driver, dict) else None
        if not isinstance(rules, list):
            return out
        for rule in rules:
            if not isinstance(rule, dict):
                continue
            rule_id = rule.get("id")
            props = rule.get("properties")
            if isinstance(rule_id, str) and isinstance(props, dict):
                raw_score = props.get("security-severity")
                if raw_score is not None:
                    try:
                        out[rule_id] = float(raw_score)
                    except (TypeError, ValueError):
                        continue
        return out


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
        models = manifest.get("models", [])
        ml_libs = manifest.get("ml_libraries", [])
        prompts = manifest.get("prompts", [])

        components: list[dict[str, Any]] = []
        for model in models:
            if isinstance(model, dict) and model.get("name"):
                components.append(
                    {
                        "type": "machine-learning-model",
                        "name": str(model["name"]),
                        "supplier": {"name": str(model.get("provider", "unknown"))},
                        "description": str(model.get("purpose", "")),
                        "licenses": [{"license": {"name": str(model.get("license", "UNKNOWN"))}}],
                    }
                )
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
        semgrep_sarif: dict[str, Any],
        checkov_sarif: dict[str, Any],
        trivy_sarif: dict[str, Any],
        released_at: datetime | None = None,
    ) -> dict[str, Any]:
        sbom_doc = json.loads(sbom_bytes.decode("utf-8"))
        spec_ver = str(sbom_doc.get("specVersion", "1.6"))
        sbom_meta = SbomMetadata(
            spec_version=spec_ver if spec_ver in {"1.5", "1.6"} else "1.6",
            sha256=hashlib.sha256(sbom_bytes).hexdigest(),
            component_count=len(sbom_doc.get("components", [])),
        )

        aibom_meta: AibomMetadata | None = None
        if aibom_bytes is not None:
            aibom_doc = json.loads(aibom_bytes.decode("utf-8"))
            models = tuple(
                str(c["name"])
                for c in aibom_doc.get("components", [])
                if isinstance(c, dict) and c.get("type") == "machine-learning-model"
            )
            props = aibom_doc.get("metadata", {}).get("properties", [])
            prompt_hashes = tuple(
                str(p["value"])
                for p in props
                if isinstance(p, dict) and p.get("name") == "ai.prompt.sha256"
            )
            aibom_meta = AibomMetadata(
                sha256=hashlib.sha256(aibom_bytes).hexdigest(),
                models=models,
                prompt_hashes=prompt_hashes,
            )

        sarif_parser = ParseSarifSummaryUseCase()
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
            semgrep=sarif_parser.execute(semgrep_sarif),
            checkov=sarif_parser.execute(checkov_sarif),
            trivy=sarif_parser.execute(trivy_sarif),
        )
        evidence = bundle.to_dict()
        errors = self._validator.validate(evidence)
        if errors:
            raise ValueError(f"Generated cra-evidence.json failed schema validation: {errors}")
        return evidence
