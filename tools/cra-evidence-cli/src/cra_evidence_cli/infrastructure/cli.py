"""CLI Inbound Adapter for generating CycloneDX AIBOM and validated cra-evidence.json."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import yaml

from cra_evidence_cli.application import BuildAibomUseCase, GenerateCraEvidenceUseCase
from cra_evidence_cli.infrastructure.schema_validator import JsonSchemaEvidenceValidator


def _load_sarif_strict(path_str: str | None) -> dict[str, Any] | None:
    """Fail closed when an explicit SARIF path is missing or invalid JSON."""
    if not path_str:
        return None
    path = Path(path_str)
    if not path.is_file():
        raise FileNotFoundError(f"SARIF file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in SARIF file: {path}")
    return data


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cra-evidence-cli")
    sub = parser.add_subparsers(dest="command", required=True)

    aibom_p = sub.add_parser("build-aibom", help="Convert aibom-manifest.yaml to CycloneDX AIBOM")
    aibom_p.add_argument("--manifest", required=True, type=Path)
    aibom_p.add_argument("--release-version", required=True)
    aibom_p.add_argument("--prompt-hash", action="append", default=[])
    aibom_p.add_argument("--output", required=True, type=Path)

    ev_p = sub.add_parser("generate-evidence", help="Build and validate cra-evidence.json")
    ev_p.add_argument("--schema", required=True, type=Path)
    ev_p.add_argument("--product-name", required=True)
    ev_p.add_argument("--release-version", required=True)
    ev_p.add_argument("--support-months", type=int, default=24)
    ev_p.add_argument("--contact-email", required=True)
    ev_p.add_argument("--oci-reference", required=True)
    ev_p.add_argument("--digest", required=True)
    ev_p.add_argument("--platforms", default="linux/amd64,linux/arm64")
    ev_p.add_argument("--sbom", required=True, type=Path)
    ev_p.add_argument("--aibom", type=Path, default=None)
    ev_p.add_argument("--oidc-issuer", default="https://token.actions.githubusercontent.com")
    ev_p.add_argument("--certificate-identity", required=True)
    ev_p.add_argument("--rekor-log-id", default=None)
    ev_p.add_argument("--signature-verified", action="store_true")
    ev_p.add_argument("--semgrep-sarif", default=None)
    ev_p.add_argument("--checkov-sarif", default=None)
    ev_p.add_argument("--trivy-sarif", default=None)
    ev_p.add_argument("--output", required=True, type=Path)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "build-aibom":
        manifest = yaml.safe_load(args.manifest.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError(f"Expected YAML mapping in {args.manifest}")
        aibom_doc = BuildAibomUseCase().execute(
            manifest,
            release_version=args.release_version,
            prompt_hashes=args.prompt_hash or None,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(aibom_doc, indent=2, sort_keys=True), encoding="utf-8")
        return 0

    validator = JsonSchemaEvidenceValidator(args.schema)
    use_case = GenerateCraEvidenceUseCase(validator)
    platforms = [p.strip() for p in args.platforms.split(",") if p.strip()]

    aibom_bytes: bytes | None = None
    if args.aibom is not None:
        if not args.aibom.is_file():
            raise FileNotFoundError(f"AIBOM file not found: {args.aibom}")
        aibom_bytes = args.aibom.read_bytes()

    evidence = use_case.execute(
        product_name=args.product_name,
        release_version=args.release_version,
        support_months=args.support_months,
        contact_email=args.contact_email,
        oci_reference=args.oci_reference,
        digest=args.digest,
        platforms=platforms,
        sbom_bytes=args.sbom.read_bytes(),
        aibom_bytes=aibom_bytes,
        oidc_issuer=args.oidc_issuer,
        certificate_identity=args.certificate_identity,
        rekor_log_id=args.rekor_log_id,
        signature_verified=args.signature_verified,
        semgrep_sarif=_load_sarif_strict(args.semgrep_sarif),
        checkov_sarif=_load_sarif_strict(args.checkov_sarif),
        trivy_sarif=_load_sarif_strict(args.trivy_sarif),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2, sort_keys=True), encoding="utf-8")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
