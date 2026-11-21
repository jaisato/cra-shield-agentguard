"""Pure Domain Value Objects and calendar/evidence invariants for CRA supply-chain artifacts."""

from __future__ import annotations

import calendar
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
_OCI_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_SEMVER_RE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$")
_ALLOWED_PLATFORMS = frozenset({"linux/amd64", "linux/arm64"})


def add_calendar_months(start: datetime, months: int) -> datetime:
    """Add calendar months accurately, clamping month-end days (e.g., Jan 31 + 1m -> Feb 28/29)."""
    if months < 1 or months > 120:
        raise ValueError("support months must be between 1 and 120")
    zero_based_month = (start.month - 1) + months
    target_year = start.year + zero_based_month // 12
    target_month = (zero_based_month % 12) + 1
    last_day = calendar.monthrange(target_year, target_month)[1]
    target_day = min(start.day, last_day)
    return start.replace(year=target_year, month=target_month, day=target_day)


@dataclass(frozen=True, slots=True)
class ScanSummary:
    """Normalized severity counts extracted from a SARIF 2.1.0 security report."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0

    def __post_init__(self) -> None:
        for field_name in ("critical", "high", "medium", "low"):
            if getattr(self, field_name) < 0:
                raise ValueError(f"{field_name} count must be >= 0")

    def to_dict(self) -> dict[str, int]:
        return {
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
        }


@dataclass(frozen=True, slots=True)
class SbomMetadata:
    """CycloneDX SBOM metadata embedded in cra-evidence.json."""

    spec_version: str
    sha256: str
    component_count: int

    def __post_init__(self) -> None:
        if self.spec_version not in {"1.5", "1.6"}:
            raise ValueError(f"Unsupported CycloneDX spec_version: {self.spec_version!r}")
        if not _SHA256_HEX_RE.match(self.sha256):
            raise ValueError(f"Invalid SBOM sha256: {self.sha256!r}")
        if self.component_count < 0:
            raise ValueError("component_count must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": "CycloneDX",
            "spec_version": self.spec_version,
            "sha256": self.sha256,
            "component_count": self.component_count,
        }


@dataclass(frozen=True, slots=True)
class AibomMetadata:
    """CycloneDX AIBOM metadata for AI-enabled services."""

    sha256: str
    models: tuple[str, ...]
    prompt_hashes: tuple[str, ...]

    def __post_init__(self) -> None:
        if not _SHA256_HEX_RE.match(self.sha256):
            raise ValueError(f"Invalid AIBOM sha256: {self.sha256!r}")
        for digest in self.prompt_hashes:
            if not _OCI_DIGEST_RE.match(digest):
                raise ValueError(f"Invalid prompt hash: {digest!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": "CycloneDX-AIBOM",
            "sha256": self.sha256,
            "models": list(dict.fromkeys(self.models)),
            "prompt_hashes": list(dict.fromkeys(self.prompt_hashes)),
        }


@dataclass(frozen=True, slots=True)
class CraEvidenceBundle:
    """Domain Aggregate representing a complete CRA release compliance bundle."""

    product_name: str
    release_version: str
    released_at: datetime
    support_months: int
    contact_email: str
    oci_reference: str
    digest: str
    platforms: tuple[str, ...]
    sbom: SbomMetadata
    aibom: AibomMetadata | None
    oidc_issuer: str
    certificate_identity: str
    rekor_log_id: str | None
    signature_verified: bool
    sarif_generated: bool
    semgrep: ScanSummary
    checkov: ScanSummary
    trivy: ScanSummary

    def __post_init__(self) -> None:
        if not (2 <= len(self.product_name.strip()) <= 120):
            raise ValueError("product_name must be between 2 and 120 characters")
        if not _SEMVER_RE.match(self.release_version):
            raise ValueError(f"Invalid semantic release_version: {self.release_version!r}")
        if self.released_at.tzinfo is None or self.released_at.utcoffset() is None:
            raise ValueError("released_at must be timezone-aware")
        if not (1 <= self.support_months <= 120):
            raise ValueError("support_months must be between 1 and 120")
        if not _OCI_DIGEST_RE.match(self.digest):
            raise ValueError(f"Invalid OCI digest: {self.digest!r}")
        if not self.platforms:
            raise ValueError("platforms must contain at least one architecture")
        unsupported = sorted(set(self.platforms) - _ALLOWED_PLATFORMS)
        if unsupported:
            raise ValueError(f"Unsupported platform(s): {', '.join(unsupported)}")

    def to_dict(self) -> dict[str, Any]:
        released_utc = self.released_at.astimezone(UTC)
        support_end = add_calendar_months(released_utc, self.support_months)
        sig: dict[str, Any] = {
            "method": "sigstore-cosign-keyless",
            "oidc_issuer": self.oidc_issuer,
            "certificate_identity": self.certificate_identity,
            "verified": self.signature_verified,
        }
        if self.rekor_log_id:
            sig["rekor_log_id"] = self.rekor_log_id

        doc: dict[str, Any] = {
            "schema_version": "1.0.0",
            "product_name": self.product_name,
            "release_version": self.release_version,
            "released_at": released_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "support_period": {
                "months": self.support_months,
                "support_end_date": support_end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "contact_email": self.contact_email,
            },
            "artifact": {
                "oci_reference": self.oci_reference,
                "digest": self.digest,
                "platforms": list(dict.fromkeys(self.platforms)),
            },
            "sbom": self.sbom.to_dict(),
            "signature": sig,
            "security_scans": {
                "sarif_generated": self.sarif_generated,
                "semgrep": self.semgrep.to_dict(),
                "checkov": self.checkov.to_dict(),
                "trivy": self.trivy.to_dict(),
            },
        }
        if self.aibom is not None:
            doc["aibom"] = self.aibom.to_dict()
        return doc
