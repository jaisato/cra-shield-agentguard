"""Immutable Domain Value Objects for CRA Article 14, SBOM PURLs, and CycloneDX VEX."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from cra_correlator.domain.exceptions import InvalidInputError

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}\Z")
_EUVD_RE = re.compile(r"^EUVD-\d{4}-\d{4,}\Z")
_PURL_RE = re.compile(r"^pkg:[a-z0-9._+-]+/[^\s\x00-\x1f\x7f]+@[^\s\x00-\x1f\x7f]+\Z")
_DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}\Z")


class RiskTier(StrEnum):
    """CRA/NIS2 risk-based prioritization tiers."""

    P0_CRA_ART14_KEV = "P0_CRA_ART14_KEV"
    P1_CRITICAL_NON_KEV = "P1_CRITICAL_NON_KEV"
    P2_STANDARD = "P2_STANDARD"


class VexState(StrEnum):
    """CycloneDX VEX impact analysis states."""

    IN_TRIAGE = "in_triage"
    EXPLOITABLE = "exploitable"
    NOT_AFFECTED = "not_affected"
    RESOLVED = "resolved"


class VexJustification(StrEnum):
    """CycloneDX VEX standard justifications when marking a component not_affected."""

    CODE_NOT_PRESENT = "code_not_present"
    CODE_NOT_REACHABLE = "code_not_reachable"
    REQUIRES_CONFIGURATION = "requires_configuration"
    REQUIRES_DEPENDENCY = "requires_dependency"
    REQUIRES_ENVIRONMENT = "requires_environment"
    PROTECTED_BY_COMPILER = "protected_by_compiler"
    PROTECTED_AT_RUNTIME = "protected_at_runtime"
    PROTECTED_AT_PERIMETER = "protected_at_perimeter"
    PROTECTED_BY_MITIGATING_CONTROL = "protected_by_mitigating_control"


@dataclass(frozen=True, slots=True)
class CveId:
    """Validated canonical CVE identifier."""

    value: str

    def __post_init__(self) -> None:
        normalized = self.value.strip().upper()
        if not _CVE_RE.match(normalized):
            raise InvalidInputError(f"Invalid CVE identifier: {self.value!r}")
        object.__setattr__(self, "value", normalized)


@dataclass(frozen=True, slots=True)
class EuvdId:
    """Validated ENISA European Vulnerability Database (EUVD) identifier."""

    value: str

    def __post_init__(self) -> None:
        normalized = self.value.strip().upper()
        if not _EUVD_RE.match(normalized):
            raise InvalidInputError(f"Invalid ENISA EUVD identifier: {self.value!r}")
        object.__setattr__(self, "value", normalized)


@dataclass(frozen=True, slots=True)
class Purl:
    """Validated versioned Package URL (pkg:<ecosystem>/<name>@<version>) without whitespace."""

    value: str

    def __post_init__(self) -> None:
        if any(ch in self.value for ch in ("\n", "\r", "\x00")):
            raise InvalidInputError(f"Invalid versioned Package URL (PURL): {self.value!r}")
        cleaned = self.value.strip()
        if not _PURL_RE.match(cleaned):
            raise InvalidInputError(f"Invalid versioned Package URL (PURL): {self.value!r}")
        object.__setattr__(self, "value", cleaned)


@dataclass(frozen=True, slots=True)
class ImageDigest:
    """Validated immutable OCI image SHA-256 digest."""

    value: str

    def __post_init__(self) -> None:
        cleaned = self.value.strip().lower()
        if not _DIGEST_RE.match(cleaned):
            raise InvalidInputError(f"Invalid OCI image digest: {self.value!r}")
        object.__setattr__(self, "value", cleaned)


@dataclass(frozen=True, slots=True)
class SupportWindow:
    """Declared EU CRA manufacturer support window (timezone-aware UTC)."""

    released_at: datetime
    support_until: datetime

    def __post_init__(self) -> None:
        if self.released_at.tzinfo is None or self.support_until.tzinfo is None:
            raise InvalidInputError("SupportWindow timestamps must be timezone-aware")
        if self.support_until <= self.released_at:
            raise InvalidInputError("support_until must be strictly after released_at")

    def is_active(self, now: datetime) -> bool:
        return self.support_until.astimezone(UTC) >= now.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class Article14Deadlines:
    """Statutory EU Cyber Resilience Act Article 14 reporting deadlines (24h / 72h / 14d)."""

    detected_at: datetime
    early_warning_24h: datetime
    notification_72h: datetime
    final_report_14d: datetime

    @classmethod
    def from_detection(cls, detected_at: datetime) -> Article14Deadlines:
        if detected_at.tzinfo is None:
            raise InvalidInputError("detected_at must be timezone-aware")
        base = detected_at.astimezone(UTC)
        return cls(
            detected_at=base,
            early_warning_24h=base + timedelta(hours=24),
            notification_72h=base + timedelta(hours=72),
            final_report_14d=base + timedelta(days=14),
        )


@dataclass(frozen=True, slots=True)
class SbomComponent:
    """Single CycloneDX SBOM component tracked for vulnerability correlation."""

    purl: Purl
    name: str
    version: str
    bom_ref: str
