"""Pure Domain Layer for EU CRA/NIS2 Surveillance & VEX Governance."""

from cra_correlator.domain.entities import CraIncident, KevEntry, OsvMatch, ProductRelease
from cra_correlator.domain.exceptions import (
    DomainError,
    IncidentNotFoundError,
    IntelFeedError,
    IntelFeedUnavailableError,
    InvalidInputError,
    IssueTrackerError,
)
from cra_correlator.domain.ports import (
    CisaKevIntelPort,
    EuvdIntelPort,
    IncidentRepositoryPort,
    IssueTrackerPort,
    OsvIntelPort,
    ReleaseRepositoryPort,
)
from cra_correlator.domain.services import (
    build_cyclonedx_vex,
    compute_sla_countdown,
    correlate_release_vulnerabilities,
    deterministic_incident_id,
)
from cra_correlator.domain.value_objects import (
    Article14Deadlines,
    CveId,
    EuvdId,
    ImageDigest,
    Purl,
    RiskTier,
    SbomComponent,
    SupportWindow,
    VexJustification,
    VexState,
)

__all__ = [
    "Article14Deadlines",
    "CisaKevIntelPort",
    "CraIncident",
    "CveId",
    "DomainError",
    "EuvdId",
    "EuvdIntelPort",
    "ImageDigest",
    "IncidentNotFoundError",
    "IncidentRepositoryPort",
    "IntelFeedError",
    "IntelFeedUnavailableError",
    "InvalidInputError",
    "IssueTrackerError",
    "IssueTrackerPort",
    "KevEntry",
    "OsvIntelPort",
    "OsvMatch",
    "ProductRelease",
    "Purl",
    "ReleaseRepositoryPort",
    "RiskTier",
    "SbomComponent",
    "SupportWindow",
    "VexJustification",
    "VexState",
    "build_cyclonedx_vex",
    "compute_sla_countdown",
    "correlate_release_vulnerabilities",
    "deterministic_incident_id",
]
