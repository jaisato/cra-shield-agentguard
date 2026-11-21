"""Outbound Hexagonal Ports (Protocols) for CRA/NIS2 Surveillance."""

from __future__ import annotations

from typing import Protocol

from cra_correlator.domain.entities import CraIncident, KevEntry, OsvMatch, ProductRelease
from cra_correlator.domain.value_objects import Purl


class ReleaseRepositoryPort(Protocol):
    """Persistence port for tracked ProductRelease aggregates."""

    def save(self, release: ProductRelease) -> None: ...

    def list_all(self) -> list[ProductRelease]: ...

    def get_by_id(self, release_id: str) -> ProductRelease | None: ...


class IncidentRepositoryPort(Protocol):
    """Persistence port for correlated CraIncident aggregates."""

    def save(self, incident: CraIncident) -> None: ...

    def get_by_id(self, incident_id: str) -> CraIncident | None: ...

    def list_all(self) -> list[CraIncident]: ...


class EuvdIntelPort(Protocol):
    """Outbound port querying ENISA European Vulnerability Database (EUVD)."""

    def fetch_kev_entries(self) -> list[KevEntry]: ...


class CisaKevIntelPort(Protocol):
    """Outbound fallback port querying CISA Known Exploited Vulnerabilities catalog."""

    def fetch_kev_entries(self) -> list[KevEntry]: ...


class OsvIntelPort(Protocol):
    """Outbound port resolving exact PURL package versions to CVEs via OSV."""

    def query_batch(self, purls: list[Purl]) -> list[OsvMatch]: ...


class IssueTrackerPort(Protocol):
    """Outbound port opening CRA Article 14 incident issues (e.g., GitHub Issues)."""

    def open_article14_issue(self, incident: CraIncident) -> str: ...
