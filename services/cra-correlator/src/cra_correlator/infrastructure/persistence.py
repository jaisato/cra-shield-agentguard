"""SQLAlchemy 2.0 Persistence Adapters with atomic ON CONFLICT upserts (PostgreSQL & SQLite)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    Column,
    Engine,
    Float,
    ForeignKey,
    Index,
    MetaData,
    String,
    Table,
    Text,
    create_engine,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.pool import StaticPool

from cra_correlator.domain import (
    Article14Deadlines,
    CraIncident,
    CveId,
    EuvdId,
    ImageDigest,
    ProductRelease,
    Purl,
    RiskTier,
    SbomComponent,
    SupportWindow,
    VexJustification,
    VexState,
)

metadata = MetaData()

releases_table = Table(
    "cra_releases",
    metadata,
    Column("release_id", String(64), primary_key=True),
    Column("product_name", String(128), nullable=False),
    Column("release_version", String(64), nullable=False),
    Column("image_digest", String(80), nullable=False),
    Column("released_at", String(40), nullable=False),
    Column("support_until", String(40), nullable=False),
    Column("signature_verified", Boolean, nullable=False),
    Column("components_json", Text, nullable=False),
    Column("evidence_json", Text, nullable=False),
)

incidents_table = Table(
    "cra_incidents",
    metadata,
    Column("incident_id", String(64), primary_key=True),
    Column(
        "release_id",
        String(64),
        ForeignKey("cra_releases.release_id", ondelete="CASCADE"),
        nullable=False,
    ),
    Column("product_name", String(128), nullable=False),
    Column("release_version", String(64), nullable=False),
    Column("cve_id", String(32), nullable=False),
    Column("euvd_id", String(32), nullable=True),
    Column("affected_purl", String(512), nullable=False),
    Column("risk_tier", String(32), nullable=False),
    Column("intel_sources_json", Text, nullable=False),
    Column("summary", Text, nullable=False),
    Column("cvss_score", Float, nullable=True),
    Column("detected_at", String(40), nullable=False),
    Column("early_warning_24h", String(40), nullable=False),
    Column("notification_72h", String(40), nullable=False),
    Column("final_report_14d", String(40), nullable=False),
    Column("vex_state", String(32), nullable=False),
    Column("vex_justification", String(64), nullable=True),
    Column("vex_detail", Text, nullable=False),
    Column("github_issue_url", String(512), nullable=True),
    Column("vex_document_json", Text, nullable=False),
    Index("ix_cra_incidents_release_id", "release_id"),
    Index("ix_cra_incidents_cve_id", "cve_id"),
    Index("ix_cra_incidents_risk_vex", "risk_tier", "vex_state"),
)


def create_correlator_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine for PostgreSQL or SQLite and ensure tables exist."""
    kwargs: dict[str, Any] = {"future": True, "pool_pre_ping": True}
    if database_url.startswith("sqlite:"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if database_url.startswith("sqlite:///:memory:"):
            kwargs["poolclass"] = StaticPool
    engine = create_engine(database_url, **kwargs)
    metadata.create_all(engine)
    return engine


def ping_database(engine: Engine) -> bool:
    """Lightweight readiness probe executing SELECT 1 without loading table payloads."""
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    return True


def _atomic_upsert(engine: Engine, table: Table, pk_col: str, values: dict[str, Any]) -> None:
    """Perform dialect-native atomic ON CONFLICT DO UPDATE upsert."""
    insert_fn = pg_insert if engine.dialect.name == "postgresql" else sqlite_insert
    stmt = insert_fn(table).values(**values)
    update_cols = {k: v for k, v in values.items() if k != pk_col}
    stmt = stmt.on_conflict_do_update(index_elements=[pk_col], set_=update_cols)
    with engine.begin() as conn:
        conn.execute(stmt)


def _parse_utc(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(UTC)


def _row_to_release(row: object) -> ProductRelease:
    r = row._mapping  # type: ignore[attr-defined]
    raw_comps = json.loads(r["components_json"])
    components = tuple(
        SbomComponent(
            purl=Purl(c["purl"]),
            name=c["name"],
            version=c["version"],
            bom_ref=c["bom_ref"],
        )
        for c in raw_comps
    )
    return ProductRelease(
        release_id=r["release_id"],
        product_name=r["product_name"],
        release_version=r["release_version"],
        image_digest=ImageDigest(r["image_digest"]),
        support_window=SupportWindow(
            released_at=_parse_utc(r["released_at"]),
            support_until=_parse_utc(r["support_until"]),
        ),
        signature_verified=bool(r["signature_verified"]),
        components=components,
        evidence_json=json.loads(r["evidence_json"]),
    )


def _row_to_incident(row: object) -> CraIncident:
    r = row._mapping  # type: ignore[attr-defined]
    return CraIncident(
        incident_id=r["incident_id"],
        release_id=r["release_id"],
        product_name=r["product_name"],
        release_version=r["release_version"],
        cve_id=CveId(r["cve_id"]),
        euvd_id=EuvdId(r["euvd_id"]) if r["euvd_id"] else None,
        affected_purl=Purl(r["affected_purl"]),
        risk_tier=RiskTier(r["risk_tier"]),
        intel_sources=tuple(json.loads(r["intel_sources_json"])),
        summary=r["summary"],
        cvss_score=r["cvss_score"],
        deadlines=Article14Deadlines(
            detected_at=_parse_utc(r["detected_at"]),
            early_warning_24h=_parse_utc(r["early_warning_24h"]),
            notification_72h=_parse_utc(r["notification_72h"]),
            final_report_14d=_parse_utc(r["final_report_14d"]),
        ),
        vex_state=VexState(r["vex_state"]),
        vex_justification=(
            VexJustification(r["vex_justification"]) if r["vex_justification"] else None
        ),
        vex_detail=r["vex_detail"],
        github_issue_url=r["github_issue_url"],
        vex_document=json.loads(r["vex_document_json"]),
    )


class SqlAlchemyReleaseRepository:
    """SQLAlchemy adapter implementing ReleaseRepositoryPort with atomic upserts."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def save(self, release: ProductRelease) -> None:
        values = {
            "release_id": release.release_id,
            "product_name": release.product_name,
            "release_version": release.release_version,
            "image_digest": release.image_digest.value,
            "released_at": release.support_window.released_at.astimezone(UTC).isoformat(),
            "support_until": release.support_window.support_until.astimezone(UTC).isoformat(),
            "signature_verified": release.signature_verified,
            "components_json": json.dumps(
                [
                    {
                        "purl": c.purl.value,
                        "name": c.name,
                        "version": c.version,
                        "bom_ref": c.bom_ref,
                    }
                    for c in release.components
                ]
            ),
            "evidence_json": json.dumps(release.evidence_json),
        }
        _atomic_upsert(self._engine, releases_table, "release_id", values)

    def get_by_id(self, release_id: str) -> ProductRelease | None:
        with self._engine.connect() as conn:
            row = conn.execute(
                select(releases_table).where(releases_table.c.release_id == release_id)
            ).first()
        return _row_to_release(row) if row is not None else None

    def list_all(self) -> list[ProductRelease]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(releases_table).order_by(releases_table.c.released_at.desc())
            ).fetchall()
        return [_row_to_release(row) for row in rows]


class SqlAlchemyIncidentRepository:
    """SQLAlchemy adapter implementing IncidentRepositoryPort with atomic upserts."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def save(self, incident: CraIncident) -> None:
        values = {
            "incident_id": incident.incident_id,
            "release_id": incident.release_id,
            "product_name": incident.product_name,
            "release_version": incident.release_version,
            "cve_id": incident.cve_id.value,
            "euvd_id": incident.euvd_id.value if incident.euvd_id else None,
            "affected_purl": incident.affected_purl.value,
            "risk_tier": incident.risk_tier.value,
            "intel_sources_json": json.dumps(list(incident.intel_sources)),
            "summary": incident.summary,
            "cvss_score": incident.cvss_score,
            "detected_at": incident.deadlines.detected_at.astimezone(UTC).isoformat(),
            "early_warning_24h": incident.deadlines.early_warning_24h.astimezone(UTC).isoformat(),
            "notification_72h": incident.deadlines.notification_72h.astimezone(UTC).isoformat(),
            "final_report_14d": incident.deadlines.final_report_14d.astimezone(UTC).isoformat(),
            "vex_state": incident.vex_state.value,
            "vex_justification": (
                incident.vex_justification.value if incident.vex_justification else None
            ),
            "vex_detail": incident.vex_detail,
            "github_issue_url": incident.github_issue_url,
            "vex_document_json": json.dumps(incident.vex_document),
        }
        _atomic_upsert(self._engine, incidents_table, "incident_id", values)

    def get_by_id(self, incident_id: str) -> CraIncident | None:
        with self._engine.connect() as conn:
            row = conn.execute(
                select(incidents_table).where(incidents_table.c.incident_id == incident_id)
            ).first()
        return _row_to_incident(row) if row is not None else None

    def list_all(self) -> list[CraIncident]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(incidents_table).order_by(incidents_table.c.detected_at.desc())
            ).fetchall()
        return [_row_to_incident(row) for row in rows]
