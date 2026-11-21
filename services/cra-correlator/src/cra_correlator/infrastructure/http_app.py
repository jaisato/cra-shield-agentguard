"""Inbound FastAPI HTTP Adapter for CRA/NIS2 Surveillance & VEX Governance."""

from __future__ import annotations

import hmac
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from cra_correlator.application import RegisterReleaseCommand, TriageVexCommand
from cra_correlator.domain import (
    IncidentNotFoundError,
    IntelFeedError,
    IntelFeedUnavailableError,
    InvalidInputError,
)
from cra_correlator.infrastructure.container import CraCorrelatorContainer, build_container
from cra_correlator.infrastructure.persistence import ping_database


class RegisterReleasePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_name: str = Field(min_length=2, max_length=120)
    release_version: str = Field(min_length=2, max_length=64)
    image_digest: str = Field(min_length=71, max_length=71)
    released_at: str = Field(min_length=10, max_length=40)
    support_until: str = Field(min_length=10, max_length=40)
    signature_verified: bool = True
    sbom_document: dict[str, Any]
    evidence_json: dict[str, Any] = Field(default_factory=dict)


class TriageVexPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    vex_state: str = Field(min_length=3, max_length=32)
    justification: str | None = Field(default=None, max_length=64)
    detail: str = Field(default="", max_length=2000)


def create_app(container: CraCorrelatorContainer | None = None) -> FastAPI:
    """Build the FastAPI application with owned-resource shutdown via lifespan."""
    owns_container = container is None
    ctx = container or build_container()

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_container:
                ctx.close()

    def _require_api_key(x_api_key: str | None = Header(default=None)) -> None:
        if ctx.api_key is None:
            return
        if not x_api_key or not hmac.compare_digest(x_api_key, ctx.api_key):
            raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")

    app = FastAPI(
        title="CRA-Shield Correlator & VEX Service",
        version="0.1.0",
        docs_url="/docs",
        lifespan=_lifespan,
    )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "cra-correlator"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        ping_database(ctx.engine)
        return {"status": "ready", "database": "ok"}

    @app.get("/v1/posture")
    def get_posture() -> dict[str, Any]:
        dto = ctx.get_posture.execute()
        return {
            "generated_at": dto.generated_at,
            "active_release_count": dto.active_release_count,
            "eol_release_count": dto.eol_release_count,
            "open_art14_kev_count": dto.open_art14_kev_count,
            "releases": dto.releases,
            "incidents": dto.incidents,
        }

    @app.post("/v1/releases", status_code=201, dependencies=[Depends(_require_api_key)])
    def register_release(payload: RegisterReleasePayload) -> dict[str, Any]:
        cmd = RegisterReleaseCommand(
            product_name=payload.product_name,
            release_version=payload.release_version,
            image_digest=payload.image_digest,
            released_at_iso=payload.released_at,
            support_until_iso=payload.support_until,
            signature_verified=payload.signature_verified,
            sbom_document=payload.sbom_document,
            evidence_json=payload.evidence_json,
        )
        try:
            rel = ctx.register_release.execute(cmd)
        except InvalidInputError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "release_id": rel.release_id,
            "product_name": rel.product_name,
            "release_version": rel.release_version,
            "component_count": len(rel.components),
        }

    @app.post("/v1/correlate", dependencies=[Depends(_require_api_key)])
    def run_correlate() -> dict[str, Any]:
        try:
            report = ctx.run_correlation.execute()
        except IntelFeedUnavailableError as exc:
            raise HTTPException(
                status_code=503, detail="All KEV vulnerability intelligence feeds unavailable"
            ) from exc
        except IntelFeedError as exc:
            raise HTTPException(
                status_code=502, detail="Upstream vulnerability intelligence feed failed"
            ) from exc
        return {
            "releases_evaluated": report.releases_evaluated,
            "eol_releases_skipped": report.eol_releases_skipped,
            "purls_scanned": report.purls_scanned,
            "new_incidents_created": report.new_incidents_created,
            "escalated_to_art14_kev": report.escalated_to_art14_kev,
            "art14_kev_alerts_triggered": report.art14_kev_alerts_triggered,
            "alert_failures": report.alert_failures,
            "euvd_degraded": report.euvd_degraded,
            "cisa_degraded": report.cisa_degraded,
            "elapsed_ms": report.elapsed_ms,
            "incident_ids": list(report.incident_ids),
        }

    @app.get("/v1/incidents/{incident_id}/vex")
    def export_vex(incident_id: str) -> dict[str, Any]:
        try:
            return ctx.export_vex.execute(incident_id)
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.patch("/v1/incidents/{incident_id}/vex", dependencies=[Depends(_require_api_key)])
    def triage_vex(incident_id: str, payload: TriageVexPayload) -> dict[str, Any]:
        try:
            updated = ctx.triage_vex.execute(
                TriageVexCommand(
                    incident_id=incident_id,
                    vex_state=payload.vex_state,
                    justification=payload.justification,
                    detail=payload.detail,
                )
            )
        except IncidentNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except InvalidInputError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "incident_id": updated.incident_id,
            "vex_state": updated.vex_state.value,
            "vex_justification": (
                updated.vex_justification.value if updated.vex_justification else None
            ),
            "vex_document": updated.vex_document,
        }

    return app
