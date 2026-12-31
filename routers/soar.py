from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from database import SessionLocal
from soar.alerts import (
    AlertmanagerPayload,
    activity_summary,
    list_alerts,
    receive_alerts,
    validate_alert,
)


router = APIRouter(prefix="/soar")

_LOOPBACK = {"127.0.0.1", "::1"}
_PROXY_HEADERS = ("forwarded", "x-forwarded-for", "x-real-ip")


class AlertValidationPayload(BaseModel):
    note: str | None = Field(default=None, max_length=1000)


def require_local_sender(request: Request) -> None:
    """Accept only processes on this host, such as Alertmanager.

    This is the one SOAR route without a user session. nginx adds the headers
    below to everything it forwards, so a request that carries one comes from
    the network, whatever address it shows.
    """
    host = request.client.host if request.client else None
    if host not in _LOOPBACK or any(name in request.headers for name in _PROXY_HEADERS):
        raise HTTPException(status_code=403, detail="Alerts are accepted only from this host.")


@router.post("/alerts/ingest", include_in_schema=False, dependencies=[Depends(require_local_sender)])
def ingest_alerts(payload: AlertmanagerPayload):
    db = SessionLocal()
    try:
        return receive_alerts(db, payload)
    finally:
        db.close()


@router.get("/summary")
def soar_summary():
    db = SessionLocal()
    try:
        return activity_summary(db)
    finally:
        db.close()


@router.get("/alerts")
def soar_alerts(
    state: Literal["open", "validated"] = "open",
    limit: int = Query(default=50, ge=1, le=200),
):
    db = SessionLocal()
    try:
        return list_alerts(db, validated=state == "validated", limit=limit)
    finally:
        db.close()


@router.post("/alerts/{alert_id}/validate")
def validate_soar_alert(alert_id: int, payload: AlertValidationPayload, request: Request):
    db = SessionLocal()
    try:
        return validate_alert(
            db,
            alert_id=alert_id,
            note=payload.note,
            current_user=getattr(request.state, "current_user", None),
            request=request,
        )
    finally:
        db.close()
