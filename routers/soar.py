from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime
from typing import Annotated, Iterator, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from database import SessionLocal
from models import SoarLookup
from soar import actions, devices
from soar.alerts import (
    AlertmanagerPayload,
    activity_summary,
    list_alerts,
    receive_alerts,
    validate_alert,
)
from soar.common import iso, require_operator
from soar.policy import PolicyError, single_address
from soar.skills import get_skill, list_skills


router = APIRouter(prefix="/soar")

_LOOPBACK = {"127.0.0.1", "::1"}
_PROXY_HEADERS = ("forwarded", "x-forwarded-for", "x-real-ip")

# PostgreSQL cannot store a NUL character.
_WRITABLE = r"^[^\x00]*$"
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000, pattern=_WRITABLE)]
Note = Annotated[str, StringConstraints(max_length=1000, pattern=_WRITABLE)]
DeviceName = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,59}$")]
UserName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._\-]{1,32}$")]
Port = Annotated[int, Field(ge=1, le=65535)]


class _Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AlertValidationPayload(BaseModel):
    note: Note | None = None


class DevicePayload(_Payload):
    name: DeviceName
    skill: str
    address: str
    port: Port | None = None
    username: UserName | None = None


class DeviceChanges(_Payload):
    name: DeviceName | None = None
    address: str | None = None
    port: Port | None = None
    username: UserName | None = None
    enabled: bool | None = None
    actions_enabled: bool | None = None


class IdentityPayload(_Payload):
    identity: str


class ActionPayload(_Payload):
    device_id: int
    action: str
    target: str
    minutes: int
    reason: Text
    incident_id: int | None = None
    via: Literal["WEB", "MCP"] = "WEB"


class ApprovalPayload(_Payload):
    password: str = Field(min_length=1, max_length=1000)
    # The dry run on the screen of the administrator.
    dry_run_at: datetime
    note: Note | None = None


class ReasonPayload(_Payload):
    reason: Text


class LookupPayload(_Payload):
    address: str


@contextmanager
def _session() -> Iterator:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _user(request: Request) -> dict | None:
    return getattr(request.state, "current_user", None)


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


# --- skills and devices ------------------------------------------------------


@router.get("/skills")
def soar_skills():
    return {"items": [skill.to_dict() for skill in list_skills()]}


@router.get("/skills/{key}")
def soar_skill(key: str):
    skill = get_skill(key)
    if skill is None:
        raise HTTPException(status_code=404, detail="Skill not found.")
    return skill.to_dict(instructions=True)


@router.get("/devices")
def soar_devices():
    with _session() as db:
        return devices.list_devices(db)


@router.post("/devices")
def create_soar_device(payload: DevicePayload, request: Request):
    with _session() as db:
        return devices.create_device(db, payload=payload.model_dump(), current_user=_user(request), request=request)


@router.patch("/devices/{device_id}")
def update_soar_device(device_id: int, payload: DeviceChanges, request: Request):
    with _session() as db:
        return devices.update_device(
            db, device_id=device_id, changes=payload.model_dump(exclude_none=True), current_user=_user(request),
            request=request,
        )


@router.delete("/devices/{device_id}")
def delete_soar_device(device_id: int, request: Request):
    with _session() as db:
        return devices.delete_device(db, device_id=device_id, current_user=_user(request), request=request)


@router.post("/devices/{device_id}/check")
def check_soar_device(device_id: int, request: Request):
    with _session() as db:
        return devices.request_check(db, device_id=device_id, current_user=_user(request))


@router.post("/devices/{device_id}/identity")
def confirm_soar_device_identity(device_id: int, payload: IdentityPayload, request: Request):
    with _session() as db:
        return devices.confirm_identity(
            db, device_id=device_id, identity=payload.identity, current_user=_user(request), request=request
        )


@router.post("/devices/{device_id}/setup")
def create_soar_device_setup(device_id: int, request: Request):
    with _session() as db:
        return devices.create_setup(db, device_id=device_id, current_user=_user(request), request=request)


# --- actions on the devices ----------------------------------------------------


@router.get("/actions")
def soar_actions(
    state: Literal["open", "closed"] = "open",
    incident_id: int | None = None,
    limit: int = Query(default=50, ge=1, le=200),
):
    with _session() as db:
        return actions.list_actions(db, closed=state == "closed", incident_id=incident_id, limit=limit)


@router.post("/actions")
def request_soar_action(payload: ActionPayload, request: Request):
    with _session() as db:
        return actions.request_action(db, payload=payload.model_dump(), current_user=_user(request), request=request)


@router.get("/actions/{action_id}")
def soar_action(action_id: int):
    with _session() as db:
        return actions.serialize_action(actions.get_action(db, action_id))


@router.post("/actions/{action_id}/dry-run")
def repeat_soar_dry_run(action_id: int, request: Request):
    with _session() as db:
        return actions.repeat_dry_run(db, action_id=action_id, current_user=_user(request))


@router.post("/actions/{action_id}/approve")
def approve_soar_action(action_id: int, payload: ApprovalPayload, request: Request):
    with _session() as db:
        return actions.approve_action(
            db, action_id=action_id, password=payload.password, dry_run_at=payload.dry_run_at, note=payload.note,
            current_user=_user(request), request=request,
        )


@router.post("/actions/{action_id}/reject")
def reject_soar_action(action_id: int, payload: ReasonPayload, request: Request):
    with _session() as db:
        return actions.reject_action(
            db, action_id=action_id, reason=payload.reason, current_user=_user(request), request=request
        )


@router.post("/actions/{action_id}/remove")
def remove_soar_action(action_id: int, request: Request):
    with _session() as db:
        return actions.remove_action(db, action_id=action_id, current_user=_user(request), request=request)


@router.post("/actions/{action_id}/close")
def close_soar_action(action_id: int, payload: ReasonPayload, request: Request):
    with _session() as db:
        return actions.close_action(
            db, action_id=action_id, reason=payload.reason, current_user=_user(request), request=request
        )


@router.get("/incidents/{incident_id}/addresses")
def soar_incident_addresses(incident_id: int):
    with _session() as db:
        return actions.incident_addresses(db, incident_id)


# --- where is an address -------------------------------------------------------


def _serialize_lookup(row: SoarLookup) -> dict:
    return {
        "id": row.id,
        "address": row.address,
        "status": row.status,
        "result": json.loads(row.result_json) if row.result_json else None,
        "created_at": iso(row.created_at),
    }


@router.post("/lookups")
def start_soar_lookup(payload: LookupPayload, request: Request):
    user = require_operator(_user(request))
    try:
        address = str(single_address(payload.address))
    except PolicyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    with _session() as db:
        waiting = db.query(SoarLookup).filter(
            SoarLookup.status == "PENDING", SoarLookup.requested_by_user_id == user.get("id")
        )
        if waiting.count() >= actions.MAX_PENDING_PER_USER:
            raise HTTPException(status_code=429, detail="Too many searches are waiting. Is the SOAR executor running?")
        row = SoarLookup(
            address=address, requested_by_user_id=user.get("id"), requested_by_username=user.get("username")
        )
        db.add(row)
        db.commit()
        return _serialize_lookup(row)


@router.get("/lookups/{lookup_id}")
def soar_lookup(lookup_id: int):
    with _session() as db:
        row = db.get(SoarLookup, lookup_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Search not found.")
        return _serialize_lookup(row)


# --- the list the routers download ----------------------------------------------


def _sender_address(request: Request) -> str | None:
    """The address nginx saw. X-Forwarded-For can start with whatever the client wrote."""
    host = request.client.host if request.client else None
    return request.headers.get("x-real-ip") if host in _LOOPBACK else host


@router.get("/blocklist", include_in_schema=False)
def soar_block_list(request: Request):
    """No user session: each device shows its own token, from its own address."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    with _session() as db:
        return actions.block_list(
            db, token=token if scheme == "Bearer" else None, client_ip=_sender_address(request)
        )
