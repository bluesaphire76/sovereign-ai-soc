"""The network devices the SOC knows: inventory, identity and first connection."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
import socket
import ssl
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from sqlalchemy.exc import IntegrityError

from exposure_self_scan import scanner_address
from models import SoarAction, SoarDevice, WorkerHeartbeat, utc_now
from soar.audit import record_audit
from soar.common import aware, iso, require_admin, require_operator
from soar.mikrotik_setup import URL, removal_script, setup_script
from soar.policy import PolicyError, protected_networks
from soar.skills import Skill, get_skill


NEW = "NEW"
CONFIRM = "CONFIRM"  # An administrator has to recognize the key of the device.
OK = "OK"
ERROR = "ERROR"
CHANGED = "CHANGED"  # The device shows another key: the SOC does not log in.

EXECUTOR = "soar_executor"
EXECUTOR_SILENT_AFTER = timedelta(minutes=2)
CREDENTIAL_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "soar_device_credential.sh"


def executor_state(db, *, now: datetime | None = None) -> dict[str, Any]:
    row = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.component == EXECUTOR).first()
    seen_at = aware(row.last_seen_at) if row else None
    if seen_at is None:
        return {"status": "NOT_INSTALLED", "last_seen_at": None}
    recent = (now or utc_now()) - seen_at <= EXECUTOR_SILENT_AFTER
    return {"status": "OK" if recent else "SILENT", "last_seen_at": seen_at.isoformat()}


def _executor_public_key(db) -> str:
    row = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.component == EXECUTOR).first()
    key = json.loads(row.details or "{}").get("public_key") if row else None
    if not key:
        raise HTTPException(
            status_code=409, detail="Start the SOAR executor first: it creates the key the device has to accept."
        )
    return key


def serialize_device(row: SoarDevice) -> dict[str, Any]:
    skill = get_skill(row.skill)
    facts = json.loads(row.facts_json or "{}")
    return {
        "id": row.id,
        "name": row.name,
        "skill": row.skill,
        "skill_title": skill.title if skill else row.skill,
        "address": row.address,
        "port": row.port,
        "username": row.username,
        "enabled": row.enabled,
        "actions_enabled": row.actions_enabled,
        "status": row.status,
        "status_detail": row.status_detail,
        "identity": row.identity,
        "identity_seen": row.identity_seen,
        "identity_confirmed_by_username": row.identity_confirmed_by_username,
        "identity_confirmed_at": iso(row.identity_confirmed_at),
        "facts": {key: facts.get(key) for key in ("name", "model", "version")},
        "last_checked_at": iso(row.last_checked_at),
        "last_ok_at": iso(row.last_ok_at),
        "downloads_list": bool(skill and skill.downloads_list),
        "list_read_at": iso(row.list_read_at),
        "checking": row.check_requested_at is not None,
    }


def list_devices(db) -> dict[str, Any]:
    try:
        protected = [
            {"network": str(item.network).removesuffix("/32"), "reason": item.reason}
            for item in protected_networks(db)
        ]
        protected_error = None
    except PolicyError as exc:
        protected, protected_error = [], str(exc)
    return {
        "items": [serialize_device(row) for row in db.query(SoarDevice).order_by(SoarDevice.name).all()],
        "executor": executor_state(db),
        "protected": protected,
        "protected_error": protected_error,
    }


def get_device(db, device_id: int, *, lock: bool = False) -> SoarDevice:
    query = db.query(SoarDevice).filter(SoarDevice.id == device_id)
    row = (query.with_for_update() if lock else query).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    return row


def usable_skill(key: str) -> Skill:
    skill = get_skill(key)
    if skill is None:
        raise HTTPException(status_code=400, detail=f"There is no skill named '{key}'.")
    if not skill.enabled:
        raise HTTPException(
            status_code=409, detail=f"The skill for {skill.title} is off. Add '{key}' to SOAR_ENABLED_SKILLS to use it."
        )
    return skill


def _address(value: str) -> str:
    try:
        address = ipaddress.IPv4Address(value.strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="The address must be an IPv4 address.") from exc
    if address.is_loopback or address.is_multicast or address.is_unspecified or address.is_reserved:
        raise HTTPException(status_code=400, detail=f"{address} is not the address of a device.")
    return str(address)


def _save(db) -> None:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="A device with this name or address already exists.") from exc


def create_device(
    db, *, payload: Mapping[str, Any], current_user: Mapping[str, Any] | None, request: Request | None = None
) -> dict[str, Any]:
    user = require_admin(current_user)
    skill = usable_skill(payload["skill"])
    username = payload.get("username") or skill.username
    if skill.login == "ssh_password" and not username:
        raise HTTPException(status_code=400, detail=f"{skill.title} needs the user name of the SOC on the device.")

    row = SoarDevice(
        name=payload["name"],
        skill=skill.key,
        address=_address(payload["address"]),
        port=payload.get("port") or skill.port,
        username=username,
        status=NEW,
        created_by_username=user.get("username"),
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="A device with this name or address already exists.") from exc
    record_audit(
        db, event_type="SOAR_DEVICE_CREATED", target_type="SOAR_DEVICE", target_id=row.id, current_user=user,
        request=request, details={"name": row.name, "skill": row.skill, "address": row.address},
    )
    db.commit()
    return serialize_device(row)


def _open_actions(db, device_id: int) -> int:
    return db.query(SoarAction).filter(SoarAction.device_id == device_id, SoarAction.closed_at.is_(None)).count()


def update_device(
    db, *, device_id: int, changes: Mapping[str, Any], current_user: Mapping[str, Any] | None,
    request: Request | None = None,
) -> dict[str, Any]:
    user = require_admin(current_user)
    row = get_device(db, device_id, lock=True)
    changes = dict(changes)
    if "address" in changes:
        changes["address"] = _address(changes["address"])

    before = {key: getattr(row, key) for key in changes}
    changed = {key: value for key, value in changes.items() if value != before[key]}
    # Nobody would end them. A new address is fine: a device that moved can only be reached there.
    if changed.get("enabled") is False and _open_actions(db, row.id):
        raise HTTPException(status_code=409, detail="This device has open requests or actions: end them first.")

    for key, value in changed.items():
        setattr(row, key, value)
    if {"address", "port"} & changed.keys():
        # The confirmed key stays: it tells whether this is the same device.
        row.status = NEW
        row.status_detail = None
    if changed:
        row.updated_at = row.check_requested_at = utc_now()
        record_audit(
            db, event_type="SOAR_DEVICE_UPDATED", target_type="SOAR_DEVICE", target_id=row.id, current_user=user,
            request=request, details={"name": row.name, "before": {key: before[key] for key in changed}, "after": changed},
        )
    _save(db)
    return serialize_device(row)


def delete_device(
    db, *, device_id: int, current_user: Mapping[str, Any] | None, request: Request | None = None
) -> dict[str, Any]:
    user = require_admin(current_user)
    row = get_device(db, device_id, lock=True)
    if _open_actions(db, row.id):
        raise HTTPException(status_code=409, detail="This device has open requests or actions: end them first.")
    # The history keeps the name of the device.
    db.query(SoarAction).filter(SoarAction.device_id == row.id).update({"device_id": None}, synchronize_session=False)
    record_audit(
        db, event_type="SOAR_DEVICE_DELETED", target_type="SOAR_DEVICE", target_id=row.id, current_user=user,
        request=request, details={"name": row.name, "skill": row.skill, "address": row.address},
    )
    db.delete(row)
    db.commit()
    return {"deleted": True}


def confirm_identity(
    db, *, device_id: int, identity: str, current_user: Mapping[str, Any] | None, request: Request | None = None
) -> dict[str, Any]:
    user = require_admin(current_user)
    row = get_device(db, device_id, lock=True)
    if not row.identity_seen or identity != row.identity_seen:
        # The administrator confirms what they read, not what arrived meanwhile.
        raise HTTPException(status_code=409, detail="The key of the device is not the one you confirmed. Read it again.")
    previous = row.identity
    row.identity = identity
    row.identity_confirmed_by_username = user.get("username")
    row.identity_confirmed_at = row.updated_at = row.check_requested_at = utc_now()
    row.status = NEW
    row.status_detail = None
    record_audit(
        db, event_type="SOAR_DEVICE_IDENTITY_CONFIRMED", target_type="SOAR_DEVICE", target_id=row.id,
        current_user=user, request=request, details={"name": row.name, "identity": identity, "previous": previous},
    )
    db.commit()
    return serialize_device(row)


def request_check(db, *, device_id: int, current_user: Mapping[str, Any] | None) -> dict[str, Any]:
    require_operator(current_user)
    row = get_device(db, device_id)
    if not row.enabled:
        raise HTTPException(status_code=409, detail="This device is switched off in the SOC.")
    row.check_requested_at = utc_now()
    db.commit()
    return serialize_device(row)


# --- first connection --------------------------------------------------------


def _public_url(soc_address: str) -> str:
    """Where the devices reach the API: SOAR_PUBLIC_URL, or nginx on this host."""
    url = (os.getenv("SOAR_PUBLIC_URL") or f"https://{soc_address}/api-backend").strip().rstrip("/")
    try:
        usable = URL.fullmatch(url) and urlsplit(url).port != 0
    except ValueError:  # the port is too high
        usable = False
    if not usable:
        raise HTTPException(status_code=409, detail=f"SOAR_PUBLIC_URL must be a plain https address, not '{url}'.")
    return url


def _served_certificate(url: str) -> str:
    """The certificate the device will see, if it is valid for the address the device uses."""
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or 443
    try:
        certificate = ssl.get_server_certificate((host, port), timeout=5)
        context = ssl.create_default_context(cadata=certificate)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_flags = ssl.VERIFY_X509_PARTIAL_CHAIN
        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host):
                return certificate
    except ssl.SSLCertVerificationError as exc:
        raise HTTPException(
            status_code=409,
            detail=f"The certificate of the SOC is not valid for {host}, so the device would refuse it: {exc.verify_message}.",
        ) from exc
    except OSError as exc:
        raise HTTPException(status_code=409, detail=f"The SOC does not answer at {url}: {exc}. Check SOAR_PUBLIC_URL.") from exc


def create_setup(
    db, *, device_id: int, current_user: Mapping[str, Any] | None, request: Request | None = None
) -> dict[str, Any]:
    """What the operator does once to let the SOC in. For a router it includes a new list token."""
    user = require_admin(current_user)
    row = get_device(db, device_id, lock=True)
    skill = usable_skill(row.skill)

    if skill.login != "ssh_key":
        return {
            "kind": "credential",
            "what": "API token" if skill.login == "api_token" else f"password of {row.username}",
            "command": f"sudo {CREDENTIAL_SCRIPT} {row.id}",
        }

    soc_address = scanner_address([row.address])
    if soc_address is None:
        raise HTTPException(status_code=409, detail=f"The SOC has no route to {row.address}.")
    options: dict[str, Any] = {}
    if row.actions_enabled:
        url = _public_url(soc_address)
        token = secrets.token_urlsafe(32)
        try:
            protected = [str(item.network) for item in protected_networks(db)]
        except PolicyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        options = {
            "list_url": f"{url}/soar/blocklist",
            "token": token,
            "certificate": _served_certificate(url),
            "protected": protected,
        }
        row.new_list_token_hash = hash_token(token)
    script = setup_script(soc_address=soc_address, public_key=_executor_public_key(db), **options)
    record_audit(
        db, event_type="SOAR_DEVICE_SETUP_CREATED", target_type="SOAR_DEVICE", target_id=row.id, current_user=user,
        request=request, details={"name": row.name, "with_block_list": row.actions_enabled},
    )
    db.commit()
    return {
        "kind": "routeros",
        "script": script,
        "removal_script": removal_script(),
        "with_block_list": row.actions_enabled,
    }


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
