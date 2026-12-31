"""Actions on network devices: requested, tried without effect, approved, followed to the end.

This module holds the decisions people take. The executor (soar/executor.py)
does the work on the devices and moves the approved actions forward.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, Mapping

from fastapi import HTTPException, Request
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError

from auth_utils import verify_password
from exposure_models import ExposureAsset
from models import AppUser, Incident, SecurityAuditEvent, SoarAction, SoarDevice, utc_now
from security.audit import request_client_ip
from soar.audit import record_audit, record_in_incident
from soar.common import aware, iso, require_admin, require_operator
from soar.devices import OK, executor_state, get_device, hash_token
from soar.evidence import alert_addresses, read_alert
from soar.policy import PolicyError, check_target, device_addresses, protected_networks
from soar.skills import Skill, SkillAction, get_skill


REQUESTED = "REQUESTED"
APPROVED = "APPROVED"  # The executor has not started yet.
APPLYING = "APPLYING"  # Sent or published, not seen on the device yet.
ACTIVE = "ACTIVE"  # Read back from the device.
ENDING = "ENDING"  # Being taken away, not confirmed by the device yet.
ENDED = "ENDED"
FAILED = "FAILED"
REJECTED = "REJECTED"
CANCELLED = "CANCELLED"

# The device has it, or may have it.
ON_DEVICE = (APPLYING, ACTIVE, ENDING)
IN_FORCE = (APPROVED, *ON_DEVICE)

# A dry run describes the device as it was: an approval needs a recent one.
DRY_RUN_VALID = timedelta(minutes=30)
# An approval is for now. If the executor cannot act in time, it lapses.
APPROVAL_VALID = timedelta(minutes=10)
# The executor writes what goes wrong. If it is the one that stopped, the API says it.
OVERDUE = timedelta(minutes=5)
# A router that is reading the list now can still add an address for this long.
ROUTER_SETTLES = timedelta(seconds=15)
MAX_PENDING_PER_USER = 5
MAX_WRONG_PASSWORDS = 5
WRONG_PASSWORD_WINDOW = timedelta(minutes=15)
WRONG_PASSWORD = "SOAR_APPROVAL_WRONG_PASSWORD"


def describe(row: SoarAction) -> str:
    """One line for people: "Block an address: 203.0.113.7 on gateway for 60 minutes"."""
    skill = get_skill(row.skill)
    spec = skill.action(row.action) if skill else None
    return f"{spec.title if spec else row.action}: {row.target} on {row.device_name} for {row.minutes} minutes"


def _approval_obstacle(row: SoarAction, now: datetime) -> str | None:
    if row.dry_run_at is None:
        return "The dry run is not finished yet."
    if not row.dry_run_ok:
        return "The dry run found a problem."
    if now - aware(row.dry_run_at) > DRY_RUN_VALID:
        return "The dry run is too old: repeat it."
    return None


def _problem(row: SoarAction, now: datetime) -> str | None:
    """What an administrator should look at while the action is open."""
    if row.state in ON_DEVICE and row.problem is None and now - aware(row.expires_at) > OVERDUE:
        return "The time is over, but the SOC has not ended it: the SOAR executor is not working."
    return row.problem


def _closable(row: SoarAction) -> bool:
    """The executor tried to end it and could not. Before that it still can: closed, a port would stay off."""
    return row.state == ENDING and row.problem is not None


def when_to_check_the_end(row: SoarAction, now: datetime) -> datetime:
    skill = get_skill(row.skill)
    return now + ROUTER_SETTLES if skill and skill.downloads_list else now


def serialize_action(row: SoarAction, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or utc_now()
    skill = get_skill(row.skill)
    spec = skill.action(row.action) if skill else None
    return {
        "id": row.id,
        "device_id": row.device_id,
        "device_name": row.device_name,
        "skill": row.skill,
        "action": row.action,
        "title": spec.title if spec else row.action,
        "done": spec.done if spec else row.action,
        "ends": spec.ends if spec else None,
        "risk": spec.risk if spec else "HIGH",
        "target": row.target,
        "minutes": row.minutes,
        "reason": row.reason,
        "incident_id": row.incident_id,
        "requested_via": row.requested_via,
        "requested_by_username": row.requested_by_username,
        "requested_at": iso(row.created_at),
        "state": row.state,
        "problem": _problem(row, now),
        "closable": _closable(row),
        "outcome": row.outcome,
        "dry_run": json.loads(row.dry_run_json) if row.dry_run_json else None,
        "dry_run_at": iso(row.dry_run_at),
        "approval_obstacle": _approval_obstacle(row, now) if row.state == REQUESTED else None,
        "decided_by_username": row.decided_by_username,
        "decided_at": iso(row.decided_at),
        "decision_note": row.decision_note,
        "removed_by_username": row.removed_by_username,
        "applied_at": iso(row.applied_at),
        "expires_at": iso(row.expires_at),
        "verified_at": iso(row.verified_at),
        "closed_at": iso(row.closed_at),
    }


def list_actions(db, *, closed: bool = False, incident_id: int | None = None, limit: int = 50) -> dict[str, Any]:
    query = db.query(SoarAction)
    if incident_id is not None:
        query = query.filter(SoarAction.incident_id == incident_id).order_by(SoarAction.id.desc()).limit(limit)
    elif closed:
        query = query.filter(SoarAction.closed_at.isnot(None)).order_by(SoarAction.closed_at.desc()).limit(limit)
    else:
        # All of them: one that is not shown is one that nobody decides or ends.
        query = query.filter(SoarAction.closed_at.is_(None)).order_by(SoarAction.id)
    return {"items": [serialize_action(row) for row in query.all()]}


def get_action(db, action_id: int, *, lock: bool = False) -> SoarAction:
    query = db.query(SoarAction).filter(SoarAction.id == action_id)
    row = (query.with_for_update() if lock else query).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Action not found.")
    return row


# --- the rules, also applied by the executor ---------------------------------


def check_action(db, *, device: SoarDevice, action: str, target: str, minutes: int) -> tuple[Skill, SkillAction, str]:
    """Whether the SOC may do this on this device now. Raises PolicyError with the reason."""
    skill = get_skill(device.skill)
    if skill is None or not skill.enabled:
        raise PolicyError(f"The skill of {device.name} is off.")
    if not device.enabled:
        raise PolicyError(f"{device.name} is switched off in the SOC.")
    if not device.actions_enabled:
        raise PolicyError(f"The SOC may only read {device.name}. An administrator can allow actions in SOAR > Devices.")
    if device.status != OK:
        # Without the reason: the device may have written it, and an AI client reads this message.
        raise PolicyError(f"{device.name} is not ready. SOAR > Devices says why.")
    spec = skill.action(action)
    if spec is None:
        raise PolicyError(f"{skill.title} has no action '{action}'.")
    if not spec.minutes.min <= minutes <= spec.minutes.max:
        raise PolicyError(f"The duration must be between {spec.minutes.min} and {spec.minutes.max} minutes.")
    return skill, spec, check_target(target, protected_networks(db))


def check_room(db, *, device: SoarDevice, spec: SkillAction, besides: int) -> None:
    """The limit of actions in force on one device. `besides`: the action being decided."""
    in_force = (
        db.query(SoarAction)
        .filter(
            SoarAction.device_id == device.id,
            SoarAction.action == spec.key,
            SoarAction.state.in_(IN_FORCE),
            SoarAction.id != besides,
        )
        .count()
    )
    if in_force >= spec.max_active:
        raise PolicyError(f"{device.name} already has {in_force} actions of this kind in force, the most allowed.")


# --- what people do ----------------------------------------------------------


def request_action(
    db, *, payload: Mapping[str, Any], current_user: Mapping[str, Any] | None, request: Request | None = None
) -> dict[str, Any]:
    user = require_operator(current_user)
    device = get_device(db, payload["device_id"], lock=True)
    try:
        skill, spec, target = check_action(
            db, device=device, action=payload["action"], target=payload["target"], minutes=payload["minutes"]
        )
    except PolicyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    incident_id = payload.get("incident_id")
    if incident_id is not None and db.get(Incident, incident_id) is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    waiting = (
        db.query(SoarAction)
        .filter(SoarAction.state == REQUESTED, SoarAction.requested_by_user_id == user.get("id"))
        .count()
    )
    if waiting >= MAX_PENDING_PER_USER:
        raise HTTPException(
            status_code=429, detail=f"You already have {waiting} requests waiting for a decision, the most allowed."
        )

    row = SoarAction(
        device_id=device.id,
        device_name=device.name,
        skill=skill.key,
        action=spec.key,
        target=target,
        minutes=payload["minutes"],
        reason=payload["reason"],
        incident_id=incident_id,
        requested_via=payload.get("via") or "WEB",
        state=REQUESTED,
        requested_by_user_id=user.get("id"),
        requested_by_username=user.get("username"),
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail=f"{target} already has an open request or action on {device.name}."
        ) from exc
    _audit(db, "SOAR_ACTION_REQUESTED", row, user, request)
    db.commit()
    return serialize_action(row)


def _audit(
    db, event_type: str, row: SoarAction, user: Mapping[str, Any], request: Request | None, *, outcome: str = "SUCCESS"
) -> None:
    record_audit(
        db, event_type=event_type, target_type="SOAR_ACTION", target_id=row.id, current_user=user, request=request,
        outcome=outcome,
        details={
            "device": row.device_name, "action": row.action, "target": row.target, "minutes": row.minutes,
            "state": row.state, "incident_id": row.incident_id, "via": row.requested_via,
        },
    )


def _expect_requested(row: SoarAction) -> None:
    if row.state != REQUESTED:
        raise HTTPException(status_code=409, detail="This request has already been decided.")


def repeat_dry_run(db, *, action_id: int, current_user: Mapping[str, Any] | None) -> dict[str, Any]:
    require_operator(current_user)
    row = get_action(db, action_id, lock=True)
    _expect_requested(row)
    row.dry_run_at = row.dry_run_ok = row.dry_run_json = None
    row.updated_at = utc_now()
    db.commit()
    return serialize_action(row)


def _check_password(db, user: Mapping[str, Any], password: str, row: SoarAction, request: Request | None) -> None:
    """An open session is not enough to change the network: the administrator types the password again."""
    recent_errors = (
        db.query(func.count(SecurityAuditEvent.id))
        .filter(
            SecurityAuditEvent.event_type == WRONG_PASSWORD,
            SecurityAuditEvent.actor_user_id == user.get("id"),
            SecurityAuditEvent.created_at > utc_now() - WRONG_PASSWORD_WINDOW,
        )
        .scalar()
    )
    if recent_errors >= MAX_WRONG_PASSWORDS:
        raise HTTPException(status_code=429, detail="Too many wrong passwords. Try again in 15 minutes.")
    account = db.query(AppUser).filter(AppUser.id == user.get("id")).first()
    if account is None or not verify_password(password, account.password_hash):
        _audit(db, WRONG_PASSWORD, row, user, request, outcome="FAILURE")
        db.commit()
        raise HTTPException(status_code=403, detail="The password is not correct.")


def approve_action(
    db, *, action_id: int, password: str, dry_run_at: datetime, note: str | None,
    current_user: Mapping[str, Any] | None, request: Request | None = None,
) -> dict[str, Any]:
    """`dry_run_at` tells which dry run the administrator read: another one can name another port."""
    user = require_admin(current_user)
    row = get_action(db, action_id, lock=True)
    _expect_requested(row)
    _check_password(db, user, password, row, request)

    now = utc_now()
    if obstacle := _approval_obstacle(row, now):
        raise HTTPException(status_code=409, detail=obstacle)
    if aware(row.dry_run_at) != aware(dry_run_at):
        raise HTTPException(
            status_code=409, detail="The dry run was repeated after you opened this request. Close it and read the new one."
        )
    if executor_state(db, now=now)["status"] != "OK":
        raise HTTPException(status_code=409, detail="The SOAR executor is not running, so nothing would happen.")
    if request_client_ip(request) == row.target:
        raise HTTPException(
            status_code=409,
            detail=f"You are connected from {row.target}: you would lose the SOC. Approve from another computer.",
        )
    # The lock on the device makes two approvals at the same time count each other.
    device = get_device(db, row.device_id, lock=True)
    try:
        _, spec, _ = check_action(db, device=device, action=row.action, target=row.target, minutes=row.minutes)
        check_room(db, device=device, spec=spec, besides=row.id)
    except PolicyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    row.state = APPROVED
    row.decided_by_username = user.get("username")
    row.decided_at = row.updated_at = now
    row.decision_note = note
    row.approval_expires_at = now + APPROVAL_VALID
    _audit(db, "SOAR_ACTION_APPROVED", row, user, request)
    record_in_incident(
        db, incident_id=row.incident_id, state=APPROVED, username=user.get("username"), text=f"Approved. {describe(row)}."
    )
    db.commit()
    return serialize_action(row)


def reject_action(
    db, *, action_id: int, reason: str, current_user: Mapping[str, Any] | None, request: Request | None = None
) -> dict[str, Any]:
    user = require_admin(current_user)
    row = get_action(db, action_id, lock=True)
    _expect_requested(row)
    now = utc_now()
    row.state = REJECTED
    row.decided_by_username = user.get("username")
    row.decided_at = row.closed_at = row.updated_at = now
    row.decision_note = row.outcome = reason
    _audit(db, "SOAR_ACTION_REJECTED", row, user, request)
    record_in_incident(
        db, incident_id=row.incident_id, state=REJECTED, username=user.get("username"),
        text=f"Rejected. {describe(row)}. {reason}",
    )
    db.commit()
    return serialize_action(row)


def remove_action(
    db, *, action_id: int, current_user: Mapping[str, Any] | None, request: Request | None = None
) -> dict[str, Any]:
    """End an action before its time. It gives traffic back, so it needs no password."""
    user = require_admin(current_user)
    row = get_action(db, action_id, lock=True)
    now = utc_now()
    if row.state == APPROVED:
        row.state = CANCELLED
        row.closed_at = now
    elif row.state in (APPLYING, ACTIVE):
        row.state = ENDING
        row.problem = None
        row.next_check_at = when_to_check_the_end(row, now)
    else:
        raise HTTPException(status_code=409, detail="This action is not in force.")
    row.removed_by_username = user.get("username")
    row.outcome = f"Removed by {user.get('username')}."
    row.updated_at = now
    _audit(db, "SOAR_ACTION_REMOVED", row, user, request)
    record_in_incident(
        db, incident_id=row.incident_id, state=row.state, username=user.get("username"),
        text=f"Removed before its end. {describe(row)}.",
    )
    db.commit()
    return serialize_action(row)


def close_action(
    db, *, action_id: int, reason: str, current_user: Mapping[str, Any] | None, request: Request | None = None
) -> dict[str, Any]:
    """Stop waiting for a device that will never confirm the end, such as one that was replaced."""
    user = require_admin(current_user)
    row = get_action(db, action_id, lock=True)
    if not _closable(row):
        raise HTTPException(
            status_code=409, detail="Only an action that the SOC tried to end and could not can be closed by hand."
        )
    row.state = ENDED
    row.closed_at = row.updated_at = utc_now()
    row.problem = None
    row.outcome = f"Closed by {user.get('username')}, without an answer of the device: {reason}"
    _audit(db, "SOAR_ACTION_CLOSED_BY_HAND", row, user, request)
    record_in_incident(
        db, incident_id=row.incident_id, state=ENDED, username=user.get("username"),
        text=f"{row.outcome} {describe(row)}.",
    )
    db.commit()
    return serialize_action(row)


# --- the list the routers download --------------------------------------------


def block_list(db, *, token: str | None, client_ip: str | None) -> dict[str, Any]:
    """The addresses one device has to block now, for that device only."""
    shown = hash_token(token) if token else None
    device = (
        db.query(SoarDevice)
        .filter(or_(SoarDevice.list_token_hash == shown, SoarDevice.new_list_token_hash == shown))
        .with_for_update()  # against a setup created in this moment
        .first()
        if shown
        else None
    )
    if device is None or not device.enabled:
        raise HTTPException(status_code=401, detail="Unknown device.", headers={"WWW-Authenticate": "Bearer"})
    if client_ip not in device_addresses(device):
        raise HTTPException(status_code=403, detail="This token belongs to another address.")

    if device.new_list_token_hash == shown:
        # The device uses its new setup: the token of the one before is over.
        device.list_token_hash, device.new_list_token_hash = shown, None
    now = utc_now()
    device.list_read_at = now
    rows = (
        db.query(SoarAction)
        .filter(SoarAction.device_id == device.id, SoarAction.state.in_((APPLYING, ACTIVE)))
        .order_by(SoarAction.id)
        .all()
    )
    entries = [
        {"address": row.target, "seconds": seconds}
        for row in rows
        if (seconds := int((aware(row.expires_at) - now).total_seconds())) > 0
    ]
    db.commit()
    return {"count": len(entries), "entries": entries}


# --- addresses an analyst can choose ------------------------------------------


def known_host(db, address: str) -> ExposureAsset | None:
    return db.query(ExposureAsset).filter(ExposureAsset.ip == address).first()


def incident_addresses(db, incident_id: int) -> dict[str, Any]:
    """The addresses in the fields of the alert. Text in a log line or written by the AI does not count."""
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")
    try:
        protected, refused = protected_networks(db), None
    except PolicyError as exc:
        protected, refused = [], str(exc)

    items = []
    for address, role in alert_addresses(read_alert(incident)).items():
        try:
            check_target(address, protected)
            obstacle = refused
        except PolicyError as exc:
            obstacle = str(exc)
        host = known_host(db, address)
        items.append({
            "address": address,
            "role": role,
            "name": (host.label or host.hostname) if host else None,
            "obstacle": obstacle,
        })
    return {"items": items}
