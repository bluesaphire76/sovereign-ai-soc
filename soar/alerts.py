"""Platform alerts: received from Alertmanager, validated by an administrator."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Mapping

from fastapi import HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import case

from models import RemediationProposal, SecurityAuditEvent, SoarAlert, WorkerHeartbeat, utc_now
from remediation.proposals import ROLE_ADMIN, STATE_PROPOSED, current_user_role
from security.audit import request_client_ip


FIRING = "FIRING"
RESOLVED = "RESOLVED"
SEVERITIES = ("CRITICAL", "WARNING", "INFO")

# Prometheus keeps this alert firing on purpose. While it arrives, the whole
# chain (Prometheus, Alertmanager, this API) works; when it stops, silence no
# longer means that all is well.
WATCHDOG_ALERT = "Watchdog"
ALERT_PIPELINE = "alert_pipeline"
# Alertmanager repeats the watchdog about every 5 minutes.
PIPELINE_SILENT_AFTER = timedelta(minutes=15)


class AlertmanagerAlert(BaseModel):
    status: Literal["firing", "resolved"]
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: datetime
    endsAt: datetime | None = None
    fingerprint: str = Field(min_length=1, max_length=64)


class AlertmanagerPayload(BaseModel):
    """The parts of the Alertmanager webhook (version 4) that the SOC uses."""

    alerts: list[AlertmanagerAlert] = Field(max_length=200)


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _iso(value: datetime | None) -> str | None:
    aware = _aware(value)
    return aware.isoformat() if aware else None


def receive_alerts(db, payload: AlertmanagerPayload) -> dict[str, int]:
    """Store one delivery. Repeats of an alert update its row, so retries are safe."""
    now = utc_now()
    outcome = {"created": 0, "updated": 0, "ignored": 0}

    for alert in payload.alerts:
        if alert.labels.get("alertname") == WATCHDOG_ALERT:
            _record_pipeline(db, working=alert.status == "firing", now=now)
        else:
            outcome[_record_alert(db, alert, now)] += 1

    db.commit()
    return outcome


def _record_pipeline(db, *, working: bool, now: datetime) -> None:
    row = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.component == ALERT_PIPELINE).first()
    if row is None:
        row = WorkerHeartbeat(component=ALERT_PIPELINE)
        db.add(row)

    row.status = "OK" if working else "SILENT"
    row.updated_at = now
    if working:
        row.last_seen_at = now
        row.last_success_at = now


def _record_alert(db, alert: AlertmanagerAlert, now: datetime) -> str:
    firing = alert.status == "firing"
    started_at = _aware(alert.startsAt)
    row = (
        db.query(SoarAlert)
        .filter(SoarAlert.fingerprint == alert.fingerprint)
        .order_by(SoarAlert.id.desc())
        # A validation in progress must finish first: an alert that starts again
        # after it has to open a new row, not disappear into the validated one.
        .with_for_update()
        .first()
    )
    last_started_at = _aware(row.last_started_at) if row else None
    new_episode = last_started_at is None or started_at > last_started_at

    if last_started_at is not None and started_at < last_started_at:
        # A late message about an earlier episode says nothing about the current one.
        return "ignored"

    if new_episode and (row is None or row.validated_at is not None):
        if not firing:
            return "ignored"
        row = SoarAlert(
            fingerprint=alert.fingerprint,
            occurrences=1,
            first_started_at=started_at,
            created_at=now,
        )
        db.add(row)
        result = "created"
    else:
        if new_episode:
            row.occurrences += 1
        result = "updated"

    severity = alert.labels.get("severity", "").upper()
    row.alert_name = alert.labels.get("alertname", "Unnamed alert")[:200]
    row.severity = severity if severity in SEVERITIES else "WARNING"
    row.service = alert.labels.get("service", "")[:200] or None
    row.status = FIRING if firing else RESOLVED
    row.summary = alert.annotations.get("summary", "")[:500] or None
    row.description = alert.annotations.get("description", "")[:2000] or None
    row.last_started_at = started_at
    row.resolved_at = None if firing else _aware(alert.endsAt) or now
    row.updated_at = now
    db.flush()
    return result


def serialize_alert(row: SoarAlert) -> dict[str, Any]:
    return {
        "id": row.id,
        "alert_name": row.alert_name,
        "severity": row.severity,
        "service": row.service,
        "status": row.status,
        "summary": row.summary,
        "description": row.description,
        "occurrences": row.occurrences,
        "first_started_at": _iso(row.first_started_at),
        "last_started_at": _iso(row.last_started_at),
        "resolved_at": _iso(row.resolved_at),
        "validated_by_username": row.validated_by_username,
        "validated_at": _iso(row.validated_at),
        "validation_note": row.validation_note,
    }


def list_alerts(db, *, validated: bool = False, limit: int = 50) -> dict[str, Any]:
    query = db.query(SoarAlert)
    if validated:
        query = query.filter(SoarAlert.validated_at.isnot(None)).order_by(
            SoarAlert.validated_at.desc(), SoarAlert.id.desc()
        )
    else:
        by_severity = case({name: rank for rank, name in enumerate(SEVERITIES)}, value=SoarAlert.severity)
        query = query.filter(SoarAlert.validated_at.is_(None)).order_by(
            by_severity, SoarAlert.last_started_at.desc(), SoarAlert.id.desc()
        )
    return {"items": [serialize_alert(row) for row in query.limit(limit).all()]}


def pipeline_state(db, *, now: datetime | None = None) -> dict[str, Any]:
    row = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.component == ALERT_PIPELINE).first()
    last_seen_at = _aware(row.last_seen_at) if row else None
    if last_seen_at is None:
        return {"status": "NOT_CONFIGURED", "last_heartbeat_at": None}

    recent = (now or utc_now()) - last_seen_at <= PIPELINE_SILENT_AFTER
    return {
        "status": "OK" if row.status == "OK" and recent else "SILENT",
        "last_heartbeat_at": last_seen_at.isoformat(),
    }


def activity_summary(db, *, now: datetime | None = None) -> dict[str, Any]:
    """What waits for an administrator. `attention_count` is the menu badge."""
    alerts = db.query(SoarAlert).filter(SoarAlert.validated_at.is_(None)).count()
    approvals = db.query(RemediationProposal).filter(RemediationProposal.status == STATE_PROPOSED).count()
    pipeline = pipeline_state(db, now=now)
    return {
        "pending_alerts": alerts,
        "pending_approvals": approvals,
        "alert_pipeline": pipeline,
        "attention_count": alerts + approvals + (1 if pipeline["status"] == "SILENT" else 0),
    }


def validate_alert(
    db,
    *,
    alert_id: int,
    note: str | None,
    current_user: Mapping[str, Any] | None,
    request: Request | None = None,
) -> dict[str, Any]:
    user = current_user or {}
    if current_user_role(user) != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only an administrator can validate SOAR alerts.")

    row = db.query(SoarAlert).filter(SoarAlert.id == alert_id).with_for_update().first()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    if row.validated_at is not None:
        raise HTTPException(status_code=409, detail=f"Already validated by {row.validated_by_username}.")

    now = utc_now()
    row.validated_by_user_id = user.get("id")
    row.validated_by_username = user.get("username")
    row.validated_at = now
    row.validation_note = (note or "").strip() or None
    row.updated_at = now
    db.add(
        SecurityAuditEvent(
            event_type="SOAR_ALERT_VALIDATED",
            outcome="SUCCESS",
            actor_user_id=user.get("id"),
            actor_username=user.get("username"),
            actor_role=user.get("role"),
            target_type="SOAR_ALERT",
            target_id=str(row.id),
            method=request.method if request else None,
            path=request.url.path if request else None,
            client_ip=request_client_ip(request),
            user_agent=request.headers.get("user-agent") if request else None,
            details_json=json.dumps(
                {
                    "alert_name": row.alert_name,
                    "severity": row.severity,
                    "status": row.status,
                    "occurrences": row.occurrences,
                },
                sort_keys=True,
            ),
        )
    )
    db.commit()
    return serialize_alert(row)
