from __future__ import annotations

import json
from typing import Any, Mapping

from fastapi import Request

from models import IncidentAudit, SecurityAuditEvent
from security.audit import request_client_ip, sanitize_audit_details


# The executor acts on its own, on decisions taken by an administrator.
EXECUTOR_ACTOR = {"username": "soar-executor"}


def record_audit(
    db,
    *,
    event_type: str,
    target_type: str,
    target_id: int,
    current_user: Mapping[str, Any] | None,
    request: Request | None = None,
    outcome: str = "SUCCESS",
    details: dict[str, Any] | None = None,
) -> None:
    """Add a security audit event to the transaction of the change it describes."""
    user = current_user or {}
    db.add(
        SecurityAuditEvent(
            event_type=event_type,
            outcome=outcome,
            actor_user_id=user.get("id"),
            actor_username=user.get("username"),
            actor_role=user.get("role"),
            target_type=target_type,
            target_id=str(target_id),
            method=request.method if request else None,
            path=request.url.path if request else None,
            client_ip=request_client_ip(request),
            user_agent=request.headers.get("user-agent") if request else None,
            details_json=json.dumps(sanitize_audit_details(details or {}), default=str, sort_keys=True),
        )
    )


def record_in_incident(db, *, incident_id: int | None, state: str, text: str, username: str | None) -> None:
    """Show what happened on a device in the timeline of the incident."""
    if incident_id is not None:
        db.add(
            IncidentAudit(
                incident_id=incident_id,
                event_type="NETWORK_ACTION",
                new_value=state,
                comment=text,
                created_by=username or "unknown",
            )
        )
