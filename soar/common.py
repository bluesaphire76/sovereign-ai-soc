from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from fastapi import HTTPException

from remediation.proposals import OPERATOR_ROLES, ROLE_ADMIN, current_user_role


def aware(value: datetime | None) -> datetime | None:
    """A time from the database, in UTC: PostgreSQL returns it in the time zone of the session."""
    if value is None:
        return None
    return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)


def iso(value: datetime | None) -> str | None:
    stamp = aware(value)
    return stamp.isoformat() if stamp else None


def require_admin(current_user: Mapping[str, Any] | None) -> Mapping[str, Any]:
    if current_user_role(current_user) != ROLE_ADMIN:
        raise HTTPException(status_code=403, detail="Only an administrator can do this.")
    return current_user or {}


def require_operator(current_user: Mapping[str, Any] | None) -> Mapping[str, Any]:
    if current_user_role(current_user) not in OPERATOR_ROLES:
        raise HTTPException(status_code=403, detail="Only analysts and administrators can do this.")
    return current_user or {}
