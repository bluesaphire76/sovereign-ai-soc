from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from fastapi import HTTPException

from remediation.proposals import OPERATOR_ROLES, ROLE_ADMIN, current_user_role


def aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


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
