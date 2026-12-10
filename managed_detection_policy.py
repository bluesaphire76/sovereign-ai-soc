"""Managed noise suppressions and exceptions, as the worker applies them.

The worker reads the active configuration versions at every polling cycle, so
an applied version, a disabled entry or a rollback takes effect without a
restart. Detection rules and source controls are not read here: they describe
what runs in Wazuh or Suricata.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from sqlalchemy import func, update

from database import SessionLocal
from detection_matching import alert_from_record, entry_matches, regex_paused
from models import (
    DetectionConfigVersion,
    DetectionControlRule,
    DetectionRuleLifecycleItem,
)
from noise_suppression import NOISE_SUPPRESSION_ENABLED


logger = logging.getLogger(__name__)

WORKER_CONFIG_DOMAINS = ("noise_suppression", "exceptions")

_DECISION_REASONS = {
    "NOISE_SUPPRESSION": "Managed noise suppression applied by an administrator.",
    "EXCEPTION": "Managed exception applied by an administrator.",
}


@dataclass(frozen=True)
class ManagedEntry:
    id: str
    name: str
    entry_type: str
    config_domain: str
    version_number: int
    definition: Mapping[str, Any]
    expires_at: datetime | None
    lifecycle_item_id: int | None

    def expired(self, now: datetime) -> bool:
        return self.expires_at is not None and self.expires_at <= now


@dataclass(frozen=True)
class ManagedPolicy:
    entries: tuple[ManagedEntry, ...] = ()
    versions: Mapping[str, int] = field(default_factory=dict)
    loaded_at: datetime | None = None
    error: str | None = None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _loads(value: str | None) -> dict[str, Any]:
    try:
        parsed = json.loads(value or "{}")
    except (TypeError, ValueError):
        return {}

    return parsed if isinstance(parsed, dict) else {}


def _aware(value: Any) -> datetime | None:
    if value in (None, ""):
        return None
    if not isinstance(value, datetime):
        try:
            value = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            # An unreadable date must not keep a suppression alive for ever.
            return datetime.min.replace(tzinfo=timezone.utc)

    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _lifecycle_item_id(metadata: Mapping[str, Any]) -> int | None:
    try:
        return int(metadata["lifecycle_item_id"])
    except (KeyError, TypeError, ValueError):
        return None


def _current_expiry(db, item: Mapping[str, Any], metadata: Mapping[str, Any]) -> datetime | None:
    """The review workflow moves the date on the record, not in the version."""
    lifecycle_id = _lifecycle_item_id(metadata)

    if lifecycle_id is not None:
        row = db.get(DetectionRuleLifecycleItem, lifecycle_id)
        if row is not None:
            return _aware(row.expires_at)
    else:
        rule = db.get(DetectionControlRule, str(item.get("id") or ""))
        if rule is not None:
            return _aware(_loads(rule.metadata_json).get("expires_at"))

    return _aware(metadata.get("expires_at"))


def load_managed_policy(db) -> ManagedPolicy:
    entries: list[ManagedEntry] = []
    versions: dict[str, int] = {}

    for domain in WORKER_CONFIG_DOMAINS:
        version = (
            db.query(DetectionConfigVersion)
            .filter(DetectionConfigVersion.config_domain == domain)
            .filter(DetectionConfigVersion.status == "ACTIVE")
            .order_by(DetectionConfigVersion.version_number.desc())
            .first()
        )

        if version is None:
            continue

        versions[domain] = version.version_number

        for item in _loads(version.config_payload).get("items", []):
            if not isinstance(item, dict) or not item.get("enabled") or item.get("status") != "ACTIVE":
                continue

            metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            entries.append(
                ManagedEntry(
                    id=str(item.get("id") or ""),
                    name=str(item.get("name") or item.get("id") or "unnamed"),
                    entry_type=str(item.get("type") or ""),
                    config_domain=domain,
                    version_number=version.version_number,
                    definition=item,
                    expires_at=_current_expiry(db, item, metadata),
                    lifecycle_item_id=_lifecycle_item_id(metadata),
                )
            )

    return ManagedPolicy(entries=tuple(entries), versions=versions, loaded_at=_utc_now())


_policy = ManagedPolicy()


def refresh_managed_policy() -> ManagedPolicy:
    """Reload the active versions; after a database error keep the last ones."""
    global _policy

    db = None

    try:
        db = SessionLocal()
        _policy = load_managed_policy(db)
    except Exception as exc:
        logger.warning("managed_detection_policy_reload_failed", extra={"reason": type(exc).__name__})
        _policy = ManagedPolicy(
            entries=_policy.entries,
            versions=_policy.versions,
            loaded_at=_policy.loaded_at,
            error=type(exc).__name__,
        )
    finally:
        if db is not None:
            db.close()

    return _policy


def managed_policy_details() -> dict[str, Any]:
    """What the worker heartbeat reports, so that health shows what is in force."""
    now = _utc_now()

    return {
        "enabled": NOISE_SUPPRESSION_ENABLED,
        "versions": dict(_policy.versions),
        "active_entries": sum(1 for entry in _policy.entries if not entry.expired(now)),
        "expired_entries": sum(1 for entry in _policy.entries if entry.expired(now)),
        "too_slow_entries": sum(
            1 for entry in _policy.entries if not entry.expired(now) and regex_paused(entry.definition)
        ),
        "loaded_at": _policy.loaded_at.isoformat() if _policy.loaded_at else None,
        "error": _policy.error,
    }


def record_managed_policy_hit(decision: Mapping[str, Any]) -> None:
    """Count the match on the lifecycle item; direct entries have no counter."""
    lifecycle_item_id = decision.get("lifecycle_item_id")

    if lifecycle_item_id is None:
        return

    db = SessionLocal()

    try:
        db.execute(
            update(DetectionRuleLifecycleItem)
            .where(DetectionRuleLifecycleItem.id == lifecycle_item_id)
            .values(
                hit_count=func.coalesce(DetectionRuleLifecycleItem.hit_count, 0) + 1,
                last_hit_at=_utc_now(),
            )
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        logger.warning("managed_detection_policy_hit_not_recorded", extra={"reason": type(exc).__name__})
    finally:
        db.close()


def evaluate_managed_policy(
    alert: Mapping[str, Any],
    *,
    policy: ManagedPolicy | None = None,
) -> dict[str, Any] | None:
    """The suppression decision of the first matching entry, or None."""
    if not NOISE_SUPPRESSION_ENABLED:
        return None

    now = _utc_now()
    event = alert_from_record(alert)

    for entry in (policy or _policy).entries:
        if entry.expired(now) or not entry_matches(event, entry.definition):
            continue

        rule = event["rule"]

        return {
            "should_suppress": True,
            "decision": "SUPPRESSED_MANAGED",
            "policy_id": f"managed:{entry.id}",
            "reasons": [
                _DECISION_REASONS.get(entry.entry_type, "Managed detection entry."),
                f"entry={entry.name}",
                f"{entry.config_domain} version {entry.version_number}",
            ],
            "rule_id": str(rule.get("id") or ""),
            "rule_description": str(rule.get("description") or ""),
            "level": rule.get("level"),
            "lifecycle_item_id": entry.lifecycle_item_id,
        }

    return None
