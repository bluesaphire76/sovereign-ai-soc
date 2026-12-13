"""Recognize the alerts that the SOC's own exposure scans cause.

The config_audit and udp profiles log in to services the way a scanner does
(anonymous FTP, SNMP community, SMB negotiation): hosts with an agent report
failed logons and similar events. Such an alert is suppressed as noise when
- its source address is the address the scan left from (recorded by the
  exposure worker at the start of the scan),
- the host that reported it is one of the scan targets, and
- it happened while the scan ran, or within a short grace period after it.

Alerts without a source address, or from any other address, are never
touched. The alert is kept with status SUPPRESSED_NOISE and the scan id in the
decision, so it stays visible in the security alerts.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from detection_matching import alert_from_record, field_values

GRACE_SECONDS = int(os.getenv("EXPOSURE_SELF_SCAN_GRACE_SECONDS", "300"))
CACHE_SECONDS = 30
POLICY_ID = "exposure_self_scan"


@dataclass(frozen=True)
class ScanWindow:
    scan_id: int
    profile: str
    scanner_ip: str
    targets: tuple[str, ...]
    start: datetime
    end: datetime | None  # None while the scan runs


def scanner_address(targets: list[str]) -> str | None:
    """The local address used to reach the first target (no packet is sent)."""

    for target in targets:
        try:
            address = str(ipaddress.ip_network(target, strict=False).network_address)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect((address, 9))
                return probe.getsockname()[0]
        except (OSError, ValueError):
            continue
    return None


def _utc(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value:
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    return None


def load_windows(session, now: datetime | None = None) -> list[ScanWindow]:
    """Scans running now or finished within the grace period."""

    from sqlalchemy import or_, select

    from exposure_models import ExposureScan

    now = now or datetime.now(timezone.utc)
    since = now - timedelta(seconds=GRACE_SECONDS)
    rows = session.execute(
        select(ExposureScan).where(
            ExposureScan.started_at.isnot(None),
            or_(ExposureScan.finished_at.is_(None), ExposureScan.finished_at >= since),
        )
    ).scalars()
    windows = []
    for scan in rows:
        try:
            summary = json.loads(scan.summary or "{}")
            targets = tuple(json.loads(scan.targets or "[]"))
        except ValueError:
            continue
        scanner_ip = summary.get("scanner_ip") if isinstance(summary, dict) else None
        if not scanner_ip or not targets:
            continue
        windows.append(ScanWindow(
            scan_id=scan.id, profile=scan.profile, scanner_ip=scanner_ip, targets=targets,
            start=_utc(scan.started_at), end=_utc(scan.finished_at),
        ))
    return windows


_cache: dict[str, Any] = {"at": 0.0, "windows": []}


def _cached_windows() -> list[ScanWindow]:
    if time.monotonic() - _cache["at"] > CACHE_SECONDS:
        from database import SessionLocal

        try:
            with SessionLocal() as session:
                _cache["windows"] = load_windows(session)
        except Exception:  # noqa: BLE001 - never block alert processing
            _cache["windows"] = []
        _cache["at"] = time.monotonic()
    return _cache["windows"]


def _in_targets(address: str, targets: tuple[str, ...]) -> bool:
    try:
        ip = ipaddress.ip_address(address)
        return any(ip in ipaddress.ip_network(target, strict=False) for target in targets)
    except ValueError:
        return False


def evaluate_exposure_scan_traffic(
    alert: Mapping[str, Any], windows: list[ScanWindow] | None = None,
) -> dict[str, Any] | None:
    """A suppression decision when the alert comes from a running exposure scan."""

    windows = _cached_windows() if windows is None else windows
    if not windows:
        return None
    event = alert_from_record(alert)
    sources = set(field_values(event, "src_ip"))
    if not sources:
        return None
    agent_ips = field_values(event, "ip")
    moment = _utc(event.get("@timestamp") or event.get("timestamp")) or datetime.now(timezone.utc)
    for window in windows:
        if window.scanner_ip not in sources:
            continue
        if not agent_ips or not any(_in_targets(ip, window.targets) for ip in agent_ips):
            continue
        start = window.start - timedelta(seconds=60)
        end = (window.end or datetime.now(timezone.utc)) + timedelta(seconds=GRACE_SECONDS)
        if not start <= moment <= end:
            continue
        rule = event.get("rule") or {}
        return {
            "should_suppress": True,
            "decision": "SUPPRESSED_NOISE",
            "policy_id": f"{POLICY_ID}:{window.scan_id}",
            "reasons": [
                f"Caused by exposure scan #{window.scan_id} ({window.profile}) from {window.scanner_ip}.",
                "The source address is the SOC scanner and the reporting host is a scan target.",
            ],
            "rule_id": str(rule.get("id") or ""),
            "rule_description": str(rule.get("description") or ""),
            "level": rule.get("level"),
        }
    return None
