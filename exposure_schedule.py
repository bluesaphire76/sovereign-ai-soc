"""Next run of a scheduled scan, in the SOC time zone."""

from __future__ import annotations

import os
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

FREQUENCIES = ("daily", "weekly")
_TIME = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def soc_timezone() -> ZoneInfo:
    return ZoneInfo(os.getenv("EXPOSURE_TIMEZONE") or os.getenv("TZ") or "UTC")


def validate_schedule(frequency: str, time_of_day: str, weekday: int | None) -> tuple[str, str, int | None]:
    frequency = (frequency or "").lower()
    if frequency not in FREQUENCIES:
        raise ValueError("frequency must be daily or weekly")
    if not _TIME.match(time_of_day or ""):
        raise ValueError("time_of_day must be HH:MM")
    if frequency == "weekly":
        if weekday is None or not 0 <= int(weekday) <= 6:
            raise ValueError("weekday must be 0 (Monday) to 6 (Sunday) for a weekly schedule")
        weekday = int(weekday)
    else:
        weekday = None
    return frequency, time_of_day, weekday


def next_run(frequency: str, time_of_day: str, weekday: int | None, after: datetime | None = None) -> datetime:
    zone = soc_timezone()
    after = (after or datetime.now(timezone.utc)).astimezone(zone)
    hour, minute = (int(part) for part in time_of_day.split(":"))
    candidate = after.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if frequency == "weekly":
        candidate += timedelta(days=(int(weekday) - candidate.weekday()) % 7)
        if candidate <= after:
            candidate += timedelta(days=7)
    elif candidate <= after:
        candidate += timedelta(days=1)
    return candidate.astimezone(timezone.utc)
