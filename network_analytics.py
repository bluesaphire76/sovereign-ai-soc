"""Traffic analytics over Suricata network events.

Shared by the Network events page and the SOC assistant, so both report the
same numbers.

A connection seen by two sensors (for example a host sensor and the Proxmox
bridge sensor) is logged twice. Events are therefore grouped by the Suricata
community ID, which is the same for one five-tuple on every sensor, and for
each community ID only the events of one sensor are kept: the sensor that saw
the most bytes. Repeated connections over the same five-tuple stay separate.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Any, Iterable

from sqlalchemy import text


WINDOW_PRESETS: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
}
DEFAULT_WINDOW = "24h"
MAX_LIMIT = 50

FLOW_TYPES = ("flow",)
ALERT_TYPES = ("alert",)
NAME_TYPES = ("dns", "tls", "http")


def _deduplicated_events(*, for_ip: bool = False) -> str:
    """CTE `events`: one sensor's events per community ID within the window.

    With `for_ip`, only events of the addresses in `:ips` are read: a
    community ID belongs to one five-tuple, so its events all involve them.
    """
    ip_filter = "      AND (src_ip = ANY(:ips) OR dest_ip = ANY(:ips))\n" if for_ip else ""
    return """
WITH base AS (
    SELECT
        coalesce(raw_event->>'community_id', event_fingerprint, id::text) AS cid,
        coalesce(raw_event->>'host', '') AS sensor,
        event_type,
        src_ip,
        dest_ip,
        hostname,
        alert_signature,
        alert_severity,
        CASE WHEN jsonb_typeof(raw_event->'flow'->'bytes_toserver') = 'number'
             THEN (raw_event->'flow'->>'bytes_toserver')::bigint ELSE 0 END AS to_server,
        CASE WHEN jsonb_typeof(raw_event->'flow'->'bytes_toclient') = 'number'
             THEN (raw_event->'flow'->>'bytes_toclient')::bigint ELSE 0 END AS to_client
    FROM network_events
    WHERE event_type = ANY(:event_types)
      AND event_timestamp >= :start
      AND event_timestamp < :end
""" + ip_filter + """),
chosen AS (
    SELECT DISTINCT ON (cid) cid, sensor
    FROM (
        SELECT cid, sensor, count(*) AS events, sum(to_server + to_client) AS bytes
        FROM base
        GROUP BY cid, sensor
    ) per_sensor
    ORDER BY cid, bytes DESC, events DESC, sensor
),
events AS (
    SELECT base.*
    FROM base
    JOIN chosen USING (cid, sensor)
)
"""


TOP_TALKERS_SQL = text(_deduplicated_events() + """
, per_ip AS (
    SELECT src_ip AS ip, to_server AS sent, to_client AS received
    FROM events WHERE src_ip IS NOT NULL
    UNION ALL
    SELECT dest_ip AS ip, to_client AS sent, to_server AS received
    FROM events WHERE dest_ip IS NOT NULL
)
SELECT
    ip,
    sum(sent + received)::bigint AS total_bytes,
    sum(sent)::bigint AS sent_bytes,
    sum(received)::bigint AS received_bytes,
    count(*)::int AS flows
FROM per_ip
GROUP BY ip
ORDER BY total_bytes DESC, flows DESC, ip
LIMIT :limit
""")


# Multicast and broadcast receivers would otherwise lead the list of
# destinations; Suricata writes addresses in canonical text form.
_NOT_MULTICAST_OR_BROADCAST = """
      AND dest_ip <> '255.255.255.255'
      AND lower(dest_ip) NOT LIKE 'ff%'
      AND NOT (position('.' in dest_ip) > 0
               AND split_part(dest_ip, '.', 1) BETWEEN '224' AND '239'
               AND length(split_part(dest_ip, '.', 1)) = 3)
"""


TOP_DESTINATIONS_SQL = text(_deduplicated_events() + """
SELECT
    dest_ip AS ip,
    count(*)::int AS flows,
    count(DISTINCT src_ip)::int AS sources,
    sum(to_server + to_client)::bigint AS total_bytes
FROM events
WHERE dest_ip IS NOT NULL
""" + _NOT_MULTICAST_OR_BROADCAST + """
GROUP BY dest_ip
ORDER BY flows DESC, total_bytes DESC, dest_ip
LIMIT :limit
""")


ALERT_IPS_SQL = text(_deduplicated_events() + """
, involved AS (
    SELECT src_ip AS ip, 1 AS as_source, 0 AS as_destination, alert_signature, alert_severity
    FROM events WHERE src_ip IS NOT NULL
    UNION ALL
    SELECT dest_ip AS ip, 0, 1, alert_signature, alert_severity
    FROM events WHERE dest_ip IS NOT NULL
)
SELECT
    ip,
    count(*)::int AS alerts,
    sum(as_source)::int AS as_source,
    sum(as_destination)::int AS as_destination,
    count(DISTINCT alert_signature)::int AS signatures,
    min(alert_severity) AS highest_severity,
    mode() WITHIN GROUP (ORDER BY alert_signature) AS top_signature
FROM involved
GROUP BY ip
ORDER BY alerts DESC, ip
LIMIT :limit
""")


TOP_NAMES_SQL = text(_deduplicated_events() + """
SELECT
    hostname AS name,
    count(*)::int AS events,
    count(DISTINCT src_ip)::int AS clients
FROM events
WHERE hostname IS NOT NULL AND hostname <> ''
GROUP BY hostname
ORDER BY events DESC, clients DESC, hostname
LIMIT :limit
""")


# DNS, TLS and HTTP events have the requesting client as source.
TOP_NAMES_FOR_IP_SQL = text(_deduplicated_events(for_ip=True) + """
SELECT
    hostname AS name,
    count(*)::int AS events,
    1 AS clients
FROM events
WHERE hostname IS NOT NULL AND hostname <> '' AND src_ip = ANY(:ips)
GROUP BY hostname
ORDER BY events DESC, hostname
LIMIT :limit
""")


IP_TOTALS_SQL = text(_deduplicated_events(for_ip=True) + """
SELECT
    coalesce(sum(CASE WHEN src_ip = ANY(:ips) THEN to_server ELSE to_client END), 0)::bigint AS sent_bytes,
    coalesce(sum(CASE WHEN src_ip = ANY(:ips) THEN to_client ELSE to_server END), 0)::bigint AS received_bytes,
    count(*)::int AS flows
FROM events
WHERE src_ip = ANY(:ips) OR dest_ip = ANY(:ips)
""")


IP_PEERS_SQL = text(_deduplicated_events(for_ip=True) + """
SELECT
    CASE WHEN src_ip = ANY(:ips) THEN dest_ip ELSE src_ip END AS ip,
    sum(to_server + to_client)::bigint AS total_bytes,
    count(*)::int AS flows
FROM events
WHERE (src_ip = ANY(:ips) OR dest_ip = ANY(:ips)) AND src_ip IS NOT NULL AND dest_ip IS NOT NULL
GROUP BY 1
ORDER BY total_bytes DESC, flows DESC, 1
LIMIT :limit
""")


IP_ALERTS_SQL = text(_deduplicated_events(for_ip=True) + """
SELECT
    alert_signature AS signature,
    count(*)::int AS alerts,
    min(alert_severity) AS highest_severity,
    (sum(count(*)) OVER ())::int AS total_alerts
FROM events
WHERE (src_ip = ANY(:ips) OR dest_ip = ANY(:ips)) AND alert_signature IS NOT NULL
GROUP BY alert_signature
ORDER BY alerts DESC, alert_signature
LIMIT :limit
""")


COVERAGE_SQL = text("""
SELECT
    count(*)::int AS events,
    count(*) FILTER (WHERE event_type = 'flow')::int AS flow_events,
    min(event_timestamp) AS first_event,
    max(event_timestamp) AS last_event,
    array_remove(array_agg(DISTINCT raw_event->>'host'), NULL) AS sensors
FROM network_events
WHERE event_timestamp >= :start AND event_timestamp < :end
""")


LATEST_EVENT_SQL = text("SELECT max(event_timestamp) FROM network_events")


def clamp_limit(limit: int) -> int:
    return max(1, min(int(limit), MAX_LIMIT))


def preset_window(
    preset: str,
    *,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    if preset not in WINDOW_PRESETS:
        raise ValueError(f"unknown window preset: {preset}")
    end = now or datetime.now(timezone.utc)
    return end - WINDOW_PRESETS[preset], end


def display_ip(value: str | None) -> str | None:
    """Compact form of an address: Suricata writes IPv6 addresses in full."""
    try:
        return str(ip_address(value or ""))
    except ValueError:
        return value


def address_forms(value: str) -> list[str]:
    """Both spellings of one address, to match it as Suricata stored it."""
    parsed = ip_address(value)
    return sorted({str(parsed), parsed.exploded})


def ip_scope(value: str | None) -> str:
    """Classify an address locally; no lookup leaves the platform."""
    try:
        parsed = ip_address(value or "")
    except ValueError:
        return "invalid"
    if parsed.is_loopback:
        return "loopback"
    if str(parsed) == "255.255.255.255":
        return "broadcast"
    if parsed.is_link_local:
        return "link_local"
    if parsed.is_multicast:
        return "multicast"
    if parsed.is_private:
        return "private"
    if parsed.is_global:
        return "public"
    return "other"


def _rows(conn: Any, statement: Any, params: dict[str, Any]) -> list[dict[str, Any]]:
    return [dict(row) for row in conn.execute(statement, params).mappings().all()]


def _params(
    event_types: Iterable[str],
    start: datetime,
    end: datetime,
    **extra: Any,
) -> dict[str, Any]:
    return {"event_types": list(event_types), "start": start, "end": end, **extra}


def _with_scope(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for row in rows:
        row["ip"] = display_ip(row["ip"])
        row["ip_scope"] = ip_scope(row["ip"])
    return rows


def top_talkers(conn: Any, *, start: datetime, end: datetime, limit: int = 10) -> list[dict[str, Any]]:
    return _with_scope(
        _rows(conn, TOP_TALKERS_SQL, _params(FLOW_TYPES, start, end, limit=clamp_limit(limit)))
    )


def top_destinations(conn: Any, *, start: datetime, end: datetime, limit: int = 10) -> list[dict[str, Any]]:
    return _with_scope(
        _rows(conn, TOP_DESTINATIONS_SQL, _params(FLOW_TYPES, start, end, limit=clamp_limit(limit)))
    )


def alert_ips(conn: Any, *, start: datetime, end: datetime, limit: int = 10) -> list[dict[str, Any]]:
    return _with_scope(
        _rows(conn, ALERT_IPS_SQL, _params(ALERT_TYPES, start, end, limit=clamp_limit(limit)))
    )


def top_names(
    conn: Any,
    *,
    start: datetime,
    end: datetime,
    limit: int = 10,
    ip: str | None = None,
) -> list[dict[str, Any]]:
    """Most requested DNS, TLS and HTTP names, optionally of one client address."""
    if ip:
        return _rows(
            conn,
            TOP_NAMES_FOR_IP_SQL,
            _params(NAME_TYPES, start, end, ips=address_forms(ip), limit=clamp_limit(limit)),
        )
    return _rows(conn, TOP_NAMES_SQL, _params(NAME_TYPES, start, end, limit=clamp_limit(limit)))


def ip_activity(
    conn: Any,
    *,
    ip: str,
    start: datetime,
    end: datetime,
    limit: int = 5,
) -> dict[str, Any]:
    canonical = str(ip_address(ip))
    forms = address_forms(canonical)
    totals = _rows(conn, IP_TOTALS_SQL, _params(FLOW_TYPES, start, end, ips=forms))[0]
    peers = _with_scope(
        _rows(
            conn,
            IP_PEERS_SQL,
            _params(FLOW_TYPES, start, end, ips=forms, limit=clamp_limit(limit)),
        )
    )
    alerts = _rows(
        conn,
        IP_ALERTS_SQL,
        _params(ALERT_TYPES, start, end, ips=forms, limit=clamp_limit(limit)),
    )
    sent = int(totals["sent_bytes"] or 0)
    received = int(totals["received_bytes"] or 0)
    return {
        "ip": canonical,
        "ip_scope": ip_scope(canonical),
        "sent_bytes": sent,
        "received_bytes": received,
        "total_bytes": sent + received,
        "flows": int(totals["flows"] or 0),
        "peers": peers,
        "alert_signatures": [
            {key: value for key, value in item.items() if key != "total_alerts"}
            for item in alerts
        ],
        "alerts": int(alerts[0]["total_alerts"]) if alerts else 0,
    }


def coverage(conn: Any, *, start: datetime, end: datetime) -> dict[str, Any]:
    row = _rows(conn, COVERAGE_SQL, {"start": start, "end": end})[0]
    latest = conn.execute(LATEST_EVENT_SQL).scalar()
    return {
        "events": int(row["events"] or 0),
        "flow_events": int(row["flow_events"] or 0),
        "first_event": row["first_event"],
        "last_event": row["last_event"],
        "sensors": sorted(item for item in (row["sensors"] or []) if item),
        "latest_event_overall": latest,
    }
