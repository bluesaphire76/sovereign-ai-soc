"""DNS telemetry from Suricata DNS events.

The DNS telemetry page reads `dns_events`, which the endpoint DNS collector
fills through Wazuh. Where no endpoint collector runs, the Suricata sensors
already see the DNS traffic of the network: each query and its answer become
one `dns_events` row, with the answer's response code as `query_status`.

Suricata logs a query and its answer with the same client as source and the
resolver as destination, the same community ID and the same DNS identifier,
in EVE DNS version 2 ("query"/"answer") and version 3 ("request"/"response").
Those values form the row fingerprint, so a query seen by two sensors, or its
query and answer, end in the same row.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import text


SOURCE = "suricata"

_QUERY_TYPES = {"query", "request"}
_ANSWER_TYPES = {"answer", "response"}

UPSERT_DNS_EVENT_SQL = text("""
INSERT INTO dns_events (
    source, source_event_id, event_timestamp, agent_name,
    client_ip, client_port, resolver_ip, resolver_port,
    query_name, query_type, query_status, collector,
    raw_event, event_fingerprint
) VALUES (
    :source, :source_event_id, :event_timestamp, NULL,
    :client_ip, :client_port, :resolver_ip, :resolver_port,
    :query_name, :query_type, :query_status, :collector,
    CAST(:raw_event AS JSONB), :event_fingerprint
)
ON CONFLICT (event_fingerprint) DO UPDATE SET
    query_status = coalesce(EXCLUDED.query_status, dns_events.query_status)
""")


def _as_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _question(dns: dict[str, Any]) -> tuple[str | None, str | None]:
    """Name and record type of the question, in EVE DNS v2 or v3."""
    name = dns.get("rrname")
    record_type = dns.get("rrtype")
    if not name:
        queries = dns.get("queries") or []
        if queries and isinstance(queries[0], dict):
            name = queries[0].get("rrname")
            record_type = queries[0].get("rrtype")
    if not name:
        return None, None
    return str(name).rstrip(".").lower() or None, (str(record_type) if record_type else None)


def _day(timestamp: str | None) -> str:
    return str(timestamp or "")[:10]


def dns_fingerprint(event: dict[str, Any], dns: dict[str, Any], name: str, record_type: str | None) -> str:
    flow = event.get("community_id") or "|".join(
        str(event.get(key) or "")
        for key in ("src_ip", "src_port", "dest_ip", "dest_port", "proto")
    )
    material = "|".join(
        [
            "suricata-dns",
            flow,
            str(dns.get("id") or ""),
            name,
            record_type or "",
            # The same five-tuple and DNS identifier on another day is another query.
            _day(event.get("timestamp")),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def dns_row(event: dict[str, Any], *, network_event_id: int | None = None) -> dict[str, Any] | None:
    """The `dns_events` row of a Suricata DNS event, or None if it is not a DNS question."""
    if event.get("event_type") != "dns":
        return None
    dns = event.get("dns") or {}
    kind = str(dns.get("type") or "").lower()
    if kind not in _QUERY_TYPES | _ANSWER_TYPES:
        return None
    name, record_type = _question(dns)
    if not name:
        return None
    sensor = event.get("host") or event.get("sensor_name")
    return {
        "source": SOURCE,
        "source_event_id": str(network_event_id) if network_event_id else None,
        "event_timestamp": event.get("timestamp"),
        "client_ip": event.get("src_ip"),
        "client_port": _as_int(event.get("src_port")),
        "resolver_ip": event.get("dest_ip"),
        "resolver_port": _as_int(event.get("dest_port")),
        "query_name": name,
        "query_type": record_type,
        "query_status": str(dns.get("rcode")) if kind in _ANSWER_TYPES and dns.get("rcode") else None,
        "collector": f"suricata:{sensor}" if sensor else "suricata",
        "raw_event": json.dumps(event, ensure_ascii=False),
        "event_fingerprint": dns_fingerprint(event, dns, name, record_type),
    }
