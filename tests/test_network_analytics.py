from datetime import datetime, timedelta, timezone

import pytest

import network_analytics as na
from routers import network_events


class FakeResult:
    def __init__(self, rows, scalar=None):
        self._rows = rows
        self._scalar = scalar

    def mappings(self):
        return self

    def all(self):
        return [dict(row) for row in self._rows]

    def scalar(self):
        return self._scalar


class FakeConnection:
    def __init__(self, rows=(), scalar=None):
        self.rows = list(rows)
        self.scalar_value = scalar
        self.calls = []

    def execute(self, statement, params=None):
        self.calls.append((str(statement), params or {}))
        return FakeResult(self.rows, self.scalar_value)


START = datetime(2026, 1, 1, tzinfo=timezone.utc)
END = START + timedelta(days=1)


@pytest.mark.parametrize(
    ("value", "scope"),
    [
        ("192.0.2.10", "private"),
        ("10.0.0.5", "private"),
        ("8.8.8.8", "public"),
        ("127.0.0.1", "loopback"),
        ("255.255.255.255", "broadcast"),
        ("224.0.0.251", "multicast"),
        ("fe80::1", "link_local"),
        ("ff02::fb", "multicast"),
        ("not-an-ip", "invalid"),
        (None, "invalid"),
    ],
)
def test_ip_scope_is_classified_locally(value, scope):
    assert na.ip_scope(value) == scope


def test_ipv6_addresses_are_compacted_and_matched_in_both_forms():
    exploded = "fe80:0000:0000:0000:55f6:ff89:d56e:f1a6"
    assert na.display_ip(exploded) == "fe80::55f6:ff89:d56e:f1a6"
    assert na.address_forms("fe80::55f6:ff89:d56e:f1a6") == sorted(
        {"fe80::55f6:ff89:d56e:f1a6", exploded}
    )
    assert na.address_forms("192.0.2.10") == ["192.0.2.10"]


def test_window_presets_and_limits():
    now = datetime(2026, 1, 2, 12, tzinfo=timezone.utc)
    assert na.preset_window("1h", now=now) == (now - timedelta(hours=1), now)
    assert na.preset_window("7d", now=now) == (now - timedelta(days=7), now)
    with pytest.raises(ValueError):
        na.preset_window("30d", now=now)
    assert na.clamp_limit(0) == 1
    assert na.clamp_limit(500) == na.MAX_LIMIT


def test_every_query_counts_each_connection_once():
    for statement in (
        na.TOP_TALKERS_SQL,
        na.TOP_DESTINATIONS_SQL,
        na.ALERT_IPS_SQL,
        na.TOP_NAMES_SQL,
        na.TOP_NAMES_FOR_IP_SQL,
        na.IP_TOTALS_SQL,
        na.IP_PEERS_SQL,
        na.IP_ALERTS_SQL,
    ):
        sql = str(statement)
        assert "community_id" in sql
        assert "DISTINCT ON (cid)" in sql
        assert "JOIN chosen USING (cid, sensor)" in sql


def test_single_address_queries_read_only_that_address():
    for statement in (na.IP_TOTALS_SQL, na.IP_PEERS_SQL, na.IP_ALERTS_SQL, na.TOP_NAMES_FOR_IP_SQL):
        assert "AND (src_ip = ANY(:ips) OR dest_ip = ANY(:ips))" in str(statement)
    assert ":ips" not in str(na.TOP_TALKERS_SQL)


def test_destinations_exclude_multicast_and_broadcast():
    sql = str(na.TOP_DESTINATIONS_SQL)
    assert "dest_ip <> '255.255.255.255'" in sql
    assert "lower(dest_ip) NOT LIKE 'ff%'" in sql
    assert "BETWEEN '224' AND '239'" in sql


def test_top_talkers_passes_window_and_compacts_addresses():
    conn = FakeConnection(
        rows=[
            {
                "ip": "fe80:0000:0000:0000:0000:0000:0000:0001",
                "total_bytes": 30,
                "sent_bytes": 10,
                "received_bytes": 20,
                "flows": 2,
            }
        ]
    )

    rows = na.top_talkers(conn, start=START, end=END, limit=99)

    assert rows == [
        {
            "ip": "fe80::1",
            "total_bytes": 30,
            "sent_bytes": 10,
            "received_bytes": 20,
            "flows": 2,
            "ip_scope": "link_local",
        }
    ]
    _sql, params = conn.calls[0]
    assert params == {"event_types": ["flow"], "start": START, "end": END, "limit": na.MAX_LIMIT}


def test_ip_activity_sums_totals_and_reports_all_alerts():
    class ActivityConnection(FakeConnection):
        def execute(self, statement, params=None):
            self.calls.append((statement, params))
            if statement is na.IP_TOTALS_SQL:
                return FakeResult([{"sent_bytes": 100, "received_bytes": 50, "flows": 3}])
            if statement is na.IP_PEERS_SQL:
                return FakeResult([{"ip": "8.8.8.8", "total_bytes": 120, "flows": 2}])
            return FakeResult(
                [
                    {"signature": "A", "alerts": 7, "highest_severity": 2, "total_alerts": 9},
                    {"signature": "B", "alerts": 2, "highest_severity": 3, "total_alerts": 9},
                ]
            )

    conn = ActivityConnection()
    activity = na.ip_activity(conn, ip="192.0.2.10", start=START, end=END)

    assert activity["total_bytes"] == 150
    assert activity["flows"] == 3
    assert activity["alerts"] == 9
    assert activity["peers"][0]["ip_scope"] == "public"
    assert all("total_alerts" not in item for item in activity["alert_signatures"])
    assert all(params["ips"] == ["192.0.2.10"] for _statement, params in conn.calls)


def test_names_of_one_client_use_the_client_query():
    conn = FakeConnection(rows=[{"name": "example.org", "events": 4, "clients": 1}])
    na.top_names(conn, start=START, end=END, ip="192.0.2.10")
    sql, params = conn.calls[0]
    assert "src_ip = ANY(:ips)" in sql
    assert params["event_types"] == ["dns", "tls", "http"]


def test_top_talkers_route_reports_window_and_coverage(monkeypatch):
    now = datetime(2026, 1, 2, tzinfo=timezone.utc)

    class FakeEngine:
        def connect(self):
            return self

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(network_events, "engine", FakeEngine())
    monkeypatch.setattr(
        network_events,
        "preset_window",
        lambda window: (now - na.WINDOW_PRESETS[window], now),
    )
    monkeypatch.setattr(
        network_events,
        "top_talkers",
        lambda conn, start, end, limit: [
            {
                "ip": "192.0.2.10",
                "ip_scope": "private",
                "total_bytes": 10,
                "sent_bytes": 4,
                "received_bytes": 6,
                "flows": 1,
            }
        ],
    )
    monkeypatch.setattr(
        network_events,
        "coverage",
        lambda conn, start, end: {
            "flow_events": 5,
            "sensors": ["sensor-a"],
            "last_event": now,
        },
    )

    response = network_events.network_top_talkers(window="7d", limit=5)

    assert response.window == "7d"
    assert response.start == now - timedelta(days=7)
    assert response.items[0].ip == "192.0.2.10"
    assert response.flow_events == 5
    assert response.sensors == ["sensor-a"]


def test_event_list_filters_match_both_address_spellings():
    assert network_events.address_spellings(" fe80::1 ") == sorted(
        {"fe80::1", "fe80:0000:0000:0000:0000:0000:0000:0001"}
    )
    assert network_events.address_spellings("not-an-ip") == ["not-an-ip"]


def test_network_page_shows_top_talkers_by_period():
    from pathlib import Path

    page = Path("frontend/src/app/network-events/page.tsx").read_text(encoding="utf-8")
    panel = Path("frontend/src/app/network-events/TopTalkers.tsx").read_text(encoding="utf-8")

    assert "<TopTalkers refreshKey={talkersRefresh} onSelect={setSrcIp} />" in page
    assert "authFetch(`/network-events/top-talkers?window=${period}&limit=8`)" in panel
    for period in ('"1h"', '"24h"', '"7d"'):
        assert period in panel
    assert "formatCount={formatBytes}" in panel
