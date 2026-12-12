import json
from contextlib import contextmanager

import pytest

import suricata_dns
from workers import suricata_ingest_worker as worker


def query(**overrides):
    event = {
        "timestamp": "2026-01-01T12:00:00.100000+0100",
        "event_type": "dns",
        "host": "sensor-a",
        "flow_id": 111,
        "community_id": "1:abc=",
        "src_ip": "192.0.2.10",
        "src_port": 53000,
        "dest_ip": "192.0.2.53",
        "dest_port": 53,
        "proto": "UDP",
        "dns": {"version": 2, "type": "query", "id": 4242, "rrname": "Example.ORG.", "rrtype": "A"},
    }
    event.update(overrides)
    return event


def answer(**overrides):
    event = query(timestamp="2026-01-01T12:00:00.120000+0100")
    event["dns"] = {
        "version": 2,
        "type": "answer",
        "id": 4242,
        "rrname": "example.org",
        "rrtype": "A",
        "rcode": "NXDOMAIN",
    }
    event.update(overrides)
    return event


def test_query_becomes_a_dns_telemetry_row():
    row = suricata_dns.dns_row(query())
    assert row["source"] == "suricata"
    assert row["collector"] == "suricata:sensor-a"
    assert (row["client_ip"], row["client_port"]) == ("192.0.2.10", 53000)
    assert (row["resolver_ip"], row["resolver_port"]) == ("192.0.2.53", 53)
    assert (row["query_name"], row["query_type"]) == ("example.org", "A")
    assert row["query_status"] is None
    assert json.loads(row["raw_event"])["dns"]["id"] == 4242


def test_answer_carries_the_response_code_and_matches_the_query():
    assert suricata_dns.dns_row(answer())["query_status"] == "NXDOMAIN"
    assert suricata_dns.dns_row(answer())["event_fingerprint"] == suricata_dns.dns_row(query())["event_fingerprint"]


def test_a_query_seen_by_two_sensors_is_one_row():
    other_sensor = query(host="sensor-b", flow_id=999, timestamp="2026-01-01T12:00:00.103000+0100")
    assert suricata_dns.dns_row(other_sensor)["event_fingerprint"] == suricata_dns.dns_row(query())["event_fingerprint"]


@pytest.mark.parametrize(
    "change",
    [
        {"timestamp": "2026-01-02T12:00:00.100000+0100"},
        {"community_id": "1:other="},
        {"dns": {"version": 2, "type": "query", "id": 4243, "rrname": "example.org", "rrtype": "A"}},
        {"dns": {"version": 2, "type": "query", "id": 4242, "rrname": "example.org", "rrtype": "AAAA"}},
    ],
)
def test_other_questions_are_other_rows(change):
    assert suricata_dns.dns_row(query(**change))["event_fingerprint"] != suricata_dns.dns_row(query())["event_fingerprint"]


def test_eve_dns_version_3():
    request = query(dns={"version": 3, "type": "request", "id": 7, "queries": [{"rrname": "example.net", "rrtype": "MX"}]})
    response = query(
        dns={
            "version": 3,
            "type": "response",
            "id": 7,
            "rcode": "NOERROR",
            "queries": [{"rrname": "example.net", "rrtype": "MX"}],
        }
    )
    assert suricata_dns.dns_row(request)["query_name"] == "example.net"
    assert suricata_dns.dns_row(response)["query_status"] == "NOERROR"
    assert suricata_dns.dns_row(request)["event_fingerprint"] == suricata_dns.dns_row(response)["event_fingerprint"]


@pytest.mark.parametrize(
    "event",
    [
        {"event_type": "alert"},
        query(dns={"version": 2, "type": "query", "id": 1}),
        query(dns={"version": 2, "type": "unknown", "id": 1, "rrname": "example.org"}),
    ],
)
def test_events_without_a_dns_question_are_ignored(event):
    assert suricata_dns.dns_row(event) is None


def test_upsert_keeps_the_answer_status():
    sql = str(suricata_dns.UPSERT_DNS_EVENT_SQL)
    assert "ON CONFLICT (event_fingerprint) DO UPDATE SET" in sql
    assert "coalesce(EXCLUDED.query_status, dns_events.query_status)" in sql


class FakeConnection:
    def __init__(self):
        self.statements = []

    @contextmanager
    def begin_nested(self):
        yield

    def execute(self, statement, row):
        self.statements.append((statement, row))
        return type("Result", (), {"rowcount": 1})()


class FakeEngine:
    def __init__(self, connection):
        self.connection = connection

    @contextmanager
    def begin(self):
        yield self.connection


def test_ingest_writes_dns_telemetry_with_the_network_event(tmp_path, monkeypatch):
    monkeypatch.setattr(worker, "ensure_state_table", lambda: None)
    monkeypatch.setattr(worker, "load_offset", lambda path: (1, 0))
    monkeypatch.setattr(worker, "save_offset", lambda *args: None)
    connection = FakeConnection()
    monkeypatch.setattr(worker, "engine", FakeEngine(connection))
    path = tmp_path / "eve.json"
    alert = query(event_type="alert", alert={"signature": "test", "severity": 3})
    path.write_text("\n".join(json.dumps(event) for event in (query(), alert)) + "\n", encoding="utf-8")

    stats = worker.ingest_once(path, batch_size=10, dry_run=False)

    assert stats["inserted"] == 2
    assert stats["dns_telemetry"] == 1
    statements = [statement for statement, _row in connection.statements]
    assert statements == [worker.INSERT_EVENT_SQL, suricata_dns.UPSERT_DNS_EVENT_SQL, worker.INSERT_EVENT_SQL]
