import json
from contextlib import contextmanager

import pytest
from sqlalchemy.exc import DataError, OperationalError

from workers import suricata_ingest_worker as worker


def nul_probe_event(**overrides):
    event = {
        "timestamp": "2026-01-01T12:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "192.0.2.10",
        "src_port": 40000,
        "dest_ip": "192.0.2.20",
        "dest_port": 8000,
        "proto": "TCP",
        "app_proto": "http",
        "http": {"hostname": "app.example", "http_method": "GET\x00\x00", "url": "/\x00"},
        "alert": {"signature": "SURICATA HTTP Request line incomplete", "severity": 3},
    }
    event.update(overrides)
    return event


def test_clean_text_removes_nul_and_unencodable_characters():
    assert worker.clean_text("GE\x00T") == "GET"
    assert worker.clean_text("plain") == "plain"
    assert worker.clean_text("a\ud800b") == "a?b"


def test_sanitize_event_cleans_nested_values_and_keys():
    event = {"k\x00": ["x\x00", {"inner": "y\x00"}], "n": 5, "none": None}
    assert worker.sanitize_event(event) == {"k": ["x", {"inner": "y"}], "n": 5, "none": None}


def test_extract_fields_from_sanitized_probe_is_storable():
    row = worker.extract_fields(worker.sanitize_event(nul_probe_event()))

    assert row["http_method"] == "GET"
    assert row["url"] == "/"
    # json.dumps would write NUL as \u0000, which PostgreSQL JSONB also rejects.
    assert "\\u0000" not in row["raw_event"]
    assert json.loads(row["raw_event"])["http"]["http_method"] == "GET"


class FakeResult:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class FakeConnection:
    def __init__(self, failure_for):
        self.failure_for = failure_for
        self.written = []
        self.savepoints_rolled_back = 0

    @contextmanager
    def begin_nested(self):
        try:
            yield
        except Exception:
            self.savepoints_rolled_back += 1
            raise

    def execute(self, _statement, row):
        failure = self.failure_for(row)
        if failure is not None:
            raise failure
        self.written.append(row)
        return FakeResult(1)


class FakeEngine:
    def __init__(self, connection):
        self.connection = connection

    @contextmanager
    def begin(self):
        yield self.connection


@pytest.fixture
def eve_file(tmp_path, monkeypatch):
    saved = {}
    monkeypatch.setattr(worker, "ensure_state_table", lambda: None)
    monkeypatch.setattr(worker, "load_offset", lambda path: (1, 0))
    monkeypatch.setattr(
        worker,
        "save_offset",
        lambda path, inode, offset, details: saved.update(offset=offset, details=details),
    )

    def write(events):
        path = tmp_path / "eve.json"
        path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        return path

    return write, saved


def test_ingest_stores_sanitized_nul_probe(eve_file, monkeypatch):
    write, saved = eve_file
    connection = FakeConnection(lambda row: None)
    monkeypatch.setattr(worker, "engine", FakeEngine(connection))

    stats = worker.ingest_once(write([nul_probe_event()]), batch_size=10, dry_run=False)

    assert stats["inserted"] == 1
    assert stats["skipped_unstorable"] == 0
    assert connection.written[0]["http_method"] == "GET"
    assert saved["offset"] == stats["end_offset"]


def test_unstorable_event_is_skipped_and_stream_continues(eve_file, monkeypatch):
    write, saved = eve_file

    def failure_for(row):
        if row["dest_port"] == 8001:
            # The same client-side error psycopg2 raised in production.
            return ValueError("A string literal cannot contain NUL (0x00) characters.")
        if row["dest_port"] == 8002:
            return DataError("INSERT", {}, Exception("invalid input syntax"))
        return None

    connection = FakeConnection(failure_for)
    monkeypatch.setattr(worker, "engine", FakeEngine(connection))
    events = [nul_probe_event(dest_port=port) for port in (8000, 8001, 8002, 8003)]

    stats = worker.ingest_once(write(events), batch_size=10, dry_run=False)

    assert stats["inserted"] == 2
    assert stats["skipped_unstorable"] == 2
    assert connection.savepoints_rolled_back == 2
    assert [row["dest_port"] for row in connection.written] == [8000, 8003]
    assert saved["offset"] == stats["end_offset"]


def test_connection_error_does_not_advance_offset(eve_file, monkeypatch):
    write, saved = eve_file
    connection = FakeConnection(
        lambda row: OperationalError("INSERT", {}, Exception("server closed the connection"))
    )
    monkeypatch.setattr(worker, "engine", FakeEngine(connection))

    with pytest.raises(OperationalError):
        worker.ingest_once(write([nul_probe_event()]), batch_size=10, dry_run=False)

    assert saved == {}
