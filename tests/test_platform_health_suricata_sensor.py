import subprocess
from datetime import datetime, timedelta, timezone

import platform_health

NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def mappings(self):
        return self

    def all(self):
        return self._rows


class _Connection:
    def __init__(self, rows, calls):
        self._rows = rows
        self._calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, statement, params=None):
        self._calls.append((str(statement), params))
        return _Result(self._rows)


class _Engine:
    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    def connect(self):
        return _Connection(self.rows, self.calls)


def _remote(monkeypatch, rows, sensors="", stale_after=None):
    engine = _Engine(rows)
    monkeypatch.setattr(platform_health, "engine", engine)
    monkeypatch.setattr(platform_health, "utc_now", lambda: NOW)
    monkeypatch.setenv("SURICATA_SENSOR_MODE", "remote")
    monkeypatch.setenv("SURICATA_REMOTE_SENSORS", sensors)
    if stale_after is None:
        monkeypatch.delenv("SURICATA_SENSOR_STALE_AFTER_SECONDS", raising=False)
    else:
        monkeypatch.setenv("SURICATA_SENSOR_STALE_AFTER_SECONDS", str(stale_after))
    monkeypatch.setattr(
        platform_health.subprocess,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("docker must not be called")),
    )
    return engine


def _row(sensor, seconds_ago):
    return {"sensor": sensor, "last_event": NOW - timedelta(seconds=seconds_ago)}


def test_remote_sensors_all_recent_are_ok(monkeypatch):
    engine = _remote(monkeypatch, [_row("sensor-a", 30), _row("sensor-b", 400)], "sensor-a, sensor-b")

    result = platform_health.check_suricata_sensor()

    assert result["status"] == "OK"
    assert result["details"]["mode"] == "remote"
    assert [s["sensor"] for s in result["details"]["sensors"]] == ["sensor-a", "sensor-b"]
    assert all(s["status"] == "OK" for s in result["details"]["sensors"])
    statement, params = engine.calls[0]
    assert "raw_event->>'host'" in statement
    assert params["since"] == NOW - timedelta(seconds=900 * 4)


def test_remote_sensor_missing_or_stale_is_named(monkeypatch):
    _remote(monkeypatch, [_row("sensor-a", 30), _row("sensor-b", 1200)], "sensor-a,sensor-b,sensor-c")

    result = platform_health.check_suricata_sensor()

    assert result["status"] == "WARN"
    assert "2 of 3" in result["message"]
    assert "sensor-b" in result["message"] and "sensor-c" in result["message"]
    by_name = {s["sensor"]: s for s in result["details"]["sensors"]}
    assert by_name["sensor-a"]["status"] == "OK"
    assert by_name["sensor-b"]["last_event_age_seconds"] == 1200
    assert by_name["sensor-c"]["last_event_age_seconds"] is None


def test_remote_without_list_uses_sensors_seen(monkeypatch):
    _remote(monkeypatch, [_row("sensor-a", 10)], stale_after=120)

    result = platform_health.check_suricata_sensor()

    assert result["status"] == "OK"
    assert result["details"]["expected_sensors"] == []
    assert result["details"]["stale_after_seconds"] == 120


def test_remote_without_any_event_warns(monkeypatch):
    _remote(monkeypatch, [])

    result = platform_health.check_suricata_sensor()

    assert result["status"] == "WARN"
    assert result["details"]["sensors"] == []


def test_remote_reports_unexpected_sensors(monkeypatch):
    _remote(monkeypatch, [_row("sensor-a", 10), _row("lab-tap", 10)], "sensor-a")

    result = platform_health.check_suricata_sensor()

    assert result["status"] == "OK"
    assert result["details"]["other_sensors"] == ["lab-tap"]


def test_remote_database_error_is_error(monkeypatch):
    _remote(monkeypatch, [])

    class _Broken:
        def connect(self):
            raise RuntimeError("db down")

    monkeypatch.setattr(platform_health, "engine", _Broken())

    result = platform_health.check_suricata_sensor()

    assert result["status"] == "ERROR"
    assert result["details"]["error_type"] == "RuntimeError"


def _docker(monkeypatch, stdout="", stderr="", mode=None):
    if mode is None:
        monkeypatch.delenv("SURICATA_SENSOR_MODE", raising=False)
    else:
        monkeypatch.setenv("SURICATA_SENSOR_MODE", mode)
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 1, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(platform_health.subprocess, "run", fake_run)
    return calls


def test_docker_mode_is_the_default(monkeypatch):
    calls = _docker(monkeypatch, stdout="true")

    result = platform_health.check_suricata_sensor()

    assert calls and calls[0][:2] == ["docker", "inspect"]
    assert result["status"] == "OK"


def test_unknown_mode_falls_back_to_docker(monkeypatch):
    calls = _docker(monkeypatch, stdout="true", mode="sideways")

    assert platform_health.check_suricata_sensor()["status"] == "OK"
    assert calls


def test_docker_permission_denied_explains_the_cause(monkeypatch):
    _docker(
        monkeypatch,
        stderr="permission denied while trying to connect to the docker API at unix:///var/run/docker.sock",
    )

    result = platform_health.check_suricata_sensor()

    assert result["status"] == "WARN"
    assert "Docker socket" in result["message"]
    assert "SURICATA_SENSOR_MODE=remote" in result["message"]


def test_docker_container_stopped_keeps_original_message(monkeypatch):
    _docker(monkeypatch, stdout="false")

    result = platform_health.check_suricata_sensor()

    assert result["message"] == "Suricata Docker sensor is not running."
