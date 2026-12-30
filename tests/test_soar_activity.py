"""SOAR activity: platform alerts arrive from Alertmanager, an administrator validates them."""

import re
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import routers.soar
from api import app
from models import Base, RemediationProposal, SecurityAuditEvent, SoarAlert, WorkerHeartbeat, utc_now
from security.rbac import is_request_authorized
from soar.alerts import (
    SEVERITIES,
    AlertmanagerPayload,
    activity_summary,
    list_alerts,
    pipeline_state,
    receive_alerts,
    validate_alert,
)


OBSERVABILITY = Path(__file__).resolve().parents[1] / "deploy" / "observability"
INGEST = "/soar/alerts/ingest"
ADMIN = {"id": 1, "username": "admin", "role": "ADMIN"}
ANALYST = {"id": 2, "username": "analyst", "role": "ANALYST"}

# Alertmanager sends nanoseconds, and year 1 as the end of an alert still firing.
FIRST = "2026-01-10T08:00:00.123456789Z"
SECOND = "2026-01-10T12:00:00.5Z"
NOT_ENDED = "0001-01-01T00:00:00Z"


@pytest.fixture
def session_factory():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(bind=engine)
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture
def db(session_factory):
    session = session_factory()
    yield session
    session.close()


def alert(status="firing", started=FIRST, ended=NOT_ENDED, name="DiskSpaceLow", severity="warning"):
    return {
        "status": status,
        "labels": {"alertname": name, "severity": severity, "service": "soc-host"},
        "annotations": {"summary": "Disk space is running low", "description": "18% is free."},
        "startsAt": started,
        "endsAt": ended,
        "generatorURL": "http://127.0.0.1:9090/graph",
        "fingerprint": f"fp-{name}",
    }


def delivery(*alerts):
    # The whole webhook body: the SOC reads `alerts` and ignores the rest.
    return {
        "version": "4",
        "groupKey": "{}",
        "truncatedAlerts": 0,
        "status": "firing",
        "receiver": "ai-soc-soar",
        "groupLabels": {},
        "commonLabels": {},
        "commonAnnotations": {},
        "externalURL": "http://127.0.0.1:9093",
        "alerts": list(alerts),
    }


def receive(db, *alerts):
    return receive_alerts(db, AlertmanagerPayload.model_validate(delivery(*alerts)))


def open_alerts(db):
    return list_alerts(db)["items"]


def test_repeated_deliveries_keep_one_row_and_new_episodes_raise_its_counter(db):
    assert receive(db, alert()) == {"created": 1, "updated": 0, "ignored": 0}
    assert receive(db, alert()) == {"created": 0, "updated": 1, "ignored": 0}
    [row] = open_alerts(db)
    assert (row["severity"], row["status"], row["occurrences"]) == ("WARNING", "FIRING", 1)

    receive(db, alert("resolved", ended="2026-01-10T09:00:00Z"))
    [row] = open_alerts(db)
    assert (row["status"], row["resolved_at"]) == ("RESOLVED", "2026-01-10T09:00:00+00:00")

    receive(db, alert(started=SECOND))
    [row] = open_alerts(db)
    assert (row["status"], row["occurrences"], row["resolved_at"]) == ("FIRING", 2, None)
    assert row["first_started_at"] < row["last_started_at"]


def test_validated_alert_reopens_only_when_the_problem_starts_again(db):
    receive(db, alert())
    [row] = open_alerts(db)
    validate_alert(db, alert_id=row["id"], note=" Extending the disk. ", current_user=ADMIN)

    # Alertmanager repeats the same episode every few hours, then reports its end.
    receive(db, alert())
    receive(db, alert("resolved", ended="2026-01-10T09:00:00Z"))
    assert open_alerts(db) == []
    [validated] = list_alerts(db, validated=True)["items"]
    assert validated["status"] == "RESOLVED"
    assert validated["validated_by_username"] == "admin"
    assert validated["validation_note"] == "Extending the disk."

    assert receive(db, alert(started=SECOND))["created"] == 1
    [reopened] = open_alerts(db)
    assert (reopened["occurrences"], reopened["validated_at"]) == (1, None)


def test_messages_about_unknown_or_earlier_episodes_are_ignored(db):
    assert receive(db, alert("resolved", ended=SECOND))["ignored"] == 1
    assert db.query(SoarAlert).count() == 0

    receive(db, alert(started=SECOND))
    assert receive(db, alert("resolved", started=FIRST, ended=SECOND))["ignored"] == 1
    assert open_alerts(db)[0]["status"] == "FIRING"


def test_a_fingerprint_cannot_have_two_open_rows(db):
    receive(db, alert())
    [row] = db.query(SoarAlert).all()
    db.add(
        SoarAlert(
            fingerprint=row.fingerprint,
            alert_name=row.alert_name,
            severity=row.severity,
            status=row.status,
            first_started_at=row.first_started_at,
            last_started_at=row.last_started_at,
        )
    )
    with pytest.raises(IntegrityError):
        db.commit()


def test_most_severe_alerts_come_first(db):
    receive(
        db,
        alert(name="Info", severity="info"),
        alert(name="Critical", severity="critical"),
        alert(name="Unknown", severity="page"),
    )
    assert [row["severity"] for row in open_alerts(db)] == ["CRITICAL", "WARNING", "INFO"]


def test_watchdog_is_a_heartbeat_and_its_silence_is_reported(db):
    assert pipeline_state(db)["status"] == "NOT_CONFIGURED"

    receive(db, alert(name="Watchdog", severity="info"))
    assert open_alerts(db) == []
    assert db.query(WorkerHeartbeat).one().component == "alert_pipeline"
    assert pipeline_state(db)["status"] == "OK"
    assert pipeline_state(db, now=utc_now() + timedelta(minutes=16))["status"] == "SILENT"

    receive(db, alert("resolved", name="Watchdog", severity="info", ended=SECOND))
    assert pipeline_state(db)["status"] == "SILENT"


def test_summary_counts_what_waits_for_an_administrator(db):
    receive(db, alert(), alert(name="Watchdog", severity="info"))
    for status in ("PROPOSED", "APPROVED", "DRAFT"):
        db.add(
            RemediationProposal(
                proposal_key=status,
                title="Block an address",
                action_type="PREPARE_IP_BLOCK",
                status=status,
                risk_level="HIGH",
                execution_mode="PROPOSAL_ONLY",
                connector_key="firewall",
            )
        )
    db.commit()

    summary = activity_summary(db)
    assert (summary["pending_alerts"], summary["pending_approvals"]) == (1, 1)
    assert summary["attention_count"] == 2

    silent = activity_summary(db, now=utc_now() + timedelta(hours=1))
    assert silent["alert_pipeline"]["status"] == "SILENT"
    assert silent["attention_count"] == 3


def test_only_an_administrator_validates_and_only_once(db):
    receive(db, alert())
    alert_id = open_alerts(db)[0]["id"]

    with pytest.raises(HTTPException) as denied:
        validate_alert(db, alert_id=alert_id, note=None, current_user=ANALYST)
    assert denied.value.status_code == 403
    assert len(open_alerts(db)) == 1

    validate_alert(db, alert_id=alert_id, note=None, current_user=ADMIN)
    audit = db.query(SecurityAuditEvent).one()
    assert (audit.event_type, audit.actor_username, audit.target_id) == (
        "SOAR_ALERT_VALIDATED",
        "admin",
        str(alert_id),
    )

    with pytest.raises(HTTPException) as repeated:
        validate_alert(db, alert_id=alert_id, note=None, current_user=ADMIN)
    assert repeated.value.status_code == 409
    with pytest.raises(HTTPException) as missing:
        validate_alert(db, alert_id=alert_id + 1, note=None, current_user=ADMIN)
    assert missing.value.status_code == 404


@pytest.mark.parametrize(
    "method,path,roles",
    [
        ("GET", "/soar/summary", {"ADMIN", "ANALYST"}),
        ("GET", "/soar/alerts", {"ADMIN", "ANALYST"}),
        ("POST", "/soar/alerts/1/validate", {"ADMIN"}),
        ("GET", INGEST, set()),
    ],
)
def test_soar_permissions(method, path, roles):
    allowed = {
        role
        for role in ("ADMIN", "ANALYST", "VIEWER")
        if is_request_authorized(method, path, {"role": role})
    }
    assert allowed == roles


def test_alerts_are_accepted_only_from_this_host(monkeypatch, session_factory):
    monkeypatch.setattr(routers.soar, "SessionLocal", session_factory)
    local = TestClient(app, client=("127.0.0.1", 50000))
    remote = TestClient(app, client=("192.0.2.10", 50000))

    assert remote.post(INGEST, json=delivery(alert())).status_code == 403
    # What nginx forwards from the network also comes from 127.0.0.1.
    for header in ("X-Forwarded-For", "X-Real-IP", "Forwarded"):
        response = local.post(INGEST, json=delivery(alert()), headers={header: "127.0.0.1"})
        assert response.status_code == 403

    response = local.post(INGEST, json=delivery(alert()))
    assert (response.status_code, response.json()["created"]) == (200, 1)
    # The exemption covers this route only.
    assert local.get("/soar/alerts").status_code == 401
    assert local.post("/soar/alerts/1/validate", json={}).status_code == 401


def test_alertmanager_sends_every_alert_to_the_soc():
    config = (OBSERVABILITY / "alertmanager" / "alertmanager.yml").read_text(encoding="utf-8")
    assert set(re.findall(r"receiver: (\S+)", config)) == {"ai-soc-soar"}
    assert f"url: http://127.0.0.1:8008{INGEST}" in config
    assert "send_resolved: true" in config

    rules = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((OBSERVABILITY / "prometheus" / "rules").glob("*.yml"))
    )
    for name in ("Watchdog", "DiskSpaceLow", "DiskSpaceCritical"):
        assert f"- alert: {name}\n" in rules
    assert {value.upper() for value in re.findall(r"severity: (\S+)", rules)} <= set(SEVERITIES)
