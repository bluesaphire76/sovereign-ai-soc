import json
from datetime import timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import ai_soc_worker
import detection_matching
import managed_detection_policy as policy_module
from detection_config_versioning import apply_config_payload, rollback_config_version
from detection_operations import extend_review, match_preview, utc_now
from detection_rule_lifecycle import (
    apply_lifecycle_item,
    approve_lifecycle_item,
    create_lifecycle_item,
    disable_lifecycle_item,
    submit_lifecycle_item,
)
from models import Base, DetectionRuleLifecycleItem, RawEvent


ADMIN = {"id": 1, "username": "admin", "role": "ADMIN"}
ALERT = {
    "_wazuh_doc_id": "doc-1",
    "@timestamp": "2026-12-10T09:00:00.000Z",
    "agent": {"name": "DESKTOP-01"},
    "rule": {"id": "60602", "level": 9, "description": "Windows application error event."},
}


@pytest.fixture
def sessions(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    monkeypatch.setattr(policy_module, "SessionLocal", factory)
    monkeypatch.setattr(policy_module, "_policy", policy_module.ManagedPolicy())
    monkeypatch.setattr(policy_module, "NOISE_SUPPRESSION_ENABLED", True)
    yield factory
    engine.dispose()


def item(**changes):
    return {
        "id": "app-errors",
        "name": "Known application errors",
        "type": "NOISE_SUPPRESSION",
        "status": "ACTIVE",
        "scope": "host:DESKTOP-01",
        "matcher_kind": "JSON",
        "matcher_value": '{"rule_id": "60602"}',
        "reason": "Office updates.",
        "owner": "SOC",
        "enabled": True,
        "metadata": {},
        **changes,
    }


def apply(factory, items, domain="noise_suppression"):
    with factory() as db:
        return apply_config_payload(
            db, config_domain=domain, payload={"items": items}, reason="Test.", current_user=ADMIN
        )


def decide():
    policy_module.refresh_managed_policy()
    return policy_module.evaluate_managed_policy(ALERT)


def test_nothing_is_suppressed_without_an_applied_version(sessions):
    assert decide() is None


def test_an_applied_version_works_without_a_restart(sessions):
    result = apply(sessions, [item()])

    assert result["requires_restart"] is False
    assert result["version"]["enforcement"] == "worker"
    assert "without a restart" in result["message"]

    decision = decide()
    assert decision["should_suppress"] is True
    assert decision["policy_id"] == "managed:app-errors"
    assert "noise_suppression version 1" in decision["reasons"]


def test_exceptions_are_applied_too(sessions):
    apply(sessions, [item(type="EXCEPTION")], domain="exceptions")

    assert decide()["reasons"][0].startswith("Managed exception")


def test_rollback_and_disabled_entries_stop_the_suppression(sessions):
    apply(sessions, [])
    apply(sessions, [item()])
    assert decide()

    with sessions() as db:
        rollback_config_version(
            db, config_domain="noise_suppression", version_number=1, reason="Undo.", current_user=ADMIN
        )
    assert decide() is None

    with sessions() as db:
        rollback_config_version(
            db, config_domain="noise_suppression", version_number=2, reason="Again.", current_user=ADMIN
        )
    assert decide()

    apply(sessions, [item(enabled=False, status="DISABLED")])
    assert decide() is None


def test_detection_rules_are_a_record_only(sessions):
    result = apply(sessions, [item(type="DETECTION_RULE")], domain="detection_rules")

    assert result["version"]["enforcement"] == "record_only"
    assert result["affected_services"] == []
    assert "Wazuh or Suricata" in result["message"]
    assert decide() is None


def test_the_general_switch_also_stops_managed_entries(sessions, monkeypatch):
    apply(sessions, [item()])
    monkeypatch.setattr(policy_module, "NOISE_SUPPRESSION_ENABLED", False)

    assert decide() is None


def test_expiry_stops_the_entry_and_a_review_extends_it(sessions):
    apply(sessions, [item(metadata={"expires_at": (utc_now() + timedelta(days=1)).isoformat()})])
    assert decide()

    policy = policy_module.refresh_managed_policy()
    later = utc_now() + timedelta(days=2)
    assert policy.entries[0].expired(later)

    with sessions() as db:
        extend_review(
            db,
            item_id="managed:app-errors",
            expires_at=(utc_now() + timedelta(days=30)).isoformat(),
            reason="Still needed.",
            current_user=ADMIN,
        )
    assert not policy_module.refresh_managed_policy().entries[0].expired(later)


def test_an_unreadable_expiry_counts_as_expired():
    assert policy_module._aware("soon") < utc_now()


def test_a_database_error_keeps_the_last_policy(sessions, monkeypatch):
    apply(sessions, [item()])
    assert decide()

    def broken():
        raise RuntimeError("database down")

    monkeypatch.setattr(policy_module, "SessionLocal", broken)

    assert decide()
    assert policy_module.managed_policy_details()["error"] == "RuntimeError"


def test_lifecycle_change_is_counted_and_stops_when_disabled(sessions):
    with sessions() as db:
        created = create_lifecycle_item(
            db,
            payload={
                "policy_type": "NOISE_SUPPRESSION",
                "title": "Known application errors",
                "description": "Office updates.",
                "business_reason": "Routine updates.",
                "owner": "SOC",
                "source_system": "WAZUH",
                "content_json": {
                    "match": {"host": "DESKTOP-01", "rule_id": "60602"},
                    "action": "suppress",
                    "scope": "specific_host",
                },
            },
            current_user=ADMIN,
        )["item"]
        submit_lifecycle_item(db, item_id=created["id"], comment="Ready.", current_user=ADMIN)
        approve_lifecycle_item(db, item_id=created["id"], approval_comment="Yes.", current_user=ADMIN)
        apply_lifecycle_item(db, item_id=created["id"], comment="Apply.", current_user=ADMIN)

    decision = decide()
    policy_module.record_managed_policy_hit(decision)

    with sessions() as db:
        row = db.get(DetectionRuleLifecycleItem, created["id"])
        assert row.hit_count == 1
        assert row.last_hit_at is not None
        disable_lifecycle_item(
            db, item_id=created["id"], disable_reason="Not needed.", current_user=ADMIN
        )

    assert decide() is None


def test_the_preview_shows_what_the_worker_would_do(sessions):
    with sessions() as db:
        for number, rule_id in enumerate(("60602", "60603")):
            alert = {**ALERT, "id": "60602.1", "rule": {**ALERT["rule"], "id": rule_id}}
            db.add(
                RawEvent(
                    source="wazuh",
                    source_event_id=f"doc-{number}",
                    agent="DESKTOP-01",
                    rule_id=rule_id,
                    payload_hash=str(number),
                    payload_json=json.dumps(alert),
                )
            )
        db.commit()
        preview = match_preview(db, payload=item(), current_user=ADMIN)

    # The second event carries "60602" only in its id.
    assert preview["preview"]["observed_count"] == 1
    assert preview["matches"][0]["rule_id"] == "60602"


def test_a_slow_expression_is_reported_in_the_heartbeat_and_the_preview(sessions, monkeypatch):
    monkeypatch.setattr(detection_matching, "_paused_regexes", {})
    slow = item(scope="global", matcher_kind="REGEX", matcher_value="(a|aa)+$")
    alert = {"rule": {"id": "1", "description": "a" * 3999 + "#"}}
    apply(sessions, [slow])
    policy_module.refresh_managed_policy()
    assert policy_module.managed_policy_details()["too_slow_entries"] == 0

    assert policy_module.evaluate_managed_policy(alert) is None
    assert policy_module.managed_policy_details()["too_slow_entries"] == 1

    detection_matching._paused_regexes.clear()
    with sessions() as db:
        assert match_preview(db, payload=slow, current_user=ADMIN)["preview"]["matcher_too_slow"] is False
        db.add(RawEvent(source="wazuh", source_event_id="slow", payload_hash="slow", payload_json=json.dumps(alert)))
        db.commit()
        preview = match_preview(db, payload=slow, current_user=ADMIN)["preview"]

    assert preview["matcher_too_slow"] is True
    assert preview["observed_count"] == 0


def test_worker_does_not_open_an_incident_for_a_managed_match(sessions, monkeypatch):
    apply(sessions, [item()])
    policy_module.refresh_managed_policy()
    statuses = []

    monkeypatch.setattr(ai_soc_worker, "persist_event_records", lambda alert: {"security_alert_id": 5})
    monkeypatch.setattr(ai_soc_worker, "incident_exists", lambda doc_id: False)
    monkeypatch.setattr(ai_soc_worker, "aggregate_alert", lambda alert: {})
    monkeypatch.setattr(
        ai_soc_worker, "update_security_alert_status", lambda alert_id, status: statuses.append(status)
    )
    monkeypatch.setattr(
        ai_soc_worker,
        "evaluate_correlation_precheck",
        lambda *args, **kwargs: {"should_create_incident": False, "decision": "OBSERVE", "reasons": []},
    )

    assert ai_soc_worker.process_alert(ALERT) == "suppressed_noise"
    assert ai_soc_worker.process_alert({**ALERT, "agent": {"name": "DESKTOP-02"}}) == "observed_no_incident"
    assert statuses == ["SUPPRESSED_NOISE", "OBSERVED_NO_INCIDENT"]
