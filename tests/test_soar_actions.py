"""Actions on network devices: from the request of an analyst to the end on the device."""

import json
from datetime import timedelta

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import routers.soar
import soar.policy
from api import app
from auth_utils import hash_password
from exposure_models import ExposureAsset
from models import AppUser, Base, Incident, IncidentAudit, SecurityAuditEvent, SoarAction, SoarDevice, SoarLookup, utc_now
from security.rbac import PUBLIC_AUTH_PATHS, is_request_authorized
from soar import actions, devices
from soar.alerts import activity_summary
from soar.drivers import DeviceError, IdentityChanged, Plan
from soar.drivers.base import Driver
from soar.executor import SoarExecutor


ADMIN = {"id": 1, "username": "admin", "role": "ADMIN"}
ANALYST = {"id": 2, "username": "analyst", "role": "ANALYST"}
VIEWER = {"id": 3, "username": "viewer", "role": "VIEWER"}
PASSWORD = "correct horse"
HOSTILE = "203.0.113.7"
TOKEN = "t" * 43


class FakeDevice:
    """A device in memory. `obeys` False: it accepts a change and does nothing."""

    def __init__(self, key="ssh-ed25519 SHA256:device-key"):
        self.key = key
        self.blocked = set()
        self.port = "gi7"
        self.mac = "aa:bb:cc:dd:ee:ff"
        self.problems = []
        self.error = None
        self.refuses = None
        self.obeys = True
        self.logins = 0
        self.calls = []


class FakeDriver(Driver):
    def __init__(self, device, fake):
        self.device, self.fake = device, fake

    def _login(self):
        if self.fake.error:
            raise DeviceError(self.fake.error)
        if self.device.identity != self.fake.key:
            raise IdentityChanged(self.fake.key)
        self.fake.logins += 1

    def identity(self):
        if self.fake.error:
            raise DeviceError(self.fake.error)
        return self.fake.key

    def facts(self):
        self._login()
        return {"name": "edge", "model": "Lab", "version": "1.0", "addresses": ["198.51.100.1"]}

    def find_host(self, address, mac):
        self._login()
        return {"mac": self.fake.mac, "port": self.fake.port, "name": "laptop"}

    def plan(self, action, target, minutes, mac):
        self._login()
        self.fake.calls.append(("plan", target, mac))
        return Plan(steps=["It blocks the address."], problems=list(self.fake.problems), place=self.fake.port)

    def apply(self, action, target, minutes, place):
        self._login()
        self.fake.calls.append(("apply", target, place))
        if self.fake.refuses:
            raise DeviceError(self.fake.refuses)
        if self.fake.obeys:
            self.fake.blocked.add(target)

    def is_active(self, action, target, place):
        self._login()
        return target in self.fake.blocked

    def undo(self, action, target, place):
        self._login()
        self.fake.calls.append(("undo", target, place))
        self.fake.blocked.discard(target)


class Lab:
    """A SOC with one FortiGate-like device: the SOC sends the change itself."""

    def __init__(self, sessions):
        self.sessions = sessions
        self.fakes = {}
        self.now = utc_now()
        self.executor = SoarExecutor(sessions, self.open_driver, public_key="ssh-ed25519 AAAA ai-soc", now=lambda: self.now)

    def open_driver(self, device):
        return FakeDriver(device, self.fakes[device.name])

    def tick(self, **later):
        self.now += timedelta(**later)
        self.executor.tick()

    def add_device(self, name="edge", skill="fortigate", address="192.0.2.1", **values):
        self.fakes[name] = FakeDevice()
        with self.sessions() as db:
            row = SoarDevice(
                name=name, skill=skill, address=address, port=443, actions_enabled=True, status="NEW",
                identity=self.fakes[name].key, **values,
            )
            db.add(row)
            db.commit()
            return row.id

    def action(self, action_id=1):
        with self.sessions() as db:
            return actions.serialize_action(db.get(SoarAction, action_id), now=self.now)


@pytest.fixture
def clock(monkeypatch):
    """The API and the executor share the clock of the lab."""

    def use(lab):
        for module in (actions, devices):
            monkeypatch.setattr(module, "utc_now", lambda: lab.now)

    return use


@pytest.fixture
def lab(monkeypatch, clock):
    monkeypatch.setenv("SOAR_ENABLED_SKILLS", "fortigate")
    monkeypatch.setenv("SOAR_PROTECTED_TARGETS", "192.168.50.0/28, 192.168.50.99")
    monkeypatch.setattr(soar.policy, "RESOLVER_FILES", ())
    monkeypatch.setattr(soar.policy, "ROUTES_FILE", "/nonexistent")
    monkeypatch.setattr(soar.policy, "scanner_address", lambda targets: "192.0.2.10")
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    ExposureAsset.metadata.create_all(bind=engine)
    lab = Lab(sessionmaker(autocommit=False, autoflush=False, bind=engine))
    clock(lab)
    with lab.sessions() as db:
        db.add(AppUser(id=1, username="admin", role="ADMIN", password_hash=hash_password(PASSWORD), is_active=True))
        db.commit()
    lab.add_device()
    lab.tick()
    return lab


@pytest.fixture
def db(lab):
    session = lab.sessions()
    yield session
    session.close()


def ask(db, target=HOSTILE, user=ANALYST, **changes):
    payload = {
        "device_id": 1, "action": "block_ip", "target": target, "minutes": 60, "reason": "Break-in attempts",
        "incident_id": None, "via": "WEB", **changes,
    }
    return actions.request_action(db, payload=payload, current_user=user)


def approve(db, action_id=1, password=PASSWORD, user=ADMIN):
    db.expire_all()  # each request of the API has a session of its own
    return actions.approve_action(db, action_id=action_id, password=password, note=None, current_user=user)


def refused(status, call, *args, **kwargs):
    with pytest.raises(HTTPException) as error:
        call(*args, **kwargs)
    assert error.value.status_code == status, error.value.detail
    return str(error.value.detail)


# --- the whole life of an action ------------------------------------------------


def test_an_action_is_tried_approved_applied_verified_and_ended(lab, db):
    db.add(Incident(id=9, status="NEW"))
    db.commit()
    assert ask(db, incident_id=9)["state"] == "REQUESTED"
    assert "not finished" in lab.action()["approval_obstacle"]

    lab.tick()
    found = lab.action()
    assert found["dry_run"]["ok"] and found["dry_run"]["steps"] and found["approval_obstacle"] is None
    assert not lab.fakes["edge"].blocked  # the dry run changed nothing

    approve(db)
    lab.tick(seconds=2)
    assert lab.fakes["edge"].blocked == {HOSTILE}
    active = lab.action()
    assert active["state"] == "ACTIVE" and active["verified_at"]

    lab.tick(minutes=59)
    assert lab.action()["state"] == "ACTIVE"
    lab.tick(minutes=2)
    ended = lab.action()
    assert ended["state"] == "ENDED" and ended["outcome"] == "The time is over." and ended["closed_at"]
    assert not lab.fakes["edge"].blocked

    db.expire_all()
    events = [row.event_type for row in db.query(SecurityAuditEvent).order_by(SecurityAuditEvent.id)]
    assert [name for name in events if name.startswith("SOAR_ACTION")] == [
        "SOAR_ACTION_REQUESTED", "SOAR_ACTION_APPROVED", "SOAR_ACTION_APPLYING", "SOAR_ACTION_ACTIVE",
        "SOAR_ACTION_ENDING", "SOAR_ACTION_ENDED",
    ]
    timeline = [(row.event_type, row.new_value) for row in db.query(IncidentAudit).order_by(IncidentAudit.id)]
    assert timeline == [("NETWORK_ACTION", "APPROVED"), ("NETWORK_ACTION", "ACTIVE"), ("NETWORK_ACTION", "ENDED")]


def test_an_administrator_removes_an_action_before_its_end(lab, db):
    ask(db)
    lab.tick()
    approve(db)
    lab.tick()
    assert refused(403, actions.remove_action, db, action_id=1, current_user=ANALYST)
    actions.remove_action(db, action_id=1, current_user=ADMIN)
    lab.tick()
    assert lab.action()["state"] == "ENDED" and lab.action()["outcome"] == "Removed by admin."
    assert not lab.fakes["edge"].blocked


def test_a_removal_wins_over_a_verification_in_progress(lab, db):
    ask(db)
    lab.tick()
    approve(db)
    lab.tick()
    driver_reads = FakeDriver.is_active

    def removed_meanwhile(self, action, target, place):
        result = driver_reads(self, action, target, place)
        with lab.sessions() as other:
            if other.get(SoarAction, 1).state == "ACTIVE":
                actions.remove_action(other, action_id=1, current_user=ADMIN)
        return result

    FakeDriver.is_active = removed_meanwhile
    try:
        lab.tick(minutes=6)
    finally:
        FakeDriver.is_active = driver_reads
    assert lab.action()["state"] == "ENDING"
    lab.tick()
    assert lab.action()["state"] == "ENDED"


# --- before the approval ----------------------------------------------------------


@pytest.mark.parametrize(
    "target, words",
    [
        ("192.168.50.3", "listed in SOAR_PROTECTED_TARGETS"),
        ("192.168.50.99", "listed in SOAR_PROTECTED_TARGETS"),
        ("192.0.2.1", "address of edge"),
        ("198.51.100.1", "address of edge"),
        ("192.0.2.10", "address of this SOC"),
        ("127.0.0.1", "special address"),
        ("224.0.0.5", "special address"),
        ("255.255.255.255", "special address"),
        ("0.0.0.0", "special address"),
        ("203.0.113.0/24", "one IPv4 address"),
        ("evil.example", "one IPv4 address"),
        ("2001:db8::1", "one IPv4 address"),
        ("203.0.113.7; /system reset", "one IPv4 address"),
    ],
)
def test_protected_and_malformed_targets_are_refused(lab, db, target, words):
    assert words in refused(409, ask, db, target=target)
    assert db.query(SoarAction).count() == 0


def test_a_mistake_in_the_protected_list_stops_every_action(lab, db, monkeypatch):
    monkeypatch.setenv("SOAR_PROTECTED_TARGETS", "192.168.50.0/28, gateway")
    assert "'gateway'" in refused(409, ask, db)
    assert "gateway" in devices.list_devices(db)["protected_error"]


def test_gateway_and_dns_of_the_soc_are_protected(lab, db, monkeypatch, tmp_path):
    routes, resolver = tmp_path / "route", tmp_path / "resolv.conf"
    routes.write_text(
        "Iface\tDestination\tGateway\tFlags\n"
        "eth0\t00000000\t017100CB\t0003\n"  # 203.0.113.1, little endian
        "eth0\t007100CB\t00000000\t0001\n"
    )
    resolver.write_text("# comment\nnameserver 127.0.0.53\nnameserver 203.0.113.53\nsearch lan\n")
    monkeypatch.setattr(soar.policy, "ROUTES_FILE", str(routes))
    monkeypatch.setattr(soar.policy, "RESOLVER_FILES", ("/nonexistent", str(resolver)))
    assert "gateway of the SOC" in refused(409, ask, db, target="203.0.113.1")
    assert "DNS server of the SOC" in refused(409, ask, db, target="203.0.113.53")


@pytest.mark.parametrize(
    "changes, words",
    [
        ({"minutes": 4}, "between 5 and 1440"),
        ({"minutes": 1441}, "between 5 and 1440"),
        ({"action": "isolate_port"}, "no action"),
        ({"action": "run_command"}, "no action"),
    ],
)
def test_the_manifest_limits_what_can_be_asked(lab, db, changes, words):
    assert words in refused(409, ask, db, **changes)


def test_a_device_has_to_be_ready_and_allow_actions(lab, db):
    device = db.get(SoarDevice, 1)
    for field, value, words in (
        ("actions_enabled", False, "may only read"), ("enabled", False, "switched off"), ("status", "ERROR", "not ready"),
    ):
        before = getattr(device, field)
        setattr(device, field, value)
        db.commit()
        assert words in refused(409, ask, db)
        setattr(device, field, before)
        db.commit()


def test_a_skill_that_is_off_cannot_act(lab, db, monkeypatch):
    monkeypatch.setenv("SOAR_ENABLED_SKILLS", "")
    assert "is off" in refused(409, ask, db)


def test_viewers_cannot_ask_and_requests_are_limited(lab, db):
    refused(403, ask, db, user=VIEWER)
    for number in range(actions.MAX_PENDING_PER_USER):
        ask(db, target=f"203.0.113.{number + 1}")
    refused(429, ask, db, target="203.0.113.100")
    ask(db, target="203.0.113.100", user=ADMIN)  # the limit is per person


def test_the_same_target_has_one_open_action_per_device(lab, db):
    ask(db)
    assert "already has an open" in refused(409, ask, db)
    actions.reject_action(db, action_id=1, reason="Not needed", current_user=ADMIN)
    assert ask(db)["id"] == 2


# --- the approval -------------------------------------------------------------------


def test_an_approval_needs_an_administrator_and_their_password(lab, db):
    ask(db, user=ADMIN)
    lab.tick()
    refused(403, approve, db, user=ANALYST)
    assert "password" in refused(403, approve, db, password="wrong")
    assert lab.action()["state"] == "REQUESTED"
    # The same administrator may ask and approve: the password makes it deliberate.
    assert approve(db)["state"] == "APPROVED"


def test_wrong_passwords_are_counted_and_stop_the_approval(lab, db):
    ask(db)
    lab.tick()
    for _ in range(actions.MAX_WRONG_PASSWORDS):
        refused(403, approve, db, password="wrong")
    refused(429, approve, db)
    details = db.query(SecurityAuditEvent).filter_by(event_type=actions.WRONG_PASSWORD).first().details_json
    assert "wrong" not in json.loads(details).values()
    lab.now += actions.WRONG_PASSWORD_WINDOW + timedelta(minutes=1)
    actions.repeat_dry_run(db, action_id=1, current_user=ANALYST)
    lab.tick()
    assert approve(db)["state"] == "APPROVED"


def test_an_approval_needs_a_recent_dry_run_without_problems(lab, db):
    ask(db)
    assert "not finished" in refused(409, approve, db)
    lab.fakes["edge"].problems = ["The rules are missing."]
    lab.tick()
    assert lab.action()["dry_run"]["problems"] == ["The rules are missing."]
    assert "found a problem" in refused(409, approve, db)

    lab.fakes["edge"].problems = []
    actions.repeat_dry_run(db, action_id=1, current_user=ANALYST)
    lab.tick()
    lab.tick(minutes=31)
    assert "too old" in refused(409, approve, db)


def test_nothing_is_approved_while_the_executor_is_silent(lab, db):
    ask(db)
    lab.tick()
    lab.now += timedelta(minutes=3)
    assert "not running" in refused(409, approve, db)


def test_an_approval_lapses_if_the_executor_comes_late(lab, db):
    ask(db)
    lab.tick()
    approve(db)
    lab.tick(minutes=11)
    assert lab.action()["state"] == "CANCELLED" and "expired" in lab.action()["outcome"]
    assert ("apply", HOSTILE, "gi7") not in lab.fakes["edge"].calls


def test_a_decision_is_final(lab, db):
    ask(db)
    lab.tick()
    actions.reject_action(db, action_id=1, reason="A supplier", current_user=ADMIN)
    refused(409, approve, db)
    refused(409, actions.reject_action, db, action_id=1, reason="again", current_user=ADMIN)
    refused(409, actions.repeat_dry_run, db, action_id=1, current_user=ANALYST)
    refused(409, actions.remove_action, db, action_id=1, current_user=ADMIN)


def test_the_limit_of_actions_in_force_is_checked_at_the_approval(lab, db):
    limit = actions.get_skill("fortigate").action("block_ip").max_active
    db.add_all(
        SoarAction(
            device_id=1, device_name="edge", skill="fortigate", action="block_ip", target=f"198.51.100.{n + 10}",
            minutes=60, reason="-", state="ACTIVE", expires_at=lab.now + timedelta(hours=1),
            next_check_at=lab.now + timedelta(hours=1),
        )
        for n in range(limit)
    )
    db.commit()
    asked = ask(db)
    lab.tick()
    assert "the most allowed" in refused(409, approve, db, action_id=asked["id"])


# --- what the executor checks again ----------------------------------------------------


def approved(lab, db, **changes):
    ask(db, **changes)
    lab.tick()
    approve(db)


def test_a_target_protected_after_the_approval_is_not_touched(lab, db, monkeypatch):
    approved(lab, db)
    monkeypatch.setenv("SOAR_PROTECTED_TARGETS", HOSTILE)
    lab.tick()
    assert lab.action()["state"] == "FAILED" and "Nothing was changed" in lab.action()["outcome"]
    assert not lab.fakes["edge"].blocked


def test_a_host_that_moved_after_the_dry_run_is_not_touched(lab, db):
    approved(lab, db)
    lab.fakes["edge"].port = "gi9"
    lab.tick()
    assert lab.action()["state"] == "FAILED" and "moved from gi7 to gi9" in lab.action()["outcome"]
    assert not lab.fakes["edge"].blocked


def test_a_change_the_device_refuses_is_undone(lab, db):
    approved(lab, db)
    lab.fakes["edge"].refuses = "read-only user"
    lab.tick()
    assert lab.action()["state"] == "FAILED" and "read-only user" in lab.action()["outcome"]
    assert ("undo", HOSTILE, "gi7") in lab.fakes["edge"].calls


def test_a_change_that_cannot_be_verified_is_withdrawn(lab, db):
    approved(lab, db)
    lab.fakes["edge"].obeys = False
    lab.tick()
    assert lab.action()["state"] == "APPLYING"
    lab.tick(minutes=2)
    assert lab.action()["state"] == "APPLYING"
    lab.tick(minutes=2)
    lab.tick()
    assert lab.action()["state"] == "FAILED" and "did not confirm it" in lab.action()["outcome"]
    assert ("undo", HOSTILE, "gi7") in lab.fakes["edge"].calls


def test_a_restart_between_the_decision_and_the_change_leaves_nothing_behind(lab, db):
    approved(lab, db)
    apply = FakeDriver.apply
    FakeDriver.apply = lambda *args: (_ for _ in ()).throw(KeyboardInterrupt)
    try:
        with pytest.raises(KeyboardInterrupt):
            lab.tick()
    finally:
        FakeDriver.apply = apply
    assert lab.action()["state"] == "APPLYING"
    lab.tick(minutes=4)
    lab.tick()
    assert lab.action()["state"] == "FAILED"


def test_an_end_the_device_does_not_confirm_stays_open_and_asks_for_attention(lab, db):
    approved(lab, db)
    lab.tick()
    lab.fakes["edge"].error = "192.0.2.1 does not answer"
    lab.tick(minutes=61)
    assert lab.action()["state"] == "ENDING" and lab.action()["problem"] is None
    lab.tick(minutes=4)
    assert "does not answer" in lab.action()["problem"]
    assert activity_summary(db, now=lab.now)["action_problems"] == 1

    lab.fakes["edge"].error = None
    lab.tick(minutes=1)
    assert lab.action()["state"] == "ENDED" and not lab.fakes["edge"].blocked


def test_an_action_that_disappears_from_the_device_is_reported(lab, db):
    approved(lab, db)
    lab.tick()
    lab.fakes["edge"].blocked.clear()
    lab.tick(minutes=6)
    assert lab.action()["state"] == "ACTIVE" and "no longer has it" in lab.action()["problem"]
    lab.fakes["edge"].blocked.add(HOSTILE)
    lab.tick(minutes=2)
    assert lab.action()["problem"] is None


def test_one_device_that_fails_does_not_stop_the_others(lab, db):
    lab.add_device(name="broken", address="192.0.2.2")
    lab.fakes["broken"].error = "192.0.2.2 does not answer"
    lab.tick()
    ask(db)
    ask(db, target="203.0.113.8")
    lab.tick()
    states = {row.name: row.status for row in db.query(SoarDevice)}
    assert states == {"edge": "OK", "broken": "ERROR"}
    assert all(lab.action(number)["dry_run"]["ok"] for number in (1, 2))


# --- identity of the devices --------------------------------------------------------------


def test_the_soc_logs_in_only_after_the_key_is_confirmed(lab, db):
    device_id = lab.add_device(name="new", address="192.0.2.3")
    device = db.get(SoarDevice, device_id)
    device.identity = None
    db.commit()
    lab.tick()
    db.refresh(device)
    assert device.status == "CONFIRM" and lab.fakes["new"].logins == 0
    assert activity_summary(db, now=lab.now)["device_decisions"] == 1

    refused(403, devices.confirm_identity, db, device_id=device_id, identity=device.identity_seen, current_user=ANALYST)
    refused(409, devices.confirm_identity, db, device_id=device_id, identity="another key", current_user=ADMIN)
    devices.confirm_identity(db, device_id=device_id, identity=device.identity_seen, current_user=ADMIN)
    lab.tick()
    db.refresh(device)
    assert device.status == "OK" and json.loads(device.facts_json)["model"] == "Lab"


def test_a_different_key_stops_the_device(lab, db):
    approved(lab, db)
    lab.tick()
    lab.fakes["edge"].key = "ssh-ed25519 SHA256:someone-else"
    logins = lab.fakes["edge"].logins
    lab.tick(minutes=6)
    device = db.get(SoarDevice, 1)
    assert device.status == "CHANGED" and device.identity_seen.endswith("someone-else")
    assert lab.fakes["edge"].logins == logins
    assert db.query(SecurityAuditEvent).filter_by(event_type="SOAR_DEVICE_IDENTITY_CHANGED").count() == 1
    assert "not ready" in refused(409, ask, db, target="203.0.113.8")


def test_a_new_address_needs_a_new_confirmation(lab, db):
    changed = devices.update_device(db, device_id=1, changes={"address": "192.0.2.9"}, current_user=ADMIN)
    assert changed["identity"] is None and changed["status"] == "NEW"


def test_a_device_with_open_actions_cannot_be_moved_or_deleted(lab, db):
    ask(db)
    for change in ({"address": "192.0.2.9"}, {"enabled": False}):
        refused(409, devices.update_device, db, device_id=1, changes=change, current_user=ADMIN)
    refused(409, devices.delete_device, db, device_id=1, current_user=ADMIN)
    actions.reject_action(db, action_id=1, reason="No", current_user=ADMIN)
    devices.delete_device(db, device_id=1, current_user=ADMIN)
    db.expire_all()
    history = actions.list_actions(db, closed=True)["items"]
    assert history[0]["device_name"] == "edge" and history[0]["device_id"] is None


# --- isolating a port: the MAC address comes from a router, now ----------------------------------


def test_a_switch_gets_the_mac_address_from_a_router_not_from_the_inventory(lab, db):
    lab.add_device(name="switch", skill="cisco_smb", address="192.0.2.4")
    db.add(ExposureAsset(ip="203.0.113.50", mac="11:11:11:11:11:11", hostname="old-owner"))
    db.commit()
    lab.tick()
    ask(db, device_id=2, action="isolate_port", target="203.0.113.50", minutes=30)
    lab.tick()
    assert ("plan", "203.0.113.50", "aa:bb:cc:dd:ee:ff") in lab.fakes["switch"].calls
    assert any("old-owner" in text for text in lab.action()["dry_run"]["warnings"])


def test_a_search_asks_every_device(lab, db):
    lab.add_device(name="switch", skill="cisco_smb", address="192.0.2.4")
    lab.add_device(name="broken", address="192.0.2.5")
    lab.tick()
    lab.fakes["broken"].error = "192.0.2.5 does not answer"
    db.add(SoarLookup(address="203.0.113.50"))
    db.commit()
    lab.tick()
    result = json.loads(db.query(SoarLookup).one().result_json)
    assert result["mac"] == "aa:bb:cc:dd:ee:ff" and result["name"] == "laptop"
    assert [place["device"] for place in result["places"]] == ["edge", "switch"]
    assert result["errors"] == [{"device": "broken", "error": "192.0.2.5 does not answer"}]


# --- the list a router downloads -------------------------------------------------------------------


@pytest.fixture
def router(lab, db):
    device_id = lab.add_device(name="gateway", skill="mikrotik", address="192.0.2.6", list_token_hash=devices.hash_token(TOKEN))
    lab.tick()
    return device_id


def read_list(db, token=TOKEN, client_ip="192.0.2.6"):
    return actions.block_list(db, token=token, client_ip=client_ip)


def test_a_router_gets_only_its_own_actions_in_force(lab, db, router):
    assert read_list(db) == {"count": 0, "entries": []}
    ask(db)  # on another device
    ask(db, device_id=router)
    lab.tick()
    approve(db, 2)
    assert read_list(db)["count"] == 0  # approved, not checked again yet
    lab.fakes["gateway"].obeys = False  # a router acts by itself, later
    lab.tick()
    assert lab.action(2)["state"] == "APPLYING"
    listed = read_list(db)["entries"]
    assert [entry["address"] for entry in listed] == [HOSTILE] and 3590 <= listed[0]["seconds"] <= 3600

    lab.fakes["gateway"].blocked.add(HOSTILE)
    lab.tick(seconds=20)
    assert lab.action(2)["state"] == "ACTIVE"
    lab.now += timedelta(minutes=61)  # the executor is not running
    assert read_list(db)["count"] == 0


def test_a_removed_action_leaves_the_list_at_once(lab, db, router):
    read_list(db)
    ask(db, device_id=router)
    lab.tick()
    approve(db)
    lab.tick()
    assert read_list(db)["count"] == 1
    actions.remove_action(db, action_id=1, current_user=ADMIN)
    assert read_list(db)["count"] == 0


def test_a_router_that_does_not_read_the_list_fails_the_dry_run(lab, db, router):
    ask(db, device_id=router)
    lab.tick()
    assert "never downloaded" in lab.action()["dry_run"]["problems"][0]
    read_list(db)
    actions.repeat_dry_run(db, action_id=1, current_user=ANALYST)
    lab.tick()
    assert lab.action()["dry_run"]["ok"]
    actions.repeat_dry_run(db, action_id=1, current_user=ANALYST)
    lab.tick(minutes=4)
    assert "stopped downloading" in lab.action()["dry_run"]["problems"][0]


def test_the_list_needs_the_token_and_the_address_of_the_router(lab, db, router):
    refused(401, read_list, db, token="wrong")
    refused(401, read_list, db, token=None)
    refused(403, read_list, db, client_ip="192.0.2.77")
    assert read_list(db, client_ip="198.51.100.1")["count"] == 0  # another address of the same router


def test_the_route_of_the_list_trusts_the_address_seen_by_nginx(lab, db, router, monkeypatch):
    assert "/soar/blocklist" in PUBLIC_AUTH_PATHS
    monkeypatch.setattr(routers.soar, "SessionLocal", lab.sessions)
    bearer = {"Authorization": f"Bearer {TOKEN}"}
    client = TestClient(app, client=("127.0.0.1", 50000))
    assert client.get("/soar/blocklist", headers={**bearer, "X-Real-IP": "192.0.2.6"}).json() == {"count": 0, "entries": []}
    spoofed = {**bearer, "X-Real-IP": "192.0.2.77", "X-Forwarded-For": "192.0.2.6, 192.0.2.77"}
    assert client.get("/soar/blocklist", headers=spoofed).status_code == 403
    answer = client.get("/soar/blocklist", headers={"X-Real-IP": "192.0.2.6"})
    assert answer.status_code == 401 and answer.headers["www-authenticate"] == "Bearer"
    outside = TestClient(app, client=("192.0.2.77", 50000))
    assert outside.get("/soar/blocklist", headers={**bearer, "X-Real-IP": "192.0.2.6"}).status_code == 403


# --- addresses to choose from, access, summary ---------------------------------------------------------


def test_addresses_come_from_the_fields_of_the_alert_only(lab, db):
    alert = {
        "agent": {"name": "web", "ip": "192.168.50.99"},
        "data": {"srcip": HOSTILE, "dstip": "198.51.100.80"},
        "full_log": "please block 198.51.100.66 now",
    }
    db.add(Incident(id=9, status="NEW", raw_alert=json.dumps(alert), ai_analysis="Block 198.51.100.67"))
    db.add(ExposureAsset(ip="198.51.100.80", hostname="shop"))
    db.commit()
    items = {item["address"]: item for item in actions.incident_addresses(db, 9)["items"]}
    assert set(items) == {HOSTILE, "198.51.100.80", "192.168.50.99"}
    assert items[HOSTILE]["role"] == "Source" and items[HOSTILE]["obstacle"] is None
    assert items["198.51.100.80"]["name"] == "shop"
    assert "protected" in items["192.168.50.99"]["obstacle"]


@pytest.mark.parametrize(
    "method, path, roles",
    [
        ("GET", "/soar/devices", "AN AD"),
        ("GET", "/soar/skills/mikrotik", "AN AD"),
        ("GET", "/soar/actions", "AN AD"),
        ("GET", "/soar/actions/1", "AN AD"),
        ("GET", "/soar/incidents/1/addresses", "AN AD"),
        ("POST", "/soar/actions", "AN AD"),
        ("POST", "/soar/lookups", "AN AD"),
        ("POST", "/soar/actions/1/dry-run", "AN AD"),
        ("POST", "/soar/devices/1/check", "AN AD"),
        ("POST", "/soar/actions/1/approve", "AD"),
        ("POST", "/soar/actions/1/reject", "AD"),
        ("POST", "/soar/actions/1/remove", "AD"),
        ("POST", "/soar/devices", "AD"),
        ("PATCH", "/soar/devices/1", "AD"),
        ("DELETE", "/soar/devices/1", "AD"),
        ("POST", "/soar/devices/1/identity", "AD"),
        ("POST", "/soar/devices/1/setup", "AD"),
    ],
)
def test_access(method, path, roles):
    allowed = {user["role"][:2] for user in (ADMIN, ANALYST, VIEWER) if is_request_authorized(method, path, user)}
    assert allowed == set(roles.split())


def test_the_badge_counts_what_an_administrator_has_to_look_at(lab, db):
    before = activity_summary(db, now=lab.now)
    assert before["attention_count"] == 0 and before["executor"]["status"] == "OK"
    ask(db)
    assert activity_summary(db, now=lab.now)["pending_approvals"] == 1
    silent = activity_summary(db, now=lab.now + timedelta(minutes=5))
    assert silent["executor"]["status"] == "SILENT" and silent["attention_count"] == 2


def test_without_devices_nobody_has_to_start_the_executor(lab, db):
    devices.delete_device(db, device_id=1, current_user=ADMIN)
    summary = activity_summary(db, now=lab.now + timedelta(days=1))
    assert summary["executor"] is None and summary["attention_count"] == 0
