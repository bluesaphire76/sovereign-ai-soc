"""A SOC in memory with simulated network devices, for the tests of the SOAR module."""

from datetime import timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import soar.policy
from auth_utils import hash_password
from exposure_models import ExposureAsset
from models import AppUser, Base, SoarAction, SoarDevice, utc_now
from soar import actions, devices
from soar.drivers import DRIVERS, DeviceError, DeviceUnavailable, IdentityChanged, Plan
from soar.drivers.base import Driver
from soar.executor import SoarExecutor


ADMIN = {"id": 1, "username": "admin", "role": "ADMIN"}
ANALYST = {"id": 2, "username": "analyst", "role": "ANALYST"}
VIEWER = {"id": 3, "username": "viewer", "role": "VIEWER"}
PASSWORD = "correct horse"
HOSTILE = "203.0.113.7"


class FakeDevice:
    """A device in memory. `obeys` False: it accepts a change and does nothing."""

    def __init__(self, key="ssh-ed25519 SHA256:device-key"):
        self.key = key
        self.blocked = set()
        self.port = "gi7"
        self.mac = "aa:bb:cc:dd:ee:ff"
        self.addresses = []  # those it knows for that MAC address
        self.problems = []
        self.error = None
        self.refuses = None
        self.obeys = True
        self.on_login = lambda: None
        self.logins = 0
        self.calls = []


class FakeDriver(Driver):
    def __init__(self, device, fake):
        self.device, self.fake = device, fake

    def _login(self):
        self.fake.on_login()
        if self.fake.error:
            raise DeviceUnavailable(self.fake.error)
        if self.device.identity != self.fake.key:
            raise IdentityChanged(self.fake.key)
        self.fake.logins += 1

    def identity(self):
        if self.fake.error:
            raise DeviceUnavailable(self.fake.error)
        return self.fake.key

    def facts(self):
        self._login()
        return {"name": "edge", "model": "Lab", "version": "1.0", "addresses": ["198.51.100.1"]}

    def find_host(self, address, mac):
        self._login()
        return {"mac": self.fake.mac, "port": self.fake.port, "name": "laptop"}

    def addresses_of(self, mac):
        self._login()
        return list(self.fake.addresses) if mac == self.fake.mac else []

    def plan(self, action, target, minutes, mac):
        self._login()
        self.fake.calls.append(("plan", target, mac))
        machine = mac if DRIVERS[self.device.skill].needs_mac else None
        return Plan(
            steps=["It blocks the address."], problems=list(self.fake.problems), place=self.fake.port, mac=machine
        )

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
        if self.fake.obeys:
            self.fake.blocked.discard(target)


class Lab:
    """A SOC with one FortiGate-like device: the SOC sends the change itself."""

    def __init__(self, sessions):
        self.sessions = sessions
        self.fakes = {}
        self.opened = []
        self.now = utc_now()
        self.executor = SoarExecutor(sessions, self.open_driver, public_key="ssh-ed25519 AAAA ai-soc", now=lambda: self.now)

    def open_driver(self, device):
        self.opened.append(device.name)
        return FakeDriver(device, self.fakes[device.name])

    def tick(self, **later):
        self.now += timedelta(**later)
        self.opened.clear()
        return self.executor.tick()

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


# What Linux writes in /proc/net/fib_trie for a host with one address.
OWN_ADDRESSES = """\
Local:
  +-- 0.0.0.0/0 3 0 4
     +-- 192.0.2.0/24 2 0 2
        |-- 192.0.2.0
           /24 link UNICAST
        |-- 192.0.2.10
           /32 host LOCAL
        |-- 192.0.2.255
           /32 link BROADCAST
"""


@pytest.fixture
def lab(monkeypatch, clock, tmp_path):
    monkeypatch.setenv("SOAR_ENABLED_SKILLS", "fortigate")
    monkeypatch.setenv("SOAR_PROTECTED_TARGETS", "192.168.50.0/28, 192.168.50.99")
    monkeypatch.setattr(soar.policy, "RESOLVER_FILES", ())
    monkeypatch.setattr(soar.policy, "ROUTES_FILE", "/nonexistent")
    monkeypatch.setattr(soar.policy, "NEIGHBOURS_FILE", "/nonexistent")
    (tmp_path / "fib_trie").write_text(OWN_ADDRESSES)
    monkeypatch.setattr(soar.policy, "OWN_ADDRESSES_FILE", str(tmp_path / "fib_trie"))
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    ExposureAsset.metadata.create_all(bind=engine)
    lab = Lab(sessionmaker(autocommit=False, autoflush=False, bind=engine))
    clock(lab)
    with lab.sessions() as db:
        db.add_all(
            AppUser(id=user["id"], username=user["username"], role=user["role"], password_hash=hash_password(PASSWORD), is_active=True)
            for user in (ADMIN, ANALYST)
        )
        db.commit()
    lab.add_device()
    lab.tick()
    return lab


@pytest.fixture
def db(lab):
    session = lab.sessions()
    yield session
    session.close()
