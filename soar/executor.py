"""Does on the devices what administrators approved, and reads the result back.

Only this process holds the credentials of the devices. It works in short
steps: read from the database what to do, talk to the device with no
transaction open, then write the result only if nobody changed the action
meanwhile. All it knows is in the database, so a restart continues the work.

A switch port stays off until this process turns it on again. So nothing may
hold back the end of an action: not another action, another device or a database
that is away.
"""

from __future__ import annotations

import json
import logging
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable, Iterator

from sqlalchemy.exc import InterfaceError, InternalError, OperationalError, ProgrammingError

from exposure_models import ExposureAsset
from models import Incident, SoarAction, SoarDevice, SoarLookup, WorkerHeartbeat, utc_now
from soar.actions import (
    ACTIVE,
    APPLYING,
    APPROVED,
    CANCELLED,
    ENDED,
    ENDING,
    FAILED,
    ON_DEVICE,
    REQUESTED,
    check_action,
    check_room,
    describe,
    known_host,
    when_to_check_the_end,
)
from soar.audit import EXECUTOR_ACTOR, record_audit, record_in_incident
from soar.common import aware
from soar.devices import CHANGED, CONFIRM, ERROR, EXECUTOR, OK
from soar.drivers import DRIVERS, DeviceError, DeviceUnavailable, Driver, IdentityChanged, Plan
from soar.drivers.base import normalize_mac, plain
from soar.evidence import address_doubts, listed
from soar.policy import PolicyError, neighbours, protected_networks, protection
from soar.skills import get_skill


log = logging.getLogger("soar.executor")

ALIVE_EVERY = timedelta(seconds=15)
CHECK_DEVICE_EVERY = timedelta(minutes=5)
VERIFY_EVERY = timedelta(minutes=5)
RETRY_AFTER = timedelta(seconds=10)
RECHECK_AFTER = timedelta(minutes=1)
# A router reads the list once a minute.
DEVICE_HAS = timedelta(minutes=3)

# The database as a whole. DataError and IntegrityError are about one row.
DATABASE_AWAY = (OperationalError, InterfaceError, InternalError, ProgrammingError)


class SoarExecutor:
    def __init__(
        self,
        sessions: Callable[[], Any],
        open_driver: Callable[[SoarDevice], Driver],
        *,
        public_key: str | None = None,
        now: Callable[[], datetime] = utc_now,
        on_progress: Callable[[], object] = lambda: None,
    ) -> None:
        self._sessions = sessions
        self._open_driver = open_driver
        self._public_key = public_key
        self._now = now
        # Called before and after every conversation with a device: a watchdog can wait for it.
        self._on_progress = on_progress
        self._alive_at: datetime | None = None
        self._failed = False
        self._database_away = False
        # Devices without a session in this round, as they were configured, with the reason.
        self._unavailable: dict[tuple[int, datetime], DeviceUnavailable] = {}
        # What was in force when the database last answered.
        self._in_force: list[tuple[SoarAction, SoarDevice]] = []
        # Those of them that ended on the device. This may not be written yet.
        self._ended: set[int] = set()

    def tick(self) -> bool:
        """One round of work. False when something failed: wait longer before the next one."""
        self._failed = self._database_away = False
        self._unavailable.clear()
        self._on_progress()
        for step in (
            self.report_alive,
            self.follow_open,
            self.check_devices,
            self.answer_lookups,
            self.try_requests,
            self.start_approved,
        ):
            try:
                step()
            except DATABASE_AWAY as exc:
                # The other steps need the database too. One line: a full disk must not get a full log.
                log.error("the database does not answer: %s", str(exc.orig).partition("\n")[0])
                self._database_away = True
                self._end_without_database()
                return False
            except Exception:  # one kind of work must not stop the others
                log.exception("%s failed", step.__name__)
                self._failed = True
        return not self._failed

    def _each(self, work: Callable[[Any], None], items: Iterable[Any]) -> None:
        """No item holds back an end that is due, also one that comes due while the others go on."""
        for item in items:
            for open_action in self._in_force:
                if self._is_over(open_action[0]):
                    self._try(self._follow, open_action)
            self._try(work, item)

    def _try(self, work: Callable[[Any], None], item: Any) -> None:
        """One item that fails must not stop the others."""
        try:
            work(item)
        except DATABASE_AWAY:
            raise
        except Exception:
            log.exception("%s failed", work.__name__)
            self._failed = True

    def report_alive(self) -> None:
        now = self._now()
        if self._alive_at is not None and now - self._alive_at < ALIVE_EVERY:
            return
        with self._sessions() as db:
            row = db.query(WorkerHeartbeat).filter(WorkerHeartbeat.component == EXECUTOR).first()
            if row is None:
                row = WorkerHeartbeat(component=EXECUTOR)
                db.add(row)
            row.status = "OK"
            row.last_seen_at = row.last_success_at = row.updated_at = now
            row.details = json.dumps({"public_key": self._public_key})
            db.commit()
        self._alive_at = now

    @contextmanager
    def _talk(self, device: SoarDevice) -> Iterator[Driver]:
        """A connection to the device. Whatever goes wrong comes out as a DeviceError."""
        configured = (device.id, device.updated_at)
        if configured in self._unavailable:
            # Waiting for it once in a round is enough: the other devices wait too.
            raise self._unavailable[configured]
        self._on_progress()
        try:
            with self._open_driver(device) as driver:
                yield driver
        except DeviceUnavailable as exc:
            self._unavailable[configured] = exc
            raise
        except DeviceError:
            raise
        except Exception as exc:
            log.exception("unexpected answer of device %s", device.id)
            raise DeviceError(f"Unexpected answer of the device ({type(exc).__name__}).") from exc
        finally:
            self._on_progress()
            if not self._database_away:
                try:
                    self.report_alive()
                except DATABASE_AWAY:
                    pass  # The next step finds out. What was done on the device still counts.

    # --- devices -----------------------------------------------------------

    def check_devices(self) -> None:
        now = self._now()
        with self._sessions() as db:
            devices = [
                row
                for row in db.query(SoarDevice).filter(SoarDevice.enabled.is_(True)).order_by(SoarDevice.id).all()
                if row.check_requested_at is not None
                or row.last_checked_at is None
                or now - aware(row.last_checked_at) >= CHECK_DEVICE_EVERY
            ]
        self._each(self._check_device, devices)

    def _check_device(self, device: SoarDevice) -> None:
        now = self._now()
        changes: dict[str, Any] = {"check_requested_at": None, "last_checked_at": now}
        try:
            with self._talk(device) as driver:
                if device.identity is None:
                    changes |= {
                        "status": CONFIRM,
                        "status_detail": "An administrator has to confirm the key of this device before the SOC logs in.",
                        "identity_seen": driver.identity(),
                    }
                else:
                    facts = json.dumps(plain(driver.facts()))
                    changes |= {"status": OK, "status_detail": None, "facts_json": facts, "last_ok_at": now}
        except IdentityChanged as exc:
            changes |= {"status": CHANGED, "status_detail": str(exc), "identity_seen": exc.seen}
        except DeviceError as exc:
            changes |= {"status": ERROR, "status_detail": str(exc)}

        with self._sessions() as db:
            # Only if an administrator did not change the device meanwhile.
            written = (
                db.query(SoarDevice)
                .filter(SoarDevice.id == device.id, SoarDevice.updated_at == device.updated_at)
                .update(changes, synchronize_session=False)
            )
            if written and changes["status"] == CHANGED != device.status:
                record_audit(
                    db, event_type="SOAR_DEVICE_IDENTITY_CHANGED", target_type="SOAR_DEVICE", target_id=device.id,
                    current_user=EXECUTOR_ACTOR, outcome="DENIED",
                    details={"name": device.name, "confirmed": device.identity, "seen": changes["identity_seen"]},
                )
            db.commit()

    # --- questions ---------------------------------------------------------

    def _enabled_devices(self, db) -> list[SoarDevice]:
        """Those that know IP addresses first."""
        rows = db.query(SoarDevice).filter(SoarDevice.enabled.is_(True)).all()
        return sorted(rows, key=lambda row: (DRIVERS[row.skill].needs_mac, row.id))

    def answer_lookups(self) -> None:
        with self._sessions() as db:
            lookups = db.query(SoarLookup).filter(SoarLookup.status == "PENDING").order_by(SoarLookup.id).all()
            devices = [row for row in self._enabled_devices(db) if row.status == OK] if lookups else []

        def answer(lookup: SoarLookup) -> None:
            result = json.dumps(plain(self._find(lookup.address, devices)))
            with self._sessions() as db:
                db.query(SoarLookup).filter(SoarLookup.id == lookup.id).update(
                    {"status": "DONE", "result_json": result, "finished_at": self._now()},
                    synchronize_session=False,
                )
                db.commit()

        self._each(answer, lookups)

    def _find(self, address: str, devices: list[SoarDevice]) -> dict[str, Any]:
        """Routers know which MAC address has an IP address; switches know the port of a MAC address."""
        mac = name = None
        places, errors = [], []
        for device in devices:
            try:
                with self._talk(device) as driver:
                    host = driver.find_host(address, mac)
            except DeviceError as exc:
                errors.append({"device": device.name, "error": str(exc)})
                continue
            if host:
                mac = mac or host["mac"]
                name = name or host["name"]
                places.append({"device": device.name, "port": host["port"]})
        return {"mac": mac, "name": name, "places": places, "errors": errors, "devices_asked": len(devices)}

    # --- requests ----------------------------------------------------------

    def try_requests(self) -> None:
        with self._sessions() as db:
            waiting = [
                row.id
                for row in db.query(SoarAction.id)
                .filter(SoarAction.state == REQUESTED, SoarAction.dry_run_at.is_(None))
                .order_by(SoarAction.id)
            ]
        self._each(self._try_request, waiting)

    def _try_request(self, action_id: int) -> None:
        plan = self._plan(action_id)
        found = {
            "ok": plan.ok, "steps": plan.steps, "problems": plan.problems, "warnings": plan.warnings,
            "place": plan.place,
        }
        with self._sessions() as db:
            db.query(SoarAction).filter(SoarAction.id == action_id, SoarAction.state == REQUESTED).update(
                {"dry_run_json": json.dumps(plain(found)), "dry_run_ok": plan.ok, "dry_run_at": self._now()},
                synchronize_session=False,
            )
            db.commit()

    def _plan(self, action_id: int) -> Plan:
        """Ask the device what the action would do now, and apply the rules again."""
        with self._sessions() as db:
            action = db.get(SoarAction, action_id)
            device = db.get(SoarDevice, action.device_id)
            try:
                skill, _, target = check_action(
                    db, device=device, action=action.action, target=action.target, minutes=action.minutes
                )
            except PolicyError as exc:
                return Plan(problems=[str(exc)])
            incident = db.get(Incident, action.incident_id) if action.incident_id else None
            doubts = address_doubts(incident, target) if incident else []
            host = known_host(db, target)
            routers = [
                row for row in self._enabled_devices(db) if row.id != device.id and not DRIVERS[row.skill].needs_mac
            ]

        mac = None
        if DRIVERS[device.skill].needs_mac:
            if away := [row.name for row in routers if row.status != OK]:
                return Plan(problems=[
                    "The SOC has to ask every router which addresses this machine has. "
                    f"Not connected: {listed(away)}. Connect it, or switch it off in SOAR > Devices."
                ])
            mac = self._find(target, routers)["mac"]
        try:
            with self._talk(device) as driver:
                plan = driver.plan(action.action, target, action.minutes, mac)
                addresses = driver.addresses_of(plan.mac) if plan.ok and plan.mac else []
        except DeviceError as exc:
            return Plan(problems=[str(exc)])
        if plan.ok and plan.mac:
            self._check_machine(plan, target, addresses, routers)

        if skill.downloads_list:
            read_at = aware(device.list_read_at)
            if read_at is None:
                plan.problems.append(
                    f"{device.name} has never downloaded the block list: run its setup script, then try again."
                )
            elif self._now() - read_at > DEVICE_HAS:
                plan.problems.append(
                    f"{device.name} stopped downloading the block list at {read_at:%Y-%m-%d %H:%M} UTC: "
                    "check its log and run its setup script again."
                )
        if host is not None:
            name = host.label or host.hostname
            plan.warnings.append(
                f"This is a host of your inventory{f' ({name})' if name else ''}, criticality {host.criticality.lower()}."
            )
        plan.warnings = [*doubts, *plan.warnings]
        return plan

    def _check_machine(self, plan: Plan, target: str, addresses: Iterable[str], routers: list[SoarDevice]) -> None:
        """The action stops a whole machine. It can have more addresses than the one in the request.

        This also stops a host that answers for another one: whoever asks to
        isolate it would turn off the other.
        """
        known = set(addresses)
        for router in routers:
            try:
                with self._talk(router) as driver:
                    known.update(driver.addresses_of(plan.mac))
            except DeviceError as exc:
                plan.problems.append(f"{router.name} did not tell which addresses this machine has: {exc}")
        with self._sessions() as db:
            protected = protected_networks(db)
            inventory = db.query(ExposureAsset.ip, ExposureAsset.mac).filter(ExposureAsset.mac.isnot(None)).all()
        # What the inventory says can be old: good enough to refuse, not to warn.
        remembered = {ip for ip, mac in [*inventory, *neighbours()] if normalize_mac(mac) == plan.mac}
        for address in sorted(known | remembered):
            if item := protection(address, protected):
                plan.problems.append(
                    f"{target} is the same machine as {address}, which is protected: {item.reason}."
                )
        if others := sorted(known - {target}):
            plan.warnings.append(f"The same machine is also {listed(others)}: it loses the whole network.")

    # --- approved actions --------------------------------------------------

    def _move(self, action: SoarAction, to_state: str, *, text: str | None = None, **changes: Any) -> bool:
        """Change the state, unless someone else did it first. `text` goes to the incident."""
        now = self._now()
        # The problem belongs to the state before.
        changes = {"problem": None, "updated_at": now, **changes}
        with self._sessions() as db:
            moved = (
                db.query(SoarAction)
                .filter(SoarAction.id == action.id, SoarAction.state == action.state)
                .update({"state": to_state, **changes}, synchronize_session=False)
            )
            if moved:
                record_audit(
                    db, event_type=f"SOAR_ACTION_{to_state}", target_type="SOAR_ACTION", target_id=action.id,
                    current_user=EXECUTOR_ACTOR, outcome="FAILURE" if to_state == FAILED else "SUCCESS",
                    details={
                        "device": action.device_name, "action": action.action, "target": action.target,
                        "outcome": changes.get("outcome", action.outcome),
                    },
                )
                if text:
                    record_in_incident(
                        db, incident_id=action.incident_id, state=to_state, text=f"{text} {describe(action)}.",
                        username=EXECUTOR_ACTOR["username"],
                    )
            db.commit()
        if moved:
            log.info("action %s on %s: %s -> %s", action.id, action.device_name, action.state, to_state)
            self._remember(action, state=to_state, **changes)
        return bool(moved)

    @staticmethod
    def _remember(action: SoarAction, **changes: Any) -> None:
        for key, value in changes.items():
            setattr(action, key, value)

    def _note(self, action: SoarAction, *, after: timedelta, **changes: Any) -> None:
        """Write what was read, without changing the state."""
        changes["next_check_at"] = self._now() + after
        with self._sessions() as db:
            db.query(SoarAction).filter(SoarAction.id == action.id, SoarAction.state == action.state).update(
                changes, synchronize_session=False
            )
            db.commit()
        self._remember(action, **changes)

    def _close(self, action: SoarAction, to_state: str, outcome: str | None) -> None:
        text = {CANCELLED: "Not started.", FAILED: "Failed."}.get(to_state, "Ended.")
        self._move(action, to_state, text=f"{text} {outcome or ''}".strip(), outcome=outcome, closed_at=self._now())

    def start_approved(self) -> None:
        with self._sessions() as db:
            approved = db.query(SoarAction).filter(SoarAction.state == APPROVED).order_by(SoarAction.id).all()
        self._each(self._start_if_unchanged, approved)

    def _start_if_unchanged(self, action: SoarAction) -> None:
        if self._now() > aware(action.approval_expires_at):
            self._close(action, CANCELLED, "The approval expired before the SOC could act.")
            return
        plan = self._plan(action.id)
        place = self._place(action)
        if not plan.ok:
            self._close(action, FAILED, f"Nothing was changed. {' '.join(plan.problems)}")
        elif plan.place != place:
            self._close(
                action, FAILED,
                f"Nothing was changed. {action.target} moved from {place} to {plan.place} after the dry run: ask again.",
            )
        else:
            self._start(action)

    def _start(self, action: SoarAction) -> None:
        with self._sessions() as db:
            device = db.get(SoarDevice, action.device_id)
            try:
                _, spec, _ = check_action(
                    db, device=device, action=action.action, target=action.target, minutes=action.minutes
                )
                check_room(db, device=device, spec=spec, besides=action.id)
            except PolicyError as exc:
                db.close()
                self._close(action, FAILED, f"Nothing was changed. {exc}")
                return
        now = self._now()
        # Written before the change: after a crash the SOC knows what to undo.
        if not self._move(
            action, APPLYING, applied_at=now, expires_at=now + timedelta(minutes=action.minutes), next_check_at=now
        ):
            return
        self._in_force.append((action, device))
        try:
            with self._talk(device) as driver:
                driver.apply(action.action, action.target, action.minutes, self._place(action))
        except DeviceError as exc:
            # Part of it may have arrived: take it away.
            if not self._move(
                action, ENDING, outcome=f"The device did not accept it: {exc}", next_check_at=self._now()
            ):
                return
        self._follow((action, device))

    @staticmethod
    def _place(action: SoarAction) -> str | None:
        return json.loads(action.dry_run_json)["place"] if action.dry_run_json else None

    def _is_over(self, action: SoarAction) -> bool:
        return action.state == ENDING or aware(action.expires_at) <= self._now()

    def _is_due(self, action: SoarAction) -> bool:
        return action.state in ON_DEVICE and (
            aware(action.next_check_at) <= self._now() or (action.state == ACTIVE and self._is_over(action))
        )

    def follow_open(self) -> None:
        with self._sessions() as db:
            self._in_force = [
                (action, db.get(SoarDevice, action.device_id))
                for action in db.query(SoarAction)
                .filter(SoarAction.state.in_(ON_DEVICE))
                .order_by(SoarAction.expires_at, SoarAction.id)
            ]
        self._ended &= {action.id for action, _ in self._in_force}
        self._each(self._follow, self._in_force)

    def _end_without_database(self) -> None:
        """A port must not stay off because the SOC cannot write that it is on again."""
        for item in self._in_force:
            if self._is_over(item[0]) and item[0].id not in self._ended:
                self._try(self._end_alone, item)

    def _end_alone(self, item: tuple[SoarAction, SoarDevice]) -> None:
        action, device = item
        if get_skill(device.skill).downloads_list:
            return  # The router ends its blocks by itself.
        place = self._place(action)
        try:
            with self._talk(device) as driver:
                driver.undo(action.action, action.target, place)
                if not driver.is_gone(action.action, action.target, place):
                    raise DeviceError("the device still has it")
        except DeviceError as exc:
            log.error("action %s on %s is over, but not ended: %s", action.id, action.device_name, exc)
        else:
            log.info("action %s on %s ended without the database", action.id, action.device_name)
            self._ended.add(action.id)

    def _follow(self, item: tuple[SoarAction, SoarDevice]) -> None:
        action, device = item
        if not self._is_due(action):
            return
        try:
            self._compare(action, device)
        except DATABASE_AWAY:
            raise
        except Exception as exc:
            self._note(
                action, after=RECHECK_AFTER,
                problem=f"The executor could not follow this action ({type(exc).__name__}): look at its log.",
            )
            raise

    def _compare(self, action: SoarAction, device: SoarDevice) -> None:
        """Read the action back from the device, and do what the difference asks for."""
        if action.state == ACTIVE and self._is_over(action):
            if not self._move(action, ENDING, outcome="The time is over.", next_check_at=self._now()):
                return
        in_force, error = False, None
        place = self._place(action)
        try:
            # Once ended it stays so: what comes later on the same port is not the work of this action.
            if action.id not in self._ended:
                with self._talk(device) as driver:
                    if action.state == ENDING:
                        driver.undo(action.action, action.target, place)
                        if driver.is_gone(action.action, action.target, place):
                            self._ended.add(action.id)
                    else:
                        in_force = driver.is_active(action.action, action.target, place)
        except DeviceError as exc:
            error = str(exc)
        now = self._now()

        if action.state == APPLYING:
            if in_force:
                self._move(
                    action, ACTIVE, text=f"In force until {aware(action.expires_at):%Y-%m-%d %H:%M} UTC.",
                    verified_at=now, next_check_at=now + VERIFY_EVERY,
                )
            elif now - aware(action.applied_at) > DEVICE_HAS:
                outcome = f"Withdrawn: the device did not confirm it within 3 minutes ({error or 'it does not show it'})."
                if now - aware(action.next_check_at) > DEVICE_HAS:
                    outcome = "Withdrawn: the SOC did not look at the device in time, so it does not know if it was in force."
                self._move(action, ENDING, next_check_at=when_to_check_the_end(action, now), outcome=outcome)
            else:
                self._note(action, after=RETRY_AFTER)
        elif action.state == ACTIVE:
            if in_force:
                self._note(action, after=VERIFY_EVERY, verified_at=now, problem=None)
            else:
                problem = f"Not verified: {error}" if error else (
                    "The device no longer has it: it restarted, or someone removed it by hand."
                )
                self._note(action, after=RECHECK_AFTER, problem=problem)
        elif action.id in self._ended:
            done = action.verified_at is not None or action.removed_by_username is not None
            self._close(action, ENDED if done else FAILED, action.outcome)
        else:
            late = now - aware(action.updated_at) > DEVICE_HAS
            problem = f"The device has not confirmed the end: {error or 'it still has it'}" if late else None
            self._note(action, after=RECHECK_AFTER if late else RETRY_AFTER, problem=problem)
