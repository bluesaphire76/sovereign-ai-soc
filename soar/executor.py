"""Does on the devices what administrators approved, and reads the result back.

Only this process holds the credentials of the devices. It works in short
steps: read from the database what to do, talk to the device with no
transaction open, then write the result only if nobody changed the action
meanwhile. All it knows is in the database, so a restart continues the work.
"""

from __future__ import annotations

import json
import logging
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any, Callable, Iterator

from sqlalchemy.exc import InterfaceError, OperationalError

from models import SoarAction, SoarDevice, SoarLookup, WorkerHeartbeat, utc_now
from soar.actions import (
    ACTIVE,
    APPLYING,
    APPROVED,
    CANCELLED,
    ENDED,
    ENDING,
    FAILED,
    REQUESTED,
    check_action,
    check_room,
    describe,
    known_host,
)
from soar.audit import EXECUTOR_ACTOR, record_audit, record_in_incident
from soar.common import aware
from soar.devices import CHANGED, CONFIRM, ERROR, EXECUTOR, OK
from soar.drivers import DRIVERS, DeviceError, Driver, IdentityChanged, Plan
from soar.policy import PolicyError
from soar.skills import get_skill


log = logging.getLogger("soar.executor")

ALIVE_EVERY = timedelta(seconds=15)
CHECK_DEVICE_EVERY = timedelta(minutes=5)
VERIFY_EVERY = timedelta(minutes=5)
RETRY_AFTER = timedelta(seconds=10)
RECHECK_AFTER = timedelta(minutes=1)
# A router reads the list once a minute.
DEVICE_HAS = timedelta(minutes=3)


class SoarExecutor:
    def __init__(
        self,
        sessions: Callable[[], Any],
        open_driver: Callable[[SoarDevice], Driver],
        *,
        public_key: str | None = None,
        now: Callable[[], datetime] = utc_now,
    ) -> None:
        self._sessions = sessions
        self._open_driver = open_driver
        self._public_key = public_key
        self._now = now
        self._alive_at: datetime | None = None

    def tick(self) -> bool:
        """One round of work. False when something failed: wait longer before the next one."""
        done = True
        for step in (
            self.report_alive,
            self.check_devices,
            self.answer_lookups,
            self.try_requests,
            self.start_approved,
            self.follow_open,
        ):
            try:
                step()
            except (OperationalError, InterfaceError) as exc:
                # The other steps need the database too. One line: a full disk must not get a full log.
                log.error("the database does not answer: %s", str(exc.orig).partition("\n")[0])
                return False
            except Exception:  # one kind of work must not stop the others
                log.exception("%s failed", step.__name__)
                done = False
        return done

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
        try:
            with self._open_driver(device) as driver:
                yield driver
        except DeviceError:
            raise
        except Exception as exc:
            log.exception("unexpected answer of device %s", device.id)
            raise DeviceError(f"Unexpected answer of the device ({type(exc).__name__}).") from exc
        finally:
            self.report_alive()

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
        for device in devices:
            self._check_device(device)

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
                    facts = driver.facts()
                    changes |= {"status": OK, "status_detail": None, "facts_json": json.dumps(facts), "last_ok_at": now}
        except IdentityChanged as exc:
            changes |= {"status": CHANGED, "status_detail": str(exc), "identity_seen": exc.seen}
        except DeviceError as exc:
            changes |= {"status": ERROR, "status_detail": str(exc)}

        with self._sessions() as db:
            # Only if an administrator did not change the device meanwhile.
            same = SoarDevice.identity.is_(None) if device.identity is None else SoarDevice.identity == device.identity
            written = (
                db.query(SoarDevice)
                .filter(SoarDevice.id == device.id, SoarDevice.address == device.address, same)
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

    def _ready_devices(self, db) -> list[SoarDevice]:
        """Devices that answer, those that know IP addresses first."""
        rows = db.query(SoarDevice).filter(SoarDevice.enabled.is_(True), SoarDevice.status == OK).all()
        return sorted(rows, key=lambda row: (DRIVERS[row.skill].needs_mac, row.id))

    def answer_lookups(self) -> None:
        with self._sessions() as db:
            lookups = db.query(SoarLookup).filter(SoarLookup.status == "PENDING").order_by(SoarLookup.id).all()
            devices = self._ready_devices(db) if lookups else []
        for lookup in lookups:
            result = self._find(lookup.address, devices)
            with self._sessions() as db:
                db.query(SoarLookup).filter(SoarLookup.id == lookup.id).update(
                    {"status": "DONE", "result_json": json.dumps(result), "finished_at": self._now()},
                    synchronize_session=False,
                )
                db.commit()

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
        for action_id in waiting:
            plan = self._plan(action_id)
            found = {
                "ok": plan.ok, "steps": plan.steps, "problems": plan.problems, "warnings": plan.warnings,
                "place": plan.place,
            }
            with self._sessions() as db:
                db.query(SoarAction).filter(SoarAction.id == action_id, SoarAction.state == REQUESTED).update(
                    {"dry_run_json": json.dumps(found), "dry_run_ok": plan.ok, "dry_run_at": self._now()},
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
            host = known_host(db, target)
            others = [row for row in self._ready_devices(db) if row.id != device.id]

        mac = None
        if DRIVERS[device.skill].needs_mac:
            mac = self._find(target, [row for row in others if not DRIVERS[row.skill].needs_mac])["mac"]
        try:
            with self._talk(device) as driver:
                plan = driver.plan(action.action, target, action.minutes, mac)
        except DeviceError as exc:
            return Plan(problems=[str(exc)])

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
        return plan

    # --- approved actions --------------------------------------------------

    def _move(self, action: SoarAction, to_state: str, *, text: str | None = None, **changes: Any) -> bool:
        """Change the state, unless someone else did it first. `text` goes to the incident."""
        now = self._now()
        with self._sessions() as db:
            moved = (
                db.query(SoarAction)
                .filter(SoarAction.id == action.id, SoarAction.state == action.state)
                .update({"state": to_state, "updated_at": now, **changes}, synchronize_session=False)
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
        return bool(moved)

    def _note(self, action: SoarAction, *, after: timedelta, **changes: Any) -> None:
        """Write what was read, without changing the state."""
        with self._sessions() as db:
            db.query(SoarAction).filter(SoarAction.id == action.id, SoarAction.state == action.state).update(
                {"next_check_at": self._now() + after, **changes}, synchronize_session=False
            )
            db.commit()

    def _close(self, action: SoarAction, to_state: str, outcome: str | None) -> None:
        text = {CANCELLED: "Not started.", FAILED: "Failed."}.get(to_state, "Ended.")
        self._move(action, to_state, text=f"{text} {outcome or ''}".strip(), outcome=outcome, problem=None, closed_at=self._now())

    def start_approved(self) -> None:
        with self._sessions() as db:
            approved = db.query(SoarAction).filter(SoarAction.state == APPROVED).order_by(SoarAction.id).all()
        for action in approved:
            if self._now() > aware(action.approval_expires_at):
                self._close(action, CANCELLED, "The approval expired before the SOC could act.")
                continue
            plan = self._plan(action.id)
            place = json.loads(action.dry_run_json)["place"]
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
        action.state = APPLYING
        try:
            with self._talk(device) as driver:
                driver.apply(action.action, action.target, action.minutes, self._place(action))
        except DeviceError as exc:
            self._move(action, ENDING, outcome=f"The device did not accept it: {exc}", next_check_at=self._now())

    @staticmethod
    def _place(action: SoarAction) -> str | None:
        return json.loads(action.dry_run_json)["place"] if action.dry_run_json else None

    def follow_open(self) -> None:
        now = self._now()
        with self._sessions() as db:
            rows = [
                (action, db.get(SoarDevice, action.device_id))
                for action in db.query(SoarAction)
                .filter(SoarAction.state.in_((APPLYING, ACTIVE, ENDING)))
                .order_by(SoarAction.id)
                .all()
                if aware(action.next_check_at) <= now or (action.state == ACTIVE and aware(action.expires_at) <= now)
            ]
        for action, device in rows:
            if action.state == ACTIVE and aware(action.expires_at) <= now:
                if not self._move(action, ENDING, outcome="The time is over.", next_check_at=now):
                    continue
                action.state = ENDING
                action.outcome = "The time is over."
                action.updated_at = now
            self._follow(action, device)

    def _follow(self, action: SoarAction, device: SoarDevice) -> None:
        in_force, error = None, None
        place = self._place(action)
        try:
            with self._talk(device) as driver:
                if action.state == ENDING:
                    driver.undo(action.action, action.target, place)
                in_force = driver.is_active(action.action, action.target, place)
        except DeviceError as exc:
            error = str(exc)
        now = self._now()

        if action.state == APPLYING:
            if in_force:
                self._move(
                    action, ACTIVE, text=f"In force until {aware(action.expires_at):%Y-%m-%d %H:%M} UTC.",
                    verified_at=now, problem=None, next_check_at=now + VERIFY_EVERY,
                )
            elif now - aware(action.applied_at) > DEVICE_HAS:
                reason = error or "it does not show it"
                self._move(
                    action, ENDING, next_check_at=now,
                    outcome=f"Withdrawn: the device did not confirm it within 3 minutes ({reason}).",
                )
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
        elif in_force is False:
            done = action.verified_at is not None or action.removed_by_username is not None
            self._close(action, ENDED if done else FAILED, action.outcome)
        else:
            late = now - aware(action.updated_at) > DEVICE_HAS
            problem = f"The device has not confirmed the end: {error or 'it still has it'}" if late else None
            self._note(action, after=RETRY_AFTER, problem=problem)
