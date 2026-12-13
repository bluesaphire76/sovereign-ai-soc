"""Exposure management worker.

- runs queued scans one at a time (nmap needs CAP_NET_RAW, given to this
  service only by its systemd unit);
- queues the scheduled scans when they are due;
- refreshes the public feeds once a day or on request (separate thread);
- every few minutes: passive inventory from Suricata, Wazuh vulnerability
  import and risk recomputation.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select  # noqa: E402

from database import SessionLocal, engine  # noqa: E402
from exposure_engine import (  # noqa: E402
    as_utc,
    dumps,
    loads,
    open_services,
    recompute_risk,
    record_check_findings,
    record_discovery,
    record_passive_inventory,
    refresh_asset_findings,
    rematch_open_services,
    record_services,
    record_wazuh_vulnerabilities,
)
from exposure_feeds import feed_states, mark_feed, sync_epss, sync_kev, sync_nvd  # noqa: E402
from exposure_models import ExposureAsset, ExposureScan, ExposureSchedule  # noqa: E402
from exposure_scanner import (  # noqa: E402
    PROFILE_SCRIPTS,
    address_in,
    discovery_command,
    parse_nmap_xml,
    scanned_ports,
    service_command,
)
from exposure_self_scan import scanner_address  # noqa: E402
from exposure_schedule import next_run  # noqa: E402
import exposure_wazuh  # noqa: E402

log = logging.getLogger("exposure.worker")

POLL_SECONDS = int(os.getenv("EXPOSURE_POLL_SECONDS", "15"))
REFRESH_SECONDS = int(os.getenv("EXPOSURE_REFRESH_SECONDS", "600"))
FEED_MAX_AGE = timedelta(hours=int(os.getenv("EXPOSURE_FEED_MAX_AGE_HOURS", "24")))
SCAN_TIMEOUT_SECONDS = int(os.getenv("EXPOSURE_SCAN_TIMEOUT_SECONDS", "7200"))
FEEDS = ("kev", "epss", "nvd")
SYNC = {"kev": sync_kev, "epss": sync_epss, "nvd": sync_nvd}
# Feed thread and main loop both rewrite findings: one writer at a time.
DB_LOCK = threading.Lock()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ScanCancelled(Exception):
    pass


def run_nmap(command: list[str], scan_id: int) -> str:
    """Run nmap, polling for a cancel request; return its XML output."""

    with subprocess.Popen(  # noqa: S603 - fixed binary, validated arguments, no shell
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as process:
        started = time.monotonic()
        while True:
            try:
                stdout, stderr = process.communicate(timeout=5)
                break
            except subprocess.TimeoutExpired:
                with SessionLocal() as session:
                    status = session.get(ExposureScan, scan_id).status
                if status == "CANCEL_REQUESTED" or time.monotonic() - started > SCAN_TIMEOUT_SECONDS:
                    process.kill()
                    process.communicate()
                    raise ScanCancelled("cancelled" if status == "CANCEL_REQUESTED" else "timeout")
    if process.returncode != 0:
        raise RuntimeError(f"nmap exited with {process.returncode}: {(stderr or '').strip()[:300]}")
    return stdout


def execute_scan(scan_id: int) -> None:
    with SessionLocal() as session:
        scan = session.get(ExposureScan, scan_id)
        targets = loads(scan.targets, [])
        exclusions = loads(scan.exclusions, [])
        profile = scan.profile
        # The address the probes leave from: the alert worker uses it to
        # recognize alerts caused by this scan (exposure_self_scan).
        summary: dict = {"scanner_ip": scanner_address(targets)}
        scan.status = "RUNNING"
        scan.started_at = utc_now()
        scan.summary = dumps(summary)
        session.commit()

    try:
        hosts = parse_nmap_xml(run_nmap(discovery_command(targets), scan_id))
        with DB_LOCK, SessionLocal() as session:
            assets = record_discovery(session, hosts, scan_id=scan_id)
            excluded_assets = {a.ip for a in assets if a.excluded}
            session.commit()
        summary["discovered"] = [h.ip for h in hosts]

        services_found = 0
        new_findings = 0
        if profile != "discovery":
            probe = [
                h.ip for h in hosts
                if h.ip not in excluded_assets and not (exclusions and address_in(exclusions, h.ip))
            ]
            summary["service_scanned"] = probe
            summary["skipped_excluded"] = sorted(set(summary["discovered"]) - set(probe))
            if probe:
                known_ports: set[int] = set()
                if profile == "config_audit":
                    with SessionLocal() as session:
                        probe_ids = [a.id for a in session.execute(
                            select(ExposureAsset).where(ExposureAsset.ip.in_(probe))
                        ).scalars()]
                        known_ports = {s.port for s in open_services(session, probe_ids) if s.protocol == "tcp"}
                document = run_nmap(service_command(probe, profile, known_ports), scan_id)
                detailed = parse_nmap_xml(document)
                scope = scanned_ports(document)
                summary["ports_probed"] = {protocol: len(ports) for protocol, ports in scope.items()}
                with DB_LOCK, SessionLocal() as session:
                    services_found, _ = record_services(
                        session, detailed, scan_id=scan_id, scope=scope, scripts_run=PROFILE_SCRIPTS.get(profile, ()),
                    )
                    asset_ids = [a.id for a in session.execute(
                        select(ExposureAsset).where(ExposureAsset.ip.in_([h.ip for h in detailed]))
                    ).scalars()]
                    new_findings = refresh_asset_findings(session, asset_ids)
                    recompute_risk(session)
                    session.commit()
        with SessionLocal() as session:
            scan = session.get(ExposureScan, scan_id)
            scan.status = "DONE"
            scan.hosts_up = len(hosts)
            scan.services_found = services_found
            scan.findings_new = new_findings
            scan.summary = dumps(summary)
            scan.finished_at = utc_now()
            session.commit()
        log.info("scan %s done: %s hosts, %s services, %s new findings", scan_id, len(hosts), services_found, new_findings)
    except ScanCancelled as exc:
        _finish(scan_id, "CANCELLED", str(exc), summary)
    except Exception as exc:  # noqa: BLE001 - the scan row records the failure
        log.exception("scan %s failed", scan_id)
        _finish(scan_id, "FAILED", f"{type(exc).__name__}: {str(exc)[:300]}", summary)


def _finish(scan_id: int, status: str, error: str, summary: dict) -> None:
    with SessionLocal() as session:
        scan = session.get(ExposureScan, scan_id)
        scan.status = status
        scan.error = error
        scan.summary = dumps(summary)
        scan.finished_at = utc_now()
        session.commit()


def next_queued_scan() -> int | None:
    with SessionLocal() as session:
        scan = session.execute(
            select(ExposureScan).where(ExposureScan.status == "QUEUED").order_by(ExposureScan.id).limit(1)
        ).scalar_one_or_none()
        return scan.id if scan else None


def queue_due_schedules() -> int:
    now = utc_now()
    queued = 0
    with SessionLocal() as session:
        for schedule in session.execute(
            select(ExposureSchedule).where(ExposureSchedule.enabled.is_(True))
        ).scalars():
            due = as_utc(schedule.next_run_at)
            if due is None:
                schedule.next_run_at = next_run(schedule.frequency, schedule.time_of_day, schedule.weekday, now)
                continue
            if due > now:
                continue
            session.add(ExposureScan(
                trigger="schedule", schedule_id=schedule.id, profile=schedule.profile,
                targets=schedule.targets, exclusions=schedule.exclusions, status="QUEUED",
                requested_by=f"schedule:{schedule.name}", summary="{}",
            ))
            schedule.last_run_at = now
            schedule.next_run_at = next_run(schedule.frequency, schedule.time_of_day, schedule.weekday, now)
            queued += 1
        session.commit()
    return queued


def recover_interrupted_scans() -> None:
    """A scan RUNNING at start-up was interrupted by a restart."""

    with SessionLocal() as session:
        for scan in session.execute(
            select(ExposureScan).where(ExposureScan.status.in_(["RUNNING", "CANCEL_REQUESTED"]))
        ).scalars():
            scan.status = "FAILED"
            scan.error = "Interrupted by a worker restart."
            scan.finished_at = utc_now()
        session.commit()


class FeedSync(threading.Thread):
    """Refresh the feeds that are stale or requested, one at a time."""

    def __init__(self) -> None:
        super().__init__(daemon=True, name="exposure-feeds")
        self.busy = threading.Event()

    def due_feeds(self) -> list[str]:
        states = {row["feed"]: row for row in feed_states(engine)}
        due = []
        for feed in FEEDS:
            state = states.get(feed) or {}
            last = as_utc(state.get("last_success_at"))
            if state.get("sync_requested_at") or last is None or utc_now() - last > FEED_MAX_AGE:
                due.append(feed)
        return due

    def run(self) -> None:
        while True:
            try:
                for feed in self.due_feeds():
                    self.busy.set()
                    try:
                        count = SYNC[feed](engine)
                        log.info("feed %s synced: %s records", feed, count)
                    except Exception as exc:  # noqa: BLE001 - recorded on the feed row
                        log.exception("feed %s failed", feed)
                        mark_feed(engine, feed, error=f"{type(exc).__name__}: {str(exc)[:300]}", sync_requested_at=None)
                    finally:
                        self.busy.clear()
                    with DB_LOCK, SessionLocal() as session:
                        if feed == "nvd":
                            log.info("rematch after nvd: %s new findings", rematch_open_services(session))
                        recompute_risk(session)
                        session.commit()
            except Exception:  # noqa: BLE001 - keep the thread alive
                log.exception("feed loop failed")
            time.sleep(300)


def refresh_inventory(state: dict) -> None:
    with DB_LOCK:
        _refresh_inventory(state)


def _refresh_inventory(state: dict) -> None:
    since = state.get("passive_since")
    with SessionLocal() as session:
        passive = record_passive_inventory(session, since)
        session.commit()
    state["passive_since"] = utc_now() - timedelta(minutes=5)
    wazuh = {}
    try:
        documents = exposure_wazuh.fetch_vulnerabilities()
        agents = exposure_wazuh.fetch_agents()
        os_names = exposure_wazuh.agent_os(documents)
        for agent in agents:
            agent["os"] = os_names.get(agent["id"])
        with SessionLocal() as session:
            wazuh = record_wazuh_vulnerabilities(session, agents, documents)
            session.commit()
    except Exception as exc:  # noqa: BLE001 - Wazuh can be unavailable
        log.warning("wazuh vulnerability import skipped: %s", exc)
    with SessionLocal() as session:
        # Checks follow the inventory: new rules apply to the services already known.
        checks = record_check_findings(session)
        risk = recompute_risk(session)
        session.commit()
    log.info("inventory refresh: passive=%s wazuh=%s checks_new=%s risk=%s",
             passive, json.dumps(wazuh), checks, json.dumps(risk))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="one refresh and the queued scans, then exit")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    recover_interrupted_scans()
    state: dict = {}
    if args.once:
        refresh_inventory(state)
        while (scan_id := next_queued_scan()) is not None:
            execute_scan(scan_id)
        return

    FeedSync().start()
    last_refresh = 0.0
    while True:
        try:
            queue_due_schedules()
            scan_id = next_queued_scan()
            if scan_id is not None:
                execute_scan(scan_id)
            if time.monotonic() - last_refresh > REFRESH_SECONDS:
                refresh_inventory(state)
                last_refresh = time.monotonic()
        except Exception:  # noqa: BLE001 - the worker must keep running
            log.exception("exposure loop failed")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
