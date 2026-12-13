"""Exposure management engine: inventory, findings, risk and summaries.

Sources of truth:
- active scans (nmap): live hosts, open ports, service versions, OS guess;
- the Wazuh vulnerability detector: vulnerable packages on hosts with an agent
  (confirmed findings);
- Suricata network events: hosts seen talking on the network (passive);
- local NVD/KEV/EPSS copies: CVSS, known exploitation, exploit probability.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from exposure_checks import evaluate_service
from exposure_feeds import lookup_cve_context
from exposure_models import (
    ExposureAsset,
    ExposureCveCpe,
    ExposureFinding,
    ExposureScan,
    ExposureService,
)
from exposure_risk import CRITICALITY_VALUES, asset_risk, finding_risk, risk_band
from exposure_scanner import ScannedHost
from exposure_versions import distro_packaged, parse_cpe, usable_version, version_in_range

OPEN = "OPEN"
FIXED = "FIXED"
ACCEPTED = "ACCEPTED"
FALSE_POSITIVE = "FALSE_POSITIVE"
FINDING_STATUSES = (OPEN, FIXED, ACCEPTED, FALSE_POSITIVE)
ANALYST_STATUSES = (OPEN, ACCEPTED, FALSE_POSITIVE)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def loads(value: str | None, default: Any) -> Any:
    try:
        return json.loads(value) if value else default
    except (TypeError, ValueError):
        return default


def dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def env_list(name: str, default: str = "") -> list[str]:
    return [item.strip() for item in os.getenv(name, default).replace(" ", ",").split(",") if item.strip()]


def inventory_networks() -> list[ipaddress.IPv4Network]:
    values = env_list("EXPOSURE_INVENTORY_CIDRS") or env_list("EXPOSURE_DEFAULT_TARGETS")
    return [ipaddress.ip_network(item, strict=False) for item in values]


# --- assets and services -----------------------------------------------------

def upsert_asset(session: Session, ip: str, source: str, seen_at: datetime | None = None, **fields: Any) -> ExposureAsset:
    seen_at = seen_at or utc_now()
    asset = session.execute(select(ExposureAsset).where(ExposureAsset.ip == ip)).scalar_one_or_none()
    if asset is None:
        asset = ExposureAsset(ip=ip, first_seen=seen_at, last_seen=seen_at, sources="[]", criticality="MEDIUM")
        session.add(asset)
    sources = set(loads(asset.sources, []))
    sources.add(source)
    asset.sources = dumps(sorted(sources))
    if as_utc(asset.last_seen) is None or seen_at > as_utc(asset.last_seen):
        asset.last_seen = seen_at
    for key, value in fields.items():
        if value not in (None, ""):
            setattr(asset, key, value)
    asset.updated_at = utc_now()
    session.flush()
    return asset


def record_discovery(session: Session, hosts: Iterable[ScannedHost], *, scan_id: int) -> list[ExposureAsset]:
    del scan_id
    assets = []
    for host in hosts:
        assets.append(upsert_asset(
            session, host.ip, "scan",
            mac=host.mac, vendor=host.vendor, hostname=host.hostname,
        ))
    return assets


def _host_script_port(host: ScannedHost) -> tuple[str, int] | None:
    """Host scripts (SMB) are kept on the SMB service of the host."""

    ports = {(s.protocol, s.port) for s in host.services}
    for key in (("tcp", 445), ("tcp", 139)):
        if key in ports:
            return key
    return None


def record_services(
    session: Session,
    hosts: Iterable[ScannedHost],
    *,
    scan_id: int,
    scope: dict[str, set[int]] | None = None,
    scripts_run: Iterable[str] = (),
) -> tuple[int, list[ExposureService]]:
    """Store ports and OS of service-scanned hosts; close ports no longer seen.

    scope: the ports the scan probed per protocol (nmap <scaninfo>). Only open
    ports inside it are closed when not seen, so a UDP or partial scan never
    closes what another profile found. None closes every port not seen.
    scripts_run: the nmap scripts of the profile. Their previous results on
    the ports seen are replaced (removed when the script no longer reports).
    """

    now = utc_now()
    scripts_run = set(scripts_run)
    stored: list[ExposureService] = []
    for host in hosts:
        asset = upsert_asset(
            session, host.ip, "scan",
            mac=host.mac, vendor=host.vendor, hostname=host.hostname,
            os_name=host.os_name, os_accuracy=host.os_accuracy,
        )
        asset.last_scanned_at = now
        seen_keys = set()
        host_script_port = _host_script_port(host)
        for item in host.services:
            seen_keys.add((item.protocol, item.port))
            service = session.execute(
                select(ExposureService).where(
                    ExposureService.asset_id == asset.id,
                    ExposureService.protocol == item.protocol,
                    ExposureService.port == item.port,
                )
            ).scalar_one_or_none()
            if service is None:
                service = ExposureService(asset_id=asset.id, protocol=item.protocol, port=item.port, first_seen=now)
                session.add(service)
            service.state = item.state
            service.service_name = item.name
            service.product = item.product
            service.version = item.version
            service.extra_info = item.extra_info
            service.cpes = dumps(item.cpes)
            if scripts_run:
                results = {k: v for k, v in loads(service.script_results, {}).items() if k not in scripts_run}
                results.update({k: v for k, v in item.scripts.items() if k in scripts_run})
                if host_script_port == (item.protocol, item.port):
                    results.update({k: v for k, v in host.scripts.items() if k in scripts_run})
                service.script_results = dumps(results)
            elif service.script_results is None:
                service.script_results = "{}"
            service.is_open = True
            service.last_seen = now
            service.last_scan_id = scan_id
            stored.append(service)
        for service in session.execute(
            select(ExposureService).where(ExposureService.asset_id == asset.id, ExposureService.is_open.is_(True))
        ).scalars():
            key = (service.protocol, service.port)
            in_scope = scope is None or service.port in scope.get(service.protocol, set())
            if key not in seen_keys and in_scope:
                service.is_open = False
    session.flush()
    return len(stored), stored


def open_services(session: Session, asset_ids: Iterable[int] | None = None) -> list[ExposureService]:
    query = select(ExposureService).where(ExposureService.is_open.is_(True))
    if asset_ids is not None:
        ids = sorted(set(asset_ids))
        if not ids:
            return []
        query = query.where(ExposureService.asset_id.in_(ids))
    return list(session.execute(query).scalars())


# --- matching service versions to CVEs -----------------------------------------

def service_cpes(service: ExposureService) -> list[tuple[str, str, str]]:
    """(vendor, product, version) candidates of an application service."""

    candidates = []
    for value in loads(service.cpes, []):
        cpe = parse_cpe(value)
        if cpe is None or cpe.part != "a":
            continue
        version = usable_version(cpe.version) or usable_version(service.version)
        if version and cpe.update and cpe.update not in {"*", "-"}:
            version = f"{version}{cpe.update}"
        # A version family ("4", "3.X - 4.X") would match every CVE of the product.
        if version:
            candidates.append((cpe.vendor, cpe.product, version))
    return candidates


def service_confidence(service: ExposureService) -> str:
    """version_match_distro: Debian/Ubuntu/... packages carry backported fixes."""

    if distro_packaged(service.version, service.extra_info):
        return "version_match_distro"
    return "version_match"


def match_service_cves(session: Session, service: ExposureService, limit: int = 200) -> list[str]:
    cves: list[str] = []
    for vendor, product, version in service_cpes(service):
        rows = session.execute(
            select(ExposureCveCpe).where(ExposureCveCpe.vendor == vendor, ExposureCveCpe.product == product)
        ).scalars()
        for row in rows:
            if version_in_range(
                version,
                exact=row.version,
                exact_update=row.version_update,
                start_including=row.start_including,
                start_excluding=row.start_excluding,
                end_including=row.end_including,
                end_excluding=row.end_excluding,
            ) and row.cve_id not in cves:
                cves.append(row.cve_id)
                if len(cves) >= limit:
                    return cves
    return cves


def fingerprint(asset_id: int, source: str, cve_id: str, anchor: str) -> str:
    return hashlib.sha256(f"{asset_id}|{source}|{cve_id}|{anchor}".encode()).hexdigest()


def upsert_finding(session: Session, *, asset: ExposureAsset, source: str, cve_id: str, anchor: str, now: datetime, **fields: Any) -> tuple[ExposureFinding, bool]:
    key = fingerprint(asset.id, source, cve_id, anchor)
    finding = session.execute(select(ExposureFinding).where(ExposureFinding.fingerprint == key)).scalar_one_or_none()
    created = finding is None
    if created:
        finding = ExposureFinding(
            fingerprint=key, asset_id=asset.id, source=source, cve_id=cve_id,
            first_seen=now, status=OPEN, details="{}",
            confidence="confirmed" if source == "wazuh" else "version_match",
        )
        session.add(finding)
        # Sessions run without autoflush: make the row visible to the next lookup.
        session.flush()
    elif finding.status == FIXED:
        # Seen again after being reported fixed: reopen it.
        finding.status = OPEN
        finding.fixed_at = None
    finding.last_seen = now
    for name, value in fields.items():
        setattr(finding, name, value)
    return finding, created


def close_unseen(session: Session, *, asset_ids: list[int], source: str, seen: set[str], now: datetime) -> int:
    if not asset_ids:
        return 0
    closed = 0
    for finding in session.execute(
        select(ExposureFinding).where(
            ExposureFinding.asset_id.in_(asset_ids),
            ExposureFinding.source == source,
            ExposureFinding.status.in_([OPEN, ACCEPTED]),
        )
    ).scalars():
        if finding.fingerprint not in seen:
            finding.status = FIXED
            finding.fixed_at = now
            closed += 1
    return closed


def record_scan_findings(
    session: Session, services: list[ExposureService], asset_ids: Iterable[int] | None = None,
) -> int:
    """Findings from service versions seen on the network (version match).

    asset_ids: the assets whose open version findings are re-evaluated (and
    closed when no longer matched); by default the assets of the services.
    """

    now = utc_now()
    new = 0
    seen: set[str] = set()
    asset_ids = sorted(set(asset_ids) if asset_ids is not None else {service.asset_id for service in services})
    assets = {a.id: a for a in session.execute(select(ExposureAsset).where(ExposureAsset.id.in_(asset_ids))).scalars()} if asset_ids else {}
    for service in services:
        asset = assets.get(service.asset_id)
        if asset is None:
            continue
        # One finding per host, CVE and product version, whatever the port.
        anchor = f"{(service.product or '').lower()}@{usable_version(service.version) or ''}"
        confidence = service_confidence(service)
        for cve_id in match_service_cves(session, service):
            finding, created = upsert_finding(
                session, asset=asset, source="scan", cve_id=cve_id, anchor=anchor, now=now,
                service_id=service.id, confidence=confidence,
                package_name=service.product,
                package_version=service.version,
            )
            seen.add(finding.fingerprint)
            new += int(created)
    close_unseen(session, asset_ids=asset_ids, source="scan", seen=seen, now=now)
    session.flush()
    return new


def rematch_open_services(session: Session) -> int:
    """Match every open service again, e.g. after the NVD copy was refreshed."""

    services = list(session.execute(select(ExposureService).where(ExposureService.is_open.is_(True))).scalars())
    return record_scan_findings(session, services) if services else 0


# --- exposure and configuration checks ----------------------------------------------

def _check_view(service: ExposureService) -> dict:
    return {
        "protocol": service.protocol, "port": service.port, "service_name": service.service_name,
        "product": service.product, "version": service.version, "extra_info": service.extra_info,
        "scripts": loads(service.script_results, {}),
    }


def record_check_findings(session: Session, asset_ids: Iterable[int] | None = None) -> int:
    """Exposure and configuration findings from the inventory (exposure_checks).

    asset_ids: the assets to evaluate; None evaluates every asset. Findings
    whose condition is no longer seen on an open service are closed.
    """

    now = utc_now()
    if asset_ids is None:
        asset_ids = [a for a in session.execute(select(ExposureAsset.id)).scalars()]
    asset_ids = sorted(set(asset_ids))
    if not asset_ids:
        return 0
    assets = {a.id: a for a in session.execute(select(ExposureAsset).where(ExposureAsset.id.in_(asset_ids))).scalars()}
    new = 0
    seen: set[str] = set()
    for service in open_services(session, asset_ids):
        asset = assets.get(service.asset_id)
        if asset is None:
            continue
        anchor = f"{service.protocol}/{service.port}"
        for check, evidence in evaluate_service(_check_view(service), now):
            finding, created = upsert_finding(
                session, asset=asset, source="check", cve_id=check.cve or check.id, anchor=f"{check.id}@{anchor}",
                now=now, service_id=service.id, confidence="observed",
                title=check.title,
                package_name=service.product or service.service_name,
                package_version=service.version,
                cvss_severity=check.severity,
                details=dumps({
                    "check_id": check.id, "kind": check.kind, "port": anchor, "evidence": evidence,
                    "description": check.description, "remediation": check.remediation,
                }),
            )
            seen.add(finding.fingerprint)
            new += int(created)
    close_unseen(session, asset_ids=asset_ids, source="check", seen=seen, now=now)
    session.flush()
    return new


def refresh_asset_findings(session: Session, asset_ids: Iterable[int]) -> int:
    """Version and check findings of the assets after a scan."""

    asset_ids = sorted(set(asset_ids))
    new = record_scan_findings(session, open_services(session, asset_ids), asset_ids=asset_ids)
    return new + record_check_findings(session, asset_ids)


# --- Wazuh vulnerability detector ------------------------------------------------

def record_wazuh_vulnerabilities(session: Session, agents: list[dict], vulnerabilities: list[dict]) -> dict:
    """Import the vulnerability state of the Wazuh agents (confirmed findings).

    `agents`: {id, name, ip, os}. `vulnerabilities`: documents of the
    wazuh-states-vulnerabilities index (agent, package, vulnerability).
    """

    now = utc_now()
    asset_by_agent: dict[str, ExposureAsset] = {}
    for agent in agents:
        ip = agent.get("ip")
        if not ip or agent.get("id") in {None, "000"}:
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        asset_by_agent[str(agent["id"])] = upsert_asset(
            session, ip, "wazuh",
            wazuh_agent_id=str(agent["id"]), wazuh_agent_name=agent.get("name"),
            hostname=agent.get("name"), os_name=agent.get("os"),
        )

    seen: set[str] = set()
    new = 0
    for doc in vulnerabilities:
        agent_id = str((doc.get("agent") or {}).get("id") or "")
        asset = asset_by_agent.get(agent_id)
        vulnerability = doc.get("vulnerability") or {}
        cve_id = (vulnerability.get("id") or "").upper()
        if asset is None or not cve_id.startswith("CVE-"):
            continue
        package = doc.get("package") or {}
        score = vulnerability.get("score") or {}
        anchor = f"{package.get('name') or ''}@{package.get('version') or ''}"
        finding, created = upsert_finding(
            session, asset=asset, source="wazuh", cve_id=cve_id, anchor=anchor, now=now,
            package_name=package.get("name"),
            package_version=package.get("version"),
            title=(vulnerability.get("description") or "")[:600] or None,
            cvss_score=score.get("base"),
            cvss_version=str(score.get("version")) if score.get("version") else None,
            cvss_severity=(vulnerability.get("severity") or "").upper() or None,
            details=dumps({
                "reference": vulnerability.get("reference"),
                "detected_at": vulnerability.get("detected_at"),
                "published_at": vulnerability.get("published_at"),
                "condition": (vulnerability.get("scanner") or {}).get("condition"),
            }),
        )
        seen.add(finding.fingerprint)
        new += int(created)
    closed = close_unseen(
        session, asset_ids=[a.id for a in asset_by_agent.values()], source="wazuh", seen=seen, now=now,
    )
    session.flush()
    return {"agents": len(asset_by_agent), "findings_seen": len(seen), "new": new, "closed": closed}


# --- passive inventory (Suricata) ------------------------------------------------

def record_passive_inventory(session: Session, since: datetime | None) -> int:
    """Hosts of the inventory networks seen in Suricata network events."""

    networks = inventory_networks()
    if not networks:
        return 0
    params = {"since": since or (utc_now() - timedelta(days=7))}
    rows = session.execute(text("""
        select ip, max(seen) as last_seen from (
            select src_ip as ip, event_timestamp as seen from network_events where event_timestamp >= :since
            union all
            select dest_ip as ip, event_timestamp as seen from network_events where event_timestamp >= :since
        ) addresses
        where ip is not null
        group by ip
    """), params).mappings().all()
    count = 0
    for row in rows:
        try:
            address = ipaddress.ip_address(row["ip"])
        except ValueError:
            continue
        network = next((n for n in networks if address.version == 4 and address in n), None)
        if network is None:
            continue
        if network.prefixlen < 31 and address in (network.network_address, network.broadcast_address):
            continue
        seen_at = as_utc(row["last_seen"]) if isinstance(row["last_seen"], datetime) else utc_now()
        asset = upsert_asset(session, str(address), "suricata", seen_at=seen_at)
        asset.last_passive_at = seen_at
        count += 1
    session.flush()
    return count


# --- risk -------------------------------------------------------------------------

def recompute_risk(session: Session) -> dict:
    """Enrich open findings with NVD/KEV/EPSS and recompute every risk score."""

    findings = list(session.execute(
        select(ExposureFinding).where(ExposureFinding.status.in_([OPEN, ACCEPTED]))
    ).scalars())
    context = lookup_cve_context(session.connection(), sorted({f.cve_id for f in findings}))
    assets = {a.id: a for a in session.execute(select(ExposureAsset)).scalars()}
    per_asset: dict[int, list[int]] = {}
    kev_per_asset: Counter = Counter()
    for finding in findings:
        data = context.get(finding.cve_id, {})
        if finding.cvss_score is None and data.get("cvss_score") is not None:
            finding.cvss_score = data["cvss_score"]
            finding.cvss_version = data.get("cvss_version")
            finding.cvss_severity = data.get("cvss_severity")
        if data.get("cvss_vector"):
            finding.cvss_vector = data["cvss_vector"]
        if not finding.title and data.get("description"):
            finding.title = data["description"]
        finding.kev = bool(data.get("kev"))
        finding.kev_date_added = data.get("kev_date_added")
        finding.kev_due_date = data.get("kev_due_date")
        finding.kev_ransomware = data.get("kev_ransomware")
        finding.epss_score = data.get("epss")
        finding.epss_percentile = data.get("epss_percentile")
        asset = assets.get(finding.asset_id)
        finding.risk_score = finding_risk(
            cvss_score=finding.cvss_score, cvss_severity=finding.cvss_severity,
            epss=finding.epss_score, kev=finding.kev, kev_ransomware=finding.kev_ransomware,
            confidence=finding.confidence, criticality=asset.criticality if asset else "MEDIUM",
        )
        finding.risk_band = risk_band(finding.risk_score)
        if finding.status == OPEN:
            per_asset.setdefault(finding.asset_id, []).append(finding.risk_score)
            if finding.kev:
                kev_per_asset[finding.asset_id] += 1
    for asset_id, asset in assets.items():
        scores = per_asset.get(asset_id, [])
        asset.risk_score = asset_risk(scores)
        asset.risk_band = risk_band(asset.risk_score) if scores else "LOW"
        asset.open_findings = len(scores)
        asset.kev_findings = kev_per_asset.get(asset_id, 0)
    session.flush()
    return {"findings": len(findings), "assets": len(assets)}


# --- summaries ---------------------------------------------------------------------

BANDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def asset_public(asset: ExposureAsset) -> dict:
    return {
        "id": asset.id, "ip": asset.ip, "mac": asset.mac, "vendor": asset.vendor,
        "hostname": asset.hostname, "label": asset.label, "name": asset.label or asset.hostname or asset.ip,
        "os_name": asset.os_name, "os_accuracy": asset.os_accuracy,
        "wazuh_agent_id": asset.wazuh_agent_id, "wazuh_agent_name": asset.wazuh_agent_name,
        "criticality": asset.criticality, "excluded": asset.excluded, "notes": asset.notes,
        "sources": loads(asset.sources, []),
        "first_seen": asset.first_seen, "last_seen": asset.last_seen,
        "last_scanned_at": asset.last_scanned_at, "last_passive_at": asset.last_passive_at,
        "risk_score": asset.risk_score, "risk_band": asset.risk_band,
        "open_findings": asset.open_findings, "kev_findings": asset.kev_findings,
    }


def service_public(service: ExposureService) -> dict:
    return {
        "id": service.id, "asset_id": service.asset_id, "protocol": service.protocol, "port": service.port,
        "state": service.state, "service_name": service.service_name, "product": service.product,
        "version": service.version, "extra_info": service.extra_info, "cpes": loads(service.cpes, []),
        "scripts": sorted(loads(service.script_results, {})),
        "is_open": service.is_open, "first_seen": service.first_seen, "last_seen": service.last_seen,
    }


def finding_public(finding: ExposureFinding, asset: ExposureAsset | None = None) -> dict:
    data = {
        "id": finding.id, "asset_id": finding.asset_id, "service_id": finding.service_id,
        "source": finding.source, "confidence": finding.confidence, "cve_id": finding.cve_id,
        "title": finding.title, "package_name": finding.package_name, "package_version": finding.package_version,
        "cvss_score": finding.cvss_score, "cvss_version": finding.cvss_version, "cvss_vector": finding.cvss_vector,
        "cvss_severity": finding.cvss_severity, "epss_score": finding.epss_score,
        "epss_percentile": finding.epss_percentile, "kev": finding.kev, "kev_date_added": finding.kev_date_added,
        "kev_due_date": finding.kev_due_date, "kev_ransomware": finding.kev_ransomware,
        "risk_score": finding.risk_score, "risk_band": finding.risk_band, "status": finding.status,
        "status_reason": finding.status_reason, "status_changed_by": finding.status_changed_by,
        "status_changed_at": finding.status_changed_at, "first_seen": finding.first_seen,
        "last_seen": finding.last_seen, "fixed_at": finding.fixed_at, "details": loads(finding.details, {}),
    }
    if asset is not None:
        data["asset"] = {"id": asset.id, "ip": asset.ip, "name": asset.label or asset.hostname or asset.ip,
                         "criticality": asset.criticality}
    return data


def scan_public(scan: ExposureScan) -> dict:
    return {
        "id": scan.id, "trigger": scan.trigger, "schedule_id": scan.schedule_id, "profile": scan.profile,
        "targets": loads(scan.targets, []), "exclusions": loads(scan.exclusions, []), "status": scan.status,
        "requested_by": scan.requested_by, "requested_at": scan.requested_at, "started_at": scan.started_at,
        "finished_at": scan.finished_at, "hosts_up": scan.hosts_up, "services_found": scan.services_found,
        "findings_new": scan.findings_new, "error": scan.error, "summary": loads(scan.summary, {}),
    }


def exposure_trend(session: Session, days: int = 30) -> list[dict]:
    """Open findings per day (first seen on or before, not fixed by then)."""

    rows = session.execute(select(
        ExposureFinding.first_seen, ExposureFinding.fixed_at, ExposureFinding.risk_band, ExposureFinding.status,
    )).all()
    today = utc_now().date()
    trend = []
    for offset in range(days - 1, -1, -1):
        day = today - timedelta(days=offset)
        end = datetime.combine(day, datetime.max.time(), tzinfo=timezone.utc)
        counts = {band: 0 for band in BANDS}
        for first_seen, fixed_at, band, status in rows:
            if status == FALSE_POSITIVE:
                continue
            if as_utc(first_seen) and as_utc(first_seen) <= end and (fixed_at is None or as_utc(fixed_at) > end):
                counts[band if band in counts else "LOW"] += 1
        trend.append({"date": day.isoformat(), **{band.lower(): counts[band] for band in BANDS}})
    return trend


def build_summary(session: Session, feeds: list[dict] | None = None) -> dict:
    assets = list(session.execute(select(ExposureAsset)).scalars())
    open_findings = list(session.execute(
        select(ExposureFinding).where(ExposureFinding.status == OPEN)
    ).scalars())
    week_ago = utc_now() - timedelta(days=7)
    by_band = Counter(f.risk_band for f in open_findings)
    by_source = Counter(f.source for f in open_findings)
    top_assets = sorted(
        (a for a in assets if a.open_findings), key=lambda a: (a.risk_score, a.open_findings), reverse=True,
    )[:10]
    top_findings = sorted(open_findings, key=lambda f: (f.risk_score, f.epss_score or 0), reverse=True)[:10]
    asset_map = {a.id: a for a in assets}
    last_scan = session.execute(select(ExposureScan).order_by(ExposureScan.id.desc()).limit(1)).scalar_one_or_none()
    exposure_score = max((a.risk_score for a in assets), default=0)
    return {
        "generated_at": utc_now(),
        "exposure_score": exposure_score,
        "exposure_band": risk_band(exposure_score) if open_findings else "LOW",
        "assets": {
            "total": len(assets),
            "new_last_7_days": sum(1 for a in assets if as_utc(a.first_seen) and as_utc(a.first_seen) >= week_ago),
            "scanned": sum(1 for a in assets if a.last_scanned_at),
            "with_agent": sum(1 for a in assets if a.wazuh_agent_id),
            "with_open_findings": sum(1 for a in assets if a.open_findings),
            "excluded": sum(1 for a in assets if a.excluded),
        },
        "findings": {
            "open": len(open_findings),
            "by_band": {band.lower(): by_band.get(band, 0) for band in BANDS},
            "kev": sum(1 for f in open_findings if f.kev),
            "epss_high": sum(1 for f in open_findings if (f.epss_score or 0) >= 0.1),
            "by_source": dict(by_source),
        },
        "top_assets": [asset_public(a) for a in top_assets],
        "top_findings": [finding_public(f, asset_map.get(f.asset_id)) for f in top_findings],
        "trend": exposure_trend(session),
        "last_scan": scan_public(last_scan) if last_scan else None,
        "feeds": feeds or [],
    }


def validate_criticality(value: str) -> str:
    value = (value or "").upper()
    if value not in CRITICALITY_VALUES:
        raise ValueError(f"criticality must be one of {', '.join(CRITICALITY_VALUES)}")
    return value


def count_rows(session: Session, model) -> int:
    return int(session.execute(select(func.count()).select_from(model)).scalar() or 0)
