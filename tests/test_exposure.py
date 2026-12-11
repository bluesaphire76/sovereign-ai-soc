import io
import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, insert, select, text
from sqlalchemy.orm import sessionmaker

import exposure_models  # noqa: F401 - registers the tables
from exposure_engine import (
    build_summary,
    recompute_risk,
    record_discovery,
    record_passive_inventory,
    record_scan_findings,
    record_services,
    record_wazuh_vulnerabilities,
)
from exposure_feeds import iter_nvd_items, load_nvd_stream, parse_epss, parse_kev, parse_nvd_item
from exposure_models import (
    ExposureAsset,
    ExposureCveCpe,
    ExposureEpss,
    ExposureFinding,
    ExposureKev,
)
from exposure_report import build_csv, build_markdown, build_pdf
from exposure_risk import asset_risk, finding_risk, risk_band
from exposure_scanner import (
    ScannedHost,
    ScannedService,
    TargetError,
    discovery_command,
    parse_nmap_xml,
    parse_targets,
    service_command,
)
from exposure_schedule import next_run, validate_schedule
from exposure_versions import compare_versions, parse_cpe, split_version_update, version_in_range
from models import Base
from security.rbac import is_request_authorized


# --- versions and CPE ---------------------------------------------------------------

@pytest.mark.parametrize("left,right,expected", [
    ("9.6p1", "9.6p1", 0),
    ("9.6p1", "9.7", -1),
    ("2.4.58", "2.4.6", 1),
    ("2.4", "2.4.0", 0),
    ("2.4.0-rc1", "2.4.0", -1),
    ("1.10", "1.9", 1),
])
def test_compare_versions(left, right, expected):
    assert compare_versions(left, right) == expected


def test_version_in_range_bounds_and_exact():
    assert version_in_range("8.9", exact="*", end_excluding="9.3")
    assert not version_in_range("9.3", exact="*", end_excluding="9.3")
    assert version_in_range("9.3", exact="*", end_including="9.3")
    assert version_in_range("2.4.50", exact="*", start_including="2.4.49", end_including="2.4.50")
    assert not version_in_range("2.4.48", exact="*", start_including="2.4.49")
    assert version_in_range("9.6p1", exact="9.6", exact_update="p1")
    assert not version_in_range("9.6p2", exact="9.6", exact_update="p1")
    # A wildcard without a range would match everything: never a finding.
    assert not version_in_range("1.0", exact="*")
    assert not version_in_range("", exact="*", end_excluding="2")


def test_parse_cpe_both_formats():
    cpe = parse_cpe("cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*")
    assert (cpe.part, cpe.vendor, cpe.product, cpe.version, cpe.update) == ("a", "openbsd", "openssh", "9.6", "p1")
    cpe = parse_cpe("cpe:/a:apache:http_server:2.4.58")
    assert (cpe.vendor, cpe.product, cpe.version) == ("apache", "http_server", "2.4.58")
    assert parse_cpe("not a cpe") is None
    assert split_version_update("9.6p1") == ("9.6", "p1")


# --- risk -----------------------------------------------------------------------------

def test_risk_orders_kev_then_epss_then_cvss():
    kev = finding_risk(cvss_score=6.5, kev=True)
    epss = finding_risk(cvss_score=7.5, epss=0.6)
    plain = finding_risk(cvss_score=7.5)
    assert kev >= 95
    assert epss > plain
    assert finding_risk(cvss_score=None, cvss_severity="HIGH") == 75
    assert finding_risk(cvss_score=7.5, confidence="version_match") < plain
    assert finding_risk(cvss_score=7.5, criticality="CRITICAL") > finding_risk(cvss_score=7.5, criticality="LOW")
    assert finding_risk(cvss_score=10, kev=True, kev_ransomware="Known", epss=0.9, criticality="CRITICAL") == 100
    assert [risk_band(v) for v in (85, 65, 45, 10)] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert asset_risk([]) == 0
    assert asset_risk([70, 65, 62]) == 72


# --- targets and nmap ----------------------------------------------------------------------

def test_parse_targets_validates(monkeypatch):
    monkeypatch.setenv("EXPOSURE_ALLOWED_CIDRS", "10.20.30.0/24")
    assert parse_targets("10.20.30.0/24, 10.20.30.7") == ["10.20.30.0/24", "10.20.30.7"]
    for bad in (["8.8.8.8"], ["-oN/tmp/x"], ["host.example.org"], ["10.20.0.0/16"], ["::1"]):
        with pytest.raises(TargetError):
            parse_targets(bad)
    with pytest.raises(TargetError):
        parse_targets([])
    assert parse_targets([], allow_empty=True) == []


def test_nmap_commands_never_use_a_shell_string(monkeypatch):
    monkeypatch.setenv("EXPOSURE_ALLOWED_CIDRS", "10.20.30.0/24")
    targets = parse_targets(["10.20.30.0/24"])
    discovery = discovery_command(targets)
    assert discovery[1:4] == ["--privileged", "-sn", "-T3"]
    assert discovery[-1] == "10.20.30.0/24"
    service = service_command(["10.20.30.5"])
    assert "-sV" in service and "--top-ports" in service and service[-1] == "10.20.30.5"


NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host><status state="up"/>
    <address addr="10.20.30.5" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Example Corp"/>
    <hostnames><hostname name="nas.lan" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu">
          <cpe>cpe:/a:openbsd:openssh:9.6p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe>
        </service></port>
      <port protocol="tcp" portid="23"><state state="closed"/></port>
    </ports>
    <os><osmatch name="Linux 5.15" accuracy="95"/><osmatch name="Linux 4.x" accuracy="88"/></os>
  </host>
  <host><status state="down"/><address addr="10.20.30.6" addrtype="ipv4"/></host>
</nmaprun>"""


def test_parse_nmap_xml():
    hosts = parse_nmap_xml(NMAP_XML)
    assert len(hosts) == 1
    host = hosts[0]
    assert (host.ip, host.mac, host.vendor, host.hostname) == ("10.20.30.5", "AA:BB:CC:DD:EE:FF", "Example Corp", "nas.lan")
    assert (host.os_name, host.os_accuracy) == ("Linux 5.15", 95)
    assert len(host.services) == 1
    service = host.services[0]
    assert (service.port, service.product, service.version) == (22, "OpenSSH", "9.6p1")
    assert service.cpes[0] == "cpe:/a:openbsd:openssh:9.6p1"


# --- feeds ------------------------------------------------------------------------------------

def _nvd_item(cve_id, metrics=None, criteria=None, status="Analyzed"):
    return {"cve": {
        "id": cve_id, "vulnStatus": status, "published": "2026-01-01T00:00:00", "lastModified": "2026-01-02T00:00:00",
        "descriptions": [{"lang": "en", "value": f"{cve_id} description"}],
        "metrics": metrics or {},
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": criteria or []}]}],
    }}


def _nvd_document(items):
    return json.dumps({"resultsPerPage": len(items), "format": "NVD_CVE", "version": "2.0", "vulnerabilities": items})


def test_iter_nvd_items_streams_small_reads():
    items = [_nvd_item(f"CVE-2026-{n:04d}") for n in range(25)]
    decoded = list(iter_nvd_items(io.StringIO(_nvd_document(items)), read_size=37))
    assert [d["cve"]["id"] for d in decoded] == [f"CVE-2026-{n:04d}" for n in range(25)]
    assert list(iter_nvd_items(io.StringIO('{"vulnerabilities": []}'))) == []


def test_parse_nvd_item_prefers_newest_cvss_and_vulnerable_criteria():
    item = _nvd_item(
        "CVE-2026-0001",
        metrics={
            "cvssMetricV2": [{"type": "Primary", "baseSeverity": "HIGH", "cvssData": {"version": "2.0", "baseScore": 7.5, "vectorString": "AV:N"}}],
            "cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 5.0, "baseSeverity": "MEDIUM", "vectorString": "X"}},
                {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}},
            ],
        },
        criteria=[
            {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.8"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:h:vendor:router:-:*:*:*:*:*:*:*"},
        ],
    )
    record, rows = parse_nvd_item(item)
    assert (record["cvss_score"], record["cvss_version"], record["cvss_severity"]) == (9.8, "3.1", "CRITICAL")
    assert len(rows) == 1 and rows[0]["product"] == "openssh" and rows[0]["end_excluding"] == "9.8"
    assert parse_nvd_item(_nvd_item("CVE-2026-0002", status="Rejected")) is None


def test_parse_kev_and_epss():
    rows = parse_kev({"vulnerabilities": [
        {"cveID": "CVE-2026-1111", "vendorProject": "V", "product": "P", "dateAdded": "2026-12-01",
         "dueDate": "2026-12-22", "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "n"},
        {"cveID": "not-a-cve"},
    ]})
    assert [r["cve_id"] for r in rows] == ["CVE-2026-1111"] and rows[0]["ransomware"] == "Known"
    epss, score_date = parse_epss(io.StringIO(
        "#model_version:v2026.06.15,score_date:2026-12-10T12:00:21Z\ncve,epss,percentile\nCVE-2026-1111,0.61,0.99\nbad,x,y\n"
    ))
    assert epss == [{"cve_id": "CVE-2026-1111", "epss": 0.61, "percentile": 0.99}]
    assert score_date.startswith("2026-12-10")


# --- engine on SQLite --------------------------------------------------------------------------

@pytest.fixture()
def db(monkeypatch):
    engine = create_engine("sqlite://")
    tables = [t for name, t in Base.metadata.tables.items() if name.startswith("exposure_")]
    Base.metadata.create_all(engine, tables=tables)
    with engine.begin() as conn:
        conn.execute(text(
            "create table network_events (id integer primary key, src_ip text, dest_ip text, event_timestamp timestamp)"
        ))
    # Same as database.SessionLocal: no autoflush.
    session = sessionmaker(bind=engine, autoflush=False)()
    yield engine, session
    session.close()


def _seed_feeds(engine):
    items = [
        _nvd_item("CVE-2026-0101", metrics={"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 8.1, "baseSeverity": "HIGH"}}]},
                  criteria=[{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.8"}]),
        _nvd_item("CVE-2026-0102", metrics={"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 5.3, "baseSeverity": "MEDIUM"}}]},
                  criteria=[{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"}]),
        _nvd_item("CVE-2026-0103", criteria=[{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionStartIncluding": "10.0"}]),
    ]
    assert load_nvd_stream(engine, io.StringIO(_nvd_document(items)), replace_existing=False) == 3
    with engine.begin() as conn:
        conn.execute(insert(ExposureKev).values(cve_id="CVE-2026-0101", due_date="2026-12-30", ransomware="Unknown"))
        conn.execute(insert(ExposureEpss).values(cve_id="CVE-2026-0102", epss=0.2, percentile=0.9))


def _ssh_host(version="9.6p1"):
    return ScannedHost(ip="10.20.30.5", hostname="nas.lan", os_name="Linux 5.15", os_accuracy=95, services=[
        ScannedService(protocol="tcp", port=22, state="open", name="ssh", product="OpenSSH", version=version,
                       cpes=[f"cpe:/a:openbsd:openssh:{version}"]),
    ])


def test_scan_findings_match_versions_and_close_when_fixed(db):
    engine, session = db
    _seed_feeds(engine)
    record_discovery(session, [ScannedHost(ip="10.20.30.5"), ScannedHost(ip="10.20.30.9")], scan_id=1)
    count, services = record_services(session, [_ssh_host()], scan_id=1)
    assert count == 1
    assert record_scan_findings(session, services) == 2
    recompute_risk(session)
    session.commit()

    findings = {f.cve_id: f for f in session.execute(select(ExposureFinding)).scalars()}
    assert set(findings) == {"CVE-2026-0101", "CVE-2026-0102"}
    kev = findings["CVE-2026-0101"]
    assert kev.kev and kev.confidence == "version_match" and kev.risk_band == "CRITICAL"
    assert findings["CVE-2026-0102"].epss_score == 0.2
    asset = session.execute(select(ExposureAsset).where(ExposureAsset.ip == "10.20.30.5")).scalar_one()
    assert asset.open_findings == 2 and asset.kev_findings == 1 and asset.risk_band == "CRITICAL"

    # Upgraded service: both findings are reported fixed.
    _, services = record_services(session, [_ssh_host("9.9p1")], scan_id=2)
    assert record_scan_findings(session, services) == 0
    recompute_risk(session)
    session.commit()
    statuses = {f.cve_id: f.status for f in session.execute(select(ExposureFinding)).scalars()}
    assert statuses == {"CVE-2026-0101": "FIXED", "CVE-2026-0102": "FIXED"}
    assert session.get(ExposureAsset, asset.id).open_findings == 0


def test_rematch_finds_cves_loaded_after_the_scan(db):
    engine, session = db
    record_discovery(session, [ScannedHost(ip="10.20.30.5")], scan_id=1)
    _, services = record_services(session, [_ssh_host()], scan_id=1)
    assert record_scan_findings(session, services) == 0  # no NVD copy yet
    session.commit()
    _seed_feeds(engine)
    from exposure_engine import rematch_open_services
    assert rematch_open_services(session) == 2


@pytest.mark.parametrize("version,expected", [
    ("9.6p1", "9.6p1"),
    ("10.0p2 Debian 7+deb13u4", "10.0p2"),
    ("2.4.58", "2.4.58"),
    ("4", None),
    ("3.X - 4.X", None),
    ("10.3.23 or earlier", None),
    ("2.2.X - 2.3.X", None),
    ("", None),
])
def test_usable_version_rejects_families(version, expected):
    from exposure_versions import usable_version
    assert usable_version(version) == expected


def test_distro_packages_are_capped_and_ports_deduplicated(db):
    engine, session = db
    _seed_feeds(engine)
    from exposure_versions import distro_packaged
    assert distro_packaged("10.2p1 Ubuntu 2ubuntu3.8", None)
    assert distro_packaged("9.6p1", "Ubuntu Linux; protocol 2.0")
    assert not distro_packaged("9.6p1", "protocol 2.0")
    host = ScannedHost(ip="10.20.30.7", services=[
        ScannedService(protocol="tcp", port=22, state="open", product="OpenSSH", version="9.6p1 Debian 2+deb12u5",
                       extra_info="protocol 2.0", cpes=["cpe:/a:openbsd:openssh:9.6p1"]),
        ScannedService(protocol="tcp", port=2222, state="open", product="OpenSSH", version="9.6p1 Debian 2+deb12u5",
                       extra_info="protocol 2.0", cpes=["cpe:/a:openbsd:openssh:9.6p1"]),
        ScannedService(protocol="tcp", port=445, state="open", product="Samba smbd", version="4",
                       cpes=["cpe:/a:samba:samba:4"]),
    ])
    record_discovery(session, [host], scan_id=1)
    _, services = record_services(session, [host], scan_id=1)
    assert record_scan_findings(session, services) == 2  # two CVEs, not four; none for "Samba 4"
    recompute_risk(session)
    session.commit()
    findings = list(session.execute(select(ExposureFinding)).scalars())
    assert {f.confidence for f in findings} == {"version_match_distro"}
    assert max(f.risk_score for f in findings) <= 59  # the KEV one included
    assert any(f.kev for f in findings)
    assert finding_risk(cvss_score=9.8, kev=True, confidence="version_match_distro", criticality="CRITICAL") == 59


def test_wazuh_import_maps_agents_and_confirms_findings(db):
    engine, session = db
    _seed_feeds(engine)
    agents = [{"id": "001", "name": "ws-01", "ip": "10.20.30.44", "os": "Windows 11"}, {"id": "000", "name": "manager", "ip": "127.0.0.1"}]
    documents = [
        {"agent": {"id": "001"}, "package": {"name": "openssl", "version": "3.0.1"},
         "vulnerability": {"id": "CVE-2026-0101", "severity": "High", "score": {"base": 8.1, "version": "3.1"}, "description": "x"}},
        {"agent": {"id": "999"}, "package": {"name": "x"}, "vulnerability": {"id": "CVE-2026-0102"}},
    ]
    result = record_wazuh_vulnerabilities(session, agents, documents)
    recompute_risk(session)
    session.commit()
    assert result == {"agents": 1, "findings_seen": 1, "new": 1, "closed": 0}
    finding = session.execute(select(ExposureFinding)).scalar_one()
    assert finding.source == "wazuh" and finding.confidence == "confirmed" and finding.kev
    asset = session.get(ExposureAsset, finding.asset_id)
    assert asset.wazuh_agent_id == "001" and asset.hostname == "ws-01" and asset.os_name == "Windows 11"

    # Package updated: the next import closes it.
    assert record_wazuh_vulnerabilities(session, agents, [])["closed"] == 1


def test_passive_inventory_and_summary(db, monkeypatch):
    engine, session = db
    monkeypatch.setenv("EXPOSURE_INVENTORY_CIDRS", "10.20.30.0/24")
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.execute(text("insert into network_events (src_ip, dest_ip, event_timestamp) values "
                          "('10.20.30.44', '203.0.113.9', :t), ('10.20.30.255', '10.20.30.60', :t)"), {"t": now})
    assert record_passive_inventory(session, now - timedelta(hours=1)) == 2
    session.commit()
    ips = {a.ip for a in session.execute(select(ExposureAsset)).scalars()}
    assert ips == {"10.20.30.44", "10.20.30.60"}

    summary = build_summary(session)
    assert summary["assets"]["total"] == 2
    assert summary["findings"]["open"] == 0
    assert len(summary["trend"]) == 30
    assert summary["exposure_band"] == "LOW"


# --- reports ----------------------------------------------------------------------------------

def test_reports(db):
    engine, session = db
    _seed_feeds(engine)
    record_discovery(session, [ScannedHost(ip="10.20.30.5")], scan_id=1)
    _, services = record_services(session, [_ssh_host()], scan_id=1)
    record_scan_findings(session, services)
    recompute_risk(session)
    session.commit()
    summary = build_summary(session)
    from exposure_engine import asset_public, finding_public
    assets = [asset_public(a) for a in session.execute(select(ExposureAsset)).scalars()]
    findings = [finding_public(f, session.get(ExposureAsset, f.asset_id)) for f in session.execute(select(ExposureFinding)).scalars()]
    findings[0]["package_name"] = "=cmd"
    markdown = build_markdown(summary, findings, assets)
    assert "# Exposure report" in markdown and "CVE-2026-0101" in markdown
    csv_text = build_csv(findings)
    assert "'=cmd" in csv_text and csv_text.splitlines()[0].startswith("risk_score,")
    assert build_pdf(summary, findings, assets).startswith(b"%PDF")


# --- schedules and roles ------------------------------------------------------------------------

def test_schedule_next_run(monkeypatch):
    monkeypatch.setenv("EXPOSURE_TIMEZONE", "Europe/Zurich")
    after = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)  # Friday 11:00 in Zurich
    assert next_run("daily", "02:30", None, after) == datetime(2026, 12, 12, 1, 30, tzinfo=timezone.utc)
    assert next_run("weekly", "02:30", 6, after) == datetime(2026, 12, 13, 1, 30, tzinfo=timezone.utc)
    assert next_run("daily", "12:00", None, after) == datetime(2026, 12, 11, 11, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError):
        validate_schedule("hourly", "02:30", None)
    with pytest.raises(ValueError):
        validate_schedule("weekly", "25:00", 1)
    assert validate_schedule("daily", "02:30", 3) == ("daily", "02:30", None)


@pytest.mark.parametrize("method,path,role,allowed", [
    ("GET", "/exposure/summary", "VIEWER", True),
    ("GET", "/exposure/assets/12", "VIEWER", True),
    ("GET", "/exposure/report", "VIEWER", True),
    ("PATCH", "/exposure/findings/3", "VIEWER", False),
    ("PATCH", "/exposure/findings/3", "ANALYST", True),
    ("PATCH", "/exposure/assets/3", "ANALYST", True),
    ("POST", "/exposure/scans", "ANALYST", False),
    ("POST", "/exposure/scans", "ADMIN", True),
    ("POST", "/exposure/scans/4/cancel", "ANALYST", False),
    ("POST", "/exposure/schedules", "ADMIN", True),
    ("DELETE", "/exposure/schedules/2", "ANALYST", False),
    ("POST", "/exposure/feeds/sync", "VIEWER", False),
    ("POST", "/exposure/feeds/sync", "ADMIN", True),
])
def test_exposure_rbac(method, path, role, allowed):
    assert is_request_authorized(method, path, {"role": role}) is allowed
