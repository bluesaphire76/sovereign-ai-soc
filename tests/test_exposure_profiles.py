"""Scan profiles, nmap script results, exposure checks and self-scan recognition."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

import exposure_models  # noqa: F401 - registers the tables
import exposure_scanner
from exposure_checks import CHECKS, CHECKS_BY_ID, evaluate_service
from exposure_engine import (
    recompute_risk,
    record_check_findings,
    record_discovery,
    record_services,
    refresh_asset_findings,
)
from exposure_models import ExposureAsset, ExposureFinding, ExposureScan, ExposureService
from exposure_risk import finding_risk
from exposure_scanner import (
    CONFIG_AUDIT_SCRIPTS,
    EXTRA_TCP_PORTS,
    UDP_SCRIPTS,
    ScannedHost,
    ScannedService,
    parse_nmap_xml,
    parse_port_spec,
    port_spec,
    scanned_ports,
    service_command,
    top_ports,
)
from exposure_self_scan import ScanWindow, evaluate_exposure_scan_traffic, load_windows
from models import Base

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)

NMAP_SERVICES = """# nmap-services fixture
ftp\t21/tcp\t0.197667
ssh\t22/tcp\t0.182286
telnet\t23/tcp\t0.221265
http\t80/tcp\t0.484143
https\t443/tcp\t0.208669
microsoft-ds\t445/tcp\t0.056944
snmp\t161/udp\t0.433467
unknown\t9999/tcp\t0.000100
"""


@pytest.fixture()
def nmap_services(tmp_path, monkeypatch):
    path = tmp_path / "nmap-services"
    path.write_text(NMAP_SERVICES, encoding="utf-8")
    monkeypatch.setattr(exposure_scanner, "NMAP_SERVICES_FILE", str(path))
    top_ports.cache_clear()
    yield path
    top_ports.cache_clear()


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")
    tables = [t for name, t in Base.metadata.tables.items() if name.startswith("exposure_")]
    Base.metadata.create_all(engine, tables=tables)
    with engine.begin() as conn:
        conn.execute(text(
            "create table network_events (id integer primary key, src_ip text, dest_ip text, event_timestamp timestamp)"
        ))
    factory = sessionmaker(bind=engine, autoflush=False)
    session = factory()
    yield engine, session, factory
    session.close()


# --- commands -----------------------------------------------------------------------------

def test_top_ports_follow_nmap_frequencies(nmap_services):
    assert top_ports(3) == (80, 23, 443)
    assert 161 not in top_ports(1000)
    assert top_ports(1, "udp") == (161,)


def test_port_spec_round_trip():
    assert port_spec([22, 21, 23, 80, 8006, 8007, 8008]) == "21-23,80,8006-8008"
    assert parse_port_spec("21-23,80,8006-8008") == {21, 22, 23, 80, 8006, 8007, 8008}
    assert parse_port_spec("") == set()


def test_profile_commands(nmap_services):
    hosts = ["10.20.30.5"]
    standard = service_command(hosts)
    assert standard == service_command(hosts, "standard")
    assert "--top-ports" in standard and "--script" not in standard and standard[-1] == "10.20.30.5"

    full = service_command(hosts, "full_tcp")
    assert full[full.index("-p") + 1] == "1-65535" and "-O" in full and "--script" not in full

    audit = service_command(hosts, "config_audit", known_ports={9443, 31337})
    ports = parse_port_spec(audit[audit.index("-p") + 1].removeprefix("T:"))
    assert {21, 22, 23, 80, 443, 445, 9999, 31337} <= ports
    assert set(EXTRA_TCP_PORTS) <= ports and 8006 in ports
    assert audit[audit.index("--script") + 1].split(",") == list(CONFIG_AUDIT_SCRIPTS)
    assert "-O" not in audit

    udp = service_command(hosts, "udp")
    assert "-sU" in udp and "-O" not in udp
    assert 161 in parse_port_spec(udp[udp.index("-p") + 1].removeprefix("U:"))
    assert udp[udp.index("--script-args") + 1] == "snmpcommunity=public"

    with pytest.raises(ValueError):
        service_command(hosts, "aggressive")


def test_profiles_only_run_reviewed_safe_scripts():
    # nmap script.db: every script below is in the "safe" category. Adding one
    # must be a reviewed change of this list.
    assert set(CONFIG_AUDIT_SCRIPTS) == {
        "ssl-cert", "sslv2", "ssl-poodle", "ssl-dh-params", "ssl-heartbleed", "ssh2-enum-algos",
        "smb-protocols", "smb2-security-mode", "smb-vuln-ms17-010", "vnc-info", "rdp-enum-encryption",
        "ftp-anon", "nfs-showmount", "rsync-list-modules", "redis-info",
    }
    assert set(UDP_SCRIPTS) == {"snmp-sysdescr", "snmp-info", "ipmi-version", "ipmi-cipher-zero", "ntp-info", "upnp-info"}
    assert "ssl-enum-ciphers" not in CONFIG_AUDIT_SCRIPTS


# --- XML ---------------------------------------------------------------------------------

AUDIT_XML = """<?xml version="1.0"?>
<nmaprun>
  <scaninfo type="syn" protocol="tcp" numservices="5" services="22,443-445,5900"/>
  <host><status state="up"/>
    <address addr="10.20.30.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6p1"/>
        <script id="ssh2-enum-algos" output="&#xa;  kex_algorithms: (2)&#xa;      curve25519-sha256&#xa;      diffie-hellman-group1-sha1">
          <table key="kex_algorithms"><elem>curve25519-sha256</elem><elem>diffie-hellman-group1-sha1</elem></table>
          <table key="mac_algorithms"><elem>hmac-sha2-256</elem></table>
        </script>
      </port>
      <port protocol="tcp" portid="443"><state state="open"/>
        <service name="https" tunnel="ssl"/>
        <script id="ssl-cert" output="Subject: commonName=pbx.example.org&#xa;Public Key type: rsa&#xa;Public Key bits: 1024&#xa;Not valid before: 2014-01-15T16:38:16&#xa;Not valid after:  2015-01-15T16:38:16">
          <table key="subject"><elem key="commonName">pbx.example.org</elem></table>
        </script>
        <script id="fingerprint-strings" output="GetRequest: HTTP/1.0 200 OK"/>
      </port>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port>
      <port protocol="tcp" portid="5900"><state state="open"/>
        <service name="vnc" product="VNC"/>
        <script id="vnc-info" output="&#xa;  Protocol version: 3.8&#xa;  Security types: &#xa;    None (1)"/>
      </port>
    </ports>
    <hostscript>
      <script id="smb2-security-mode" output="&#xa;  3:1:1: &#xa;    Message signing enabled but not required">
        <table key="3:1:1"><elem>Message signing enabled but not required</elem></table>
      </script>
    </hostscript>
  </host>
</nmaprun>"""

UDP_XML = """<?xml version="1.0"?>
<nmaprun>
  <scaninfo type="udp" protocol="udp" numservices="3" services="69,161,623"/>
  <host><status state="up"/>
    <address addr="10.20.30.5" addrtype="ipv4"/>
    <ports>
      <port protocol="udp" portid="69"><state state="open|filtered"/><service name="tftp"/></port>
      <port protocol="udp" portid="161"><state state="open"/>
        <service name="snmp" product="SNMPv1 server" extrainfo="public"/>
        <script id="snmp-sysdescr" output="Example Print Server&#xa;  System uptime: 24d05h08m48.00s"/>
      </port>
      <port protocol="udp" portid="623"><state state="open"/>
        <service name="asf-rmcp"/>
        <script id="ipmi-version" output="&#xa;  Version: &#xa;    IPMI-2.0"/>
        <script id="ipmi-cipher-zero" output="ERROR: Script execution failed (use -d to debug)"/>
      </port>
    </ports>
  </host>
</nmaprun>"""


def test_parse_scripts_host_scripts_and_scope():
    host = parse_nmap_xml(AUDIT_XML)[0]
    by_port = {s.port: s for s in host.services}
    assert by_port[22].scripts["ssh2-enum-algos"]["data"]["kex_algorithms"] == [
        "curve25519-sha256", "diffie-hellman-group1-sha1",
    ]
    assert by_port[443].scripts["ssl-cert"]["data"]["subject"] == {"commonName": "pbx.example.org"}
    assert "fingerprint-strings" not in by_port[443].scripts
    assert "Message signing enabled but not required" in host.scripts["smb2-security-mode"]["output"]
    assert scanned_ports(AUDIT_XML) == {"tcp": {22, 443, 444, 445, 5900}}

    udp_host = parse_nmap_xml(UDP_XML)[0]
    # open|filtered on UDP means no answer: not a service.
    assert sorted(s.port for s in udp_host.services) == [161, 623]
    assert scanned_ports(UDP_XML) == {"udp": {69, 161, 623}}


# --- inventory -----------------------------------------------------------------------------

def _services(session, ip="10.20.30.5"):
    asset = session.execute(select(ExposureAsset).where(ExposureAsset.ip == ip)).scalar_one()
    return {(s.protocol, s.port): s for s in session.execute(
        select(ExposureService).where(ExposureService.asset_id == asset.id)
    ).scalars()}


def test_scope_keeps_ports_of_other_profiles(db):
    _, session, _ = db
    tcp = ScannedHost(ip="10.20.30.5", services=[
        ScannedService(protocol="tcp", port=22, state="open", name="ssh"),
        ScannedService(protocol="tcp", port=8006, state="open", name="https"),
    ])
    record_services(session, [tcp], scan_id=1, scope={"tcp": set(range(1, 65536))})
    udp = parse_nmap_xml(UDP_XML)
    record_services(session, udp, scan_id=2, scope=scanned_ports(UDP_XML))
    services = _services(session)
    assert services[("tcp", 22)].is_open and services[("tcp", 8006)].is_open
    assert services[("udp", 161)].is_open

    # A standard scan that no longer sees port 22 closes it, but not 8006 (outside its ports) nor UDP.
    record_services(session, [ScannedHost(ip="10.20.30.5")], scan_id=3, scope={"tcp": {22, 80, 443}})
    services = _services(session)
    assert not services[("tcp", 22)].is_open
    assert services[("tcp", 8006)].is_open and services[("udp", 161)].is_open


def test_script_results_are_replaced_only_by_the_profile_that_runs_them(db):
    _, session, _ = db
    record_services(session, parse_nmap_xml(AUDIT_XML), scan_id=1, scope=scanned_ports(AUDIT_XML),
                    scripts_run=CONFIG_AUDIT_SCRIPTS)
    smb = _services(session)[("tcp", 445)]
    assert "smb2-security-mode" in json.loads(smb.script_results)

    # A standard scan (no scripts) keeps the results.
    record_services(session, parse_nmap_xml(AUDIT_XML), scan_id=2, scope=scanned_ports(AUDIT_XML))
    assert "smb2-security-mode" in json.loads(_services(session)[("tcp", 445)].script_results)

    # A later audit without the host script output removes it.
    fixed = AUDIT_XML.replace("not required", "and required")
    without = fixed.split("<hostscript>")[0] + fixed.split("</hostscript>")[1]
    record_services(session, parse_nmap_xml(without), scan_id=3, scope=scanned_ports(without),
                    scripts_run=CONFIG_AUDIT_SCRIPTS)
    assert "smb2-security-mode" not in json.loads(_services(session)[("tcp", 445)].script_results)


# --- checks --------------------------------------------------------------------------------

def _svc(protocol="tcp", port=0, name=None, product=None, extra=None, scripts=None):
    return {"protocol": protocol, "port": port, "service_name": name, "product": product, "version": None,
            "extra_info": extra, "scripts": {k: {"output": v, "data": {}} for k, v in (scripts or {}).items()}}


def _ids(service):
    return {check.id for check, _ in evaluate_service(service, NOW)}


@pytest.mark.parametrize("service,expected", [
    (_svc(port=23, name="telnet"), {"CHK-TELNET"}),
    (_svc(port=21, name="ftp", scripts={"ftp-anon": "Anonymous FTP login allowed (FTP code 230)"}),
     {"CHK-FTP-CLEARTEXT", "CHK-FTP-ANON"}),
    (_svc(port=2375, name="docker"), {"CHK-DOCKER-API"}),
    (_svc(port=2376, name="ssl/docker"), set()),
    (_svc(port=7777, name="asterisk", product="Asterisk Call Manager"), {"CHK-ASTERISK-AMI"}),
    (_svc(port=3306, name="mysql", product="MariaDB"), {"CHK-DATABASE"}),
    (_svc(port=6379, name="redis", scripts={"redis-info": "\n  Version: 7.2.4\n  Operating System: Linux"}),
     {"CHK-DATABASE", "CHK-REDIS-NO-AUTH"}),
    (_svc(port=5900, name="vnc", scripts={"vnc-info": "\n  Security types: \n    VNC Authentication (2)"}), {"CHK-VNC"}),
    (_svc(port=5900, name="vnc", scripts={"vnc-info": "\n  Security types: \n    None (1)"}),
     {"CHK-VNC", "CHK-VNC-NO-AUTH"}),
    (_svc(port=445, scripts={"smb-protocols": "\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    2:0:2"}),
     {"CHK-SMB1"}),
    (_svc(port=445, scripts={"smb2-security-mode": "\n  3:1:1: \n    Message signing enabled and required"}), set()),
    (_svc(port=445, scripts={"smb-vuln-ms17-010": "\n  VULNERABLE:\n  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n    State: VULNERABLE"}),
     {"CHK-MS17-010"}),
    (_svc(port=3389, scripts={"rdp-enum-encryption": "\n  Security layer\n    CredSSP (NLA): SUCCESS\n    CredSSP with Early User Auth: SUCCESS\n    RDSTLS: SUCCESS"}),
     set()),
    (_svc(port=3389, scripts={"rdp-enum-encryption": "\n  Security layer\n    CredSSP (NLA): SUCCESS\n    SSL: SUCCESS"}),
     {"CHK-RDP-NO-NLA"}),
    (_svc(port=2049, scripts={"nfs-showmount": "\n  /export/public *\n"}), {"CHK-NFS-EVERYONE"}),
    (_svc(port=2049, scripts={"nfs-showmount": "\n  /mnt/shares 10.20.30.0/24\n  /mnt/backup 10.20.30.150\n"}),
     {"CHK-NFS-NETWORK"}),
    (_svc(port=2049, scripts={"nfs-showmount": "\n  /mnt/backup 10.20.30.150 10.20.30.151\n"}), set()),
    (_svc(port=873, name="rsync", scripts={"rsync-list-modules": "\n  backup         \tNightly backups\n"}),
     {"CHK-RSYNC-MODULES"}),
    (_svc(port=443, scripts={"sslv2": "\n  SSLv2 supported\n  ciphers: none"}), {"CHK-SSLV2"}),
    (_svc(port=443, scripts={"ssl-heartbleed": "\n  VULNERABLE:\n  The Heartbleed Bug\n    State: VULNERABLE"}), {"CHK-HEARTBLEED"}),
    (_svc(port=443, scripts={"ssl-cert": "Public Key type: rsa\nPublic Key bits: 2048\nNot valid after:  2035-10-14T00:00:00"}), set()),
    (_svc(port=443, scripts={"ssl-cert": "Public Key type: rsa\nPublic Key bits: 2048\nNot valid after:  2026-12-20T00:00:00"}),
     {"CHK-TLS-CERT-EXPIRING"}),
    (_svc(protocol="udp", port=161, name="snmp", product="SNMPv1 server", extra="public",
          scripts={"snmp-sysdescr": "Example Print Server\n  System uptime: 24d"}), {"CHK-SNMP-PUBLIC"}),
    (_svc(protocol="udp", port=161, name="snmp"), set()),
    (_svc(protocol="udp", port=623, name="asf-rmcp", scripts={"ipmi-cipher-zero": "ERROR: Script execution failed (use -d to debug)"}),
     {"CHK-IPMI"}),
    (_svc(protocol="udp", port=623, name="asf-rmcp", scripts={"ipmi-cipher-zero": "\n  VULNERABLE:\n  IPMI 2.0 RAKP Cipher Zero Authentication Bypass\n    State: VULNERABLE"}),
     {"CHK-IPMI", "CHK-IPMI-CIPHER-ZERO"}),
    (_svc(protocol="udp", port=69, name="tftp"), {"CHK-TFTP"}),
    (_svc(protocol="udp", port=1900, name="upnp"), {"CHK-UPNP"}),
    (_svc(protocol="udp", port=11211, name="memcache"), {"CHK-MEMCACHED-UDP"}),
    (_svc(port=22, name="ssh", product="OpenSSH"), set()),
])
def test_check_evaluation(service, expected):
    assert _ids(service) == expected


def test_check_catalog_is_consistent():
    assert len(CHECKS_BY_ID) == len(CHECKS)
    for check in CHECKS:
        assert check.id.startswith("CHK-")
        assert check.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        assert check.kind in {"exposure", "configuration"}
        assert check.title and check.description and check.remediation
        assert check.cve is None or check.cve.startswith("CVE-")


def test_check_findings_follow_the_inventory(db):
    _, session, _ = db
    record_discovery(session, [ScannedHost(ip="10.20.30.5")], scan_id=1)
    record_services(session, parse_nmap_xml(AUDIT_XML), scan_id=1, scope=scanned_ports(AUDIT_XML),
                    scripts_run=CONFIG_AUDIT_SCRIPTS)
    record_services(session, parse_nmap_xml(UDP_XML), scan_id=2, scope=scanned_ports(UDP_XML),
                    scripts_run=UDP_SCRIPTS)
    asset = session.execute(select(ExposureAsset)).scalar_one()
    assert refresh_asset_findings(session, [asset.id]) == 8
    recompute_risk(session)
    session.commit()

    findings = {json.loads(f.details)["check_id"]: f for f in session.execute(
        select(ExposureFinding).where(ExposureFinding.source == "check")
    ).scalars()}
    assert set(findings) == {
        "CHK-SSH-WEAK-ALGOS", "CHK-TLS-CERT-EXPIRED", "CHK-TLS-WEAK-KEY", "CHK-SMB-SIGNING",
        "CHK-VNC", "CHK-VNC-NO-AUTH", "CHK-SNMP-PUBLIC", "CHK-IPMI",
    }
    vnc = findings["CHK-VNC-NO-AUTH"]
    assert vnc.cve_id == "CHK-VNC-NO-AUTH" and vnc.confidence == "observed"
    assert vnc.risk_band == "CRITICAL" and vnc.title == "VNC accepts connections without a password"
    details = json.loads(findings["CHK-SMB-SIGNING"].details)
    assert details["port"] == "tcp/445" and "not required" in details["evidence"]
    assert findings["CHK-SNMP-PUBLIC"].risk_band == "HIGH"
    assert session.get(ExposureAsset, asset.id).risk_band == "CRITICAL"

    # VNC now asks for a password and SNMP is switched off: those findings are fixed.
    fixed = AUDIT_XML.replace("None (1)", "VNC Authentication (2)")
    record_services(session, parse_nmap_xml(fixed), scan_id=3, scope=scanned_ports(fixed),
                    scripts_run=CONFIG_AUDIT_SCRIPTS)
    no_snmp = UDP_XML.replace('portid="161"><state state="open"/>', 'portid="161"><state state="closed"/>')
    record_services(session, parse_nmap_xml(no_snmp), scan_id=4, scope=scanned_ports(no_snmp),
                    scripts_run=UDP_SCRIPTS)
    record_check_findings(session)
    session.commit()
    status = {json.loads(f.details)["check_id"]: f.status for f in session.execute(
        select(ExposureFinding).where(ExposureFinding.source == "check")
    ).scalars()}
    assert status["CHK-VNC-NO-AUTH"] == "FIXED" and status["CHK-SNMP-PUBLIC"] == "FIXED"
    assert status["CHK-VNC"] == "OPEN" and status["CHK-SMB-SIGNING"] == "OPEN"


def test_cve_backed_check_uses_the_cve_id(db):
    _, session, _ = db
    host = ScannedHost(ip="10.20.30.7", services=[ScannedService(
        protocol="tcp", port=443, state="open", name="https",
        scripts={"ssl-heartbleed": {"output": "VULNERABLE:\n  The Heartbleed Bug\n    State: VULNERABLE", "data": {}}},
    )])
    record_services(session, [host], scan_id=1, scope={"tcp": {443}}, scripts_run=CONFIG_AUDIT_SCRIPTS)
    record_check_findings(session)
    finding = session.execute(select(ExposureFinding)).scalar_one()
    assert finding.cve_id == "CVE-2014-0160" and finding.source == "check"
    assert json.loads(finding.details)["check_id"] == "CHK-HEARTBLEED"


def test_observed_checks_keep_their_score():
    assert finding_risk(cvss_score=None, cvss_severity="HIGH", confidence="observed") == 75
    assert finding_risk(cvss_score=None, cvss_severity="HIGH", confidence="version_match") == 65
    assert finding_risk(cvss_score=None, cvss_severity="HIGH", confidence="confirmed") == 75


# --- worker -------------------------------------------------------------------------------

DISCOVERY_XML = """<?xml version="1.0"?><nmaprun>
  <host><status state="up"/><address addr="10.20.30.5" addrtype="ipv4"/></host>
  <host><status state="up"/><address addr="10.20.30.9" addrtype="ipv4"/></host>
</nmaprun>"""


def test_worker_runs_a_profile_end_to_end(db, monkeypatch, nmap_services):
    from workers import exposure_worker

    _, session, factory = db
    monkeypatch.setattr(exposure_worker, "SessionLocal", factory)
    monkeypatch.setattr(exposure_worker, "scanner_address", lambda targets: "10.20.30.2")
    commands = []

    def fake_nmap(command, scan_id):
        commands.append(command)
        return DISCOVERY_XML if "-sn" in command else UDP_XML

    monkeypatch.setattr(exposure_worker, "run_nmap", fake_nmap)
    record_services(session, [ScannedHost(ip="10.20.30.5", services=[
        ScannedService(protocol="tcp", port=23, state="open", name="telnet"),
    ])], scan_id=0, scope={"tcp": {23}})
    session.add(ExposureScan(id=7, profile="udp", targets=json.dumps(["10.20.30.0/24"]),
                             exclusions=json.dumps(["10.20.30.9"]), status="QUEUED", summary="{}"))
    session.commit()

    exposure_worker.execute_scan(7)

    session.expire_all()
    scan = session.get(ExposureScan, 7)
    assert scan.status == "DONE", scan.error
    summary = json.loads(scan.summary)
    assert summary["scanner_ip"] == "10.20.30.2"
    assert summary["service_scanned"] == ["10.20.30.5"] and summary["skipped_excluded"] == ["10.20.30.9"]
    assert summary["ports_probed"] == {"udp": 3}
    assert "-sU" in commands[1] and commands[1][-1] == "10.20.30.5"
    services = _services(session)
    # The UDP scan kept the TCP service found earlier.
    assert services[("tcp", 23)].is_open and services[("udp", 161)].is_open
    checks = {json.loads(f.details)["check_id"] for f in session.execute(select(ExposureFinding)).scalars()}
    assert {"CHK-TELNET", "CHK-SNMP-PUBLIC", "CHK-IPMI"} <= checks
    assert scan.findings_new == len(checks)


# --- self-scan recognition ----------------------------------------------------------------

WINDOW = ScanWindow(scan_id=7, profile="config_audit", scanner_ip="10.20.30.2", targets=("10.20.30.0/24",),
                    start=NOW - timedelta(minutes=10), end=NOW - timedelta(minutes=2))


def _logon_failure(src="10.20.30.2", agent_ip="10.20.30.44", at=NOW):
    return {
        "@timestamp": at.isoformat(),
        "agent": {"id": "001", "name": "DESKTOP-EXAMPLE", "ip": agent_ip},
        "rule": {"id": "60122", "level": 5, "description": "Logon Failure - Unknown user or bad password"},
        "data": {"win": {"eventdata": {"ipAddress": src}}},
    }


def test_alert_from_the_scanner_during_a_scan_is_suppressed():
    decision = evaluate_exposure_scan_traffic(_logon_failure(), [WINDOW])
    assert decision["should_suppress"] and decision["decision"] == "SUPPRESSED_NOISE"
    assert decision["policy_id"] == "exposure_self_scan:7" and "#7" in decision["reasons"][0]


@pytest.mark.parametrize("alert", [
    _logon_failure(src="10.20.30.66"),
    _logon_failure(agent_ip="10.99.0.4"),
    _logon_failure(at=NOW + timedelta(minutes=10)),
    _logon_failure(at=NOW - timedelta(hours=1)),
    {**_logon_failure(), "data": {}},
    {**_logon_failure(), "agent": {"id": "001", "name": "DESKTOP-EXAMPLE"}},
])
def test_other_alerts_are_not_touched(alert):
    assert evaluate_exposure_scan_traffic(alert, [WINDOW]) is None
    assert evaluate_exposure_scan_traffic(_logon_failure(), []) is None


def test_windows_come_from_running_and_recent_scans(db):
    _, session, _ = db
    common = {"targets": json.dumps(["10.20.30.0/24"]), "exclusions": "[]", "summary": json.dumps({"scanner_ip": "10.20.30.2"})}
    session.add_all([
        ExposureScan(id=1, profile="udp", status="RUNNING", started_at=NOW - timedelta(minutes=3), **common),
        ExposureScan(id=2, profile="standard", status="DONE", started_at=NOW - timedelta(minutes=20),
                     finished_at=NOW - timedelta(minutes=1), **common),
        ExposureScan(id=3, profile="standard", status="DONE", started_at=NOW - timedelta(days=1),
                     finished_at=NOW - timedelta(hours=23), **common),
        ExposureScan(id=4, profile="standard", status="QUEUED", **common),
        ExposureScan(id=5, profile="standard", status="RUNNING", started_at=NOW, targets=common["targets"],
                     exclusions="[]", summary="{}"),
    ])
    session.commit()
    windows = load_windows(session, NOW)
    assert sorted(w.scan_id for w in windows) == [1, 2]
    running = next(w for w in windows if w.scan_id == 1)
    assert running.end is None and running.scanner_ip == "10.20.30.2"
