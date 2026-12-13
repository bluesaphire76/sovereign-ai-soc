"""Active network scanning with nmap: target validation, commands and XML parsing.

Two steps per scan:
1. discovery of the live hosts in the targets (excluded hosts included: they are
   inventoried, never probed further);
2. a port step on the live hosts that are not excluded, which depends on the
   profile:
   - standard: the 1000 most common TCP ports, service versions and OS;
   - full_tcp: every TCP port (1-65535), service versions and OS;
   - config_audit: the standard ports, the management ports listed below and
     the ports already known to be open, with a fixed list of nmap scripts of
     the "safe" category that read configuration (TLS certificate, SMB, SSH,
     VNC, RDP, anonymous FTP, NFS and rsync shares, Redis);
   - udp: a short list of UDP ports (SNMP, IPMI, NTP, TFTP, SSDP...) with the
     scripts that read them, including an SNMP query with the default
     community "public".
   No profile runs scripts of the intrusive, brute, dos or exploit categories.

Targets are validated against EXPOSURE_ALLOWED_CIDRS, so the SOC never scans
outside the networks it is meant to watch. Arguments are passed as a list,
never through a shell.
"""

from __future__ import annotations

import ipaddress
import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from functools import lru_cache

NMAP_BINARY = os.getenv("EXPOSURE_NMAP_BINARY", "/usr/bin/nmap")
NMAP_SERVICES_FILE = os.getenv("EXPOSURE_NMAP_SERVICES", "/usr/share/nmap/nmap-services")
PROFILES = ("discovery", "standard", "full_tcp", "config_audit", "udp")
MAX_TARGET_ADDRESSES = int(os.getenv("EXPOSURE_MAX_TARGET_ADDRESSES", "4096"))
DEFAULT_ALLOWED = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

# Management, data and cluster services that are not among nmap's 1000 most
# common TCP ports: IPMI, Wazuh, MQTT, Docker, etcd, Asterisk AMI, Kibana,
# WinRM, Redis, Qdrant, Kubernetes, Proxmox, Home Assistant, memcached,
# Ollama, MongoDB, Wazuh API.
EXTRA_TCP_PORTS = (
    623, 1514, 1515, 1883, 2375, 2376, 2379, 5038, 5601, 5985, 5986, 6333, 6379, 6443,
    8006, 8123, 8883, 9443, 10250, 11211, 11434, 27017, 55000,
)
UDP_PORTS = (53, 69, 123, 137, 161, 500, 623, 1900, 5060, 5353, 11211)

# Scripts of the "safe" category only (nmap script.db), chosen one by one.
# ssl-enum-ciphers is left out on purpose: nmap classes it as intrusive.
CONFIG_AUDIT_SCRIPTS = (
    "ssl-cert", "sslv2", "ssl-poodle", "ssl-dh-params", "ssl-heartbleed",
    "ssh2-enum-algos",
    "smb-protocols", "smb2-security-mode", "smb-vuln-ms17-010",
    "vnc-info", "rdp-enum-encryption",
    "ftp-anon", "nfs-showmount", "rsync-list-modules",
    "redis-info",
)
UDP_SCRIPTS = ("snmp-sysdescr", "snmp-info", "ipmi-version", "ipmi-cipher-zero", "ntp-info", "upnp-info")
# snmp-sysdescr asks with this community: an answer means the default
# read community is still enabled.
UDP_SCRIPT_ARGS = "snmpcommunity=public"
PROFILE_SCRIPTS = {"config_audit": CONFIG_AUDIT_SCRIPTS, "udp": UDP_SCRIPTS}


class TargetError(ValueError):
    pass


def allowed_networks() -> list[ipaddress.IPv4Network]:
    raw = os.getenv("EXPOSURE_ALLOWED_CIDRS", DEFAULT_ALLOWED)
    networks = []
    for item in raw.split(","):
        item = item.strip()
        if item:
            networks.append(ipaddress.ip_network(item, strict=False))
    return networks


def parse_targets(values, *, allow_empty: bool = False) -> list[str]:
    """Normalize IPv4 addresses and CIDR networks; reject anything else."""

    if isinstance(values, str):
        values = values.replace(",", " ").split()
    items: list[str] = []
    networks = allowed_networks()
    total = 0
    for raw in values or []:
        text = str(raw).strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise TargetError(f"Not an IPv4 address or network: {text[:60]}") from exc
        if network.version != 4:
            raise TargetError("Only IPv4 targets are supported.")
        if not any(network.subnet_of(allowed) for allowed in networks):
            raise TargetError(f"{network} is outside the allowed networks (EXPOSURE_ALLOWED_CIDRS).")
        total += network.num_addresses
        normalized = str(network.network_address) if network.prefixlen == 32 else str(network)
        if normalized not in items:
            items.append(normalized)
    if total > MAX_TARGET_ADDRESSES:
        raise TargetError(f"Too many addresses ({total}); the limit is {MAX_TARGET_ADDRESSES}.")
    if not items and not allow_empty:
        raise TargetError("At least one target is required.")
    return items


def address_in(targets: list[str], address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in ipaddress.ip_network(item, strict=False) for item in targets)


@lru_cache(maxsize=4)
def top_ports(count: int = 1000, protocol: str = "tcp", path: str | None = None) -> tuple[int, ...]:
    """The ports nmap's --top-ports would pick, read from its nmap-services file."""

    ranked: dict[int, float] = {}
    with open(path or NMAP_SERVICES_FILE, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.split()
            if len(parts) < 3 or parts[0].startswith("#") or "/" not in parts[1]:
                continue
            port, _, proto = parts[1].partition("/")
            if proto != protocol or not port.isdigit():
                continue
            try:
                frequency = float(parts[2])
            except ValueError:
                continue
            ranked[int(port)] = max(frequency, ranked.get(int(port), 0.0))
    ordered = sorted(ranked, key=lambda port: (-ranked[port], port))
    return tuple(ordered[:count])


def port_spec(ports) -> str:
    """"1-3,7,9" from a set of ports."""

    values = sorted({int(port) for port in ports if 0 < int(port) < 65536})
    ranges: list[str] = []
    start = previous = None
    for port in values:
        if previous is not None and port == previous + 1:
            previous = port
            continue
        if start is not None:
            ranges.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = port
    if start is not None:
        ranges.append(str(start) if start == previous else f"{start}-{previous}")
    return ",".join(ranges)


def parse_port_spec(spec: str) -> set[int]:
    ports: set[int] = set()
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        low, _, high = part.partition("-")
        if low.isdigit() and (not high or high.isdigit()):
            ports.update(range(int(low), int(high or low) + 1))
    return ports


def discovery_command(targets: list[str], exclusions: list[str] | None = None) -> list[str]:
    del exclusions  # excluded hosts are still discovered and inventoried
    return [NMAP_BINARY, "--privileged", "-sn", "-T3", "--max-retries", "2", "-oX", "-", *targets]


def service_command(hosts: list[str], profile: str = "standard", known_ports=()) -> list[str]:
    """nmap command of the port step. known_ports: TCP ports already seen open."""

    common = ["-T3", "--max-retries", "2"]
    if profile == "standard":
        options = [
            "-sS", "-sV", "--version-intensity", "5",
            "-O", "--osscan-limit",
            "--top-ports", "1000",
            *common, "--host-timeout", "15m",
        ]
    elif profile == "full_tcp":
        options = [
            "-sS", "-sV", "--version-intensity", "5",
            "-O", "--osscan-limit",
            "-p", "1-65535",
            *common, "--host-timeout", "60m",
        ]
    elif profile == "config_audit":
        ports = set(top_ports(1000, "tcp")) | set(EXTRA_TCP_PORTS) | {int(p) for p in known_ports}
        options = [
            "-sS", "-sV", "--version-intensity", "5",
            "-p", "T:" + port_spec(ports),
            "--script", ",".join(CONFIG_AUDIT_SCRIPTS), "--script-timeout", "60s",
            *common, "--host-timeout", "30m",
        ]
    elif profile == "udp":
        options = [
            "-sU", "-sV", "--version-intensity", "5",
            "-p", "U:" + port_spec(UDP_PORTS),
            "--script", ",".join(UDP_SCRIPTS), "--script-args", UDP_SCRIPT_ARGS, "--script-timeout", "60s",
            *common, "--host-timeout", "20m",
        ]
    else:
        raise ValueError(f"Unknown scan profile: {profile}")
    return [NMAP_BINARY, "--privileged", *options, "-oX", "-", *hosts]


@dataclass
class ScannedService:
    protocol: str
    port: int
    state: str
    name: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    cpes: list[str] = field(default_factory=list)
    # nmap script results: {script id: {"output": text, "data": structured output}}
    scripts: dict = field(default_factory=dict)


@dataclass
class ScannedHost:
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    os_name: str | None = None
    os_accuracy: int | None = None
    services: list[ScannedService] = field(default_factory=list)
    # Host scripts (the SMB ones): same shape as ScannedService.scripts.
    scripts: dict = field(default_factory=dict)


def _nse_value(node: ET.Element):
    """Structured NSE output: keyed children become a dict, the others a list."""

    children = [child for child in node if child.tag in {"elem", "table"}]
    if not children:
        return (node.text or "").strip() if node.tag == "elem" else {}
    keyed = all(child.get("key") is not None for child in children)
    if keyed:
        return {child.get("key"): _nse_value(child) for child in children}
    return [_nse_value(child) for child in children]


def _scripts(parent: ET.Element | None) -> dict:
    results = {}
    for script in parent.findall("script") if parent is not None else []:
        script_id = script.get("id")
        if not script_id or script_id == "fingerprint-strings":
            continue
        results[script_id] = {"output": (script.get("output") or "").strip()[:4000], "data": _nse_value(script)}
    return results


def parse_nmap_xml(document: str) -> list[ScannedHost]:
    """Hosts that are up, with addresses, names, OS guess, open ports and scripts."""

    root = ET.fromstring(document)
    hosts: list[ScannedHost] = []
    for node in root.findall("host"):
        status = node.find("status")
        if status is None or status.get("state") != "up":
            continue
        host = ScannedHost(ip="")
        for address in node.findall("address"):
            kind = address.get("addrtype")
            if kind == "ipv4":
                host.ip = address.get("addr") or ""
            elif kind == "mac":
                host.mac = address.get("addr")
                host.vendor = address.get("vendor")
        if not host.ip:
            continue
        for name in node.findall("hostnames/hostname"):
            if name.get("name"):
                host.hostname = name.get("name")
                break
        best = None
        for match in node.findall("os/osmatch"):
            accuracy = int(match.get("accuracy") or 0)
            if best is None or accuracy > best[1]:
                best = (match.get("name"), accuracy)
        if best:
            host.os_name, host.os_accuracy = best
        for port in node.findall("ports/port"):
            state = port.find("state")
            protocol = port.get("protocol") or "tcp"
            # A UDP port that did not answer is reported open|filtered: not evidence of a service.
            accepted = {"open"} if protocol == "udp" else {"open", "open|filtered"}
            if state is None or state.get("state") not in accepted:
                continue
            service = port.find("service")
            host.services.append(ScannedService(
                protocol=protocol,
                port=int(port.get("portid") or 0),
                state=state.get("state") or "open",
                name=service.get("name") if service is not None else None,
                product=service.get("product") if service is not None else None,
                version=service.get("version") if service is not None else None,
                extra_info=service.get("extrainfo") if service is not None else None,
                cpes=[c.text.strip() for c in (service.findall("cpe") if service is not None else []) if c.text],
                scripts=_scripts(port),
            ))
        host.scripts = _scripts(node.find("hostscript"))
        hosts.append(host)
    return hosts


def scanned_ports(document: str) -> dict[str, set[int]]:
    """The ports each protocol was probed on, from nmap's <scaninfo>."""

    root = ET.fromstring(document)
    scope: dict[str, set[int]] = {}
    for info in root.findall("scaninfo"):
        protocol = info.get("protocol") or "tcp"
        scope.setdefault(protocol, set()).update(parse_port_spec(info.get("services") or ""))
    return scope
