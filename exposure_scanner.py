"""Active network scanning with nmap: target validation, command and XML parsing.

Two steps per scan:
1. discovery of the live hosts in the targets (excluded hosts included: they are
   inventoried, never probed further);
2. port, service and OS detection on the live hosts that are not excluded
   ("standard" profile only).

Targets are validated against EXPOSURE_ALLOWED_CIDRS, so the SOC never scans
outside the networks it is meant to watch. Arguments are passed as a list,
never through a shell.
"""

from __future__ import annotations

import ipaddress
import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

NMAP_BINARY = os.getenv("EXPOSURE_NMAP_BINARY", "/usr/bin/nmap")
PROFILES = ("discovery", "standard")
MAX_TARGET_ADDRESSES = int(os.getenv("EXPOSURE_MAX_TARGET_ADDRESSES", "4096"))
DEFAULT_ALLOWED = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"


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


def discovery_command(targets: list[str], exclusions: list[str] | None = None) -> list[str]:
    del exclusions  # excluded hosts are still discovered and inventoried
    return [NMAP_BINARY, "--privileged", "-sn", "-T3", "--max-retries", "2", "-oX", "-", *targets]


def service_command(hosts: list[str]) -> list[str]:
    return [
        NMAP_BINARY, "--privileged",
        "-sS", "-sV", "--version-intensity", "5",
        "-O", "--osscan-limit",
        "--top-ports", "1000",
        "-T3", "--max-retries", "2", "--host-timeout", "15m",
        "-oX", "-", *hosts,
    ]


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


@dataclass
class ScannedHost:
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    os_name: str | None = None
    os_accuracy: int | None = None
    services: list[ScannedService] = field(default_factory=list)


def parse_nmap_xml(document: str) -> list[ScannedHost]:
    """Hosts that are up, with addresses, names, OS guess and open ports."""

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
            if state is None or state.get("state") not in {"open", "open|filtered"}:
                continue
            service = port.find("service")
            host.services.append(ScannedService(
                protocol=port.get("protocol") or "tcp",
                port=int(port.get("portid") or 0),
                state=state.get("state") or "open",
                name=service.get("name") if service is not None else None,
                product=service.get("product") if service is not None else None,
                version=service.get("version") if service is not None else None,
                extra_info=service.get("extrainfo") if service is not None else None,
                cpes=[c.text.strip() for c in (service.findall("cpe") if service is not None else []) if c.text],
            ))
        hosts.append(host)
    return hosts
