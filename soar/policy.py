"""What the SOC never does, whoever asks: the limits of an action on a device.

The API checks them when an action is requested and approved; the executor
checks them again before it acts.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from exposure_self_scan import scanner_address
from models import SoarDevice


RESOLVER_FILES = ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
ROUTES_FILE = "/proc/net/route"


class PolicyError(ValueError):
    """The action is not allowed. The message is shown to the user."""


@dataclass(frozen=True)
class Protected:
    network: ipaddress.IPv4Network
    reason: str


def _networks(values: Iterable[str], reason: str) -> list[Protected]:
    found = []
    for value in values:
        try:
            found.append(Protected(ipaddress.IPv4Network(value.strip(), strict=False), reason))
        except ValueError:
            continue
    return found


def configured_targets() -> list[str]:
    """SOAR_PROTECTED_TARGETS. A mistake stops every action, instead of leaving a host unprotected."""
    values = [value.strip() for value in os.getenv("SOAR_PROTECTED_TARGETS", "").split(",") if value.strip()]
    for value in values:
        try:
            ipaddress.IPv4Network(value, strict=False)
        except ValueError as exc:
            raise PolicyError(f"SOAR_PROTECTED_TARGETS contains '{value}', which is not an IPv4 address or network.") from exc
    return values


def _name_servers() -> list[str]:
    for name in RESOLVER_FILES:
        try:
            lines = Path(name).read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        return [line.split()[1] for line in lines if line.startswith("nameserver ")]
    return []


def _default_gateways() -> list[str]:
    try:
        rows = [line.split() for line in Path(ROUTES_FILE).read_text(encoding="utf-8").splitlines()[1:]]
    except OSError:
        return []
    return [
        str(ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(row[2]), "little")))
        for row in rows
        if len(row) > 2 and row[1] == "00000000" and row[2] != "00000000"
    ]


def device_addresses(device: SoarDevice) -> list[str]:
    facts = json.loads(device.facts_json or "{}")
    return [device.address, *facts.get("addresses", [])]


def protected_networks(db) -> list[Protected]:
    """Hosts that no action may target, with the reason shown to the user."""
    gateways = _default_gateways()
    protected = _networks(configured_targets(), "listed in SOAR_PROTECTED_TARGETS")
    protected += _networks(gateways, "gateway of the SOC")
    protected += _networks(_name_servers(), "DNS server of the SOC")
    reachable = list(gateways)
    for device in db.query(SoarDevice).order_by(SoarDevice.id).all():
        protected += _networks(device_addresses(device), f"address of {device.name}")
        reachable.append(device.address)
    own = {address for target in reachable if (address := scanner_address([target]))}
    protected += _networks(sorted(own), "address of this SOC")

    unique: dict[ipaddress.IPv4Network, Protected] = {}
    for item in protected:
        # The resolver of the SOC can be a loopback address: never a valid target anyway.
        if not item.network.is_loopback:
            unique.setdefault(item.network, item)
    return list(unique.values())


def single_address(value: str) -> ipaddress.IPv4Address:
    try:
        address = ipaddress.IPv4Address(str(value).strip())
    except ValueError as exc:
        raise PolicyError("Write one IPv4 address, not a name or a network.") from exc
    if (
        address.is_loopback
        or address.is_multicast
        or address.is_link_local
        or address.is_unspecified
        or address.is_reserved
    ):
        raise PolicyError(f"{address} is a special address, not a host.")
    return address


def check_target(db, value: str) -> str:
    """The address, if an action may target it."""
    address = single_address(value)
    for item in protected_networks(db):
        if address in item.network:
            raise PolicyError(f"{address} is protected: {item.reason}.")
    return str(address)
