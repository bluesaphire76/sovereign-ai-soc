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

from models import SoarDevice


RESOLVER_FILES = ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
ROUTES_FILE = "/proc/net/route"
OWN_ADDRESSES_FILE = "/proc/net/fib_trie"
NEIGHBOURS_FILE = "/proc/net/arp"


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


def _listed_targets() -> list[str]:
    return [value.strip() for value in os.getenv("SOAR_PROTECTED_TARGETS", "").split(",") if value.strip()]


def configuration_problem() -> str | None:
    """A mistake in SOAR_PROTECTED_TARGETS stops every action, instead of leaving a host unprotected."""
    for value in _listed_targets():
        try:
            ipaddress.IPv4Network(value, strict=False)
        except ValueError:
            return f"SOAR_PROTECTED_TARGETS contains '{value}', which is not an IPv4 address or network."
    return None


def configured_targets() -> list[str]:
    problem = configuration_problem()
    if problem:
        raise PolicyError(problem)
    return _listed_targets()


def _rows(name: str) -> list[list[str]]:
    """The words of each line of a system file, or nothing where the file does not exist."""
    try:
        return [line.split() for line in Path(name).read_text(encoding="utf-8", errors="replace").splitlines()]
    except OSError:
        return []


def _name_servers() -> list[str]:
    return [row[1] for name in RESOLVER_FILES for row in _rows(name) if len(row) > 1 and row[0] == "nameserver"]


def _default_gateways() -> list[str]:
    return [
        str(ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(row[2]), "little")))
        for row in _rows(ROUTES_FILE)
        if len(row) > 2 and row[1] == "00000000" and row[2] != "00000000"
    ]


def _own_addresses() -> list[str]:
    """Every IPv4 address of this host. The kernel writes the address, then what it is."""
    found, address = [], ""
    for row in _rows(OWN_ADDRESSES_FILE):
        if row[:1] == ["|--"]:
            address = row[1]
        elif row == ["/32", "host", "LOCAL"]:
            found.append(address)
    return found


def neighbours() -> list[tuple[str, str]]:
    """(IP address, MAC address) of the hosts on the networks of the SOC that it has just talked to."""
    return [(row[0], row[3]) for row in _rows(NEIGHBOURS_FILE)[1:] if len(row) > 3]


def device_addresses(device: SoarDevice) -> list[str]:
    facts = json.loads(device.facts_json or "{}")
    return [device.address, *facts.get("addresses", [])]


def protected_networks(db) -> list[Protected]:
    """Hosts that no action may target, with the reason shown to the user."""
    protected = _networks(configured_targets(), "listed in SOAR_PROTECTED_TARGETS")
    protected += _networks(_default_gateways(), "gateway of the SOC")
    protected += _networks(_name_servers(), "DNS server of the SOC")
    for device in db.query(SoarDevice).order_by(SoarDevice.id).all():
        protected += _networks(device_addresses(device), f"address of {device.name}")
    protected += _networks(_own_addresses(), "address of this SOC")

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
        raise PolicyError("Write one IPv4 address: no name, network or IPv6 address.") from exc
    if (
        address.is_loopback
        or address.is_multicast
        or address.is_link_local
        or address.is_unspecified
        or address.is_reserved
    ):
        raise PolicyError(f"{address} is a special address, not a host.")
    return address


def protection(address: str, protected: Iterable[Protected]) -> Protected | None:
    """What protects an address, if anything does."""
    try:
        wanted = ipaddress.IPv4Address(address)
    except ValueError:
        return None
    return next((item for item in protected if wanted in item.network), None)


def check_target(value: str, protected: Iterable[Protected]) -> str:
    """The address, if an action may target it."""
    address = str(single_address(value))
    if item := protection(address, protected):
        raise PolicyError(f"{address} is protected: {item.reason}.")
    return address
