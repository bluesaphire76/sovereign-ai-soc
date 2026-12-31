"""The addresses in the alert of an incident, and how far to trust them.

The fields hold what a decoder read in a log line, and whoever causes the alert
writes a part of that line. Someone who logs in as "x from 198.51.100.9 port 22"
makes Wazuh take 198.51.100.9 for the source, and could have an address of
others blocked. The real one is still in the line, but in no field.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Mapping

from detection_matching import field_values
from models import Incident


ROLES = {"Source": "src_ip", "Destination": "dest_ip", "Host": "ip"}

# Not the version of a program, as in Chrome/130.0.0.0.
_IN_TEXT = re.compile(
    r"(?<![\w.])(?<!\w/)\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)"
    r"|(?<![\w:.])[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]{1,41}"
)


def _address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def listed(addresses: list[str], most: int = 5) -> str:
    more = f" and {len(addresses) - most} more" if len(addresses) > most else ""
    return ", ".join(addresses[:most]) + more


def read_alert(incident: Incident | None) -> dict[str, Any]:
    try:
        alert = json.loads(incident.raw_alert or "{}") if incident else {}
    except json.JSONDecodeError:
        return {}
    return alert if isinstance(alert, dict) else {}


def alert_addresses(alert: Mapping[str, Any]) -> dict[str, str]:
    """Every address in the fields of the alert, with its role."""
    found: dict[str, str] = {}
    for role, field in ROLES.items():
        for value in field_values(alert, field):
            # Anything can be here, also text: only an address goes on.
            if address := _address(value.strip().partition("%")[0]):
                found.setdefault(str(address), role)
    return found


def _only_in_the_log_line(alert: Mapping[str, Any]) -> list[str]:
    line = alert.get("full_log")
    if not isinstance(line, str) or line.lstrip().startswith("{"):
        return []  # In JSON nobody can write outside of their own field.
    fields = alert_addresses(alert)
    found = set()
    for match in _IN_TEXT.finditer(line):
        address = _address(match[0].rstrip(".:"))
        if address is None:
            continue
        name = str(address)
        if line.endswith("from ", 0, match.start()):
            # This says who connected, and it can be the host itself: a tunnel, or one of its users.
            explained = fields.get(name) == "Source"
        else:
            explained = name in fields or address.is_loopback or address.is_unspecified
        if not explained:
            found.add(name)
    return sorted(found)


def address_doubts(incident: Incident, target: str) -> list[str]:
    """What the person who decides has to know about the address of a request."""
    alert = read_alert(incident)
    doubts = []
    if target not in alert_addresses(alert):
        doubts.append(f"{target} is not in the fields of the alert of incident #{incident.id}.")
    if others := [address for address in _only_in_the_log_line(alert) if address != target]:
        doubts.append(
            f"The log line of incident #{incident.id} also has {listed(others)}. An attacker can write a false "
            "address in it: read the line before you decide."
        )
    return doubts
