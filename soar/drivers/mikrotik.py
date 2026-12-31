"""RouterOS over SSH with a read-only user.

The driver has no command that changes the router: the router downloads the
block list by itself (soar/mikrotik_setup.py) and the SOC reads the result.

The conditions after `where` are written for RouterOS 7.18. There a list does not
say which rows are disabled or invalid, so the router has to leave them out, and
a MAC address is found only in capital letters.
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from soar.mikrotik_setup import BLOCK_LIST, MARK, MINIMUM_VERSION, PROTECTED_LIST

from .base import DeviceError, Driver, Plan, normalize_mac
from .ssh import login, read_host_key, run


_IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}")

# The chain, the action and the jump target of the rules that make a block effective.
RULES = {
    ("prerouting", "jump", "soc-block-from"),
    ("prerouting", "jump", "soc-block-to"),
    ("soc-block-from", "return", None),
    ("soc-block-from", "drop", None),
    ("soc-block-to", "return", None),
    ("soc-block-to", "drop", None),
}


class MikroTikDriver(Driver):
    _transport = None

    def close(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    def identity(self) -> str:
        return read_host_key(self.connection)

    def _run(self, command: str) -> str:
        if self._transport is None:
            self._transport = login(self.connection)
        return run(self._transport, self.connection.address, command)

    def _read(self, path: str, where: str = "") -> Any:
        condition = f" where {where}" if where else ""
        answer = self._run(
            f":put [:serialize to=json options=json.no-string-conversion value=[{path}/print as-value{condition}]]"
        )
        try:
            return json.loads(answer)
        except json.JSONDecodeError as exc:
            raise DeviceError(f"Unexpected answer to {path}: {answer[:200]}") from exc

    def facts(self) -> dict[str, Any]:
        version = self._run(":put [/system/resource/get version]")
        number = re.match(r"(\d+)\.(\d+)", version)
        if number is None:
            raise DeviceError(f"This does not look like RouterOS: {version[:200]}")
        if (int(number[1]), int(number[2])) < MINIMUM_VERSION:
            needed = ".".join(map(str, MINIMUM_VERSION))
            raise DeviceError(f"RouterOS {version} is too old: the SOC needs {needed} or later.")
        return {
            "name": self._read("/system/identity")["name"],
            "model": self._read("/system/resource")["board-name"],
            "version": f"RouterOS {version}",
            "addresses": [row["address"].split("/")[0] for row in self._read("/ip/address")],
        }

    def find_host(self, address: str, mac: str | None) -> dict[str, Any] | None:
        address = str(ipaddress.IPv4Address(address))
        arp = next(
            (
                row
                for row in self._read("/ip/arp", f"address={address} and !disabled")
                if normalize_mac(row.get("mac-address"))
            ),
            {},
        )
        mac = normalize_mac(arp.get("mac-address")) or normalize_mac(mac)
        lease = next(iter(self._read("/ip/dhcp-server/lease", f"address={address}")), {})
        bridge = (
            next(iter(self._read("/interface/bridge/host", f"mac-address={mac.upper()} and !local")), {}) if mac else {}
        )
        port = bridge.get("on-interface") or arp.get("interface")
        if not port and not lease:
            return None
        return {"mac": mac, "port": port, "name": lease.get("host-name") or lease.get("comment")}

    def addresses_of(self, mac: str) -> list[str]:
        where = f"mac-address={mac.upper()}"
        if self._read("/interface", where):
            return [self.connection.address]
        rows = self._read("/ip/arp", where) + self._read("/ip/dhcp-server/lease", where)
        # A lease can have the name of a pool in the place of its address. The one in use is in active-address.
        found = {row.get(key, "") for row in rows for key in ("address", "active-address")}
        return sorted(address for address in found if _IPV4.fullmatch(address))

    def _rules_in_force(self) -> bool:
        rules = self._read("/ip/firewall/raw", f'comment="{MARK}" and !disabled and !invalid')
        return RULES <= {(rule["chain"], rule["action"], rule.get("jump-target")) for rule in rules}

    def _listed(self, name: str) -> list[str]:
        return [row["address"] for row in self._read("/ip/firewall/address-list", f"list={name} and !disabled")]

    def plan(self, action: str, target: str, minutes: int, mac: str | None) -> Plan:
        address = ipaddress.IPv4Address(target)
        plan = Plan()
        if not self._rules_in_force():
            plan.problems.append(
                "The router does not have the rules that make a block effective. Run the setup script of this device again."
            )
        protected = [ipaddress.IPv4Network(network, strict=False) for network in self._listed(PROTECTED_LIST)]
        if any(address in network for network in protected):
            plan.problems.append(f"The router itself protects {address}: it would ignore the block.")
        if target in self._listed(BLOCK_LIST):
            plan.warnings.append(f"{address} is already in the block list of the router.")

        pattern = f'"^{re.escape(target)}(:|\\$)"'.replace("\\.", "\\\\.")
        count = self._run(
            f":put [/ip/firewall/connection/print count-only where src-address~{pattern} or dst-address~{pattern}]"
        ).split("\n")[-1]
        if not count.isdigit():
            raise DeviceError(f"Unexpected answer about the open connections: {count[:200]}")
        plan.steps = [
            f"The router drops all the traffic from and to {address} for {minutes} minutes.",
            f"It cuts the open connections of {address}: {count} now.",
        ]
        if address.is_private:
            plan.warnings.append(
                f"{address} is inside your network. The router stops only the traffic that crosses it: "
                "hosts on the same segment still reach each other."
            )
        return plan

    def apply(self, action: str, target: str, minutes: int, place: str | None) -> None:
        """Nothing to send: the router reads the list by itself."""

    def is_active(self, action: str, target: str, place: str | None) -> bool:
        return target in self._listed(BLOCK_LIST) and self._rules_in_force()

    def is_gone(self, action: str, target: str, place: str | None) -> bool:
        # Without its rules a block has no effect, but it would come back with them.
        return target not in self._listed(BLOCK_LIST)

    def undo(self, action: str, target: str, place: str | None) -> None:
        """Nothing to send: the router reads the list by itself."""
