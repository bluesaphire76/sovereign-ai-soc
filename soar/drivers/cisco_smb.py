"""Cisco Small Business switches (SG300, SG350, CBS) through their SSH command line."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .base import (
    ANSWER_SECONDS,
    CONNECT_SECONDS,
    MAX_ANSWER_BYTES,
    DeviceError,
    DeviceUnavailable,
    Driver,
    Plan,
    normalize_mac,
    time_limit,
)
from .ssh import device_errors, login, read_host_key


# Terminal codes, and every control character except tab, line feed and escape.
_NOISE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|[\x00-\x08\x0b-\x1a\x1c-\x1f\x7f]")
_PROMPT = re.compile(r"(?:^|\n)([\w.\-]+)(\([\w\-]+\))?([>#])\s*$")
_LOGIN = re.compile(r"(User ?Name|Password):\s*$", re.IGNORECASE)
_PORT = re.compile(r"(fa|gi|te|xg|tw|fo)\d+(/\d+)*", re.IGNORECASE)
# In a pattern that starts at every line, \s would run through all the empty lines after each one.
_MAC_ROW = re.compile(
    r"^[ \t]*\d+[ \t]+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})[ \t]+(\S+)[ \t]+\w+", re.IGNORECASE | re.MULTILINE
)
_ARP_ROW = re.compile(r"\s(\d{1,3}(?:\.\d{1,3}){3})\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s", re.IGNORECASE)


class CiscoSmbDriver(Driver):
    needs_mac = True
    _transport = None
    _channel = None

    def close(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = self._channel = None

    def identity(self) -> str:
        return read_host_key(self.connection)

    # --- the shell ---------------------------------------------------------

    def _read_until(self, *patterns: re.Pattern[str], after: str = "") -> tuple[str, re.Match[str]]:
        """What the switch writes after `after`, up to one of the patterns."""
        text = ""
        while len(text) < MAX_ANSWER_BYTES:
            chunk = self._channel.recv(65_536)
            if not chunk:
                raise DeviceUnavailable("The switch closed the session.")
            text = _NOISE.sub("", text + chunk.decode("utf-8", "replace"))
            _, found, answer = text.partition(after) if after else ("", True, text)
            for pattern in patterns if found else ():
                if match := pattern.search(answer):
                    return answer, match
        raise DeviceError("The answer of the switch is too long.")

    def _open(self) -> None:
        self._transport = login(self.connection, asks_in_shell=True)
        with device_errors(self.connection.address), time_limit(self._transport.close):
            self._channel = self._transport.open_session(timeout=CONNECT_SECONDS)
            self._channel.settimeout(ANSWER_SECONDS)
            self._channel.get_pty("vt100", width=250, height=100)
            self._channel.invoke_shell()
            sent = []
            while True:
                _, match = self._read_until(_PROMPT, _LOGIN)
                if match.re is _PROMPT:
                    break
                asked = match[1].lower().replace(" ", "")
                if asked in sent:
                    raise DeviceUnavailable("The device refused the login of the SOC.")
                sent.append(asked)
                answer = self.connection.secret if asked == "password" else self.connection.username
                self._channel.sendall(f"{answer}\n".encode())
        if match[3] != "#":
            raise DeviceUnavailable("The user of the SOC needs privilege level 15 on the switch.")
        self._run("terminal datadump")

    def _run(self, command: str) -> str:
        """The output of one command, without its echo and the prompt."""
        if self._channel is None:
            self._open()
        with device_errors(self.connection.address), time_limit(self._transport.close):
            self._channel.sendall(f"{command}\n".encode())
            # The first prompt after the echo of the command ends the answer.
            answer, prompt = self._read_until(_PROMPT, after=command)
        output = answer[: prompt.start()].strip("\n")
        if re.search(r"^[ \t]*% ", output, re.MULTILINE):
            raise DeviceError(f"The switch refused '{command}': {output.strip()[:200]}")
        return output

    # --- readings ----------------------------------------------------------

    def facts(self) -> dict[str, Any]:
        system = dict(
            (key.strip(), value.strip())
            for key, _, value in (line.partition(":") for line in self._run("show system").splitlines())
            if value.strip()
        )
        version = re.search(r"(?:SW version|Version:)\s+(\S+)", self._run("show version"))
        return {
            "name": system.get("System Name"),
            "model": system.get("System Description"),
            "version": f"Firmware {version[1]}" if version else None,
            "addresses": [],
        }

    def _macs(self, condition: str) -> list[tuple[str, str]]:
        """(MAC address, port) pairs of the address table."""
        rows = _MAC_ROW.findall(self._run(f"show mac address-table {condition}"))
        return [(mac.lower(), port) for mac, port in rows]

    def _arp(self) -> list[tuple[str, str]]:
        """(IP address, MAC address) pairs, only of the network where the switch has its own address."""
        return [(ip, mac.lower()) for ip, mac in _ARP_ROW.findall(self._run("show arp") + "\n")]

    def addresses_of(self, mac: str) -> list[str]:
        return [ip for ip, found in self._arp() if found == mac]

    def find_host(self, address: str, mac: str | None) -> dict[str, Any] | None:
        address = str(ipaddress.IPv4Address(address))
        mac = normalize_mac(mac) or dict(self._arp()).get(address)
        if mac is None:
            return None
        port = next((port for found, port in self._macs(f"address {mac}") if found == mac), None)
        return {"mac": mac, "port": port, "name": None} if port else None

    # --- isolating a port --------------------------------------------------

    def plan(self, action: str, target: str, minutes: int, mac: str | None) -> Plan:
        plan = Plan()
        host = self.find_host(target, mac)
        if host is None:
            plan.problems.append(
                f"The switch does not know where {target} is connected. "
                "It only knows hosts that sent traffic in the last minutes."
            )
            return plan

        port = host["port"]
        plan.place, plan.mac = port, host["mac"]
        if not _PORT.fullmatch(port):
            plan.problems.append(f"{target} is reached through {port}, which is not the port of a single host.")
            return plan
        others = {found for found, _ in self._macs(f"interface {port}")} - {host["mac"]}
        if others:
            plan.problems.append(
                f"Port {port} leads to {len(others) + 1} hosts: it goes to another switch, an access point or a router."
            )
        try:
            neighbours = self._run(f"show lldp neighbors {port}")
        except DeviceUnavailable:
            raise
        except DeviceError:
            # The host writes its name in this table: what it writes must not stop its isolation.
            plan.warnings.append(f"The switch did not tell whether port {port} leads to network equipment (LLDP).")
        else:
            if re.search(rf"^[ \t]*{re.escape(port)}[ \t]+\S", neighbours, re.IGNORECASE | re.MULTILINE):
                plan.warnings.append(f"The device on port {port} announces itself as network equipment (LLDP).")
        plan.steps = [
            f"The switch shuts down port {port} for {minutes} minutes: {target} ({host['mac']}) loses the whole network.",
            f"When the time is over, the SOC turns port {port} on again.",
        ]
        return plan

    def _configure(self, port: str | None, command: str) -> None:
        if not port or not _PORT.fullmatch(port):
            raise DeviceError(f"'{port}' is not a port of the switch.")
        for line in ("configure terminal", f"interface {port}", command, "end"):
            self._run(line)

    def apply(self, action: str, target: str, minutes: int, place: str | None) -> None:
        self._configure(place, "shutdown")

    def is_active(self, action: str, target: str, place: str | None) -> bool:
        if not place or not _PORT.fullmatch(place):
            return False
        output = self._run(f"show interfaces configuration {place}")
        row = re.search(rf"^[ \t]*{re.escape(place)}[ \t].*?\b(Up|Down)\b", output, re.IGNORECASE | re.MULTILINE)
        if row is None:
            raise DeviceError(f"Unexpected answer about port {place}: {output.strip()[:200]}")
        return row[1].lower() == "down"

    def undo(self, action: str, target: str, place: str | None) -> None:
        if place:
            self._configure(place, "no shutdown")
