from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


CONNECT_SECONDS = 8
ANSWER_SECONDS = 20
MAX_ANSWER_BYTES = 2_000_000

_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


class DeviceError(Exception):
    """The device cannot be used now. The message is shown to the user."""


class IdentityChanged(DeviceError):
    """The device shows a key or certificate that no administrator confirmed."""

    def __init__(self, seen: str) -> None:
        super().__init__("The device shows a different key or certificate from the one confirmed.")
        self.seen = seen


@dataclass(frozen=True)
class Connection:
    address: str
    port: int
    username: str | None = None
    # The confirmed key or certificate; without it only identity() works.
    identity: str | None = None
    # A paramiko key, a password or an API token, depending on the skill.
    secret: Any = field(default=None, repr=False)


@dataclass
class Plan:
    """What an action would do now, found without changing anything."""

    steps: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # Where on the device the action takes place, when it depends on the target.
    place: str | None = None

    @property
    def ok(self) -> bool:
        return not self.problems


def normalize_mac(value: str | None) -> str | None:
    """aa:bb:cc:dd:ee:ff, or None when the value is not a MAC address."""
    digits = re.sub(r"[^0-9a-f]", "", str(value or "").lower())
    mac = ":".join(digits[i : i + 2] for i in range(0, 12, 2)) if len(digits) == 12 else ""
    return mac if _MAC.fullmatch(mac) and mac != "00:00:00:00:00:00" else None


class Driver(ABC):
    # True when plan() needs the MAC address of the target, read from a router now.
    # An old inventory entry would isolate whoever has that MAC address today.
    needs_mac = False

    def __init__(self, connection: Connection) -> None:
        self.connection = connection

    def __enter__(self) -> "Driver":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        """Release the connection."""

    @abstractmethod
    def identity(self) -> str:
        """The key or certificate the device shows, read without logging in."""

    @abstractmethod
    def facts(self) -> dict[str, Any]:
        """name, model, version and addresses."""

    @abstractmethod
    def find_host(self, address: str, mac: str | None) -> dict[str, Any] | None:
        """mac, port and name of a host, as far as this device knows them."""

    @abstractmethod
    def plan(self, action: str, target: str, minutes: int, mac: str | None) -> Plan:
        """Check an action without doing it."""

    @abstractmethod
    def apply(self, action: str, target: str, minutes: int, place: str | None) -> None:
        """Do it."""

    @abstractmethod
    def is_active(self, action: str, target: str, place: str | None) -> bool:
        """Read back from the device whether the action is in force."""

    @abstractmethod
    def undo(self, action: str, target: str, place: str | None) -> None:
        """End it. Safe to repeat, also when the action was never done."""
