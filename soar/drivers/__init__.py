"""One driver per skill: the only code that talks to a network device.

Only the executor uses them, because only the executor holds the credentials.
"""

from __future__ import annotations

from .base import Connection, DeviceError, DeviceUnavailable, Driver, IdentityChanged, Plan
from .cisco_smb import CiscoSmbDriver
from .fortigate import FortiGateDriver
from .mikrotik import MikroTikDriver


DRIVERS: dict[str, type[Driver]] = {
    "cisco_smb": CiscoSmbDriver,
    "fortigate": FortiGateDriver,
    "mikrotik": MikroTikDriver,
}

__all__ = ["DRIVERS", "Connection", "DeviceError", "DeviceUnavailable", "Driver", "IdentityChanged", "Plan"]
