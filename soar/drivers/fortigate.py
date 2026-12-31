"""FortiOS through its REST API, with the certificate of the firewall pinned."""

from __future__ import annotations

import hashlib
import http.client
import json
import socket
import ssl
from typing import Any

from .base import (
    ANSWER_SECONDS,
    CONNECT_SECONDS,
    MAX_ANSWER_BYTES,
    DeviceError,
    DeviceUnavailable,
    Driver,
    IdentityChanged,
    Plan,
    normalize_mac,
    time_limit,
)


class FortiGateDriver(Driver):
    def _connect(self) -> tuple[http.client.HTTPSConnection, str]:
        # The certificate is compared with the one an administrator confirmed:
        # a FortiGate normally shows a self-signed one, which no CA can vouch for.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(
            self.connection.address, self.connection.port, timeout=CONNECT_SECONDS, context=context
        )
        try:
            connection.connect()
        except OSError as exc:
            raise DeviceUnavailable(f"{self.connection.address} does not answer: {exc}") from exc
        connection.sock.settimeout(ANSWER_SECONDS)
        certificate = connection.sock.getpeercert(binary_form=True)
        return connection, f"certificate SHA256:{hashlib.sha256(certificate).hexdigest()}"

    def identity(self) -> str:
        connection, identity = self._connect()
        connection.close()
        return identity

    def _call(self, path: str, body: dict[str, Any] | None = None) -> Any:
        if not self.connection.identity:
            raise DeviceUnavailable("The certificate of the device has not been confirmed.")
        if not self.connection.secret:
            raise DeviceUnavailable("The SOC has no credentials for this device.")
        connection, identity = self._connect()
        sock = connection.sock
        try:
            if identity != self.connection.identity:
                raise IdentityChanged(identity)
            with time_limit(lambda: sock.shutdown(socket.SHUT_RDWR)):
                connection.request(
                    "GET" if body is None else "POST",
                    f"/api/v2/monitor/{path}",
                    body=None if body is None else json.dumps(body),
                    headers={
                        "Authorization": f"Bearer {self.connection.secret}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                )
                response = connection.getresponse()
                text = response.read(MAX_ANSWER_BYTES)
        except (OSError, http.client.HTTPException) as exc:
            raise DeviceUnavailable(f"{self.connection.address} does not answer: {exc}") from exc
        finally:
            connection.close()
        if response.status in {401, 403}:
            raise DeviceUnavailable("The firewall refused the token of the SOC, or its profile lacks a permission.")
        try:
            answer = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DeviceError(f"Unexpected answer to {path} (HTTP {response.status}).") from exc
        if response.status != 200 or answer.get("status") != "success":
            raise DeviceError(f"The firewall refused {path} (HTTP {response.status}).")
        return answer

    def facts(self) -> dict[str, Any]:
        answer = self._call("system/status")
        results = answer.get("results", {})
        return {
            "name": results.get("hostname"),
            "model": results.get("model_name") and f"{results['model_name']} {results.get('model_number', '')}".strip(),
            "version": f"FortiOS {answer.get('version')}",
            "addresses": [],
        }

    def _arp(self) -> list[dict[str, Any]]:
        return self._call("network/arp").get("results", [])

    def find_host(self, address: str, mac: str | None) -> dict[str, Any] | None:
        for row in self._arp():
            if row.get("ip") == address:
                return {"mac": normalize_mac(row.get("mac")), "port": row.get("interface"), "name": None}
        return None

    def addresses_of(self, mac: str) -> list[str]:
        return [row["ip"] for row in self._arp() if normalize_mac(row.get("mac")) == mac]

    def plan(self, action: str, target: str, minutes: int, mac: str | None) -> Plan:
        plan = Plan(
            steps=[f"The firewall puts {target} in quarantine for {minutes} minutes and refuses its sessions."]
        )
        if self.is_active(action, target, None):
            plan.warnings.append(f"{target} is already in quarantine.")
        return plan

    def apply(self, action: str, target: str, minutes: int, place: str | None) -> None:
        self._call("user/banned/add_users", {"ip_addresses": [target], "expiry": minutes * 60})

    def is_active(self, action: str, target: str, place: str | None) -> bool:
        return any(target in map(str, row.values()) for row in self._call("user/banned").get("results", []))

    def undo(self, action: str, target: str, place: str | None) -> None:
        # The quarantine also ends by itself, and there would be nothing to clear.
        if self.is_active(action, target, place):
            self._call("user/banned/clear_users", {"ip_addresses": [target]})
