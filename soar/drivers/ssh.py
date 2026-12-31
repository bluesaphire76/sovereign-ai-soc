"""SSH with a pinned host key: the SOC never logs in to a device it does not recognize."""

from __future__ import annotations

import logging
import socket
import time
from contextlib import contextmanager
from typing import Iterator

import paramiko

from .base import ANSWER_SECONDS, CONNECT_SECONDS, MAX_ANSWER_BYTES, Connection, DeviceError, IdentityChanged


# Failures reach the user through DeviceError; paramiko would log a traceback for each.
logging.getLogger("paramiko").setLevel(logging.CRITICAL)


@contextmanager
def device_errors(address: str) -> Iterator[None]:
    try:
        yield
    except paramiko.AuthenticationException as exc:
        raise DeviceError("The device refused the login of the SOC.") from exc
    except paramiko.SSHException as exc:
        raise DeviceError(f"SSH problem: {exc}") from exc
    except (OSError, EOFError) as exc:
        raise DeviceError(f"{address} does not answer: {exc or type(exc).__name__}") from exc


def _handshake(connection: Connection) -> tuple[paramiko.Transport, str]:
    sock = socket.create_connection((connection.address, connection.port), CONNECT_SECONDS)
    transport = paramiko.Transport(sock)
    try:
        transport.start_client(timeout=CONNECT_SECONDS)
        key = transport.get_remote_server_key()
    except BaseException:
        transport.close()
        raise
    return transport, f"{key.get_name()} {key.fingerprint}"


def read_host_key(connection: Connection) -> str:
    with device_errors(connection.address):
        transport, identity = _handshake(connection)
        transport.close()
    return identity


def login(connection: Connection, *, asks_in_shell: bool = False) -> paramiko.Transport:
    """A session with the confirmed device.

    `asks_in_shell`: some switches let anyone open the shell and ask for user
    and password there. The password is then sent by the driver.
    """
    if not connection.identity:
        raise DeviceError("The key of the device has not been confirmed.")
    if connection.secret is None:
        raise DeviceError("The SOC has no credentials for this device.")
    with device_errors(connection.address):
        transport, identity = _handshake(connection)
        try:
            if identity != connection.identity:
                raise IdentityChanged(identity)
            transport.auth_timeout = CONNECT_SECONDS
            if isinstance(connection.secret, paramiko.PKey):
                transport.auth_publickey(connection.username or "", connection.secret)
            elif asks_in_shell:
                try:
                    transport.auth_none(connection.username or "")
                except paramiko.BadAuthenticationType:
                    transport.auth_password(connection.username or "", connection.secret)
            else:
                transport.auth_password(connection.username or "", connection.secret)
        except BaseException:
            transport.close()
            raise
    return transport


def run(transport: paramiko.Transport, command: str) -> str:
    """The output of one command."""
    with device_errors(transport.getpeername()[0]):
        channel = transport.open_session(timeout=CONNECT_SECONDS)
        try:
            channel.settimeout(ANSWER_SECONDS)
            channel.set_combine_stderr(True)
            channel.exec_command(command)
            deadline = time.monotonic() + ANSWER_SECONDS
            output = b""
            while chunk := channel.recv(65_536):
                output += chunk
                if len(output) > MAX_ANSWER_BYTES or time.monotonic() > deadline:
                    raise DeviceError("The answer of the device is too long.")
        finally:
            channel.close()
    return output.decode("utf-8", "replace").replace("\r", "").strip()
