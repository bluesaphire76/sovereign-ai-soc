"""SOAR executor: reads the network devices and does the approved actions.

It runs as its own user (systemd/ai-soc-soar-executor.service). The key and the
passwords of the devices are readable by this process only, not by the API.
"""

from __future__ import annotations

import faulthandler
import logging
import os
import select
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import paramiko  # noqa: E402
import psycopg2  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from psycopg2.extensions import POLL_OK, POLL_READ, set_wait_callback  # noqa: E402

from database import SessionLocal  # noqa: E402
from models import SoarDevice  # noqa: E402
from soar.drivers import DRIVERS, Connection, Driver  # noqa: E402
from soar.executor import SoarExecutor  # noqa: E402
from soar.skills import get_skill  # noqa: E402


POLL_SECONDS = 2
# After a failure, so that the same error does not fill the log.
PAUSE_SECONDS = 30
DATABASE_SECONDS = 30
# Every wait has a limit of its own. If one does not hold, the process stops,
# writes where it was, and systemd starts it again.
STUCK_SECONDS = 300
CREDENTIAL_NAME = "ai-soc-soar.device-{id}"


def load_or_create_key(folder: Path) -> paramiko.Ed25519Key:
    """The SSH key of the SOC. It never leaves this folder."""
    path = folder / "id_ed25519"
    if not path.exists():
        content = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
        )
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(content)
    return paramiko.Ed25519Key.from_private_key_file(str(path))


def stored_credential(device_id: int) -> str | None:
    folder = os.getenv("CREDENTIALS_DIRECTORY")
    path = Path(folder) / CREDENTIAL_NAME.format(id=device_id) if folder else None
    return path.read_text(encoding="utf-8").strip() if path and path.is_file() else None


def driver_factory(key: paramiko.PKey):
    def open_driver(device: SoarDevice) -> Driver:
        skill = get_skill(device.skill)
        secret = key if skill.login == "ssh_key" else stored_credential(device.id)
        return DRIVERS[device.skill](
            Connection(
                address=device.address, port=device.port, username=device.username, identity=device.identity,
                secret=secret,
            )
        )

    return open_driver


def wait_for_database(connection) -> None:
    """A database that hangs must look like one that is away: the executor still has ports to turn on.

    psycopg2 has no limit of its own for an answer.
    """
    while (state := connection.poll()) != POLL_OK:
        reads, writes = ([connection], []) if state == POLL_READ else ([], [connection])
        if not any(select.select(reads, writes, [], DATABASE_SECONDS)):
            raise psycopg2.OperationalError(f"no answer in {DATABASE_SECONDS} seconds")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    folder = os.getenv("STATE_DIRECTORY")
    if not folder:
        sys.exit("STATE_DIRECTORY is not set: start this process with its systemd unit.")
    key = load_or_create_key(Path(folder))
    set_wait_callback(wait_for_database)
    executor = SoarExecutor(
        SessionLocal,
        driver_factory(key),
        public_key=f"{key.get_name()} {key.get_base64()} ai-soc",
        on_progress=lambda: faulthandler.dump_traceback_later(STUCK_SECONDS, exit=True),
    )
    logging.getLogger("soar.executor").info("started")
    while True:
        time.sleep(POLL_SECONDS if executor.tick() else PAUSE_SECONDS)


if __name__ == "__main__":
    main()
