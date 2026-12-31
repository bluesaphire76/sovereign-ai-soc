"""The process that talks to the network devices: its key, its passwords and its database."""

import os
import socket
import stat

import psycopg2
import pytest
from psycopg2.extensions import POLL_OK, POLL_READ, POLL_WRITE

from workers import soar_executor as worker


def test_the_key_is_created_once_and_only_its_owner_reads_it(tmp_path):
    key = worker.load_or_create_key(tmp_path)
    assert worker.load_or_create_key(tmp_path).get_base64() == key.get_base64()
    assert stat.S_IMODE(os.stat(tmp_path / "id_ed25519").st_mode) == 0o600


def test_the_password_of_a_device_comes_from_systemd(tmp_path, monkeypatch):
    (tmp_path / "ai-soc-soar.device-3").write_text("a password\n", encoding="utf-8")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert worker.stored_credential(3) == "a password" and worker.stored_credential(4) is None
    monkeypatch.delenv("CREDENTIALS_DIRECTORY")
    assert worker.stored_credential(3) is None


def test_it_does_not_start_without_a_folder_for_the_key(monkeypatch):
    monkeypatch.delenv("STATE_DIRECTORY", raising=False)
    with pytest.raises(SystemExit, match="systemd unit"):
        worker.main()


class Connection:
    """A connection to PostgreSQL that is waiting for one thing after the other."""

    def __init__(self, sock, *states):
        self.sock, self.states = sock, list(states)

    def fileno(self):
        return self.sock.fileno()

    def poll(self):
        return self.states.pop(0)


def test_a_database_that_hangs_looks_like_one_that_is_away(monkeypatch):
    monkeypatch.setattr(worker, "DATABASE_SECONDS", 0.1)
    ours, theirs = socket.socketpair()
    with ours, theirs:
        with pytest.raises(psycopg2.OperationalError, match="no answer"):
            worker.wait_for_database(Connection(ours, POLL_WRITE, POLL_READ))
        theirs.send(b"an answer")
        worker.wait_for_database(Connection(ours, POLL_WRITE, POLL_READ, POLL_OK))
