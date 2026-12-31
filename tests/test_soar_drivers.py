"""Skills and drivers, against simulated devices that answer like the real ones."""

import hashlib
import http.server
import io
import json
import re
import socket
import ssl
import subprocess
import threading
import time
from contextlib import suppress

import paramiko
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from soar.drivers import DRIVERS, Connection, DeviceError, DeviceUnavailable, IdentityChanged
from soar.drivers.base import Driver, normalize_mac, plain
from soar.drivers.cisco_smb import CiscoSmbDriver
from soar.drivers.fortigate import FortiGateDriver
from soar.drivers.mikrotik import MikroTikDriver
from soar.mikrotik_setup import MARK, removal_script, setup_script
from soar.skills import SKILLS_FOLDER, get_skill, list_skills, read_skill


HOST = "203.0.113.50"
MAC = "aa:bb:cc:dd:ee:07"
SECRET = "a password"


# --- skills --------------------------------------------------------------------


def test_every_skill_has_a_driver_and_only_actions_with_an_end():
    assert {skill.key for skill in list_skills()} == set(DRIVERS) == {"cisco_smb", "fortigate", "mikrotik"}
    for skill in list_skills():
        assert issubclass(DRIVERS[skill.key], Driver)
        for action in skill.actions:
            assert action.minutes.max <= 1440 and action.ends


def test_fortigate_is_ready_but_off_until_someone_turns_it_on(monkeypatch):
    monkeypatch.delenv("SOAR_ENABLED_SKILLS", raising=False)
    assert get_skill("fortigate").enabled is False
    assert get_skill("mikrotik").enabled and get_skill("cisco_smb").enabled
    monkeypatch.setenv("SOAR_ENABLED_SKILLS", "other, fortigate")
    assert get_skill("fortigate").enabled is True


@pytest.mark.parametrize(
    "change",
    [
        ("max: 1440", "max: 100000"),  # no action without a real end
        ("max_active: 20", "max_active: 5000"),
        ("key: block_ip", "key: block_ip\n    command: /system reset"),  # no field for commands
        ("key: mikrotik", "key: other"),
    ],
)
def test_a_manifest_cannot_ask_for_more_than_the_code_allows(tmp_path, change):
    text = (SKILLS_FOLDER / "mikrotik" / "SKILL.md").read_text(encoding="utf-8")
    assert change[0] in text
    path = tmp_path / "mikrotik" / "SKILL.md"
    path.parent.mkdir()
    path.write_text(text.replace(*change, 1), encoding="utf-8")
    with pytest.raises(ValueError):
        read_skill(path)


@pytest.mark.parametrize(
    "value, expected",
    [("AA-BB-CC-DD-EE-07", MAC), ("aabb.ccdd.ee07", MAC), (MAC, MAC), ("00:00:00:00:00:00", None), ("gi7", None), (None, None)],
)
def test_normalize_mac(value, expected):
    assert normalize_mac(value) == expected


def test_what_a_device_writes_is_safe_to_store_and_to_show():
    message = str(DeviceError("SSH problem: \x00\x1b[31m\u202e\ud800banner\n" + "x" * 1000))
    assert message.isprintable() and message.startswith("SSH problem: ") and len(message) <= 500
    assert plain({"names": ["edge\x00", "Zürich"], "count": 3}) == {"names": ["edge ", "Zürich"], "count": 3}


# --- an SSH server that plays the device --------------------------------------------


class SshDevice(paramiko.ServerInterface):
    """`shell` plays an interactive command line, `commands` answers single commands.

    `frozen`: the device lets the SOC in, then stops answering without closing the connection.
    """

    def __init__(self, *, commands=None, shell=None, password=SECRET, key=None, open_shell=False, frozen=False):
        self.commands, self.shell, self.password, self.key, self.open_shell = commands, shell, password, key, open_shell
        self.frozen = frozen
        self.logins = 0
        self.host_key = paramiko.RSAKey.generate(2048)
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                client, _ = self.socket.accept()
            except OSError:
                return
            transport = paramiko.Transport(client)
            transport.add_server_key(self.host_key)
            try:
                transport.start_server(server=self)
            except (paramiko.SSHException, EOFError, OSError):
                pass  # the client closed the connection first

    def close(self):
        self.socket.close()

    def get_allowed_auths(self, username):
        return "publickey" if self.key else "password"

    def _result(self, accepted):
        self.logins += accepted
        return paramiko.AUTH_SUCCESSFUL if accepted else paramiko.AUTH_FAILED

    def check_auth_none(self, username):
        return self._result(self.open_shell)

    def check_auth_password(self, username, password):
        return self._result(password == self.password)

    def check_auth_publickey(self, username, key):
        return self._result(self.key is not None and key.asbytes() == self.key.asbytes())

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        time.sleep(3 if self.frozen else 0)
        return True

    def check_channel_exec_request(self, channel, command):
        time.sleep(3 if self.frozen else 0)

        def answer():
            with suppress(OSError):  # the client may have gone
                channel.sendall(self.commands(command.decode()))
                channel.send_exit_status(0)
                channel.close()

        # After this method has accepted the command, as a real server does.
        threading.Timer(0.02, answer).start()
        return True

    def check_channel_shell_request(self, channel):
        threading.Thread(target=self.shell, args=(channel,), daemon=True).start()
        return True

    def connection(self, **changes):
        identity = f"{self.host_key.get_name()} {self.host_key.fingerprint}"
        values = {"address": "127.0.0.1", "port": self.port, "username": "soc", "identity": identity, "secret": SECRET}
        return Connection(**{**values, **changes})


class Switch:
    """The command line of a Cisco Small Business switch."""

    def __init__(self, asks_in_shell=False, level="#"):
        self.asks_in_shell, self.level = asks_in_shell, level
        self.down = set()
        self.saved = False
        self.typed = []
        self.table = [(1, MAC, "gi7"), (1, "aa:bb:cc:dd:ee:21", "gi28"), (1, "aa:bb:cc:dd:ee:22", "gi28"), (1, "aa:bb:cc:dd:ee:23", "Po1")]
        self.arp = {HOST: MAC}
        self.neighbours = ["gi28"]
        self.neighbour_name = "lab-sw2"
        self.before_each_answer = ""
        self.message = None  # what it writes by itself, between two commands

    def __call__(self, channel):
        reader = channel.makefile("r")
        if self.asks_in_shell:
            for question, expected in (("User Name:", "soc"), ("Password:", SECRET)):
                channel.sendall(question.encode())
                if reader.readline().strip() != expected:
                    channel.sendall(b"\r\nauthentication failed\r\nUser Name:")
                    return
        mode = port = ""
        channel.sendall(f"\r\n\r\nlab-sw1{self.level}".encode())
        for line in reader:
            command = line.strip()
            self.typed.append(command)
            if self.message:
                channel.sendall(f"\r\n{self.message}\r\n\r\nlab-sw1{mode}{self.level}".encode())
                time.sleep(0.05)
            output = ""
            if command == "configure terminal":
                mode = "(config)"
            elif match := re.fullmatch(r"interface (\S+)", command):
                mode, port = "(config-if)", match[1]
            elif command == "shutdown":
                self.down.add(port)
            elif command == "no shutdown":
                self.down.discard(port)
            elif command == "end":
                mode = ""
            else:
                output = self.answer(command)
            text = f"{command}\n{self.before_each_answer}{output}\nlab-sw1{mode}{self.level}"
            # In small pieces and with the control codes of the real one.
            data = text.replace("\n", "\r\n\x00\x1b[K").encode()
            size = max(60, len(data) // 20)
            for start in range(0, len(data), size):
                channel.sendall(data[start : start + size])

    def answer(self, command):
        if command == "terminal datadump":
            return ""
        if command == "show system":
            return (
                "System Description:                       28-Port Gigabit Managed Switch\n"
                "System Up Time (days,hour:min:sec):       70,03:16:47\nSystem Contact:\n"
                "System Name:                              lab-sw1\nSystem Location:\n"
                "System MAC Address:                       aa:bb:cc:00:00:01\n"
            )
        if command == "show version":
            return "SW version    1.4.11.5 ( date  08-Apr-2020 time  13:21:42 )\nBoot version    1.3.5.06\nHW version    V02\n"
        if command == "show arp":
            rows = "\n".join(f"vlan 1     gi7       {ip:<15}  {mac}  Dynamic" for ip, mac in self.arp.items())
            return f"\nTotal number of entries: 1\n\n  VLAN    Interface     IP address        HW address          status\n{'-' * 70}\n{rows}\n"
        if match := re.fullmatch(r"show mac address-table (address|interface) (\S+)", command):
            rows = [row for row in self.table if match[2] in row]
            body = "\n".join(f"     {vlan}         {mac}      {port}      dynamic" for vlan, mac, port in rows)
            return f"Flags: I - Internal usage VLAN\nAging time is 300 sec\n\n    Vlan          Mac Address         Port       Type\n------------ --------------------- ---------- ----------\n{body}\n"
        if match := re.fullmatch(r"show lldp neighbors (\S+)", command):
            row = f"{match[1]}      aa:bb:cc:00:00:02     gi1       {self.neighbour_name}       B        99" if match[1] in self.neighbours else ""
            return f"System capability legend:\nB - Bridge; R - Router;\n\n  Port        Device ID        Port ID       System Name    Capabilities  TTL\n--------- ----------------- ------------- ----------------- ------------ -----\n{row}\n"
        if match := re.fullmatch(r"show interfaces configuration (\S+)", command):
            state = "Down" if match[1] in self.down else "Up"
            return (
                "                                               Flow    Admin     Back   Mdix\n"
                "Port     Type          Duplex  Speed  Neg      Control  State   Pressure Mode\n"
                "------   ---------     ------  -----  -------- ------- -----    -------- ----\n"
                f"{match[1]}      1G-Copper     Full    1000   Enabled  Off      {state}     Disabled Auto\n"
            )
        return "% Unrecognized command"


@pytest.fixture
def ssh_device():
    opened = []

    def start(**options):
        opened.append(SshDevice(**options))
        return opened[-1]

    yield start
    for device in opened:
        device.close()


# --- Cisco Small Business ----------------------------------------------------------------


@pytest.mark.parametrize("asks_in_shell", [False, True])
def test_cisco_reads_the_switch_and_finds_a_port(ssh_device, asks_in_shell):
    device = ssh_device(shell=Switch(asks_in_shell), open_shell=asks_in_shell)
    with CiscoSmbDriver(device.connection()) as driver:
        assert driver.facts() == {
            "name": "lab-sw1", "model": "28-Port Gigabit Managed Switch", "version": "Firmware 1.4.11.5", "addresses": [],
        }
        assert driver.find_host(HOST, MAC) == {"mac": MAC, "port": "gi7", "name": None}
        assert driver.find_host(HOST, None)["port"] == "gi7"  # from the ARP table of the switch
        assert driver.find_host("203.0.113.99", None) is None
        assert driver.find_host("203.0.113.99", "aa:bb:cc:dd:ee:99") is None


def test_cisco_isolates_a_port_and_turns_it_on_again(ssh_device):
    switch = Switch()
    device = ssh_device(shell=switch)
    with CiscoSmbDriver(device.connection()) as driver:
        plan = driver.plan("isolate_port", HOST, 30, MAC)
        assert plan.ok and plan.place == "gi7" and "gi7" in plan.steps[0]
        assert plan.mac == MAC and driver.addresses_of(MAC) == [HOST] and driver.addresses_of("aa:bb:cc:dd:ee:21") == []
        assert not switch.down
        driver.apply("isolate_port", HOST, 30, "gi7")
        assert switch.down == {"gi7"} and driver.is_active("isolate_port", HOST, "gi7")
        driver.undo("isolate_port", HOST, "gi7")
        driver.undo("isolate_port", HOST, "gi7")
        assert not switch.down and not driver.is_active("isolate_port", HOST, "gi7")
    assert not any(re.search(r"copy|write", command) for command in switch.typed)  # never in the startup configuration


@pytest.mark.parametrize(
    "mac, words",
    [("aa:bb:cc:dd:ee:21", "leads to 2 hosts"), ("aa:bb:cc:dd:ee:23", "not the port of a single host"), ("aa:bb:cc:dd:ee:99", "does not know where")],
)
def test_cisco_refuses_uplinks_groups_and_unknown_hosts(ssh_device, mac, words):
    with CiscoSmbDriver(ssh_device(shell=Switch()).connection()) as driver:
        plan = driver.plan("isolate_port", HOST, 30, mac)
    assert not plan.ok and words in " ".join(plan.problems)


def test_cisco_warns_about_network_equipment_on_the_port(ssh_device):
    switch = Switch()
    switch.neighbours = ["gi7"]
    with CiscoSmbDriver(ssh_device(shell=switch).connection()) as driver:
        assert any("network equipment" in text for text in driver.plan("isolate_port", HOST, 30, MAC).warnings)


def test_cisco_a_host_cannot_avoid_the_isolation_with_its_name(ssh_device):
    switch = Switch()
    switch.neighbours, switch.neighbour_name = ["gi7"], "\n% Invalid input"
    with CiscoSmbDriver(ssh_device(shell=switch).connection()) as driver:
        plan = driver.plan("isolate_port", HOST, 30, MAC)
        assert plan.ok and plan.place == "gi7" and "did not tell" in plan.warnings[0]


def test_cisco_messages_between_two_commands_are_not_answers(ssh_device):
    switch = Switch()
    switch.message = "31-Dec-2026 06:00:00 :%LINK-W-Down:  gi9"
    with CiscoSmbDriver(ssh_device(shell=switch).connection()) as driver:
        assert driver.facts()["version"] == "Firmware 1.4.11.5"
        assert driver.find_host(HOST, None)["port"] == "gi7"


def test_cisco_reads_a_very_long_answer_at_once(ssh_device):
    """The ends of the other actions wait for this one."""
    switch = Switch()
    with CiscoSmbDriver(ssh_device(shell=switch).connection()) as driver:
        driver.facts()
        switch.before_each_answer = "Please wait" + "\n" * 60_000
        started = time.monotonic()
        assert driver.find_host(HOST, MAC)["port"] == "gi7"
        assert not driver.is_active("isolate_port", HOST, "gi7")
        assert time.monotonic() - started < 10


@pytest.mark.parametrize("place", ["gi7\nreload", "gi7 ; reload", "Po1", "", None])
def test_cisco_only_configures_real_ports(ssh_device, place):
    switch = Switch()
    with CiscoSmbDriver(ssh_device(shell=switch).connection()) as driver:
        with pytest.raises(DeviceError):
            driver.apply("isolate_port", HOST, 30, place)
    assert "shutdown" not in switch.typed


def test_cisco_login_problems_are_explained(ssh_device):
    for device, connection in (
        (Switch(asks_in_shell=True), {"secret": "wrong"}), (Switch(), {"secret": "wrong"}),
    ):
        server = ssh_device(shell=device, open_shell=device.asks_in_shell)
        with pytest.raises(DeviceError, match="refused the login"), CiscoSmbDriver(server.connection(**connection)) as driver:
            driver.facts()
    with pytest.raises(DeviceError, match="level 15"), CiscoSmbDriver(ssh_device(shell=Switch(level=">")).connection()) as driver:
        driver.facts()
    with pytest.raises(DeviceError, match="no credentials"), CiscoSmbDriver(ssh_device(shell=Switch()).connection(secret=None)) as driver:
        driver.facts()


# --- identity ------------------------------------------------------------------------------


def test_the_key_is_read_without_logging_in_and_checked_before_the_password(ssh_device):
    device = ssh_device(shell=Switch())
    with CiscoSmbDriver(device.connection(identity=None, secret=None)) as driver:
        assert driver.identity() == device.connection().identity
    with pytest.raises(IdentityChanged) as error, CiscoSmbDriver(device.connection(identity="ssh-rsa SHA256:old")) as driver:
        driver.facts()
    assert error.value.seen == device.connection().identity
    with pytest.raises(DeviceError, match="not been confirmed"), CiscoSmbDriver(device.connection(identity=None)) as driver:
        driver.facts()
    assert device.logins == 0


def test_a_device_that_does_not_answer():
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    with pytest.raises(DeviceError, match="does not answer"), MikroTikDriver(Connection("127.0.0.1", port)) as driver:
        driver.identity()


@pytest.mark.parametrize("driver_class", [CiscoSmbDriver, MikroTikDriver])
def test_a_device_that_freezes_is_left_after_a_while(ssh_device, monkeypatch, driver_class):
    monkeypatch.setattr("soar.drivers.base.ANSWER_SECONDS", 0.3)
    device = ssh_device(shell=Switch(), commands=RouterOs(), frozen=True)
    started = time.monotonic()
    with pytest.raises(DeviceUnavailable, match="stopped answering"), driver_class(device.connection()) as driver:
        driver.facts()
    assert time.monotonic() - started < 2.5


# --- MikroTik --------------------------------------------------------------------------------


class RouterOs:
    """Answers recorded from RouterOS 7.18, for the commands the SOC may send.

    7.18 is the strictest version: its lists do not say which rows are disabled,
    invalid or local, and a MAC address matches only in capital letters.
    """

    FLAGS = {"disabled", "invalid", "local"}

    def __init__(self):
        self.version = "7.18 (stable)"
        self.blocked = []
        self.rules = [
            {"chain": "prerouting", "action": "jump", "jump-target": "soc-block-from"},
            {"chain": "prerouting", "action": "jump", "jump-target": "soc-block-to"},
            {"chain": "soc-block-from", "action": "return"},
            {"chain": "soc-block-from", "action": "drop"},
            {"chain": "soc-block-to", "action": "return"},
            {"chain": "soc-block-to", "action": "drop"},
        ]
        self.leases = [{"address": HOST, "host-name": "laptop", "mac-address": MAC.upper()}]
        self.commands = []

    def print(self, rows, where):
        for condition in where.split(" and ") if where else []:
            key, _, value = condition.partition("=")
            if key.startswith("!"):
                rows = [row for row in rows if not row.get(key[1:])]
            else:
                rows = [row for row in rows if row.get(key) == value.strip('"')]
        return [{key: value for key, value in row.items() if key not in self.FLAGS} for row in rows]

    def __call__(self, command):
        self.commands.append(command)
        if command == ":put [/system/resource/get version]":
            return self.version + "\r\n"
        if "count-only" in command:
            return "3\r\n3\r\n"
        path, where = re.fullmatch(
            r":put \[:serialize to=json options=json\.no-string-conversion value=\[(\S+)/print as-value(?: where (.+))?\]\]", command
        ).groups()
        rows = {
            "/system/identity": {"name": "lab-gateway"},
            "/system/resource": {"board-name": "CHR QEMU Standard PC (i440FX + PIIX, 1996)", "version": self.version},
            "/ip/address": [{"address": "10.99.1.1/24"}, {"address": "10.99.2.1/24"}],
            "/ip/arp": [
                {"address": HOST, "mac-address": "02:00:00:00:00:01", "interface": "ether9", "disabled": True},
                {"address": HOST, "mac-address": MAC.upper(), "interface": "bridge1", "status": "reachable"},
                {"address": "203.0.113.51", "mac-address": MAC.upper(), "interface": "bridge1", "status": "stale"},
            ],
            "/ip/dhcp-server/lease": self.leases,
            "/interface": [{"name": "bridge1", "mac-address": "AA:BB:CC:00:00:01"}],
            "/interface/bridge/host": [
                {"mac-address": MAC.upper(), "on-interface": "ether1", "local": True},
                {"mac-address": MAC.upper(), "on-interface": "ether3"},
            ],
            "/ip/firewall/raw": [{"comment": MARK, **rule} for rule in self.rules],
            "/ip/firewall/address-list": [
                {"address": "10.99.1.0/28", "list": "soc-protected"},
                {"address": "10.99.3.0/28", "list": "soc-protected", "disabled": True},
                *({"address": address, "list": "soc-blocklist"} for address in self.blocked),
            ],
        }[path]
        return json.dumps(self.print(rows, where) if isinstance(rows, list) else rows) + "\r\n"


@pytest.fixture
def router(ssh_device):
    key = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
    )
    secret = paramiko.Ed25519Key.from_private_key(io.StringIO(key.decode()))
    ros = RouterOs()
    device = ssh_device(commands=ros, key=secret)
    with MikroTikDriver(device.connection(secret=secret)) as driver:
        yield ros, driver


def test_mikrotik_reads_the_router_with_its_key(router):
    _, driver = router
    assert driver.facts() == {
        "name": "lab-gateway", "model": "CHR QEMU Standard PC (i440FX + PIIX, 1996)", "version": "RouterOS 7.18 (stable)",
        "addresses": ["10.99.1.1", "10.99.2.1"],
    }
    # The port of the bridge, not the bridge.
    assert driver.find_host(HOST, None) == {"mac": MAC, "port": "ether3", "name": "laptop"}


def test_mikrotik_knows_every_address_of_a_machine(router):
    ros, driver = router
    ros.leases.append({"address": "a-pool", "active-address": "203.0.113.52", "mac-address": MAC.upper()})
    assert driver.addresses_of(MAC) == [HOST, "203.0.113.51", "203.0.113.52"]
    assert driver.addresses_of("aa:bb:cc:00:00:01") == ["127.0.0.1"]  # the router itself
    assert driver.addresses_of("aa:bb:cc:00:00:02") == []


@pytest.mark.parametrize("version", ["7.14.3 (stable)", "6.49.18 (long-term)"])
def test_mikrotik_refuses_old_versions(router, version):
    ros, driver = router
    ros.version = version
    with pytest.raises(DeviceError, match="too old"):
        driver.facts()


def test_mikrotik_plans_and_verifies_a_block_without_sending_changes(router):
    ros, driver = router
    plan = driver.plan("block_ip", HOST, 60, None)
    assert plan.ok and plan.place is None and "3 now" in plan.steps[1]
    driver.apply("block_ip", HOST, 60, None)
    assert not driver.is_active("block_ip", HOST, None)
    ros.blocked.append(HOST)
    assert driver.is_active("block_ip", HOST, None)
    driver.undo("block_ip", HOST, None)
    assert not driver.is_gone("block_ip", HOST, None)
    ros.blocked.clear()
    assert driver.is_gone("block_ip", HOST, None)
    assert not any(re.search(r"/(add|set|remove|move|enable|disable|import|run)\b", command) for command in ros.commands)


def test_mikrotik_plan_problems(router):
    ros, driver = router
    assert "itself protects" in driver.plan("block_ip", "10.99.1.5", 60, None).problems[0]
    assert driver.plan("block_ip", "10.99.3.5", 60, None).ok  # that entry is disabled on the router
    assert any("inside your network" in text for text in driver.plan("block_ip", "10.99.1.77", 60, None).warnings)
    ros.blocked.append(HOST)
    ros.rules.append(dict(ros.rules[0]))
    assert driver.is_active("block_ip", HOST, None)  # a copy of a rule changes nothing
    for flag in ("disabled", "invalid"):
        ros.rules[3][flag] = True
        assert "does not have the rules" in driver.plan("block_ip", HOST, 60, None).problems[0]
        assert not driver.is_active("block_ip", HOST, None)  # in the list, but without effect
        assert not driver.is_gone("block_ip", HOST, None)
        del ros.rules[3][flag]
    ros.rules.pop(3)
    assert "does not have the rules" in driver.plan("block_ip", HOST, 60, None).problems[0]


# --- the setup script of a router -----------------------------------------------------------------


PEM = "-----BEGIN CERTIFICATE-----\nMIIB\nAAAA\n-----END CERTIFICATE-----\n"
SETUP = {
    "soc_address": "192.0.2.10", "public_key": "ssh-ed25519 AAAAC3Nza ai-soc",
    "list_url": "https://192.0.2.10/api-backend/soar/blocklist", "token": "t" * 43, "certificate": PEM,
    "protected": ["192.0.2.10/32", "192.168.50.0/28"],
}


def test_the_setup_gives_the_soc_reading_only():
    script = setup_script(soc_address=SETUP["soc_address"], public_key=SETUP["public_key"])
    assert 'policy=ssh,read ' in script and "address=192.0.2.10/32" in script
    assert "firewall" not in script and "scheduler" not in script and "write" not in script


def test_the_setup_with_the_block_list_and_its_removal():
    script = setup_script(**SETUP)
    assert "check-certificate=yes-without-crl" in script and "check-certificate=no" not in script
    assert script.count("{") == script.count("}")
    assert 'list="soc-protected" address=192.168.50.0/28' in script
    assert script.index("soc-protected") < script.index("/system scheduler add")
    # What the setup adds, the removal takes away.
    removal = removal_script()
    for menu in set(re.findall(r"^(/[a-z ]+?) add ", script, re.MULTILINE)) - {"/file"}:
        assert f"{menu} remove [find" in removal, menu
    assert removal.count(MARK) >= 2


@pytest.mark.parametrize(
    "change",
    [
        {"soc_address": "192.0.2.10; /system reset"},
        {"public_key": 'ssh-ed25519 AAAA"; /user add name=x'},
        {"list_url": "http://192.0.2.10/list"},
        {"list_url": 'https://192.0.2.10/"$x'},
        {"token": 'x" . $y . "xxxxxxxxxxxxxxxxxxxx'},
        {"certificate": "-----BEGIN CERTIFICATE-----\n$x\n-----END CERTIFICATE-----"},
        {"protected": ["192.0.2.0/24 comment=x"]},
    ],
)
def test_the_setup_refuses_values_that_could_become_commands(change):
    with pytest.raises(ValueError):
        setup_script(**{**SETUP, **change})


# --- FortiGate -------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    folder = tmp_path_factory.mktemp("tls")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab-firewall",
         "-keyout", str(folder / "key.pem"), "-out", str(folder / "cert.pem")],
        check=True, capture_output=True,
    )
    return folder


@pytest.fixture
def firewall(certificate):
    banned = {}
    requests = []

    class Api(http.server.BaseHTTPRequestHandler):
        def _answer(self, status, results=None, **extra):
            body = json.dumps({"status": "success" if status == 200 else "error", "results": results, **extra}).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            requests.append(self.path)
            if self.headers["Authorization"] != f"Bearer {SECRET}":
                self._answer(401)
            elif self.path == "/api/v2/monitor/system/status":
                self._answer(200, {"model_name": "FortiGate", "model_number": "60F", "hostname": "lab-fw"}, version="v7.6.4")
            elif self.path == "/api/v2/monitor/network/arp":
                self._answer(200, [{"ip": HOST, "mac": MAC, "interface": "internal", "age": 3}])
            elif self.path == "/api/v2/monitor/user/banned":
                self._answer(200, [{"ip_address": address, "expires": 1} for address in banned])
            else:
                self._answer(404)

        def do_POST(self):
            requests.append(self.path)
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path.endswith("add_users"):
                banned.update({address: body["expiry"] for address in body["ip_addresses"]})
            else:
                [banned.pop(address, None) for address in body["ip_addresses"]]
            self._answer(200, {})

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate / "cert.pem", certificate / "key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.handle_error = lambda *args: None  # the driver closes connections it does not trust
    threading.Thread(target=server.serve_forever, daemon=True).start()
    der = ssl.PEM_cert_to_DER_cert((certificate / "cert.pem").read_text())
    identity = f"certificate SHA256:{hashlib.sha256(der).hexdigest()}"
    yield Connection("127.0.0.1", server.server_port, identity=identity, secret=SECRET), banned, requests
    server.shutdown()
    server.server_close()


def test_fortigate_reads_and_quarantines_with_an_end(firewall):
    connection, banned, _ = firewall
    with FortiGateDriver(connection) as driver:
        assert driver.identity() == connection.identity
        assert driver.facts() == {"name": "lab-fw", "model": "FortiGate 60F", "version": "FortiOS v7.6.4", "addresses": []}
        assert driver.find_host(HOST, None) == {"mac": MAC, "port": "internal", "name": None}
        assert driver.plan("block_ip", HOST, 60, None).ok and not banned
        driver.apply("block_ip", HOST, 60, None)
        assert banned == {HOST: 3600} and driver.is_active("block_ip", HOST, None)
        driver.undo("block_ip", HOST, None)
        assert not banned and not driver.is_active("block_ip", HOST, None)
        assert driver.addresses_of(MAC) == [HOST] and driver.addresses_of("aa:bb:cc:dd:ee:08") == []


def test_fortigate_does_not_clear_a_quarantine_that_ended_by_itself(firewall):
    connection, _, requests = firewall
    with FortiGateDriver(connection) as driver:
        driver.undo("block_ip", HOST, None)
        assert driver.is_gone("block_ip", HOST, None)
    assert not any("clear_users" in path for path in requests)


def test_fortigate_does_not_wait_for_an_answer_one_byte_at_a_time(certificate, monkeypatch):
    monkeypatch.setattr("soar.drivers.base.ANSWER_SECONDS", 0.5)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certificate / "cert.pem", certificate / "key.pem")
    listener = socket.create_server(("127.0.0.1", 0))

    def drip():
        client, _ = listener.accept()
        with suppress(OSError), context.wrap_socket(client, server_side=True) as tls:
            tls.recv(4096)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            for _ in range(1000):
                tls.sendall(b" ")
                time.sleep(0.05)

    threading.Thread(target=drip, daemon=True).start()
    der = ssl.PEM_cert_to_DER_cert((certificate / "cert.pem").read_text())
    identity = f"certificate SHA256:{hashlib.sha256(der).hexdigest()}"
    started = time.monotonic()
    with listener, FortiGateDriver(Connection("127.0.0.1", listener.getsockname()[1], None, identity, SECRET)) as driver:
        with pytest.raises(DeviceUnavailable, match="stopped answering"):
            driver.facts()
    assert time.monotonic() - started < 5


def test_fortigate_never_sends_the_token_to_an_unknown_certificate(firewall):
    connection, _, requests = firewall
    other = Connection(connection.address, connection.port, identity="certificate SHA256:other", secret=SECRET)
    with pytest.raises(IdentityChanged) as error, FortiGateDriver(other) as driver:
        driver.facts()
    assert error.value.seen == connection.identity and requests == []


def test_fortigate_explains_a_refused_token(firewall):
    connection, _, _ = firewall
    wrong = Connection(connection.address, connection.port, identity=connection.identity, secret="wrong")
    with pytest.raises(DeviceError, match="refused the token"), FortiGateDriver(wrong) as driver:
        driver.facts()
