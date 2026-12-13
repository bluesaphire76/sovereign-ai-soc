"""Exposure and configuration checks on the services found by the scans.

A CVE match needs a product version; these checks do not. They look at what
is already in the inventory:
- exposure checks: services that are risky because they are reachable at all
  (Telnet, unauthenticated Docker API, IPMI, TFTP...). They work on the ports
  and service names of every scan profile;
- configuration checks: what the nmap scripts of the config_audit and udp
  profiles read (VNC without password, SMBv1, SMB signing not required,
  anonymous FTP, NFS exports to everyone, expired certificates, obsolete SSH
  algorithms, SNMP default community...).

Findings are a function of the inventory: they are evaluated again after
every scan and inventory refresh, and closed (FIXED) when the condition is no
longer seen. A check that proves one known CVE files the finding under that
CVE, so the KEV and EPSS context applies; the others use the check id.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

# What a check sees of a service: protocol, port, service name, product,
# version, extra_info, and the script results {id: {"output", "data"}}.
Service = dict[str, Any]
Evaluator = Callable[[Service, datetime], "str | None"]


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM or LOW
    kind: str  # exposure or configuration
    description: str
    remediation: str
    evaluate: Evaluator
    cve: str | None = None


def _output(service: Service, script: str) -> str:
    return str(((service.get("scripts") or {}).get(script) or {}).get("output") or "")


def _name(service: Service) -> str:
    return str(service.get("service_name") or "").lower()


def _product(service: Service) -> str:
    return str(service.get("product") or "").lower()


def _is(service: Service, protocol: str, ports: Iterable[int] = (), names: Iterable[str] = ()) -> bool:
    if service.get("protocol") != protocol:
        return False
    return service.get("port") in set(ports) or _name(service) in set(names)


def _vulnerable(script: str) -> Evaluator:
    def evaluate(service: Service, now: datetime) -> str | None:
        output = _output(service, script)
        return f"{script}: State: VULNERABLE" if re.search(r"State:\s*(LIKELY\s+)?VULNERABLE", output) else None
    return evaluate


# --- exposure checks -------------------------------------------------------------

def _telnet(service: Service, now: datetime) -> str | None:
    if _is(service, "tcp", (23,), ("telnet",)):
        return f"tcp/{service['port']} {service.get('product') or 'telnet'}".strip()
    return None


def _ftp(service: Service, now: datetime) -> str | None:
    if _is(service, "tcp", (21,), ("ftp",)) and "ssl" not in _name(service):
        return f"tcp/{service['port']} {service.get('product') or 'ftp'}".strip()
    return None


def _rservices(service: Service, now: datetime) -> str | None:
    if _is(service, "tcp", (512, 513, 514), ("exec", "login", "shell", "rlogin", "rsh")):
        return f"tcp/{service['port']} {_name(service) or 'r-service'}"
    return None


def _docker(service: Service, now: datetime) -> str | None:
    if service.get("protocol") == "tcp" and (service.get("port") == 2375 or (_name(service) == "docker")):
        if "ssl" not in _name(service) and service.get("port") != 2376:
            return f"tcp/{service['port']} {service.get('product') or 'Docker API'}".strip()
    return None


def _cluster_api(service: Service, now: datetime) -> str | None:
    if _is(service, "tcp", (2379, 10250), ("etcd-client", "kubelet")):
        return f"tcp/{service['port']} {service.get('product') or _name(service)}".strip()
    return None


def _asterisk_ami(service: Service, now: datetime) -> str | None:
    if service.get("protocol") == "tcp" and (
        service.get("port") == 5038 or _name(service) == "asterisk" or "asterisk call manager" in _product(service)
    ):
        return f"tcp/{service['port']} {service.get('product') or 'Asterisk Manager Interface'}".strip()
    return None


DATABASE_NAMES = {"mysql", "postgresql", "mongodb", "mongod", "redis", "memcached", "ms-sql-s", "oracle-tns",
                  "couchdb", "cassandra", "elasticsearch"}


def _database(service: Service, now: datetime) -> str | None:
    if service.get("protocol") == "tcp" and (_name(service) in DATABASE_NAMES or "elasticsearch" in _product(service)):
        return f"tcp/{service['port']} {service.get('product') or _name(service)}".strip()
    return None


def _mqtt(service: Service, now: datetime) -> str | None:
    if _is(service, "tcp", (1883,), ("mqtt",)):
        return f"tcp/{service['port']} {service.get('product') or 'MQTT'}".strip()
    return None


def _vnc(service: Service, now: datetime) -> str | None:
    if service.get("protocol") == "tcp" and _name(service).startswith("vnc"):
        return f"tcp/{service['port']} {service.get('product') or 'VNC'}".strip()
    return None


def _ipmi(service: Service, now: datetime) -> str | None:
    if _is(service, "udp", (623,), ("asf-rmcp", "ipmi")):
        return f"udp/{service['port']} {service.get('product') or 'IPMI'}".strip()
    return None


def _tftp(service: Service, now: datetime) -> str | None:
    if _is(service, "udp", (69,), ("tftp",)):
        return f"udp/{service['port']} {service.get('product') or 'TFTP'}".strip()
    return None


def _memcached_udp(service: Service, now: datetime) -> str | None:
    if _is(service, "udp", (11211,), ("memcache", "memcached")):
        return f"udp/{service['port']} memcached"
    return None


def _upnp(service: Service, now: datetime) -> str | None:
    if _is(service, "udp", (1900,), ("upnp", "ssdp")):
        return f"udp/{service['port']} {service.get('product') or 'SSDP'}".strip()
    return None


# --- configuration checks (nmap scripts) ------------------------------------------

def _vnc_no_auth(service: Service, now: datetime) -> str | None:
    output = _output(service, "vnc-info")
    if re.search(r"^\s*None \(1\)", output, re.MULTILINE):
        return "vnc-info: security type None (1) offered"
    return None


def _smb1(service: Service, now: datetime) -> str | None:
    output = _output(service, "smb-protocols")
    return "smb-protocols: NT LM 0.12 (SMBv1) offered" if "SMBv1" in output or "NT LM 0.12" in output else None


def _smb_signing(service: Service, now: datetime) -> str | None:
    output = _output(service, "smb2-security-mode")
    for line in output.splitlines():
        if "signing" in line.lower() and ("not required" in line.lower() or "disabled" in line.lower()):
            return f"smb2-security-mode: {line.strip()}"
    return None


def _rdp_without_nla(service: Service, now: datetime) -> str | None:
    output = _output(service, "rdp-enum-encryption")
    accepted = [layer for layer in ("Native RDP", "SSL") if re.search(rf"^\s*{layer}: SUCCESS", output, re.MULTILINE)]
    return "rdp-enum-encryption: " + ", ".join(f"{layer}: SUCCESS" for layer in accepted) if accepted else None


def _ftp_anonymous(service: Service, now: datetime) -> str | None:
    return "ftp-anon: Anonymous FTP login allowed" if "Anonymous FTP login allowed" in _output(service, "ftp-anon") else None


def _nfs_exports(service: Service, now: datetime, *, wildcard: bool) -> str | None:
    hits = []
    for line in _output(service, "nfs-showmount").splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].startswith("/"):
            continue
        clients = parts[1:]
        if wildcard and any(c in {"*", "0.0.0.0/0", "(everyone)", "everyone"} for c in clients):
            hits.append(line.strip())
        elif not wildcard and any(_is_network(c) for c in clients):
            hits.append(line.strip())
    return "nfs-showmount: " + "; ".join(hits[:5]) if hits else None


def _is_network(client: str) -> bool:
    if "/" not in client:
        return False
    try:
        network = ipaddress.ip_network(client, strict=False)
    except ValueError:
        return False
    return 0 < network.prefixlen <= 24


def _rsync_modules(service: Service, now: datetime) -> str | None:
    lines = [line.strip() for line in _output(service, "rsync-list-modules").splitlines() if line.strip()]
    modules = [line for line in lines if not line.lower().startswith(("error", "failed"))]
    return "rsync-list-modules: " + "; ".join(modules[:5]) if modules else None


def _redis_no_auth(service: Service, now: datetime) -> str | None:
    output = _output(service, "redis-info")
    if re.search(r"^\s*Version:", output, re.MULTILINE) and "auth" not in output.lower():
        return "redis-info: server information returned without authentication"
    return None


WEAK_SSH = {
    "kex_algorithms": {"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g=="},
    "encryption_algorithms": {"3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc",
                              "des-cbc", "des-cbc@ssh.com", "rijndael-cbc@lysator.liu.se", "none"},
    "mac_algorithms": {"hmac-md5", "hmac-md5-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com",
                       "hmac-sha1-96", "hmac-sha1-96-etm@openssh.com", "none"},
    "server_host_key_algorithms": {"ssh-dss"},
}


def _ssh_weak(service: Service, now: datetime) -> str | None:
    data = ((service.get("scripts") or {}).get("ssh2-enum-algos") or {}).get("data")
    found = []
    if isinstance(data, dict):
        for group, weak in WEAK_SSH.items():
            values = data.get(group) or []
            found += [value for value in values if isinstance(value, str) and value in weak]
    else:
        tokens = set(_output(service, "ssh2-enum-algos").split())
        found = sorted(set().union(*WEAK_SSH.values()) & tokens)
    return "ssh2-enum-algos: " + ", ".join(found) if found else None


def _cert_field(service: Service, label: str) -> str | None:
    match = re.search(rf"^\s*{re.escape(label)}:\s*(.+)$", _output(service, "ssl-cert"), re.MULTILINE)
    return match.group(1).strip() if match else None


def _cert_not_after(service: Service) -> datetime | None:
    value = _cert_field(service, "Not valid after")
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _cert_expired(service: Service, now: datetime) -> str | None:
    not_after = _cert_not_after(service)
    if not_after and not_after < now:
        return f"ssl-cert: Not valid after {not_after.date().isoformat()} (expired)"
    return None


def _cert_expiring(service: Service, now: datetime) -> str | None:
    not_after = _cert_not_after(service)
    if not_after and now <= not_after < now + timedelta(days=30):
        return f"ssl-cert: Not valid after {not_after.date().isoformat()}"
    return None


def _cert_weak_key(service: Service, now: datetime) -> str | None:
    key_type = (_cert_field(service, "Public Key type") or "").lower()
    bits = _cert_field(service, "Public Key bits")
    if key_type in {"rsa", "dsa"} and bits and bits.isdigit() and int(bits) < 2048:
        return f"ssl-cert: {key_type.upper()} {bits} bits"
    return None


def _sslv2(service: Service, now: datetime) -> str | None:
    return "sslv2: SSLv2 supported" if "SSLv2 supported" in _output(service, "sslv2") else None


def _snmp_public(service: Service, now: datetime) -> str | None:
    if service.get("protocol") != "udp":
        return None
    description = _output(service, "snmp-sysdescr")
    if description and "error" not in description.lower()[:40]:
        return "snmp-sysdescr (community public): " + description.splitlines()[0][:160]
    if "public" in str(service.get("extra_info") or "").lower():
        return f"service detection: {service.get('product') or 'SNMP'} ({service.get('extra_info')})"
    return None


CHECKS: tuple[Check, ...] = (
    # exposure
    Check("CHK-TELNET", "Telnet remote login (cleartext)", "HIGH", "exposure",
          "Telnet sends user names, passwords and the whole session in clear text.",
          "Disable Telnet and use SSH; if the device cannot, restrict it to a management network.", _telnet),
    Check("CHK-FTP-CLEARTEXT", "FTP without encryption", "MEDIUM", "exposure",
          "FTP sends credentials and files in clear text.",
          "Use SFTP or FTPS, or disable the FTP service.", _ftp),
    Check("CHK-RSERVICES", "rsh/rlogin/rexec service", "HIGH", "exposure",
          "The Berkeley r-services authenticate by address and send everything in clear text.",
          "Disable the r-services and use SSH.", _rservices),
    Check("CHK-DOCKER-API", "Docker Engine API without TLS", "CRITICAL", "exposure",
          "Anyone who reaches the unencrypted Docker API can start containers with root access to the host.",
          "Bind the Docker API to a local socket, or require TLS client certificates (port 2376).", _docker),
    Check("CHK-CLUSTER-API", "Kubernetes node or etcd API reachable", "HIGH", "exposure",
          "The kubelet and etcd APIs control the cluster and its secrets.",
          "Restrict the ports to the control plane and require client certificates.", _cluster_api),
    Check("CHK-ASTERISK-AMI", "Asterisk Manager Interface reachable", "HIGH", "exposure",
          "The AMI controls calls and the PBX configuration, with a plain-text login.",
          "Limit the AMI to localhost or the management network, with strong secrets per user.", _asterisk_ami),
    Check("CHK-DATABASE", "Database service reachable from the network", "MEDIUM", "exposure",
          "A database listening on the network is exposed to password guessing and to its own vulnerabilities.",
          "Listen only on the addresses that need it and allow only the application hosts.", _database),
    Check("CHK-MQTT", "MQTT broker without TLS", "MEDIUM", "exposure",
          "Plain MQTT carries credentials and device commands in clear text.",
          "Use MQTT over TLS (8883) with authentication.", _mqtt),
    Check("CHK-VNC", "VNC remote desktop reachable", "LOW", "exposure",
          "VNC authentication is weak (8-character passwords, no rate limit on many servers).",
          "Restrict VNC to a management network or tunnel it through SSH.", _vnc),
    Check("CHK-IPMI", "IPMI (BMC) reachable", "HIGH", "exposure",
          "IPMI 2.0 discloses a password hash to anyone who asks (RAKP), and the BMC controls the server.",
          "Put BMCs on an isolated management network and use long random passwords.", _ipmi),
    Check("CHK-TFTP", "TFTP service (no authentication)", "MEDIUM", "exposure",
          "TFTP serves and often accepts files without any authentication.",
          "Disable TFTP when not provisioning devices, or restrict it to the provisioning network.", _tftp),
    Check("CHK-MEMCACHED-UDP", "memcached on UDP", "HIGH", "exposure",
          "memcached over UDP has no authentication and is a large DDoS amplifier.",
          "Disable UDP in memcached (-U 0) and bind it to localhost.", _memcached_udp),
    Check("CHK-UPNP", "UPnP/SSDP enabled", "LOW", "exposure",
          "UPnP lets devices open ports on the router without authentication.",
          "Disable UPnP on routers and on devices that do not need it.", _upnp),
    # configuration
    Check("CHK-VNC-NO-AUTH", "VNC accepts connections without a password", "CRITICAL", "configuration",
          "The VNC server offers the security type None: anyone on the network gets the desktop.",
          "Require a password (or system authentication) on the VNC server.", _vnc_no_auth),
    Check("CHK-SMB1", "SMBv1 enabled", "HIGH", "configuration",
          "SMBv1 is obsolete and was the vector of WannaCry and NotPetya.",
          "Disable SMBv1 on the server.", _smb1),
    Check("CHK-SMB-SIGNING", "SMB signing not required", "MEDIUM", "configuration",
          "Without mandatory signing, NTLM authentication to this host can be relayed by an attacker on the network.",
          "Require SMB signing on the server.", _smb_signing),
    Check("CHK-MS17-010", "SMBv1 remote code execution (MS17-010)", "CRITICAL", "configuration",
          "The host answers like a system without the MS17-010 patch (EternalBlue).",
          "Install the MS17-010 update and disable SMBv1.", _vulnerable("smb-vuln-ms17-010"), cve="CVE-2017-0144"),
    Check("CHK-RDP-NO-NLA", "RDP does not require Network Level Authentication", "MEDIUM", "configuration",
          "Without NLA the login screen is reachable before authentication, which exposes it to pre-auth flaws and password guessing.",
          "Require Network Level Authentication for Remote Desktop.", _rdp_without_nla),
    Check("CHK-FTP-ANON", "Anonymous FTP login allowed", "HIGH", "configuration",
          "Anyone can log in to the FTP server as anonymous.",
          "Disable anonymous FTP.", _ftp_anonymous),
    Check("CHK-NFS-EVERYONE", "NFS export open to everyone", "HIGH", "configuration",
          "An export to * can be mounted by any host that reaches the server.",
          "Export only to the hosts that need the share.", lambda s, n: _nfs_exports(s, n, wildcard=True)),
    Check("CHK-NFS-NETWORK", "NFS export open to a whole network", "MEDIUM", "configuration",
          "Without Kerberos, NFS trusts the client address and user ids: any host of the network can mount the export.",
          "Export to the hosts that need it, or use NFS with Kerberos.", lambda s, n: _nfs_exports(s, n, wildcard=False)),
    Check("CHK-RSYNC-MODULES", "rsync lists its modules without authentication", "MEDIUM", "configuration",
          "The rsync daemon tells anyone which modules it serves; modules without auth users can be read.",
          "Set auth users on every module and list them only to authorized hosts.", _rsync_modules),
    Check("CHK-REDIS-NO-AUTH", "Redis without authentication", "CRITICAL", "configuration",
          "Redis answers commands without a password: data can be read and the server abused to write files.",
          "Set requirepass or ACL users, and bind Redis to localhost.", _redis_no_auth),
    Check("CHK-SSH-WEAK-ALGOS", "SSH accepts obsolete algorithms", "MEDIUM", "configuration",
          "The SSH server still offers key exchanges, ciphers or MACs that are considered broken.",
          "Remove the listed algorithms from the SSH server configuration.", _ssh_weak),
    Check("CHK-TLS-CERT-EXPIRED", "TLS certificate expired", "MEDIUM", "configuration",
          "Clients either refuse the service or are taught to accept certificate errors.",
          "Renew the certificate.", _cert_expired),
    Check("CHK-TLS-CERT-EXPIRING", "TLS certificate expires within 30 days", "LOW", "configuration",
          "The certificate will expire soon.",
          "Renew the certificate before it expires.", _cert_expiring),
    Check("CHK-TLS-WEAK-KEY", "TLS certificate with a weak key", "MEDIUM", "configuration",
          "RSA or DSA keys shorter than 2048 bits can be broken.",
          "Replace the certificate with one using a 2048-bit RSA or an ECDSA key.", _cert_weak_key),
    Check("CHK-SSLV2", "SSLv2 enabled", "HIGH", "configuration",
          "SSLv2 is broken (DROWN) and must not be offered.",
          "Disable SSLv2.", _sslv2),
    Check("CHK-SSL-POODLE", "SSLv3 with CBC ciphers (POODLE)", "MEDIUM", "configuration",
          "SSLv3 with CBC ciphers lets an attacker decrypt parts of the traffic.",
          "Disable SSLv3.", _vulnerable("ssl-poodle"), cve="CVE-2014-3566"),
    Check("CHK-SSL-DH-WEAK", "Weak Diffie-Hellman parameters", "MEDIUM", "configuration",
          "Small or common DH groups (Logjam) weaken the key exchange.",
          "Use 2048-bit or larger DH groups, or ECDHE only.", _vulnerable("ssl-dh-params")),
    Check("CHK-HEARTBLEED", "OpenSSL Heartbleed", "CRITICAL", "configuration",
          "The TLS service leaks memory (keys, passwords) to any client.",
          "Update OpenSSL and replace the certificate and its key.", _vulnerable("ssl-heartbleed"), cve="CVE-2014-0160"),
    Check("CHK-IPMI-CIPHER-ZERO", "IPMI cipher zero accepted", "CRITICAL", "configuration",
          "With cipher 0 the BMC accepts any password.",
          "Disable cipher 0 on the BMC.", _vulnerable("ipmi-cipher-zero"), cve="CVE-2013-4782"),
    Check("CHK-SNMP-PUBLIC", "SNMP answers to the default community 'public'", "HIGH", "configuration",
          "Anyone can read the device configuration (interfaces, routes, ARP tables, sometimes accounts) over SNMP.",
          "Disable SNMPv1/v2c or change the community; prefer SNMPv3 with authentication.", _snmp_public),
)
CHECKS_BY_ID = {check.id: check for check in CHECKS}


def evaluate_service(service: Service, now: datetime | None = None) -> list[tuple[Check, str]]:
    """The checks that apply to one service, with their evidence."""

    now = now or datetime.now(timezone.utc)
    results = []
    for check in CHECKS:
        evidence = check.evaluate(service, now)
        if evidence:
            results.append((check, evidence))
    return results
