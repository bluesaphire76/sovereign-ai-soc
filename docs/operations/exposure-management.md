# Exposure Management

Exposure management answers a simple question: what on the network is
vulnerable, and how much does it matter? It keeps an inventory of the devices
of the monitored networks, their open services and the vulnerabilities that
affect them, ranks them by risk, and produces a dashboard and reports.

It complements detection: incidents say what is happening, exposure says where
an attack would succeed.

## How It Works

| Source | What it provides | Confidence |
|---|---|---|
| Active scan (nmap) | Live hosts, MAC vendor, open TCP and UDP ports (depending on the profile), service product and version, OS guess, and the output of a fixed list of safe nmap scripts | Service findings are *version matches*: the version seen on the network is compared with NVD ranges |
| Exposure and configuration checks | Risky services (Telnet, IPMI, Docker API...) and configurations read by the scripts (VNC without password, SMB signing, expired certificates, SNMP `public`...) | *Observed*: the condition was seen on the network |
| Wazuh vulnerability detector | Vulnerable packages on hosts with a Wazuh agent | *Confirmed*: package inventory checked against vendor feeds |
| Suricata network events | Hosts of the monitored networks seen talking (passive inventory, no traffic sent) | Presence only |
| NVD CVE JSON 2.0 feeds | CVSS score, vector and the vulnerable product/version criteria (CPE) of every CVE | Local copy |
| CISA KEV | Vulnerabilities known to be exploited, due date, ransomware use | Local copy |
| FIRST EPSS | Probability of exploitation in the next 30 days | Local copy |

All feeds are downloaded and matched locally. No product, version or address
of the monitored network is sent to an external service.

### Risk

Every open finding gets a score from 0 to 100, in this order of importance:

1. Known exploitation (KEV) raises the score to at least 95. Known ransomware
   use adds 5.
2. EPSS adds 10 at 50 % or more, 5 at 10 % or more.
3. CVSS gives the base: score x 10. Without CVSS, the severity is used.
4. Version-match findings from a scan lose 10 points, because the fix may have
   been backported by the distribution. Check findings (observed) keep their
   score; a check without a CVE uses its own severity (critical 95, high 75,
   medium 50, low 25).
5. The asset criticality set by an analyst scales the result: Low x0.85,
   Medium x1, High x1.1, Critical x1.2.

The bands use the limits of the rest of the SOC: 80 critical, 60 high,
40 medium. An asset takes the score of its worst open finding, plus up to 5
points when several high findings are open. The exposure score of the
dashboard is the highest asset score.

## Components

- `workers/exposure_worker.py` (`systemd/ai-soc-exposure-worker.service`). It:
  - runs queued scans one at a time;
  - queues scheduled scans;
  - refreshes KEV, EPSS and NVD once a day or on request;
  - every 10 minutes, updates the passive inventory, imports the Wazuh
    vulnerabilities, evaluates the exposure checks on the inventory and
    recomputes the risk.
- `exposure_checks.py`: the catalogue of exposure and configuration checks.
- `exposure_self_scan.py`: recognizes the alerts caused by the SOC's own scans.
- `routers/exposure.py`: the `/exposure/*` API.
- Tables `exposure_*`, created by `scripts/create_exposure_tables.py`, which
  also adds the columns of later versions (`exposure_services.script_results`).
  Run it before restarting the API and the worker after an upgrade.
- Frontend section **Exposure**: Overview, Assets, Findings, Scans.

## Installation

```bash
sudo apt-get install -y nmap
.venv/bin/python scripts/create_exposure_tables.py
sudo install -m 0644 systemd/ai-soc-exposure-worker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ai-soc-exposure-worker
sudo systemctl restart ai-soc-api
```

Configuration in `.env`:

| Setting | Meaning |
|---|---|
| `EXPOSURE_ALLOWED_CIDRS` | The only networks a scan may target. A request outside them is refused. Keep it as narrow as your monitored LAN |
| `EXPOSURE_DEFAULT_TARGETS` | Default targets of new scans and schedules; also the scope of the passive inventory |
| `EXPOSURE_DEFAULT_EXCLUSIONS` | Hosts inventoried but never port- or service-scanned |
| `EXPOSURE_INVENTORY_CIDRS` | Passive inventory scope, if different from the targets |
| `EXPOSURE_TIMEZONE` | Time zone of the schedules |
| `EXPOSURE_SCAN_TIMEOUT_SECONDS` | A scan running longer is stopped (default 7200) |
| `EXPOSURE_FEED_MAX_AGE_HOURS` | Feed refresh interval (default 24) |

The first NVD load downloads about 500 MB of compressed feeds and stores
about 425,000 CVEs and 2.5 million product criteria. Expect about 10 minutes
and 1-2 GB of PostgreSQL space. Later updates only read the NVD "modified"
feed.

### Wazuh Vulnerability Detection

Confirmed package findings need the Wazuh manager vulnerability detector. In
the manager configuration:

```xml
<vulnerability-detection>
  <enabled>yes</enabled>
  <index-status>yes</index-status>
  <feed-update-interval>60m</feed-update-interval>
</vulnerability-detection>
```

The detector unpacks about 11 GB of content in `/var/ossec/tmp` and keeps
about 11 GB in `/var/ossec/queue/vd`. In the Docker deployment, mount a volume
on `/var/ossec/tmp`. Otherwise the unpacked file stays in the container layer
and the space is not released until the container is recreated. Plan at least
25 GB of free disk.

The SOC reads `wazuh-states-vulnerabilities-*` and the agent addresses from
`wazuh-alerts-*` with its existing read-only indexer account. Only hosts with a
Wazuh agent get confirmed findings.

## Security Model

- **Who can do what.** Only ADMIN can start, schedule or cancel a scan,
  exclude an asset and refresh the feeds. ADMIN and ANALYST can set the label,
  criticality and notes of an asset and classify findings: accept a risk or
  mark a false positive, with a reason. Every role can read the dashboard and
  download the reports.
- **Audit.** Scan requests, schedule changes, asset updates and finding
  classifications are written to the security audit.
- **Target validation.** Targets must be IPv4 addresses or networks inside
  `EXPOSURE_ALLOWED_CIDRS`, at most 4,096 addresses per scan. nmap receives
  arguments as a list, never through a shell.
- **Raw-socket permissions.** `CAP_NET_RAW` and `CAP_NET_ADMIN`, needed for
  ARP discovery, SYN scan and OS detection, are granted by the worker unit only.
  The API and the `ai-soc` user do not get them.

## Running Scans

Every profile starts with discovery. The other profiles then probe the live
hosts that are not excluded:

| Profile | Ports | What it adds | Typical time |
|---|---|---|---|
| **Discovery** | none | Live hosts, MAC vendor, reverse DNS name | seconds |
| **Standard** | the 1000 most common TCP ports | Service versions, OS | a few minutes for a /24 |
| **Full TCP ports** (`full_tcp`) | all 65535 TCP ports | Same as standard, on every port: finds management interfaces on uncommon ports (Proxmox 8006, Docker 2375, Redis 6379...) | about a minute for a responsive host (hosts run in parallel); longer for hosts that drop packets |
| **Configuration audit** (`config_audit`) | standard ports, a list of management ports, and the TCP ports already known open on the hosts | Service versions and the safe scripts listed below | a minute or two for a handful of hosts |
| **UDP essentials** (`udp`) | UDP 53, 69, 123, 137, 161, 500, 623, 1900, 5060, 5353, 11211 | Service versions and the UDP scripts below | a few minutes (UDP is slow) |

Scripts. Only scripts of nmap's `safe` category run, chosen one by one; the
lists are in `exposure_scanner.py` and a test fails if they change without a
review:

- configuration audit: `ssl-cert`, `sslv2`, `ssl-poodle`, `ssl-dh-params`,
  `ssl-heartbleed`, `ssh2-enum-algos`, `smb-protocols`, `smb2-security-mode`,
  `smb-vuln-ms17-010`, `vnc-info`, `rdp-enum-encryption`, `ftp-anon`,
  `nfs-showmount`, `rsync-list-modules`, `redis-info`;
- UDP: `snmp-sysdescr`, `snmp-info`, `ipmi-version`, `ipmi-cipher-zero`,
  `ntp-info`, `upnp-info`. `snmp-sysdescr` asks with the community `public`:
  an answer proves the default community is still enabled.

No profile runs scripts of the `intrusive`, `brute`, `dos` or `exploit`
categories. `ssl-enum-ciphers` is left out because nmap classes it as
intrusive, so TLS 1.0 and 1.1 are not reported. `ftp-anon` logs in as
`anonymous` and `snmp-sysdescr` uses the community `public`: these are the
only authentication attempts, and they use public default credentials.

Each profile only updates what it probes. A UDP scan does not close the TCP
services found by the other profiles, and the standard profile does not close
the services that only the full TCP scan sees (nmap reports the probed ports,
and only those are compared). Script results are replaced only by a profile
that runs the same scripts.

### Exposure and configuration checks

The checks (`exposure_checks.py`) need no product version. They are evaluated
on the inventory after every scan and every inventory refresh, and appear in
the findings with source `check` and confidence *observed*. A finding is
closed (Fixed) when a later scan no longer sees the condition.

| Kind | Checks |
|---|---|
| Exposure: the service is reachable at all | Telnet, FTP without encryption, rsh/rlogin, Docker API without TLS, Kubernetes node or etcd API, Asterisk Manager Interface, databases, MQTT without TLS, VNC, IPMI, TFTP, memcached on UDP, UPnP/SSDP |
| Configuration: read by the scripts | VNC without password, SMBv1, SMB signing not required, MS17-010, RDP without NLA, anonymous FTP, NFS exports to everyone or to a whole network, rsync modules listed without authentication, Redis without authentication, obsolete SSH algorithms, expired or expiring certificates, certificates with weak keys, SSLv2, POODLE, weak DH parameters, Heartbleed, IPMI cipher zero, SNMP community `public` |

A check that proves one CVE (MS17-010, POODLE, Heartbleed, IPMI cipher zero)
files the finding under that CVE, so KEV and EPSS apply; the others use the
check id (`CHK-...`). The finding details show the port, the evidence and the
remediation.

### Alerts caused by the scans

Scripts that log in (anonymous FTP, SNMP, SMB negotiation) make hosts with a
Wazuh agent report failed logons. The alert worker suppresses an alert as
noise when its source address is the address the scan left from (recorded at
the start of each scan), the host that reported it is a scan target, and it
happened during the scan or up to `EXPOSURE_SELF_SCAN_GRACE_SECONDS` (300)
after it. The alert stays in the security alerts with status
`SUPPRESSED_NOISE` and the scan number in the decision; alerts from any other
address are not affected.

Scans use nmap's normal timing (`-T3`, at most two retries). nmap skips the
printer ports 9100-9107 during version detection, so printers do not print
probe data.

Exclude devices that must not be probed: fragile equipment, systems owned by
other teams, or services whose operators did not agree. They stay in the
inventory from discovery and passive data.

If Suricata watches the same network, a scan produces thousands of short
flows. Filter flows from the scanner address to the scanned networks before
they reach the SOC, and keep the alerts.

## Reports

`GET /exposure/report?format=markdown|csv|pdf`, also in the Export menu of the
Exposure overview. Each report has a summary, the assets by risk and the open
findings, highest risk first. The CSV escapes spreadsheet formulas.

## Limitations

- **Approximate version matching.** A scan finding compares a version string
  with NVD ranges. Distributions backport fixes without changing the upstream
  version, so confirm scan findings on the host. Findings from the Wazuh agent
  do not have this problem.
- **What a scan covers.** The standard profile covers the top 1000 TCP ports;
  use the full TCP profile for unusual ports and the UDP profile for the main
  UDP services. Other UDP ports are not covered.
- **Checks are not a penetration test.** They read banners, handshakes and
  public defaults. They do not try passwords, so a service with a weak
  password is only reported as exposed. TLS protocol versions and cipher
  suites are not enumerated.
- **ipmi-cipher-zero** does not complete on some BMCs (it ends with a script
  error): the IPMI exposure finding is still reported.
- **NVD gaps.** NVD enrichment lags behind publication: recent CVEs may have
  no product criteria yet and are only found through Wazuh.
- **OS detection** is a best guess.
- **Inventory networks.** The passive inventory only sees hosts whose traffic
  reaches a Suricata sensor.
