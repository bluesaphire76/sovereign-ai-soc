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
| Active scan (nmap) | Live hosts, MAC vendor, open TCP ports (top 1000), service product and version, OS guess | Service findings are *version matches*: the version seen on the network is compared with NVD ranges |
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
   been backported by the distribution.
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
    vulnerabilities and recomputes the risk.
- `routers/exposure.py`: the `/exposure/*` API.
- Tables `exposure_*`, created by `scripts/create_exposure_tables.py`.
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

- **Discovery** finds the live hosts only, with an ARP or ping check, MAC vendor
  and reverse DNS name.
- **Standard** adds the top 1000 TCP ports, service and version detection and
  OS detection on the live hosts that are not excluded.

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
- **What a scan covers.** TCP only, the top 1000 ports. UDP services and
  unusual ports are not covered.
- **NVD gaps.** NVD enrichment lags behind publication: recent CVEs may have
  no product criteria yet and are only found through Wazuh.
- **OS detection** is a best guess.
- **Inventory networks.** The passive inventory only sees hosts whose traffic
  reaches a Suricata sensor.
