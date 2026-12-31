# Changelog

## Unreleased

### Added

- SOAR > Activity, for ADMIN and ANALYST, gathers what waits for an
  administrator: the remediation proposals to approve or reject, and the alerts
  about the platform itself. Only ADMIN decides, and the menu shows how many
  items are waiting. Alertmanager, which until now discarded every alert, sends
  them to the SOC (`POST /soar/alerts/ingest`, accepted only from the SOC host).
  An alert stays until it is validated, also when it has ended; every validation
  is recorded in Security Audit.
- Alerts for free disk space on the SOC host, below 20% and below 10%, and for
  the exporter that measures it. A full disk stops PostgreSQL, and with it the
  whole SOC, without any message in the interface.
- `Watchdog`, an alert that always fires and works as a heartbeat: when
  Prometheus or Alertmanager stops, SOAR > Activity says so after 15 minutes.
- Actions on network devices (`docs/operations/network-devices.md`): block an
  address on a MikroTik router, isolate the port of a host on a Cisco SG300, SG350
  or CBS switch, quarantine an address on a FortiGate.
  - Each request goes through a dry run on the device and the approval of an
    administrator, who types their password. Every action ends by itself, and "in
    force" is always read back from the device.
  - No action can touch the SOC, its gateway and DNS servers, the devices, or the
    addresses in `SOAR_PROTECTED_TARGETS`.
  - SOAR > Devices holds the inventory and finds the port of a host. An incident
    has Response > Network actions, and its timeline shows the results.
  - A new service, `ai-soc-soar-executor`, is the only one that holds the
    credentials of the devices and talks to them. MikroTik routers give it
    read-only access and download the block list by themselves.
  - Tested on virtual RouterOS 7.18 and 7.25. The Cisco and FortiGate skills were
    tried only against simulated devices, and the FortiGate one is off by default.
- MCP server (`./ai-soc mcp`, `docs/operations/mcp-server.md`): an AI assistant can
  read incidents, devices and alerts, and ask for an action on a device. It cannot
  approve, apply or remove one, and it refuses the account of an administrator.

### Fixed

- Health and `/metrics` read the whole `network_events` table to find the newest
  event: with millions of rows one Prometheus scrape took longer than the time
  between two scrapes, and the queries piled up. The new index
  `idx_network_events_latest` serves them and the Network events page.
- An IP block suggested by the AI took its target from the first address in the
  text of the recommendation, where the AI can repeat what an attacker wrote in a
  log line. The target now comes from the source address of the alert; without
  one, the suggestion becomes a remediation plan. A crafted SSH user name can make
  Wazuh record a false source: when the log line has an address that the fields of
  the alert do not explain, the proposal says so, and so does the dry run of an
  action.

### Documentation

- New guides: MCP server (`docs/operations/mcp-server.md`) and the architecture of
  SOAR on network devices (`docs/architecture/soar-network-actions.md`), with a
  diagram, five screenshots with sample data and the steps to add a type of device.
- The README, the architecture diagrams and the product, operations and security
  guides describe SOAR, the MCP server and the inference gateway as they are on
  `main`.
- Corrected: the Docker demo has no inference gateway, so its AI features show
  deterministic text or say that the AI is not available, also after an Ollama model
  is downloaded.
- Corrected: Prometheus, and the API and the frontend started by the committed
  systemd units, answer on every address of the host. `ports-and-components.md` says
  how to close them.
- Corrected: no external AI provider receives data, whatever its settings say; the
  demo lifecycle commands act on four services, not two.

### Upgrade

- Run `pip install -r requirements.txt`: the network devices need `paramiko` and
  the MCP server needs `mcp`.
- Run `scripts/create_soar_tables.py` and
  `scripts/create_network_events_table.py`, which add the tables `soar_*` and the
  index. Building the index blocks new network events for as long as it takes:
  seconds for a few million rows.
- Restart Alertmanager and Prometheus to load the new configuration and rules.
- To act on network devices, set `SOAR_PROTECTED_TARGETS` and install
  `systemd/ai-soc-soar-executor.service`. Install
  `deploy/sudoers/ai-soc-service-operations` again to restart it from Settings.
  Without the executor the rest of the SOC works as before.

### Security

- The observability stack runs cAdvisor v0.61.1 from
  `ghcr.io/google/cadvisor`, where cAdvisor publishes its images since
  v0.53.0; `gcr.io/cadvisor/cadvisor` stopped at v0.55.1. The previous
  v0.52.1 image carried three critical vulnerabilities in its Go
  dependencies (CVE-2024-41110 in the Docker client, CVE-2026-33186 in gRPC
  and CVE-2025-68121 in the Go standard library) and 65 high ones; a Trivy
  scan of v0.61.1 finds no critical and 32 high. Flags, port and
  Prometheus job are unchanged. To update a running stack, pull the image
  and recreate only the `cadvisor` service.
- es-toolkit 1.54.0, used by the charts in the browser, fixes CVE-2026-144776.
  Among the development tools, js-yaml 4.3.3, minimatch 11.0.31 and semver 6.3.2
  and 7.8.6 fix denial of service and cache poisoning.
- SOAR > Devices no longer builds its answer from an exception when
  `SOAR_PROTECTED_TARGETS` is wrong. The message is the same, and it never held a
  stack trace.

## v1.0.1 - 2026-12-13

Guided incident investigation, an Assistant that answers network, exposure and
platform questions, DNS telemetry from Suricata, new exposure scan profiles and
checks, Detection control back in Settings, and fixes to the Suricata ingest and
to service restarts. See [release notes](docs/releases/RELEASE_NOTES_v1.0.1.md),
[upgrade](docs/operations/v1.0.1-upgrade.md) and
[release readiness](docs/validation/v1.0.1-release-readiness.md).

### Added

- Incident Detail has an investigation guide (`docs/product/user-guide.md`):
  four stages, Triage, Investigate, Respond and Close, with what to look at in
  the current one (each step opens the right tab) and the decisions that end
  it. Every status change goes through a dialog that explains the new status
  and asks for the reason, required when an incident is escalated, contained,
  resolved, closed, marked as a false positive or reopened. "Not a threat"
  separates false positives from expected activity. A closed incident shows
  its outcome; for harmless ones administrators can draft a detection
  exception from there. The status drop-down in the header is replaced by a
  "Change status" menu that explains each status.
- Exposure management has three new scan profiles and checks that need no
  product version (`docs/operations/exposure-management.md`):
  - **Full TCP ports** probes every TCP port, so management interfaces on
    uncommon ports are found (a test host showed the Proxmox web interface on
    8006, which the standard profile does not probe);
  - **Configuration audit** runs a fixed list of nmap scripts of the safe
    category on the standard ports, management ports and the ports already
    known: TLS certificates, SSLv2, POODLE, weak DH, Heartbleed, SSH
    algorithms, SMBv1, SMB signing, MS17-010, VNC and RDP authentication,
    anonymous FTP, NFS and rsync shares, Redis;
  - **UDP essentials** probes 11 UDP ports (SNMP, IPMI, NTP, TFTP, SSDP...)
    and asks SNMP with the default community `public`;
  - exposure and configuration checks (`exposure_checks.py`, 33 checks) turn
    the inventory into findings with source `check`: Telnet, Docker API
    without TLS, IPMI, databases, VNC without password, SMB signing not
    required, expired certificates, obsolete SSH algorithms, SNMP `public`
    and more. They are evaluated after every scan and inventory refresh and
    close by themselves when no longer seen;
  - each profile only closes the ports it probed (from nmap's `scaninfo`), so
    a UDP or standard scan no longer closes services found by another profile;
  - alerts caused by the SOC's own scans (source address of the scanner, host
    among the targets, during the scan or 5 minutes after) are suppressed as
    noise with the scan number (`exposure_self_scan.py`);
  - new column `exposure_services.script_results`, added by
    `scripts/create_exposure_tables.py`.

- The global SOC Assistant answers questions about network traffic,
  vulnerability exposure and the platform itself, in English and Italian:
  - network, from the Suricata network events: the IP addresses with the most
    traffic, the most contacted destinations, the addresses involved in the
    most Suricata alerts, the most requested domain names, and the traffic,
    peers, alerts and requested names of one address, over the period given in
    the question (24 hours by default, at most 30 days);
  - exposure, from exposure management: the most exposed hosts by risk, the most
    serious open vulnerabilities, a summary, and the vulnerabilities and open
    services of one host named by address or host name;
  - platform: its current state from the Health checks, and how its functions
    work from the product and operations documentation (`docs/product`,
    `docs/operations`).
  - Recognition is semantic (`services/assistant/domain_router.py`): the
    question embedding is compared with English and Italian example questions
    of each analysis and with examples of the incident, case, reference and
    remediation analyses. Calibrated with
    `scripts/eval_domain_question_routing.py`: 53 of 53 questions routed to the
    expected analysis, 3 of 3 unsupported questions recognised, none of the
    3,484 questions of the assistant evaluation corpora routed to a domain.
  - The answer is computed first. The model then writes it in a conversational
    form from the computed facts only (or from the retrieved documentation),
    in one generation with no retry; the text is published only if every digit
    sequence in it (counts, sizes, scores, addresses, CVEs, dates) occurs in the
    facts and every cited source exists. Otherwise the computed answer is shown
    (`deterministic_analytics`). The computed list of exact values is shown
    under the text in both cases. `AI_SOC_ASSISTANT_DOMAIN_NARRATION=false`
    turns the model step off.
  - A domain question these analyses cannot answer gets the list of supported
    questions (`global_domain_query_unsupported`) instead of the generic
    unsupported answer.
- Top talkers on the Network events page: addresses by traffic volume over the
  last hour, 24 hours or 7 days (`GET /network-events/top-talkers`).
- `network_analytics.py`, the queries behind both. A connection seen by two
  sensors is counted once: per Suricata community ID only one sensor's events
  are used.
- DNS telemetry from the Suricata sensors. The Suricata ingest worker writes
  each DNS question to `dns_events` (`source = 'suricata'`) with the response
  code of its answer as status, so the DNS telemetry page has data without an
  endpoint DNS collector. A query seen by two sensors, or its query and answer,
  is one row (community ID, DNS identifier, name, type and day).
  `scripts/backfill_dns_events_from_suricata.py` adds the DNS events imported
  before.
- While the assistant prepares an answer it shows animated dots, the current
  step and the elapsed seconds, so a long answer does not look stalled.
- **Create exception** on an incident (ADMIN) opens Detection control with a
  draft exception for the same Wazuh rule on the same host, to stop a confirmed
  false positive from opening new incidents once the Exceptions version is
  applied.
- The Services tab of Detection control also restarts the Suricata ingest and
  the Exposure worker.

### Changed

- Detection control (rules, exceptions, noise suppressions, their inventory,
  versions and the service restarts) is in the Settings menu again, as
  **Settings > Detection control**, instead of Detection > Control.
- Assistant answers that matched no analysis no longer say that model
  generation was not published: the model was not asked.
- A question such as "what is the most exposed host based on risk?" was
  answered with the hosts that have the most incidents; it now reaches the
  exposure data.
- The response language check recognises more Italian words ("piattaforma",
  "problemi", "vulnerabilità", "traffico" and others).
- The source and destination IP filters of Network events also match IPv6
  addresses typed in compact form.

### Fixed

- Incident status changes and analyst notes record the signed-in user as
  their author instead of `local_analyst`; a note can no longer be written
  in another user's name through the request body. Blank status change
  comments are no longer stored.
- The Suricata ingest worker no longer stops on events it cannot store. A
  service-version scan sends probes with NUL bytes, which Suricata copies into
  fields such as `http_method`; PostgreSQL rejects NUL in text and JSONB, so the
  worker crashed on the same line after every restart and network events
  stopped. NUL and unencodable characters are now removed before insert, and an
  event that still fails is skipped and counted in `skipped_unstorable`.
  Database connection errors still stop the batch without advancing the offset.
- `.env.example` explains how to set the Health freshness thresholds for
  deployments with only one or two Wazuh agents.
- Service restarts from the GUI could not work on a standard installation: the
  sudoers allowlist named a development user instead of `ai-soc`, and the Wazuh
  manager container was inspected and restarted with `docker` directly, which
  the API user may not use. Container commands now go through `sudo -n` with
  the exact commands of `deploy/sudoers/ai-soc-service-operations`, which
  covers every restartable service, and a missing permission is reported as
  such.

## v1.0.0 - 2026-12-11

Redesigned interface, exposure management, enforced Detection Control and
operator-network resources. See [release notes](docs/releases/RELEASE_NOTES_v1.0.0.md),
[upgrade](docs/operations/v1.0.0-upgrade.md) and
[release readiness](docs/validation/v1.0.0-release-readiness.md).

### Added

- Exposure management:
  - an inventory of the devices of the monitored networks, from active nmap
    scans (discovery, or ports, services and OS), Wazuh agents and the hosts
    seen by Suricata;
  - vulnerability findings from the Wazuh vulnerability detector (confirmed)
    and from service versions matched against a local copy of the NVD feeds;
  - risk ranked by CISA KEV, FIRST EPSS and CVSS and scaled by the asset
    criticality;
  - one-shot and scheduled scans, restricted to ADMIN and to
    `EXPOSURE_ALLOWED_CIDRS`;
  - Markdown, CSV and PDF reports and an Exposure dashboard.

  New worker `ai-soc-exposure-worker.service`, which needs nmap and alone
  receives raw-socket permissions. New tables come from
  `scripts/create_exposure_tables.py`. See
  [Exposure Management](docs/operations/exposure-management.md).

- Redesigned web interface:
  - navigation in five sections plus System, tabs inside each section, a
    Ctrl/Cmd+K command palette;
  - dark theme by default with a live switch to light;
  - Overview with a "Needs attention" queue;
  - incident and case detail with an AI assessment card and tabs kept in the URL.
- One severity palette for badges, dots, bars and charts: Critical crimson,
  High orange, Medium amber, Low blue. `/metrics/incident-trend` adds a
  `medium` count (risk 40-59), and the Overview trend shows the four severities.
- `scripts/provision_semantic_proof_model.py` and
  `AI_SOC_ASSISTANT_V32_NLI_DEVICE=cpu`: the V3.2 semantic proof can run on CPU
  (float32).
- `CASE_AI_ANALYSIS_MAX_OUTPUT_TOKENS` (default 1536) for the case AI analysis.
- `SURICATA_SENSOR_MODE=remote`: the Health check of the Suricata sensor can
  follow sensors on other hosts (their EVE events reach the SOC over the
  network) by the age of the latest event of each sensor, instead of looking
  for a local Docker container.
- `AI_INFERENCE_BACKEND=remote_openai`: the inference gateway can use an
  existing OpenAI-compatible GPU server on the operator network (SGLang, vLLM)
  instead of a local llama.cpp router, with bearer key file, model alias
  mapping and readiness from the remote `/v1/models`.

### Changed

- The worker enforces the managed noise-suppression and exception versions
  applied in Detection Control and reloads them at every polling cycle. Before
  this release they had no effect. Detection rules and source controls remain
  records.
- Regular expressions in suppressions and exceptions run with a per-alert time
  limit (`regex` module, new dependency). A slow expression is paused and
  reported.
- Detection Quality compares synthetic incidents with the priority and MITRE
  techniques of their scenario.
- Remediation read endpoints no longer call the model; executing an approved
  action uses the stored plan.
- The V3.2 writing prompt states the typed publication rules enforced by the
  proof gate.
- Case AI recommendations are read only from explicit statements.
- Vulnerability backfill report names are timestamped and safe on Windows.
- The gateway unit now `Wants=` the llama.cpp router instead of requiring it.
- The Docker Suricata sensor check explains when the API user cannot reach the
  Docker socket instead of reporting the sensor as stopped.
- Platform Health, `doctor` and `validate-runtime` skip Ollama when
  `AI_OLLAMA_ENABLED=false`.

### Fixed

- Passwords and tokens inside raw telemetry or personal fields allowed by a data
  policy are redacted, also in quoted and escaped JSON.
- A configuration rollback that restores a removed entry no longer fails with a
  duplicate key.
- The Qdrant retention summary test no longer depends on the current date.

### Security / Maintenance

- Repository protection on `main`: signed commits, required pull requests and
  required checks.
- Frontend dependency advisories resolved, including `cross-spawn` 7.1.2 and
  `minimatch` 11.0.10 (development only).

## v0.9.0 - 2026-09-13

Approved for publication on 2026-09-13. Authenticated Cloudflare verification
passed; systemd restart propagation is accepted operational behavior.

### Added

- Shared product-wide design system and reusable enterprise page patterns.
- Clearer contextual AI provenance and fallback presentation.
- Responsive and accessibility improvements across SOC workflows.

### Changed

- Unified navigation, Incident/Case workflows, overview and monitoring pages.
- Harmonized Detection Control, telemetry, governance and authentication surfaces.

### Security / Governance

- Prevent account operations from leaving no enabled administrator, including
  concurrent requests; retain existing RBAC and self-service boundaries.
- Update Next.js to 16.3.5, sharp to 0.35.4 (libheif 1.23.2), and the development
  dependency js-yaml to 4.3.2 to address four dependency security advisories.

### Validation

- Product-wide responsive, accessibility, RBAC and functional regression.
- Production Next.js build/runtime/current-static-asset consistency gate.

See [release notes](docs/releases/RELEASE_NOTES_v0.9.0.md) and
[release readiness](docs/validation/v0.9.0-release-readiness.md).
Earlier release history remains in [release notes](docs/releases/README.md).
