# Sovereign AI SOC v1.0.1 - Guided Investigation, Assistant Answers and Exposure Checks

Release date: 2026-12-13.

v1.0.1 builds on v1.0.0 with five things:

- **Guided incident investigation.** The incident page says what to check and
  what to decide at each stage, from triage to closure, and every status change
  records why it was made and by whom.
- **An Assistant that answers about the network, exposure and the platform.**
  Questions on traffic, DNS names, vulnerable hosts and the SOC itself get a
  computed answer, written in plain language by the model only when every value
  in the text comes from the computed facts.
- **DNS telemetry from Suricata.** The DNS page has data without an endpoint DNS
  collector, and Network events shows the top talkers.
- **Exposure scan profiles and checks.** Full TCP, configuration audit and UDP
  profiles, and 33 checks that turn the inventory into findings without a
  product version.
- **Detection control back in Settings**, with an exception drafted from an
  incident and service restarts that work on a standard installation.

The human-in-the-loop boundaries do not change:

- AI output stays advisory.
- Remediation still requires approval.
- RBAC, roles, severity values and the fail-closed Assistant publication gate
  are unchanged.

v1.0.1 adds no dependency and changes no existing table. Exposure management
gets one new column.

## Highlights

### Guided incident investigation

An **Investigation guide** sits at the top of the incident page. It follows the
incident lifecycle in four stages:

| Stage | Statuses | Question | Decisions |
|---|---|---|---|
| Triage | New | Is this a real threat? | Investigate, Not a threat, Triaged (investigate later) |
| Investigate | Triaged, Investigating, Escalated | What happened, how far did it go and is it still going on? | Threat contained, Resolved, Not a threat, Escalate |
| Respond | Contained | Remove the cause and return to normal | Resolved, Back to investigation |
| Close | Resolved | Record the outcome for whoever reads it next | Close incident, Back to investigation |

- **Steps with live data.** Each stage lists what to look at, with figures from
  the incident: the AI assessment and its suggested next step, related incidents
  in the correlation window, network and DNS records, the top playbook, notes.
  A step opens the right tab, panel or the note box, and is ticked once opened.
- **Status dialog.** Every status change opens a dialog that explains the new
  status and asks for the reason. The reason is required to escalate, contain,
  resolve, close, mark as a false positive or reopen, and is stored in the
  lifecycle audit.
- **Not a threat** asks for the verdict: a *false positive* (the detection was
  wrong) or *expected activity* (it happened, but it is authorised or harmless;
  closed with the reason prefixed by "Expected activity:").
- **Closed incidents** show the outcome, who closed them, when and why, with
  Reopen. For harmless ones, administrators get **Stop similar incidents**,
  which drafts a detection exception.
- **Header.** The status drop-down is replaced by **Change status**, which
  explains each status. Create case becomes a secondary action.
- **Read-only users** see the steps but not the decisions.

### SOC Assistant

The global Assistant answers three new kinds of question, in English and
Italian:

- **Network**, from the Suricata network events: the addresses with the most
  traffic, the most contacted destinations, the addresses in the most alerts,
  the most requested domain names, and the traffic, peers, alerts and names of
  one address. The period comes from the question (24 hours by default, at most
  30 days).
- **Exposure**: the most exposed hosts by risk, the most serious open
  vulnerabilities, a summary, and the vulnerabilities and open services of one
  host.
- **Platform**: its current state from the Health checks, and how its functions
  work, from the product and operations documentation.

How an answer is made:

- **Recognition is semantic.** The question is compared with English and Italian
  example questions of each analysis (`services/assistant/domain_router.py`).
  Calibration with `scripts/eval_domain_question_routing.py`: 53 of 53 questions
  routed to the expected analysis, 3 of 3 unsupported questions recognised, none
  of the 3,484 questions of the Assistant corpora routed to a domain.
- **The answer is computed first.** The model then writes it from the computed
  facts only, in one generation with no retry. The text is published only if
  every digit sequence in it (counts, sizes, scores, addresses, CVEs, dates)
  occurs in the facts and every cited source exists. Otherwise the computed
  answer is shown. The exact values are listed under the text in both cases.
- `AI_SOC_ASSISTANT_DOMAIN_NARRATION=false` turns the model step off.
- A domain question these analyses cannot answer gets the list of supported
  questions.
- While an answer is prepared, the Assistant shows the current step and the
  elapsed seconds.

A question such as "what is the most exposed host based on risk?" used to be
answered with the hosts that have the most incidents; it now reaches the
exposure data.

### Network telemetry

- **DNS telemetry from Suricata.** The Suricata ingest worker writes each DNS
  question to `dns_events` (`source = 'suricata'`), with the response code of its
  answer as status. A query seen by two sensors, or its query and answer, is one
  row. `scripts/backfill_dns_events_from_suricata.py` adds the DNS events
  imported before.
- **Top talkers** on the Network events page: addresses by traffic volume over
  the last hour, 24 hours or 7 days (`GET /network-events/top-talkers`). A
  connection seen by two sensors is counted once.
- The source and destination filters of Network events also match IPv6
  addresses typed in compact form.

### Exposure management

- **Three new scan profiles:**
  - *Full TCP ports* probes every TCP port, so management interfaces on uncommon
    ports are found;
  - *Configuration audit* runs a fixed list of nmap scripts of the `safe`
    category: TLS certificates, SSLv2, POODLE, weak DH, Heartbleed, SSH
    algorithms, SMBv1, SMB signing, MS17-010, VNC and RDP authentication,
    anonymous FTP, NFS and rsync shares, Redis;
  - *UDP essentials* probes 11 UDP ports (SNMP, IPMI, NTP, TFTP, SSDP and
    others) and asks SNMP with the default community `public`.
- **33 exposure and configuration checks** (`exposure_checks.py`) turn the
  inventory into findings with source `check`: Telnet, Docker API without TLS,
  IPMI, reachable databases, VNC without a password, SMB signing not required,
  expired certificates, obsolete SSH algorithms, SNMP `public` and more. They are
  evaluated after every scan and inventory refresh, and close by themselves when
  no longer seen.
- **Each profile closes only the ports it probed.** A UDP or standard scan no
  longer closes services found by another profile.
- **The SOC's own scans are recognised.** Alerts whose source is the scanner,
  against a host among the targets, during the scan or in the 5 minutes after,
  are suppressed as noise with the scan number (`exposure_self_scan.py`).

### Detection control and service operations

- **Settings > Detection control** again holds rules, exceptions, noise
  suppressions, their inventory, versions and service restarts, instead of
  Detection > Control.
- **Create exception** on an incident (ADMIN) opens Detection control with a
  draft exception for the same Wazuh rule on the same host.
- **Service restarts** also cover the Suricata ingest and the Exposure worker.

### Fixes

- **Suricata ingest.** A service-version scan sends probes with NUL bytes, which
  Suricata copies into fields such as `http_method`. PostgreSQL rejects NUL, so
  the worker crashed on the same line after every restart and network events
  stopped. NUL and unencodable characters are now removed before insert; an
  event that still fails is skipped and counted in `skipped_unstorable`.
  Database connection errors still stop the batch without advancing the offset.
- **Service restarts from the GUI** could not work on a standard installation:
  the sudoers allowlist named a development user instead of `ai-soc`, and the
  Wazuh manager container was handled with `docker` directly, which the API user
  may not use. Container commands now go through `sudo -n` with the exact
  commands of `deploy/sudoers/ai-soc-service-operations`, and a missing
  permission is reported as such.
- **Author of status changes and notes.** They record the signed-in user instead
  of `local_analyst`; a note can no longer be written in another user's name
  through the request body. Blank status change comments are no longer stored.
- **Assistant.** Answers that matched no analysis no longer say that model
  generation was not published: the model was not asked. The response language
  check recognises more Italian words.
- **Health thresholds.** `.env.example` explains how to set the freshness
  thresholds for deployments with only one or two Wazuh agents.

## Behaviour Changes To Review Before Upgrading

- **Status changes ask for a reason.** Escalating, containing, resolving,
  closing, marking as a false positive and reopening an incident now require a
  comment in the interface. The API still accepts a change without one.
- **Detection control moves** from Detection > Control to Settings > Detection
  control. Bookmarks to the old page must be updated.
- **Service restarts need the updated sudoers file.** Install
  `deploy/sudoers/ai-soc-service-operations` again, or restarts from the GUI
  report a missing permission.
- **New exposure findings.** The checks run at the first inventory refresh after
  the upgrade and can open findings on hosts already in the inventory (8 on the
  live deployment).
- **More DNS rows.** With Suricata sensors, `dns_events` grows with every DNS
  question they see. Include it in the retention of network telemetry.
- **The Assistant calls the model for domain answers.** Network, exposure and
  platform answers are written by the configured inference backend from the
  computed facts. Set `AI_SOC_ASSISTANT_DOMAIN_NARRATION=false` to keep the
  computed answer only.

## Validation

- **Backend:** `python -m pytest -q` on Python 3.12 with the CI database settings
  gives 1,940 passed, with the three CI deselections. New tests cover:
  - the incident workflow: author and reason of status changes, note author,
    page and dialog structure;
  - network analytics, top talkers and the network questions;
  - domain routing, exposure and platform answers, and the narration check;
  - DNS rows from Suricata;
  - exposure scan profiles, checks, scope-aware closing and self-scan
    recognition;
  - Suricata ingest of NUL bytes;
  - service restarts through sudo.
- **Frontend:** production build, TypeScript and ESLint pass.
- **CI on every merged pull request:** backend, frontend, configuration and
  Docker package validation, plus CodeQL for Actions, JavaScript/TypeScript and
  Python.
- **Documentation:** `./ai-soc docs-validate` reports 27 OK and 0 FAIL.
- **Live deployment:** the Ubuntu 26.04 VM of v1.0.0, with remote SGLang
  inference, Wazuh 4.14 and two remote Suricata sensors, ran each change before
  its merge.
  - 10 of 11 test questions to the Assistant were written by the model and
    published, in 2 to 9 seconds; the eleventh failed the value check and showed
    the computed answer.
  - The DNS backfill turned 28,161 Suricata DNS events into 13,794 rows.
  - The first inventory refresh with the checks opened 8 findings.
  - A governed restart of the frontend succeeded through the installed sudoers
    file.

Details are in the [release readiness record](../validation/v1.0.1-release-readiness.md).

## Upgrade

Follow the [v1.0.0 to v1.0.1 upgrade procedure](../operations/v1.0.1-upgrade.md).
Existing tables do not change. `scripts/create_exposure_tables.py` adds the
column `exposure_services.script_results` when exposure management is in use.

## Known Limitations

- **Assistant narration check.** It checks digit sequences and cited sources.
  Words without digits, such as a host name, are not compared with the facts;
  the exact values listed under the text are the reference.
- **DNS from Suricata** shows only what the sensors see: queries that cross a
  sensor, in clear text. DNS over HTTPS or TLS is not visible, and the client is
  an address unless it is a Wazuh agent.
- **Exceptions from an incident** are drafts. They take effect only when an
  Exceptions version is applied in Detection control.
- **Investigation guide.** Ticked steps are kept in the browser, not shared
  between analysts. Status changes made before v1.0.1 keep `local_analyst` as
  their author.
- **Exposure scan findings** compare version strings with NVD ranges and must be
  confirmed on the host. The UDP profile covers 11 ports. The configuration
  audit uses only `safe` scripts: cipher enumeration, which nmap classes as
  intrusive, is not run. Recent CVEs may lack NVD product data until NVD
  enriches them.
- **Risk bands.** `/metrics/risk-distribution` keeps its own bands (31/61/81),
  while the trend and the interface use 40/60/80.
- **Remote sensor health** is inferred from events. A sensor whose host is
  switched off, or that sees no traffic, is reported as silent.
- **Suricata alerts** are network evidence and do not create incidents by
  themselves.
- **Screenshots.** The Grafana screenshots (14 and 15) come from an earlier
  release.

## Documentation

- [Changelog](../../CHANGELOG.md)
- [Upgrade v1.0.0 to v1.0.1](../operations/v1.0.1-upgrade.md)
- [Release readiness](../validation/v1.0.1-release-readiness.md)
- [User Guide](../product/user-guide.md)
- [AI Capabilities](../product/ai-capabilities.md)
- [Exposure Management](../operations/exposure-management.md)
- [Screenshots](../assets/screenshots/README.md)
