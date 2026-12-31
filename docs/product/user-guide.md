# User Guide

This guide follows the user-facing pages present in `frontend/src/app`.

## Navigation

The sidebar has seven sections plus System. Each section has tabs for its pages.

| Section | Tabs |
|---|---|
| Overview | Operations, Executive |
| Incidents | Incidents, Network events, DNS telemetry |
| Cases | List, Board |
| Detection | Quality |
| Exposure | Overview, Assets, Findings, Scans |
| SOAR | Activity, Devices (ADMIN and ANALYST) |
| Assistant | Assistant (ADMIN and ANALYST) |
| System > Health | Platform health, Operation history, Observability |
| System > Settings | Detection control, Users, AI providers, AI data control, Semantic memory, Security audit |

Pages and tabs follow your role: entries you cannot use are not shown.

- **Command palette.** Press Ctrl+K (Cmd+K on macOS) or use the search box at
  the top of the sidebar to open any page by name.
- **Themes.** The dark theme is the default. The sun/moon button next to your
  name switches between dark and light at once; the choice is kept in the browser.

### Severity colours

The same colours are used for badges, dots, bars and charts in both themes:

| Severity | Colour | Risk score |
|---|---|---|
| Critical | crimson; solid badge | 80-100 |
| High | orange | 60-79 |
| Medium | amber | 40-59 |
| Low | blue | 0-39 |

Red without a severity label marks errors and blocked states, not incident
severity.

## Overview

The Overview (Operations tab) opens on what needs a decision now:

- **Four headline numbers:**
  - incidents awaiting triage;
  - high and critical risk;
  - breached SLAs;
  - unassigned cases.
- **"Needs attention":** open cases first, ordered by SLA, open actions and
  risk, then new incidents by risk. Each row links to its detail page.
- **New incidents:** the last seven days by severity.
- **Most active hosts:** by number of incidents.
- **Detection pipeline:** from raw events and security alerts to incidents and
  cases, with what was suppressed, merged or only recorded.

Use it as the starting point for analyst review. The page refreshes every 30 seconds.

## Executive Overview

The Executive tab is designed for management-ready posture review:

- whether the SOC is under control, and the next recommended action;
- open incidents, open cases, high and critical incidents, escalations;
- open cases and high-risk incidents still to pick up;
- how well it is running: deadlines, AI coverage, noise filtered;
- where the risk comes from.

It is intentionally less technical than the Incident Detail and Evidence Pack views.

## Incidents

The Incidents page lists analyst-facing incidents created after ingestion policy, deduplication, suppression and correlation.

Quick filters at the top select all incidents, those to triage, investigating
or escalated, and high or critical risk, with their counts. Host, status and
risk filters sit next to the search box; "More filters" opens the advanced
ones. The View menu switches between all incidents and demo data only (seeded
and synthetic incidents).

Typical workflow:

1. Review severity, status, risk and AI/correlation indicators.
2. Filter or scan for high-risk items.
3. Open an incident detail page.
4. Follow the investigation guide at the top of the page: it lists what to
   look at in the current stage and the decisions that end it.
5. Record each decision with its reason; group related incidents in a case
   when the investigation is wider than one incident.

## Incident Detail / Incident Command Room

Incident Detail is the primary analyst workspace for an incident.

- **Header.** Severity, risk, status, host and MITRE techniques, with the
  Export menu, "Change status" (any status, with its meaning) and "Create
  case".
- **Investigation guide.** Below the header. It shows four stages, Triage,
  Investigate, Respond and Close, with the current one highlighted and the
  ones the incident went straight past marked as skipped. For the current
  stage it lists what to look at; each step opens the right tab, the AI
  assessment, the assistant or the note field, and is ticked once opened in
  this browser (notes are ticked when one exists). Next to the steps are the
  decisions that end the stage:

  | Stage | Status | Decisions |
  |---|---|---|
  | Triage: is this a real threat? | New | Investigate; Not a threat; Triaged, investigate later |
  | Investigate: what happened, how far, still going on? | Triaged, Investigating, Escalated | Threat contained; Resolved; Not a threat; Escalate |
  | Respond: remove the cause | Contained | Resolved; Back to investigation |
  | Close: record the outcome | Resolved | Close incident; Back to investigation |
  | Closed | Closed, False positive | Reopen |

  Every decision opens a dialog that shows the status change and asks for the
  reason, which is saved in the lifecycle audit with the signed-in user's
  name. The reason is required when the incident is escalated, contained,
  resolved, closed, marked as a false positive or reopened. "Not a threat"
  asks for the verdict: **false positive** (the detection is wrong) sets False
  positive; **expected activity** (real, but authorised or harmless) closes
  the incident with a reason that starts with "Expected activity". A closed
  incident shows its outcome, author and reason; for a false positive or
  expected activity, administrators are offered "Stop similar incidents",
  which drafts a detection exception. Viewers see the steps but not the
  decisions. "Hide steps" keeps only the stage bar, and is remembered.
- **AI assessment card.** Below the guide: the AI triage written when the
  alert arrived, the recommended handling and the suggested next step. The
  full analysis is one click away.
- **Tabs.** Overview, AI analysis, Evidence, Graph, Response, Activity and Raw
  data. The selected tab is kept in the URL, so a link opens the same tab.
  Remediation governance and audit panels load only when they are opened.

Key areas:

- Incident overview and lifecycle.
- AI Command Brief.
- Contextual, read-only SOC Assistant for grounded incident questions.
- Risk rationale and evidence summary.
- Advanced Incident Timeline.
- Investigation Graph.
- Similar historical incidents where semantic memory is available.
- Recommended Playbooks retrieved from Qdrant and refined with governed AI.
- Correlation Visualization.
- Raw Wazuh alert details.
- Suricata network evidence where available.
- Endpoint DNS context where available.
- Governed Remediation proposals, approval state and internal conversion links.
- Network actions requested for the incident, for ADMIN and ANALYST.
- Analyst notes and audit context. Notes and status changes record the
  signed-in user as their author.
- Report and evidence pack exports.

DNS context is contextual telemetry only. It is matched by host/client IP and selected time window; it does not imply causal correlation with the incident.

## Correlation Visualization

Correlation Visualization helps answer:

- Why did the platform create this incident?
- Which signals contributed?
- What happened in the timeline?
- Which MITRE or attack-chain elements are involved?
- Which related alerts or incidents support the decision?

Raw JSON remains secondary so the analyst sees context before technical dumps.

## Advanced Incident Timeline

The Advanced Incident Timeline combines linked event, alert, correlation,
lifecycle, AI, note, case and detection/noise records. Use filters to focus on
key events, raw evidence, AI activity, lifecycle changes or case actions.

Raw payload access is role-controlled and is not requested by the standard UI.

## Investigation Graph

The Investigation Graph connects incident or case records to related hosts,
users, IP addresses, processes, files, packages, MITRE techniques, alerts,
detection controls and AI hypotheses.

Graph relationships are investigative context, not proof of root cause. Review
the underlying evidence references and any truncation or redaction warnings.

## Recommended Playbooks

Recommended Playbooks retrieve metadata-aware playbook sections from Qdrant.
The system uses deterministic platform and incident-type checks before optional
LLM synthesis. Guidance includes:

- why a playbook applies;
- immediate analyst checks;
- evidence to collect;
- false-positive checks;
- escalation criteria;
- approval-required containment/remediation considerations;
- closure considerations.

Recommendations are advisory and cannot set severity, close work items,
suppress detections or approve remediation.

## Cases

Cases group incidents into investigation workflows.

The Cases page shows:

- Priority.
- Status.
- Severity.
- SLA posture.
- Closure readiness.
- AI availability.

Use cases when an incident requires ownership, investigation tracking or closure governance.

## Case Detail

Case Detail has the same layout as Incident Detail:

- **Header.** It includes a Workflow menu and a button for the next workflow step.
- **AI assessment card.**
- **Tabs.** Overview, AI analysis, Incidents, Graph, Actions, Response, Closure
  and Activity.
- **Workflow edits.** Owner, assignee, status, severity review, SLA due date and
  status reason open in one dialog. Every change is recorded in the audit log.

The case AI recommendation (status and severity) is read only from explicit
"Recommended status/severity" statements of the analysis.

Case Detail supports:

- Ownership and assignee review.
- SLA target and status.
- Linked incidents.
- Case AI analysis.
- Contextual, read-only SOC Assistant for grounded case questions.
- Persisted AI generation job status.
- Recommended Playbooks.
- Investigation Graph.
- Advisory semantic context for closure review.
- Action planning.
- Notes and audit trail.
- Closure checklist and readiness.
- Case report and evidence exports.

## Contextual SOC Assistant

ADMIN and ANALYST users can use the SOC Assistant from Incident Detail and Case
Detail. Select a suggested question or enter one, optionally include advisory
semantic memory, and submit explicitly. Suggested questions never run
automatically. Ctrl+Enter or Cmd+Enter submits; Enter adds a new line. All
generative work uses the queued standard-profile inference gateway.

The panel is a conversation timeline. A submitted question and assistant
pending turn appear immediately; the complete answer replaces that pending
turn only after deterministic validation. Follow-up questions retain earlier
turns while the current detail page remains mounted. The current provider does
not expose safely validated segments incrementally, so the UI does not simulate
token streaming.

Operational database sources are marked `AUTHORITATIVE`. Qdrant semantic-memory
sources are marked `ADVISORY`; semantic retrieval has its own bounded phase
budget and may fail open.
Similarity does not prove identity, cause, severity, or closure readiness. The
backend checks the whole text written by the model against the evidence and the
source refs before it becomes visible. Sources distinguish operational,
reference, advisory/playbook, analytical-relationship, and semantic-candidate
provenance and use validated internal detail links. Sources follow the answer
directly; technical diagnostics are collapsed by default so the primary flow
remains readable.

Changing record context creates a new opaque conversation ID; the backend
isolates state by authenticated owner, expires it,
and persists only validated IDs and refs. Previous Assistant prose and user
assertions never become operational evidence. There is no browser persistence,
unvalidated streaming, or autonomous action. VIEWER users do not receive the
interactive panel.

The response remains read-only and cannot update incidents, cases, workflows,
detection controls, or remediation decisions. Recommended checks are guidance,
and analytical relationships or semantic candidates never represent a
platform-recorded correlation.

Incident and Case page loads retrieve stored or deterministic content only.
New playbook suggestions, remediation analysis, and AI analysis require their
explicit Generate or Refresh controls. A queued or running operation cannot be
submitted twice.

### Network, exposure and platform questions

The global SOC Assistant answers these questions in English or Italian:

- Network, from the Suricata network events: which IP addresses generate the
  most traffic; which destinations are contacted most (multicast and broadcast
  excluded); which IP addresses are involved in the most Suricata alerts; which
  domain names are requested most; and the traffic, peers and alerts of one
  address, or the names it requested (write the address in the question). Add a
  period such as "yesterday" or "in the last 7 days"; without one the last 24
  hours are used, and at most 30 days.
- Exposure: the most exposed hosts by risk; the most serious open
  vulnerabilities; a summary of the exposure; and the vulnerabilities and open
  services of one host, named by IP address or by host name as in Exposure ›
  Assets.
- Platform: its current state, from the checks of the Health page; and how its
  functions work, from the product and operations documentation.

The answer is computed from the platform data first. The AI model then writes
it in a conversational form from those data only, and the text is published
only if every number, address, identifier and date in it comes from the data;
the list of exact values stays under the text. When the model is unavailable or
its text does not pass that check, the computed answer is shown, marked
"Computed from records". Documentation answers cite the sections they use.
Other questions in these areas, such as why traffic changed, get the list of
supported questions.

## Cases Board

The Board tab of Cases gives a workflow view of cases by status: Open, Triaged,
Investigating, Escalated and Ready to close. The most urgent case is at the top
of its column, and each card shows severity, risk, host, owner, assignee and
missing closure items. Closed cases are hidden until "Show closed" is selected.
It is useful during standups, reviews and demo flows where the case lifecycle
matters more than incident-level details.

## Detection Quality

Detection Quality supports detection engineering review:

- Synthetic scenario coverage.
- Correlation coverage.
- Priority validation.
- MITRE coverage.
- Quality score.
- Weakest scenario.
- Recommended next action.
- AI-generated remediation suggestion for explicit user requests.
- Advisory Qdrant semantic context for reviewed detection patterns.

Synthetic test execution is available to roles permitted by RBAC. Viewer roles are read-only.

## Detection Control Plane

Detection Control Plane provides:

- unified inventory for detection rules, noise suppression and exceptions;
- create/edit/enable/disable/validate operations;
- match previews and matched-event evidence;
- review dates, owners and expiration visibility;
- lifecycle states from draft through approval, activation and disablement;
- configuration snapshots, diffs, validation, apply and rollback;
- advisory semantic context from prior detection/case/historical memory;
- governed service restart previews and operations.

ADMIN approval is required for activation, disablement, configuration apply or
rollback and service restart execution.

Open it from **Settings > Detection control**. The page has five tabs:
Inventory, Changes, Review, Versions and Services.

- **Exception from an incident.** On an incident, **Create exception** (ADMIN)
  opens the entry editor with a draft: the same Wazuh rule on the same host,
  matched on the alert fields. Complete the reason, narrow the fields if only
  part of these alerts is expected, save, then apply a new Exceptions version:
  from then on matching alerts are recorded without opening incidents.
- **Restart after a change.** The Services tab restarts one allowlisted service
  (worker, frontend, inference gateway, Suricata ingest, Exposure worker, SOAR
  executor, Wazuh manager, Suricata) after a configuration change that needs it,
  with a reason and an ADMIN confirmation. The API service user needs the sudoers
  allowlist in `deploy/sudoers/ai-soc-service-operations`; without it the tab
  reports the missing permission instead of restarting.

- **Enforced by the worker.** The active noise-suppression and exception
  versions are applied by the worker, which reloads them at every polling
  cycle. Apply and rollback take effect without a restart, and the Versions tab
  shows "Applied by the AI SOC worker, without a restart".
- **Records only.** Detection rules and source controls remain records: deploy
  their changes in Wazuh or Suricata yourself.
- **Same matcher as the preview.** The match preview uses the worker's matcher.
  An entry whose condition is unclear does not match.
- **Slow expressions.** Regular expressions have a time limit per alert. An
  expression that takes too long is paused for a few minutes and reported, here
  and in Health.

## Exposure

Exposure shows what on the network is vulnerable and how much it matters. Its
data comes from three places:

- active network scans;
- the Wazuh vulnerability detector, on hosts with an agent;
- the hosts that Suricata sees talking.

It is ranked with CISA KEV, EPSS and CVSS.

- **Overview.** It shows:
  - the exposure score;
  - assets, open findings and known exploited vulnerabilities;
  - the highest-risk findings and the assets most at risk;
  - a 30-day trend by severity;
  - the last scan and the freshness of the vulnerability feeds.

  The Export menu downloads the report as Markdown, CSV or PDF.
- **Assets.** One row per device, with risk, address, vendor or host name, OS,
  sources, open findings and known exploited ones. Opening an asset shows its
  open services and findings.
  - ADMIN and ANALYST can set a label, a criticality and notes. Criticality
    scales the risk of every finding of the asset.
  - Only ADMIN can exclude a device from port and service scans.
- **Findings.** One row per vulnerability on a device: risk, CVE, KEV and due
  date, EPSS, CVSS, device, package or service, and source.
  - Agent findings are confirmed.
  - Scan findings compare the version seen on the network with NVD ranges:
    confirm them on the host.
  - ADMIN and ANALYST can accept a risk or mark a false positive, with a
    reason, and reopen it later.
  - A finding no longer detected becomes Fixed by itself.
- **Scans.** The history of scans with their results, the schedules, and the
  state of the KEV, EPSS and NVD copies.
  - Only ADMIN starts, schedules or cancels a scan. Discovery finds the live
    devices; Standard adds ports, services and OS.
  - Excluded devices are inventoried but never probed.
  - An active scan sends traffic to every device in the targets: agree on it
    with the owners of the network first.

See [Exposure Management](../operations/exposure-management.md) for the risk
formula, data sources and limits.

## SOAR

SOAR > Activity gathers what waits for an administrator. Analysts can follow it;
only ADMIN decides. For administrators the menu shows how many items are waiting.

- **Approval requests.** There are two kinds:
  - *Actions on a device*, such as blocking an address on a router. Each one shows
    its dry run: what the device would do, found without changing anything. To
    approve, an administrator types their password. **The network changes at
    once**, and the action ends by itself when its time is over.
  - *Remediation proposals* submitted from an incident or a case. Approving
    records the decision. It does not change a firewall, an endpoint or a
    service.
  - Rejecting needs a reason, which the analyst reads in the request.
- **Actions on devices.** What the SOC changed on the network, when it ends, and
  the history. "In force" means that the device itself showed it. "End now" gives
  the traffic back before the time is over. "Close by hand" appears when a device
  does not confirm the end: use it only after you checked on the device.
- **Alerts.** Problems of the platform itself, sent by Prometheus and
  Alertmanager: disk space running low, a stopped worker, a growing backlog.
  - An alert stays under "To validate" until an administrator validates it, also
    when it has ended.
  - Validating means "seen and taken care of": it does not solve the problem.
    If the problem ends and comes back, a new alert opens.
  - "Validated" keeps the history, with who validated each alert, when and why.
- **Platform alerts are not arriving.** This warning appears when Prometheus or
  Alertmanager has been silent for 15 minutes. Until they are back, no alert can
  reach the page.

### Ask for an Action on a Device

Use **Request an action** in SOAR > Activity, or **Response > Network actions** in
the incident: there the SOC offers the addresses in the fields of the alert, and the
result appears in the timeline. If the dry run warns that the log line has another
address, read the line before you decide: an attacker can make the SOC record a false
source.

A request marked "through an AI assistant" was made by an AI assistant outside the
SOC, such as Claude Code, with the account of an analyst. It follows the same steps:
the assistant can ask, and an administrator decides.

### SOAR Devices

SOAR > Devices lists the routers, switches and firewalls that the SOC can read.

- A new device is read only. An administrator can allow actions; each action
  still needs an approval.
- **Find an address** asks the devices where a host is connected: its MAC address,
  its name and its port.
- **Skills** shows what the SOC can do on each type of device, with its limits.
- **Protected addresses** lists what no action can touch: the SOC, its gateway and
  DNS servers, the devices, and the addresses chosen by your administrator.

More in:

- [Network devices](../operations/network-devices.md): connect a device, and what to
  do when something goes wrong.
- [MCP server](../operations/mcp-server.md): let an AI assistant read the SOC and ask
  for actions.
- [Alertmanager alerting](../operations/v0.7.0-alertmanager-wazuh-backlog-alerting.md):
  the alert rules and the delivery.

## AI Providers

AI Providers shows which provider answers now, with its model and its health, and the
settings of the others: models, allowlists and data handling. For external providers it
says "Not used".

All AI text comes from the inference gateway, in front of the llama.cpp standard
profile or of a GPU server on your network. Other
provider configurations remain visible for governance but cannot be selected
by feature callers: OpenRouter and other external providers receive no SOC data,
whatever their settings say.
Only ADMIN can change provider settings or run the confirmed gateway test.

## AI Data Control

AI Data Control exposes per-feature policy modes, role/provider allowlists,
redaction/evaluation previews and recent policy decisions.

ADMIN can edit policies. ADMIN and ANALYST can run previews. Raw prompts,
responses and secrets are not stored in decision history.

## Semantic Memory

Semantic Memory is available to ADMIN and ANALYST. It shows Qdrant health,
collection/index status, source-type counts, automatic freshness and read-only
search.

ADMIN can explicitly run dry-run/apply backfills and historical-memory
retention cleanup. Apply operations require confirmation.

## Network Events

Network Events displays Suricata-derived IDS telemetry. Use it to understand network-side detections and supporting evidence without treating every network event as an incident.

Top talkers ranks addresses by traffic volume, sent plus received, over the
last hour, 24 hours or 7 days. A connection seen by two sensors is counted
once. Select an address to show the events it sent.

The global SOC Assistant also answers network questions from these events; see
[Network, exposure and platform questions](#network-exposure-and-platform-questions).

## DNS Telemetry

DNS Telemetry displays DNS queries from two sources: the Suricata sensors,
which see the DNS traffic of the monitored networks, and the endpoint DNS
collector, which reports through Wazuh. A Suricata row shows the client and the
resolver addresses and the response code of the answer (for example NXDOMAIN),
but not the process that made the query; a query seen by two sensors is shown
once. Encrypted DNS (DNS over HTTPS or TLS) is not visible to Suricata.

DNS data is useful as context around host activity. It is not causal evidence unless another detection explicitly supports that interpretation.

## Health

Health shows platform and runtime posture:

- API and component status.
- Wazuh freshness.
- Suricata/network ingest status.
- Inference gateway: whether it answers, whether its model is ready, the last model
  used and the last fallback.
- Worker and backlog metrics.
- PostgreSQL and Qdrant, and Ollama when it is enabled.
- Whether external AI is allowed in the settings. The gateway does not use it.
- Optional Grafana, Prometheus and Alertmanager reachability.
- Active users and latest-incident context.

Use Health before demos and after restarts.

The page opens with the checks that need attention, followed by the working
ones grouped as core services, event intake, and monitoring and access.

When the Suricata sensors run on other hosts (`SURICATA_SENSOR_MODE=remote`),
the Suricata sensor check lists each expected sensor and the age of its latest
network event. A sensor silent for longer than
`SURICATA_SENSOR_STALE_AFTER_SECONDS` is named in a warning.

Loki and Grafana Alloy are validated and operated through the observability
stack; they are not currently separate components in `/platform/health`.
DNS telemetry is reviewed on its dedicated page rather than as a separate
Health component.

## Operation History

Operation History lists service status checks, restart previews and restart
attempts with actor, reason, pre/post status and safe outcome details. All
roles can read it. Restart previews require ADMIN or ANALYST; execution is
ADMIN-only and limited to allowlisted services.

## Users and Security Audit

Users and Security Audit are role-aware admin areas:

- ADMIN can manage users and review audit activity.
- ANALYST and VIEWER access is constrained by RBAC.
- Security Audit is admin-only.

See [Admin Guide](../operations/admin-guide.md) and [Security Model](../architecture/security-model.md).
