# Sovereign AI SOC

![Release](https://img.shields.io/badge/latest%20tag-v1.0.2-2563eb)
![main](https://img.shields.io/badge/main-v1.0.2%20release-0891b2)
[![Dependency Graph](https://github.com/bluesaphire76/sovereign-ai-soc/actions/workflows/dependabot/update-graph/badge.svg)](https://github.com/bluesaphire76/sovereign-ai-soc/actions/workflows/dependabot/update-graph)
[![CodeQL](https://github.com/bluesaphire76/sovereign-ai-soc/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/bluesaphire76/sovereign-ai-soc/actions/workflows/github-code-scanning/codeql)
[![Public CI](https://github.com/bluesaphire76/sovereign-ai-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/bluesaphire76/sovereign-ai-soc/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-Apache--2.0-2563eb)
![Python](https://img.shields.io/badge/Python-FastAPI-3776AB)
![Next.js](https://img.shields.io/badge/Next.js-16.4.6-000000)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-19.0-336791)
![Qdrant](https://img.shields.io/badge/Qdrant-Vector%20DB-DC244C)
![Wazuh](https://img.shields.io/badge/Wazuh-endpoint%20monitoring-2563eb)
![Suricata](https://img.shields.io/badge/Suricata-network%20IDS-b91c1c)
![Local AI](https://img.shields.io/badge/Local%20AI-llama.cpp%20%7C%20GPU%20server-0f766e)
![SOAR](https://img.shields.io/badge/SOAR-MikroTik%20%7C%20Cisco%20%7C%20FortiGate-7c3aed)
![MCP](https://img.shields.io/badge/MCP-server-2563eb)
![Human-in-the-loop](https://img.shields.io/badge/Human--in--the--loop-by%20design-7c3aed)
![Grafana](https://img.shields.io/badge/Grafana-Observability-F46800)
![Prometheus](https://img.shields.io/badge/Prometheus-Metrics-E6522C)
![Alertmanager](https://img.shields.io/badge/Alertmanager-Alerting-E6522C)
![Loki](https://img.shields.io/badge/Loki-Logs-F2CC0C)
![Alloy](https://img.shields.io/badge/Grafana%20Alloy-Collection-F46800)

Sovereign AI SOC is a local-first, human-governed security operations platform
combining Wazuh, Suricata, correlation-first detection, governed AI providers,
Qdrant Semantic Memory, investigation intelligence, Detection Control,
remediation governance, approved actions on network devices, case workflow,
reporting and observability.

It is built for teams that want AI-assisted SOC workflows without making
external AI providers mandatory. Active generation goes through a single-owner
inference gateway. Behind it runs either the local llama.cpp runtime or an
OpenAI-compatible GPU server on the operator's own network
(`AI_INFERENCE_BACKEND=remote_openai`). Ollama, OpenRouter, and other
OpenAI-compatible endpoints remain configurable low-level integrations but are
not active generation paths in gateway mode.

The current release is `v1.0.2 - SOAR on Network Devices, MCP Server and Platform Alerts`.
See the [release notes](docs/releases/RELEASE_NOTES_v1.0.2.md), the
[release-readiness record](docs/validation/v1.0.2-release-readiness.md) and the
[GitHub Release](https://github.com/bluesaphire76/sovereign-ai-soc/releases/tag/v1.0.2).

New in this release:

- **SOAR on network devices.** Block an address or isolate a switch port on MikroTik,
  Cisco and FortiGate. An administrator approves each action, and each one ends by
  itself.
- **An MCP server.** An AI assistant such as Claude Code reads the SOC and asks for
  actions. It cannot approve them.
- **SOAR > Activity.** One page for what waits for an administrator, including the
  alerts about the platform itself.

See [SOAR and MCP](#soar-and-mcp). To update an existing deployment, follow the
[upgrade procedure](docs/operations/v1.0.2-upgrade.md).

## For First-Time Visitors

- Want to understand the product? Start with [Product Overview](docs/product/product-overview.md).
- Want to evaluate it safely? Start with [Evaluation Guide](docs/product/evaluation-guide.md).
- Want to run it locally? Start with [External User Quickstart](docs/product/external-user-quickstart.md).
- Want to see the architecture? Start with [Architecture](docs/architecture/architecture.md).
- Want to act on routers and switches? Start with [Network Devices](docs/operations/network-devices.md).
- Want to connect an AI assistant? Start with [MCP Server](docs/operations/mcp-server.md).
- Want to evaluate v1.0.2? Start with [Release Notes](docs/releases/RELEASE_NOTES_v1.0.2.md)
  and the [upgrade notes](docs/operations/v1.0.2-upgrade.md).

## Product Preview

Most screenshots below come from a live deployment of v1.0.1, before the SOAR
section was in the menu. Host names, addresses and domain names are replaced with
example values. The dark theme is the default; a light theme can be switched on at any
time. The SOAR images show v1.0.2 with sample data.

Sovereign AI SOC is a local-first, human-in-the-loop security operations platform that combines detection, AI-assisted investigation, case workflow, governance and observability.

![Sovereign AI SOC Primary Dashboard](docs/assets/screenshots/01-primary-dashboard.png)

The Overview opens on what needs a decision now: four headline numbers, open cases and new incidents ordered by urgency, the seven-day incident trend by severity, the most active hosts and the detection pipeline.

---

### SOC Operations

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/02-incidents-workbench.png" alt="Incidents workbench">
      <br>
      <strong>Incidents Workbench</strong>
      <br>
      One table of incidents with risk, host, status and quick filters for triage, investigation and high risk.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/03-incident-ai-analysis.png" alt="AI-assisted incident analysis">
      <br>
      <strong>AI-assisted Incident Analysis</strong>
      <br>
      The AI triage written when the alert arrived, the AI brief and its limitations, kept advisory.
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/04-incident-ai-situation-brief.png" alt="AI situation brief">
      <br>
      <strong>Incident Detail and AI Assessment</strong>
      <br>
      The AI assessment with the suggested next step, below the investigation guide and above the tabs for evidence, graph and response.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/05-incident-correlation-timeline-attack-chain.png" alt="Correlation timeline and attack chain">
      <br>
      <strong>Investigation Graph</strong>
      <br>
      Evidence-backed relationships between the incident, hosts, MITRE techniques and AI context.
    </td>
  </tr>
</table>

---

### Response Workflow & Governance

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/07-incident-remediation-governance.png" alt="Remediation governance">
      <br>
      <strong>Remediation Governance</strong>
      <br>
      A response plan by phase and governed remediation proposals that change nothing until a human approves them.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/08-case-kanban-sla-workflow.png" alt="Case Kanban and SLA workflow">
      <br>
      <strong>Case Board</strong>
      <br>
      Where each investigation stands, with owner, SLA and missing closure items.
    </td>
  </tr>
</table>

---

### Detection Quality & Control Plane

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/09-detection-quality-validation.png" alt="Detection quality validation">
      <br>
      <strong>Detection Quality Validation</strong>
      <br>
      Synthetic scenario validation, detection coverage and analyst-oriented next actions.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/10-detection-control-plane.png" alt="Detection control plane">
      <br>
      <strong>Detection Control Plane</strong>
      <br>
      Every applied configuration is a numbered version; suppressions and exceptions are enforced by the worker without a restart.
    </td>
  </tr>
</table>

---

### Platform Health & Observability

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/13-platform-health-components.png" alt="Platform health components">
      <br>
      <strong>Platform Health</strong>
      <br>
      Runtime checks across AI, ingestion, Wazuh, local or remote Suricata sensors, database and workers.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/14-grafana-ai-soc-observability-foundation.png" alt="Grafana AI SOC observability foundation">
      <br>
      <strong>Grafana Observability</strong>
      <br>
      Historical metrics for the AI SOC platform, infrastructure and runtime components.
    </td>
  </tr>
</table>

---

### New in v1.0.2: SOAR on Network Devices

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/31-soar-activity.png" alt="SOAR activity">
      <br>
      <strong>SOAR Activity</strong>
      <br>
      What waits for an administrator, with the dry run of each action, and what is in force on the network. One request comes from an AI assistant.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/32-soar-approval.png" alt="Approval of an action">
      <br>
      <strong>Approval with a Password</strong>
      <br>
      What changes, for how long, how it ends and what the dry run found on the device, before the administrator types their password.
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/34-soar-request-from-incident.png" alt="Request an action from an incident">
      <br>
      <strong>Request from an Incident</strong>
      <br>
      An analyst asks for a block. The SOC offers the addresses in the fields of the alert, not those in the text of a log or of the AI.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/33-soar-devices.png" alt="SOAR devices">
      <br>
      <strong>Devices and Skills</strong>
      <br>
      Routers, switches and firewalls, the port where a host is connected, and what the SOC may do on each type of device.
    </td>
  </tr>
</table>

---

### New in v1.0.1

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/26-incident-investigation-guide.png" alt="Incident investigation guide">
      <br>
      <strong>Investigation Guide</strong>
      <br>
      Triage, Investigate, Respond and Close: what to check now, with figures from the incident, and the decisions that end the stage.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/27-incident-status-dialog.png" alt="Status change dialog">
      <br>
      <strong>Status Changes with a Reason</strong>
      <br>
      Every change explains the new status and records why and by whom; Not a threat separates false positives from expected activity.
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/28-dns-telemetry-suricata.png" alt="DNS telemetry from Suricata">
      <br>
      <strong>DNS Telemetry from Suricata</strong>
      <br>
      The DNS questions seen by the network sensors, with the answer status, without an endpoint collector.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/30-exposure-scan-profiles.png" alt="Exposure scan profiles">
      <br>
      <strong>Scan Profiles and Checks</strong>
      <br>
      Full TCP, configuration audit and UDP profiles, and 33 checks that turn the inventory into findings.
    </td>
  </tr>
</table>

### New in v1.0.0

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/17-case-detail-ai-assessment.png" alt="Case detail with AI assessment">
      <br>
      <strong>Case Detail</strong>
      <br>
      The case AI assessment, the suggested next step and the case facts at a glance.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/18-executive-overview.png" alt="Executive overview">
      <br>
      <strong>Executive Overview</strong>
      <br>
      Is the SOC under control, what needs a decision and where the risk comes from.
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/20-primary-dashboard-light.png" alt="Overview in the light theme">
      <br>
      <strong>Light Theme</strong>
      <br>
      The same pages in the light theme, switched live from the sidebar.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/19-network-events-suricata.png" alt="Suricata network events">
      <br>
      <strong>Network Events</strong>
      <br>
      Suricata alerts, flows, DNS, TLS and HTTP events from local or remote sensors.
    </td>
  </tr>
</table>

### Exposure Management

<table>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/22-exposure-overview.png" alt="Exposure overview">
      <br>
      <strong>Exposure Overview</strong>
      <br>
      Exposure score, known exploited vulnerabilities, highest-risk findings and the assets most at risk.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/23-exposure-findings.png" alt="Exposure findings">
      <br>
      <strong>Vulnerability Findings</strong>
      <br>
      Risk ranked by CISA KEV, EPSS and CVSS, from Wazuh agents (confirmed) and network scans (version match).
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/assets/screenshots/24-exposure-assets.png" alt="Asset inventory">
      <br>
      <strong>Asset Inventory</strong>
      <br>
      Every device seen by scans, agents and Suricata, with OS, sources and open findings.
    </td>
    <td width="50%">
      <img src="docs/assets/screenshots/25-exposure-scans.png" alt="Scans and feeds">
      <br>
      <strong>Scans and Feeds</strong>
      <br>
      One-shot and scheduled scans, governed and audited, and the freshness of the local NVD, KEV and EPSS copies.
    </td>
  </tr>
</table>

## Additional Product Views

Additional screenshots are available in [`docs/assets/screenshots`](docs/assets/screenshots), including technical evidence, control plane inventory, the command palette, network top talkers, the platform alerts and extended observability views.

## How the Platform Works

1. Security events are collected from local detection sources such as Wazuh and Suricata.
2. The ingestion pipeline normalizes, deduplicates and suppresses known operational noise.
3. Relevant signals are correlated into explainable incidents.
4. Qdrant retrieves advisory playbooks and historical/operational context.
5. A single-owner inference gateway serializes local standard-profile
   generation with deterministic fallback.
6. The contextual Assistant serves global, incident and case questions through
   typed analytics, authoritative evidence and V3.2 semantic proof, and answers
   network, exposure and platform questions from computed facts.
7. Analysts investigate through timelines, graphs, cases and Recommended Playbooks,
   guided on each incident from triage to closure.
8. An analyst, or an AI assistant through the MCP server, asks to block an address or
   isolate a port. After a dry run and the approval of an administrator, the SOAR
   executor acts on the device, checks the result there and ends the action on time.
9. Detection and remediation changes pass through lifecycle, approval and audit controls.
10. Health, Operation History, metrics and selected logs provide operational confidence.
    Alerts about the platform itself wait in SOAR > Activity until an administrator
    validates them.

## Why Sovereign AI SOC

SOC teams need faster interpretation, clearer evidence handling and better decision support. Security data is also sensitive: raw alerts, hostnames, commands, DNS lookups, IDS events and case notes often cannot be sent to external services without policy review.

Sovereign AI SOC demonstrates a local-first approach:

- Security telemetry and semantic memory can stay in the local environment.
- AI generation runs through the inference gateway, on the local llama.cpp standard
  profile or on a GPU server inside your network.
- The gateway never calls an external AI provider: their settings and policies exist,
  but are not in use.
- Deterministic ingestion, suppression and correlation decide what becomes an incident.
- Analysts remain in control of escalation, response, case closure and reporting.
- Containment on the network starts only after an administrator approves it.
- Reports and evidence packs are generated locally for audit and executive communication.

## Key Capabilities

| Area | Capability |
|---|---|
| Unified SOC experience | Shared semantic design system, role-aware navigation, harmonized investigation/operations/governance workspaces and responsive keyboard-accessible controls |
| Detection sources | Wazuh host/security monitoring, Suricata network IDS visibility and DNS telemetry from endpoint collectors or Suricata sensors |
| Event model | Separation between raw events, security alerts, incidents and cases |
| Ingestion quality | Aggregation, deduplication, watermarking, backlog tracking and noise suppression |
| Incident creation | Correlation-first logic before incident creation, with observed-only and suppressed paths |
| Incident workflow | Investigation guide from triage to closure, status changes with a recorded reason and author, lifecycle, Advanced Timeline, Investigation Graph, Similar Incidents, Recommended Playbooks and evidence context |
| Case workflow | Ownership, SLA posture, closure readiness, linked incidents, persisted AI jobs, semantic closure context, graph and Kanban |
| AI providers | Single-owner inference gateway over a Unix socket, in front of the local llama.cpp standard profile or of a GPU server on your network; other provider configurations are inactive in gateway mode |
| AI Assistant | Global, Incident and Case Assistant scopes with closed typed analytics, SQL authority, V3.2 semantic grounding and fail-closed publication; network, exposure and platform answers computed first and narrated only from the computed facts |
| AI Data Control | Per-feature role/provider policy, deterministic redaction, previews and audit-safe decision history |
| Semantic memory | Qdrant knowledge base, historical incidents, Detection Control and approved/final Case Closure memory |
| Remediation workflow | LLM-backed intelligence, persistent proposals, approvals, dry-run, rollback readiness, replay and safe internal conversions |
| SOAR on network devices | Block an address on a MikroTik router, quarantine it on a FortiGate, isolate a port on a Cisco SG300, SG350 or CBS switch; dry run, approval with a password, automatic end, protected addresses, result read back from the device |
| MCP server | Ten tools for an AI assistant such as Claude Code: nine read incidents, devices, alerts and requests, one asks for an action that an administrator must approve |
| Exposure management | Asset inventory from scans, agents and Suricata; findings from the Wazuh vulnerability detector, NVD version matching and 33 configuration checks; risk from KEV, EPSS and CVSS; standard, full TCP, configuration audit and UDP scan profiles |
| Detection engineering | Detection Quality plus Detection Control inventory, lifecycle, validation, versioning, rollback, exceptions (also drafted from an incident) and noise operations |
| Executive workflow | Executive dashboard, executive insights, decision brief and concise management reporting |
| Reporting | Incident reports, case reports, evidence packs, executive PDFs and professional export naming |
| Governance | Backend-default-deny RBAC, Security Audit, last-enabled-ADMIN protection, user management, semantic-memory boundaries and Operation History |
| Observability | Expanded Health, Prometheus/Grafana metrics, Alertmanager alerts validated in SOAR > Activity, optional ntfy notifications and Loki/Grafana Alloy selected-log troubleshooting |

## AI Capabilities

AI is used across the workflow, not only for triage.

Active generative features use the local-only Unix socket
`/run/ai-soc/inference-gateway.sock`. The gateway checks that the model is ready,
uses one fixed model (`ai-soc-standard` with llama.cpp) and serializes work by
analyst-aware priority.
The Contextual Assistant supports Global, Incident and Case scopes through the
shared `/assistant/query` architecture. Operational facts remain SQL-authoritative,
analytical results retain typed derivation provenance, and Qdrant remains
discovery/support only. One maximum local Qwen answer generation must pass V3.2
whole-response semantic proof before atomic publication; rejection produces a
deterministic fail-closed response. See
[AI Execution Gateway](docs/architecture/v0.8-ai-execution-gateway.md) and
[Grounded Assistant Response](docs/architecture/v0.8-ai-assistant-grounded-response.md).
The production architecture adds compositional `SemanticQueryAST` planning,
authorized cross-incident evidence, typed provenance and bounded conversation
state; see [Global Assistant Product Recovery](docs/architecture/v1.3-global-assistant-product-recovery.md)
and [V3.2 Hybrid Semantic Grounding](docs/architecture/v1.1-ai-assistant-v3-2-semantic-grounding.md).

- Incident AI analysis for situation summaries, risk rationale and evidence interpretation.
- Structured AI Command Brief with provider/model visibility.
- Evidence summaries that connect raw alert context, correlation data, network evidence and DNS context without inventing causality.
- Qdrant-backed, platform-aware Recommended Playbooks with deterministic fallback.
- Recommended actions and remediation guidance, including HOW TO EXECUTE steps.
- Case analysis, open gaps, decision points and workflow support.
- Correlation explanation to help answer why an event became an incident.
- Detection Quality assistance for synthetic scenarios, weak coverage areas and next recommended action.
- LLM-backed remediation intelligence with governance labels, approval requirements, dry-run, rollback readiness and replay simulation.
- Controlled SOAR support for allowlisted internal workflow actions such as remediation tasks, notes, case actions and audit records.
- SOAR activity page where administrators approve requests and validate platform alerts, such as disk space running low.
- Actions on network devices (MikroTik, Cisco Small Business, FortiGate prepared but off): block an address or isolate a port for a limited time, after a dry run and the approval of an administrator with their password.
- MCP server that lets an AI assistant read the SOC and ask for such an action, never approve or apply one.
- The stored AI analysis in incident and case reports, in the evidence pack and in the executive PDF.
- Network, exposure and platform answers in the global Assistant: computed first, then written by the model from the computed facts only, and published only when every value in the text comes from them.
- Runtime observability, timeout handling, deterministic fallback and visible LLM profile/model metadata when the local model is unavailable or routed by task.
- External-provider policy, deterministic redaction and audit-safe data-control decisions.

The platform does not autonomously execute destructive or external operational
response actions. AI and semantic memory provide interpretation,
recommendations and draft guidance. Controlled execution is limited to
allowlisted internal product records and to the actions on network devices that an
administrator approves one by one; EDR, identity, ticketing and external SOAR
connectors remain disabled/proposal-only.

See [AI Capabilities](docs/product/ai-capabilities.md) for the full model.

## SOAR and MCP

New in v1.0.2. Both parts are optional and stay off until you set them up.

![SOAR on network devices](docs/assets/architecture/soar-network-actions.svg)

1. **Ask.** An analyst asks from an incident or from SOAR > Activity. An AI assistant
   can ask too, through the MCP server. The request names an action of a fixed list,
   an address, a duration and a reason. Nobody writes a command.
2. **Try.** The SOAR executor asks the device what would happen, without changing
   anything. Protected addresses, such as the SOC and its gateway, are refused at
   every step.
3. **Approve.** An administrator reads the dry run and types their password.
4. **Act.** The executor, the only service with the credentials of the devices, starts
   the action and reads it back from the device. Only then the page says "In force".
   A MikroTik router downloads its block list by itself, so the SOC never gets the
   right to change its configuration.
5. **End.** Every action has an end. An administrator can end it earlier.

| Device | Action | Longest | Tested on |
|---|---|---|---|
| MikroTik, RouterOS 7.18 or later | Block an address | 24 hours | Virtual routers, RouterOS 7.18 and 7.25 |
| Cisco SG300, SG350, CBS | Isolate the port of a host | 4 hours | Simulated device only |
| FortiGate (off by default) | Quarantine an address | 24 hours | Simulated device only |

What an AI assistant reads through the MCP server goes to the provider of its model:
with a cloud model, incidents and addresses leave your network.

Read more: [Network Devices](docs/operations/network-devices.md),
[MCP Server](docs/operations/mcp-server.md) and
[SOAR on Network Devices](docs/architecture/soar-network-actions.md) (architecture,
trust boundaries and limits).

## Detection Sources

Sovereign AI SOC combines host, security and network visibility:

- **Wazuh** provides endpoint/security monitoring, host context, agent state, rules, levels and security findings.
- **Suricata** provides network IDS visibility through normalized network events.
- **DNS telemetry** provides DNS context matched by host/client IP and time window, from endpoint collectors or from the DNS questions seen by the Suricata sensors. DNS context is contextual telemetry only and does not imply causal correlation with an incident.
- **Internal normalization** separates raw events, security alerts, incidents and cases so that each workflow has a clear responsibility.

See [Detection Sources](docs/product/detection-sources.md).

## Human-in-the-loop by Design

The product is designed for analyst-controlled security operations:

- Deterministic policy determines suppression, correlation and incident creation.
- AI and semantic memory explain, retrieve, summarize and recommend.
- Analysts decide escalation, ownership, response, closure and reporting.
- ADMIN controls external AI enablement, Detection Control apply/rollback,
  semantic-memory operations and privileged service restarts.
- Remediation remains human-governed through approval, dry-run, rollback readiness and audit trail checks.
- Controlled SOAR actions are limited to allowlisted internal workflow records; identity, host and endpoint changes are not executed.
- A network device changes only after an administrator approves the action with their password. Each action is on a fixed list, spares the protected addresses and ends by itself.
- Admin-only areas such as Security Audit and user management remain protected by RBAC.
- Evidence packs and audit trails preserve accountability.

## Local-first Architecture

The core runtime is local:

- Browser and Next.js frontend.
- FastAPI backend.
- PostgreSQL operational datastore.
- Qdrant local semantic memory.
- Wazuh and Suricata signal sources.
- Local AI runtime through the inference gateway, in front of the llama.cpp router or
  of a GPU server on your network.
- Optional SOAR executor, which connects only to the network devices you add.
- Optional MCP server, started by an AI assistant over SSH, without a network port.
- Optional governed OpenAI-compatible providers such as OpenRouter, inactive in
  gateway mode.
- Prometheus, Grafana, Alertmanager, Loki and Grafana Alloy.
- Local report and evidence pack generation.
- Nginx and systemd deployment for production-style demo environments.

No external AI provider is required for the core product flow.

## What This Is Not

- Not an autonomous response engine.
- Not a SaaS SOC or hosted data-processing service.
- Not a production one-command installer.
- Not a replacement for analyst validation, RBAC, audit review or governed approval.

![High-level architecture](docs/assets/architecture/high-level-architecture.svg)

More complete diagrams are available in [Architecture](docs/architecture/architecture.md), with editable Mermaid sources in [docs/diagrams](docs/diagrams).

## Demo Flow

A concise product demo can follow this path:

1. Open the Dashboard or Executive Dashboard to show SOC posture.
2. Review active incidents, risk distribution and operational health.
3. Open a correlated incident in the Incident Command Room.
4. Explain provider/model visibility, AI Command Brief and evidence boundaries.
5. Review the Advanced Timeline, Investigation Graph and Recommended Playbooks.
6. Inspect Correlation Visualization to show why deterministic policy created the incident.
7. Review endpoint DNS context or Suricata evidence where available.
8. Create/review a Governed Remediation proposal and its approval boundary.
9. Open SOAR > Activity to show what waits for an administrator and the platform alerts.
10. Open Detection Control to show lifecycle, versions, exceptions/noise and semantic context.
11. Create or open a case and review SLA, graph, playbooks and closure context.
12. Open AI Providers, AI Data Control and Semantic Memory.
13. Open Health, Operation History and Grafana observability.
14. Generate reports and close with Security Audit/RBAC.

See [Demo Guide](docs/product/demo-guide.md) for presenter talking points.

## Quick Start / Demo Start

The repository is designed for a local lab or product demo environment.
Runtime values are configured through `.env`, which must never be committed.
For the shortest safe path, use the canonical
[External User Quickstart](docs/product/external-user-quickstart.md) and
[Ubuntu Guided Demo Installer](docs/operations/ubuntu-installer-guide.md).

Recommended first pass on Ubuntu 24.04 LTS or newer:

```bash
./install-demo.sh --check
./install-demo.sh --apply
./install-demo.sh --check-observability
./install-demo.sh --observability-plan
```

The guided installer checks Ubuntu prerequisites, prepares the repository-local
demo environment, validates Docker packaging, detects Grafana, Prometheus,
Alertmanager, cAdvisor, node-exporter, Loki, Grafana Alloy, and the optional
ntfy bridge, then shows safe next steps.

It is not a production installer: it never runs `sudo` or `apt`, starts or
stops Docker Compose or containers, pulls Ollama/llama.cpp models, seeds demo
data, or exposes dashboards publicly.

After the repository-local preparation succeeds, use one reviewed demo path:

```bash
./ai-soc install --profile demo --dry-run
./ai-soc install --profile demo --apply
./ai-soc demo-info
./ai-soc demo-seed --apply
./ai-soc demo-validate
./ai-soc release-check
```

This prepares a local lab workflow, not a production deployment. Wazuh and
Suricata are optional for synthetic demo data and required only when evaluating
their real telemetry. The inference gateway is the active local AI path and
requires an operator-managed llama.cpp model, or a GPU server on your network, for
the complete AI-assisted experience. A GPU is not required.

See [INSTALL.md](INSTALL.md), [Evaluation Guide](docs/product/evaluation-guide.md)
and [Demo Guide](docs/product/demo-guide.md) for the complete workflow.

Review the generated `.env` and set environment-specific PostgreSQL, Wazuh,
Qdrant and local runtime values before starting services.

`validate-runtime` performs read-only checks against a running local instance.
`demo-seed` uses dry-run mode by default and creates clearly marked synthetic
demo records only when `./ai-soc demo-seed --apply` is used. `demo-validate`
is read-only, never seeds data, and can optionally write an ignored local
validation artifact with `./ai-soc demo-validate --write-report`.

`demo-status` is read-only. `demo-up`, `demo-down` and `demo-restart`
default to a dry run and modify service state only when `--apply` is passed.
They act together on the four application services of the host
(`ai-soc-inference-gateway`, `ai-soc-api`, `ai-soc-worker` and `ai-soc-frontend`),
and `--apply` needs all four units. They do not touch Wazuh, Suricata, PostgreSQL,
Qdrant, Grafana, Prometheus, Alertmanager, Loki, Ollama, llama.cpp or Docker
Compose. If systemd permissions are required, the lifecycle helper fails safely
and prints the manual commands.

Before publishing or sharing a release, run the read-only release checker:

```bash
./ai-soc release-check
./ai-soc release-check --skip-runtime --skip-frontend-build --skip-pytest --json
./ai-soc release-check --write-report
./ai-soc release-check --strict
```

The default check is read-only and runs repository, installability, packaging,
demo, runtime, Python, backend test, frontend build, Compose and documentation
checks. Skip flags support faster targeted validation without changing local
state. `--write-report` stores ignored local Markdown and JSON artifacts under
`reports/validation/`; `--strict` turns every warning into a blocking result.

The controlled Docker demo foundation includes the API, frontend, PostgreSQL,
Qdrant and Ollama without claiming a full production deployment. It has no
inference gateway, so the AI features show deterministic text or say that the AI is
not available:

```bash
./ai-soc package-validate
./ai-soc package-validate --build
```

The default packaging validation does not build or run containers. The build
mode creates local application images only; Ollama models are selected and
downloaded manually. See
[Docker Demo Packaging Foundation](docs/operations/docker-demo-packaging.md).

Create an initial admin user after backend dependencies and database connectivity are available:

```bash
AI_SOC_ADMIN_USERNAME=admin \
AI_SOC_ADMIN_PASSWORD='<set-a-strong-password>' \
AI_SOC_ADMIN_DISPLAY_NAME='SOC Administrator' \
python3 scripts/create_default_admin_user.py
```

Development commands used by the project:

```bash
# Backend, from repository root after installing local Python dependencies.
PYTHONPATH=. .venv/bin/uvicorn api:app --host 127.0.0.1 --port 8008

# Frontend.
cd frontend
npm install
npm run build
npm run start
```

Optional local knowledge base indexing for Qdrant-backed RAG:

```bash
# Recreate the configured collection and index Markdown files from knowledge_base/.
PYTHONPATH=. .venv/bin/python rag_index.py --recreate
```

Incident brief, case analysis, Similar Incidents, Detection Quality/Control
context and Recommended Playbooks can use the configured `QDRANT_COLLECTION`.
The Health page reports `WARN` when Qdrant is reachable but the configured
collection is missing or empty.

For playbook-only changes, use the selective dry-run/apply reindex documented in
[Qdrant Semantic Memory](docs/architecture/v0.7-qdrant-semantic-memory.md) so
historical and operational memory is preserved.

Production-style demo deployments in this repository use Nginx and systemd service names already documented in `deploy/`:

```bash
sudo systemctl restart ai-soc-api
sudo systemctl restart ai-soc-frontend
sudo systemctl status ai-soc-api --no-pager
sudo systemctl status ai-soc-frontend --no-pager
```

Suricata and DNS telemetry have dedicated deployment artifacts:

- `deploy/systemd/ai-soc-suricata-ingest.service`
- `deploy/systemd/ai-soc-dns-collector.service`
- `deploy/suricata/docker-compose.yml`

See [Deployment Guide](docs/operations/deployment-guide.md) for a fuller operational view.

After replacing the production `.next` build, restart `ai-soc-frontend.service`
before testing current JS/CSS assets. Isolated preview builds do not require a
production restart. Upgrading from v1.0.1 also needs new Python packages, four new
tables and one new index; follow the
[upgrade procedure](docs/operations/v1.0.2-upgrade.md). From v1.0.0, apply the
[v1.0.1 upgrade](docs/operations/v1.0.1-upgrade.md) first, and from v0.9.0 the
[v1.0.0 upgrade](docs/operations/v1.0.0-upgrade.md) before both.

## Public CI Validation

GitHub Actions validates backend tests and Python syntax, the frontend production build, and public Docker Compose configuration syntax without starting runtime services.
The public CI workflow also runs safe `./ai-soc` CLI smoke checks that do not
require local runtime services.

Run the lightweight repository baseline check locally:

```bash
python3 scripts/validate_public_ci_baseline.py
```

## Documentation Index

- [Documentation Home](docs/README.md)
- [External User Quickstart](docs/product/external-user-quickstart.md)
- [Evaluation Guide](docs/product/evaluation-guide.md)
- [Feature Map](docs/product/feature-map.md)
- [Ubuntu Guided Demo Installer](docs/operations/ubuntu-installer-guide.md)
- [Troubleshooting](docs/operations/troubleshooting.md)
- [Ports and Components](docs/operations/ports-and-components.md)
- [Product Overview](docs/product/product-overview.md)
- [Architecture](docs/architecture/architecture.md)
- [Installation and Demo Guide](INSTALL.md)
- [AI Capabilities](docs/product/ai-capabilities.md)
- [Detection Sources](docs/product/detection-sources.md)
- [Ingestion and Correlation Pipeline](docs/architecture/ingestion-correlation-pipeline.md)
- [User Guide](docs/product/user-guide.md)
- [Admin Guide](docs/operations/admin-guide.md)
- [Demo Guide](docs/product/demo-guide.md)
- [Deployment Guide](docs/operations/deployment-guide.md)
- [Docker Demo Packaging Foundation](docs/operations/docker-demo-packaging.md)
- [Security Model](docs/architecture/security-model.md)
- [Reporting Guide](docs/product/reporting-guide.md)
- [Observability Architecture and Operations Guide](docs/operations/v0.6.0-observability.md)
- [Alertmanager Wazuh Backlog Alerting](docs/operations/v0.7.0-alertmanager-wazuh-backlog-alerting.md)
- [Loki and Grafana Alloy](docs/operations/v0.7.0-minimal-loki-observability.md)
- [AI Providers](docs/architecture/v0.7-external-ai-provider-abstraction.md)
- [llama.cpp Runtime](docs/architecture/v0.7.1-llama-cpp-runtime.md)
- [AI Data Control](docs/architecture/v0.7-ai-data-control-policy.md)
- [Qdrant Semantic Memory](docs/architecture/v0.7-qdrant-semantic-memory.md)
- [Investigation Graph](docs/architecture/v0.7-investigation-graph.md)
- [Governed Remediation Connectors](docs/architecture/v0.7-governed-remediation-connectors.md)
- [Service Operations and Operation History](docs/operations/v0.7-service-operations-history.md)
- [Exposure Management](docs/operations/exposure-management.md)
- [Network Devices](docs/operations/network-devices.md)
- [MCP Server](docs/operations/mcp-server.md)
- [SOAR on Network Devices: Architecture](docs/architecture/soar-network-actions.md)
- [AI Inference Gateway](docs/operations/ai-inference-gateway.md)
- [v1.0.2 Release Notes](docs/releases/RELEASE_NOTES_v1.0.2.md)
- [v1.0.2 Upgrade](docs/operations/v1.0.2-upgrade.md)
- [v1.0.2 Release Readiness](docs/validation/v1.0.2-release-readiness.md)
- [v1.0.1 Release Notes](docs/releases/RELEASE_NOTES_v1.0.1.md)
- [v1.0.1 Upgrade](docs/operations/v1.0.1-upgrade.md)
- [v1.0.1 Release Readiness](docs/validation/v1.0.1-release-readiness.md)
- [v1.0.0 Release Notes](docs/releases/RELEASE_NOTES_v1.0.0.md)
- [v1.0.0 Upgrade](docs/operations/v1.0.0-upgrade.md)
- [v1.0.0 Release Readiness](docs/validation/v1.0.0-release-readiness.md)
- [v0.9.0 Release Notes](docs/releases/RELEASE_NOTES_v0.9.0.md)
- [v0.9.0 UX Harmonization](docs/ux-harmonization/v0.9.0-summary.md)
- [v0.9.0 Release Readiness](docs/validation/v0.9.0-release-readiness.md)
- [Changelog](CHANGELOG.md)
- [v0.8.0 Release Notes](docs/releases/RELEASE_NOTES_v0.8.0.md)
- [v0.7.1 Release Notes](docs/releases/RELEASE_NOTES_v0.7.1.md)
- [v0.7.0 Release Notes](docs/releases/RELEASE_NOTES_v0.7.0.md)
- [v0.6.0 Release Notes](docs/releases/RELEASE_NOTES_v0.6.0.md)
- [v0.6 Release Checklist](docs/validation/v0.6-release-checklist.md)
- [Roadmap](docs/product/roadmap.md)
- [Screenshot Checklist](docs/assets/screenshots/README.md)
- [Architecture Asset Notes](docs/assets/architecture/README.md)

Compatibility quick links retained for external validators and older bookmarks:

- [External User Quickstart compatibility link](docs/external-user-quickstart.md)
- [Ubuntu Guided Demo Installer compatibility link](docs/ubuntu-installer-guide.md)
- [Troubleshooting compatibility link](docs/troubleshooting.md)
- [Docker Demo Packaging compatibility link](docs/docker-demo-packaging.md)
- [Demo Guide compatibility link](docs/demo-guide.md)

Existing release and validation notes:

- [Release Notes v0.4.0](docs/releases/RELEASE_NOTES_v0.4.0.md)
- [Release Notes v0.2.0-rc1](docs/releases/RELEASE_NOTES_v0.2.0-rc1.md)
- [v0.3 Release Notes](docs/releases/v0.3-release-notes.md)
- [v0.4 Release Checklist](docs/validation/v0.4-release-checklist.md)
- [v0.5 Demo Scenario Pack](docs/validation/v0.5-demo-scenario-pack.md)
- [v0.5 Suricata Network Telemetry](docs/validation/v0.5-suricata-network-telemetry.md)
- [v0.5 DNS Telemetry Pilot](docs/validation/v0.5-dns-telemetry-pilot.md)
- [v0.7 Expanded Validation Harness](docs/validation/v0.7-expanded-validation-harness.md)
- [v0.7 External AI Provider Abstraction](docs/architecture/v0.7-external-ai-provider-abstraction.md)
- [v0.7 AI Data Control Policy](docs/architecture/v0.7-ai-data-control-policy.md)

## Roadmap

| Version | Status | Focus |
|---|---:|---|
| v0.2 | Completed | Initial SOC platform, incident views, synthetic scenarios and detection quality foundation |
| v0.3 | Completed | RBAC, user management, Security Audit, session hardening, Nginx headers and PostgreSQL upgrade |
| v0.4 | Completed | Ingestion quality, event separation, correlation-first incident creation, noise suppression, AI hardening, reporting and observability |
| v0.5 | Completed | Demo scenario pack, enterprise UX, Incident Command Room, case workflow, report/export polish, Suricata, DNS context and correlation visualization |
| v0.6 | Released | AI investigation intelligence, human-governed remediation, Incident Command Center rewrite, replay simulation, controlled internal SOAR workflow actions and observability improvements |
| v0.7 | Released | Governed AI providers/data control, semantic memory, Recommended Playbooks, graph/timeline, Detection Control lifecycle, governed connectors, Operation History, Alertmanager/Loki/Alloy and installability |
| v0.7.1 | Released | Llama.cpp runtime foundation, operational Qdrant memory, HTTPS-first platform access, modular `api.py` composition root and API refactor guardrails |
| v0.8.0 | Released | Grounded Global, Incident and Case Assistant, compositional authoritative analytics, V3.2 semantic proof and fail-closed publication |
| v0.9.0 | Released | Product-wide UX Harmonization, responsive/accessibility regression and last-enabled-ADMIN protection |
| v1.0.0 | Released | Redesigned interface and severity palette, exposure management (inventory, scans, KEV/EPSS/CVSS risk, reports), enforced Detection Control suppressions and exceptions, remote inference backend, CPU semantic proof and remote Suricata sensors |
| v1.0.1 | Released | Guided incident investigation with reasoned status changes, Assistant answers on network, exposure and platform, DNS telemetry from Suricata and top talkers, exposure scan profiles and configuration checks, Detection control in Settings with exceptions from incidents, Suricata ingest and service restart fixes |
| v1.0.2 | Released | SOAR on network devices with dry run, approval and automatic end, SOAR > Activity with validated platform alerts, MCP server for AI assistants, disk-space and heartbeat alerts |

See [Roadmap](docs/product/roadmap.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
