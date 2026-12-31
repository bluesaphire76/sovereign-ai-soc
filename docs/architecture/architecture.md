# Architecture

Sovereign AI SOC uses a local-first architecture with a Next.js frontend,
modular FastAPI backend, PostgreSQL operational datastore, Qdrant semantic
memory, Wazuh and Suricata signal sources, and one AI inference gateway in front
of a local llama.cpp runtime or a GPU server on the operator's own network.
Separate services scan the network (exposure worker) and act on network devices
after an approval (SOAR executor).

SOAR on network devices, the MCP server and the queue of platform alerts are on
`main` after v1.0.1. They are not part of a release yet.

## System Overview

![High-level architecture](../assets/architecture/high-level-architecture.svg)

Editable Mermaid source: [high-level-architecture.mmd](../diagrams/high-level-architecture.mmd).

## Components

| Component | Role |
|---|---|
| Next.js frontend | Enterprise SOC console for dashboards, incidents, cases, Detection Control, AI governance, semantic memory, health and system information. |
| FastAPI backend | Modular API, RBAC and governance layer for SOC workflow, AI routing, semantic retrieval, remediation and operations. `api.py` is a guarded composition root. |
| PostgreSQL | Operational storage for events, alerts, incidents, cases, users, audit, detection lifecycle, remediation proposals and operation history. |
| Qdrant | Local semantic memory for knowledge-base chunks, historical incidents, Detection Control and approved/final Case Closure context. |
| Wazuh | Host and endpoint security monitoring source. |
| Suricata | Network IDS source normalized into network events. |
| DNS telemetry | DNS context normalized into `dns_events`, from the endpoint DNS collector and from the DNS questions seen by the Suricata sensors. |
| Exposure management | Asset inventory, governed nmap scans run by a dedicated worker, Wazuh vulnerability import, local NVD/KEV/EPSS feeds, configuration checks and risk. |
| AI inference gateway | The only process that generates text, one request at a time. Behind it runs llama.cpp or an OpenAI-compatible GPU server on the local network. Ollama and external providers such as OpenRouter can be configured, but the gateway does not use them. |
| SOAR on network devices | Requests, dry runs, approvals and history of the actions on routers, switches and firewalls. A separate service, the SOAR executor, holds the credentials and is the only one that talks to the devices. |
| MCP server | Optional. Lets an AI assistant outside the SOC read incidents and devices and ask for an action, never approve one. |
| Nginx | TLS reverse proxy and security headers for production-style demo deployments. |
| Detection Control | Governed rules, exceptions, suppression, lifecycle, versioning and rollback. |
| Remediation governance | Proposal lifecycle, internal connectors, approvals, dry-run, rollback and audit views. |
| Observability stack | Prometheus, Grafana, Alertmanager, Loki, Grafana Alloy, cAdvisor, node-exporter. Alertmanager sends its alerts to SOAR > Activity and, optionally, to ntfy. |
| systemd/Docker operations | Runtime management with allowlisted service status/restart controls and Operation History. |

## Data Flow

1. Wazuh, Suricata and DNS collectors produce telemetry.
2. Ingestion normalizes telemetry into internal storage.
3. Raw events and security alerts remain separate from incidents.
4. Aggregation and deduplication reduce repeated signals.
5. Noise suppression prevents known low-value findings from becoming incidents.
6. Correlation-first policy decides whether an incident should be created.
7. Incidents can become cases with ownership, SLA and closure workflow.
8. Qdrant retrieves advisory playbooks and historical context.
9. AI Data Control decides which data a request may contain, and the inference
   gateway generates the text on the local runtime.
10. Analysts use timelines, graphs, Recommended Playbooks and governed
    remediation proposals.
11. An analyst, or an AI assistant through the MCP server, asks for an action on a
    network device. The SOAR executor tries it without changes, an administrator
    approves it, and it ends by itself.
12. Detection changes flow through validation, approval, versioning and audit.
13. Alertmanager delivers the alerts about the platform itself, and an
    administrator validates them.
14. Reports and evidence packs are generated from stored operational context.

See [Ingestion and Correlation Pipeline](ingestion-correlation-pipeline.md) and
[SOAR on Network Devices](soar-network-actions.md).

## Storage Model

The platform separates operational concepts:

- `raw_events`: ingested source-level telemetry.
- `security_alerts`: normalized security alerts derived from source events.
- `incidents`: analyst-facing correlated work items.
- `cases`: multi-incident workflow containers with ownership and closure state.
- `network_events`: Suricata-derived IDS visibility.
- `dns_events`: contextual DNS telemetry.
- detection lifecycle/configuration tables: governed rules and version history.
- exposure tables: assets, services, scans, findings and vulnerability feeds.
- remediation proposal/event tables: proposal state and conversion audit.
- `soar_devices`, `soar_actions`, `soar_lookups`: network devices, actions on them
  with their dry run and decision, and searches for an address.
- `soar_alerts`: alerts about the platform itself, open until validated.
- service operation tables: status checks, previews, restart attempts and outcomes.
- audit/user tables: RBAC and governance.

Qdrant is not the operational source of truth. Its vector records are derived
advisory memory and can be rebuilt from governed source data.

This separation keeps reporting, workflow and detection logic clear.

## AI Runtime Role

The governed AI layer supports:

- Incident AI analysis.
- Qdrant-backed playbook, procedure and historical-context retrieval.
- AI Command Brief generation.
- Risk rationale and evidence summaries.
- Recommended Playbooks, actions and HOW TO EXECUTE guidance.
- Case analysis.
- Detection Quality remediation suggestions.
- The stored AI analysis in reports, evidence packs and the executive PDF.

Every generation goes through `ai-soc-inference-gateway`, which runs one request
at a time on a local Unix socket. `AI_INFERENCE_BACKEND` chooses what is behind it:

- `llama_cpp_router` (default): the llama.cpp router on the SOC host;
- `remote_openai`: an OpenAI-compatible GPU server on the operator's own network.

Without the gateway, the features show deterministic text or say that the AI is not
available.
Ollama and external providers stay configurable, but the gateway does not select
them. External providers are disabled by default and governed by AI Data Control.

AI and semantic memory do not decide access control, mutate lifecycle state by
themselves or execute arbitrary response actions. See
[AI Capabilities](../product/ai-capabilities.md),
[AI Execution Gateway](v0.8-ai-execution-gateway.md) and
[llama.cpp Runtime](v0.7.1-llama-cpp-runtime.md).

An AI assistant outside the SOC is a different case. It uses its own model and
reads the SOC through the MCP server, so AI Data Control does not apply: what it
reads goes to the provider of its model. See [MCP Server](../operations/mcp-server.md).

## Actions on Network Devices

![SOAR on network devices](../assets/architecture/soar-network-actions.svg)

The API receives requests and decisions but has no credentials of the devices. The
SOAR executor has them, but accepts no connection: it works on what it finds in
PostgreSQL and applies the rules again before it acts. Components, states, trust
boundaries and limits are in [SOAR on Network Devices](soar-network-actions.md).

## API Composition Boundary

`api.py` creates the FastAPI application, configures middleware/CORS and calls
`include_app_routers(app)`. Endpoint logic belongs in routers and supporting
schemas/services/security modules. This keeps route inventory and OpenAPI
behavior reviewable while preventing the application entry point from growing
back into a monolith. See [API composition root](api-composition-root.md).

## Local-first Sovereignty View

![Local-first sovereignty architecture](../assets/architecture/local-first-sovereignty-architecture.svg)

Editable Mermaid source: [local-first-sovereignty-architecture.mmd](../diagrams/local-first-sovereignty-architecture.mmd).

## Deployment Model

The repository includes deployment artifacts for:

- Nginx reverse proxy and security headers.
- FastAPI API service.
- Next.js frontend service.
- Suricata EVE ingest worker, which also writes Suricata DNS questions to DNS telemetry.
- DNS collector worker.
- Exposure worker (with raw-socket permissions, for nmap).
- SOAR executor (a user of its own, the only one with the credentials of the
  network devices).
- PostgreSQL lab runtime.
- Qdrant local vector knowledge base.
- AI inference gateway, in front of a llama.cpp router or a GPU server on the local
  network.
- Ollama, in the Docker demo.
- Prometheus/Grafana/Alertmanager observability.
- Loki/Grafana Alloy logging.
- Qdrant backfill and retention timers.

The MCP server is not a service: the AI assistant starts it when it needs it.

Operational consoles such as Grafana, Qdrant and llama.cpp native/router UIs
should be reached through trusted internal or HTTPS-first paths when exposed
beyond local diagnostics.

![Deployment architecture](../assets/architecture/deployment-architecture.svg)

See [Deployment Guide](../operations/deployment-guide.md). Editable Mermaid source: [deployment-architecture.mmd](../diagrams/deployment-architecture.mmd).

## Human-in-the-loop Boundaries

Human operators control:

- Incident escalation and status changes.
- Case ownership, SLA handling and closure.
- Interpretation and validation of AI recommendations.
- External provider enablement and AI data policy.
- Detection Control approval, apply and rollback.
- Semantic memory backfill/retention apply operations.
- Remediation proposal approval and conversion.
- Approval, with a password, of every action on a network device.
- Validation of the alerts about the platform itself.
- Operational response actions.
- Report review and distribution.

The architecture is intentionally AI-assisted, not analyst-replacing.
