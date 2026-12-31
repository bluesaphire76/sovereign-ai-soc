# Roadmap

This roadmap separates published releases, what is on `main` but not in a release
yet, and future work. The current release is `v1.0.1`; see its
[release readiness](../validation/v1.0.1-release-readiness.md).

| Version | Status | Theme | Highlights |
|---|---:|---|---|
| v0.1 | Historical | SOC lab foundation | Initial lab scaffolding and stable SOC prototype baseline. |
| v0.2 | Completed | Initial SOC platform | Incident views, synthetic scenarios, detection quality foundation and early reporting. |
| v0.3 | Completed | RBAC and hardening | ADMIN/ANALYST/VIEWER roles, user management, Security Audit, session hardening, Nginx headers, secrets hardening and PostgreSQL 18.4 upgrade. |
| v0.4 | Completed | Ingestion quality and observability | Raw event/security alert/incident/case separation, aggregation, deduplication, noise suppression, correlation-first incident creation, AI hardening, reporting, retention and health visibility. |
| v0.5 | Completed | Enterprise demo and workflow polish | Demo scenario pack, enterprise UX, Incident Command Room, AI workflow refinement, Detection Quality review, report/export polish, Suricata network telemetry, DNS context and correlation visualization. |
| v0.6 | Released | AI investigation and governed remediation | Investigation intelligence, evidence confidence, LLM-backed remediation intelligence, approval gates, dry-run simulation, rollback readiness, execution audit trail, replay simulation, controlled internal SOAR workflow actions, Incident Command Center rewrite and observability improvements. |
| v0.7 | Released | Governed AI, semantic memory and operational control | AI providers/OpenRouter, AI Data Control, Qdrant Semantic Memory, Recommended Playbooks, investigation graph, advanced timeline, Detection Control lifecycle/versioning, governed remediation connectors, Operation History, Alertmanager, Loki/Alloy, installability and expanded validation. |
| v0.7.1 | Released | Runtime, memory and API hardening | Llama.cpp local runtime foundation, operational Qdrant semantic memory, HTTPS-first internal platform access, modular `api.py` composition root and permanent API refactor guardrails. |
| v0.8.0 | Released | Grounded Assistant and authoritative analytics | Global, Incident and Case Assistant scopes, compositional typed analytics, V3.2 semantic grounding, SQL/RBAC authority and fail-closed publication. |
| v0.9.0 | Released | UX Harmonization | Shared design system, harmonized SOC workflows, responsive/accessibility validation and last-enabled-ADMIN protection. |
| v1.0.0 | Released | Redesigned Interface, Exposure Management and Operational Hardening | Decision-first interface with dark/light themes and one severity palette, exposure management with KEV/EPSS/CVSS risk, worker-enforced suppressions and exceptions with regex time limits, remote OpenAI-compatible inference, CPU semantic proof and remote Suricata sensors. |
| v1.0.1 | Released | Guided Investigation, Assistant Answers and Exposure Checks | Investigation guide on the incident page with reasoned status changes, Assistant answers on network traffic, exposure and the platform, DNS telemetry from Suricata and top talkers, full TCP, configuration audit and UDP scan profiles with 33 configuration checks, Detection control in Settings with exceptions drafted from incidents, Suricata ingest and service restart fixes. |
| Next | On `main`, not released | SOAR on Network Devices and MCP | SOAR > Activity with approval requests and validated platform alerts, blocks and port isolation on MikroTik, Cisco and FortiGate with dry run, approval and automatic end, MCP server for AI assistants, disk-space and heartbeat alerts. |

## On `main`, Not in a Release Yet

| Feature | How it works | Tested on |
|---|---|---|
| SOAR > Activity | Approval requests and platform alerts in one queue, decided by ADMIN | Live deployment for the alerts |
| Actions on [network devices](../operations/network-devices.md) | Dry run, approval with a password, automatic end | MikroTik: virtual routers. Cisco and FortiGate: simulated devices |
| [MCP server](../operations/mcp-server.md) | An AI assistant reads the SOC and asks for an action, never approves one | Python MCP client, not a commercial assistant |
| Alerts for disk space and for the alert chain itself | Prometheus and Alertmanager deliver to SOAR > Activity | Live deployment |

The first use on a physical router is still to be done. The details and the upgrade
steps are under "Unreleased" in the [changelog](../../CHANGELOG.md).

## Completed Product Themes

- User-approved UX-01 through UX-12: shared design system, navigation, investigation,
  monitoring, operations, governance, responsive and accessibility harmonization.
- Local-first AI SOC architecture.
- Wazuh endpoint/security monitoring.
- Suricata network IDS visibility.
- DNS telemetry context.
- Correlation-first incident creation.
- Human-in-the-loop incident and case workflow.
- AI-assisted investigation and evidence confidence workflows.
- Human-governed remediation with approval, dry-run, rollback readiness, audit trail and replay simulation.
- Controlled SOAR workflow actions limited to safe internal product records.
- RBAC and audit governance.
- Local AI runtime with fallback behavior.
- One inference gateway for all generation, in front of llama.cpp or of a GPU server.
- Settings and policies for external AI providers, which the gateway does not use.
- Llama.cpp local runtime foundation for controlled local model execution.
- AI Data Control policies with deterministic redaction and audit-safe previews.
- Qdrant Semantic Memory for knowledge, historical incident, Detection Control
  and approved/final Case Closure context.
- Platform-aware Recommended Playbooks with deterministic fallback and optional
  LLM synthesis.
- Advanced Incident Timeline and Investigation Graph.
- Detection Control write mode, lifecycle, validation, configuration versioning
  and rollback.
- Governed remediation proposals and internal connectors.
- Service Operations and Operation History.
- HTTPS-first internal platform and observability access alignment.
- Modular FastAPI architecture with `api.py` as a guarded composition root.
- Prometheus/Alertmanager alerting and Loki/Grafana Alloy logging.
- Executive-ready reporting and evidence packs.

## Future Candidate Directions

These are candidate directions, not implemented commitments:

- Additional telemetry connectors.
- Case collaboration enhancements.
- Scheduled report generation.
- Production adapters for provider types beyond OpenAI-compatible endpoints.
- Governed real ticketing, EDR or external SOAR connectors, and skills for more
  network devices, such as Cisco IOS XE.
- Published container images and fuller deployment orchestration.
- Stronger cost/token accounting and provider usage reporting.
- Additional automated documentation and API schema generation.
