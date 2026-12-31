# Feature Map

This map helps first-time evaluators connect user-facing features to the
implementation areas and validation evidence in the repository.

| Domain | User-facing feature | Backend / module area | Docs | Validation |
|---|---|---|---|---|
| Incident workflow | Investigation guide from triage to closure, status dialog with reason, AI Brief, timeline and graph | `routers/incidents*`, `incident_ai_brief.py`, `incident_timeline.py`, `investigation_graph.py`, `frontend/src/lib/incident-workflow.ts` | [User guide](user-guide.md), [AI capabilities](ai-capabilities.md) | incident, API route and OpenAPI tests, `tests/test_incident_workflow_guide.py` |
| Case workflow | Cases list, Cases board, case AI analysis and closure readiness | `routers/cases*`, `case_ai_analysis.py`, `case_timeline.py` | [User guide](user-guide.md), [Demo guide](demo-guide.md) | case workflow and report tests |
| Exposure management | Asset inventory, vulnerability findings (Wazuh agents and network scans), configuration checks, KEV/EPSS/CVSS risk, scan profiles, scheduled scans, reports | `exposure_*.py` (including `exposure_checks.py` and `exposure_self_scan.py`), `routers/exposure.py`, `workers/exposure_worker.py` | [User guide](user-guide.md), [Exposure management](../operations/exposure-management.md) | `tests/test_exposure.py`, `tests/test_exposure_profiles.py` |
| Network telemetry | Suricata network events, top talkers, DNS telemetry from endpoint collectors and Suricata | `workers/suricata_ingest_worker.py`, `network_analytics.py`, `suricata_dns.py`, `routers/network_events.py`, `routers/dns_events.py` | [Detection sources](detection-sources.md), [User guide](user-guide.md) | `tests/test_network_analytics.py`, `tests/test_suricata_dns.py`, `tests/test_suricata_ingest_worker.py` |
| AI Assistant | Global, incident and case scopes; network, exposure and platform answers computed first and narrated from the facts | `services/assistant/` (including `domain_router.py` and `narration.py`), `routers/assistant.py` | [AI capabilities](ai-capabilities.md), [User guide](user-guide.md) | assistant tests, `tests/test_ai_assistant_domain_router.py`, `tests/test_ai_assistant_domain_answers.py`, `scripts/eval_domain_question_routing.py` |
| AI runtime | Ollama default, llama.cpp local path and governed external providers | `ai_provider_*`, `llm_client.py`, `llama_cpp_profiles.py` | [AI capabilities](ai-capabilities.md), [AI Providers](../architecture/v0.7-external-ai-provider-abstraction.md), [llama.cpp runtime](../architecture/v0.7.1-llama-cpp-runtime.md) | AI provider, routing and policy tests |
| AI governance | AI Data Control, deterministic redaction and provider audit metadata | `ai_data_control_policy.py`, `ai_provider_redaction.py`, `ai_provider_audit.py` | [AI Data Control policy](../architecture/v0.7-ai-data-control-policy.md), [Security model](../architecture/security-model.md) | policy, redaction and security audit tests |
| Semantic memory | Qdrant knowledge base, similar incidents, playbooks and detection/case memory | `qdrant_knowledge.py`, `rag_*`, `qdrant_auto_index.py`, semantic-memory routers | [Qdrant Semantic Memory](../architecture/v0.7-qdrant-semantic-memory.md) | Qdrant, retrieval and playbook validators |
| Detection governance | Settings > Detection control: lifecycle, versioning, validation, rollback, exceptions drafted from an incident and governed service restarts | `detection_control*`, `detection_rule_lifecycle.py`, `service_operations.py`, `deploy/sudoers/ai-soc-service-operations` | [Detection Rule Lifecycle](../architecture/v0.7-detection-rule-lifecycle.md), [User guide](user-guide.md) | detection control, lifecycle and service operation tests |
| Remediation governance | Proposals, approvals, dry-run, rollback readiness and safe internal conversions | `remediation/`, remediation routers and services | [Governed Remediation Connectors](../architecture/v0.7-governed-remediation-connectors.md), [AI capabilities](ai-capabilities.md) | remediation and approval tests |
| SOAR activity | Approval requests and platform alerts in one queue, validated by ADMIN; heartbeat of the alert chain | `soar/`, `routers/soar.py`, `frontend/src/app/soar/` | [User guide](user-guide.md), [Alertmanager alerting](../operations/v0.7.0-alertmanager-wazuh-backlog-alerting.md) | `tests/test_soar_activity.py` |
| Actions on network devices | Inventory of routers, switches and firewalls, dry run, approval with password, time-limited blocks and port isolation, MCP server for AI assistants | `soar/`, `workers/soar_executor.py`, `routers/soar.py`, `frontend/src/app/soar/devices/`, `frontend/src/components/soar/` | [Network devices](../operations/network-devices.md), [User guide](user-guide.md) | `tests/test_soar_actions.py`, `tests/test_soar_drivers.py`, `tests/test_soar_mcp.py` |
| Observability | Health, Prometheus metrics, Alertmanager, Loki/Alloy and Operation History | `platform_health.py`, `routers/metrics.py`, `service_operations.py` | [Admin guide](../operations/admin-guide.md), [Observability](../operations/v0.6.0-observability.md) | runtime validation, docs validation and dashboard JSON checks |
| Reporting | Incident reports, case reports, evidence packs and executive PDFs | `report_builder.py`, `evidence_pack_builder.py`, `executive_pdf_builder.py` | [Reporting guide](reporting-guide.md) | report and export tests |
| Deployment | Ubuntu guided preparation, Docker demo packaging and reverse-proxy artifacts | `install-demo.sh`, `scripts/install_demo_ubuntu.py`, `deploy/` | [Evaluation guide](evaluation-guide.md), [Deployment guide](../operations/deployment-guide.md), [Ubuntu installer](../operations/ubuntu-installer-guide.md) | installer, package and release checks |

## Boundaries

- AI and Qdrant provide context and recommendations, not final authority.
- External AI is disabled by default and governed by AI Data Control.
- Controlled SOAR remains limited to allowlisted internal product records. Actions
  on network devices are a separate path: a fixed list of actions, approved one by
  one by an administrator, each with an end.
- Production deployment requires operator-owned hardening beyond the local demo
  preparation flow.
