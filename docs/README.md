# Sovereign AI SOC Documentation

This is the canonical documentation entry point for the repository.

The current release is v1.0.2, SOAR on Network Devices, MCP Server and Platform Alerts.
The documentation below describes this release unless marked historical. See the
[release notes](releases/RELEASE_NOTES_v1.0.2.md),
[release readiness](validation/v1.0.2-release-readiness.md) and the
[changelog](../CHANGELOG.md).

## Start Here

- [Product overview](product/product-overview.md)
- [Feature map](product/feature-map.md)
- [Evaluation guide](product/evaluation-guide.md)
- [External user quickstart](product/external-user-quickstart.md)
- [Installation and demo guide](../INSTALL.md)
- [User guide](product/user-guide.md)
- [Architecture](architecture/architecture.md)
- [Admin guide](operations/admin-guide.md)
- [Troubleshooting](operations/troubleshooting.md)

## Choose Your Path

| Audience | Start here | Goal |
|---|---|---|
| First-time GitHub visitor | [Product overview](product/product-overview.md) and [Evaluation guide](product/evaluation-guide.md) | Understand the platform and evaluate it safely. |
| SOC analyst / manager | [User guide](product/user-guide.md) and [Demo guide](product/demo-guide.md) | Understand workflows, cases, reports and demo narrative. |
| Operator / admin | [Installation guide](../INSTALL.md), [Admin guide](operations/admin-guide.md) and [Deployment guide](operations/deployment-guide.md) | Prepare and validate a local/demo deployment. |
| Network administrator | [Network devices](operations/network-devices.md) and [SOAR on network devices](architecture/soar-network-actions.md) | Connect routers and switches, and know what the SOC may do on them. |
| Security reviewer | [Security model](architecture/security-model.md), [SOAR on network devices](architecture/soar-network-actions.md), [AI Data Control](architecture/v0.7-ai-data-control-policy.md) and [Qdrant Semantic Memory](architecture/v0.7-qdrant-semantic-memory.md) | Review governance, data boundaries and advisory memory. |
| Contributor | [Contributing](../CONTRIBUTING.md), [API composition root](architecture/api-composition-root.md) and docs validation below | Make safe, reviewable changes. |

## Current Capability Guides

| Area | Documentation |
|---|---|
| v1.0.2 release | [Release notes](releases/RELEASE_NOTES_v1.0.2.md), [upgrade](operations/v1.0.2-upgrade.md) and [screenshots](assets/screenshots/README.md) |
| v1.0.1 release | [Release notes](releases/RELEASE_NOTES_v1.0.1.md) and [upgrade from v1.0.0](operations/v1.0.1-upgrade.md) |
| v1.0.0 release | [Release notes](releases/RELEASE_NOTES_v1.0.0.md) and [upgrade from v0.9.0](operations/v1.0.0-upgrade.md) |
| Exposure management | [Exposure management](operations/exposure-management.md) and the Exposure section of the [user guide](product/user-guide.md) |
| Actions on network devices | [Network devices](operations/network-devices.md), [architecture](architecture/soar-network-actions.md) and the SOAR section of the [user guide](product/user-guide.md) |
| AI assistants outside the SOC (MCP) | [MCP server](operations/mcp-server.md) |
| UX Harmonization (v0.9.0) | [v0.9.0 summary](ux-harmonization/v0.9.0-summary.md), [release notes](releases/RELEASE_NOTES_v0.9.0.md) and [upgrade](operations/v0.9.0-upgrade.md) |
| Product surface | [Feature map](product/feature-map.md) and [Evaluation guide](product/evaluation-guide.md) |
| Grounded AI Assistant | [Global Assistant recovery](architecture/v1.3-global-assistant-product-recovery.md), [V3.2 semantic grounding](architecture/v1.1-ai-assistant-v3-2-semantic-grounding.md) and [Part B analytics](architecture/v1.2-ai-assistant-part-b-global.md) |
| AI inference gateway, llama.cpp and GPU server | [AI inference gateway](operations/ai-inference-gateway.md) and [AI execution gateway design](architecture/v0.8-ai-execution-gateway.md) |
| AI provider registry: Ollama, OpenRouter and others | [External AI provider abstraction](architecture/v0.7-external-ai-provider-abstraction.md) and [llama.cpp Runtime](architecture/v0.7.1-llama-cpp-runtime.md) |
| AI data governance | [AI Data Control policy](architecture/v0.7-ai-data-control-policy.md) |
| Qdrant semantic memory | [Qdrant Semantic Memory](architecture/v0.7-qdrant-semantic-memory.md) |
| Recommended playbooks | [Metadata-aware indexing](architecture/v0.7.0-qdrant-playbook-metadata-indexing.md) and [LLM synthesis](architecture/v0.7.0-qdrant-recommended-playbooks-llm.md) |
| Investigation visualization | [Investigation Graph](architecture/v0.7-investigation-graph.md) and [Advanced Incident Timeline](architecture/v0.7-advanced-incident-timeline.md) |
| Detection governance | [Detection Rule Lifecycle](architecture/v0.7-detection-rule-lifecycle.md) and [Exceptions and Noise Operations](operations/v0.7-exceptions-noise-operations.md) |
| Governed remediation | [Governed Remediation Connectors](architecture/v0.7-governed-remediation-connectors.md) |
| Runtime operations | [Service Operations and Operation History](operations/v0.7-service-operations-history.md) |
| Metrics, alerting and logs | [Observability](operations/v0.6.0-observability.md), [Alertmanager](operations/v0.7.0-alertmanager-wazuh-backlog-alerting.md) and [Loki/Alloy](operations/v0.7.0-minimal-loki-observability.md) |
| Validation and installability | [Expanded validation harness](validation/v0.7-expanded-validation-harness.md), [Ubuntu installer](operations/ubuntu-installer-guide.md) and [Docker demo packaging](operations/docker-demo-packaging.md) |

## Documentation Taxonomy

- `docs/product/`: user-facing behavior, workflows, demos and roadmap.
- `docs/architecture/`: current architecture, security model and feature design.
- `docs/operations/`: installation, administration, observability and runbooks.
- `docs/releases/`: published release history, including the v1.0.2 release notes.
- `docs/ux-harmonization/`: v0.9.0 design system, implementation plan and final summary.
- `docs/validation/`: historical validation evidence and current validation guides.
- `docs/diagrams/`: editable Mermaid architecture sources.
- `docs/assets/`: committed screenshots and rendered architecture assets.

Top-level Markdown files under `docs/` are compatibility stubs for older links.
Canonical documents live in the folders above.

## Historical Documents

Versioned v0.2-v0.6 documents record the design and validation state at the
time they were written. They are intentionally retained for traceability and
must not be interpreted as the current product surface when a newer current
guide exists.

## Documentation Validation

Run both validators after changing documentation:

```bash
./ai-soc docs-validate
.venv/bin/python scripts/validate_docs_structure.py
```

The validators check the canonical taxonomy, compatibility stubs, local links,
external-user command references and obvious secret patterns.
