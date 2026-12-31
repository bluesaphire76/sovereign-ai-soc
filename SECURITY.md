# Security Policy

## Project security posture

Sovereign AI SOC is a local-first, human-in-the-loop security operations platform.

The project is designed to support:

- local SOC experimentation and demos;
- AI-assisted incident triage;
- Wazuh event ingestion;
- incident and case management;
- security audit visibility;
- role-based access control;
- operational health monitoring.
- governed AI providers and data controls;
- Qdrant semantic memory;
- Detection Control and remediation governance;
- service-operation auditability.
- one inference gateway for all AI text, in front of llama.cpp or of a GPU server
  inside your network;
- actions on routers, switches and firewalls, each approved by an administrator;
- an optional MCP server, so that an AI assistant can read the SOC and ask for
  actions.

AI is used to support investigation, summarization and remediation planning.
Semantic memory supports retrieval. Neither is an autonomous decision or
response authority.

## Supported versions

| Version | Security support |
|---|---|
| `main` / v1.0.2 current baseline | Supported |
| v1.0.1 | Supported; upgrade to v1.0.2 for the fixed vulnerabilities in cAdvisor and in the chart library |
| v1.0.0 | Supported; upgrade to v1.0.1 for the service restart allowlist and the recorded author of incident changes |
| v0.9.x | Supported; last-enabled-ADMIN protection |
| v0.8.x | Supported |
| v0.7.x | Supported |
| v0.6.x | Supported |
| v0.4-v0.5 | Best-effort critical fixes only |
| < v0.4 | Not supported |

## Reporting a vulnerability

Please do **not** report security vulnerabilities through public GitHub issues.

Use one of the following private channels:

1. GitHub private vulnerability reporting, if enabled for this repository.
2. Direct contact with the repository maintainer.

When reporting a vulnerability, please include:

- affected version or commit;
- clear description of the issue;
- steps to reproduce;
- expected impact;
- relevant logs, screenshots or payloads if safe to share;
- whether the issue affects local-only deployments, exposed demo deployments or both.

Do not include production secrets, passwords, tokens, private keys or sensitive personal data in the report.

## Security response expectations

This is an open-source project and response times are best-effort.

Target response times:

| Severity | Target initial response |
|---|---|
| Critical | 72 hours |
| High | 7 days |
| Medium | 14 days |
| Low | Best effort |

Fix timelines depend on impact, reproducibility and project capacity.

## Security boundaries

The following are considered in scope:

- authentication and session handling;
- authorization and RBAC bypasses;
- privilege escalation between `VIEWER`, `ANALYST` and `ADMIN`;
- exposure of secrets or sensitive configuration;
- unauthenticated access to protected API routes;
- security audit bypass or tampering;
- unsafe case/incident operations;
- injection vulnerabilities;
- unsafe file or report handling;
- insecure default deployment configuration.
- AI provider/data-policy bypass;
- unauthorized external transmission of SOC context;
- semantic-memory authorization or data-isolation failures;
- Detection Control/remediation approval bypass;
- arbitrary command execution through Service Operations;
- an action on a network device without the approval of an administrator, against a
  protected address, or that does not end;
- a command or a value that reaches a network device outside the fixed actions of a
  skill;
- exposure of the credentials of the network devices, or of the token of a block
  list;
- an MCP client that can do more than read and ask for an action.

The following are generally out of scope:

- vulnerabilities in local lab infrastructure not caused by this project;
- attacks requiring full administrative access to the host;
- denial-of-service through intentionally excessive local workload;
- vulnerabilities in third-party dependencies without a demonstrated impact on this project;
- findings based only on automated scanner output without validation.

## Deployment security notes

Recommended secure deployment practices:

- keep `.env` and runtime secrets out of version control;
- use strong JWT secrets;
- expose the application only behind a trusted reverse proxy;
- keep API and frontend runtime bindings on `127.0.0.1` where possible;
- use TLS when exposing the UI remotely;
- restrict remote access through a controlled tunnel, VPN or equivalent secure access layer;
- keep Wazuh, PostgreSQL, Python dependencies and Node dependencies updated;
- use `ADMIN` accounts only where required;
- regularly review Security Audit events.
- keep external AI providers disabled until allowlists, redaction and AI Data
  Control are explicitly reviewed;
- bind Qdrant, Ollama, llama.cpp, Grafana, Prometheus, Alertmanager, Loki and
  Alloy to trusted local networks/endpoints;
- expose Grafana, Qdrant, llama.cpp native/router UI and other operational
  consoles only through trusted internal or HTTPS-first access paths;
- use narrow sudoers rules for Service Operations;
- before allowing actions on a network device, list your servers, management network
  and hypervisors in `SOAR_PROTECTED_TARGETS`, compare the key of the device with one
  you trust, and give the SOC the least privilege that the device offers;
- give the MCP server an account of its own with the role `ANALYST`, and decide first
  whether the data it reads may go to the provider of the assistant;
- protect the operating system user of the SOC (`ai-soc`). The SOAR executor runs as a
  user of its own, but it loads the code that `ai-soc` owns. The remaining limits are in
  [SOAR on Network Devices](docs/architecture/soar-network-actions.md#what-this-does-not-cover).

## Secrets handling

The repository must not contain:

- `.env` files with real secrets;
- passwords;
- API tokens;
- private keys;
- production database credentials;
- Cloudflare tunnel credentials;
- Wazuh credentials.
- external AI provider credentials;
- credentials, addresses or configurations of real network devices.

Use the provided example files as templates only.

## Responsible disclosure

Please allow reasonable time for investigation and remediation before public disclosure.

Security fixes may be released as patch versions when appropriate.
