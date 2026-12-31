# Security Model

Sovereign AI SOC is designed around local-first data sovereignty, secure
defaults, backend RBAC, auditability and human-controlled operations.

## Local-first Data Sovereignty

Core telemetry, semantic memory, AI prompts/output, reports and evidence packs
can remain in the local environment. Every generation goes through one inference
gateway, in front of a llama.cpp runtime or a GPU server on your own network.

The gateway never selects an external provider, so no request of the platform goes
to one. Their settings and policies remain in the interface, disabled by default.
With a GPU server the address is yours to choose: the SOC does not check that it is
inside your network, and sends it the text without the redaction for external
providers.

The exception is an AI assistant that you connect through the optional
[MCP server](../operations/mcp-server.md): it uses its own model, so what it reads
goes to the provider of that model.

## RBAC

The platform uses role-based access control:

- `ADMIN`: administrative access, Security Audit, user management and SOC workflows.
- `ANALYST`: investigation workflows and operational SOC actions where permitted.
- `VIEWER`: read-only access with restricted workflow actions.

See [permission-matrix-v0.3.md](permission-matrix-v0.3.md).

## Security Audit

Security Audit records governance-relevant activity such as:

- Authentication events.
- RBAC denials.
- User management.
- Privileged SOC actions.
- AI provider tests, external calls and blocked calls.
- AI Data Control decisions.
- Detection Control lifecycle/configuration changes.
- remediation proposal transitions and conversions.
- service status/restart operations.
- network devices: changes, confirmed keys, requests, approvals, results and wrong
  passwords at an approval.

The Security Audit page is intended for ADMIN users.

## Session and Token Hardening

Authentication uses a backend signing secret configured through `.env`. The secret must be at least 32 characters and should be randomly generated.

Never commit:

- `.env`
- credentials
- access tokens
- database backups
- generated reports containing sensitive data
- provider runtime configuration containing credentials

## Nginx and Browser Security

The repository includes Nginx security header snippets and local TLS proxy configuration. Sensitive application routes use no-store cache controls.

## AI Provider and Data Boundaries

AI can summarize, recommend and explain. It does not automatically execute
operational response.

The gateway does not use external providers. If a later version does, these
safeguards are already in the code:

- global external-provider disable switch;
- provider enablement and configuration checks;
- per-feature allowlists;
- AI Data Control policy modes;
- deterministic redaction;
- provider tests with a harmless prompt, today only for the runtime behind the
  gateway;
- safe audit metadata without raw prompts/responses;
- deterministic fallback.

`FULL_CONTEXT_ADMIN_ONLY` is not unredacted-secret mode: secrets and
credentials remain redacted.

AI does not automatically:

- Terminate processes.
- Disable accounts.
- Block traffic.
- Modify firewall rules.
- Close incidents or cases.
- Override RBAC.
- Suppress detections.
- Bypass provider/data policy.
- Treat semantic similarity as proof.

## Semantic Memory Boundary

Qdrant stores advisory derived context. It must not be used for primary
deduplication, final severity, automatic suppression, incident/case closure,
Detection Control approval or remediation authorization.

Knowledge, historical incident, Detection Control and Case Closure source types
remain distinguishable. Case Closure memory includes only final or explicitly
approved outcomes.

## Detection and Remediation Boundaries

Detection Control writes require server-side validation and role-specific
lifecycle transitions. Apply, rollback, approval and disable actions are
ADMIN-only.

Governed remediation can create internal records, documents and Detection
Control drafts. Its ticketing, firewall, EDR and SOAR connectors are
disabled/proposal-only: approving a proposal changes nothing outside the SOC.
Arbitrary shell input is not accepted.

## Actions on Network Devices

The SOC changes a network device only after an administrator approves the request
with their password. The limits below are in the code, not in a prompt:

- An action comes from the fixed list of a skill, on one IPv4 address, for a
  limited time. Nobody, person or AI, can write a command.
- Protected addresses are refused when an action is requested, when it is approved
  and when it starts. The port of a machine that also has a protected address is
  not isolated, as far as the routers, the switch, the exposure inventory and the
  SOC host know its addresses.
- An approval is for the dry run that the administrator read. The dry run says when
  the log line of the incident has an address that no field of the alert has: the
  source can be forged.
- A separate service, the SOAR executor, holds the credentials. The API and the
  MCP server cannot read them, and neither talks to a device.
- The key or certificate of a device is confirmed by an administrator. If it
  changes, the SOC does not log in.
- MikroTik routers give the SOC read-only access and download the list of blocked
  addresses by themselves, with their own limits on what they accept.
- The MCP server works with an ANALYST account and has no tool to approve, apply or
  remove an action. Text from logs and devices is marked as untrusted data.

The trust boundaries, and what they do not cover, are in
[SOAR on Network Devices](soar-network-actions.md). To install and use it, read
[Network devices](../operations/network-devices.md) and
[MCP server](../operations/mcp-server.md).

## Service Operations

Service Operations uses a fixed allowlist and command shape. Restart execution
is ADMIN-only, requires reason and confirmation, and stores a safe operation
record. The API cannot restart itself through its own request.

## Human Approval

Analysts remain responsible for:

- Validating AI guidance.
- Performing containment or remediation.
- Escalating or closing incidents.
- Closing cases.
- Distributing reports.
- Reviewing semantic context and playbooks.
- Approving Detection Control or remediation changes where their role permits.
- Approving, as ADMIN and with a password, every action on a network device.
- Validating, as ADMIN, the alerts about the platform itself.

## Contextual Telemetry Boundaries

DNS telemetry is context, not proof:

> DNS context is matched by host/client IP and selected time window only. It does not imply causal correlation with the incident.

This wording should be preserved in reports, UI and demos.

Semantic memory has an equivalent boundary:

> Retrieved semantic memory is advisory context only. Current deterministic
> evidence, RBAC, audit and human validation remain authoritative.
