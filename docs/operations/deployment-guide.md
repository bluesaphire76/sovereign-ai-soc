# Deployment Guide

Sovereign AI SOC is intended for local lab and production-style demo deployments. The repository includes Nginx, systemd and collector artifacts that support that model.

![Deployment architecture](../assets/architecture/deployment-architecture.svg)

Editable Mermaid source: [deployment-architecture.mmd](../diagrams/deployment-architecture.mmd).

## Runtime Components

| Component | Typical role |
|---|---|
| Nginx | TLS termination, reverse proxy and security headers. |
| Next.js frontend | SOC user interface on port `3000` behind Nginx. |
| FastAPI backend | API service on port `8008` behind Nginx. |
| PostgreSQL | Operational datastore. |
| Qdrant | Local vector knowledge base for SOC playbook context used by RAG-enabled AI workflows. |
| Wazuh | Host/security telemetry source. |
| Suricata | Network IDS telemetry source. |
| AI inference gateway, with a llama.cpp router or a GPU server on the local network | The only active generation path, one request at a time through a Unix socket. |
| Ollama / external AI providers | Configurable low-level integrations, not active generation paths in gateway mode. |
| Prometheus/Grafana/Alertmanager | Optional metrics, dashboards and alerts about the platform, shown in SOAR > Activity. |
| Loki/Grafana Alloy | Optional selected platform-log storage and collection. |
| Exposure worker | Optional. Scans the networks you allow with nmap and imports the vulnerability feeds. |
| SOAR executor | Optional. Reads the network devices and does the approved actions. The only service with their credentials. |
| MCP server | Optional. An AI assistant starts it over SSH; it has no port and no unit. |
| systemd workers/timers | API, frontend, ingestion and Qdrant maintenance process management. |

The SVG above is committed so the architecture remains visible in Markdown viewers that do not render Mermaid directly.

## Configuration

Start from `.env.example`:

```bash
cp .env.example .env
```

Set local values for:

- Wazuh indexer URL and credentials.
- PostgreSQL host, database, user and password.
- Qdrant URL, collection and knowledge base path if RAG context is enabled.
- `AI_INFERENCE_BACKEND`: the llama.cpp router URL and profile models, or the URL and
  model of a GPU server on your network.
- AI provider registry and AI Data Control policy paths.
- External provider credentials only when explicitly governed.
- Authentication secret.
- Ingestion and health thresholds.
- Retention policy.
- With network devices, the addresses that no action may touch
  (`SOAR_PROTECTED_TARGETS`).

Never commit `.env`.

## Frontend

The frontend is under `frontend/`:

```bash
cd frontend
npm ci
npm run build
npm run start
```

The deployed service is represented by `ai-soc-frontend` in existing systemd documentation.

After rebuilding the production `.next` used by `next start`, run
`sudo systemctl restart ai-soc-frontend.service` before runtime/static validation.
Otherwise old-process HTML and new on-disk chunks can disagree, producing asset
404/500 responses. This does not apply to isolated development/preview builds.
For the related API hardening activation and complete v0.8.x update procedure,
see [v0.9.0 upgrade](v0.9.0-upgrade.md).

## Backend

The backend is FastAPI:

```bash
PYTHONPATH=. .venv/bin/uvicorn api:app --host 127.0.0.1 --port 8008
```

The deployed service is represented by `ai-soc-api`.

## Qdrant Knowledge Base

Qdrant-backed RAG is configured with `AI_SOC_RAG_ENABLED`, `QDRANT_URL`, `QDRANT_COLLECTION` and `QDRANT_KNOWLEDGE_BASE_PATH`.

Index local Markdown playbooks into the configured collection:

```bash
PYTHONPATH=. .venv/bin/python rag_index.py --recreate
```

The Health page reports Qdrant as `WARN` when the service is reachable but the configured collection is missing or empty.

For playbook-only changes:

```bash
PYTHONPATH=. .venv/bin/python scripts/reindex_qdrant_playbooks.py --dry-run
PYTHONPATH=. .venv/bin/python scripts/reindex_qdrant_playbooks.py --apply
PYTHONPATH=. .venv/bin/python scripts/validate_qdrant_playbook_expansion.py
```

Historical, Detection Control and Case Closure memory have separate backfill
and retention runbooks in
[Qdrant Semantic Memory](../architecture/v0.7-qdrant-semantic-memory.md).

## AI Providers

Gateway-mode generation uses the single-owner inference gateway, in front of the
local llama.cpp standard profile or of a GPU server on your network
(`AI_INFERENCE_BACKEND`, see [AI Inference Gateway](ai-inference-gateway.md)).
Ollama and external providers are not fallback
generation paths in this mode. llama.cpp connectivity is configured with
`LLAMA_CPP_ENABLED`, `LLAMA_CPP_BASE_URL`, `LLAMA_CPP_API_BASE_URL` and the
`LLAMA_CPP_FAST_MODEL`, `LLAMA_CPP_STANDARD_MODEL` and
`LLAMA_CPP_QUALITY_MODEL` profile settings.

External providers such as OpenRouter receive no data, whatever their settings say.
The real provider and policy JSON files are local ignored runtime files; use the
committed examples as templates.

When internal consoles or runtime UIs are exposed through a reverse proxy, keep
the browser-facing path HTTPS-first. Direct loopback URLs remain appropriate
for local health checks, Docker service-to-service traffic and operator
troubleshooting.

## Observability

The optional observability stack is separate from the Docker application demo:

```bash
docker compose -f deploy/observability/docker-compose.loki.yml config --quiet
docker compose -f deploy/observability/docker-compose.yml config --quiet
```

Start order matters because the Loki/Alloy file uses the external
`ai_soc_observability` network created by the main observability stack. Review
the [observability guide](v0.6.0-observability.md),
[Alertmanager runbook](v0.7.0-alertmanager-wazuh-backlog-alerting.md) and
[Loki/Alloy runbook](v0.7.0-minimal-loki-observability.md).

The committed Alertmanager configuration delivers every alert to the API on
`127.0.0.1:8008/soar/alerts/ingest`, and an administrator validates it in SOAR >
Activity. The API accepts it only from the SOC host. On a database created before
this feature, add the tables first:

```bash
.venv/bin/python scripts/create_soar_tables.py
```

SOAR > Activity says when alerts have not arrived for 15 minutes. It cannot warn
when the API or the database itself stops: watch the SOC host from outside too.

## Nginx

Nginx configuration exists under `deploy/nginx/` and includes:

- Local TLS proxying.
- `/api-backend/` routing to FastAPI.
- `/reports/` routing for generated report access.
- Security headers.
- Cache controls for sensitive pages.

The public deployment path is Browser -> Cloudflare Access -> Cloudflare Tunnel
-> Nginx `127.0.0.1:8088` -> Next.js `127.0.0.1:3000`; API requests are proxied
to `127.0.0.1:8008`. Local ingress validation uses `Host: soc.varqon.net` and does
not replace the authenticated public-browser check. Do not bypass Access.

## Ingestion Workers

Suricata ingest:

- `deploy/systemd/ai-soc-suricata-ingest.service`
- `workers/suricata_ingest_worker.py`
- `scripts/ingest_suricata_eve.py`
- DNS questions are also written to `dns_events` (`suricata_dns.py`);
  `scripts/backfill_dns_events_from_suricata.py` adds those imported before.

DNS collector:

- `deploy/systemd/ai-soc-dns-collector.service`
- `deploy/dns/ai-soc-dns-collector.py`
- `scripts/ingest_dns_events_from_wazuh.py`

## Exposure Management

Optional. `systemd/ai-soc-exposure-worker.service` runs the scans and the
vulnerability import. Set `EXPOSURE_ALLOWED_CIDRS` first. See
[Exposure management](exposure-management.md).

## Actions on Network Devices

Optional. Without the executor the rest of the SOC works the same.

1. Set `SOAR_PROTECTED_TARGETS` in `.env`: servers, management network,
   hypervisors, name servers.
2. Create the tables and install the service. It expects the SOC in
   `/opt/sovereign-ai-soc`, readable by the group `ai-soc`:

   ```bash
   .venv/bin/python -m pip install -r requirements.txt
   .venv/bin/python scripts/create_soar_tables.py
   sudo install -m 0644 systemd/ai-soc-soar-executor.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now ai-soc-soar-executor
   sudo systemctl restart ai-soc-api
   ```

3. Let the SOC host reach the devices on TCP 22, or 443 for a FortiGate. MikroTik
   routers also need to reach the HTTPS port of the SOC, with a certificate valid for
   the address they use.
4. Add the devices in SOAR > Devices, as described in
   [Network devices](network-devices.md).

Until now it has been tried on virtual MikroTik routers and on simulated Cisco and
FortiGate devices, not on physical ones.

## MCP Server

Optional. It lets an AI assistant read the SOC and ask for an action on a device.
There is nothing to install besides `requirements.txt`: create an ANALYST account,
write it in `.env` and register the command `./ai-soc mcp` in the assistant. See
[MCP server](mcp-server.md).

## Service Operations

```bash
sudo systemctl restart ai-soc-api
sudo systemctl restart ai-soc-frontend
sudo systemctl status ai-soc-api --no-pager
sudo systemctl status ai-soc-frontend --no-pager
```

Optional worker checks:

```bash
sudo systemctl status ai-soc-suricata-ingest --no-pager
sudo systemctl status ai-soc-dns-collector --no-pager
```

The UI/API managed-operation path is allowlisted and audited. Restarts from
Settings > Detection control > Services need the sudoers allowlist:

```bash
sudo install -m 0440 deploy/sudoers/ai-soc-service-operations /etc/sudoers.d/ai-soc-service-operations
sudo visudo -cf /etc/sudoers.d/ai-soc-service-operations
```

See [Service Operations and Operation History](v0.7-service-operations-history.md).

## Validation

After deployment or restart:

1. Open `/health`.
2. Confirm API, PostgreSQL and Qdrant are healthy/populated as expected.
3. Confirm Wazuh and Suricata/network freshness if those sources are expected;
   inspect DNS telemetry on its dedicated page.
4. Confirm inference gateway, llama.cpp standard profile and provider-registry
   state without changing models or generating responses just for health checks.
5. Confirm optional Grafana, Prometheus and Alertmanager state when deployed.
6. Open `/incidents`, `/executive`, `/detection-quality`,
   `/settings/semantic-memory` and `/system-information/operation-history`.
7. Open SOAR > Activity. With Prometheus and Alertmanager, the list of alerts must
   not say that they "have not reported to this SOC yet". With the SOAR executor, run
   `sudo systemctl status ai-soc-soar-executor` too: the page warns about it only
   after you add a device.
8. Generate a report only with clean demo data.
