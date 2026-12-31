# Ports and Components

Defaults below describe the documented local and Docker demo paths. Change
ports through the relevant untracked environment file when they conflict with
existing services.

## Default ports

| Component | Default endpoint | Requirement | Notes |
|---|---|---|---|
| Next.js frontend | `127.0.0.1:3000` | Core application | Exposed by the Docker demo and host service. The host service is [open on the network](#services-open-on-the-network). |
| FastAPI backend | `127.0.0.1:8008` | Core application | Frontend browser requests use this host endpoint by default. The host service is [open on the network](#services-open-on-the-network). |
| PostgreSQL | `127.0.0.1:5432` | Core datastore | Host-runtime default. Docker demo keeps PostgreSQL internal as `postgres:5432`. |
| Qdrant | `127.0.0.1:6333` | Required for semantic memory | Docker-internal name is `qdrant:6333`. |
| Ollama | `127.0.0.1:11434` | Optional | Started by the Docker demo as `ollama:11434`. The inference gateway does not use it. |
| llama.cpp router/API | `127.0.0.1:8081` | Operator-managed local AI runtime | Used by the gateway with `AI_INFERENCE_BACKEND=llama_cpp_router`; keep the router bound to the local host. |
| GPU server | chosen by the operator | Alternative to the llama.cpp router | Used by the gateway with `AI_INFERENCE_BACKEND=remote_openai`; only a server inside your own network. |
| AI inference gateway | `/run/ai-soc/inference-gateway.sock` | Single-owner generative execution | Local Unix socket only; no TCP listener. |

### Observability and other optional services

| Component | Default endpoint | Requirement | Notes |
|---|---|---|---|
| Grafana | `127.0.0.1:3002/grafana/` | Optional observability | Not included in the Docker demo foundation. |
| Prometheus | `127.0.0.1:9090` | Optional observability | [Open on the network](#services-open-on-the-network). Not included in the Docker demo foundation. |
| Alertmanager | `127.0.0.1:9093` | Optional alerting | Delivers to `/soar/alerts/ingest` on the API. Not included in the Docker demo foundation. |
| Loki | `127.0.0.1:3100` | Optional logging | Not included in the Docker demo foundation. |
| Grafana Alloy | `127.0.0.1:12345` | Optional log collector UI/health | Forwards selected Docker/journal logs to Loki. |
| cAdvisor | `127.0.0.1:8082` | Optional container metrics | Scraped by Prometheus. |
| node-exporter | `127.0.0.1:9100` | Optional host metrics | Scraped by Prometheus. |
| SOAR executor | no listener | Optional, for actions on network devices | Connects to the devices on TCP 22 or 443. MikroTik routers read `/soar/blocklist` through nginx. |
| MCP server | no listener | Optional, for an AI assistant | The assistant starts it over SSH and talks to it on standard input and output. It connects to the API. |
| ntfy bridge | `127.0.0.1:8011` | Optional Alertmanager notification bridge | Requires an intentionally untracked local environment file. |

Wazuh and Suricata use deployment-specific ports and integrations and are
treated as advanced external telemetry sources rather than part of the basic
Docker demo.

### Access to the consoles

The hosted operator Grafana endpoint is published through Cloudflare at
`https://grafana.varqon.net/grafana/`. Keep Prometheus, Alertmanager,
exporters, Loki, Alloy and application `/metrics` endpoints private/local.
When Qdrant, Grafana, llama.cpp native/router UI or other operational consoles
are exposed beyond loopback, prefer the configured HTTPS reverse-proxy path and
keep direct HTTP endpoints for local health checks and service-to-service use.

## Services open on the network

The tables above show the addresses to use on the host. With the files of this
repository, these services also answer on the other addresses of the host:

| Service | Port | What to do |
|---|---|---|
| Frontend and API started by the units in `systemd/` | 3000, 8008 | Let them listen on `127.0.0.1` only, behind nginx. `deploy/systemd/ai-soc-frontend.override.conf` and `ai-soc-api.override.conf` are examples: change the paths in them |
| Prometheus | 9090 | It has no password, and whoever reaches it can also stop it. Close the port with the firewall of the host. Do not bind it to `127.0.0.1` only: Grafana reads it from its container |
| Alertmanager, cluster port | 9094 | A single Alertmanager does not need it. Close the port |
| nginx, with `deploy/nginx/ai-soc-local` | 8443 | It forwards every path of the API. `/api-backend/metrics` and the description of the API (`/docs`, `/redoc`, `/openapi.json`) answer without a login. Before you publish the SOC outside your network, refuse them in nginx or put an access service in front of it |

This nftables table closes the two observability ports on the network interface
`eth0` and leaves them open to the host and to its containers:

```text
table inet soc_guard {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "eth0" tcp dport { 9090, 9094 } drop
  }
}
```

## Mandatory and optional components

| Component | Synthetic demo | Full feature value |
|---|---|---|
| Frontend and API | Required | Required |
| PostgreSQL | Required | Required |
| Qdrant | Needed for semantic-memory/playbook retrieval | Recommended |
| AI inference gateway | Optional: without it the AI features show deterministic text or say that the AI is not available | Required for AI-assisted analysis |
| llama.cpp router, or a GPU server on the local network | Not required | One of the two, behind the gateway |
| Ollama | Started by the Docker demo, not used to generate text | Not required |
| GPU | Not required | Optional performance improvement |
| Wazuh | Not required | Required for real host/security telemetry |
| Suricata | Not required | Required for real network IDS telemetry |
| Grafana/Prometheus/Alertmanager | Not required | Optional metrics, dashboards and alerting |
| Loki/Grafana Alloy | Not required | Optional selected platform-log troubleshooting |
| Exposure worker | Not required | Optional network scans and vulnerability management |
| SOAR executor | Not required | Optional, required for actions on network devices |
| MCP server | Not required | Optional, for an AI assistant outside the SOC |
| External AI provider | Not required | Settings and policies only: the gateway does not use one |

## Host and Docker names

Use loopback addresses from the browser and host processes. Containers on the
Docker demo network use Compose service names:

| Host-side URL | Docker-side URL |
|---|---|
| `http://127.0.0.1:8008` | `http://ai-soc-api:8008` where applicable |
| `http://127.0.0.1:6333` | `http://qdrant:6333` |
| `http://127.0.0.1:11434` | `http://ollama:11434` |
| `http://127.0.0.1:8081` | operator-managed llama.cpp router/runtime |
| `127.0.0.1:5432` | `postgres:5432` |

The Docker demo publishes frontend, API, Qdrant, and Ollama ports on loopback.
PostgreSQL remains internal to the Compose network.

See [Docker Demo Packaging](docker-demo-packaging.md) and
[Troubleshooting](troubleshooting.md) for setup boundaries and failure modes.
