# Troubleshooting

Use this guide for common local installation, validation, demo, and runtime
problems. Start with read-only checks and fix the first concrete error rather
than applying broad system changes.

## First checks

```bash
./install-demo.sh --check
./ai-soc doctor
./ai-soc validate
./ai-soc release-check --skip-runtime --skip-frontend-build --skip-pytest
```

`doctor` distinguishes required tools from optional local services. `validate`
checks the public repository baseline. The shortened release check verifies
installation, packaging, demo, and documentation readiness without running
the test suite or frontend build.

## Ubuntu guided installer issues

- **Installer check fails:** fix the first required `[FAIL]`, then rerun
  `./install-demo.sh --check`. The installer checks prerequisites and
  configuration; it does not repair OS packages automatically.
- **Ubuntu version warning:** Ubuntu 24.04 LTS or newer is the tested target.
  Older Ubuntu or another distribution may still permit manual validation but
  is outside the primary installer target.
- **Node.js too old:** install Node.js 20 or newer using your approved
  Ubuntu-compatible method, then rerun the check.
- **Docker daemon unreachable:** verify Docker is running and that your user has
  approved daemon access. The installer prints manual service and group
  commands but never executes `sudo`, `systemctl`, `usermod`, or `newgrp`.
- **Observability validation skipped:** a missing
  `deploy/observability/ntfy-bridge/.env` is expected when notification secrets
  are intentionally untracked. Create it manually from the example only when
  configuring the bridge; never commit it.

The installer intentionally never runs package installation, service changes,
Docker Compose up/down, container starts, Ollama model pulls, or demo seed/reset
apply operations.

## Python and virtual environment issues

- If `python3` is missing, install Python 3.12 or newer through your Linux
  distribution.
- If `python3 -m venv` fails, install the distribution package commonly named
  `python3-venv`.
- If pip is missing from the system interpreter, install the matching Python
  pip/venv package rather than using an unrelated global interpreter.
- If `.venv` was not created, inspect the plan first:

  ```bash
  ./ai-soc install --profile demo --dry-run
  ```

- If requirement installation fails, preserve the first package/build error.
  Packages such as `sentence-transformers` and `torch` are comparatively large
  and may require more disk space and installation time.
- After dependencies are installed, check consistency with:

  ```bash
  .venv/bin/python -m pip check
  ```

## Node and frontend issues

- Install a supported Node.js release and npm if either command is missing.
  Public CI currently uses Node.js 20.
- If `npm ci` fails, inspect the first dependency or network error and keep
  `frontend/package-lock.json` unchanged unless dependency maintenance is
  intentional.
- npm audit warnings are not the same as a failed production build. Validate
  the actual build separately:

  ```bash
  cd frontend
  npm ci
  npm run build
  cd ..
  ```

- Do not use `npm audit fix --force` as a generic troubleshooting step.

## Docker and Compose issues

- If Docker reports that it cannot connect to the daemon, verify that Docker
  Engine is running.
- If access is denied, use the Docker permissions model approved for your host;
  do not make the daemon publicly accessible.
- Install the modern Docker Compose plugin so `docker compose version` works.
- Validate repository packaging with:

  ```bash
  ./ai-soc package-validate
  ```

- A Compose config failure usually identifies a missing file, variable, or
  invalid YAML structure. Packaging validation does not run `docker compose
  up` or `docker compose down`.
- `./ai-soc package-validate --build` can be slow because application images
  include backend and frontend dependencies. It builds images but does not
  start containers.

## Inference gateway, llama.cpp and local AI issues

- All AI text comes from the inference gateway. Check it first:
  `sudo systemctl status ai-soc-inference-gateway --no-pager`, then the AI
  components in Health. The commands are in
  [AI Inference Gateway](ai-inference-gateway.md).
- With `AI_INFERENCE_BACKEND=llama_cpp_router`, confirm `LLAMA_CPP_ENABLED`,
  `LLAMA_CPP_BASE_URL`, `LLAMA_CPP_API_BASE_URL`, the health of the router and the
  `ai-soc-standard` alias.
- With `AI_INFERENCE_BACKEND=remote_openai`, confirm that the GPU server answers
  and that `/v1/models` lists the configured model.
- The gateway does not use Ollama. The Docker demo starts Ollama but has no
  gateway, so there the AI features show deterministic text or say that the AI is
  not available.
- Model selection and download are manual operator actions. CI, the installer,
  and packaging validation do not download models.
- CPU inference is supported and may be noticeably slower. A GPU improves
  performance but is not required for the basic local demo.
- Deterministic workflows and fallback output remain available when local AI is
  unavailable, but the full AI-assisted value requires a working model runtime.

## External AI provider and AI Data Control issues

- An external provider is never used, even if it is enabled and every policy allows
  it: all AI text comes from the inference gateway, which uses only the runtime
  behind it.
- Provider test is ADMIN-only and requires explicit confirmation. It sends a
  harmless connectivity prompt, not incident data, to the runtime behind the
  gateway. For any other provider it answers `GatewayFixedProviderPolicy`.
- If an AI feature is refused with `FeatureDisabled`, its mode in AI Data Control is
  **AI off**.
- The evaluation and redaction previews of AI Data Control show what a policy would
  do. They send nothing.
- Do not print or paste API keys.

## PostgreSQL and Qdrant issues

- Confirm the configured PostgreSQL host, port, database, and user without
  printing passwords or the complete `.env`.
- For a host-based runtime, PostgreSQL and Qdrant commonly use
  `127.0.0.1:5432` and `127.0.0.1:6333`.
- Inside the Docker demo network, the API uses service names such as
  `postgres`, `qdrant`, and `ollama`, not `127.0.0.1`.
- Qdrant can be reachable while the configured collection is missing or empty;
  in that case semantic-memory features remain degraded until the knowledge
  base is indexed.
- If playbook content changed, use selective reindex rather than recreating all
  memory:

  ```bash
  PYTHONPATH=. .venv/bin/python scripts/reindex_qdrant_playbooks.py --dry-run
  PYTHONPATH=. .venv/bin/python scripts/reindex_qdrant_playbooks.py --apply
  PYTHONPATH=. .venv/bin/python scripts/validate_qdrant_playbook_expansion.py
  ```

- If Recommended Playbooks cross Windows/Linux boundaries, treat it as a
  retrieval-quality failure. Validate authoritative incident telemetry,
  playbook metadata and platform/type filters; do not loosen semantic matching
  to hide the problem.
- Automatic index failure is best-effort and should appear in
  `/semantic-memory/auto-index-status`; it must not roll back the original SOC
  write.
- Retention cleanup targets only historical incident memory. Always dry-run
  before apply.

See [Ports and Components](ports-and-components.md) for the default endpoints.

## Demo data issues

Inspect state before making changes:

```bash
./ai-soc demo-seed --status
./ai-soc demo-info
./ai-soc demo-validate
```

Reset only demo-owned records and always review the plan first:

```bash
./ai-soc demo-reset --dry-run
./ai-soc demo-reset --apply
```

Do not manually delete application records unless you understand the database
schema and relationships. Demo reset deliberately refuses unsafe ownership or
dependency situations.

## Runtime and systemd issues

`demo-status` is read-only:

```bash
./ai-soc demo-status
```

Lifecycle changes use dry-run mode unless `--apply` is provided:

```bash
./ai-soc demo-up --dry-run
./ai-soc demo-down --dry-run
./ai-soc demo-restart --dry-run
```

The scripts do not invoke `sudo`. Apply mode may require privileges configured
for the local systemd units. If the API or frontend is inactive, inspect the
unit status and logs using the normal administrative process for your host.
They act together on the inference gateway, the API, the worker and the frontend.
They do not manage PostgreSQL, Qdrant, Ollama, Wazuh, Suricata, or the observability
stack.

## Service Operations and Operation History issues

- A restart preview requires ADMIN or ANALYST and a non-empty reason.
- Restart execution requires ADMIN and explicit confirmation.
- `ai_soc_api` restart is intentionally blocked because the API cannot safely
  restart itself through the same request.
- Restarts and container status checks run exact commands through `sudo -n`.
  "Requires non-interactive sudo permission for the API service user" means
  the allowlist is not installed, or names another user or other container
  names. Install `deploy/sudoers/ai-soc-service-operations` as
  `/etc/sudoers.d/ai-soc-service-operations` (mode 0440) and check it with
  `sudo visudo -cf`. Do not grant broad unrestricted `systemctl` or `docker`,
  and do not add the API user to the `docker` group.
- Docker-managed Wazuh/Suricata operations require the configured container
  names to exist. A container that does not exist on this host, for example
  Suricata running on another machine, is reported as `not_found`.
- Operation History may contain failed/denied previews by design. Use the safe
  message/error and pre/post state; command output is truncated and redacted.

## SOAR, network device and MCP issues

- **"The SOAR executor is not running":** check
  `sudo systemctl status ai-soc-soar-executor` and
  `sudo journalctl -u ai-soc-soar-executor -n 50`. Approvals are refused until it
  runs again, and a switch port that the SOC turned off stays off.
- **SOAR > Activity says that alerts no longer arrive:** Prometheus or
  Alertmanager stopped, or Alertmanager cannot reach the API. Check
  `http://127.0.0.1:9090/-/ready` and `http://127.0.0.1:9093/-/ready`.
- **Every action on a device is refused:** SOAR > Devices > Protected addresses
  shows a value of `SOAR_PROTECTED_TARGETS` that is not an address. Correct it and
  restart `ai-soc-api` and `ai-soc-soar-executor`.
- **A device shows "Key changed", refuses the login or does not download the block
  list:** see the table in [Network devices](network-devices.md#when-something-goes-wrong).
- **An AI assistant does not see the tools of the SOC:** see
  [MCP server](mcp-server.md#when-the-mcp-server-does-not-work).

## Observability after a manual start

First inspect the read-only plan:

```bash
./install-demo.sh --check-observability
./install-demo.sh --observability-plan
```

If you manually started the stack and a component is unavailable:

- Grafana: check the configured HTTPS path first when deployed through a
  proxy; use `http://127.0.0.1:3002/grafana/` for direct local diagnostics.
- Prometheus: check `http://127.0.0.1:9090/-/ready`.
- Alertmanager: check `http://127.0.0.1:9093/-/ready`.
- cAdvisor and node-exporter: inspect Prometheus targets and confirm ports
  `8082` and `9100` are local and reachable.
- Loki: check `http://127.0.0.1:3100/ready`.
- Grafana Alloy: verify its container/logs and the local endpoint on port
  `12345`; confirm journal and Docker socket mounts are accessible.

Loki stores logs; Alloy collects and forwards them. If Grafana has no logs,
validate the Loki datasource, then inspect Alloy collection errors. These are
manual runtime diagnostics—the installer only validates files and Compose
configuration and never starts or restarts the stack.

Grafana, Prometheus and Alertmanager can be `WARN` without degrading the
application overall status because they are optional non-blocking components.
Loki and Alloy are not separate components in `/platform/health`; validate
their own readiness endpoints and Grafana datasource.

## Wazuh and Suricata expectations

Wazuh and Suricata are not required for the synthetic demo path. They are
needed when evaluating real endpoint/security-event ingestion or real network
IDS telemetry. Neither is included in the current Docker demo foundation;
their deployment is an advanced integration task.

The Health component `suricata_sensor` has two modes:

- `SURICATA_SENSOR_MODE=docker` (default) inspects the local container named
  by `SURICATA_CONTAINER_NAME`. The API user needs access to the Docker
  socket; without it the check reports that the state is unknown.
- `SURICATA_SENSOR_MODE=remote` is for sensors on other hosts whose EVE
  events reach the SOC over the network. Each name in
  `SURICATA_REMOTE_SENSORS` (the EVE `host` field, set with `sensor-name`
  in `suricata.yaml`) must have a network event newer than
  `SURICATA_SENSOR_STALE_AFTER_SECONDS` (default 900). A sensor on a machine
  that is switched off is reported as silent.

The Suricata ingest worker (`ai-soc-suricata-ingest`) prints the statistics of
each batch to its journal: `inserted`, `duplicates`, `dns_telemetry` (DNS
questions written to `dns_events`) and `skipped_unstorable`. An event that
PostgreSQL cannot store even after NUL bytes and unencodable characters are
removed is skipped, counted and logged with its fingerprint; the worker goes on.
A database connection error stops the batch without advancing the offset, so
the same lines are read again at the next run.

```bash
sudo journalctl -u ai-soc-suricata-ingest --since "-1 hour" --no-pager | tail -40
```

The DNS telemetry page is empty without an endpoint DNS collector or Suricata
sensors. With sensors, new DNS questions appear after the worker restart;
`scripts/backfill_dns_events_from_suricata.py` adds the ones imported before.

## Security and secrets

- Never commit `.env`, `.env.demo`, tokens, passwords, or operational
  credentials.
- Do not paste unredacted tokens or private telemetry into issues or logs.
- Rotate any credential immediately if it has been exposed.
- Keep default application and infrastructure ports bound to loopback where
  documented.
- Expose Grafana, Qdrant, llama.cpp native/router UI and other operational
  consoles only through trusted internal/HTTPS access paths when browser access
  is needed.
- Do not expose the local demo directly to the public Internet. Add proper
  authentication, TLS, network controls, secret management, and deployment
  hardening first.

## Useful commands cheat sheet

```bash
./ai-soc help
./ai-soc doctor
./ai-soc install --profile demo --dry-run
./ai-soc package-validate
./ai-soc demo-info
./ai-soc demo-validate
./ai-soc release-check
PYTHONPATH=. .venv/bin/python scripts/validate_qdrant_playbook_expansion.py
```

For the complete first-run sequence, see the
[External User Quickstart](../product/external-user-quickstart.md).
