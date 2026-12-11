# Sovereign AI SOC v1.0.0 - Redesigned Interface, Exposure Management and Operational Hardening

Release date: 2026-12-11.

v1.0.0 delivers four things:

- **A redesigned web interface.** Every page starts from the decision the analyst has to take.
- **Exposure management.** An inventory of the network, the vulnerabilities of its devices and their risk, from active scans, Wazuh agents and public vulnerability feeds kept locally.
- **Detection Control that takes effect.** Managed suppressions and exceptions are now enforced by the worker.
- **Resources already on the operator network.** The SOC can use an existing OpenAI-compatible GPU server for inference and Suricata sensors on other hosts.

The human-in-the-loop boundaries do not change:

- AI output stays advisory.
- Remediation still requires approval.
- RBAC, roles, severity values and the fail-closed Assistant publication gate are unchanged.

## Highlights

### Interface

- **Navigation.** Five sections plus System. Each section has tabs, and a
  Ctrl/Cmd+K command palette reaches any page.
- **Themes.** Dark is the default. A light theme can be switched on at any time,
  without reloading.
- **Overview.** Four headline numbers and a "Needs attention" queue, with open
  cases first and then new incidents by risk. Next to them:
  - a 7-day incident trend by severity;
  - the most active hosts;
  - the detection pipeline, from raw events to cases.
- **Incident and case detail.** A compact header and an AI assessment card sit
  above a set of tabs instead of one long page:
  - incidents: Overview, AI analysis, Evidence, Graph, Response, Activity and Raw data;
  - cases: Overview, AI analysis, Incidents, Graph, Actions, Response, Closure and Activity.

  The selected tab is kept in the URL.
- **One severity palette** for badges, dots, bars and charts, in both themes:
  - Critical: crimson;
  - High: orange;
  - Medium: amber;
  - Low: blue.

  The Overview trend now shows the four severities separately.
- **Other pages.** Lists, Executive, Health, Detection, AI settings,
  administration, telemetry and remediation pages each show one main table or
  list. Details and edits open in dialogs, and shared dialogs replace every
  native browser confirm and prompt.

### Exposure management

A new **Exposure** section (Overview, Assets, Findings, Scans) answers what on
the network is vulnerable and how much it matters.

- **Inventory.** It combines:
  - active nmap scans (discovery, or ports, services and OS);
  - Wazuh agents;
  - the hosts Suricata sees talking.
- **Findings from two sources:**
  - *confirmed* ones from the Wazuh vulnerability detector, for hosts with an
    agent;
  - *version matches* from scans, comparing the service version seen on the
    network with a local copy of the NVD feeds.

  Imprecise versions such as "4" or "3.X - 4.X" are never matched. Debian and
  Ubuntu packages, which carry backported fixes, are marked and capped at
  medium risk.
- **Risk** comes first from CISA KEV (known exploitation), then FIRST EPSS
  (exploit probability), then CVSS, and is scaled by the asset criticality set
  by an analyst. The CVSS score is shown in every view.
- **Classification.** Analysts accept a risk or mark a false positive, with a
  reason. Findings no longer detected become fixed by themselves.
- **Scans.** One-shot and scheduled scans are ADMIN-only and limited to
  `EXPOSURE_ALLOWED_CIDRS`, with an exclusion list for hosts that must never
  be probed. Every request is recorded in the security audit. Only the new
  `ai-soc-exposure-worker` service gets raw-socket permissions.
- **Reports and dashboard.** Markdown, CSV and PDF reports, plus a dashboard with
  the exposure score, a 30-day trend, the assets most at risk and the freshness
  of the feeds.
- **Local feeds.** NVD (about 425,000 CVEs), KEV and EPSS are downloaded and
  matched locally. Nothing about the monitored network leaves the SOC.

### Detection Control and data protection

- **Managed suppressions and exceptions are enforced.** Before v1.0.0 the worker
  never read what was applied in Detection Control.
  - It now loads the active versions at every polling cycle, so apply and
    rollback need no restart.
  - The worker and the match preview use the same matcher, which does not match
    when an entry is ambiguous.
  - Detection rules and source controls remain records (`record_only`).
- **Regular expressions have a time limit.** Matching uses the `regex` module
  with a per-alert budget. An expression that is too slow is paused, reported in
  Health and Detection Control, and cannot block the worker.
- **Redaction of allowed raw telemetry.** When a data policy allowed raw
  telemetry or personal fields, passwords and tokens inside them were sent too.
  They are now redacted, also inside quoted and escaped JSON.
- **Detection Quality.** Synthetic incidents are compared with the priority and
  MITRE techniques of their own scenario. Low and medium scenarios no longer fail
  by design.
- **Remediation.** The read endpoints (dry run, rollback readiness, audit trail
  and replay) no longer call the model. Executing an approved action uses the
  stored plan.
- **Configuration rollback.** Restoring a removed entry no longer fails with a
  duplicate key.

### AI

- **Remote inference backend.** `AI_INFERENCE_BACKEND=remote_openai` lets the
  single-owner inference gateway use an existing OpenAI-compatible GPU server on
  the operator network, such as SGLang or vLLM.
  - Readiness follows the remote `/v1/models` listing.
  - The key is read from a file.
  - The internal provider key and the gateway, policy and audit contracts are
    unchanged.
  - The default `llama_cpp_router` backend behaves as before.
- **V3.2 semantic proof on CPU.** Set `AI_SOC_ASSISTANT_V32_NLI_DEVICE=cpu`
  (float32) to run it without a GPU. `scripts/provision_semantic_proof_model.py`
  downloads and verifies the pinned model. A CUDA configuration without CUDA
  still fails closed.
- **V3.2 writing prompt.** The prompt now states the typed publication rules
  that the proof gate enforces: required anchors, a single scope and a single
  authority group. Fewer drafts from non-Qwen models are discarded. The gate
  itself is unchanged.
- **Case AI analysis.**
  - Recommendations are read only from explicit statements: "Not critical" used
    to be stored as CRITICAL.
  - The analysis has its own output limit, `CASE_AI_ANALYSIS_MAX_OUTPUT_TOKENS`
    (default 1536).

### Network telemetry and health

- **Remote Suricata sensors.** `SURICATA_SENSOR_MODE=remote` makes the Health
  check follow sensors on other hosts by the age of each sensor's latest EVE
  event. The Docker mode stays the default and now explains when the API user
  cannot reach the Docker socket.
- **Incident trend.** `/metrics/incident-trend` adds a `medium` count for risk
  40-59, the limits of the frontend risk bands.
- **Optional Ollama.** Platform Health, `doctor` and `validate-runtime` skip
  Ollama when `AI_OLLAMA_ENABLED=false`.
- **Gateway unit.** It now `Wants=` the llama.cpp router instead of requiring it.

### Maintenance and security

- **Repository protection.** Signed commits, required pull requests and required
  checks protect `main`.
- **Dependencies.** Frontend dependency advisories are resolved, including
  `cross-spawn` 7.1.2 and `minimatch` 11.0.10 (development only). No Dependabot
  alert is open at release time.
- **Backfill reports.** Vulnerability backfill report names are timestamped and
  safe on Windows.
- **Tests.** The Qdrant retention summary test no longer depends on the current
  date.

## Behaviour Changes To Review Before Upgrading

- **Suppressions and exceptions.** Those already active in Detection Control
  start to apply as soon as the worker runs v1.0.0, so review them first.
  `NOISE_SUPPRESSION_ENABLED=false` turns them off together with the built-in
  noise rules.
- **New Python dependency.** `regex` is now required.
- **Exposure management is opt-in.**
  - It needs nmap, the new tables, the new worker unit and
    `EXPOSURE_DEFAULT_TARGETS`.
  - An active scan sends traffic to every host in its targets: agree on it with
    the network owners, and exclude fragile devices.
  - Confirmed findings also need the Wazuh vulnerability detector, which takes
    about 25 GB of disk.
- **Severity colours.** `severityTone("CRITICAL")` returns the new `critical`
  tone; `danger` is kept for errors. Low uses blue instead of sky.

## Validation

- **Backend:** `python -m pytest -q` on Python 3.12 with the CI database
  settings gives 1,761 passed, with the three CI deselections. New tests cover:
  - exposure management: version matching, nmap parsing, feeds, risk, Wazuh
    import, scheduling, reports and roles (43 tests);
  - remote inference;
  - CPU semantic proof;
  - managed policy enforcement;
  - regex limits;
  - remote sensor health;
  - the medium trend count.
- **Frontend:** production build, TypeScript and ESLint pass.
- **CI on every merged pull request:** backend, frontend, configuration and
  Docker package validation, plus CodeQL for Actions, JavaScript/TypeScript and
  Python.
- **Documentation:** `./ai-soc docs-validate` reports 27 OK and 0 FAIL.
- **Live deployment:** Ubuntu 26.04 VM with remote SGLang inference, Wazuh 4.14
  and two remote Suricata sensors. Health is OK for every check except the
  optional Cloudflare tunnel, which is not configured there.
  - A full scan of a /24 network took 4.5 minutes: 46 live hosts, 141 services.
  - The first NVD load took about 10 minutes.

Details are in the [release readiness record](../validation/v1.0.0-release-readiness.md).

## Upgrade

Follow the [v0.9.0 to v1.0.0 upgrade procedure](../operations/v1.0.0-upgrade.md).
Existing tables do not change. Exposure management adds new tables, created by
`scripts/create_exposure_tables.py`.

## Known Limitations

- **Risk bands.** `/metrics/risk-distribution` keeps its own bands (31/61/81),
  while the trend and the interface use 40/60/80.
- **Remote sensor health** is inferred from events. A sensor whose host is
  switched off, or that sees no traffic, is reported as silent.
- **Suricata alerts** are network evidence and do not create incidents by
  themselves.
- **Suricata ingest worker.** It reads its EVE file in batches. A line that is
  still being written when it is read can be skipped.
- **Exposure scan findings** compare version strings with NVD ranges and must be
  confirmed on the host. Scans cover TCP only, top 1000 ports. Recent CVEs may
  lack NVD product data until NVD enriches them.
- **Screenshots.** The Grafana screenshots (14 and 15) come from an earlier
  release.

## Documentation

- [Changelog](../../CHANGELOG.md)
- [Upgrade v0.9.0 to v1.0.0](../operations/v1.0.0-upgrade.md)
- [Release readiness](../validation/v1.0.0-release-readiness.md)
- [User Guide](../product/user-guide.md)
- [Exposure Management](../operations/exposure-management.md)
- [Screenshots](../assets/screenshots/README.md)
