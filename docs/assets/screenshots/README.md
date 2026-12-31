# Screenshot Checklist

This folder contains the product screenshots used by the Sovereign AI SOC README and project documentation.

## Screenshot inventory

Screenshots 01-13 and 16-30 show the v1.0.1 interface, in the dark theme unless noted. 14 and 15 are Grafana dashboards from an earlier release. 31-35 show the SOAR pages, new in v1.0.2, with sample data. The other images were captured before the SOAR section was in the menu.

| # | Screenshot | Purpose |
|---:|---|---|
| 01 | [Primary Dashboard](01-primary-dashboard.png) | Overview: headline numbers, "Needs attention" queue, trend by severity, active hosts |
| 02 | [Incidents Workbench](02-incidents-workbench.png) | Incident list with quick filters, risk, host and status |
| 03 | [Incident AI Analysis](03-incident-ai-analysis.png) | AI analysis tab: triage analysis, AI brief and limitations |
| 04 | [Incident AI Situation Brief](04-incident-ai-situation-brief.png) | AI assessment card with the suggested next step, above the incident tabs |
| 05 | [Incident Correlation Timeline / Attack Chain](05-incident-correlation-timeline-attack-chain.png) | Graph tab: investigation graph and relationship map |
| 06 | [Incident Details Control Room](06-incident-details-control-room.png) | Incident detail, full page: investigation guide (read-only view), AI assessment, what happened, key facts, why it became an incident |
| 07 | [Incident Remediation Governance](07-incident-remediation-governance.png) | Response tab: response plan and governed remediation |
| 08 | [Case Kanban SLA Workflow](08-case-kanban-sla-workflow.png) | Cases board: where each investigation stands |
| 09 | [Detection Quality Validation](09-detection-quality-validation.png) | Synthetic scenario quality, next step and AI suggestion |
| 10 | [Detection Control Plane](10-detection-control-plane.png) | Settings > Detection control, Versions: the active version applied by the worker |
| 11 | [Detection Control Plane Inventory](11-detection-control-plane-inventory.png) | Settings > Detection control, Inventory: rules, exceptions, sources, policies, services |
| 12 | [Incident Technical Evidence](12-incident-technical-evidence.png) | Evidence tab: incident timeline with filters |
| 13 | [Platform Health Components](13-platform-health-components.png) | Health checks by group, including remote Suricata sensors |
| 14 | [Grafana AI SOC Observability Foundation](14-grafana-ai-soc-observability-foundation.png) | Grafana observability overview (earlier release) |
| 15 | [Grafana AI SOC Observability Health](15-grafana-ai-soc-observability-health.png) | Grafana health/observability detail (earlier release) |
| 16 | [Platform Health Overall](16-platform-health-overall.png) | Health summary: checks that need attention, event processing, AI model |
| 17 | [Case Detail AI Assessment](17-case-detail-ai-assessment.png) | Case header, AI assessment and case facts |
| 18 | [Executive Overview](18-executive-overview.png) | Management view: status, open work and where the risk comes from |
| 19 | [Network Events (Suricata)](19-network-events-suricata.png) | Suricata alerts, flows, DNS, TLS and HTTP events with top destinations |
| 20 | [Primary Dashboard, Light Theme](20-primary-dashboard-light.png) | The Overview in the light theme |
| 21 | [Command Palette](21-command-palette.png) | Ctrl/Cmd+K navigation |
| 22 | [Exposure Overview](22-exposure-overview.png) | Exposure score, KEV, highest-risk findings, assets most at risk |
| 23 | [Exposure Findings](23-exposure-findings.png) | Vulnerability findings with risk, KEV, EPSS, CVSS and source |
| 24 | [Exposure Assets](24-exposure-assets.png) | Asset inventory from scans, agents and Suricata |
| 25 | [Exposure Scans](25-exposure-scans.png) | Scan history, schedules and vulnerability feeds |
| 26 | [Incident Investigation Guide](26-incident-investigation-guide.png) | Triage stage of the investigation guide: steps and decisions (analyst view) |
| 27 | [Incident Status Dialog](27-incident-status-dialog.png) | Not a threat: verdict and required reason before the status changes |
| 28 | [DNS Telemetry from Suricata](28-dns-telemetry-suricata.png) | DNS questions seen by the Suricata sensors, with answer status and top domains |
| 29 | [Network Top Talkers](29-network-top-talkers.png) | Network events with the top talkers by traffic volume |
| 30 | [Exposure Scan Profiles](30-exposure-scan-profiles.png) | New scan dialog with the configuration audit profile (administrator view) |
| 31 | [SOAR Activity](31-soar-activity.png) | Requests that wait for an administrator, one of them from an AI assistant, and a block in force |
| 32 | [SOAR Approval](32-soar-approval.png) | Approval of a block: what changes, how it ends, the dry run and the password |
| 33 | [SOAR Devices](33-soar-devices.png) | The devices, the search for the port of a host and the skills |
| 34 | [Request from an Incident](34-soar-request-from-incident.png) | Asking for a block from the Response tab of an incident (analyst view) |
| 35 | [Platform Alerts](35-soar-platform-alerts.png) | Alerts about the platform itself, which an administrator validates |

## How the v1.0.1 set was captured

- **Source.** A live deployment, a read-only viewer account and a 1440x900
  viewport. Images 03, 05, 07 and 12 are scrolled to their tab, 04 to the AI
  assessment and 29 to the top talkers; 06 is a full page.
- **Roles.** For 26 and 27 the role was shown as analyst, and for 30 as
  administrator, in the browser only, so that the decisions and the scan dialog
  appear. Nothing was submitted.
- **Sanitizing.** API answers were rewritten in the browser before rendering:
  - host names became `WS-FIN-014` and `hv-sensor-01`;
  - private addresses became `10.20.30.x`;
  - public addresses became the documentation ranges `198.51.100.x` and
    `203.0.113.x`, and IPv6 became `2001:db8::/32`;
  - domain names became `svc-N.example.net`, in every answer, including DNS
    telemetry;
  - user paths became generic;
  - for 22-25, device makers became `Vendor A`..., MAC addresses became
    `02:00:5e:...` and OS guesses were reduced to their family.
- **No change to the SOC.** Requests other than reads were blocked in the
  browser, and no record was changed.
- **Checks.** A capture was refused when the page text or a form field still
  contained a private pattern or a real domain name, and every image was
  reviewed before commit.

## How the SOAR set was captured

- **Source.** The interface of v1.0.2, built and opened on a development computer
  with a 1440x900 viewport. The browser received sample answers in place of the API.
  No SOC and no network device was connected.
- **Data.** Every name, incident, device and key is invented. Addresses come from the
  documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`. The
  texts of the dry runs and of the alerts are the ones that the code writes.
- **What they do not show.** They are not evidence of a test on a real device. What
  was tested is in [Network devices](../../operations/network-devices.md).

## Maintenance checklist

When screenshots are updated:

- keep filenames stable when possible, so README links remain valid;
- add new screenshots with a numeric prefix;
- update this inventory when adding or removing screenshots;
- verify local Markdown links before committing;
- avoid committing temporary captures, drafts or large duplicate images;
- never commit real host names, addresses, domains, user names or credentials.
