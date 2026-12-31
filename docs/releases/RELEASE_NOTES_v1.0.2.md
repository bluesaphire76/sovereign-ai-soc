# Sovereign AI SOC v1.0.2 - SOAR on Network Devices, MCP Server and Platform Alerts

Release date: 2026-12-31.

v1.0.2 builds on v1.0.1 with four things:

- **SOAR on network devices.** Block an address on a MikroTik router, isolate the
  port of a host on a Cisco switch, or quarantine an address on a FortiGate. An
  administrator approves each action after a dry run, and every action ends by
  itself.
- **An MCP server.** An AI assistant outside the SOC, such as Claude Code, reads
  incidents and devices and asks for an action. It cannot approve one.
- **SOAR > Activity.** One page for what waits for an administrator, with alerts
  about the platform itself, such as a disk that is filling up.
- **Corrections and updated components.** A faster Health page, a safer target for
  the IP blocks suggested by the AI, and updates that fix known vulnerabilities.

The human-in-the-loop boundaries do not change:

- AI output stays advisory. An AI assistant can ask for an action, never approve it.
- Nothing changes on a network device before an administrator approves it.
- Roles, severity values and the fail-closed Assistant publication gate are
  unchanged.

SOAR on network devices and the MCP server are optional and stay off until you set
them up.

> **Not tried on real devices yet.** Blocks were tested on virtual MikroTik routers.
> Cisco switches and FortiGate firewalls were only simulated. Try the first action on
> an address or a port that nobody needs.

## Highlights

### SOAR on Network Devices

| Device | Action | Longest | Tested on |
|---|---|---|---|
| MikroTik, RouterOS 7.18 or later | Block an address | 24 hours | Virtual routers, RouterOS 7.18 and 7.25 |
| Cisco SG300, SG350, CBS | Isolate the port of a host | 4 hours | Simulated switch only |
| FortiGate (off by default) | Quarantine an address | 24 hours | Simulated firewall only |

How an action works:

1. **Request.** An analyst asks from an incident (**Response > Network actions**) or
   from SOAR > Activity: a device, an action, one IPv4 address, a duration and a
   reason.
2. **Dry run.** The SOC asks the device what the action would do, and changes
   nothing.
3. **Approval.** An administrator reads the dry run and types their password.
4. **In force.** The SOC acts and reads the result back from the device.
5. **End.** The action ends when its time is over, or earlier with **End now**. The
   SOC checks on the device that it is gone.

What limits it:

- **Fixed actions.** Each type of device has a skill (`soar/skills/`) with its
  actions and their limits, which the code enforces. Nobody, person or AI, writes a
  command.
- **Protected addresses.** No action can target the SOC, its gateway and DNS servers,
  the devices, or the addresses in `SOAR_PROTECTED_TARGETS`.
- **A separate executor.** `ai-soc-soar-executor` is the only service that talks to
  the devices and holds their credentials. The API cannot read them.
- **Read-only access to MikroTik routers.** The router downloads the list of blocked
  addresses by itself, and every block expires on the router even if the SOC is off.
- **A confirmed key for each device.** If it changes, the SOC does not log in.

SOAR > Devices holds the inventory and finds the switch port of a host. The timeline
of an incident shows the decisions and the results.

See [Network Devices](../operations/network-devices.md) for the setup and
[SOAR on Network Devices](../architecture/soar-network-actions.md) for the design and
its trust boundaries.

### MCP Server

`./ai-soc mcp` gives ten tools to an AI assistant outside the SOC. Nine read
incidents, devices, alerts and requests. One asks for an action on a device.

- It works with the account of an analyst and refuses the one of an administrator, so
  the roles, the limits and the audit are the same as for a person.
- It has no tool to approve, start or end an action.
- It opens no port. The assistant starts it when it needs it, for example over SSH.
- It removes from its answers the passwords, tokens, keys and e-mail addresses that it
  recognizes, and marks the text of the logs as untrusted.

What the assistant reads goes to the provider of its model: with a cloud model,
incidents, addresses and host names leave your network.

See [MCP Server](../operations/mcp-server.md).

### SOAR > Activity and Platform Alerts

- **One queue.** Requests for network actions, remediation proposals and platform
  alerts wait on one page, for ADMIN and ANALYST. Only ADMIN decides, and the menu
  shows how many items wait.
- **Alerts about the SOC itself.** Until now Alertmanager discarded every alert. It
  now sends them to the SOC, where each one stays until an administrator validates
  it, also when it has ended.
- **Disk space.** New alerts below 20% and below 10% of free space. A full disk stops
  PostgreSQL, and with it the whole SOC, without any message in the interface.
- **A heartbeat.** `Watchdog` is an alert that always fires. When it has not arrived
  for 15 minutes, the page says that platform alerts are not arriving.

### Fixes

- **Health and `/metrics`** read the whole `network_events` table to find the newest
  event. With millions of rows one reading took longer than the time between two
  readings, and the queries piled up. A new index serves them and the Network events
  page: in a test with 2 million events the query went from 327 ms to 0.2 ms.
- **IP blocks suggested by the AI** took their target from the text of the
  recommendation, where the AI can repeat what an attacker wrote in a log line. The
  target now comes from the source address of the alert. Without one, the suggestion
  becomes a remediation plan.
- **False source addresses.** A crafted SSH user name can make Wazuh record a false
  source. When the log line has an address that the fields of the alert do not
  explain, the proposal and the dry run say so.
- **AI providers and AI data control** said that security data may leave the network
  when an external provider was allowed. The inference gateway never uses external
  providers, and both pages now say so.

### Security Updates

- **cAdvisor** v0.61.1 from `ghcr.io/google/cadvisor`, where its images are published
  now. The previous image had three critical vulnerabilities in its Go dependencies.
- **es-toolkit** 1.54.0, used by the charts in the browser, fixes CVE-2026-144776.
- **js-yaml, minimatch and semver**, used only to build the interface, fix denial of
  service and cache poisoning.

### Documentation

- New guides for [network devices](../operations/network-devices.md), the
  [MCP server](../operations/mcp-server.md) and the
  [architecture of SOAR](../architecture/soar-network-actions.md), with five
  screenshots of sample data.
- The README, the architecture diagrams and the product, operations and security
  guides describe SOAR, the MCP server and the inference gateway.
- [Ports and Components](../operations/ports-and-components.md) now lists the
  services that answer on the whole network, and how to close them.
- Corrected: the Docker demo has no inference gateway, so its AI features show
  deterministic text or say that the AI is not available.

## Behaviour Changes To Review Before Upgrading

- **New packages, tables and one index.** `requirements.txt` adds `paramiko` and
  `mcp`. The database gets four tables, `soar_*`, and one index. Existing tables do
  not change.
- **A new section in the menu.** ADMIN and ANALYST see SOAR. A VIEWER has no access
  to it.
- **Platform alerts wait for a person.** With the observability stack, the alerts that
  Alertmanager used to discard stay in SOAR > Activity until an administrator
  validates them.
- **Fewer block proposals.** A block suggested by the AI for an alert without a source
  address becomes a remediation plan.

## Validation

- **Backend:** 2,129 tests passed in the public CI of the release pull request, on
  Python 3.12. 26 were skipped: they need the language models of the Assistant, which
  the CI does not install.
- **Frontend:** production build, TypeScript and ESLint pass.
- **CI on every merged pull request:** backend, frontend, configuration and Docker
  package validation, plus CodeQL for Actions, JavaScript/TypeScript and Python.
- **MikroTik:** 17 of 17 checks on virtual routers with RouterOS 7.18 and with 7.25,
  using the real driver and executor: setup, dry run, block, early end, restart of
  the router with a block in force, and removal.
- **PostgreSQL 19:** simultaneous requests, approvals and closures, and the executor
  with the database stopped, frozen and full.
- **MCP server:** tests with the official MCP client, a database and simulated
  devices.
- **Live deployment:** the Ubuntu 26.04 VM of v1.0.1, now with PostgreSQL 19.0,
  Qdrant 1.20.4 and the SOAR executor, runs every change of this release except the
  last pull request.

Details are in the [release readiness record](../validation/v1.0.2-release-readiness.md).

## Upgrade

Follow the [v1.0.1 to v1.0.2 upgrade procedure](../operations/v1.0.2-upgrade.md).

## Known Limitations

- **No action on a real device yet.** MikroTik routers were virtual, Cisco and
  FortiGate simulated. Cisco SG200 switches have no command line, and Cisco IOS and
  IOS XE have no skill yet.
- **IPv4 only.** If a blocked host also has IPv6, that traffic continues. A block
  stops the traffic that crosses the router, not the one between hosts on the same
  segment.
- **Isolated Cisco ports.** The switch has no timer. If the executor is stopped when
  the time is over, the port stays off until the executor works again or a person
  turns it on.
- **Trust in the database.** The executor trusts the approvals it reads there. Whoever
  can write in the database can approve an action.
- **MCP server.** Not tried yet with a commercial assistant, or started over SSH with
  the limited key that the guide describes.
- **Services open on the network.** With the files of this repository the frontend,
  the API and Prometheus answer on every address of the host, and nginx forwards
  `/metrics` and the description of the API without a login. Close them as described
  in [Ports and Components](../operations/ports-and-components.md#services-open-on-the-network).
- **External AI providers** have settings and policies, but the gateway never uses
  them.
- **Screenshots.** 01-13 and 16-30 show the v1.0.1 interface, before the SOAR section
  was in the menu. 14 and 15 come from an earlier release.
- The [limitations of v1.0.1](RELEASE_NOTES_v1.0.1.md#known-limitations) on the
  Assistant, DNS telemetry, exceptions, exposure scans and remote sensors still apply.

## Documentation

- [Changelog](../../CHANGELOG.md)
- [Upgrade v1.0.1 to v1.0.2](../operations/v1.0.2-upgrade.md)
- [Release readiness](../validation/v1.0.2-release-readiness.md)
- [User Guide](../product/user-guide.md)
- [Network Devices](../operations/network-devices.md)
- [MCP Server](../operations/mcp-server.md)
- [SOAR on Network Devices: Architecture](../architecture/soar-network-actions.md)
- [Screenshots](../assets/screenshots/README.md)
