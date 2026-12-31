# SOAR on Network Devices

How the SOC blocks an address on a router, isolates the port of a host on a switch
or puts an address in quarantine on a firewall: who decides, which process acts,
and what stops a mistake.

This is on `main` after v1.0.1 and is not part of a release yet. To install and
use it, read [Network devices](../operations/network-devices.md). For AI
assistants, read [MCP server](../operations/mcp-server.md).

![SOAR on network devices](../assets/architecture/soar-network-actions.svg)

Mermaid source: [soar-network-actions.mmd](../diagrams/soar-network-actions.mmd).

## Principles

1. **An AI chooses, it does not write commands.** It picks an action and its
   parameters from the fixed list of a skill.
2. **An administrator decides.** Nothing changes on a device before an ADMIN reads
   the dry run and approves it with their password.
3. **Who receives requests does not hold the keys.** The API and the MCP server have
   no credentials of the devices. The process that has them accepts no connection.
4. **Every action ends.** It has a duration from the start, and the SOC reads the
   result and the end back from the device.
5. **When something is not clear, the SOC does not act.** It says why, and a person
   decides.

## Components

| Component | Code | What it does |
|---|---|---|
| SOAR pages | `frontend/src/app/soar/`, `frontend/src/components/soar/` | Activity (requests, approvals, actions in force, platform alerts) and Devices |
| API | `routers/soar.py`, `soar/actions.py`, `soar/devices.py`, `soar/alerts.py` | Requests, decisions, inventory, block list for the routers, platform alerts |
| Rules | `soar/policy.py`, `soar/evidence.py` | Protected addresses, and how far to trust the address in an alert. Used by the API and by the executor |
| Skills | `soar/skills/<skill>/SKILL.md` | The actions of each type of device with their limits, and the instructions for people and AI |
| Drivers | `soar/drivers/` | The only code that talks to a device |
| SOAR executor | `soar/executor.py`, `workers/soar_executor.py`, `systemd/ai-soc-soar-executor.service` | Reads the devices, tries the requests, does what was approved, follows it to the end |
| MCP server | `soar/mcp_server.py` | Ten tools for an AI assistant, through the API |

The API and the executor never call each other. They work on the same tables: the
API writes requests and decisions, the executor writes dry runs, states and
results.

## Life Cycle of an Action

```mermaid
stateDiagram-v2
  [*] --> REQUESTED: request
  REQUESTED --> REJECTED: an ADMIN rejects
  REQUESTED --> APPROVED: an ADMIN approves the dry run
  APPROVED --> CANCELLED: not started in 10 minutes, or stopped by an ADMIN
  APPROVED --> FAILED: the last check says no
  APPROVED --> APPLYING: the executor starts
  APPLYING --> ACTIVE: the device shows it
  APPLYING --> ENDING: refused, not shown in 3 minutes, or stopped
  ACTIVE --> ENDING: the time is over, or End now
  ENDING --> ENDED: gone from the device, or closed by hand
  ENDING --> FAILED: gone too, but never seen in force
```

| State | In the interface | Meaning |
|---|---|---|
| `REQUESTED` | Waits for approval | Waits for the dry run, then for a decision |
| `APPROVED` | Approved | The executor has not started yet |
| `APPLYING` | Starting | Sent or published, not yet seen on the device |
| `ACTIVE` | In force | The device showed it. The executor looks again every 5 minutes |
| `ENDING` | Ending | Being taken away, not yet confirmed by the device |
| `ENDED`, `FAILED`, `REJECTED`, `CANCELLED` | Listed in History | Closed, with the reason |

An address can have one open action of the same kind on a device. The database
enforces it, not only the code.

### From the Request to the End

```mermaid
sequenceDiagram
  actor Analyst as Analyst or AI assistant
  actor Admin as Administrator
  participant API
  participant DB as PostgreSQL
  participant Executor as SOAR executor
  participant Device
  Analyst->>API: device, action, address, minutes, reason
  API->>API: role, limits, protected addresses
  API->>DB: REQUESTED
  Executor->>Device: read only: what would it do now?
  Executor->>DB: result of the dry run
  Admin->>API: approve this dry run, with the password
  API->>API: the same rules, and the limit of actions in force
  API->>DB: APPROVED
  Executor->>Device: dry run again
  Executor->>DB: APPLYING, with the end time
  Executor->>Device: act (a MikroTik router downloads its list instead)
  Executor->>Device: read back
  Executor->>DB: ACTIVE
  Note over Executor,Device: checked again every 5 minutes
  Executor->>Device: end it, then read back
  Executor->>DB: ENDED
```

The state `APPLYING` and the end time are written before the change. If the
executor stops in the middle, it finds them at the next start and knows what to
check and what to undo.

## What Stops a Wrong Action

The API checks these rules at the request and at the approval, and the executor
checks them again in the dry run and before it starts:

- the skill is on, and the device is connected and may be changed, not only read;
- the action exists in the skill and the duration is within its limits;
- the target is one IPv4 address of a host: no network, name or special address;
- the target is not protected: `SOAR_PROTECTED_TARGETS`, the gateways and the DNS
  servers of the SOC, every address of the SOC host, the address of each device and
  the other addresses of a MikroTik router. A Cisco switch and a FortiGate do not
  report theirs: add them to that setting. A value that is not an IPv4 address or
  network stops every action; a wrong address that looks right is not noticed.

At the approval, the API also checks that:

- the dry run is the one the administrator read, is less than 30 minutes old and
  found no problem;
- the executor is running;
- the target is not the address the administrator is connected from;
- the device does not already have the most actions allowed by the skill.

To isolate a port stops a whole machine, so the executor looks for its other
addresses on every connected router, in the exposure inventory and in the
neighbours of the SOC host. If one is protected, or a router cannot answer, it
refuses. It also refuses a port that leads to more than one host, and an action
whose port changed after the dry run.

### False Source Addresses

An attacker can write a false address in a log line, for example as a user name,
and have it recorded as the source. So:

- the addresses offered for an incident come only from the fields of the alert
  (source, destination, host), never from its text or from the AI analysis;
- when the log line has an address that no field explains, the dry run says so and
  the administrator reads it before deciding.

## Trust Boundaries

| Between | Protection |
|---|---|
| Browser and API | Session and role. ADMIN and password again to approve. After five wrong passwords, no approval for 15 minutes |
| AI assistant and API | The MCP server uses an ANALYST account and refuses an ADMIN one. No tool decides. Text from logs and devices is marked as untrusted |
| API and executor | The database only. The executor applies the rules again |
| Executor and device | The SSH key or the certificate confirmed by an ADMIN: if it changes, the SOC does not log in. Limits on time and size for every answer |
| Router and API | The router downloads its list with its own token, saved as a hash, and only from an address of that router |
| Alertmanager and API | Platform alerts are accepted only from a process on the SOC host |

### Credentials of the Devices

- The executor runs as a user of its own, created by systemd (`DynamicUser`), with
  no capabilities and a read-only file system.
- Its SSH key is created on the host at the first start, in a folder that only it
  can read.
- Passwords and tokens are encrypted for the host with `systemd-creds` and given to
  the executor by systemd. They are not in `.env` or in the database.

### What This Does Not Cover

- The executor trusts the database: the approvals, the devices and their confirmed
  keys. Whoever can write there can approve an action, add a false device or publish
  a block to a MikroTik router, and the checks on protected addresses then hold only
  in part. Two limits remain: only the actions of the skills exist, and a MikroTik
  router spares the addresses of the `soc-protected` list it imported.
- If the user that runs the API also owns the code, whoever controls that user can
  change what the executor loads at its next start, and so reach the credentials.
- On a MikroTik router the damage stays limited even then: the SOC has a read-only
  user, the script on the router accepts at most 50 single addresses, for at most 24
  hours, and the rules on the router never block an address in `soc-protected`.

## Differences Between Devices

| Skill | Who makes the change | If the SOC stops | Identity | Login |
|---|---|---|---|---|
| `mikrotik` | The router, which downloads its list every minute | The block ends by itself on the router | SSH host key | SSH key, read-only user |
| `cisco_smb` | The executor, over SSH | The port stays off until the executor works again, or a person turns it on | SSH host key | Password, level 15 |
| `fortigate` | The executor, over the REST API | The quarantine ends by itself on the firewall | TLS certificate | API token |

This is why the executor puts the end of an action before everything else: before
another request, another device, and even before a database that does not answer.

## When Something Fails

| Failure | What the SOC does |
|---|---|
| The device does not show the action within 3 minutes | It withdraws it and says why |
| The device does not answer at the end | The action stays in `ENDING` with the problem in SOAR > Activity, and the SOC tries again every minute |
| The executor stops | After 2 minutes the interface says so and approvals are refused. At the restart it continues from the database |
| The database does not answer | The executor turns on the switch ports whose time is over, from what it has in memory. If it restarts meanwhile, it no longer knows them |
| A device stops answering in the middle | The connection is closed after 20 seconds. If the whole process hangs for 5 minutes, it stops and systemd starts it again |
| The device shows another key | The SOC does not log in and records it in the security audit. An ADMIN decides in SOAR > Devices |
| The device no longer has an action in force | The action stays open with the problem. A MikroTik router reads the list again; on the others the SOC does not repeat it |

## Limits and Times

| What | Value | Constant |
|---|---|---|
| Age of a dry run that can be approved | 30 minutes | `soar/actions.py`: `DRY_RUN_VALID` |
| Time to start after the approval | 10 minutes | `APPROVAL_VALID` |
| Requests of one person waiting for a decision | 5 | `MAX_PENDING_PER_USER` |
| Wrong passwords before the pause | 5 in 15 minutes | `MAX_WRONG_PASSWORDS`, `WRONG_PASSWORD_WINDOW` |
| Time for the device to show an action | 3 minutes | `soar/executor.py`: `DEVICE_HAS` |
| Check of the actions in force and of the devices | Every 5 minutes | `VERIFY_EVERY`, `CHECK_DEVICE_EVERY` |
| Executor considered silent | 2 minutes | `soar/devices.py`: `EXECUTOR_SILENT_AFTER` |
| Connection, answer and size of an answer | 8 seconds, 20 seconds, 2 MB | `soar/drivers/base.py` |
| Duration and number of actions | Set by each skill | `soar/skills/<skill>/SKILL.md` |

## Data Model

`scripts/create_soar_tables.py` creates four tables, and the host inventory of
Exposure if it is missing. It can run more than once.

| Table | One row is | Notes |
|---|---|---|
| `soar_devices` | A device the SOC may read | Address, skill, confirmed and shown key, last state, hash of the list token. Changes are off by default (`actions_enabled`) |
| `soar_actions` | A request and all that followed | Dry run, decision, times, result, and `requested_via` (`WEB` or `MCP`). It keeps the name of a deleted device |
| `soar_lookups` | A question "where is this address?" | Answered by the executor |
| `soar_alerts` | An alert about the SOC itself | Open until an ADMIN validates it. A repeated alert raises its counter |

## API

All the routes start with `/soar`. Operators are ADMIN and ANALYST; a VIEWER has no
access to SOAR.

| Route | Who | Use |
|---|---|---|
| `GET /summary`, `/alerts`, `/skills`, `/skills/{key}`, `/devices`, `/actions`, `/actions/{id}` | Operators | Read |
| `GET /incidents/{id}/addresses` | Operators | Addresses of an incident that can be a target, or why not |
| `POST /lookups`, `GET /lookups/{id}` | Operators | Ask the devices where an address is |
| `POST /actions`, `POST /actions/{id}/dry-run` | Operators | Request an action, repeat its dry run |
| `POST /devices/{id}/check` | Operators | Read the device now |
| `POST /actions/{id}/approve`, `/reject`, `/remove`, `/close` | ADMIN | Decide and end |
| `POST /devices`, `PATCH` and `DELETE /devices/{id}`, `POST /devices/{id}/identity`, `/setup` | ADMIN | Manage the devices |
| `POST /alerts/{id}/validate` | ADMIN | Validate a platform alert |
| `GET /blocklist` | A router, with its token | Download its own list |
| `POST /alerts/ingest` | A process on the SOC host | Delivery from Alertmanager |

## Audit

**Settings > Security audit** records the request, the decision and every change of
state, in the same transaction as the change it describes:

- decisions of people: `SOAR_ACTION_REQUESTED`, `_APPROVED`, `_REJECTED`,
  `_REMOVED`, `_CLOSED_BY_HAND`, and `SOAR_APPROVAL_WRONG_PASSWORD`;
- work of the executor, with the name `soar-executor`: `SOAR_ACTION_APPLYING`,
  `_ACTIVE`, `_ENDING`, `_ENDED`, `_FAILED`, `_CANCELLED`;
- devices: `SOAR_DEVICE_CREATED`, `_UPDATED`, `_DELETED`, `_SETUP_CREATED`,
  `_IDENTITY_CONFIRMED`, `_IDENTITY_CHANGED`;
- platform alerts: `SOAR_ALERT_VALIDATED`.

Dry runs, checks of a device and searches of an address are not in the audit. The
last dry run is stored with its action.

If the request comes from an incident, its timeline shows the decisions and the
results as network actions.

## Alerts About the SOC Itself

SOAR > Activity is also where an administrator validates the alerts about the
platform, such as a disk that is filling up. Prometheus evaluates the rules,
Alertmanager delivers them to `POST /soar/alerts/ingest`, and each alert stays in
the queue until an ADMIN validates it, even if it ends by itself.

An alert that always fires (`Watchdog`) proves that the chain works: after 15
minutes without it, the interface says that alerts no longer arrive. If the API or
the database itself stops, this page cannot say so: use an external check for that.
See [Alertmanager alerting](../operations/v0.7.0-alertmanager-wazuh-backlog-alerting.md).

## Add a Type of Device

1. Create `soar/skills/<key>/SKILL.md`. The front matter is the manifest, and the
   code refuses fields it does not know:

   ```yaml
   key: example_switch          # the name of the folder
   title: Example switch
   description: Reads an example switch and isolates the port of a host.
   login: ssh_password          # or ssh_key, api_token
   port: 22
   enabled: false               # until it is tested; SOAR_ENABLED_SKILLS turns it on
   reads:
     - Model, version and name of the device
   actions:
     - key: isolate_port
       title: Isolate the port of a host
       done: Port isolated
       description: The switch shuts down the port of one host.
       risk: HIGH               # or MEDIUM
       max_active: 3            # in force at the same time on one device, 50 at most
       minutes: {min: 5, max: 240, default: 30}   # 1440 at most
       ends: The SOC turns the port on again when the time is over.
   ```

   Below the front matter, write for a person and for an AI when to use the action,
   when not, and what it does not stop.
2. Write the driver in `soar/drivers/`, a subclass of `Driver`, and add it to
   `DRIVERS`. It answers these questions: which key does the device show
   (`identity`), what is it (`facts`), where is a host (`find_host`), which addresses
   does a machine have (`addresses_of`), what would the action do (`plan`), and is it
   in force (`is_active`). `apply` and `undo` make the change; `undo` must be safe to
   repeat. If the action stops a whole machine, like `isolate_port`, set
   `needs_mac = True` and return `mac` and `place` in the `Plan`. Without them the SOC
   does not check the other addresses of the machine, or a port that has changed.
3. Add the key to `read_skill` in `soar/mcp_server.py`.
4. Test it against a simulated device, as in `tests/test_soar_drivers.py`, then on a
   virtual or spare one. Write in `tested_on` what you really tried: the interface
   shows it, and warns when it is empty.

The setup of a skill with the login `ssh_key` is a RouterOS script today. Another
device with an SSH key needs its own setup in `create_setup` (`soar/devices.py`).

## What Has Been Tested

| Skill | Tried on | Not tried yet |
|---|---|---|
| `mikrotik` | RouterOS 7.18 and 7.25 on a virtual router: setup, block, end, removal | A physical router |
| `cisco_smb` | A simulated switch | A real switch |
| `fortigate` | A simulated firewall. The skill is off by default | A real firewall |

IPv4 only. Cisco IOS and IOS XE, such as Catalyst, have no skill yet.
