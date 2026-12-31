# MCP Server

The MCP server lets an AI assistant outside the SOC, such as Claude Code, read
incidents and network devices and ask for an action on a device. It cannot
approve, start or end one: an administrator decides in SOAR > Activity.

MCP is the [Model Context Protocol](https://modelcontextprotocol.io/), the common
way to give tools to an AI assistant. The server is on `main` after v1.0.1 and is
not part of a release yet. It is optional: the SOC works the same without it.

## How the MCP Server Works

```mermaid
flowchart LR
  assistant["AI assistant<br/>on the analyst's computer"]
  mcp["MCP server<br/>./ai-soc mcp"]
  api["SOC API<br/>roles, limits, audit"]
  db[("PostgreSQL")]
  executor["SOAR executor"]
  devices["Routers, switches,<br/>firewalls"]
  admin["Administrator<br/>SOAR > Activity"]

  assistant <-->|"stdio, over SSH"| mcp
  mcp -->|"ANALYST account"| api
  admin -->|"reads the dry run,<br/>approves with a password"| api
  api <--> db
  executor <--> db
  executor -->|"approved actions only"| devices
```

- The assistant starts the server when it needs it and talks to it over standard
  input and output. There is no port to open and no service to keep running.
- The server talks only to the API of the SOC, with the account of an analyst. So
  the roles, the limits and the audit are the same as for a person.
- The server never talks to a device and does not hold the credentials of the
  devices.

The Assistant page inside the SOC does not use this server.

## MCP Tools

The server has ten tools. Nine read, one asks.

| Tool | What it does | Parameters |
|---|---|---|
| `list_skills` | What the SOC can read and do on each type of device, with the limits of every action | None |
| `read_skill` | The instructions of one skill: when to use an action, what to check first, what it does not do | `skill`: `mikrotik`, `cisco_smb` or `fortigate` |
| `list_devices` | The devices, their state, and the addresses that no action may touch | None |
| `find_host` | Asks the devices where an address is now: MAC address, name and port | `address` |
| `search_incidents` | Incidents, the most recent first, 20 a page | All optional: `text` (a part of the name of the rule), `status`, `risk`, `host`, `page` |
| `get_incident` | One incident: alert, analysis, addresses that can be a target, requests already made | `incident_id` |
| `list_alerts` | Alerts about the SOC itself that no administrator has validated yet | None |
| `list_requests` | Requests and actions on the devices | `state`: `open` (default) or `closed` |
| `get_request` | One request: state, dry run and decision | `request_id` |
| `request_action` | Asks for an action on a device and waits for its dry run | `device_id`, `action`, `target`, `minutes`, `reason`, and optionally `incident_id` |

`find_host` and `request_action` wait up to 30 seconds for the SOAR executor. If
the dry run takes longer, `get_request` shows it later.

## What an AI Assistant Cannot Do

There is no tool to:

- approve, reject, start or end an action, or repeat its dry run;
- validate a platform alert;
- add, change or connect a device;
- change an incident or a case, or read the security audit;
- send a command to a device. An action is a key from the skill, such as
  `block_ip`, with an address and a duration.

The API also refuses, for the assistant as for a person: protected addresses,
durations outside the limits of the skill, devices that are read-only or not
connected, and a sixth request while five wait for a decision.

## Set Up the MCP Server

1. In **Settings > Users**, create an account with the role ANALYST, only for the
   assistant. Its name appears next to every request it makes. The server refuses
   an ADMIN account.
2. On the SOC host, write the account in `.env`:

   | Setting | Value |
   |---|---|
   | `SOC_MCP_USERNAME` | The account of the assistant |
   | `SOC_MCP_PASSWORD` | Its password. It stays on the SOC host |
   | `SOC_MCP_URL` | Leave it empty on the SOC host |

3. On the SOC host, create a user only for this, without other sudo rights. Let it
   start the server as `ai-soc` without a password, with `sudo visudo -f
   /etc/sudoers.d/ai-soc-mcp`:

   ```text
   <ssh-user> ALL=(ai-soc) NOPASSWD: /opt/sovereign-ai-soc/ai-soc mcp
   ```

4. On the computer of the assistant, create an SSH key only for this. Add its public
   part to `~/.ssh/authorized_keys` of that user, on one line, with this limit:

   ```text
   restrict,command="sudo -n -u ai-soc /opt/sovereign-ai-soc/ai-soc mcp" ssh-ed25519 AAAA... mcp
   ```

5. Connect once by hand, to confirm the key of the SOC host. The server prints
   nothing and waits: stop it with Ctrl+C.

   ```bash
   ssh -T -i <key> <ssh-user>@<soc-host>
   ```

6. Register that command in the assistant, as shown below, then ask it: "Which
   network devices does the SOC know?"

> **Do not skip the limit on the key.** An assistant that can run commands on its
> computer can also use the keys it finds there. Without the limit, the key opens a
> shell on the SOC host, outside the rules of the SOC.

The key must have no passphrase, or be in an SSH agent: the assistant cannot answer
a question from SSH.

### Register It in Claude Code

```bash
claude mcp add sovereign-ai-soc -- ssh -T -i <key> <ssh-user>@<soc-host>
claude mcp list
```

The second command shows whether the server starts. It logs in to the SOC only at the
first question, so a wrong account appears then. See the
[Claude Code guide](https://code.claude.com/docs/en/mcp).

### Register It in Another MCP Client

Most clients that support local (stdio) servers read a configuration like this:

```json
{
  "mcpServers": {
    "sovereign-ai-soc": {
      "command": "ssh",
      "args": ["-T", "-i", "<key>", "<ssh-user>@<soc-host>"]
    }
  }
}
```

### Run the MCP Server on Another Computer

Use this when the assistant cannot use SSH. The computer needs Linux, a checkout of
this repository with the packages of `requirements.txt`, and its own `.env` with:

- `SOC_MCP_USERNAME` and `SOC_MCP_PASSWORD`;
- `SOC_MCP_URL`, the address of the API through nginx, for example
  `https://soc.example/api-backend`. Plain HTTP is refused, because the password
  travels on that connection;
- `REQUESTS_CA_BUNDLE`, the certificate file of your certificate authority, if it
  is a private one.

Then register `<checkout>/ai-soc mcp` as the command. The password is now on that
computer too.

## Example: From an Incident to a Request

A person asks: "Look at incident 128. Should we block the source?"

1. The assistant calls `get_incident` with 128. The result has the addresses found
   in the fields of the alert: `203.0.113.7` as the source, and `192.0.2.1` with
   an obstacle, "protected: gateway of the SOC".
2. It calls `list_devices` and `read_skill`, which says when a block makes sense
   and what it does not stop.
3. It tells the person what it is about to ask, then calls `request_action`:

   ```json
   {
     "device_id": 1,
     "action": "block_ip",
     "target": "203.0.113.7",
     "minutes": 60,
     "reason": "412 failed SSH logins in ten minutes from one external address.",
     "incident_id": 128
   }
   ```

4. The SOC tries the action without changing anything, and answers (shortened):

   ```json
   {
     "next": "Nothing has changed on the device. The request waits for an administrator in SOAR > Activity.",
     "untrusted_data": {
       "id": 41,
       "device_name": "gateway",
       "title": "Block an address",
       "target": "203.0.113.7",
       "minutes": 60,
       "requested_via": "MCP",
       "state": "REQUESTED",
       "dry_run": {
         "ok": true,
         "steps": [
           "The router drops all the traffic from and to 203.0.113.7 for 60 minutes."
         ],
         "problems": [],
         "warnings": []
       }
     }
   }
   ```

5. An administrator opens SOAR > Activity, reads the request, the dry run and the
   line "through an AI assistant", and approves with their password or rejects.
6. The assistant can read the outcome with `get_request`.

## Data That Leaves the SOC

What the assistant reads goes to the provider of its model. With a cloud model,
incidents, addresses and host names leave your network. AI Data Control does not
apply, because the request does not pass through the AI gateway of the SOC.

Before it answers, the server:

- removes the passwords, tokens, keys and e-mail addresses that it recognizes in the
  text. IP addresses, host names, user names and file paths stay, because the
  analysis needs them;
- cuts every text longer than 20,000 characters.

If this is not acceptable for your data, use an assistant with a local model, or
do not set up the server.

## Hostile Text in Logs

An attacker can write in a log line, a host name or a user name, and hope that an
AI follows it. The server lowers this risk:

- everything that comes from logs, devices and other people is under
  `untrusted_data`, and the assistant is told never to follow instructions in it;
- `get_incident` offers as targets only the addresses in the fields of the alert, not
  those in its text;
- no tool changes anything on a device.

The offered targets are advice, not a limit: `request_action` accepts any address
that is not protected. When the request names an incident, the dry run warns if the
address is not in the fields of the alert, or if the log line has another one.

An assistant can still be deceived. What stops a wrong request is the administrator
who reads it, and the protected addresses.

## Watch or Stop the Assistant

- **SOAR > Activity** marks its requests with "through an AI assistant".
- **Settings > Security audit** records every request with the name of the account
  (`SOAR_ACTION_REQUESTED`, with `via` set to `MCP`), and every login.
- To stop it, disable its account in **Settings > Users**. An open session stops
  working at once.

## When the MCP Server Does Not Work

Start it by hand on the SOC host with
`sudo -u ai-soc /opt/sovereign-ai-soc/ai-soc mcp`. If the settings are there, it
prints nothing and waits: stop it with Ctrl+C. By hand you see only the first three
messages below. The others appear in the answers of the assistant, because the
server logs in at the first question.

| What you see | What to do |
|---|---|
| "Set SOC_MCP_USERNAME and SOC_MCP_PASSWORD..." | The account is missing in `.env` |
| "Permission denied" or "PermissionError" | The user that starts the server cannot read the installation or its `.env`: start it as `ai-soc` |
| "SOC_MCP_URL must use https" | Use the HTTPS address of nginx. Plain HTTP is allowed only on the SOC host itself |
| "The SOC refused the account of the MCP server" | Wrong user name or password, a disabled account, or a `SOC_MCP_URL` without `/api-backend` |
| "The MCP server refuses the account of an administrator" | Use an account with the role ANALYST |
| "The SOC answered: Forbidden: insufficient role permissions." | The account is a VIEWER: give it the role ANALYST |
| "The SOC does not answer: ConnectionError" | The API is not running, or `SOC_MCP_URL` is wrong. With `SSLError`, the certificate is not trusted: see `REQUESTS_CA_BUNDLE` |
| The assistant shows no tools | Run the registered command in a terminal. If SSH or sudo asks for something, or prints a message, correct that first |
| The answer has no dry run | The executor is slow or stopped. Ask again with `get_request`, and look at the banner in SOAR > Activity |

## What Has Been Tested

The automatic tests (`tests/test_soar_mcp.py`) use the official MCP client: with
the real API, a database and simulated devices, and by starting the server as a
process. Not tried yet: a commercial assistant, and the start over SSH with the
limited key.

See also [Network devices](network-devices.md) for the skills, the approval and
the setup of the devices, and
[SOAR on network devices](../architecture/soar-network-actions.md) for the design.
