# Network Devices

The SOC can read routers, switches and firewalls and act on them: block an
address, isolate the port of a host. Every action needs the approval of an
administrator and ends by itself.

## How It Works

| Part | What it does | What it cannot do |
|---|---|---|
| SOAR > Devices, SOAR > Activity | Inventory, requests, dry runs, approvals, history | Talk to a device |
| API | Applies the rules: roles, protected addresses, limits, password at the approval | Read the credentials of the devices |
| SOAR executor (`ai-soc-soar-executor`) | The only service that talks to the devices. It reads them, tries the requests, does what was approved and reads the result back | Approve |
| MCP server (`./ai-soc mcp`) | Lets an AI assistant read the SOC and ask for an action | Approve, apply or remove an action; send a command to a device |

An action goes through these steps:

1. **Request.** An analyst, an administrator or an AI assistant chooses a
   device, an action, one IPv4 address, a duration and a reason.
2. **Dry run.** The executor asks the device what the action would do now. It
   changes nothing.
3. **Decision.** An administrator reads the dry run and approves with their
   password, or rejects with a reason. The dry run must be less than 30 minutes
   old, and the last one: if someone repeats it meanwhile, the SOC asks to read the
   new one. If the executor cannot act within 10 minutes, the approval lapses.
4. **In force.** The executor applies the rules again, acts, and reads the result
   back. "In force" means that the device showed it, not that a command was sent.
5. **End.** The action ends when its time is over, or earlier with "End now".
   The SOC checks on the device that it is gone.

Security Audit records every step. The timeline of the incident records the
decisions and the results.

### Skills

A skill is what the SOC knows about one type of device. Its file
(`soar/skills/<skill>/SKILL.md`) lists the actions with their limits, which the
code enforces, and explains when to use them. An AI assistant chooses an action
and its parameters; it never writes a command.

| Skill | Devices | Action | Duration | At once on one device | Tested on |
|---|---|---|---|---|---|
| `mikrotik` | RouterOS 7.18 or later | Block an address | 5 minutes to 24 hours | 20 | RouterOS 7.18 and 7.25, virtual router |
| `cisco_smb` | Cisco SG300, SG350 and CBS switches | Isolate the port of a host | 5 minutes to 4 hours | 3 | Simulated switch only |
| `fortigate` | FortiGate, through its REST API | Quarantine an address | 5 minutes to 24 hours | 20 | Simulated firewall only; the skill is off |

Cisco SG200 switches have no command line, so the SOC cannot manage them.
Switches and routers with IOS or IOS XE, such as Catalyst, have no skill yet.

### Protected Addresses

No action can target these addresses. SOAR > Devices lists them:

- the addresses and networks in `SOAR_PROTECTED_TARGETS`;
- the gateway and the DNS servers of the SOC;
- every device in SOAR > Devices, with all the addresses it reported;
- every address of the SOC host.

To isolate a port cuts off a whole machine, which can have more addresses than the
one in the request. The SOC refuses it if any of them is protected, as far as the
routers, the exposure inventory and the SOC host itself know them. It also refuses
if a router in SOAR > Devices is not connected: connect it, or choose
**More > Switch off**. A compromised host can take a protected address on purpose
to avoid its isolation: then turn off its port on the switch yourself.

If `SOAR_PROTECTED_TARGETS` contains something that is not an address, every
action is refused until it is corrected.

## Installation

Set the protected addresses in `.env` first:

| Setting | Meaning |
|---|---|
| `SOAR_PROTECTED_TARGETS` | IPv4 addresses and networks that no action may touch, separated by commas: servers, management network, hypervisors, name servers |
| `SOAR_ENABLED_SKILLS` | Turns on the skills that are off by default, such as `fortigate` |
| `SOAR_PUBLIC_URL` | Where the routers reach the API through nginx. Without it, `https://<address of the SOC>/api-backend`. Set it if nginx listens on another port |

After a later change of these settings, restart `ai-soc-api` and
`ai-soc-soar-executor`.

Then, on the SOC host:

```bash
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python scripts/create_soar_tables.py
sudo install -m 0644 systemd/ai-soc-soar-executor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ai-soc-soar-executor
sudo systemctl restart ai-soc-api
```

The unit expects the SOC in `/opt/sovereign-ai-soc`, readable by the group
`ai-soc`. The executor connects to the devices on TCP 22, or 443 for a FortiGate.
A MikroTik router connects to the HTTPS port of the SOC.

The Docker demo has no executor: its pages open, but no device is contacted.

### Where the Credentials Are

- The SSH key of the SOC is created at the first start in
  `/var/lib/ai-soc-soar-executor`. It never leaves that folder.
- Passwords and tokens are stored with `scripts/soar_device_credential.sh`,
  encrypted for this host by `systemd-creds`.
- The executor runs as a user of its own, created by systemd. The API and the
  other services cannot read the key or the passwords.

A backup of the database does not contain them. After a restore on another host,
connect every device again.

## Connecting a MikroTik Router

RouterOS cannot limit what a user may write: the right to change one list is the
right to change the whole configuration. So the SOC never gets it. It logs in
with a read-only user, and the router downloads the list of blocked addresses
once a minute with a script that you install.

The router needs to reach the SOC over HTTPS, with a certificate valid for the
address it uses. A self-signed certificate works if its subject alternative names
contain that address: the setup makes the router trust it. This is the only case
that has been tested.

1. In SOAR > Devices, choose **Add device**. Leave the user name `soc-read`.
2. When the status is "Confirm its key", choose **Review key**. Compare the key
   with the one read from a computer you trust, then confirm it.
3. To block addresses, and not only read, choose **More > Allow actions**.
4. Choose **Connect > Prepare the setup** and download both files.
5. Save a backup of the router. Upload `soc-setup.rsc` to its Files and import it
   in the terminal. Do not paste the text: the terminal can lose lines.

   ```text
   /import file-name=soc-setup.rsc
   /file remove soc-setup.rsc
   ```

6. Press **Check**. The status becomes "Connected" and, within a minute, "list
   read" appears next to the device.

The setup adds, all marked "Sovereign AI SOC":

- the user and group `soc-read`, which can only read, only over SSH, with the key
  of the SOC and from its address;
- with actions allowed: the certificate `soc-ca`, the list `soc-protected`, six
  rules in `/ip firewall raw`, and the script and scheduler `soc-blocklist`.

Whatever the SOC publishes, the script on the router accepts at most 50 single
addresses, for at most 24 hours each, and the rules never block an address in
`soc-protected`. Every entry has its own timeout, so blocks end even if the SOC
is switched off. A restart of the router ends them too, until it reads the list
again: allow one to two minutes.

Import a new setup after a change of the protected addresses, of the address of
the SOC or of its certificate. The router goes on with the setup it has until you
import the new one. `soc-remove.rsc` takes away everything the setup
added and ends the blocks in place.

## Connecting a Cisco Switch

1. On the switch, turn on the SSH service (Security > TCP/UDP Services, see the
   [Cisco guide](https://www.cisco.com/c/en/us/support/docs/smb/switches/cisco-small-business-300-series-managed-switches/smb1865-enable-secure-shell-ssh-service-on-300-500-series-managed-sw.html))
   and create a user for the SOC with read/write management access (level 15).
2. In SOAR > Devices, choose **Add device**, with that user name, then review and
   confirm its key.
3. Choose **Connect > Prepare the setup**. Run the command it shows on the SOC
   host and type the password when it asks:

   ```bash
   sudo /opt/sovereign-ai-soc/scripts/soar_device_credential.sh <number of the device>
   ```

4. Press **Check**, then try **Find an address** with a host you know.
5. Choose **More > Allow actions** and try the first isolation on a port that
   nobody needs.

A switch does not know IP addresses. The SOC reads the MAC address of the host
from a router in SOAR > Devices, so connect the router first.

The switch does not turn a port on again by itself: the executor does it in time,
also while the database is down. If the executor is stopped, restarts while the
database is down, or cannot reach the switch when the time is over, the port stays
off: turn it on by hand, or restart the switch. The SOC never saves the change in
the startup configuration. If someone saves the configuration during an isolation,
save it again after the end, or the port goes off at the next restart.

The switch forgets a machine that is silent for some minutes. If a second machine is
connected to the same port through a small switch, the dry run may not show it.

Very old firmware offers only SSH algorithms that the SOC refuses. Update the
firmware: the SOC does not accept weaker ones.

## Connecting a FortiGate

The skill has only been tried against a simulated firewall. Test it on an address
of your own before you rely on it.

1. Add `fortigate` to `SOAR_ENABLED_SKILLS` in `.env` and restart the two services.
2. On the firewall, create a REST API administrator (System > Administrators, see
   the [Fortinet guide](https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/399023)).
   Trust only the address of the SOC. Give it a profile of its own: read access to
   System and Network, and read/write access to User & Device for the quarantine.
   This is the expected minimum, not yet confirmed on a real firewall.
3. Add the device, compare its certificate and confirm it.
4. Store the token with the command shown by **Connect**, then press **Check**.

The firewall ends the quarantine by itself, even if the SOC is switched off.

## Asking for an Action and Approving It

- From an incident: **Response > Network actions > Request an action**. The
  addresses come from the fields of the alert, never from the text of the AI
  analysis, which can repeat what an attacker wrote in a log line.
- From SOAR > Activity: **Request an action**.
- Only ADMIN approves, rejects and ends actions. An administrator can approve
  their own request, so that a SOC with one administrator can work, but not an
  action on the address they are connected from.
- A person can have five requests waiting. After five wrong passwords, approvals
  stop for 15 minutes for that administrator.

> **A source address can be false.** Someone who tries to log in over SSH as
> `x from 198.51.100.9 port 22` makes Wazuh record 198.51.100.9 as the source, and
> could have an address of others blocked. The real address is still in the log
> line. When the line has an address that the fields of the alert do not explain,
> the dry run says so: read the line in the incident before you decide.

What a block does not do:

- It covers IPv4 only. If the host also has IPv6, that traffic continues.
- It stops the traffic that crosses the router. Hosts on the same segment still
  reach each other: isolate the port of the switch instead.

## AI Assistants (MCP)

The MCP server gives an AI assistant ten tools. Nine read: skills, devices, where
an address is connected, incidents, platform alerts and requests. One,
`request_action`, asks for an action, which then waits for an administrator like
any other request.

1. Create an account with the role ANALYST for it. The server refuses an ADMIN
   account.
2. Set `SOC_MCP_USERNAME` and `SOC_MCP_PASSWORD` in `.env` on the SOC host.
3. Register the command in the assistant. With Claude Code, from a computer that
   reaches the SOC host over SSH:

   ```bash
   claude mcp add sovereign-soc -- ssh <soc-host> sudo -n -u ai-soc /opt/sovereign-ai-soc/ai-soc mcp
   ```

   The password stays on the SOC host. The SSH user needs the right to run that
   command as `ai-soc` without a password.

To run the server on another computer, set `SOC_MCP_URL` to the HTTPS address of
the API. A private certificate authority goes in `REQUESTS_CA_BUNDLE`.

> **Data leaves the SOC.** What the assistant reads goes to the provider of its
> model. With a cloud model, incidents, addresses and host names leave your
> network. AI Data Control does not apply: the request does not pass through the
> AI gateway of the SOC. The server removes passwords, tokens and keys that it
> recognizes in the text, not the rest.

Text from logs and devices is marked as untrusted data, and the assistant is told
not to follow instructions found in it. This lowers the risk of a hostile log
line; the approval of an administrator is what stops it.

The assistant inside the SOC does not use these tools.

## When Something Goes Wrong

| What you see | What to do |
|---|---|
| "The SOAR executor is not running" | `sudo systemctl status ai-soc-soar-executor` and `sudo journalctl -u ai-soc-soar-executor -n 50`. An isolated switch port stays off until it runs again |
| "Key changed" | The device shows another key. If nobody replaced or reset it, another machine may be answering at its address: do not confirm |
| "The device refused the login of the SOC" | The setup was not imported, or the password or token is wrong or expired. Repeat **Connect** |
| "... has never downloaded the block list" | Wait a minute after the import, then **Repeat dry run**. Otherwise look at the log of the router: it cannot reach the SOC over HTTPS, or refuses its certificate |
| "... stopped downloading the block list" | Usually the certificate of the SOC changed: prepare and import a new setup |
| "The device no longer has it" | The router restarted or somebody removed the block. A MikroTik router reads the list again within a minute. On the other devices the SOC does not repeat the action: end it and ask again |
| "The device has not confirmed the end" | The SOC keeps trying until the device answers. If the device has a new address, correct it with **More > Edit**: the SOC recognizes it by its key. If the device no longer exists, or you ended the action on it yourself, choose **Close by hand**, which appears after three minutes without an answer |
| Every action is refused | SOAR > Devices > Protected addresses shows the value of `SOAR_PROTECTED_TARGETS` to correct |

## Removing a Device

End its actions, import `soc-remove.rsc` on a MikroTik router, or delete the user
or the token of the SOC on the other devices. Then choose **More > Delete**. The
history keeps the name of the device. On the SOC host, delete its password or
token, if it has one:

```bash
sudo rm /etc/credstore.encrypted/ai-soc-soar.device-<number of the device>
sudo systemctl restart ai-soc-soar-executor
```
