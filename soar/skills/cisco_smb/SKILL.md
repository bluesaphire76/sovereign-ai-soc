---
key: cisco_smb
title: Cisco Small Business switch
description: Reads a Cisco SG300, SG350 or CBS switch, finds the port of a host and isolates it for a limited time.
login: ssh_password
port: 22
tested_on: null
reads:
  - Model, version and name of the switch
  - The port where a host is connected (MAC address table)
actions:
  - key: isolate_port
    title: Isolate the port of a host
    done: Port isolated
    description: The switch shuts down the port where the address is connected. The host loses the whole network.
    risk: HIGH
    max_active: 3
    minutes: {min: 5, max: 240, default: 30}
    ends: The SOC turns the port on again when the time is over. The switch does not do it by itself; if the SOC cannot reach it, restart the switch or turn the port on by hand. The change is never saved in the startup configuration.
---

# Cisco Small Business switch

## How it works

These switches run their own system, not IOS XE. The SOC logs in over SSH, looks
up the MAC address of the host in the address table and finds its port. The
isolation shuts that port down.

The SG200 series has no command line: the SOC cannot manage it.

## When to isolate a port

- A host inside the network is compromised and spreads to its neighbours: a
  block on the router would not stop traffic that stays on the switch.
- Someone can go to the host, or can do without it: nothing on it can be reached
  until the port is on again.

## When not to isolate

- The port leads to another switch, to an access point or to a router. The SOC
  refuses ports with more than one host, but look at the dry run anyway.
- The host is a server that other services need: talk to its owner first.

## Limits

- The switch only knows hosts that sent traffic in the last five minutes. A second
  machine on the same port, silent for longer, does not appear in the dry run.
- If someone saves the configuration of the switch during an isolation, it has to
  be saved again after the end, or the port goes off at the next restart.
- One host per port. If the host moves after the approval, the SOC stops and
  asks again.
