---
key: fortigate
title: Fortinet FortiGate
description: Reads a FortiGate firewall and puts an address in quarantine for a limited time.
login: api_token
port: 443
enabled: false
tested_on: null
reads:
  - Model, version and name of the firewall
  - Where an address is connected (ARP table)
actions:
  - key: block_ip
    title: Quarantine an address
    done: Address in quarantine
    description: The firewall refuses the sessions of one IPv4 address through the quarantine list.
    risk: HIGH
    max_active: 20
    minutes: {min: 5, max: 1440, default: 60}
    ends: The firewall ends the quarantine by itself when the time is over, even if the SOC is switched off.
---

# Fortinet FortiGate

## How it works

The SOC uses the REST API of FortiOS with the token of a dedicated API
administrator. Its profile should have read access to System and Network and
read/write access to User & Device, and it should accept only the address of the
SOC as a trusted host. The quarantine is the same list shown under Dashboard >
Users and Devices.

This skill is ready but switched off, because no FortiGate has been available to
test it. Before using it for real, add `fortigate` to `SOAR_ENABLED_SKILLS`, try
the readings, then try a quarantine on a test address.

## When to quarantine an address

- The incident shows that the address itself is hostile, and its traffic crosses
  this firewall.
- Prefer the shortest time that lets a person look into it.

## When not to

- The address belongs to a shared service or to the management network.
- The evidence is a single event, or its source address can be forged. If the dry
  run says that the log line has another address, read the line first.

## Limits

- IPv4 only, one address at a time.
