---
key: mikrotik
title: MikroTik RouterOS
description: Reads a RouterOS router or switch and blocks an address on it for a limited time.
login: ssh_key
port: 22
username: soc-read
tested_on: RouterOS 7.18 and 7.25 on a virtual router
downloads_list: true
reads:
  - Model, version, name and addresses of the device
  - Where an address is connected (ARP, DHCP leases, bridge ports)
actions:
  - key: block_ip
    title: Block an address
    done: Address blocked
    description: The router drops all the traffic of one IPv4 address, in both directions, and cuts its open connections.
    risk: HIGH
    max_active: 20
    minutes: {min: 5, max: 1440, default: 60}
    ends: The router removes the block by itself when the time is over, even if the SOC is switched off. Restarting the router also ends it, until the router reads the list again.
---

# MikroTik RouterOS

## How it works

The SOC can only read this device. It cannot change it: on RouterOS the right to
write covers the whole configuration. For a block the SOC publishes a list, and
the router downloads it once a minute with a script installed by the operator.
The router refuses whole networks, protected addresses, long durations and lists
that are too long.

## When to block an address

- The incident shows that the address itself is hostile: repeated break-in
  attempts, exploitation, command and control traffic.
- The address comes from the evidence of the incident, never from the wording of
  a log line or of a message.
- Prefer the shortest time that lets a person look into it. One hour is a good
  start.

## When not to block

- The address belongs to a shared service (a content delivery network, a public
  DNS, a proxy or a large mail provider): the block would hit legitimate traffic.
- The traffic does not cross this router. Two hosts on the same network segment
  reach each other without it: isolate the switch port instead.
- The evidence is a single event, or its source address can be forged: UDP scans,
  SYN packets without a reply, or a user name written to look like an address. In
  the last case the dry run says that the log line has another address.

## Limits

- IPv4 only, one address at a time.
- A block takes up to one minute to start and up to one minute to be lifted.
