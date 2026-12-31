#!/usr/bin/env bash
# Store the password or the API token of a network device for the SOAR executor.
# It is encrypted for this host and only root and the executor can read it.
set -euo pipefail

if [[ $EUID -ne 0 || ! "${1:-}" =~ ^[0-9]+$ ]]; then
  echo "Usage: sudo $0 <number of the device, shown in SOAR > Devices>" >&2
  exit 2
fi

name="ai-soc-soar.device-$1"
install -d -m 0700 /etc/credstore.encrypted
systemd-ask-password -n "Password or API token of device $1:" \
  | systemd-creds encrypt --name="$name" - "/etc/credstore.encrypted/$name"
systemctl restart ai-soc-soar-executor
echo "Stored. In SOAR > Devices, press Check to try the login."
