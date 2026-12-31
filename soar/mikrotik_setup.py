"""The commands an operator runs on a MikroTik router to connect it to the SOC.

On RouterOS the right to write covers the whole configuration, so the SOC never
gets it. The router gives the SOC a read-only user and, when actions are
enabled, downloads the block list by itself every minute. The script on the
router decides what it accepts: at most MAX_ENTRIES single addresses, for at
most MAX_SECONDS, never a protected one. Each entry expires on the router even
if the SOC is switched off.
"""

from __future__ import annotations

import re
from typing import Iterable

SOC_USER = "soc-read"
BLOCK_LIST = "soc-blocklist"
PROTECTED_LIST = "soc-protected"
SCRIPT_NAME = "soc-blocklist"
CERTIFICATE = "soc-ca"
MARK = "Sovereign AI SOC"
MAX_ENTRIES = 50
MAX_SECONDS = 86_400
# :deserialize, :rndstr and the options the SOC reads the router with.
MINIMUM_VERSION = (7, 18)

_URL = re.compile(r"https://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._\-/]*)?")
_TOKEN = re.compile(r"[A-Za-z0-9_\-]{20,200}")
_PUBLIC_KEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/=]+( [A-Za-z0-9._@\-]+)?")
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----")
_NETWORK = re.compile(r"\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?")


def _checked(pattern: re.Pattern[str], value: str, what: str) -> str:
    """Nothing that could end a RouterOS string or start a command gets in."""
    if not pattern.fullmatch(value):
        raise ValueError(f"The {what} cannot be written in a RouterOS script.")
    return value


def _access(soc_address: str, public_key: str) -> str:
    return f"""
# 1. A user that can only read, only over SSH and only from the SOC.
/user ssh-keys remove [find user="{SOC_USER}"]
/user remove [find name="{SOC_USER}"]
/user group remove [find name="{SOC_USER}"]
/user group add name="{SOC_USER}" policy=ssh,read comment="{MARK}"
/user add name="{SOC_USER}" group="{SOC_USER}" address={soc_address}/32 password=[:rndstr length=40] comment="{MARK}, read only"
/user ssh-keys add user="{SOC_USER}" key="{public_key}"
"""


def _block_list(*, url: str, token: str, certificate: str, protected: Iterable[str]) -> str:
    entries = "\n".join(
        f'/ip firewall address-list add list="{PROTECTED_LIST}" address={network} comment="{MARK}"'
        for network in protected
    )
    pem = certificate.replace("\n", "\\n")
    return f"""
# 2. The certificate of the SOC, so that the router only trusts the real one.
/certificate remove [find name="{CERTIFICATE}"]
/file remove [find name="{CERTIFICATE}.crt"]
/file add name="{CERTIFICATE}.crt" contents="{pem}\\n"
/certificate import file-name="{CERTIFICATE}.crt" name="{CERTIFICATE}" passphrase="" trusted=yes
:do {{ [[:parse "/certificate set [find name={CERTIFICATE}] trust-store=fetch"]] }} on-error={{}}
/file remove [find name="{CERTIFICATE}.crt"]

# 3. Addresses that this router never blocks, whatever the SOC asks.
/ip firewall address-list remove [find list="{PROTECTED_LIST}"]
{entries}

# 4. What happens to a blocked address: its traffic through and to this router is dropped.
/ip firewall raw remove [find comment="{MARK}"]
/ip firewall raw add chain=prerouting src-address-list="{BLOCK_LIST}" action=jump jump-target=soc-block-from comment="{MARK}"
/ip firewall raw add chain=prerouting dst-address-list="{BLOCK_LIST}" action=jump jump-target=soc-block-to comment="{MARK}"
/ip firewall raw add chain=soc-block-from src-address-list="{PROTECTED_LIST}" action=return comment="{MARK}"
/ip firewall raw add chain=soc-block-from action=drop comment="{MARK}"
/ip firewall raw add chain=soc-block-to dst-address-list="{PROTECTED_LIST}" action=return comment="{MARK}"
/ip firewall raw add chain=soc-block-to action=drop comment="{MARK}"
{{
  # Ahead of the rules already there: one of them could accept the traffic.
  :local first [:pick [/ip firewall raw find dynamic=no] 0]
  :local jumps [/ip firewall raw find comment="{MARK}" chain=prerouting]
  :if ([:pick $jumps 0] != $first) do={{ /ip firewall raw move $jumps destination=$first }}
}}

# 5. Every minute the router downloads the list and applies it.
/system scheduler remove [find name="{SCRIPT_NAME}"]
/system script remove [find name="{SCRIPT_NAME}"]
/system script add name="{SCRIPT_NAME}" policy=read,write,test comment="{MARK}" source={{
:local reply [/tool fetch url="{url}" http-header-field="Authorization: Bearer {token}" check-certificate=yes-without-crl output=user as-value]
:local data [:deserialize from=json value=($reply->"data")]
:local entries ($data->"entries")
:if ([:typeof $entries] != "array") do={{ :error "{SCRIPT_NAME}: not a list" }}
:if ([:len $entries] != ($data->"count")) do={{ :error "{SCRIPT_NAME}: incomplete list" }}
:if ([:len $entries] > {MAX_ENTRIES}) do={{ :error "{SCRIPT_NAME}: too many entries" }}
:local wanted [:toarray ""]
:foreach e in=$entries do={{
  :local ip [:tostr ($e->"address")]
  :local left [:tonum ($e->"seconds")]
  :if ([:typeof [:toip $ip]] != "ip") do={{ :error "{SCRIPT_NAME}: not an address" }}
  :if ($left < 1 or $left > {MAX_SECONDS}) do={{ :error "{SCRIPT_NAME}: duration not accepted" }}
  :set ($wanted->$ip) $left
}}
:local added [:toarray ""]
:foreach ip,left in=$wanted do={{
  :if ([:len [/ip firewall address-list find list="{BLOCK_LIST}" address=$ip]] = 0) do={{
    /ip firewall address-list add list="{BLOCK_LIST}" address=$ip timeout=[:totime $left] comment="{MARK}"
    :set added ($added, $ip)
    :log warning ("{MARK}: " . $ip . " blocked for " . [:totime $left])
  }}
}}
:foreach i in=[/ip firewall address-list find list="{BLOCK_LIST}"] do={{
  :local ip [/ip firewall address-list get $i address]
  :if ([:typeof ($wanted->$ip)] = "nothing") do={{
    /ip firewall address-list remove $i
    :log warning ("{MARK}: " . $ip . " no longer blocked")
  }}
}}
# Open connections may skip the firewall (FastTrack): cut them once the list is in force.
:if ([:len $added] > 0) do={{ :delay 1s }}
:foreach ip in=$added do={{
  :local open ("^" . $ip . "(:|\\$)")
  :do {{ /ip firewall connection remove [find src-address~$open or dst-address~$open] }} on-error={{}}
}}
}}
/system scheduler add name="{SCRIPT_NAME}" interval=1m start-time=startup policy=read,write,test on-event="/system script run {SCRIPT_NAME}" comment="{MARK}"
"""


def setup_script(
    *,
    soc_address: str,
    public_key: str,
    list_url: str | None = None,
    token: str | None = None,
    certificate: str | None = None,
    protected: Iterable[str] = (),
) -> str:
    """Read-only access; with `list_url`, also the block list."""
    script = (
        f"# {MARK}: setup of a MikroTik router (RouterOS {'.'.join(map(str, MINIMUM_VERSION))} or later).\n"
        "# It can be run again: it replaces what a previous run added.\n"
        + _access(_checked(_NETWORK, soc_address, "SOC address"), _checked(_PUBLIC_KEY, public_key, "public key"))
    )
    if list_url is not None:
        script += _block_list(
            url=_checked(_URL, list_url, "SOC address"),
            token=_checked(_TOKEN, token or "", "token"),
            certificate=_checked(_PEM, (certificate or "").strip(), "certificate"),
            protected=[_checked(_NETWORK, network, "protected address") for network in protected],
        )
    return script + f'\n:put "{MARK}: setup done"\n'


def removal_script() -> str:
    """Take away everything the setup added. It also ends the blocks in place."""
    return f"""# {MARK}: remove the setup from a MikroTik router.
/system scheduler remove [find name="{SCRIPT_NAME}"]
/system script remove [find name="{SCRIPT_NAME}"]
/ip firewall raw remove [find comment="{MARK}"]
/ip firewall address-list remove [find list="{BLOCK_LIST}"]
/ip firewall address-list remove [find list="{PROTECTED_LIST}"]
/certificate remove [find name="{CERTIFICATE}"]
/user ssh-keys remove [find user="{SOC_USER}"]
/user remove [find name="{SOC_USER}"]
/user group remove [find name="{SOC_USER}"]
:put "{MARK}: removed"
"""
