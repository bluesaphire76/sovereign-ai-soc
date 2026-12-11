"""Version comparison and CPE parsing for network-service vulnerability matching.

Matching a banner version against NVD ranges is approximate: distributions
often backport fixes without changing the upstream version. Findings produced
this way are therefore marked as "version_match" (unconfirmed).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_TOKEN = re.compile(r"\d+|[a-z]+")


def version_key(value: str) -> tuple:
    """Comparable key: numbers compare numerically, letters alphabetically.

    "9.6p1" -> (9, 6, "p", 1). A letter segment sorts before a number, so
    "2.4.0-rc1" < "2.4.0" is approximated by treating rc/alpha/beta as earlier.
    """

    text = (value or "").strip().lower()
    key: list[tuple[int, object]] = []
    for token in _TOKEN.findall(text):
        if token.isdigit():
            key.append((1, int(token)))
        elif token in {"alpha", "a", "beta", "b", "rc", "pre", "dev"}:
            key.append((0, token))
        else:
            key.append((2, token))
    return tuple(key)


def compare_versions(left: str, right: str) -> int:
    a, b = version_key(left), version_key(right)
    # Missing trailing parts count as zero ("2.4" == "2.4.0").
    length = max(len(a), len(b))
    pad = (1, 0)
    a = a + (pad,) * (length - len(a))
    b = b + (pad,) * (length - len(b))
    return (a > b) - (a < b)


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str
    update: str


def _unescape(value: str) -> str:
    return value.replace("\\", "")


def parse_cpe(value: str) -> Cpe | None:
    """Parse CPE 2.3 (cpe:2.3:a:v:p:ver:upd:...) or 2.2 URI (cpe:/a:v:p:ver)."""

    if not value:
        return None
    text = value.strip()
    if text.startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", text)
        if len(parts) < 6:
            return None
        fields = parts[2:]
        part, vendor, product, version = fields[0], fields[1], fields[2], fields[3]
        update = fields[4] if len(fields) > 4 else "*"
    elif text.startswith("cpe:/"):
        fields = text[5:].split(":")
        if len(fields) < 3:
            return None
        part, vendor, product = fields[0], fields[1], fields[2]
        version = fields[3] if len(fields) > 3 else ""
        update = fields[4] if len(fields) > 4 else ""
    else:
        return None
    return Cpe(
        part=_unescape(part).lower(),
        vendor=_unescape(vendor).lower(),
        product=_unescape(product).lower(),
        version=_unescape(version),
        update=_unescape(update),
    )


_VAGUE = re.compile(r"(\bx\b|\.x\b|\bor (earlier|later)\b|\s-\s|\bto\b)", re.IGNORECASE)
_PRECISE = re.compile(r"^\d+(\.\d+)+[0-9a-z.~+_-]*$", re.IGNORECASE)
_DISTRO = re.compile(
    r"\b(debian|ubuntu|raspbian|deb\d+u\d+|\d+ubuntu\d+|el\d+|fc\d\d|alpine|freebsd|centos|rhel|suse)\b",
    re.IGNORECASE,
)


def usable_version(version: str | None) -> str | None:
    """The version token if it is precise enough to compare, else None.

    nmap sometimes reports a family ("4", "3.X - 4.X", "10.3.23 or earlier"):
    such values would match every historical CVE of the product.
    """

    text = (version or "").strip()
    if not text or _VAGUE.search(text):
        return None
    token = text.split()[0]
    return token if _PRECISE.match(token) else None


def distro_packaged(*texts: str | None) -> bool:
    """True when the service comes from a distribution package (backports)."""

    return any(_DISTRO.search(value or "") for value in texts)


_OPENSSH_STYLE = re.compile(r"^(\d+(?:\.\d+)*)(p\d+)$", re.IGNORECASE)


def split_version_update(version: str) -> tuple[str, str]:
    """'9.6p1' -> ('9.6', 'p1'): NVD stores the OpenSSH patch level as update."""

    match = _OPENSSH_STYLE.match(version or "")
    if match:
        return match.group(1), match.group(2).lower()
    return version or "", ""


def version_in_range(
    version: str,
    *,
    exact: str | None,
    exact_update: str | None = None,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool:
    """True when `version` satisfies one NVD cpeMatch criterion."""

    if not version:
        return False
    base, update = split_version_update(version)

    if exact and exact not in {"*", "-"}:
        if compare_versions(base, exact) != 0 and compare_versions(version, exact) != 0:
            return False
        if exact_update and exact_update not in {"*", "-"} and update:
            return update == exact_update.lower()
        return True

    bounded = False
    if start_including:
        bounded = True
        if compare_versions(version, start_including) < 0:
            return False
    if start_excluding:
        bounded = True
        if compare_versions(version, start_excluding) <= 0:
            return False
    if end_including:
        bounded = True
        if compare_versions(version, end_including) > 0:
            return False
    if end_excluding:
        bounded = True
        if compare_versions(version, end_excluding) >= 0:
            return False
    # A wildcard criterion with no range would match every version: too vague.
    return bounded
