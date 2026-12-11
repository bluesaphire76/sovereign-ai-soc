"""Local copies of the public vulnerability feeds.

- NVD CVE JSON 2.0 feeds: CVSS score/vector and the vulnerable product
  criteria (CPE) of every CVE. One full load by year, then the "modified" feed.
- CISA KEV: vulnerabilities known to be exploited.
- FIRST EPSS: probability of exploitation in the next 30 days.

Everything is downloaded and matched locally: no product, version or address
of the monitored network leaves the SOC.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from typing import Any, Iterator

import requests
from sqlalchemy import delete, func, insert, select

from exposure_models import (
    ExposureCve,
    ExposureCveCpe,
    ExposureEpss,
    ExposureFeedState,
    ExposureKev,
)
from exposure_versions import parse_cpe

log = logging.getLogger("exposure.feeds")

NVD_FEED_BASE = os.getenv("EXPOSURE_NVD_FEED_BASE", "https://nvd.nist.gov/feeds/json/cve/2.0")
KEV_URL = os.getenv(
    "EXPOSURE_KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
EPSS_URL = os.getenv("EXPOSURE_EPSS_URL", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")
NVD_FIRST_YEAR = 2002
HTTP_TIMEOUT = int(os.getenv("EXPOSURE_FEED_TIMEOUT_SECONDS", "300"))
USER_AGENT = "sovereign-ai-soc-exposure/1.0"
CHUNK = 5000
_DESCRIPTION_LIMIT = 600


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


# --- feed state --------------------------------------------------------------

def _state(conn, feed: str) -> dict | None:
    row = conn.execute(select(ExposureFeedState).where(ExposureFeedState.feed == feed)).mappings().first()
    return dict(row) if row else None


def mark_feed(engine, feed: str, **values: Any) -> None:
    with engine.begin() as conn:
        if _state(conn, feed) is None:
            conn.execute(insert(ExposureFeedState).values(feed=feed, records=0, details="{}"))
        conn.execute(
            ExposureFeedState.__table__.update().where(ExposureFeedState.feed == feed).values(**values)
        )


def feed_states(engine) -> list[dict]:
    with engine.connect() as conn:
        rows = conn.execute(select(ExposureFeedState).order_by(ExposureFeedState.feed)).mappings().all()
    return [dict(row) for row in rows]


# --- download helpers --------------------------------------------------------

def _download(url: str) -> str:
    """Stream a URL to a temporary file and return its path."""

    handle = tempfile.NamedTemporaryFile(prefix="exposure-feed-", delete=False)
    try:
        with requests.get(url, stream=True, timeout=HTTP_TIMEOUT, headers={"User-Agent": USER_AGENT}) as response:
            response.raise_for_status()
            for block in response.iter_content(chunk_size=1 << 20):
                handle.write(block)
    finally:
        handle.close()
    return handle.name


def _bulk_insert(conn, table, rows: list[dict]) -> None:
    for start in range(0, len(rows), CHUNK):
        conn.execute(insert(table), rows[start:start + CHUNK])


# --- CISA KEV ----------------------------------------------------------------

def parse_kev(document: dict) -> list[dict]:
    rows = []
    for item in document.get("vulnerabilities") or []:
        cve = (item.get("cveID") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        rows.append({
            "cve_id": cve,
            "vendor": item.get("vendorProject"),
            "product": item.get("product"),
            "name": item.get("vulnerabilityName"),
            "date_added": item.get("dateAdded"),
            "due_date": item.get("dueDate"),
            "ransomware": item.get("knownRansomwareCampaignUse"),
            "short_description": (item.get("shortDescription") or "")[:_DESCRIPTION_LIMIT],
        })
    return rows


def sync_kev(engine) -> int:
    mark_feed(engine, "kev", last_attempt_at=utc_now())
    path = _download(KEV_URL)
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    finally:
        os.unlink(path)
    rows = parse_kev(document)
    unique = {row["cve_id"]: row for row in rows}
    with engine.begin() as conn:
        conn.execute(delete(ExposureKev))
        _bulk_insert(conn, ExposureKev.__table__, list(unique.values()))
    mark_feed(
        engine, "kev", last_success_at=utc_now(), records=len(unique),
        version=str(document.get("catalogVersion") or ""), error=None, sync_requested_at=None,
    )
    return len(unique)


# --- FIRST EPSS --------------------------------------------------------------

def parse_epss(text_stream) -> tuple[list[dict], str]:
    score_date = ""
    rows: list[dict] = []
    header_seen = False
    for line in text_stream:
        if line.startswith("#"):
            for part in line[1:].strip().split(","):
                if part.startswith("score_date:"):
                    score_date = part.split(":", 1)[1]
            continue
        if not header_seen:
            header_seen = True
            continue
        fields = next(csv.reader([line]))
        if len(fields) < 3 or not fields[0].startswith("CVE-"):
            continue
        try:
            rows.append({"cve_id": fields[0], "epss": float(fields[1]), "percentile": float(fields[2])})
        except ValueError:
            continue
    return rows, score_date


def sync_epss(engine) -> int:
    mark_feed(engine, "epss", last_attempt_at=utc_now())
    path = _download(EPSS_URL)
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            rows, score_date = parse_epss(handle)
    finally:
        os.unlink(path)
    with engine.begin() as conn:
        conn.execute(delete(ExposureEpss))
        _bulk_insert(conn, ExposureEpss.__table__, rows)
    mark_feed(
        engine, "epss", last_success_at=utc_now(), records=len(rows),
        version=score_date[:10], error=None, sync_requested_at=None,
    )
    return len(rows)


# --- NVD ---------------------------------------------------------------------

def iter_nvd_items(text_stream, read_size: int = 1 << 20) -> Iterator[dict]:
    """Yield the items of the "vulnerabilities" array one at a time.

    The yearly feeds are several hundred MB of JSON: decoding them whole would
    need gigabytes of memory, so the array is decoded item by item.
    """

    decoder = json.JSONDecoder()
    buffer = ""
    position = 0
    eof = False

    def fill() -> bool:
        # Drop what was already decoded, then append the next chunk.
        nonlocal buffer, position, eof
        chunk = text_stream.read(read_size)
        if not chunk:
            eof = True
            return False
        buffer = buffer[position:] + chunk
        position = 0
        return True

    marker = '"vulnerabilities"'
    while marker not in buffer:
        if not fill():
            return
    position = buffer.index(marker) + len(marker)
    while True:
        bracket = buffer.find("[", position)
        if bracket >= 0:
            position = bracket + 1
            break
        position = max(0, len(buffer) - 1)
        if not fill():
            return

    while True:
        while True:
            while position < len(buffer) and buffer[position] in " \t\r\n,":
                position += 1
            if position < len(buffer) or not fill():
                break
        if position >= len(buffer) or buffer[position] == "]":
            return
        try:
            item, end = decoder.raw_decode(buffer, position)
        except json.JSONDecodeError:
            if eof or not fill():
                raise
            continue
        yield item
        position = end


_METRIC_ORDER = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def best_cvss(metrics: dict | None) -> dict:
    """Primary NVD score of the newest CVSS version available."""

    for key in _METRIC_ORDER:
        entries = (metrics or {}).get(key) or []
        if not entries:
            continue
        chosen = next((m for m in entries if m.get("type") == "Primary"), entries[0])
        data = chosen.get("cvssData") or {}
        severity = data.get("baseSeverity") or chosen.get("baseSeverity")
        return {
            "cvss_score": data.get("baseScore"),
            "cvss_version": data.get("version"),
            "cvss_vector": data.get("vectorString"),
            "cvss_severity": (severity or "").upper() or None,
        }
    return {"cvss_score": None, "cvss_version": None, "cvss_vector": None, "cvss_severity": None}


def parse_nvd_item(item: dict) -> tuple[dict, list[dict]] | None:
    cve = item.get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id or (cve.get("vulnStatus") or "").lower() == "rejected":
        return None
    description = next(
        (d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), ""
    )
    record = {
        "cve_id": cve_id,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": (description or "")[:_DESCRIPTION_LIMIT],
        **best_cvss(cve.get("metrics")),
    }
    criteria: list[dict] = []
    seen = set()
    for configuration in cve.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch") or []:
                if not match.get("vulnerable"):
                    continue
                cpe = parse_cpe(match.get("criteria") or "")
                if cpe is None or cpe.part == "h":
                    continue
                row = {
                    "cve_id": cve_id,
                    "part": cpe.part,
                    "vendor": cpe.vendor,
                    "product": cpe.product,
                    "version": cpe.version,
                    "version_update": cpe.update,
                    "start_including": match.get("versionStartIncluding"),
                    "start_excluding": match.get("versionStartExcluding"),
                    "end_including": match.get("versionEndIncluding"),
                    "end_excluding": match.get("versionEndExcluding"),
                }
                key = tuple(row.values())
                if key not in seen:
                    seen.add(key)
                    criteria.append(row)
    return record, criteria


def load_nvd_stream(engine, text_stream, *, replace_existing: bool) -> int:
    """Store the CVEs of one feed file. Returns the number of CVE records."""

    records: list[dict] = []
    criteria: list[dict] = []
    total = 0

    def flush() -> None:
        nonlocal records, criteria
        if not records:
            return
        with engine.begin() as conn:
            if replace_existing:
                ids = [row["cve_id"] for row in records]
                for start in range(0, len(ids), 1000):
                    chunk = ids[start:start + 1000]
                    conn.execute(delete(ExposureCveCpe).where(ExposureCveCpe.cve_id.in_(chunk)))
                    conn.execute(delete(ExposureCve).where(ExposureCve.cve_id.in_(chunk)))
            _bulk_insert(conn, ExposureCve.__table__, records)
            _bulk_insert(conn, ExposureCveCpe.__table__, criteria)
        records, criteria = [], []

    for item in iter_nvd_items(text_stream):
        parsed = parse_nvd_item(item)
        if parsed is None:
            continue
        record, rows = parsed
        records.append(record)
        criteria.extend(rows)
        total += 1
        if len(records) >= 2000:
            flush()
    flush()
    return total


def _load_nvd_file(engine, name: str, *, replace_existing: bool) -> int:
    path = _download(f"{NVD_FEED_BASE}/{name}")
    try:
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            return load_nvd_stream(engine, handle, replace_existing=replace_existing)
    finally:
        os.unlink(path)


def sync_nvd(engine, *, full: bool | None = None) -> int:
    """Full load when the local copy is empty, otherwise the modified feed."""

    mark_feed(engine, "nvd", last_attempt_at=utc_now())
    with engine.connect() as conn:
        state = _state(conn, "nvd") or {}
    # Until one full load has completed (an interrupted load leaves rows
    # behind), the next sync is a full load again.
    full = (state.get("last_success_at") is None) if full is None else full
    total = 0
    if full:
        with engine.begin() as conn:
            conn.execute(delete(ExposureCveCpe))
            conn.execute(delete(ExposureCve))
        for year in range(NVD_FIRST_YEAR, utc_now().year + 1):
            count = _load_nvd_file(engine, f"nvdcve-2.0-{year}.json.gz", replace_existing=False)
            total += count
            log.info("nvd year %s: %s CVEs", year, count)
            mark_feed(engine, "nvd", details=json.dumps({"loading_year": year, "loaded": total}))
    else:
        total = _load_nvd_file(engine, "nvdcve-2.0-modified.json.gz", replace_existing=True)
    with engine.connect() as conn:
        stored = conn.execute(select(func.count()).select_from(ExposureCve)).scalar() or 0
    mark_feed(
        engine, "nvd", last_success_at=utc_now(), records=int(stored), error=None,
        version="full" if full else "modified", sync_requested_at=None,
        details=json.dumps({"processed": total, "mode": "full" if full else "modified"}),
    )
    return total


def lookup_cve_context(conn, cve_ids: list[str]) -> dict[str, dict]:
    """CVSS (NVD), KEV and EPSS context for a list of CVE ids."""

    context: dict[str, dict] = {cve: {} for cve in cve_ids}
    for start in range(0, len(cve_ids), 1000):
        chunk = cve_ids[start:start + 1000]
        for row in conn.execute(select(ExposureCve).where(ExposureCve.cve_id.in_(chunk))).mappings():
            context[row["cve_id"]].update({
                "cvss_score": row["cvss_score"], "cvss_version": row["cvss_version"],
                "cvss_vector": row["cvss_vector"], "cvss_severity": row["cvss_severity"],
                "description": row["description"],
            })
        for row in conn.execute(select(ExposureKev).where(ExposureKev.cve_id.in_(chunk))).mappings():
            context[row["cve_id"]].update({
                "kev": True, "kev_date_added": row["date_added"], "kev_due_date": row["due_date"],
                "kev_ransomware": row["ransomware"], "kev_name": row["name"],
            })
        for row in conn.execute(select(ExposureEpss).where(ExposureEpss.cve_id.in_(chunk))).mappings():
            context[row["cve_id"]].update({"epss": row["epss"], "epss_percentile": row["percentile"]})
    return context


def stream_from_text(text: str) -> io.StringIO:
    return io.StringIO(text)
