"""Read the Wazuh vulnerability detector state from the Wazuh indexer.

- Agents and their latest IP address come from the alerts index.
- Vulnerable packages come from the wazuh-states-vulnerabilities index, written
  by the manager when <vulnerability-detection> is enabled.
The SOC reads with its existing read-only indexer account.
"""

from __future__ import annotations

import os
from typing import Any

import requests
import urllib3

# The indexer uses the deployment's self-signed certificate, as in platform_health.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

STATES_INDEX = os.getenv("EXPOSURE_WAZUH_VULN_INDEX", "wazuh-states-vulnerabilities-*")
ALERTS_INDEX = os.getenv("EXPOSURE_WAZUH_ALERTS_INDEX", "wazuh-alerts-*")
PAGE_SIZE = 1000
MAX_DOCUMENTS = int(os.getenv("EXPOSURE_WAZUH_MAX_FINDINGS", "50000"))


def _settings() -> tuple[str, tuple[str, str], bool]:
    url = (os.getenv("WAZUH_INDEXER_URL") or "").rstrip("/")
    auth = (os.getenv("WAZUH_USER") or "", os.getenv("WAZUH_PASSWORD") or "")
    verify = os.getenv("WAZUH_INDEXER_VERIFY_TLS", "false").lower() in {"1", "true", "yes"}
    return url, auth, verify


def _search(index: str, body: dict, params: dict | None = None) -> dict:
    url, auth, verify = _settings()
    if not url:
        raise RuntimeError("WAZUH_INDEXER_URL is not configured")
    response = requests.post(
        f"{url}/{index}/_search", json=body, params=params or {}, auth=auth, verify=verify, timeout=60,
    )
    if response.status_code == 404:
        return {"hits": {"hits": []}, "aggregations": {}}
    response.raise_for_status()
    return response.json()


def fetch_agents(days: int = 30) -> list[dict]:
    body = {
        "size": 0,
        "query": {"range": {"timestamp": {"gte": f"now-{days}d"}}},
        "aggs": {
            "agents": {
                "terms": {"field": "agent.id", "size": 1000},
                "aggs": {"latest": {"top_hits": {
                    "size": 1,
                    "sort": [{"timestamp": {"order": "desc"}}],
                    "_source": ["agent.id", "agent.name", "agent.ip"],
                }}},
            }
        },
    }
    result = _search(ALERTS_INDEX, body)
    agents = []
    for bucket in (result.get("aggregations") or {}).get("agents", {}).get("buckets", []):
        hits = bucket.get("latest", {}).get("hits", {}).get("hits", [])
        if not hits:
            continue
        agent = (hits[0].get("_source") or {}).get("agent") or {}
        agents.append({"id": str(agent.get("id") or bucket.get("key")), "name": agent.get("name"), "ip": agent.get("ip")})
    return agents


def fetch_vulnerabilities() -> list[dict[str, Any]]:
    """All current vulnerability documents, paged with search_after."""

    documents: list[dict] = []
    search_after = None
    while len(documents) < MAX_DOCUMENTS:
        body: dict[str, Any] = {
            "size": PAGE_SIZE,
            "sort": [{"_id": "asc"}],
            "_source": [
                "agent.id", "agent.name", "host.os.full", "package.name", "package.version",
                "vulnerability.id", "vulnerability.severity", "vulnerability.score",
                "vulnerability.description", "vulnerability.reference", "vulnerability.detected_at",
                "vulnerability.published_at", "vulnerability.scanner.condition",
            ],
        }
        if search_after:
            body["search_after"] = search_after
        hits = _search(STATES_INDEX, body).get("hits", {}).get("hits", [])
        if not hits:
            break
        documents.extend(hit.get("_source") or {} for hit in hits)
        search_after = hits[-1].get("sort")
        if len(hits) < PAGE_SIZE:
            break
    return documents


def agent_os(documents: list[dict]) -> dict[str, str]:
    names = {}
    for doc in documents:
        agent_id = str((doc.get("agent") or {}).get("id") or "")
        os_name = ((doc.get("host") or {}).get("os") or {}).get("full")
        if agent_id and os_name:
            names[agent_id] = os_name
    return names
