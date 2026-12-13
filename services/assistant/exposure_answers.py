"""Vulnerability exposure answers for the global SOC assistant.

Computed from the exposure management tables: the inventory of hosts with
their risk score, and the open vulnerability findings from the Wazuh
vulnerability detector and from service versions matched against NVD.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import select

from exposure_engine import OPEN, build_summary
from exposure_models import ExposureAsset, ExposureFinding, ExposureService
from schemas.assistant import AssistantSource
from services.assistant.analytics.literal_resolution import normalized_literal_tokens
from services.assistant.domain_result import DomainResult
from services.assistant.domain_router import DomainAnalysis
from services.assistant.network import counted, format_count, format_time


RANKING_LIMIT = 5
ASSET_FINDINGS_LIMIT = 8
ASSET_SERVICES_LIMIT = 12
STALE_SCAN = timedelta(days=7)

EXPOSURE_SOURCE = AssistantSource(
    source_id="S1",
    source_type="exposure_management",
    authority="authoritative",
    provenance_class="operational_source",
    label="Exposure management",
    url="/exposure",
)

_BAND_LABELS = {
    "en": {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"},
    "it": {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "bassa"},
}
_CONFIDENCE_LABELS = {
    "en": {
        "confirmed": "confirmed by the Wazuh agent",
        "version_match": "service version match",
        "version_match_distro": "version match of a distribution package",
        "observed": "exposure or configuration check seen on the network",
    },
    "it": {
        "confirmed": "confermata dall'agente Wazuh",
        "version_match": "corrispondenza della versione del servizio",
        "version_match_distro": "corrispondenza di versione di un pacchetto di distribuzione",
        "observed": "controllo di esposizione o configurazione osservato in rete",
    },
}


def asset_name(asset: ExposureAsset) -> str:
    return asset.label or asset.hostname or asset.wazuh_agent_name or asset.ip


def _host(asset: ExposureAsset) -> str:
    name = asset_name(asset)
    return name if name == asset.ip else f"{name} ({asset.ip})"


def _public_host(item: dict[str, Any]) -> str:
    """Name and address of a serialised asset, the address once if it has no name."""
    name = item.get("name") or item["ip"]
    return name if name == item["ip"] else f"{name} ({item['ip']})"


def _band(value: str | None, language: str) -> str:
    return _BAND_LABELS[language].get(str(value or "").upper(), str(value or "-").lower())


def _decimal(value: float | None, language: str, digits: int = 1) -> str:
    if value is None:
        return "-"
    text = f"{value:.{digits}f}"
    return text.replace(".", ",") if language == "it" else text


def _percent(value: float | None, language: str) -> str:
    if value is None:
        return "-"
    return f"{_decimal(value * 100, language, 2)}%"


def _short(text: str | None, limit: int = 160) -> str:
    value = " ".join(str(text or "").split())
    return value if len(value) <= limit else value[: limit - 1].rstrip() + "…"


def _yes(value: bool, language: str) -> str:
    if language == "it":
        return "sì" if value else "no"
    return "yes" if value else "no"


def _open_findings(db: Any, asset_ids: Iterable[int] | None = None) -> list[ExposureFinding]:
    statement = select(ExposureFinding).where(ExposureFinding.status == OPEN)
    if asset_ids is not None:
        statement = statement.where(ExposureFinding.asset_id.in_(list(asset_ids)))
    return list(db.execute(statement).scalars())


def _finding_fact(finding: ExposureFinding, asset: ExposureAsset | None, language: str) -> dict[str, Any]:
    fact = {
        "cve": finding.cve_id,
        "risk_score": finding.risk_score,
        "risk_band": _band(finding.risk_band, language),
        "cvss": _decimal(finding.cvss_score, language),
        "epss": _percent(finding.epss_score, language),
        "in_cisa_kev": _yes(bool(finding.kev), language),
        "detection": _CONFIDENCE_LABELS[language].get(finding.confidence, finding.confidence),
        "package_or_product": " ".join(
            part for part in (finding.package_name, finding.package_version) if part
        ) or None,
        "description": _short(finding.title),
    }
    if asset is not None:
        fact["host"] = _host(asset)
    return fact


# ---------------------------------------------------------------- analyses


def _exposed_assets(db: Any, language: str) -> DomainResult:
    assets = list(
        db.execute(
            select(ExposureAsset)
            .where(ExposureAsset.excluded.is_(False), ExposureAsset.open_findings > 0)
            .order_by(
                ExposureAsset.risk_score.desc(),
                ExposureAsset.open_findings.desc(),
                ExposureAsset.ip,
            )
            .limit(RANKING_LIMIT)
        ).scalars()
    )
    if not assets:
        text = (
            "Nessun host dell'inventario ha vulnerabilità aperte."
            if language == "it"
            else "No host in the inventory has open vulnerabilities."
        )
        return _result(DomainAnalysis.EXPOSED_ASSETS, text, None, [], {}, 0, narrate=False)

    findings = _open_findings(db, (asset.id for asset in assets))
    bands: dict[int, Counter] = defaultdict(Counter)
    worst: dict[int, ExposureFinding] = {}
    for finding in findings:
        bands[finding.asset_id][finding.risk_band] += 1
        current = worst.get(finding.asset_id)
        if current is None or (finding.risk_score, finding.cvss_score or 0) > (
            current.risk_score,
            current.cvss_score or 0,
        ):
            worst[finding.asset_id] = finding

    rows = []
    lines = []
    for rank, asset in enumerate(assets, start=1):
        top = worst.get(asset.id)
        rows.append(
            {
                "rank": rank,
                "host": _host(asset),
                "business_criticality": _band(asset.criticality, language),
                "risk_score": asset.risk_score,
                "risk_band": _band(asset.risk_band, language),
                "open_vulnerabilities": asset.open_findings,
                "critical": bands[asset.id].get("CRITICAL", 0),
                "high": bands[asset.id].get("HIGH", 0),
                "in_cisa_kev": asset.kev_findings,
                "operating_system": asset.os_name,
                "highest_risk_vulnerability": _finding_fact(top, None, language) if top else None,
            }
        )
        if language == "it":
            lines.append(
                f"{_host(asset)}: rischio {asset.risk_score} ({_band(asset.risk_band, language)}), "
                f"{counted(asset.open_findings, 'open_vulnerability', language)}, "
                f"{asset.kev_findings} in KEV"
            )
        else:
            lines.append(
                f"{_host(asset)}: risk {asset.risk_score} ({_band(asset.risk_band, language)}), "
                f"{counted(asset.open_findings, 'open_vulnerability', language)}, "
                f"{asset.kev_findings} in KEV"
            )

    first = assets[0]
    top = worst.get(first.id)
    if language == "it":
        answer = (
            f"L'host più esposto è {_host(first)}, con rischio {first.risk_score} "
            f"({_band(first.risk_band, language)}): "
            f"{counted(first.open_findings, 'open_vulnerability', language)}, "
            f"{bands[first.id].get('CRITICAL', 0)} critiche e {first.kev_findings} nel catalogo KEV."
        )
        if top:
            answer += (
                f" La più grave è {top.cve_id} (CVSS {_decimal(top.cvss_score, language)}, "
                f"rischio {top.risk_score})."
            )
    else:
        answer = (
            f"The most exposed host is {_host(first)}, with risk {first.risk_score} "
            f"({_band(first.risk_band, language)}): "
            f"{counted(first.open_findings, 'open_vulnerability', language)}, "
            f"{bands[first.id].get('CRITICAL', 0)} critical and {first.kev_findings} in the KEV catalog."
        )
        if top:
            answer += (
                f" The most serious is {top.cve_id} (CVSS {_decimal(top.cvss_score, language)}, "
                f"risk {top.risk_score})."
            )
    facts = {
        "analysis": "hosts ranked by exposure risk score (0-100), highest first",
        "risk_scale": "risk combines CISA KEV, EPSS, CVSS and the host criticality; bands: "
        "critical 80+, high 60-79, medium 40-59, low below 40",
        "results": rows,
    }
    return _result(
        DomainAnalysis.EXPOSED_ASSETS,
        answer,
        _ranked(lines),
        _limitations(db, language),
        facts,
        len(rows),
        entity="EXPOSURE_ASSET",
        url="/exposure/assets",
    )


def _top_vulnerabilities(db: Any, language: str) -> DomainResult:
    pairs = list(
        db.execute(
            select(ExposureFinding, ExposureAsset)
            .join(ExposureAsset, ExposureAsset.id == ExposureFinding.asset_id)
            .where(ExposureFinding.status == OPEN, ExposureAsset.excluded.is_(False))
            .order_by(
                ExposureFinding.risk_score.desc(),
                ExposureFinding.epss_score.desc().nullslast(),
                ExposureFinding.cve_id,
            )
            .limit(RANKING_LIMIT)
        ).all()
    )
    if not pairs:
        text = (
            "Non ci sono vulnerabilità aperte."
            if language == "it"
            else "There are no open vulnerabilities."
        )
        return _result(DomainAnalysis.TOP_VULNERABILITIES, text, None, [], {}, 0, narrate=False)
    rows = [
        {"rank": rank, **_finding_fact(finding, asset, language)}
        for rank, (finding, asset) in enumerate(pairs, start=1)
    ]
    first, first_asset = pairs[0]
    kev_note = {
        ("it", True): " ed è nel catalogo KEV della CISA",
        ("it", False): "",
        ("en", True): " and is in the CISA KEV catalog",
        ("en", False): "",
    }[(language, bool(first.kev))]
    if language == "it":
        answer = (
            f"La vulnerabilità aperta più grave è {first.cve_id} su {_host(first_asset)}: "
            f"rischio {first.risk_score} ({_band(first.risk_band, language)}), "
            f"CVSS {_decimal(first.cvss_score, language)}{kev_note}."
        )
        lines = [
            f"{finding.cve_id} su {_host(asset)}: rischio {finding.risk_score}, "
            f"CVSS {_decimal(finding.cvss_score, language)}, KEV {_yes(bool(finding.kev), language)}"
            for finding, asset in pairs
        ]
    else:
        answer = (
            f"The most serious open vulnerability is {first.cve_id} on {_host(first_asset)}: "
            f"risk {first.risk_score} ({_band(first.risk_band, language)}), "
            f"CVSS {_decimal(first.cvss_score, language)}{kev_note}."
        )
        lines = [
            f"{finding.cve_id} on {_host(asset)}: risk {finding.risk_score}, "
            f"CVSS {_decimal(finding.cvss_score, language)}, KEV {_yes(bool(finding.kev), language)}"
            for finding, asset in pairs
        ]
    facts = {
        "analysis": "open vulnerabilities ranked by risk score (0-100), highest first",
        "results": rows,
    }
    return _result(
        DomainAnalysis.TOP_VULNERABILITIES,
        answer,
        _ranked(lines),
        _limitations(db, language),
        facts,
        len(rows),
        entity="EXPOSURE_FINDING",
        url="/exposure/findings",
    )


def _summary(db: Any, language: str) -> DomainResult:
    summary = build_summary(db)
    findings = summary["findings"]
    assets = summary["assets"]
    by_band = findings["by_band"]
    top_assets = summary["top_assets"][:3]
    last_scan = summary["last_scan"]
    if language == "it":
        answer = (
            f"Ci sono {counted(findings['open'], 'open_vulnerability', language)} su "
            f"{counted(assets['with_open_findings'], 'host', language)}: "
            f"{by_band.get('critical', 0)} critiche, {by_band.get('high', 0)} alte, "
            f"{by_band.get('medium', 0)} medie e {by_band.get('low', 0)} basse; "
            f"{findings['kev']} sono nel catalogo KEV della CISA. "
            f"L'inventario conta {counted(assets['total'], 'host', language)}."
        )
    else:
        answer = (
            f"There are {counted(findings['open'], 'open_vulnerability', language)} on "
            f"{counted(assets['with_open_findings'], 'host', language)}: "
            f"{by_band.get('critical', 0)} critical, {by_band.get('high', 0)} high, "
            f"{by_band.get('medium', 0)} medium and {by_band.get('low', 0)} low; "
            f"{findings['kev']} are in the CISA KEV catalog. "
            f"The inventory has {counted(assets['total'], 'host', language)}."
        )
    lines = [
        f"{_public_host(item)}: "
        + (f"rischio {item['risk_score']}" if language == "it" else f"risk {item['risk_score']}")
        + f" ({_band(item['risk_band'], language)})"
        for item in top_assets
    ]
    facts = {
        "analysis": "summary of the vulnerability exposure of the monitored networks",
        "highest_host_risk_score": summary["exposure_score"],
        "highest_host_risk_band": _band(summary["exposure_band"], language),
        "hosts": {
            "total": assets["total"],
            "scanned": assets["scanned"],
            "with_wazuh_agent": assets["with_agent"],
            "with_open_vulnerabilities": assets["with_open_findings"],
            "new_in_the_last_7_days": assets["new_last_7_days"],
        },
        "open_vulnerabilities": {
            "total": findings["open"],
            "critical": by_band.get("critical", 0),
            "high": by_band.get("high", 0),
            "medium": by_band.get("medium", 0),
            "low": by_band.get("low", 0),
            "in_cisa_kev": findings["kev"],
            "epss_at_least_10_percent": findings["epss_high"],
            "by_source": findings["by_source"],
        },
        "most_exposed_hosts": [
            {
                "host": _public_host(item),
                "risk_score": item["risk_score"],
                "risk_band": _band(item["risk_band"], language),
                "open_vulnerabilities": item["open_findings"],
            }
            for item in top_assets
        ],
        "last_scan": (
            {
                "status": last_scan["status"],
                "profile": last_scan["profile"],
                "finished": format_time(last_scan["finished_at"], language),
                "hosts_up": last_scan["hosts_up"],
                "services_found": last_scan["services_found"],
            }
            if last_scan
            else None
        ),
    }
    return _result(
        DomainAnalysis.EXPOSURE_SUMMARY,
        answer,
        _ranked(lines) if lines else None,
        _limitations(db, language),
        facts,
        1,
        entity="EXPOSURE_SUMMARY",
        operation="SUMMARY",
    )


def resolve_asset(db: Any, question: str, ip: str | None) -> ExposureAsset | None:
    """The host the question names, by address or by name in the inventory."""
    if ip:
        return db.execute(select(ExposureAsset).where(ExposureAsset.ip == ip)).scalar_one_or_none()
    query = normalized_literal_tokens(question)
    best: tuple[int, ExposureAsset] | None = None
    for asset in db.execute(select(ExposureAsset)).scalars():
        for name in (asset.hostname, asset.label, asset.wazuh_agent_name):
            parts = normalized_literal_tokens(name or "")
            if not parts or len(parts) > len(query):
                continue
            if any(
                query[offset : offset + len(parts)] == parts
                for offset in range(len(query) - len(parts) + 1)
            ):
                length = sum(len(part) for part in parts)
                if best is None or length > best[0]:
                    best = (length, asset)
    return best[1] if best else None


def _asset_exposure(db: Any, question: str, ip: str | None, language: str) -> DomainResult:
    asset = resolve_asset(db, question, ip)
    if asset is None:
        subject = ip or ("l'host indicato" if language == "it" else "the host you named")
        text = (
            f"Non trovo {subject} nell'inventario di Exposure. Scrivi l'indirizzo IP o il nome "
            "come appare in Exposure › Assets."
            if language == "it"
            else f"I cannot find {subject} in the exposure inventory. Write the IP address or "
            "the name as shown in Exposure › Assets."
        )
        return _result(DomainAnalysis.ASSET_EXPOSURE, text, None, [], {}, 0, narrate=False)

    findings = sorted(
        _open_findings(db, [asset.id]),
        key=lambda item: (item.risk_score, item.cvss_score or 0),
        reverse=True,
    )
    services = list(
        db.execute(
            select(ExposureService)
            .where(ExposureService.asset_id == asset.id, ExposureService.is_open.is_(True))
            .order_by(ExposureService.port)
        ).scalars()
    )
    service_facts = [
        {
            "port": f"{service.port}/{service.protocol}",
            "service": service.service_name,
            "product": " ".join(part for part in (service.product, service.version) if part) or None,
        }
        for service in services[:ASSET_SERVICES_LIMIT]
    ]
    if language == "it":
        answer = (
            f"{_host(asset)} ha rischio {asset.risk_score} ({_band(asset.risk_band, language)}), "
            f"{counted(asset.open_findings, 'open_vulnerability', language)}, di cui "
            f"{asset.kev_findings} nel catalogo KEV, e {counted(len(services), 'exposed_service', language)} "
            "secondo la scansione."
        )
    else:
        answer = (
            f"{_host(asset)} has risk {asset.risk_score} ({_band(asset.risk_band, language)}), "
            f"{counted(asset.open_findings, 'open_vulnerability', language)}, "
            f"{asset.kev_findings} of them in the KEV catalog, and "
            f"{counted(len(services), 'exposed_service', language)} according to the scan."
        )
    lines = [
        f"{finding.cve_id}: "
        + (f"rischio {finding.risk_score}" if language == "it" else f"risk {finding.risk_score}")
        + f", CVSS {_decimal(finding.cvss_score, language)}"
        for finding in findings[:ASSET_FINDINGS_LIMIT]
    ] + [
        ("Servizio " if language == "it" else "Service ")
        + f"{item['port']} {item['service'] or ''} {item['product'] or ''}".rstrip()
        for item in service_facts
    ]
    facts = {
        "analysis": "vulnerability exposure of one host",
        "host": {
            "name": asset_name(asset),
            "address": asset.ip,
            "operating_system": asset.os_name,
            "business_criticality": _band(asset.criticality, language),
            "risk_score": asset.risk_score,
            "risk_band": _band(asset.risk_band, language),
            "open_vulnerabilities": asset.open_findings,
            "in_cisa_kev": asset.kev_findings,
            "wazuh_agent": asset.wazuh_agent_name,
            "last_scanned": format_time(asset.last_scanned_at, language),
        },
        "open_vulnerabilities": [
            _finding_fact(finding, None, language) for finding in findings[:ASSET_FINDINGS_LIMIT]
        ],
        "open_services": service_facts,
    }
    return _result(
        DomainAnalysis.ASSET_EXPOSURE,
        answer,
        "\n".join(f"- {line}" for line in lines) or None,
        _limitations(db, language),
        facts,
        1,
        entity="EXPOSURE_ASSET",
        operation="LOOKUP",
        url="/exposure/assets",
    )


# ---------------------------------------------------------------- helpers


def _ranked(lines: list[str]) -> str:
    return "\n".join(f"{index}. {line}" for index, line in enumerate(lines, start=1))


def _limitations(db: Any, language: str) -> list[str]:
    if language == "it":
        items = [
            "Le vulnerabilità trovate dalla scansione per corrispondenza di versione sono "
            "potenziali; quelle dell'agente Wazuh sono confermate.",
            "Gli host esclusi dall'inventario non sono considerati.",
        ]
    else:
        items = [
            "Vulnerabilities found by the scan through a version match are potential; those "
            "reported by the Wazuh agent are confirmed.",
            "Hosts excluded from the inventory are not considered.",
        ]
    last = db.execute(
        select(ExposureAsset.last_scanned_at)
        .where(ExposureAsset.last_scanned_at.is_not(None))
        .order_by(ExposureAsset.last_scanned_at.desc())
        .limit(1)
    ).scalar_one_or_none()
    if last is not None:
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - last > STALE_SCAN:
            items.append(
                f"L'ultima scansione attiva è del {format_time(last, language)}: i servizi "
                "potrebbero essere cambiati."
                if language == "it"
                else f"The latest active scan is from {format_time(last, language)}: the "
                "services may have changed."
            )
    return items


def _result(
    analysis: DomainAnalysis,
    answer: str,
    findings: str | None,
    limitations: list[str],
    facts: dict[str, Any],
    result_count: int,
    *,
    entity: str = "EXPOSURE_ASSET",
    operation: str = "TOP_K",
    url: str = "/exposure",
    narrate: bool = True,
) -> DomainResult:
    source = EXPOSURE_SOURCE.model_copy(update={"url": url})
    if facts:
        facts = {"data_source": "exposure management of the SOC platform", **facts, "notes": limitations}
    return DomainResult(
        analysis=analysis,
        answer=answer,
        findings=findings,
        limitations=limitations,
        facts=facts,
        sources=[source],
        result_count=result_count,
        entity=entity,
        operation=operation,
        narrate=narrate,
    )


def exposure_result(
    *,
    question: str,
    analysis: DomainAnalysis,
    ip: str | None,
    language: str,
    db: Any,
) -> DomainResult:
    if analysis is DomainAnalysis.EXPOSED_ASSETS:
        return _exposed_assets(db, language)
    if analysis is DomainAnalysis.TOP_VULNERABILITIES:
        return _top_vulnerabilities(db, language)
    if analysis is DomainAnalysis.EXPOSURE_SUMMARY:
        return _summary(db, language)
    if analysis is DomainAnalysis.ASSET_EXPOSURE:
        return _asset_exposure(db, question, ip, language)
    raise ValueError(f"not an exposure analysis: {analysis}")


__all__ = ["exposure_result", "resolve_asset"]
