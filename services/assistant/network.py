"""Network traffic answers for the global SOC assistant.

Computed from `network_analytics`, the queries behind the Network events page,
so the assistant and the page report the same numbers. Routing lives in
`services.assistant.domain_router`.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence
from zoneinfo import ZoneInfo

import network_analytics
from schemas.assistant import AssistantSource
from services.assistant.domain_result import DomainResult
from services.assistant.domain_router import DomainAnalysis, without_addresses


logger = logging.getLogger(__name__)

ZURICH = ZoneInfo("Europe/Zurich")
DEFAULT_WINDOW = timedelta(hours=24)
# Network events are kept for 30 days by the retention timer.
MAXIMUM_WINDOW = timedelta(days=30)
RANKING_LIMIT = 5


# ---------------------------------------------------------------- time window


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def resolve_window(
    question: str,
    *,
    now: datetime,
    parser: Any = None,
    temporal_resolver: Any = None,
) -> tuple[datetime, datetime, bool]:
    """Start, end and whether the question gave the period."""
    text = without_addresses(question)
    current = None
    try:
        from services.assistant.analytics.nlu_runtime import get_dependency_parser
        from services.assistant.analytics.temporal import ZurichTemporalResolver

        document = (parser or get_dependency_parser()).parse(text)
        selection = (temporal_resolver or ZurichTemporalResolver()).resolve(
            text,
            now=now,
            document=document,
        )
        current = selection.current
    except Exception as exc:  # a parsing failure falls back to the default period
        logger.info("assistant_network_window_default reason=%s", exc.__class__.__name__)
    if current is None:
        return now - DEFAULT_WINDOW, now, False
    start = max(_parse_utc(current.start_utc), now - MAXIMUM_WINDOW)
    end = min(_parse_utc(current.end_utc), now)
    if start >= end:
        return now - DEFAULT_WINDOW, now, False
    return start, end, True


# ------------------------------------------------------------------ rendering

_SCOPE_LABELS = {
    "en": {
        "private": "private",
        "public": "public",
        "link_local": "link-local",
        "multicast": "multicast",
        "broadcast": "broadcast",
        "loopback": "loopback",
    },
    "it": {
        "private": "privato",
        "public": "pubblico",
        "link_local": "link-local",
        "multicast": "multicast",
        "broadcast": "broadcast",
        "loopback": "loopback",
    },
}


def format_bytes(value: int, language: str) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    amount = float(value)
    unit = 0
    while amount >= 1000 and unit < len(units) - 1:
        amount /= 1000
        unit += 1
    number = f"{amount:.0f}" if unit == 0 else f"{amount:.1f}"
    if language == "it":
        number = number.replace(".", ",")
    return f"{number} {units[unit]}"


def format_count(value: int, language: str) -> str:
    text = f"{int(value):,}"
    return text.replace(",", ".") if language == "it" else text


def format_time(value: datetime | None, language: str) -> str:
    if value is None:
        return "-"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(ZURICH).strftime("%d.%m.%Y %H:%M")


def _address(item: Mapping[str, Any], language: str) -> str:
    label = _SCOPE_LABELS[language].get(str(item.get("ip_scope")), "")
    return f"{item['ip']} ({label})" if label else str(item["ip"])


def _period(start: datetime, end: datetime, language: str) -> str:
    if language == "it":
        return f"nel periodo {format_time(start, language)} – {format_time(end, language)}"
    return f"between {format_time(start, language)} and {format_time(end, language)}"


_NOUNS = {
    "connection": {"en": ("connection", "connections"), "it": ("connessione", "connessioni")},
    "address": {"en": ("address", "addresses"), "it": ("indirizzo", "indirizzi")},
    "alert": {"en": ("alert", "alerts"), "it": ("avviso", "avvisi")},
    "suricata_alert": {
        "en": ("Suricata alert", "Suricata alerts"),
        "it": ("avviso Suricata", "avvisi Suricata"),
    },
    "signature": {
        "en": ("distinct signature", "distinct signatures"),
        "it": ("firma diversa", "firme diverse"),
    },
    "event": {"en": ("event", "events"), "it": ("evento", "eventi")},
    "name_event": {
        "en": ("DNS, TLS or HTTP event", "DNS, TLS or HTTP events"),
        "it": ("evento DNS, TLS o HTTP", "eventi DNS, TLS o HTTP"),
    },
    "client": {"en": ("client", "clients"), "it": ("client", "client")},
    "open_vulnerability": {
        "en": ("open vulnerability", "open vulnerabilities"),
        "it": ("vulnerabilità aperta", "vulnerabilità aperte"),
    },
    "host": {"en": ("host", "hosts"), "it": ("host", "host")},
    "exposed_service": {
        "en": ("exposed service", "exposed services"),
        "it": ("servizio esposto", "servizi esposti"),
    },
}


def counted(value: int, noun: str, language: str) -> str:
    """A count with its noun in the singular or plural."""
    singular, plural = _NOUNS[noun][language]
    return f"{format_count(value, language)} {singular if int(value) == 1 else plural}"


def _ranked(lines: Sequence[str]) -> str:
    return "\n".join(f"{index}. {line}" for index, line in enumerate(lines, start=1))


def _sentence(period: str) -> str:
    return f"{period[0].upper()}{period[1:]}"


@dataclass
class _Rendered:
    answer: str
    findings: str | None
    result_count: int
    entity: str
    operation: str
    limitations: list[str] = field(default_factory=list)


def _render_top_talkers(rows, start, end, language) -> _Rendered:
    period = _period(start, end, language)
    if not rows:
        text = (
            f"Nessun flusso di rete registrato {period}."
            if language == "it"
            else f"No network flows were recorded {period}."
        )
        return _Rendered(text, None, 0, "NETWORK_IP", "TOP_K")
    top = rows[0]
    lines = [
        f"{_address(row, language)}: {format_bytes(row['total_bytes'], language)}, "
        f"{counted(row['flows'], 'connection', language)}"
        for row in rows
    ]
    if language == "it":
        answer = (
            f"{_sentence(period)}, l'indirizzo con più traffico di rete è "
            f"{_address(top, language)}: {format_bytes(top['total_bytes'], language)} "
            f"({format_bytes(top['sent_bytes'], language)} inviati, "
            f"{format_bytes(top['received_bytes'], language)} ricevuti) in "
            f"{counted(top['flows'], 'connection', language)}."
        )
    else:
        answer = (
            f"{_sentence(period)}, the address with the most network traffic was "
            f"{_address(top, language)}: {format_bytes(top['total_bytes'], language)} "
            f"({format_bytes(top['sent_bytes'], language)} sent, "
            f"{format_bytes(top['received_bytes'], language)} received) over "
            f"{counted(top['flows'], 'connection', language)}."
        )
    return _Rendered(answer, _ranked(lines), len(rows), "NETWORK_IP", "TOP_K")


def _render_top_destinations(rows, start, end, language) -> _Rendered:
    period = _period(start, end, language)
    limitation = (
        "Le destinazioni multicast e broadcast sono escluse."
        if language == "it"
        else "Multicast and broadcast destinations are excluded."
    )
    if not rows:
        text = (
            f"Nessuna connessione verso destinazioni unicast registrata {period}."
            if language == "it"
            else f"No connections to unicast destinations were recorded {period}."
        )
        return _Rendered(text, None, 0, "NETWORK_IP", "TOP_K", [limitation])
    top = rows[0]
    origin = "da" if language == "it" else "from"
    lines = [
        f"{_address(row, language)}: {counted(row['flows'], 'connection', language)} "
        f"{origin} {counted(row['sources'], 'address', language)}"
        for row in rows
    ]
    if language == "it":
        answer = (
            f"{_sentence(period)}, la destinazione più contattata è "
            f"{_address(top, language)}: {counted(top['flows'], 'connection', language)} "
            f"da {counted(top['sources'], 'address', language)}, "
            f"{format_bytes(top['total_bytes'], language)} in totale."
        )
    else:
        answer = (
            f"{_sentence(period)}, the most contacted destination was "
            f"{_address(top, language)}: {counted(top['flows'], 'connection', language)} "
            f"from {counted(top['sources'], 'address', language)}, "
            f"{format_bytes(top['total_bytes'], language)} in total."
        )
    return _Rendered(answer, _ranked(lines), len(rows), "NETWORK_IP", "TOP_K", [limitation])


def _render_alert_ips(rows, start, end, language) -> _Rendered:
    period = _period(start, end, language)
    if not rows:
        text = (
            f"Nessun avviso Suricata registrato {period}."
            if language == "it"
            else f"No Suricata alerts were recorded {period}."
        )
        return _Rendered(text, None, 0, "NETWORK_IP", "TOP_K")
    top = rows[0]
    lines = [
        f"{_address(row, language)}: {counted(row['alerts'], 'alert', language)}, "
        f"{counted(row['signatures'], 'signature', language)}"
        for row in rows
    ]
    if language == "it":
        answer = (
            f"{_sentence(period)}, l'indirizzo coinvolto in più avvisi Suricata è "
            f"{_address(top, language)}: {counted(top['alerts'], 'alert', language)} "
            f"({format_count(top['as_source'], language)} come origine, "
            f"{format_count(top['as_destination'], language)} come destinazione), "
            f"soprattutto «{top['top_signature']}»."
        )
    else:
        answer = (
            f"{_sentence(period)}, the address involved in the most Suricata alerts was "
            f"{_address(top, language)}: {counted(top['alerts'], 'alert', language)} "
            f"({format_count(top['as_source'], language)} as source, "
            f"{format_count(top['as_destination'], language)} as destination), "
            f"mostly \"{top['top_signature']}\"."
        )
    return _Rendered(answer, _ranked(lines), len(rows), "NETWORK_IP", "TOP_K")


def _render_names(rows, start, end, language, ip: str | None = None) -> _Rendered:
    period = _period(start, end, language)
    if not rows:
        if language == "it":
            text = (
                f"Nessun nome DNS, TLS o HTTP richiesto da {ip} {period}."
                if ip
                else f"Nessun nome DNS, TLS o HTTP registrato {period}."
            )
        else:
            text = (
                f"No DNS, TLS or HTTP names were requested by {ip} {period}."
                if ip
                else f"No DNS, TLS or HTTP names were recorded {period}."
            )
        return _Rendered(text, None, 0, "NETWORK_NAME", "TOP_K")
    top = rows[0]
    lines = [f"{row['name']}: {counted(row['events'], 'event', language)}" for row in rows]
    if language == "it":
        subject = f"il nome più richiesto da {ip}" if ip else "il nome più richiesto"
        answer = (
            f"{_sentence(period)}, {subject} è {top['name']}: "
            f"{counted(top['events'], 'name_event', language)}"
            + ("" if ip else f" da {counted(top['clients'], 'client', language)}")
            + "."
        )
    else:
        subject = f"the name most requested by {ip}" if ip else "the most requested name"
        answer = (
            f"{_sentence(period)}, {subject} was {top['name']}: "
            f"{counted(top['events'], 'name_event', language)}"
            + ("" if ip else f" from {counted(top['clients'], 'client', language)}")
            + "."
        )
    return _Rendered(answer, _ranked(lines), len(rows), "NETWORK_NAME", "TOP_K")


def _render_ip_activity(activity, start, end, language) -> _Rendered:
    period = _period(start, end, language)
    address = _address(activity, language)
    if activity["flows"] == 0 and activity["alerts"] == 0:
        text = (
            f"Nessun flusso di rete né avviso Suricata per {address} {period}."
            if language == "it"
            else f"No network flows or Suricata alerts involve {address} {period}."
        )
        return _Rendered(text, None, 0, "NETWORK_IP", "LOOKUP")
    peer_label, alert_label = ("Interlocutore", "Avviso") if language == "it" else ("Peer", "Alert")
    open_quote, close_quote = ("«", "»") if language == "it" else ('"', '"')
    lines = [
        f"{peer_label} {_address(peer, language)}: {format_bytes(peer['total_bytes'], language)}, "
        f"{counted(peer['flows'], 'connection', language)}"
        for peer in activity["peers"]
    ] + [
        f"{alert_label} {open_quote}{item['signature']}{close_quote}: "
        f"{format_count(item['alerts'], language)}"
        for item in activity["alert_signatures"]
    ]
    if language == "it":
        answer = (
            f"{_sentence(period)}, {address} ha scambiato "
            f"{format_bytes(activity['total_bytes'], language)} "
            f"({format_bytes(activity['sent_bytes'], language)} inviati, "
            f"{format_bytes(activity['received_bytes'], language)} ricevuti) in "
            f"{counted(activity['flows'], 'connection', language)} ed è coinvolto in "
            f"{counted(activity['alerts'], 'suricata_alert', language)}."
        )
    else:
        answer = (
            f"{_sentence(period)}, {address} exchanged "
            f"{format_bytes(activity['total_bytes'], language)} "
            f"({format_bytes(activity['sent_bytes'], language)} sent, "
            f"{format_bytes(activity['received_bytes'], language)} received) over "
            f"{counted(activity['flows'], 'connection', language)} and was involved in "
            f"{counted(activity['alerts'], 'suricata_alert', language)}."
        )
    return _Rendered(
        answer,
        "\n".join(f"- {line}" for line in lines) or None,
        1,
        "NETWORK_IP",
        "LOOKUP",
    )


def _common_limitations(
    window_coverage: Mapping[str, Any],
    *,
    end: datetime,
    explicit_window: bool,
    language: str,
) -> list[str]:
    sensors = ", ".join(window_coverage["sensors"]) or "-"
    if language == "it":
        items = [
            "Ogni connessione è contata una volta sola, anche quando l'hanno vista due sensori.",
            f"Sono inclusi solo gli eventi dei sensori Suricata ({sensors}) e i flussi che "
            "i sensori inoltrano: il traffico escluso dai filtri dei sensori non compare.",
        ]
        if not explicit_window:
            items.append(
                "La domanda non indicava un periodo: sono usate le ultime 24 ore."
            )
    else:
        items = [
            "Each connection is counted once, even when two sensors saw it.",
            f"Only events of the Suricata sensors ({sensors}) and the flows they forward are "
            "included: traffic excluded by the sensor filters does not appear.",
        ]
        if not explicit_window:
            items.append("The question gave no period, so the last 24 hours are used.")
    latest = window_coverage.get("latest_event_overall")
    if latest is not None:
        if latest.tzinfo is None:
            latest = latest.replace(tzinfo=timezone.utc)
        if end - latest > timedelta(minutes=15):
            items.append(
                f"L'ultimo evento di rete importato è del {format_time(latest, language)}: "
                "i dati successivi non sono ancora disponibili."
                if language == "it"
                else f"The latest imported network event is from {format_time(latest, language)}: "
                "later data is not available yet."
            )
    return items



NETWORK_SOURCE = AssistantSource(
    source_id="S1",
    source_type="network_events",
    authority="authoritative",
    provenance_class="operational_source",
    label="Suricata network events",
    url="/network-events",
)

_ANALYSIS_DESCRIPTIONS = {
    DomainAnalysis.TOP_TALKERS: "IP addresses ranked by network traffic, bytes sent plus received",
    DomainAnalysis.TOP_DESTINATIONS: "unicast destinations ranked by number of connections",
    DomainAnalysis.ALERT_IPS: "IP addresses ranked by the Suricata alerts they are involved in",
    DomainAnalysis.TOP_NAMES: "DNS, TLS and HTTP names ranked by number of requests",
    DomainAnalysis.IP_NAMES: "DNS, TLS and HTTP names requested by one IP address",
    DomainAnalysis.IP_ACTIVITY: "traffic, peers and Suricata alerts of one IP address",
}


def _scope(item: Mapping[str, Any], language: str) -> str:
    return _SCOPE_LABELS[language].get(str(item.get("ip_scope")), str(item.get("ip_scope")))


def _fact_rows(analysis: DomainAnalysis, data: Any, language: str) -> list[dict[str, Any]]:
    if analysis is DomainAnalysis.TOP_TALKERS:
        return [
            {
                "rank": index,
                "address": row["ip"],
                "address_type": _scope(row, language),
                "traffic": format_bytes(row["total_bytes"], language),
                "sent": format_bytes(row["sent_bytes"], language),
                "received": format_bytes(row["received_bytes"], language),
                "connections": format_count(row["flows"], language),
            }
            for index, row in enumerate(data, start=1)
        ]
    if analysis is DomainAnalysis.TOP_DESTINATIONS:
        return [
            {
                "rank": index,
                "destination": row["ip"],
                "address_type": _scope(row, language),
                "connections": format_count(row["flows"], language),
                "source_addresses": format_count(row["sources"], language),
                "traffic": format_bytes(row["total_bytes"], language),
            }
            for index, row in enumerate(data, start=1)
        ]
    if analysis is DomainAnalysis.ALERT_IPS:
        return [
            {
                "rank": index,
                "address": row["ip"],
                "address_type": _scope(row, language),
                "alerts": format_count(row["alerts"], language),
                "as_source": format_count(row["as_source"], language),
                "as_destination": format_count(row["as_destination"], language),
                "distinct_signatures": format_count(row["signatures"], language),
                "most_frequent_signature": row["top_signature"],
            }
            for index, row in enumerate(data, start=1)
        ]
    if analysis in {DomainAnalysis.TOP_NAMES, DomainAnalysis.IP_NAMES}:
        return [
            {
                "rank": index,
                "name": row["name"],
                "requests": format_count(row["events"], language),
                "clients": format_count(row["clients"], language),
            }
            for index, row in enumerate(data, start=1)
        ]
    return [
        {
            "address": data["ip"],
            "address_type": _scope(data, language),
            "traffic": format_bytes(data["total_bytes"], language),
            "sent": format_bytes(data["sent_bytes"], language),
            "received": format_bytes(data["received_bytes"], language),
            "connections": format_count(data["flows"], language),
            "suricata_alerts": format_count(data["alerts"], language),
            "peers": [
                {
                    "address": peer["ip"],
                    "address_type": _scope(peer, language),
                    "traffic": format_bytes(peer["total_bytes"], language),
                    "connections": format_count(peer["flows"], language),
                }
                for peer in data["peers"]
            ],
            "alert_signatures": [
                {"signature": item["signature"], "alerts": format_count(item["alerts"], language)}
                for item in data["alert_signatures"]
            ],
        }
    ]


def network_result(
    *,
    question: str,
    analysis: DomainAnalysis,
    ip: str | None,
    language: str,
    db: Any,
    now: datetime | None = None,
    parser: Any = None,
    temporal_resolver: Any = None,
) -> DomainResult:
    current = now or datetime.now(timezone.utc)
    start, end, explicit_window = resolve_window(
        question,
        now=current,
        parser=parser,
        temporal_resolver=temporal_resolver,
    )
    if analysis is DomainAnalysis.TOP_TALKERS:
        data = network_analytics.top_talkers(db, start=start, end=end, limit=RANKING_LIMIT)
        rendered = _render_top_talkers(data, start, end, language)
    elif analysis is DomainAnalysis.TOP_DESTINATIONS:
        data = network_analytics.top_destinations(db, start=start, end=end, limit=RANKING_LIMIT)
        rendered = _render_top_destinations(data, start, end, language)
    elif analysis is DomainAnalysis.ALERT_IPS:
        data = network_analytics.alert_ips(db, start=start, end=end, limit=RANKING_LIMIT)
        rendered = _render_alert_ips(data, start, end, language)
    elif analysis is DomainAnalysis.TOP_NAMES:
        data = network_analytics.top_names(db, start=start, end=end, limit=RANKING_LIMIT)
        rendered = _render_names(data, start, end, language)
    elif analysis is DomainAnalysis.IP_NAMES:
        data = network_analytics.top_names(db, start=start, end=end, limit=RANKING_LIMIT, ip=ip)
        rendered = _render_names(data, start, end, language, ip=ip)
    elif analysis is DomainAnalysis.IP_ACTIVITY:
        data = network_analytics.ip_activity(db, ip=ip or "", start=start, end=end, limit=RANKING_LIMIT)
        rendered = _render_ip_activity(data, start, end, language)
    else:
        raise ValueError(f"not a network analysis: {analysis}")
    window_coverage = network_analytics.coverage(db, start=start, end=end)

    limitations = rendered.limitations + _common_limitations(
        window_coverage,
        end=end,
        explicit_window=explicit_window,
        language=language,
    )
    facts = {
        "data_source": "Suricata network events of the SOC platform",
        "analysis": _ANALYSIS_DESCRIPTIONS[analysis],
        "period": f"{format_time(start, language)} – {format_time(end, language)} (Europe/Zurich)",
        "period_given_in_question": explicit_window,
        "subject_address": ip,
        "results": _fact_rows(analysis, data, language) if rendered.result_count else [],
        "sensors": window_coverage["sensors"],
        "notes": limitations,
    }
    return DomainResult(
        analysis=analysis,
        answer=rendered.answer,
        findings=rendered.findings,
        limitations=limitations,
        facts=facts,
        sources=[NETWORK_SOURCE],
        result_count=rendered.result_count,
        entity=rendered.entity,
        operation=rendered.operation,
        window_start=start,
        window_end=end,
        narrate=rendered.result_count > 0,
    )
