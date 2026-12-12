"""Network traffic questions for the global SOC assistant.

The incident and case analytics of the assistant do not cover Suricata network
events. This module recognises questions about network traffic and answers them
from `network_analytics`, the queries behind the Network events page, so the
assistant and the page report the same numbers.

Recognition is semantic, like the rest of the assistant: the question embedding
(already computed for source-plan routing) is compared with a fixed registry of
example questions. A question counts as a network question only when it is
closer to a network example than to every example of the incident, case,
reference and remediation analyses, by a calibrated margin. The answer is
computed, not generated: no language model writes it, so every number in it is
a query result.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from ipaddress import ip_address
from typing import Any, Callable, Literal, Mapping, Sequence
from zoneinfo import ZoneInfo

import network_analytics
from schemas.assistant import (
    AssistantMetadata,
    AssistantQueryRequest,
    AssistantQueryResponse,
    AssistantResponseBlock,
    AssistantResponseLanguage,
    AssistantSource,
)


logger = logging.getLogger(__name__)

ZURICH = ZoneInfo("Europe/Zurich")
DEFAULT_WINDOW = timedelta(hours=24)
# Network events are kept for 30 days by the retention timer.
MAXIMUM_WINDOW = timedelta(days=30)
RANKING_LIMIT = 5


class NetworkAnalysis(str, Enum):
    TOP_TALKERS = "TOP_TALKERS"
    TOP_DESTINATIONS = "TOP_DESTINATIONS"
    ALERT_IPS = "ALERT_IPS"
    TOP_NAMES = "TOP_NAMES"
    # Questions about one address; they need the address in the question.
    IP_ACTIVITY = "IP_ACTIVITY"
    IP_NAMES = "IP_NAMES"


NETWORK_EXAMPLES: Mapping[NetworkAnalysis, tuple[str, ...]] = {
    NetworkAnalysis.TOP_TALKERS: (
        "Which IP addresses generate the most network traffic?",
        "Which host uses the most bandwidth or transfers the most data?",
        "Who are the top talkers on the network?",
        "Which device downloaded or uploaded the most data?",
        "Quali indirizzi IP generano più traffico di rete?",
        "Quale host consuma più banda o trasferisce più dati?",
        "Chi sono i top talker della rete?",
        "Quale dispositivo ha scaricato o caricato più dati?",
    ),
    NetworkAnalysis.TOP_DESTINATIONS: (
        "Which destination IP addresses or servers are contacted most often?",
        "Where do most network connections go?",
        "Quali destinazioni o server vengono contattati più spesso?",
        "Verso quali indirizzi IP vanno più connessioni di rete?",
    ),
    NetworkAnalysis.ALERT_IPS: (
        "Which IP addresses trigger the most Suricata network alerts?",
        "Which IP address is involved in the most IDS alerts?",
        "Quali indirizzi IP generano più avvisi Suricata?",
        "Quale IP è coinvolto in più allarmi IDS di rete?",
    ),
    NetworkAnalysis.TOP_NAMES: (
        "Which domains or websites are requested most often?",
        "What are the most frequent DNS queries or TLS server names?",
        "Which websites are visited most?",
        "Quali domini o siti web vengono richiesti più spesso?",
        "Quali sono le query DNS più frequenti?",
        "Quali siti web sono i più visitati?",
    ),
    NetworkAnalysis.IP_ACTIVITY: (
        "How much traffic did this IP address generate and who did it talk to?",
        "Show the network activity and connections of one IP address.",
        "Who did this IP address communicate with?",
        "How much data did this IP address send and receive?",
        "Quanto traffico ha generato questo indirizzo IP e con chi ha comunicato?",
        "Mostra l'attività di rete e le connessioni di un indirizzo IP.",
        "Con chi ha comunicato questo indirizzo IP?",
        "Quanti dati ha inviato e ricevuto questo indirizzo IP?",
    ),
    NetworkAnalysis.IP_NAMES: (
        "Which domains or websites did this IP address request?",
        "Which DNS names did this IP address look up?",
        "Quali domini o siti web ha richiesto questo indirizzo IP?",
        "Quali nomi DNS ha interrogato questo indirizzo IP?",
    ),
}

# Network questions that the network events cannot answer.
UNSUPPORTED_NETWORK_EXAMPLES: tuple[str, ...] = (
    "Why did the network traffic increase or spike?",
    "Explain the cause of this network behaviour.",
    "Configure the Suricata sensor or the network capture.",
    "Perché il traffico di rete è aumentato?",
    "Spiega la causa di questo comportamento di rete.",
    "Configura il sensore Suricata o la cattura di rete.",
)

# What the rest of the assistant answers: a network question must be closer to
# a network example than to all of these.
CONTRAST_EXAMPLES: tuple[str, ...] = (
    "How many security incidents were detected this week?",
    "Which agent or host has the most incidents?",
    "Which detection rules fire most often?",
    "Which MITRE ATT&CK techniques appear in the incidents?",
    "List the open investigation cases.",
    "Show the incidents with high risk or critical severity.",
    "Explain what a MITRE technique or security concept means.",
    "What remediation or containment steps should I take?",
    "Which incidents are related or similar to this one?",
    "Break down the alerts by recorded priority.",
    "Rank the hosts or nodes by number of security events.",
    "How many alerts did each agent produce?",
    "What is the weather like today?",
    "Quanti incidenti di sicurezza sono stati rilevati questa settimana?",
    "Quale agente o host ha più incidenti?",
    "Quali regole di rilevamento scattano più spesso?",
    "Quali tecniche MITRE compaiono negli incidenti?",
    "Elenca i casi di indagine aperti.",
    "Mostra gli incidenti ad alto rischio o critici.",
    "Spiega cosa significa una tecnica MITRE o un concetto di sicurezza.",
    "Quali azioni di rimedio o contenimento devo eseguire?",
    "Quali incidenti sono collegati o simili a questo?",
    "Distribuisci gli allarmi per livello di priorità.",
    "Classifica gli host per numero di eventi di sicurezza.",
    "Quanti allarmi ha prodotto ogni agente?",
    "Che tempo fa oggi?",
)

_UNSUPPORTED_GROUP = "NETWORK_OTHER"
_CONTRAST_GROUP = "CONTRAST"


def example_registry() -> dict[str, str]:
    registry: dict[str, str] = {}
    for analysis, examples in NETWORK_EXAMPLES.items():
        for index, example in enumerate(examples):
            registry[f"{analysis.value}:{index}"] = example
    for index, example in enumerate(UNSUPPORTED_NETWORK_EXAMPLES):
        registry[f"{_UNSUPPORTED_GROUP}:{index}"] = example
    for index, example in enumerate(CONTRAST_EXAMPLES):
        registry[f"{_CONTRAST_GROUP}:{index}"] = example
    return registry


EXAMPLE_REGISTRY = example_registry()

_EDGE_CHARACTERS = "()[]{}<>,;!?\"'`«»“”‘’"


def ip_literals(question: str) -> tuple[str, ...]:
    """Addresses written in the question, in canonical form."""
    found: list[str] = []
    for token in question.split():
        stripped = token.strip(_EDGE_CHARACTERS)
        for candidate in (token, stripped, stripped.rstrip(".:")):
            try:
                parsed = ip_address(candidate)
            except ValueError:
                continue
            if not parsed.is_unspecified:
                found.append(str(parsed))
            break
    return tuple(dict.fromkeys(found))


def _replace_addresses(question: str, replacement: str) -> str:
    kept = []
    for token in question.split():
        if ip_literals(token):
            if replacement:
                kept.append(replacement)
            continue
        kept.append(token)
    return " ".join(kept)


def _without_addresses(question: str) -> str:
    """The question without address tokens, which date parsing could misread."""
    return _replace_addresses(question, "")


_ADDRESS_PLACEHOLDER = {"en": "this IP address", "it": "questo indirizzo IP"}


def address_neutral_question(question: str, language: str) -> str:
    """The question with each address replaced by a phrase.

    The digits of an address carry no meaning for the sentence encoder and
    pull the question away from the example questions.
    """
    return _replace_addresses(
        question,
        _ADDRESS_PLACEHOLDER.get(language, _ADDRESS_PLACEHOLDER["en"]),
    )


RegistryScorer = Callable[[Sequence[float], Mapping[str, str]], Mapping[str, float]]
QuestionEncoder = Callable[[str], Sequence[float]]


@dataclass(frozen=True)
class NetworkQuestionDecision:
    kind: Literal["not_network", "answer", "unsupported"]
    analysis: NetworkAnalysis | None = None
    ip: str | None = None
    unsupported_reason: Literal["", "other_question", "missing_address"] = ""
    network_score: float = 0.0
    contrast_score: float = 0.0
    scores: Mapping[str, float] = field(default_factory=dict)


NOT_NETWORK = NetworkQuestionDecision(kind="not_network")


class NetworkQuestionRouter:
    """Decides whether a global question is about network traffic."""

    def __init__(
        self,
        *,
        scorer: RegistryScorer | None = None,
        encoder: QuestionEncoder | None = None,
        minimum_similarity: float = 0.6,
        domain_margin: float = 0.08,
        unsupported_margin: float = 0.05,
    ) -> None:
        self._scorer = scorer
        self._encoder = encoder
        self._minimum_similarity = minimum_similarity
        self._domain_margin = domain_margin
        self._unsupported_margin = unsupported_margin

    @staticmethod
    def _ranker():
        from services.assistant.analytics.joint_parser import (
            get_joint_semantic_plan_ranker,
        )

        return get_joint_semantic_plan_ranker()

    def _score(self, question_vector: Sequence[float]) -> Mapping[str, float]:
        if self._scorer is not None:
            return self._scorer(question_vector, EXAMPLE_REGISTRY)
        return self._ranker().score_registry_for_vector(
            question_vector,
            EXAMPLE_REGISTRY,
        )

    def _encode(self, question: str) -> Sequence[float]:
        if self._encoder is not None:
            return self._encoder(question)
        return self._ranker().encode_question(question)

    def warm(self) -> bool:
        """Encode the example registry ahead of the first question."""
        try:
            self._score(tuple([0.0] * 768))
        except Exception:
            return False
        return True

    def route(
        self,
        question: str,
        *,
        question_vector: Sequence[float] | None,
        language: str = "en",
    ) -> NetworkQuestionDecision:
        """`question_vector` is the embedding computed for source-plan routing.

        Without it the encoder is unavailable and the question is not routed.
        A question that names an address is encoded again without the digits.
        """
        if not question_vector:
            return NOT_NETWORK
        addresses = ip_literals(question)
        if addresses:
            question_vector = self._encode(address_neutral_question(question, language))
        scores = self._score(question_vector)
        best: dict[str, float] = {}
        for candidate_id, similarity in scores.items():
            group = candidate_id.split(":", 1)[0]
            best[group] = max(best.get(group, -1.0), float(similarity))

        contrast = best.get(_CONTRAST_GROUP, -1.0)
        other = best.get(_UNSUPPORTED_GROUP, -1.0)
        ranked = sorted(
            (
                (best.get(analysis.value, -1.0), analysis.value, analysis)
                for analysis in NETWORK_EXAMPLES
            ),
            reverse=True,
        )
        analysis_score, _name, analysis = ranked[0]
        network = max(analysis_score, other)
        if (
            network < self._minimum_similarity
            or network - contrast < self._domain_margin
        ):
            return NetworkQuestionDecision(
                kind="not_network",
                network_score=network,
                contrast_score=contrast,
                scores=dict(scores),
            )

        common = {
            "network_score": network,
            "contrast_score": contrast,
            "scores": dict(scores),
        }
        if other - analysis_score > self._unsupported_margin:
            return NetworkQuestionDecision(
                kind="unsupported",
                unsupported_reason="other_question",
                **common,
            )
        if addresses:
            return NetworkQuestionDecision(
                kind="answer",
                analysis=(
                    NetworkAnalysis.IP_NAMES
                    if analysis in {NetworkAnalysis.TOP_NAMES, NetworkAnalysis.IP_NAMES}
                    else NetworkAnalysis.IP_ACTIVITY
                ),
                ip=addresses[0],
                **common,
            )
        if analysis in {NetworkAnalysis.IP_ACTIVITY, NetworkAnalysis.IP_NAMES}:
            return NetworkQuestionDecision(
                kind="unsupported",
                unsupported_reason="missing_address",
                **common,
            )
        return NetworkQuestionDecision(kind="answer", analysis=analysis, **common)


_DEFAULT_NETWORK_ROUTER = NetworkQuestionRouter()


def get_network_question_router() -> NetworkQuestionRouter:
    return _DEFAULT_NETWORK_ROUTER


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
    text = _without_addresses(question)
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


def answer_network_question(
    *,
    payload: AssistantQueryRequest,
    decision: NetworkQuestionDecision,
    response_language: AssistantResponseLanguage,
    db_factory: Callable[[], Any],
    request_started: float,
    clock: Callable[[], float],
    now: datetime | None = None,
    parser: Any = None,
    temporal_resolver: Any = None,
) -> AssistantQueryResponse:
    if decision.kind == "unsupported" or decision.analysis is None:
        return unsupported_network_response(
            payload=payload,
            reason=decision.unsupported_reason or "other_question",
            response_language=response_language,
            request_started=request_started,
            clock=clock,
        )

    current = now or datetime.now(timezone.utc)
    start, end, explicit_window = resolve_window(
        payload.message,
        now=current,
        parser=parser,
        temporal_resolver=temporal_resolver,
    )
    language = response_language
    analysis = decision.analysis
    db = db_factory()
    try:
        if analysis is NetworkAnalysis.TOP_TALKERS:
            rendered = _render_top_talkers(
                network_analytics.top_talkers(db, start=start, end=end, limit=RANKING_LIMIT),
                start,
                end,
                language,
            )
        elif analysis is NetworkAnalysis.TOP_DESTINATIONS:
            rendered = _render_top_destinations(
                network_analytics.top_destinations(db, start=start, end=end, limit=RANKING_LIMIT),
                start,
                end,
                language,
            )
        elif analysis is NetworkAnalysis.ALERT_IPS:
            rendered = _render_alert_ips(
                network_analytics.alert_ips(db, start=start, end=end, limit=RANKING_LIMIT),
                start,
                end,
                language,
            )
        elif analysis is NetworkAnalysis.TOP_NAMES:
            rendered = _render_names(
                network_analytics.top_names(db, start=start, end=end, limit=RANKING_LIMIT),
                start,
                end,
                language,
            )
        elif analysis is NetworkAnalysis.IP_NAMES:
            rendered = _render_names(
                network_analytics.top_names(
                    db,
                    start=start,
                    end=end,
                    limit=RANKING_LIMIT,
                    ip=decision.ip,
                ),
                start,
                end,
                language,
                ip=decision.ip,
            )
        else:
            rendered = _render_ip_activity(
                network_analytics.ip_activity(
                    db,
                    ip=decision.ip or "",
                    start=start,
                    end=end,
                    limit=RANKING_LIMIT,
                ),
                start,
                end,
                language,
            )
        window_coverage = network_analytics.coverage(db, start=start, end=end)
    finally:
        close = getattr(db, "close", None)
        if callable(close):
            close()

    limitations = rendered.limitations + _common_limitations(
        window_coverage,
        end=end,
        explicit_window=explicit_window,
        language=language,
    )
    blocks = [
        AssistantResponseBlock(
            kind="direct_answer",
            text=rendered.answer,
            source_ids=["S1"],
            provenance_classes=["operational_source"],
        )
    ]
    if rendered.findings:
        blocks.append(
            AssistantResponseBlock(
                kind="key_findings",
                text=rendered.findings,
                source_ids=["S1"],
                provenance_classes=["operational_source"],
            )
        )
    total_latency_ms = max(0, int((clock() - request_started) * 1000))
    logger.info(
        "assistant_network_query analysis=%s explicit_window=%s results=%s latency_ms=%s",
        analysis.value,
        explicit_window,
        rendered.result_count,
        total_latency_ms,
    )
    return AssistantQueryResponse(
        status="ok",
        generation_kind="deterministic_analytics",
        answer=rendered.answer,
        blocks=blocks,
        scope=payload.scope,
        sources=[NETWORK_SOURCE],
        limitations=limitations,
        metadata=AssistantMetadata(
            generation_kind="deterministic_analytics",
            total_latency_ms=total_latency_ms,
            response_language=response_language,
            source_count=1,
            assistant_intent="FACT_LOOKUP",
            analysis_scope="GLOBAL",
            response_architecture="v3_2",
            provider_generation_count=0,
            analytics_operation=rendered.operation,
            analytics_entity=rendered.entity,
            analytics_definition_id=f"network_{analysis.value.lower()}",
            analytics_result_count=rendered.result_count,
            analytics_window_start_utc=start.astimezone(timezone.utc).isoformat(timespec="seconds"),
            analytics_window_end_utc=end.astimezone(timezone.utc).isoformat(timespec="seconds"),
        ),
    )


_SUPPORTED_QUESTIONS = {
    "en": (
        "I can answer these network questions from the Suricata events: which IP "
        "addresses generate the most traffic, which destinations are contacted most, "
        "which IP addresses are involved in the most Suricata alerts, which domain "
        "names are requested most, and the traffic, peers, alerts or requested names "
        "of one IP address. You can add a period, for example \"in the last 7 days\". "
        "For anything else, open Network events in the Incidents menu."
    ),
    "it": (
        "Sulla rete posso rispondere a queste domande, con gli eventi Suricata: quali "
        "indirizzi IP generano più traffico, quali destinazioni sono le più contattate, "
        "quali indirizzi sono coinvolti in più avvisi Suricata, quali nomi di dominio "
        "sono i più richiesti, e il traffico, gli interlocutori, gli avvisi o i nomi "
        "richiesti di un indirizzo IP. Puoi aggiungere un periodo, per esempio «negli "
        "ultimi 7 giorni». Per altro apri Network events nel menu Incidents."
    ),
}

_MISSING_ADDRESS = {
    "en": "Which IP address do you mean? Write it in the question, for example "
    "\"how much traffic did 10.0.0.5 generate today?\".",
    "it": "Di quale indirizzo IP? Scrivilo nella domanda, per esempio «quanto "
    "traffico ha generato 10.0.0.5 oggi?».",
}


def unsupported_network_response(
    *,
    payload: AssistantQueryRequest,
    reason: str,
    response_language: AssistantResponseLanguage,
    request_started: float,
    clock: Callable[[], float],
) -> AssistantQueryResponse:
    text = _SUPPORTED_QUESTIONS[response_language]
    if reason == "missing_address":
        text = f"{_MISSING_ADDRESS[response_language]} {text}"
    total_latency_ms = max(0, int((clock() - request_started) * 1000))
    return AssistantQueryResponse(
        status="fallback",
        generation_kind="deterministic_fallback",
        answer=text,
        blocks=[AssistantResponseBlock(kind="direct_answer", text=text)],
        scope=payload.scope,
        limitations=[],
        metadata=AssistantMetadata(
            generation_kind="deterministic_fallback",
            total_latency_ms=total_latency_ms,
            fallback_reason="global_network_query_unsupported",
            response_language=response_language,
            analysis_scope="GLOBAL",
            response_architecture="v3_2",
            provider_generation_count=0,
        ),
    )
