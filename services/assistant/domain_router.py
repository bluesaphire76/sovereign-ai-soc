"""Semantic routing of global questions to the platform's own data domains.

The incident and case analytics of the assistant do not cover network traffic,
vulnerability exposure or the platform itself. This router recognises those
questions so that they are answered from the right data: Suricata network
events, exposure management, the platform health checks and the product
documentation.

Recognition is semantic, like the rest of the assistant: the question
embedding (already computed for source-plan routing) is compared with a fixed
registry of example questions. A question belongs to a domain only when it is
closer to one of its examples than to every example of the incident, case,
reference and remediation analyses, by a calibrated margin
(`scripts/eval_domain_question_routing.py`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from ipaddress import ip_address
from typing import Callable, Literal, Mapping, Sequence


class Domain(str, Enum):
    NETWORK = "NETWORK"
    EXPOSURE = "EXPOSURE"
    PLATFORM = "PLATFORM"


class DomainAnalysis(str, Enum):
    TOP_TALKERS = "TOP_TALKERS"
    TOP_DESTINATIONS = "TOP_DESTINATIONS"
    ALERT_IPS = "ALERT_IPS"
    TOP_NAMES = "TOP_NAMES"
    # Questions about one address; they need the address in the question.
    IP_ACTIVITY = "IP_ACTIVITY"
    IP_NAMES = "IP_NAMES"
    EXPOSED_ASSETS = "EXPOSED_ASSETS"
    TOP_VULNERABILITIES = "TOP_VULNERABILITIES"
    EXPOSURE_SUMMARY = "EXPOSURE_SUMMARY"
    # One host, named by address or host name.
    ASSET_EXPOSURE = "ASSET_EXPOSURE"
    PLATFORM_STATUS = "PLATFORM_STATUS"
    PLATFORM_GUIDE = "PLATFORM_GUIDE"


DOMAIN_OF: Mapping[DomainAnalysis, Domain] = {
    DomainAnalysis.TOP_TALKERS: Domain.NETWORK,
    DomainAnalysis.TOP_DESTINATIONS: Domain.NETWORK,
    DomainAnalysis.ALERT_IPS: Domain.NETWORK,
    DomainAnalysis.TOP_NAMES: Domain.NETWORK,
    DomainAnalysis.IP_ACTIVITY: Domain.NETWORK,
    DomainAnalysis.IP_NAMES: Domain.NETWORK,
    DomainAnalysis.EXPOSED_ASSETS: Domain.EXPOSURE,
    DomainAnalysis.TOP_VULNERABILITIES: Domain.EXPOSURE,
    DomainAnalysis.EXPOSURE_SUMMARY: Domain.EXPOSURE,
    DomainAnalysis.ASSET_EXPOSURE: Domain.EXPOSURE,
    DomainAnalysis.PLATFORM_STATUS: Domain.PLATFORM,
    DomainAnalysis.PLATFORM_GUIDE: Domain.PLATFORM,
}


DOMAIN_EXAMPLES: Mapping[DomainAnalysis, tuple[str, ...]] = {
    DomainAnalysis.TOP_TALKERS: (
        "Which IP addresses generate the most network traffic?",
        "Which host uses the most bandwidth or transfers the most data?",
        "Who are the top talkers on the network?",
        "Which device downloaded or uploaded the most data?",
        "Quali indirizzi IP generano più traffico di rete?",
        "Quale host consuma più banda o trasferisce più dati?",
        "Chi sono i top talker della rete?",
        "Quale dispositivo ha scaricato o caricato più dati?",
    ),
    DomainAnalysis.TOP_DESTINATIONS: (
        "Which destination IP addresses or servers are contacted most often?",
        "Where do most network connections go?",
        "Which remote hosts receive the most connections?",
        "Quali destinazioni o server vengono contattati più spesso?",
        "Verso quali indirizzi IP vanno più connessioni di rete?",
        "Quali host remoti ricevono più connessioni?",
    ),
    DomainAnalysis.ALERT_IPS: (
        "Which IP addresses trigger the most Suricata network alerts?",
        "Which IP address is involved in the most IDS alerts?",
        "Quali indirizzi IP generano più avvisi Suricata?",
        "Quale IP è coinvolto in più allarmi IDS di rete?",
    ),
    DomainAnalysis.TOP_NAMES: (
        "Which domains or websites are requested most often?",
        "What are the most frequent DNS queries or TLS server names?",
        "Which websites are visited most?",
        "Quali domini o siti web vengono richiesti più spesso?",
        "Quali sono le query DNS più frequenti?",
        "Quali siti web sono i più visitati?",
    ),
    DomainAnalysis.IP_ACTIVITY: (
        "How much traffic did this IP address generate and who did it talk to?",
        "Show the network activity and connections of one IP address.",
        "Who did this IP address communicate with?",
        "How much data did this IP address send and receive?",
        "Quanto traffico ha generato questo indirizzo IP e con chi ha comunicato?",
        "Mostra l'attività di rete e le connessioni di un indirizzo IP.",
        "Con chi ha comunicato questo indirizzo IP?",
        "Quanti dati ha inviato e ricevuto questo indirizzo IP?",
    ),
    DomainAnalysis.IP_NAMES: (
        "Which domains or websites did this IP address request?",
        "Which DNS names did this IP address look up?",
        "Quali domini o siti web ha richiesto questo indirizzo IP?",
        "Quali nomi DNS ha interrogato questo indirizzo IP?",
    ),
    DomainAnalysis.EXPOSED_ASSETS: (
        "Which host is the most exposed based on vulnerability risk?",
        "Which devices have the highest vulnerability risk score?",
        "Which hosts have the most critical or exploited vulnerabilities?",
        "Rank the assets of the network by exposure risk.",
        "Which computers or servers are the most vulnerable?",
        "What is the most exposed host?",
        "Which hosts are most at risk?",
        "Quale host è il più esposto in base al rischio di vulnerabilità?",
        "Qual è l'host più esposto?",
        "Quali host sono più a rischio?",
        "Quali dispositivi hanno il punteggio di rischio più alto?",
        "Quali host hanno più vulnerabilità critiche o sfruttate?",
        "Classifica i dispositivi della rete per rischio di esposizione.",
        "Quale dispositivo della rete è il più esposto?",
        "Quali computer o server sono i più vulnerabili?",
    ),
    DomainAnalysis.TOP_VULNERABILITIES: (
        "What are the most dangerous open vulnerabilities?",
        "Which CVEs have the highest risk in our network?",
        "Which vulnerabilities are listed in the CISA KEV catalog?",
        "Which of our vulnerabilities are being actively exploited?",
        "Quali sono le vulnerabilità aperte più pericolose?",
        "Quali CVE hanno il rischio più alto nella nostra rete?",
        "Quali vulnerabilità sono nel catalogo KEV della CISA?",
        "Quali nostre vulnerabilità sono sfruttate attivamente?",
    ),
    DomainAnalysis.EXPOSURE_SUMMARY: (
        "What is our current exposure to vulnerabilities?",
        "How many open vulnerabilities do we have by severity?",
        "Give me a summary of the vulnerability exposure of the network.",
        "Qual è la nostra esposizione attuale alle vulnerabilità?",
        "Quante vulnerabilità aperte abbiamo per gravità?",
        "Dammi un riepilogo dell'esposizione alle vulnerabilità della rete.",
    ),
    DomainAnalysis.ASSET_EXPOSURE: (
        "Which vulnerabilities does this host have?",
        "Which services and vulnerabilities are exposed on this device?",
        "Show the vulnerability exposure of this IP address.",
        "Quali vulnerabilità ha questo host?",
        "Quali servizi e vulnerabilità sono esposti su questo dispositivo?",
        "Mostra l'esposizione alle vulnerabilità di questo indirizzo IP.",
    ),
    DomainAnalysis.PLATFORM_STATUS: (
        "Are there problems with the SOC platform right now?",
        "Which platform services or components are not working?",
        "What does the platform health check report?",
        "Is the SOC platform healthy?",
        "Is everything running correctly?",
        "Ci sono problemi nella piattaforma SOC in questo momento?",
        "Quali servizi o componenti della piattaforma non funzionano?",
        "Cosa riporta il controllo di salute della piattaforma?",
        "La piattaforma SOC funziona correttamente?",
        "Funziona tutto correttamente?",
    ),
    DomainAnalysis.PLATFORM_GUIDE: (
        "How does this feature of the SOC platform work?",
        "Where can I find this function in the application?",
        "How do I run a network scan or create a scan schedule?",
        "How do I add a user or change the role of a user?",
        "How do I configure the AI provider of the assistant?",
        "How do Detection Control suppressions and exceptions work?",
        "What does the Detection Quality page show?",
        "What is the Cases page used for?",
        "How do I export a report?",
        "Where do I change the settings of the platform?",
        "Come funziona questa funzione della piattaforma SOC?",
        "Dove trovo questa funzione nell'applicazione?",
        "Come lancio una scansione della rete o creo una pianificazione?",
        "Come aggiungo un utente o cambio il ruolo di un utente?",
        "Come configuro il fornitore AI dell'assistente?",
        "Come funzionano le soppressioni e le eccezioni di Detection Control?",
        "Cosa mostra la pagina Detection Quality?",
        "A cosa serve la pagina Cases?",
        "Come esporto un report?",
        "Dove si modificano le impostazioni della piattaforma?",
    ),
}

# Domain questions that the platform data cannot answer.
UNSUPPORTED_EXAMPLES: tuple[str, ...] = (
    "Why did the network traffic increase or spike?",
    "Explain the cause of this network behaviour.",
    "Configure the Suricata sensor or the network capture.",
    "Perché il traffico di rete è aumentato?",
    "Spiega la causa di questo comportamento di rete.",
    "Configura il sensore Suricata o la cattura di rete.",
)

# What the rest of the assistant answers: a domain question must be closer to
# a domain example than to all of these.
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
    "Show the distribution of incidents by recorded risk.",
    "Which cases are past their SLA?",
    "List the available detection rules.",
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
    "Mostra la distribuzione degli incidenti per rischio registrato.",
    "Quali casi sono oltre lo SLA?",
    "Elenca le regole di rilevamento disponibili.",
    "Che tempo fa oggi?",
)

_UNSUPPORTED_GROUP = "DOMAIN_OTHER"
_CONTRAST_GROUP = "CONTRAST"


def example_registry() -> dict[str, str]:
    registry: dict[str, str] = {}
    for analysis, examples in DOMAIN_EXAMPLES.items():
        for index, example in enumerate(examples):
            registry[f"{analysis.value}:{index}"] = example
    for index, example in enumerate(UNSUPPORTED_EXAMPLES):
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


def without_addresses(question: str) -> str:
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
class DomainDecision:
    kind: Literal["not_domain", "answer", "unsupported"]
    analysis: DomainAnalysis | None = None
    ip: str | None = None
    unsupported_reason: Literal["", "other_question", "missing_address"] = ""
    domain_score: float = 0.0
    contrast_score: float = 0.0
    question_vector: tuple[float, ...] = ()
    scores: Mapping[str, float] = field(default_factory=dict)

    @property
    def domain(self) -> Domain | None:
        return DOMAIN_OF.get(self.analysis) if self.analysis else None


NOT_DOMAIN = DomainDecision(kind="not_domain")


def _top_mean(values: Sequence[float], count: int = 2) -> float:
    top = sorted(values, reverse=True)[:count]
    return sum(top) / len(top) if top else -1.0

_NETWORK_SINGLE_ADDRESS = {DomainAnalysis.IP_ACTIVITY, DomainAnalysis.IP_NAMES}
_NAME_ANALYSES = {DomainAnalysis.TOP_NAMES, DomainAnalysis.IP_NAMES}


class DomainQuestionRouter:
    """Decides whether a global question is about network traffic,
    vulnerability exposure or the platform itself."""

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
    ) -> DomainDecision:
        """`question_vector` is the embedding computed for source-plan routing.

        Without it the encoder is unavailable and the question is not routed.
        A question that names an address is encoded again without the digits.
        """
        if not question_vector:
            return NOT_DOMAIN
        addresses = ip_literals(question)
        if addresses:
            question_vector = self._encode(address_neutral_question(question, language))
        vector = tuple(float(value) for value in question_vector)
        scores = self._score(vector)
        by_group: dict[str, list[float]] = {}
        for candidate_id, similarity in scores.items():
            by_group.setdefault(candidate_id.split(":", 1)[0], []).append(float(similarity))
        best = {group: max(values) for group, values in by_group.items()}

        contrast = best.get(_CONTRAST_GROUP, -1.0)
        other = best.get(_UNSUPPORTED_GROUP, -1.0)
        # The domain is decided by the closest example; the analysis within the
        # domains by the mean of its two closest examples, so that a single
        # example that happens to share words does not decide alone.
        analysis = max(
            DOMAIN_EXAMPLES,
            key=lambda item: (_top_mean(by_group.get(item.value, [])), item.value),
        )
        analysis_score = best.get(analysis.value, -1.0)
        domain_score = max(
            max((best.get(item.value, -1.0) for item in DOMAIN_EXAMPLES), default=-1.0),
            other,
        )
        common = {
            "domain_score": domain_score,
            "contrast_score": contrast,
            "question_vector": vector,
            "scores": dict(scores),
        }
        if (
            domain_score < self._minimum_similarity
            or domain_score - contrast < self._domain_margin
        ):
            return DomainDecision(kind="not_domain", **common)
        if other - analysis_score > self._unsupported_margin:
            return DomainDecision(
                kind="unsupported",
                unsupported_reason="other_question",
                **common,
            )

        domain = DOMAIN_OF[analysis]
        if addresses and domain is Domain.NETWORK:
            analysis = (
                DomainAnalysis.IP_NAMES
                if analysis in _NAME_ANALYSES
                else DomainAnalysis.IP_ACTIVITY
            )
            return DomainDecision(kind="answer", analysis=analysis, ip=addresses[0], **common)
        if addresses and domain is Domain.EXPOSURE:
            return DomainDecision(
                kind="answer",
                analysis=DomainAnalysis.ASSET_EXPOSURE,
                ip=addresses[0],
                **common,
            )
        if analysis in _NETWORK_SINGLE_ADDRESS:
            return DomainDecision(
                kind="unsupported",
                unsupported_reason="missing_address",
                **common,
            )
        return DomainDecision(kind="answer", analysis=analysis, **common)


_DEFAULT_DOMAIN_ROUTER = DomainQuestionRouter()


def get_domain_question_router() -> DomainQuestionRouter:
    return _DEFAULT_DOMAIN_ROUTER
