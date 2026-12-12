#!/usr/bin/env python3
"""Measure the network question routing of the global SOC assistant.

Runs with the deployed sentence encoder (the joint semantic plan ranker model).
Network questions must reach the expected analysis, questions the network
analyses cannot answer must be recognised as such, and no question of the
assistant evaluation corpora may be routed to the network. Exits with status 1
on any error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
for path in (REPOSITORY_ROOT, REPOSITORY_ROOT / "scripts"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from eval_global_assistant_product_challenge import build_challenge  # noqa: E402
from eval_global_assistant_product_recovery import build_corpus  # noqa: E402
from global_semantic_plan_development_set import (  # noqa: E402
    development_examples,
    source_development_examples,
)
from services.assistant.analytics.joint_parser import (  # noqa: E402
    get_joint_semantic_plan_ranker,
)
from services.assistant.network import NetworkQuestionRouter  # noqa: E402
from services.assistant.orchestrator import _response_language  # noqa: E402


# Written independently of the registry examples in services/assistant/network.py.
NETWORK_QUESTIONS: tuple[tuple[str, str], ...] = (
    ("which ip address generate more traffic ?", "TOP_TALKERS"),
    ("Top talkers in the last 24 hours", "TOP_TALKERS"),
    ("Which machine downloaded the most data today?", "TOP_TALKERS"),
    ("What are the busiest IP addresses on the network this week?", "TOP_TALKERS"),
    ("Who is using the most bandwidth?", "TOP_TALKERS"),
    ("Which hosts send the most bytes to the internet?", "TOP_TALKERS"),
    ("Rank IP addresses by network volume", "TOP_TALKERS"),
    ("Which servers do our hosts connect to most often?", "TOP_DESTINATIONS"),
    ("What are the most contacted external IPs?", "TOP_DESTINATIONS"),
    ("Which IP triggered the most Suricata alerts yesterday?", "ALERT_IPS"),
    ("Which addresses have the most IDS alerts in the last 7 days?", "ALERT_IPS"),
    ("What domains are queried most often?", "TOP_NAMES"),
    ("Most visited websites this week", "TOP_NAMES"),
    ("Which DNS names are resolved most?", "TOP_NAMES"),
    ("How much traffic did 10.0.0.44 generate today?", "IP_ACTIVITY"),
    ("Who did 10.0.0.5 talk to in the last hour?", "IP_ACTIVITY"),
    ("Show network activity for 10.0.0.31", "IP_ACTIVITY"),
    ("Which domains did 10.0.0.44 request?", "IP_NAMES"),
    ("quale indirizzo ip genera più traffico?", "TOP_TALKERS"),
    ("chi consuma più banda?", "TOP_TALKERS"),
    ("quali ip hanno trasferito più dati oggi?", "TOP_TALKERS"),
    ("classifica degli IP per volume di traffico", "TOP_TALKERS"),
    ("quali sono le destinazioni più contattate negli ultimi 7 giorni?", "TOP_DESTINATIONS"),
    ("verso quali server si collegano di più i nostri host?", "TOP_DESTINATIONS"),
    ("quale ip ha generato più avvisi suricata ieri?", "ALERT_IPS"),
    ("quali indirizzi compaiono in più allarmi IDS?", "ALERT_IPS"),
    ("quali domini vengono interrogati più spesso?", "TOP_NAMES"),
    ("siti più visitati questa settimana", "TOP_NAMES"),
    ("quanto traffico ha generato 10.0.0.44 oggi?", "IP_ACTIVITY"),
    ("con chi ha comunicato 10.0.0.5 nell'ultima ora?", "IP_ACTIVITY"),
    ("mostra l'attività di rete di 10.0.0.31", "IP_ACTIVITY"),
    ("quali domini ha richiesto 10.0.0.44?", "IP_NAMES"),
)

UNSUPPORTED_NETWORK_QUESTIONS: tuple[str, ...] = (
    "why did network traffic spike last night?",
    "perché ieri sera il traffico di rete è aumentato?",
    "how do I tune the Suricata capture settings?",
)


def corpus_questions() -> list[str]:
    return sorted(
        {item.prompt for item in build_corpus()}
        | {item.prompt for item in build_challenge()}
        | {item[0] for item in development_examples()}
        | {item[0] for item in source_development_examples()}
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minimum-similarity", type=float, default=0.6)
    parser.add_argument("--domain-margin", type=float, default=0.08)
    args = parser.parse_args()

    ranker = get_joint_semantic_plan_ranker()
    router = NetworkQuestionRouter(
        scorer=ranker.score_registry_for_vector,
        encoder=ranker.encode_question,
        minimum_similarity=args.minimum_similarity,
        domain_margin=args.domain_margin,
    )

    def route(question: str):
        return router.route(
            question,
            question_vector=ranker.encode_question(question),
            language=_response_language(question),
        )

    wrong_analysis = 0
    for question, expected in NETWORK_QUESTIONS:
        decision = route(question)
        selected = decision.analysis.value if decision.analysis else decision.kind
        if selected != expected:
            wrong_analysis += 1
            print(f"wrong analysis: {selected} instead of {expected}: {question}")
    missed_unsupported = 0
    for question in UNSUPPORTED_NETWORK_QUESTIONS:
        decision = route(question)
        if decision.kind != "unsupported":
            missed_unsupported += 1
            print(f"not recognised as unsupported ({decision.kind}): {question}")

    corpus = corpus_questions()
    false_positives = [question for question in corpus if route(question).kind != "not_network"]
    for question in false_positives:
        print(f"routed to the network: {question}")

    print(
        f"network questions routed to the expected analysis: "
        f"{len(NETWORK_QUESTIONS) - wrong_analysis}/{len(NETWORK_QUESTIONS)}; "
        f"unsupported network questions recognised: "
        f"{len(UNSUPPORTED_NETWORK_QUESTIONS) - missed_unsupported}/"
        f"{len(UNSUPPORTED_NETWORK_QUESTIONS)}; "
        f"corpus questions routed to the network: {len(false_positives)}/{len(corpus)}"
    )
    return 1 if wrong_analysis or missed_unsupported or false_positives else 0


if __name__ == "__main__":
    raise SystemExit(main())
