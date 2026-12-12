import ast
from pathlib import Path

import pytest

from services.assistant import domain_router
from services.assistant.domain_router import (
    DOMAIN_EXAMPLES,
    DOMAIN_OF,
    EXAMPLE_REGISTRY,
    Domain,
    DomainAnalysis,
    DomainQuestionRouter,
)


VECTOR = tuple([0.1] * 768)


def scorer_for(**group_scores):
    """Every example of a group gets the same similarity; others get 0."""

    def scorer(_vector, registry):
        return {
            candidate_id: group_scores.get(candidate_id.split(":", 1)[0], 0.0)
            for candidate_id in registry
        }

    return scorer


def scorer_by_example(values):
    """Similarities per example id, for top-two tests."""

    def scorer(_vector, registry):
        return {candidate_id: values.get(candidate_id, 0.0) for candidate_id in registry}

    return scorer


def test_registry_covers_every_analysis_in_both_languages():
    groups = {candidate_id.split(":", 1)[0] for candidate_id in EXAMPLE_REGISTRY}
    assert groups == {item.value for item in DomainAnalysis} | {"DOMAIN_OTHER", "CONTRAST"}
    assert set(DOMAIN_OF) == set(DomainAnalysis)
    for analysis, examples in DOMAIN_EXAMPLES.items():
        assert len(examples) >= 4, analysis
        assert len(set(examples)) == len(examples), analysis


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("how much traffic did 10.0.0.5 generate?", ("10.0.0.5",)),
        ("traffic of (192.0.2.10), please", ("192.0.2.10",)),
        ("who talked to 192.0.2.10.", ("192.0.2.10",)),
        ("peers of fe80:0000:0000:0000:0000:0000:0000:0001?", ("fe80::1",)),
        ("compare 10.0.0.5 and 10.0.0.6 and 10.0.0.5", ("10.0.0.5", "10.0.0.6")),
        ("incident 5333 in the last 7 days", ()),
        ("what about :: or 1.2", ()),
    ],
)
def test_ip_literals(question, expected):
    assert domain_router.ip_literals(question) == expected


def test_addresses_are_replaced_for_routing_and_removed_for_dates():
    assert (
        domain_router.address_neutral_question("quanto traffico ha generato 10.0.0.5 oggi?", "it")
        == "quanto traffico ha generato questo indirizzo IP oggi?"
    )
    assert domain_router.without_addresses("traffic of 10.0.0.5 yesterday") == "traffic of yesterday"


def test_router_without_question_vector_does_nothing():
    router = DomainQuestionRouter(scorer=scorer_for(TOP_TALKERS=0.99))
    assert router.route("which IP generates most traffic?", question_vector=()).kind == "not_domain"


@pytest.mark.parametrize(
    ("scores", "kind"),
    [
        ({"TOP_TALKERS": 0.55, "CONTRAST": 0.1}, "not_domain"),
        ({"TOP_TALKERS": 0.8, "CONTRAST": 0.75}, "not_domain"),
        ({"TOP_TALKERS": 0.8, "CONTRAST": 0.5}, "answer"),
    ],
)
def test_router_needs_similarity_and_margin_over_other_analyses(scores, kind):
    router = DomainQuestionRouter(scorer=scorer_for(**scores))
    decision = router.route("which IP generates most traffic?", question_vector=VECTOR)
    assert decision.kind == kind
    if kind == "answer":
        assert decision.analysis is DomainAnalysis.TOP_TALKERS
        assert decision.domain is Domain.NETWORK
        assert decision.question_vector == VECTOR


def test_analysis_is_chosen_by_its_two_closest_examples():
    # One talkers example is closest, but two exposure examples are close together.
    router = DomainQuestionRouter(
        scorer=scorer_by_example(
            {
                "TOP_TALKERS:0": 0.80,
                "TOP_TALKERS:1": 0.60,
                "EXPOSED_ASSETS:0": 0.79,
                "EXPOSED_ASSETS:1": 0.78,
                "CONTRAST:0": 0.5,
            }
        )
    )
    decision = router.route("quale host è più esposto?", question_vector=VECTOR)
    assert decision.analysis is DomainAnalysis.EXPOSED_ASSETS
    assert decision.domain_score == pytest.approx(0.80)


def test_router_reencodes_questions_with_an_address():
    encoded = []

    def encoder(text):
        encoded.append(text)
        return VECTOR

    router = DomainQuestionRouter(
        scorer=scorer_for(TOP_TALKERS=0.8, CONTRAST=0.3),
        encoder=encoder,
    )
    decision = router.route(
        "how much traffic did 10.0.0.5 generate?",
        question_vector=VECTOR,
        language="en",
    )

    assert encoded == ["how much traffic did this IP address generate?"]
    assert (decision.analysis, decision.ip) == (DomainAnalysis.IP_ACTIVITY, "10.0.0.5")


@pytest.mark.parametrize(
    ("group", "analysis"),
    [
        ("TOP_NAMES", DomainAnalysis.IP_NAMES),
        ("ALERT_IPS", DomainAnalysis.IP_ACTIVITY),
        ("EXPOSED_ASSETS", DomainAnalysis.ASSET_EXPOSURE),
        ("TOP_VULNERABILITIES", DomainAnalysis.ASSET_EXPOSURE),
    ],
)
def test_questions_with_an_address_go_to_the_single_address_analysis(group, analysis):
    router = DomainQuestionRouter(
        scorer=scorer_for(**{group: 0.8, "CONTRAST": 0.3}),
        encoder=lambda _text: VECTOR,
    )
    decision = router.route("about 10.0.0.5", question_vector=VECTOR)
    assert (decision.analysis, decision.ip) == (analysis, "10.0.0.5")


def test_platform_questions_keep_their_analysis_with_an_address():
    router = DomainQuestionRouter(
        scorer=scorer_for(PLATFORM_GUIDE=0.8, CONTRAST=0.3),
        encoder=lambda _text: VECTOR,
    )
    decision = router.route("how do I scan 10.0.0.0/24?", question_vector=VECTOR)
    assert decision.analysis is DomainAnalysis.PLATFORM_GUIDE


def test_network_address_questions_without_an_address_ask_for_it():
    router = DomainQuestionRouter(scorer=scorer_for(IP_ACTIVITY=0.8, CONTRAST=0.3))
    decision = router.route("who did this host talk to?", question_vector=VECTOR)
    assert (decision.kind, decision.unsupported_reason) == ("unsupported", "missing_address")


def test_asset_questions_without_an_address_are_resolved_by_host_name():
    router = DomainQuestionRouter(scorer=scorer_for(ASSET_EXPOSURE=0.8, CONTRAST=0.3))
    decision = router.route("which vulnerabilities does WS-FIN-014 have?", question_vector=VECTOR)
    assert (decision.kind, decision.analysis, decision.ip) == (
        "answer",
        DomainAnalysis.ASSET_EXPOSURE,
        None,
    )


def test_router_recognises_questions_it_cannot_answer():
    router = DomainQuestionRouter(
        scorer=scorer_for(DOMAIN_OTHER=0.85, TOP_TALKERS=0.7, CONTRAST=0.4)
    )
    decision = router.route("why did the traffic spike?", question_vector=VECTOR)
    assert (decision.kind, decision.unsupported_reason) == ("unsupported", "other_question")


def test_router_prefers_an_analysis_when_unsupported_examples_are_barely_closer():
    router = DomainQuestionRouter(
        scorer=scorer_for(DOMAIN_OTHER=0.73, TOP_TALKERS=0.7, CONTRAST=0.4)
    )
    assert router.route("traffic today", question_vector=VECTOR).kind == "answer"


def test_warm_encodes_the_example_registry():
    seen = []
    router = DomainQuestionRouter(
        scorer=lambda vector, registry: seen.append((len(vector), len(registry))) or {}
    )
    assert router.warm() is True
    assert seen == [(768, len(EXAMPLE_REGISTRY))]

    def failing(_vector, _registry):
        raise RuntimeError("model missing")

    assert DomainQuestionRouter(scorer=failing).warm() is False


def test_domain_routing_is_semantic_not_lexical():
    for relative in ("services/assistant/domain_router.py",):
        syntax = ast.parse(Path(relative).read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(syntax)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            node.module
            for node in ast.walk(syntax)
            if isinstance(node, ast.ImportFrom)
        }
        assert "re" not in imported
        keyword_tests = [
            node
            for node in ast.walk(syntax)
            if isinstance(node, ast.Compare)
            and any(isinstance(operator, (ast.In, ast.NotIn)) for operator in node.ops)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
        ]
        assert keyword_tests == []
