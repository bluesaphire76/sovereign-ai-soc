import ast
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from schemas.assistant import AssistantQueryRequest
from services.assistant import network
from services.assistant import orchestrator
from services.assistant.analytics.general_soc import (
    GeneralSocPlanDecision,
    GeneralSocSourcePlan,
)
from services.assistant.network import (
    EXAMPLE_REGISTRY,
    NetworkAnalysis,
    NetworkQuestionDecision,
    NetworkQuestionRouter,
)
from services.assistant.orchestrator import AssistantSettings, run_assistant_query
from services.assistant.v3.contracts import AnalyticalTimeWindow, AnswerIntent, IntentSelection


NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
VECTOR = tuple([0.1] * 768)


def scorer_for(**group_scores):
    """A registry scorer giving every example of a group the same similarity."""

    def scorer(_vector, registry):
        return {
            candidate_id: group_scores.get(candidate_id.split(":", 1)[0], 0.0)
            for candidate_id in registry
        }

    return scorer


def test_registry_covers_every_routed_analysis_and_both_languages():
    groups = {candidate_id.split(":", 1)[0] for candidate_id in EXAMPLE_REGISTRY}
    assert groups == {item.value for item in NetworkAnalysis} | {"NETWORK_OTHER", "CONTRAST"}
    for analysis, examples in network.NETWORK_EXAMPLES.items():
        assert len(examples) >= 4, analysis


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
    assert network.ip_literals(question) == expected


def test_addresses_are_replaced_for_routing_and_removed_for_dates():
    assert (
        network.address_neutral_question("quanto traffico ha generato 10.0.0.5 oggi?", "it")
        == "quanto traffico ha generato questo indirizzo IP oggi?"
    )
    assert network._without_addresses("traffic of 10.0.0.5 yesterday") == "traffic of yesterday"


def test_router_without_question_vector_does_nothing():
    router = NetworkQuestionRouter(scorer=scorer_for(TOP_TALKERS=0.99))
    assert router.route("which IP generates most traffic?", question_vector=()).kind == "not_network"


@pytest.mark.parametrize(
    ("scores", "kind"),
    [
        ({"TOP_TALKERS": 0.55, "CONTRAST": 0.1}, "not_network"),
        ({"TOP_TALKERS": 0.8, "CONTRAST": 0.75}, "not_network"),
        ({"TOP_TALKERS": 0.8, "CONTRAST": 0.5}, "answer"),
    ],
)
def test_router_needs_similarity_and_margin_over_other_analyses(scores, kind):
    router = NetworkQuestionRouter(scorer=scorer_for(**scores))
    decision = router.route("which IP generates most traffic?", question_vector=VECTOR)
    assert decision.kind == kind
    if kind == "answer":
        assert decision.analysis is NetworkAnalysis.TOP_TALKERS


def test_router_selects_the_best_analysis():
    router = NetworkQuestionRouter(
        scorer=scorer_for(TOP_TALKERS=0.7, ALERT_IPS=0.9, CONTRAST=0.4)
    )
    decision = router.route("which IP has the most IDS alerts?", question_vector=VECTOR)
    assert (decision.kind, decision.analysis) == ("answer", NetworkAnalysis.ALERT_IPS)


def test_router_reencodes_questions_with_an_address():
    encoded = []

    def encoder(text):
        encoded.append(text)
        return VECTOR

    router = NetworkQuestionRouter(
        scorer=scorer_for(TOP_TALKERS=0.8, CONTRAST=0.3),
        encoder=encoder,
    )
    decision = router.route(
        "how much traffic did 10.0.0.5 generate?",
        question_vector=VECTOR,
        language="en",
    )

    assert encoded == ["how much traffic did this IP address generate?"]
    assert (decision.analysis, decision.ip) == (NetworkAnalysis.IP_ACTIVITY, "10.0.0.5")


def test_router_maps_name_questions_with_an_address_to_names_of_that_client():
    router = NetworkQuestionRouter(
        scorer=scorer_for(TOP_NAMES=0.8, CONTRAST=0.3),
        encoder=lambda _text: VECTOR,
    )
    decision = router.route("which domains did 10.0.0.5 request?", question_vector=VECTOR)
    assert (decision.analysis, decision.ip) == (NetworkAnalysis.IP_NAMES, "10.0.0.5")


def test_router_asks_for_the_address_of_single_address_questions():
    router = NetworkQuestionRouter(scorer=scorer_for(IP_ACTIVITY=0.8, CONTRAST=0.3))
    decision = router.route("who did this host talk to?", question_vector=VECTOR)
    assert (decision.kind, decision.unsupported_reason) == ("unsupported", "missing_address")


def test_router_recognises_network_questions_it_cannot_answer():
    router = NetworkQuestionRouter(
        scorer=scorer_for(NETWORK_OTHER=0.85, TOP_TALKERS=0.7, CONTRAST=0.4)
    )
    decision = router.route("why did the traffic spike?", question_vector=VECTOR)
    assert (decision.kind, decision.unsupported_reason) == ("unsupported", "other_question")


def test_router_prefers_an_analysis_when_unsupported_examples_are_barely_closer():
    router = NetworkQuestionRouter(
        scorer=scorer_for(NETWORK_OTHER=0.73, TOP_TALKERS=0.7, CONTRAST=0.4)
    )
    assert router.route("traffic today", question_vector=VECTOR).kind == "answer"


class FakeParser:
    def parse(self, text):
        return SimpleNamespace(text=text)


class FakeResolver:
    def __init__(self, window=None, error=None):
        self.window = window
        self.error = error
        self.texts = []

    def resolve(self, text, **_kwargs):
        self.texts.append(text)
        if self.error:
            raise self.error
        return SimpleNamespace(current=self.window)


def window(start, end):
    return AnalyticalTimeWindow(
        start_utc=start.isoformat().replace("+00:00", "Z"),
        end_utc=end.isoformat().replace("+00:00", "Z"),
        resolution="TEST",
    )


def test_window_defaults_to_the_last_24_hours():
    start, end, explicit = network.resolve_window(
        "top talkers",
        now=NOW,
        parser=FakeParser(),
        temporal_resolver=FakeResolver(None),
    )
    assert (start, end, explicit) == (NOW - timedelta(hours=24), NOW, False)


def test_window_uses_the_period_and_clamps_it_to_the_retention():
    resolver = FakeResolver(window(NOW - timedelta(days=90), NOW + timedelta(days=1)))
    start, end, explicit = network.resolve_window(
        "traffic of 10.0.0.5 in the last 90 days",
        now=NOW,
        parser=FakeParser(),
        temporal_resolver=resolver,
    )
    assert (start, end, explicit) == (NOW - timedelta(days=30), NOW, True)
    assert resolver.texts == ["traffic of in the last 90 days"]


def test_window_falls_back_when_parsing_fails():
    start, end, explicit = network.resolve_window(
        "top talkers yesterday",
        now=NOW,
        parser=FakeParser(),
        temporal_resolver=FakeResolver(error=RuntimeError("parser down")),
    )
    assert (end - start, explicit) == (timedelta(hours=24), False)


@pytest.mark.parametrize(
    ("value", "language", "text"),
    [
        (532, "en", "532 B"),
        (14_846_172_623, "en", "14.8 GB"),
        (3_581_000, "it", "3,6 MB"),
    ],
)
def test_byte_format(value, language, text):
    assert network.format_bytes(value, language) == text


def test_counts_use_the_singular_for_one():
    assert network.counted(1, "signature", "en") == "1 distinct signature"
    assert network.counted(12, "signature", "en") == "12 distinct signatures"
    assert network.counted(1, "connection", "it") == "1 connessione"
    assert network.counted(18940, "connection", "it") == "18.940 connessioni"


def install_fake_queries(monkeypatch, *, latest=NOW):
    calls = {}

    def record(name, result):
        def query(_db, **kwargs):
            calls[name] = kwargs
            return result

        return query

    monkeypatch.setattr(
        network.network_analytics,
        "top_talkers",
        record(
            "top_talkers",
            [
                {
                    "ip": "10.0.0.5",
                    "ip_scope": "private",
                    "total_bytes": 14_846_172_623,
                    "sent_bytes": 14_740_655_587,
                    "received_bytes": 105_517_036,
                    "flows": 708,
                },
                {
                    "ip": "10.0.0.6",
                    "ip_scope": "private",
                    "total_bytes": 1_000,
                    "sent_bytes": 400,
                    "received_bytes": 600,
                    "flows": 1,
                },
            ],
        ),
    )
    monkeypatch.setattr(
        network.network_analytics,
        "coverage",
        record(
            "coverage",
            {
                "events": 10,
                "flow_events": 8,
                "first_event": NOW - timedelta(hours=20),
                "last_event": latest,
                "sensors": ["sensor-a", "sensor-b"],
                "latest_event_overall": latest,
            },
        ),
    )
    return calls


class ClosingDb:
    closed = False

    def close(self):
        self.closed = True


def payload(message):
    return AssistantQueryRequest(message=message, scope="global")


def test_answer_is_computed_with_source_and_limitations(monkeypatch):
    calls = install_fake_queries(monkeypatch)
    db = ClosingDb()

    response = network.answer_network_question(
        payload=payload("which ip address generate more traffic ?"),
        decision=NetworkQuestionDecision(kind="answer", analysis=NetworkAnalysis.TOP_TALKERS),
        response_language="en",
        db_factory=lambda: db,
        request_started=0.0,
        clock=lambda: 0.25,
        now=NOW,
        parser=FakeParser(),
        temporal_resolver=FakeResolver(None),
    )

    assert response.status == "ok"
    assert response.generation_kind == "deterministic_analytics"
    assert response.metadata.provider_generation_count == 0
    assert response.metadata.analytics_definition_id == "network_top_talkers"
    assert response.metadata.analytics_result_count == 2
    assert response.metadata.total_latency_ms == 250
    assert "10.0.0.5 (private): 14.8 GB (14.7 GB sent, 105.5 MB received)" in response.answer
    assert "2. 10.0.0.6 (private): 1.0 KB, 1 connection" in response.blocks[1].text
    assert [source.url for source in response.sources] == ["/network-events"]
    assert all(block.source_ids == ["S1"] for block in response.blocks)
    assert any("last 24 hours" in item for item in response.limitations)
    assert any("sensor-a, sensor-b" in item for item in response.limitations)
    assert calls["top_talkers"]["start"] == NOW - timedelta(hours=24)
    assert db.closed


def test_answer_reports_an_import_delay_in_italian(monkeypatch):
    install_fake_queries(monkeypatch, latest=NOW - timedelta(hours=3))

    response = network.answer_network_question(
        payload=payload("quale indirizzo ip genera più traffico?"),
        decision=NetworkQuestionDecision(kind="answer", analysis=NetworkAnalysis.TOP_TALKERS),
        response_language="it",
        db_factory=ClosingDb,
        request_started=0.0,
        clock=lambda: 0.0,
        now=NOW,
        parser=FakeParser(),
        temporal_resolver=FakeResolver(None),
    )

    assert response.answer.startswith("Nel periodo 14.01.2026 13:00 – 15.01.2026 13:00")
    assert "14,8 GB" in response.answer
    assert any("L'ultimo evento di rete importato" in item for item in response.limitations)


def test_unsupported_network_question_explains_what_can_be_asked():
    response = network.answer_network_question(
        payload=payload("who did this host talk to?"),
        decision=NetworkQuestionDecision(kind="unsupported", unsupported_reason="missing_address"),
        response_language="en",
        db_factory=lambda: pytest.fail("no query for an unsupported question"),
        request_started=0.0,
        clock=lambda: 0.0,
    )

    assert response.status == "fallback"
    assert response.metadata.fallback_reason == "global_network_query_unsupported"
    assert response.answer.startswith("Which IP address do you mean?")
    assert "Network events" in response.answer


class StaticGeneralRouter:
    def __init__(self, embedding=VECTOR):
        self.embedding = embedding

    def route(self, question):
        del question
        return GeneralSocPlanDecision(
            accepted=False,
            source_plan=GeneralSocSourcePlan.UNSUPPORTED,
            intent_selection=IntentSelection(
                primary_intent=AnswerIntent.SUMMARY,
                confidence=0.2,
                routing_status="low_confidence",
                routing_ms=0.0,
            ),
            include_advisory=False,
            confidence=0.2,
            margin=0.0,
            candidates=(),
            query_embedding=self.embedding,
        )


class StaticNetworkRouter:
    def __init__(self, decision=None, error=None):
        self.decision = decision
        self.error = error
        self.calls = []

    def route(self, question, *, question_vector, language):
        self.calls.append((question, question_vector, language))
        if self.error:
            raise self.error
        return self.decision


SETTINGS = AssistantSettings(enabled=True, response_architecture="v3_2")


def run(message, *, general_router=None, network_router=None):
    return run_assistant_query(
        payload(message),
        settings=SETTINGS,
        db_factory=ClosingDb,
        general_soc_router=general_router or StaticGeneralRouter(),
        network_router=network_router,
        intent_router=SimpleNamespace(),
        focus_router=SimpleNamespace(),
        generator=lambda **_kwargs: pytest.fail("the model must not be called"),
    )


def test_orchestrator_answers_network_questions_before_the_unsupported_fallback(monkeypatch):
    install_fake_queries(monkeypatch)
    monkeypatch.setattr(
        network,
        "resolve_window",
        lambda *_args, **_kwargs: (NOW - timedelta(hours=24), NOW, False),
    )
    router = StaticNetworkRouter(
        NetworkQuestionDecision(kind="answer", analysis=NetworkAnalysis.TOP_TALKERS)
    )

    response = run("quale indirizzo ip genera più traffico?", network_router=router)

    assert response.generation_kind == "deterministic_analytics"
    assert router.calls == [("quale indirizzo ip genera più traffico?", VECTOR, "it")]


def test_orchestrator_keeps_the_existing_path_for_other_questions():
    router = StaticNetworkRouter(network.NOT_NETWORK)
    response = run("What is the weather today?", network_router=router)
    assert response.metadata.fallback_reason == "global_query_unsupported"


def test_orchestrator_ignores_network_routing_failures():
    router = StaticNetworkRouter(error=RuntimeError("encoder unavailable"))
    response = run("What is the weather today?", network_router=router)
    assert response.metadata.fallback_reason == "global_query_unsupported"


def test_orchestrator_reports_network_query_failures(monkeypatch):
    def failing_answer(**_kwargs):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(orchestrator, "answer_network_question", failing_answer)
    router = StaticNetworkRouter(
        NetworkQuestionDecision(kind="answer", analysis=NetworkAnalysis.TOP_TALKERS)
    )
    response = run("which IP generates most traffic?", network_router=router)
    assert response.metadata.fallback_reason == "global_analytics_execution_failed"


def test_network_questions_are_detected_in_italian():
    assert orchestrator._response_language("quanto traffico ha generato 10.0.0.5 oggi?") == "it"
    assert orchestrator._response_language("how much traffic did 10.0.0.5 generate today?") == "en"


def test_network_routing_is_semantic_not_lexical():
    syntax = ast.parse(Path("services/assistant/network.py").read_text(encoding="utf-8"))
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


def test_warm_encodes_the_example_registry():
    seen = []
    router = NetworkQuestionRouter(
        scorer=lambda vector, registry: seen.append((len(vector), len(registry))) or {}
    )
    assert router.warm() is True
    assert seen == [(768, len(EXAMPLE_REGISTRY))]

    def failing(_vector, _registry):
        raise RuntimeError("model missing")

    assert NetworkQuestionRouter(scorer=failing).warm() is False
