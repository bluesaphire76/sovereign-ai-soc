from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import exposure_models  # noqa: F401 - registers the tables
from exposure_models import ExposureAsset, ExposureFinding, ExposureService
from models import Base
from schemas.assistant import AssistantQueryRequest
from services.assistant import domain_answers, narration, network, orchestrator, platform_answers
from services.assistant.analytics.general_soc import GeneralSocPlanDecision, GeneralSocSourcePlan
from services.assistant.domain_answers import answer_domain_question, build_domain_response, definition_id
from services.assistant.domain_result import DomainResult
from services.assistant.domain_router import NOT_DOMAIN, DomainAnalysis, DomainDecision
from services.assistant.exposure_answers import exposure_result, resolve_asset
from services.assistant.narration import NarrationOutcome
from services.assistant.orchestrator import AssistantSettings, run_assistant_query
from services.assistant.v3.contracts import AnalyticalTimeWindow, AnswerIntent, IntentSelection


NOW = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
VECTOR = tuple([0.1] * 768)


def payload(message):
    return AssistantQueryRequest(message=message, scope="global")


# ---------------------------------------------------------------- network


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
        "top talkers", now=NOW, parser=FakeParser(), temporal_resolver=FakeResolver(None)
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
    [(532, "en", "532 B"), (14_846_172_623, "en", "14.8 GB"), (3_581_000, "it", "3,6 MB")],
)
def test_byte_format(value, language, text):
    assert network.format_bytes(value, language) == text


def test_counts_use_the_singular_for_one():
    assert network.counted(1, "signature", "en") == "1 distinct signature"
    assert network.counted(12, "signature", "en") == "12 distinct signatures"
    assert network.counted(1, "open_vulnerability", "it") == "1 vulnerabilità aperta"
    assert network.counted(18940, "connection", "it") == "18.940 connessioni"


def install_network_queries(monkeypatch, *, latest=NOW):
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


def test_network_result_has_answer_list_facts_and_limitations(monkeypatch):
    calls = install_network_queries(monkeypatch)
    result = network.network_result(
        question="which ip address generate more traffic ?",
        analysis=DomainAnalysis.TOP_TALKERS,
        ip=None,
        language="en",
        db=object(),
        now=NOW,
        parser=FakeParser(),
        temporal_resolver=FakeResolver(None),
    )
    assert "10.0.0.5 (private): 14.8 GB (14.7 GB sent, 105.5 MB received)" in result.answer
    assert "2. 10.0.0.6 (private): 1.0 KB, 1 connection" in result.findings
    assert result.facts["results"][0]["traffic"] == "14.8 GB"
    assert result.facts["sensors"] == ["sensor-a", "sensor-b"]
    assert any("last 24 hours" in item for item in result.limitations)
    assert result.sources[0].url == "/network-events"
    assert calls["top_talkers"]["start"] == NOW - timedelta(hours=24)
    assert result.narrate is True


def test_network_result_reports_an_import_delay_in_italian(monkeypatch):
    install_network_queries(monkeypatch, latest=NOW - timedelta(hours=3))
    result = network.network_result(
        question="quale indirizzo ip genera più traffico?",
        analysis=DomainAnalysis.TOP_TALKERS,
        ip=None,
        language="it",
        db=object(),
        now=NOW,
        parser=FakeParser(),
        temporal_resolver=FakeResolver(None),
    )
    assert result.answer.startswith("Nel periodo 14.01.2026 13:00 – 15.01.2026 13:00,")
    assert "14,8 GB" in result.answer
    assert any("L'ultimo evento di rete importato" in item for item in result.limitations)


# ---------------------------------------------------------------- exposure


@pytest.fixture()
def exposure_db():
    engine = create_engine("sqlite://")
    tables = [table for name, table in Base.metadata.tables.items() if name.startswith("exposure_")]
    Base.metadata.create_all(engine, tables=tables)
    session = sessionmaker(bind=engine, autoflush=False)()

    def asset(ip, name, risk, band, open_findings, kev, **extra):
        item = ExposureAsset(
            ip=ip,
            hostname=name,
            risk_score=risk,
            risk_band=band,
            open_findings=open_findings,
            kev_findings=kev,
            criticality="HIGH",
            last_scanned_at=datetime.now(timezone.utc),
            **extra,
        )
        session.add(item)
        session.flush()
        return item

    def finding(asset, cve, risk, band, cvss, kev=False, status="OPEN"):
        session.add(
            ExposureFinding(
                fingerprint=f"{asset.id}:{cve}",
                asset_id=asset.id,
                source="scan",
                confidence="version_match",
                cve_id=cve,
                title=f"{cve} in a service",
                cvss_score=cvss,
                epss_score=0.5,
                kev=kev,
                risk_score=risk,
                risk_band=band,
                status=status,
            )
        )

    web = asset("10.0.0.10", "web-01", 95, "CRITICAL", 2, 1)
    finding(web, "CVE-2026-0001", 95, "CRITICAL", 9.8, kev=True)
    finding(web, "CVE-2026-0002", 60, "HIGH", 7.5)
    finding(web, "CVE-2026-0003", 99, "CRITICAL", 9.9, status="FIXED")
    desk = asset("10.0.0.20", "WS-FIN-014", 70, "HIGH", 1, 0)
    finding(desk, "CVE-2026-0004", 70, "HIGH", 8.0)
    asset("10.0.0.30", "printer", 0, "LOW", 0, 0)
    asset("10.0.0.40", "excluded-host", 99, "CRITICAL", 3, 1, excluded=True)
    session.add(
        ExposureService(asset_id=web.id, protocol="tcp", port=22, service_name="ssh", product="OpenSSH", version="9.0")
    )
    session.commit()
    yield session
    session.close()


def test_exposed_assets_rank_hosts_by_risk_and_skip_excluded(exposure_db):
    result = exposure_result(
        question="which host is most exposed?",
        analysis=DomainAnalysis.EXPOSED_ASSETS,
        ip=None,
        language="en",
        db=exposure_db,
    )
    assert result.answer.startswith("The most exposed host is web-01 (10.0.0.10), with risk 95")
    assert "1 critical and 1 in the KEV catalog" in result.answer
    assert "CVE-2026-0001" in result.answer
    hosts = [row["host"] for row in result.facts["results"]]
    assert hosts == ["web-01 (10.0.0.10)", "WS-FIN-014 (10.0.0.20)"]
    assert result.facts["results"][0]["critical"] == 1
    assert result.sources[0].url == "/exposure/assets"


def test_top_vulnerabilities_list_open_findings_only(exposure_db):
    result = exposure_result(
        question="quali sono le vulnerabilità più gravi?",
        analysis=DomainAnalysis.TOP_VULNERABILITIES,
        ip=None,
        language="it",
        db=exposure_db,
    )
    cves = [row["cve"] for row in result.facts["results"]]
    assert cves == ["CVE-2026-0001", "CVE-2026-0004", "CVE-2026-0002"]
    assert "nel catalogo KEV della CISA" in result.answer
    assert result.facts["results"][0]["cvss"] == "9,8"


def test_exposure_summary_counts_open_findings(exposure_db):
    result = exposure_result(
        question="how exposed are we?",
        analysis=DomainAnalysis.EXPOSURE_SUMMARY,
        ip=None,
        language="en",
        db=exposure_db,
    )
    assert result.facts["open_vulnerabilities"]["total"] == 3
    assert result.facts["open_vulnerabilities"]["in_cisa_kev"] == 1


def test_asset_exposure_by_address_or_name(exposure_db):
    by_address = exposure_result(
        question="vulnerabilities of 10.0.0.10",
        analysis=DomainAnalysis.ASSET_EXPOSURE,
        ip="10.0.0.10",
        language="en",
        db=exposure_db,
    )
    assert by_address.facts["host"]["name"] == "web-01"
    assert by_address.facts["open_services"] == [
        {"port": "22/tcp", "service": "ssh", "product": "OpenSSH 9.0"}
    ]
    assert resolve_asset(exposure_db, "which vulnerabilities does ws-fin-014 have?", None).ip == "10.0.0.20"

    missing = exposure_result(
        question="vulnerabilities of the coffee machine",
        analysis=DomainAnalysis.ASSET_EXPOSURE,
        ip=None,
        language="it",
        db=exposure_db,
    )
    assert missing.narrate is False
    assert "Non trovo" in missing.answer


# ---------------------------------------------------------------- platform


def test_platform_status_lists_the_checks_that_are_not_ok():
    result = platform_answers.platform_status_result(
        language="it",
        health_provider=lambda: {
            "status": "WARN",
            "checked_at": "2026-01-15T12:00:00Z",
            "components": [
                {"component": "api", "status": "OK", "message": "ok"},
                {"component": "cloudflare_tunnel", "status": "WARN", "message": "not active"},
            ],
        },
    )
    assert result.answer == "La piattaforma è in stato WARN; controlli non OK: 1 su 2."
    assert result.findings == "- cloudflare tunnel: WARN – not active"
    assert result.facts["checks_ok"] == ["api"]
    assert result.sources[0].url == "/health"


def test_documentation_is_split_into_sections_outside_code_blocks():
    markdown = (
        "# User Guide\n\nIntro text that is long enough to be kept as a section of its own.\n\n"
        "## Health\n\nHealth shows the state of every component of the platform and more.\n\n"
        "```\n# not a heading inside code\n```\n\n"
        "### Short\n\ntiny\n"
    )
    sections = platform_answers.split_sections("docs/product/user-guide.md", markdown)
    assert [section.title for section in sections] == ["User Guide", "User Guide › Health"]
    assert "# not a heading inside code" in sections[1].text


def test_documentation_files_skip_version_notes():
    files = platform_answers.documentation_files()
    names = {path.name for path in files}
    assert "user-guide.md" in names
    assert not any(name.startswith("v0.") for name in names)


def test_platform_guide_cites_the_closest_sections():
    sections = [
        platform_answers.DocumentationSection("a#0", "docs/a.md", "Guide", "Scans", "How to run a scan " * 10),
        platform_answers.DocumentationSection("a#1", "docs/a.md", "Guide", "Users", "How to add users " * 10),
    ]
    documentation = platform_answers.PlatformDocumentation(
        sections=sections,
        scorer=lambda _vector, registry: {"a#0": 0.8, "a#1": 0.35},
    )
    result = platform_answers.platform_guide_result(
        question_vector=VECTOR, language="en", documentation=documentation
    )
    assert [source.label for source in result.sources] == ["Guide › Scans", "Guide › Users"]
    assert result.answer.startswith('From the documentation, "Guide › Scans"')
    assert [item["source"] for item in result.facts["sections"]] == ["S1", "S2"]

    nothing = platform_answers.platform_guide_result(
        question_vector=VECTOR,
        language="en",
        documentation=platform_answers.PlatformDocumentation(
            sections=sections, scorer=lambda _vector, registry: {"a#0": 0.1, "a#1": 0.1}
        ),
    )
    assert nothing.narrate is False and nothing.sources == []


# ---------------------------------------------------------------- narration


def test_digit_runs_ignore_number_formatting():
    assert narration.digit_runs("14.8 GB, 18,940 connections at 11:12 on 10.0.0.5") == {
        "148",
        "18940",
        "1112",
        "10005",
    }
    assert narration.digit_runs("CVE-2026-1234") == {"20261234"}


def test_grounding_accepts_values_from_the_facts_only():
    facts = 'traffic "14.8 GB", connections "18,940", period "11.12.2026 11:12", CVE-2026-1234'
    assert narration.grounding_violations("14.8 GB over 18.940 connections since 11 December 2026", facts) == []
    assert narration.grounding_violations("about 15 GB, CVE-2026-1235, 3 hosts", facts) == [
        "15",
        "20261235",
    ]


def make_result(**overrides):
    values = {
        "analysis": DomainAnalysis.TOP_TALKERS,
        "answer": "10.0.0.5 generated 14.8 GB.",
        "findings": "1. 10.0.0.5: 14.8 GB",
        "limitations": ["Each connection is counted once."],
        "facts": {"results": [{"address": "10.0.0.5", "traffic": "14.8 GB"}]},
        "sources": [network.NETWORK_SOURCE],
        "result_count": 1,
        "entity": "NETWORK_IP",
        "operation": "TOP_K",
    }
    values.update(overrides)
    return DomainResult(**values)


def generator_returning(text=None, **fields):
    calls = []

    def generator(**kwargs):
        calls.append(kwargs)
        return {"text": text, "generation_ms": 1200, "finish_reason": "stop", **fields}

    generator.calls = calls
    return generator


def run_narration(generator, result=None):
    return narration.narrate(
        question="which ip generates most traffic?",
        result=result or make_result(),
        language="en",
        generator=generator,
        timeout_seconds=30,
        max_output_tokens=900,
        request_id="request-1",
    )


def test_narration_passes_when_every_value_comes_from_the_facts():
    generator = generator_returning("The busiest address was 10.0.0.5 with 14.8 GB of traffic.")
    outcome = run_narration(generator)
    assert outcome.status == "passed"
    assert outcome.generation_ms == 1200
    call = generator.calls[0]
    assert call["output_schema"] == "text_v1"
    assert call["max_visible_tokens"] == 900
    assert "FACTS:" in call["messages"][1]["content"]
    assert "English" in call["messages"][0]["content"]


@pytest.mark.parametrize(
    ("text", "fields", "status", "reason"),
    [
        ("10.0.0.5 sent about 15 GB.", {}, "rejected", "ungrounded_values"),
        ("See [S3] for 10.0.0.5.", {}, "rejected", "unknown_source"),
        ("Here are the FACTS: 10.0.0.5", {}, "rejected", "instruction_leak"),
        ("10.0.0.5 generated", {"finish_reason": "length"}, "rejected", "truncated_output"),
        ("", {}, "rejected", "empty_output"),
        (None, {"safe_error": "generation_timeout"}, "failed", "generation_timeout"),
    ],
)
def test_narration_is_rejected_or_failed(text, fields, status, reason):
    outcome = run_narration(generator_returning(text, **fields))
    assert (outcome.status, outcome.reason) == (status, reason)


def test_narration_is_skipped_without_facts():
    generator = generator_returning("unused")
    outcome = run_narration(generator, make_result(facts={}, narrate=False))
    assert outcome.status == "skipped"
    assert generator.calls == []


# ---------------------------------------------------------------- responses


def test_narrated_response_keeps_the_computed_list():
    response = build_domain_response(
        payload=payload("which ip generates most traffic?"),
        result=make_result(),
        outcome=NarrationOutcome(status="passed", text="10.0.0.5 led with 14.8 GB.", provider_generations=1),
        language="en",
        total_latency_ms=10,
    )
    assert (response.status, response.generation_kind) == ("ok", "model")
    assert response.answer == "10.0.0.5 led with 14.8 GB."
    assert response.blocks[1].text == "1. 10.0.0.5: 14.8 GB"
    assert response.metadata.grounding_validation == "passed"
    assert response.metadata.analytics_definition_id == "network_top_talkers"
    assert any("written by the AI model" in item for item in response.limitations)


def test_rejected_narration_shows_the_computed_answer():
    response = build_domain_response(
        payload=payload("which ip generates most traffic?"),
        result=make_result(),
        outcome=NarrationOutcome(status="rejected", reason="ungrounded_values", provider_generations=1),
        language="en",
        total_latency_ms=10,
    )
    assert (response.status, response.generation_kind) == ("ok", "deterministic_analytics")
    assert response.answer == "10.0.0.5 generated 14.8 GB."
    assert response.metadata.fallback_reason == "grounding_validation_failed"
    assert response.metadata.provider_generation_count == 1


def test_documentation_without_the_model_is_a_fallback():
    response = build_domain_response(
        payload=payload("how do I run a scan?"),
        result=make_result(analysis=DomainAnalysis.PLATFORM_GUIDE, provenance="reference_knowledge"),
        outcome=NarrationOutcome(status="failed", reason="GatewayUnavailable", provider_generations=1),
        language="en",
        total_latency_ms=10,
    )
    assert (response.status, response.generation_kind) == ("fallback", "deterministic_fallback")
    assert response.metadata.fallback_reason == "gateway_unavailable"


@pytest.mark.parametrize(
    ("analysis", "identifier"),
    [
        (DomainAnalysis.TOP_TALKERS, "network_top_talkers"),
        (DomainAnalysis.EXPOSED_ASSETS, "exposure_exposed_assets"),
        (DomainAnalysis.EXPOSURE_SUMMARY, "exposure_summary"),
        (DomainAnalysis.PLATFORM_STATUS, "platform_status"),
    ],
)
def test_definition_ids(analysis, identifier):
    assert definition_id(analysis) == identifier


def test_unsupported_domain_question_lists_what_can_be_asked():
    response = answer_domain_question(
        payload=payload("who did this host talk to?"),
        decision=DomainDecision(kind="unsupported", unsupported_reason="missing_address"),
        response_language="en",
        db_factory=lambda: pytest.fail("no query for an unsupported question"),
        generator=lambda **_kwargs: pytest.fail("no model for an unsupported question"),
        narration_enabled=True,
        narration_max_output_tokens=900,
        timeout_seconds=45,
        request_id="request-1",
        request_started=0.0,
        clock=lambda: 0.0,
    )
    assert response.metadata.fallback_reason == "global_domain_query_unsupported"
    assert response.answer.startswith("Which IP address do you mean?")
    assert "Exposure:" in response.answer


# ---------------------------------------------------------------- orchestrator


class ClosingDb:
    closed = False

    def close(self):
        self.closed = True


class StaticGeneralRouter:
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
            query_embedding=VECTOR,
        )


class StaticDomainRouter:
    def __init__(self, decision=None, error=None):
        self.decision = decision
        self.error = error
        self.calls = []

    def route(self, question, *, question_vector, language):
        self.calls.append((question, question_vector, language))
        if self.error:
            raise self.error
        return self.decision


def run(message, *, router, generator=None, settings=None):
    return run_assistant_query(
        payload(message),
        settings=settings or AssistantSettings(enabled=True, response_architecture="v3_2"),
        db_factory=ClosingDb,
        general_soc_router=StaticGeneralRouter(),
        domain_router=router,
        intent_router=SimpleNamespace(),
        focus_router=SimpleNamespace(),
        generator=generator or (lambda **_kwargs: pytest.fail("the model must not be called")),
    )


def test_orchestrator_answers_domain_questions_with_the_model(monkeypatch):
    install_network_queries(monkeypatch)
    monkeypatch.setattr(
        network, "resolve_window", lambda *_args, **_kwargs: (NOW - timedelta(hours=24), NOW, False)
    )
    router = StaticDomainRouter(DomainDecision(kind="answer", analysis=DomainAnalysis.TOP_TALKERS))
    generator = generator_returning("L'indirizzo 10.0.0.5 ha generato 14,8 GB.")

    response = run("quale indirizzo ip genera più traffico?", router=router, generator=generator)

    assert response.generation_kind == "model"
    assert router.calls == [("quale indirizzo ip genera più traffico?", VECTOR, "it")]
    assert "Italian" in generator.calls[0]["messages"][0]["content"]


def test_orchestrator_can_disable_narration(monkeypatch):
    install_network_queries(monkeypatch)
    monkeypatch.setattr(
        network, "resolve_window", lambda *_args, **_kwargs: (NOW - timedelta(hours=24), NOW, False)
    )
    router = StaticDomainRouter(DomainDecision(kind="answer", analysis=DomainAnalysis.TOP_TALKERS))
    response = run(
        "which ip generates most traffic?",
        router=router,
        settings=AssistantSettings(
            enabled=True, response_architecture="v3_2", domain_narration_enabled=False
        ),
    )
    assert response.generation_kind == "deterministic_analytics"
    assert response.metadata.provider_generation_count == 0


def test_orchestrator_keeps_the_existing_path_for_other_questions():
    response = run("What is the weather today?", router=StaticDomainRouter(NOT_DOMAIN))
    assert response.metadata.fallback_reason == "global_query_unsupported"


def test_orchestrator_ignores_domain_routing_failures():
    response = run(
        "What is the weather today?",
        router=StaticDomainRouter(error=RuntimeError("encoder unavailable")),
    )
    assert response.metadata.fallback_reason == "global_query_unsupported"


def test_orchestrator_reports_domain_query_failures(monkeypatch):
    def failing_answer(**_kwargs):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(orchestrator, "answer_domain_question", failing_answer)
    router = StaticDomainRouter(DomainDecision(kind="answer", analysis=DomainAnalysis.TOP_TALKERS))
    response = run("which IP generates most traffic?", router=router)
    assert response.metadata.fallback_reason == "global_analytics_execution_failed"


@pytest.mark.parametrize(
    ("message", "language"),
    [
        ("quanto traffico ha generato 10.0.0.5 oggi?", "it"),
        ("ci sono problemi nella piattaforma?", "it"),
        ("quale host è più esposto?", "it"),
        ("how much traffic did 10.0.0.5 generate today?", "en"),
        ("is everything working on the platform?", "en"),
    ],
)
def test_response_language(message, language):
    assert orchestrator._response_language(message) == language


def test_domain_answers_module_does_not_call_the_model_for_unsupported_answers():
    assert domain_answers.unsupported_domain_response(
        payload=payload("x"),
        reason="other_question",
        response_language="it",
        request_started=0.0,
        clock=lambda: 0.0,
    ).metadata.provider_generation_count == 0


def test_a_host_without_a_name_is_shown_by_address_once():
    from services.assistant.exposure_answers import _public_host

    assert _public_host({"name": "10.0.0.9", "ip": "10.0.0.9"}) == "10.0.0.9"
    assert _public_host({"name": "web-01", "ip": "10.0.0.10"}) == "web-01 (10.0.0.10)"
