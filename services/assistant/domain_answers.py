"""Answers to global questions about network traffic, exposure and the platform.

`domain_router` recognises the question; this module computes the result from
the platform data, lets the model write the answer from that result
(`narration`), and builds the assistant response. The computed answer is
shown whenever the model is unavailable, disabled or its text fails the
grounding check.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Callable, get_args

from schemas.assistant import (
    AssistantFallbackReason,
    AssistantMetadata,
    AssistantQueryRequest,
    AssistantQueryResponse,
    AssistantResponseBlock,
    AssistantResponseLanguage,
)
from services.assistant.domain_result import DomainResult
from services.assistant.domain_router import DOMAIN_OF, Domain, DomainAnalysis, DomainDecision
from services.assistant.narration import SKIPPED, NarrationOutcome, narrate


logger = logging.getLogger(__name__)

_NARRATION_REASONS = {
    "ungrounded_values": "grounding_validation_failed",
    "unknown_source": "grounding_validation_failed",
    "instruction_leak": "invalid_visible_output",
    "empty_output": "invalid_visible_output",
    "output_too_long": "invalid_visible_output",
    "truncated_output": "invalid_visible_output",
}


def compute_domain_result(
    *,
    decision: DomainDecision,
    question: str,
    language: str,
    db_factory: Callable[[], Any],
    now: datetime | None = None,
    health_provider: Callable[[], Any] | None = None,
    documentation: Any = None,
    parser: Any = None,
    temporal_resolver: Any = None,
) -> DomainResult:
    analysis = decision.analysis
    if analysis is DomainAnalysis.PLATFORM_STATUS:
        from services.assistant.platform_answers import platform_status_result

        return platform_status_result(language=language, health_provider=health_provider)
    if analysis is DomainAnalysis.PLATFORM_GUIDE:
        from services.assistant.platform_answers import platform_guide_result

        return platform_guide_result(
            question_vector=decision.question_vector,
            language=language,
            documentation=documentation,
        )
    db = db_factory()
    try:
        if decision.domain is Domain.NETWORK:
            from services.assistant.network import network_result

            return network_result(
                question=question,
                analysis=analysis,
                ip=decision.ip,
                language=language,
                db=db,
                now=now,
                parser=parser,
                temporal_resolver=temporal_resolver,
            )
        from services.assistant.exposure_answers import exposure_result

        return exposure_result(
            question=question,
            analysis=analysis,
            ip=decision.ip,
            language=language,
            db=db,
        )
    finally:
        close = getattr(db, "close", None)
        if callable(close):
            close()


_KNOWN_FALLBACK_REASONS = frozenset(get_args(AssistantFallbackReason))


def _failure_reason(outcome: NarrationOutcome) -> str | None:
    """A fallback reason the response schema accepts, for a narration that failed."""
    if outcome.status == "rejected":
        return _NARRATION_REASONS.get(outcome.reason or "", "invalid_visible_output")
    if outcome.status == "failed":
        reason = str(outcome.reason or "")
        return reason if reason in _KNOWN_FALLBACK_REASONS else "gateway_unavailable"
    return None


def definition_id(analysis: DomainAnalysis) -> str:
    """For example network_top_talkers, exposure_exposed_assets, platform_status."""
    domain = DOMAIN_OF[analysis].value.lower()
    name = analysis.value.lower()
    return name if name.startswith(f"{domain}_") else f"{domain}_{name}"


def _narrated_note(language: str) -> str:
    if language == "it":
        return (
            "Il testo è scritto dal modello AI a partire dai dati calcolati; l'elenco riporta "
            "i valori esatti."
        )
    return "The text is written by the AI model from the computed data; the list shows the exact values."


def build_domain_response(
    *,
    payload: AssistantQueryRequest,
    result: DomainResult,
    outcome: NarrationOutcome,
    language: AssistantResponseLanguage,
    total_latency_ms: int,
) -> AssistantQueryResponse:
    source_ids = [source.source_id for source in result.sources]
    narrated = outcome.status == "passed" and bool(outcome.text)
    answer = outcome.text if narrated else result.answer
    blocks = [
        AssistantResponseBlock(
            kind="direct_answer",
            text=answer,
            source_ids=source_ids,
            provenance_classes=[result.provenance] if source_ids else [],
        )
    ]
    if result.findings:
        blocks.append(
            AssistantResponseBlock(
                kind="key_findings",
                text=result.findings,
                source_ids=source_ids,
                provenance_classes=[result.provenance] if source_ids else [],
            )
        )
    limitations = list(result.limitations)
    if narrated and result.findings:
        limitations.append(_narrated_note(language))

    documentation_only = result.analysis is DomainAnalysis.PLATFORM_GUIDE
    failure = _failure_reason(outcome)
    if narrated:
        generation_kind = "model"
        status = "ok"
        fallback_reason = None
    elif documentation_only:
        # Retrieved documentation is not a computed answer: without the model
        # the excerpt is a fallback.
        generation_kind = "deterministic_fallback"
        status = "fallback"
        fallback_reason = failure or (
            None if result.sources else "global_domain_query_unsupported"
        )
    else:
        generation_kind = "deterministic_analytics"
        status = "ok"
        fallback_reason = failure

    window_start = result.window_start
    window_end = result.window_end
    return AssistantQueryResponse(
        status=status,
        generation_kind=generation_kind,
        answer=answer,
        blocks=blocks,
        scope=payload.scope,
        sources=list(result.sources),
        limitations=limitations,
        metadata=AssistantMetadata(
            generation_kind=generation_kind,
            total_latency_ms=total_latency_ms,
            queue_wait_ms=outcome.queue_wait_ms,
            generation_ms=outcome.generation_ms,
            grounding_validation=(
                "passed"
                if narrated
                else "failed"
                if outcome.status == "rejected"
                else "not_run"
            ),
            fallback_reason=fallback_reason,
            response_language=language,
            source_count=len(result.sources),
            assistant_intent="EXPLAIN" if documentation_only else "FACT_LOOKUP",
            analysis_scope="GLOBAL",
            response_architecture="v3_2",
            provider_generation_count=outcome.provider_generations,
            finish_reason=outcome.finish_reason,
            analytics_operation=result.operation or None,
            analytics_entity=result.entity or None,
            analytics_definition_id=definition_id(result.analysis),
            analytics_result_count=result.result_count,
            analytics_window_start_utc=(
                window_start.astimezone(timezone.utc).isoformat(timespec="seconds")
                if window_start
                else None
            ),
            analytics_window_end_utc=(
                window_end.astimezone(timezone.utc).isoformat(timespec="seconds")
                if window_end
                else None
            ),
        ),
    )


def answer_domain_question(
    *,
    payload: AssistantQueryRequest,
    decision: DomainDecision,
    response_language: AssistantResponseLanguage,
    db_factory: Callable[[], Any],
    generator: Callable[..., dict[str, Any]],
    narration_enabled: bool,
    narration_max_output_tokens: int,
    timeout_seconds: float,
    request_id: str,
    request_started: float,
    clock: Callable[[], float],
    **compute_options: Any,
) -> AssistantQueryResponse:
    if decision.kind == "unsupported" or decision.analysis is None:
        return unsupported_domain_response(
            payload=payload,
            reason=decision.unsupported_reason or "other_question",
            response_language=response_language,
            request_started=request_started,
            clock=clock,
        )
    result = compute_domain_result(
        decision=decision,
        question=payload.message,
        language=response_language,
        db_factory=db_factory,
        **compute_options,
    )
    outcome = SKIPPED
    if narration_enabled:
        outcome = narrate(
            question=payload.message,
            result=result,
            language=response_language,
            generator=generator,
            timeout_seconds=timeout_seconds - (clock() - request_started),
            max_output_tokens=narration_max_output_tokens,
            request_id=request_id,
            clock=clock,
        )
    total_latency_ms = max(0, int((clock() - request_started) * 1000))
    logger.info(
        "assistant_domain_query request_id=%s analysis=%s narration=%s reason=%s "
        "violations=%s results=%s latency_ms=%s",
        request_id,
        result.analysis.value,
        outcome.status,
        outcome.reason,
        ",".join(outcome.violations),
        result.result_count,
        total_latency_ms,
    )
    return build_domain_response(
        payload=payload,
        result=result,
        outcome=outcome,
        language=response_language,
        total_latency_ms=total_latency_ms,
    )


_SUPPORTED_QUESTIONS = {
    "en": (
        "I can answer these questions from the platform data. Network (Suricata): which IP "
        "addresses generate the most traffic, which destinations are contacted most, which "
        "addresses are involved in the most alerts, which domain names are requested most, "
        "and the traffic, peers, alerts or names of one IP address. Exposure: the most "
        "exposed hosts, the most serious open vulnerabilities, a summary, and the "
        "vulnerabilities and services of one host. Platform: its current state and how its "
        "functions work. You can add a period, for example \"in the last 7 days\"."
    ),
    "it": (
        "Posso rispondere a queste domande con i dati della piattaforma. Rete (Suricata): "
        "quali indirizzi IP generano più traffico, quali destinazioni sono le più contattate, "
        "quali indirizzi sono coinvolti in più avvisi, quali nomi di dominio sono i più "
        "richiesti, e il traffico, gli interlocutori, gli avvisi o i nomi di un indirizzo IP. "
        "Exposure: gli host più esposti, le vulnerabilità aperte più gravi, un riepilogo, e "
        "le vulnerabilità e i servizi di un host. Piattaforma: il suo stato attuale e come "
        "funzionano le sue funzioni. Puoi aggiungere un periodo, per esempio «negli ultimi "
        "7 giorni»."
    ),
}

_MISSING_ADDRESS = {
    "en": "Which IP address do you mean? Write it in the question, for example "
    "\"how much traffic did 10.0.0.5 generate today?\".",
    "it": "Di quale indirizzo IP? Scrivilo nella domanda, per esempio «quanto "
    "traffico ha generato 10.0.0.5 oggi?».",
}


def unsupported_domain_response(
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
            fallback_reason="global_domain_query_unsupported",
            response_language=response_language,
            analysis_scope="GLOBAL",
            response_architecture="v3_2",
            provider_generation_count=0,
        ),
    )
