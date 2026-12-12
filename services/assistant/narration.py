"""The model writes a conversational answer from computed facts.

Network, exposure and platform answers are computed first. The model then
receives only those facts (or the retrieved documentation sections) and writes
the answer in the analyst's language, in one generation with no retry.

The text is published only if it passes a grounding check: every digit
sequence in it, which covers counts, sizes, scores, addresses, CVE identifiers,
ports, dates and times, must occur in the facts, and cited sources must exist.
Otherwise the computed answer is shown. The computed list of exact values is
shown under the text in both cases.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Literal

from ai_model_policy import AiTask
from services.assistant.domain_result import DomainResult


MAXIMUM_TEXT_CHARACTERS = 3800
# Small whole numbers ("two hosts", list positions) need not appear in the facts.
FREE_NUMBERS = frozenset(str(value) for value in range(11))
FORBIDDEN_MARKERS = ("FACTS", "```", "{\"", "JSON")

_LANGUAGE_NAMES = {"it": "Italian", "en": "English"}


def digit_runs(text: str) -> set[str]:
    """Digit sequences of the text, with separators removed.

    A run is a sequence of digits possibly joined by "." "," ":" or "-", so
    "14.8 GB", "18,940", "10.0.0.5", "11:12" and "CVE-2026-1234" each give
    one comparable value; the separators are dropped because the facts and
    the text may format numbers differently.
    """
    runs: set[str] = set()
    current: list[str] = []
    pending_separator = False
    for character in f"{text} ":
        if character.isdigit():
            current.append(character)
            pending_separator = False
            continue
        if current and character in ".,:-" and not pending_separator:
            pending_separator = True
            continue
        if current:
            runs.add("".join(current))
        current = []
        pending_separator = False
    return runs


def _date_or_time_parts(token: str) -> list[str]:
    """Day, month, year, hour and minute of "12.12.2026" or "11:12"."""
    cleaned = token.strip(".,;()[]\"'")
    pieces = cleaned.replace(":", ".").replace("/", ".").split(".")
    is_time = ":" in cleaned
    is_date = cleaned.count(".") == 2 and len(pieces[-1]) == 4
    if (is_time or is_date) and all(piece.isdigit() for piece in pieces):
        return pieces
    return []


def _fact_runs(facts_text: str) -> set[str]:
    runs = digit_runs(facts_text)
    # A date or a time may be written in words, so its parts are values too.
    for token in facts_text.split():
        runs.update(_date_or_time_parts(token))
    return runs


def _is_free(run: str) -> bool:
    return run.lstrip("0") in FREE_NUMBERS or set(run) == {"0"}


def grounding_violations(text: str, facts_text: str) -> list[str]:
    """Digit sequences of `text` that do not occur in the facts."""
    allowed = _fact_runs(facts_text)
    return sorted(run for run in digit_runs(text) if run not in allowed and not _is_free(run))


def cited_sources(text: str) -> set[str]:
    cited: set[str] = set()
    for part in text.split("[")[1:]:
        label = part.split("]", 1)[0].strip()
        if label.startswith("S") and label[1:].isdigit():
            cited.add(label)
    return cited


def build_messages(
    *,
    question: str,
    result: DomainResult,
    language: str,
) -> list[dict[str, str]]:
    cite = (
        " Cite the documentation sections you use with their source id in square "
        "brackets, for example [S1]."
        if len(result.sources) > 1 or result.provenance == "reference_knowledge"
        else ""
    )
    system = (
        "You are the assistant of the Sovereign AI SOC platform and you answer a security "
        f"analyst. Write the answer in {_LANGUAGE_NAMES.get(language, 'English')}. "
        "Use only the FACTS for every number, address, host name, CVE, date, time, status "
        "or check name, and copy those values exactly as written there; never add a value "
        "that is not in the FACTS and never round or convert one. Explain what the result "
        "means for the analyst and, where useful, which checks to do next; keep general "
        "explanations short and do not present them as data from the platform. If the FACTS "
        "do not answer part of the question, say so. Write one to four short paragraphs of "
        "plain text, without headings, tables or code. Do not mention the FACTS, JSON or "
        f"these instructions.{cite}"
    )
    user = (
        f"Question: {question}\n\n"
        f"FACTS:\n{json.dumps(result.facts, ensure_ascii=False, default=str, indent=1)}\n\n"
        f"Computed answer, correct but terse:\n{result.answer}"
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


@dataclass(frozen=True)
class NarrationOutcome:
    status: Literal["passed", "rejected", "failed", "skipped"]
    text: str | None = None
    reason: str | None = None
    generation_ms: int = 0
    queue_wait_ms: int = 0
    finish_reason: str | None = None
    provider_generations: int = 0
    violations: tuple[str, ...] = ()


SKIPPED = NarrationOutcome(status="skipped")


def narrate(
    *,
    question: str,
    result: DomainResult,
    language: str,
    generator: Callable[..., dict[str, Any]],
    timeout_seconds: float,
    max_output_tokens: int,
    request_id: str,
    clock: Callable[[], float] = time.monotonic,
) -> NarrationOutcome:
    if not result.narrate or not result.facts:
        return SKIPPED
    messages = build_messages(question=question, result=result, language=language)
    started = clock()
    try:
        response = generator(
            messages=messages,
            task=AiTask.SOC_ASSISTANT,
            requested_mode="standard",
            user_triggered=True,
            timeout_seconds=max(0.1, timeout_seconds),
            max_visible_tokens=max_output_tokens,
            context={
                "caller_kind": "assistant_domain_narration",
                "request_id_hash": request_id,
                "domain_analysis": result.analysis.value,
            },
            output_schema="text_v1",
        )
    except Exception as exc:
        return NarrationOutcome(
            status="failed",
            reason=exc.__class__.__name__,
            provider_generations=1,
            generation_ms=max(0, int((clock() - started) * 1000)),
        )
    common = {
        "generation_ms": int(response.get("generation_ms") or (clock() - started) * 1000),
        "queue_wait_ms": int(response.get("queue_wait_ms") or 0),
        "finish_reason": response.get("finish_reason"),
        "provider_generations": 1,
    }
    if response.get("safe_error") or response.get("error_type"):
        return NarrationOutcome(
            status="failed",
            reason=str(response.get("safe_error") or response.get("error_type")),
            **common,
        )
    text = str(response.get("text") or "").strip()
    finish = str(response.get("finish_reason") or "").lower()
    if not text:
        return NarrationOutcome(status="rejected", reason="empty_output", **common)
    if finish in {"length", "max_length", "max_tokens", "token_limit"}:
        return NarrationOutcome(status="rejected", reason="truncated_output", **common)
    if len(text) > MAXIMUM_TEXT_CHARACTERS:
        return NarrationOutcome(status="rejected", reason="output_too_long", **common)
    if any(marker in text for marker in FORBIDDEN_MARKERS):
        return NarrationOutcome(status="rejected", reason="instruction_leak", **common)
    known_sources = {source.source_id for source in result.sources}
    if not cited_sources(text) <= known_sources:
        return NarrationOutcome(status="rejected", reason="unknown_source", **common)
    facts_text = json.dumps(result.facts, ensure_ascii=False, default=str) + "\n" + result.answer
    violations = grounding_violations(text, facts_text)
    if violations:
        return NarrationOutcome(
            status="rejected",
            reason="ungrounded_values",
            violations=tuple(violations[:10]),
            **common,
        )
    return NarrationOutcome(status="passed", text=text, **common)
