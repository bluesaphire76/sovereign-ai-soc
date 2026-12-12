"""The result of a domain question, before it becomes an assistant response."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from schemas.assistant import AssistantSource
from services.assistant.domain_router import DomainAnalysis


@dataclass
class DomainResult:
    """Computed answer plus the facts the model may narrate.

    `answer`, `findings` and `limitations` form the deterministic answer, shown
    when the model is unavailable or its text fails validation. `facts` is the
    only material the model receives; every number, address and identifier in
    the narrated text must come from it.
    """

    analysis: DomainAnalysis
    answer: str
    findings: str | None
    limitations: list[str]
    facts: dict[str, Any]
    sources: list[AssistantSource]
    provenance: Literal["operational_source", "reference_knowledge"] = "operational_source"
    result_count: int = 0
    entity: str = ""
    operation: str = ""
    window_start: datetime | None = None
    window_end: datetime | None = None
    # False when there is nothing worth narrating, such as an empty result.
    narrate: bool = True
    extra_limitations: list[str] = field(default_factory=list)
