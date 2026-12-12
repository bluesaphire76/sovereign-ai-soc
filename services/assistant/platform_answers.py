"""Answers about the SOC platform itself: its current state and how it works.

The state comes from the checks behind the Health page. How the platform works
comes from the product and operations documentation shipped with it
(`docs/product` and `docs/operations`): the sections closest to the question
are retrieved with the same sentence encoder that routes the question.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from schemas.assistant import AssistantSource
from services.assistant.domain_result import DomainResult
from services.assistant.domain_router import DomainAnalysis


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
DOCUMENTATION_DIRECTORIES = ("docs/product", "docs/operations")
# Version-specific notes describe earlier releases and would contradict the guides.
EXCLUDED_PREFIXES = ("v0.",)
SECTION_TEXT_LIMIT = 2400
EMBEDDING_TEXT_LIMIT = 600
MINIMUM_SECTION_CHARACTERS = 60
RETRIEVED_SECTIONS = 4
MINIMUM_RELEVANCE = 0.3

HEALTH_SOURCE = AssistantSource(
    source_id="S1",
    source_type="platform_health",
    authority="authoritative",
    provenance_class="operational_source",
    label="Platform health checks",
    url="/health",
)


# ---------------------------------------------------------------- state


def _check_label(name: str) -> str:
    return str(name or "").replace("_", " ")


def platform_status_result(
    *,
    language: str,
    health_provider: Callable[[], Mapping[str, Any]] | None = None,
) -> DomainResult:
    if health_provider is None:
        from platform_health import get_platform_health

        health_provider = get_platform_health
    payload = health_provider()
    components = list(payload.get("components") or [])
    problems = [item for item in components if item.get("status") != "OK"]
    overall = str(payload.get("status") or "UNKNOWN")
    total = len(components)

    if language == "it":
        if problems:
            answer = f"La piattaforma è in stato {overall}; controlli non OK: {len(problems)} su {total}."
        else:
            answer = f"La piattaforma è in stato {overall}: tutti i {total} controlli sono OK."
    else:
        if problems:
            answer = f"The platform is in {overall} state; checks not OK: {len(problems)} of {total}."
        else:
            answer = f"The platform is in {overall} state: all {total} checks are OK."
    lines = [
        f"{_check_label(item.get('component'))}: {item.get('status')} – {item.get('message')}"
        for item in problems
    ]
    limitations = (
        [
            "Lo stato è quello dei controlli della pagina Health al momento della domanda; "
            "alcune soglie di freschezza dipendono dalla quantità di eventi attesa."
        ]
        if language == "it"
        else [
            "The state is that of the Health page checks at the time of the question; some "
            "freshness thresholds depend on the expected event volume."
        ]
    )
    facts = {
        "data_source": "health checks of the SOC platform (Health page)",
        "checked_at": payload.get("checked_at"),
        "overall_status": overall,
        "checks_total": total,
        "checks_not_ok": len(problems),
        "problems": [
            {
                "check": _check_label(item.get("component")),
                "status": item.get("status"),
                "message": item.get("message"),
            }
            for item in problems
        ],
        "checks_ok": [_check_label(item.get("component")) for item in components if item.get("status") == "OK"],
        "notes": limitations,
    }
    return DomainResult(
        analysis=DomainAnalysis.PLATFORM_STATUS,
        answer=answer,
        findings="\n".join(f"- {line}" for line in lines) or None,
        limitations=limitations,
        facts=facts,
        sources=[HEALTH_SOURCE],
        result_count=total,
        entity="PLATFORM_HEALTH",
        operation="LOOKUP",
    )


# ---------------------------------------------------------------- documentation


@dataclass(frozen=True)
class DocumentationSection:
    section_id: str
    path: str
    document: str
    heading: str
    text: str

    @property
    def title(self) -> str:
        return self.document if self.heading == self.document else f"{self.document} › {self.heading}"

    @property
    def embedding_text(self) -> str:
        return f"{self.title}\n{self.text[:EMBEDDING_TEXT_LIMIT]}"


def _heading(line: str) -> tuple[int, str] | None:
    stripped = line.rstrip()
    level = len(stripped) - len(stripped.lstrip("#"))
    if 1 <= level <= 3 and stripped[level:level + 1] == " ":
        return level, stripped[level + 1:].strip()
    return None


def split_sections(path: str, markdown: str) -> list[DocumentationSection]:
    """Sections of a Markdown document at heading levels 1 to 3."""
    document = Path(path).stem.replace("-", " ").replace("_", " ")
    sections: list[DocumentationSection] = []
    heading = document
    body: list[str] = []
    in_code = False

    def close() -> None:
        text = "\n".join(body).strip()
        if len(text) >= MINIMUM_SECTION_CHARACTERS:
            sections.append(
                DocumentationSection(
                    section_id=f"{path}#{len(sections)}",
                    path=path,
                    document=document,
                    heading=heading,
                    text=text[:SECTION_TEXT_LIMIT],
                )
            )

    for line in markdown.splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
        found = None if in_code else _heading(line)
        if found is None:
            body.append(line)
            continue
        level, title = found
        close()
        body = []
        if level == 1:
            document = title
            heading = title
        else:
            heading = title
    close()
    return sections


def documentation_files(root: Path = REPOSITORY_ROOT) -> list[Path]:
    files: list[Path] = []
    for directory in DOCUMENTATION_DIRECTORIES:
        for path in sorted((root / directory).glob("*.md")):
            if not path.name.startswith(EXCLUDED_PREFIXES):
                files.append(path)
    return files


def load_sections(files: Iterable[Path], root: Path = REPOSITORY_ROOT) -> list[DocumentationSection]:
    sections: list[DocumentationSection] = []
    for path in files:
        try:
            relative = path.relative_to(root).as_posix()
        except ValueError:
            relative = path.name
        sections.extend(split_sections(relative, path.read_text(encoding="utf-8")))
    return sections


RegistryScorer = Callable[[Sequence[float], Mapping[str, str]], Mapping[str, float]]


class PlatformDocumentation:
    """The documentation sections, searchable by question embedding."""

    def __init__(
        self,
        *,
        sections: Sequence[DocumentationSection] | None = None,
        scorer: RegistryScorer | None = None,
    ) -> None:
        self._sections = list(sections) if sections is not None else None
        self._scorer = scorer
        self._lock = threading.Lock()

    def sections(self) -> list[DocumentationSection]:
        with self._lock:
            if self._sections is None:
                self._sections = load_sections(documentation_files())
            return self._sections

    def _score(self, vector: Sequence[float], registry: Mapping[str, str]) -> Mapping[str, float]:
        if self._scorer is not None:
            return self._scorer(vector, registry)
        from services.assistant.analytics.joint_parser import get_joint_semantic_plan_ranker

        return get_joint_semantic_plan_ranker().score_registry_for_vector(vector, registry)

    def search(
        self,
        question_vector: Sequence[float],
        *,
        limit: int = RETRIEVED_SECTIONS,
    ) -> list[tuple[DocumentationSection, float]]:
        sections = self.sections()
        if not sections or not question_vector:
            return []
        registry = {section.section_id: section.embedding_text for section in sections}
        scores = self._score(question_vector, registry)
        ranked = sorted(
            sections,
            key=lambda section: (-float(scores.get(section.section_id, -1.0)), section.section_id),
        )
        return [(section, float(scores.get(section.section_id, -1.0))) for section in ranked[:limit]]

    def warm(self) -> bool:
        try:
            self.search(tuple([0.0] * 768), limit=1)
        except Exception:
            return False
        return True


_DEFAULT_DOCUMENTATION = PlatformDocumentation()


def get_platform_documentation() -> PlatformDocumentation:
    return _DEFAULT_DOCUMENTATION


def _excerpt(text: str, limit: int = 700) -> str:
    flat = " ".join(line.strip() for line in text.splitlines() if line.strip())
    if len(flat) <= limit:
        return flat
    cut = flat[:limit]
    end = max(cut.rfind(". "), cut.rfind(".\n"))
    return (cut[: end + 1] if end > limit // 2 else cut.rstrip()) + " …"


def platform_guide_result(
    *,
    question_vector: Sequence[float],
    language: str,
    documentation: PlatformDocumentation | None = None,
) -> DomainResult:
    found = [
        (section, score)
        for section, score in (documentation or get_platform_documentation()).search(question_vector)
        if score >= MINIMUM_RELEVANCE
    ]
    if not found:
        text = (
            "La documentazione della piattaforma non contiene una sezione che risponda a "
            "questa domanda."
            if language == "it"
            else "The platform documentation has no section that answers this question."
        )
        return DomainResult(
            analysis=DomainAnalysis.PLATFORM_GUIDE,
            answer=text,
            findings=None,
            limitations=[],
            facts={},
            sources=[],
            provenance="reference_knowledge",
            entity="PLATFORM_DOCUMENTATION",
            operation="RETRIEVE",
            narrate=False,
        )

    sources = [
        AssistantSource(
            source_id=f"S{index}",
            source_type="platform_documentation",
            authority="advisory",
            provenance_class="reference_knowledge",
            record_id=section.path,
            label=section.title,
            section=section.heading,
            score=round(score, 3),
        )
        for index, (section, score) in enumerate(found, start=1)
    ]
    first = found[0][0]
    if language == "it":
        answer = f"Dalla documentazione, «{first.title}»: {_excerpt(first.text)}"
        others = "Altre sezioni pertinenti" if len(found) > 1 else None
    else:
        answer = f"From the documentation, \"{first.title}\": {_excerpt(first.text)}"
        others = "Other relevant sections" if len(found) > 1 else None
    findings = (
        f"{others}:\n" + "\n".join(f"- {section.title} ({section.path})" for section, _score in found[1:])
        if others
        else None
    )
    limitations = (
        ["La risposta si basa sulla documentazione distribuita con la piattaforma."]
        if language == "it"
        else ["The answer is based on the documentation shipped with the platform."]
    )
    facts = {
        "data_source": "product and operations documentation of the SOC platform",
        "sections": [
            {"source": source.source_id, "title": section.title, "file": section.path, "text": section.text}
            for source, (section, _score) in zip(sources, found)
        ],
    }
    return DomainResult(
        analysis=DomainAnalysis.PLATFORM_GUIDE,
        answer=answer,
        findings=findings,
        limitations=limitations,
        facts=facts,
        sources=sources,
        provenance="reference_knowledge",
        result_count=len(found),
        entity="PLATFORM_DOCUMENTATION",
        operation="RETRIEVE",
    )
