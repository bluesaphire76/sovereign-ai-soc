from types import SimpleNamespace

import pytest

import case_ai_analysis
from case_ai_analysis import extract_recommendation


@pytest.mark.parametrize(
    ("analysis", "expected"),
    [
        (
            "7. Operational recommendation\n"
            "- Recommended status: TRIAGED\n"
            "- Recommended severity: LOW\n",
            ("TRIAGED", "LOW"),
        ),
        (
            "**Recommended status:** False positive\n"
            "**Recommended severity**: **MEDIUM**",
            ("FALSE_POSITIVE", "MEDIUM"),
        ),
        (
            '{"recommended_status": "ESCALATED", "recommended_severity": "HIGH"}',
            ("ESCALATED", "HIGH"),
        ),
        ("The recommended severity is low.", (None, "LOW")),
    ],
)
def test_explicit_recommendation_is_read(analysis, expected):
    assert extract_recommendation(analysis) == expected


@pytest.mark.parametrize(
    "analysis",
    [
        "",
        None,
        "2. Risk assessment\n- Not critical: no high-value account is involved.\n"
        "- Review open ports and closed sessions.",
        "Recommended status, one of: OPEN, TRIAGED, ESCALATED, CLOSED.",
        "- Recommended severity: not critical",
        "- Recommended status:\n- Open the Wazuh dashboard",
    ],
)
def test_other_words_are_not_a_recommendation(analysis):
    assert extract_recommendation(analysis) == (None, None)


def test_explicit_severity_wins_over_earlier_words():
    analysis = (
        "2. Risk assessment\n- Not critical: single host, high confidence.\n"
        "7. Operational recommendation\n"
        "- Recommended status: OPEN\n- Recommended severity: LOW\n"
    )

    assert extract_recommendation(analysis) == ("OPEN", "LOW")


def test_generation_uses_the_case_analysis_output_limit(monkeypatch):
    calls = []
    outputs = iter(
        [
            "<think>hidden</think> invalid first answer",
            "- Recommended status: TRIAGED\n- Recommended severity: LOW",
        ]
    )

    def fake_generate(**kwargs):
        calls.append(kwargs)
        return {"text": next(outputs), "model": "test-model"}

    session = SimpleNamespace(
        add=lambda row: None,
        commit=lambda: None,
        refresh=lambda row: None,
        close=lambda: None,
    )
    monkeypatch.setattr(case_ai_analysis, "SessionLocal", lambda: session)
    monkeypatch.setattr(
        case_ai_analysis,
        "load_case_bundle",
        lambda db, case_id: (SimpleNamespace(id=case_id), [object()]),
    )
    monkeypatch.setattr(
        case_ai_analysis, "build_case_prompt", lambda case, incidents: "prompt"
    )
    monkeypatch.setattr(case_ai_analysis, "generate_ai_response", fake_generate)

    row = case_ai_analysis.generate_case_ai_analysis(7)

    # The retry after an invalid answer needs the same room as the first call.
    assert [call["max_visible_tokens"] for call in calls] == [
        case_ai_analysis.CASE_AI_ANALYSIS_MAX_OUTPUT_TOKENS
    ] * 2
    assert case_ai_analysis.CASE_AI_ANALYSIS_MAX_OUTPUT_TOKENS > 768
    assert (row.recommended_status, row.recommended_severity) == ("TRIAGED", "LOW")
