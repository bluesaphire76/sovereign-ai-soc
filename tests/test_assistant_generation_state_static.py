from pathlib import Path


STATES = Path("frontend/src/components/assistant/AssistantStates.tsx")


def test_pending_answer_shows_that_the_assistant_is_working():
    source = STATES.read_text(encoding="utf-8")

    # Animated dots and skeleton lines, still when the user prefers reduced motion.
    assert "motion-safe:animate-bounce" in source
    assert "motion-safe:animate-pulse" in source
    # The step changes with the elapsed seconds, which are shown.
    assert "window.setInterval" in source
    assert "window.clearInterval(timer)" in source
    assert "{elapsed} s" in source
    for step in (
        "Reading the question",
        "Gathering the platform data",
        "Writing the answer",
        "Checking the answer against the data",
    ):
        assert step in source
    # Screen readers hear the step, not the counter.
    assert 'role="status" aria-live="polite"' in source
    assert '<span aria-hidden="true" className="tabular-nums text-slate-500">' in source
