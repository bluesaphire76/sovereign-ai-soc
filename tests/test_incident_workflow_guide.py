"""Guided incident handling: status changes carry a reason and a real author."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from models import Base, Incident, IncidentAudit, IncidentNote
from routers import incidents as incidents_router
from schemas.incidents import IncidentNoteCreate, IncidentStatusUpdate


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "frontend" / "src"
INCIDENT_DETAIL = SRC / "app" / "incidents" / "[id]" / "page.tsx"
GUIDE = SRC / "components" / "incidents" / "IncidentWorkflowGuide.tsx"
DIALOG = SRC / "components" / "incidents" / "IncidentStatusDialog.tsx"
WORKFLOW = SRC / "lib" / "incident-workflow.ts"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


@pytest.fixture
def incident_db(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.add(Incident(id=1, wazuh_doc_id="guide-1", rule="Test rule", status="NEW"))
        db.commit()

    audits: list[dict] = []
    monkeypatch.setattr(incidents_router, "SessionLocal", factory)
    monkeypatch.setattr(incidents_router, "schedule_incident_auto_index", lambda *a, **k: None)
    monkeypatch.setattr(
        incidents_router, "write_security_audit", lambda **kwargs: audits.append(kwargs)
    )
    return SimpleNamespace(factory=factory, audits=audits)


def _request(username: str | None) -> SimpleNamespace:
    user = {"username": username, "role": "ANALYST"} if username else None
    return SimpleNamespace(state=SimpleNamespace(current_user=user))


def test_status_change_records_the_signed_in_user_and_the_reason(incident_db) -> None:
    response = incidents_router.update_incident_status(
        1,
        IncidentStatusUpdate(status="false_positive", comment="  Rule matched a harmless string.  "),
        _request("alice"),
    )

    assert response["status"] == "FALSE_POSITIVE"
    with incident_db.factory() as db:
        audit = db.query(IncidentAudit).one()
    assert audit.event_type == "STATUS_CHANGE"
    assert (audit.old_value, audit.new_value) == ("NEW", "FALSE_POSITIVE")
    assert audit.created_by == "alice"
    assert audit.comment == "Rule matched a harmless string."
    assert incident_db.audits[0]["details"]["comment_present"] is True


def test_status_change_without_a_user_or_comment_keeps_the_defaults(incident_db) -> None:
    incidents_router.update_incident_status(
        1, IncidentStatusUpdate(status="INVESTIGATING", comment="   "), _request(None)
    )

    with incident_db.factory() as db:
        audit = db.query(IncidentAudit).one()
    assert audit.created_by == incidents_router.DEFAULT_ANALYST
    assert audit.comment is None
    assert incident_db.audits[0]["details"]["comment_present"] is False


def test_note_author_is_the_signed_in_user_not_the_payload(incident_db) -> None:
    incidents_router.create_incident_note(
        1, IncidentNoteCreate(note="Checked the host.", created_by="someone-else"), _request("bob")
    )
    incidents_router.create_incident_note(
        1, IncidentNoteCreate(note="Local tool note.", created_by="cli"), _request(None)
    )

    with incident_db.factory() as db:
        authors = [note.created_by for note in db.query(IncidentNote).order_by(IncidentNote.id)]
    assert authors == ["bob", "cli"]


def test_incident_page_leads_with_the_guide_and_changes_status_through_a_dialog() -> None:
    page = read(INCIDENT_DETAIL)

    # The guide comes first, then the AI assessment, then the tabs.
    guide = page.index("<IncidentWorkflowGuide")
    assessment = page.index("<IncidentAiAssessment")
    assert guide < assessment < page.index("<EnterpriseTabs")

    # No bare status drop-down: every change goes through the dialog with its reason.
    assert "<select" not in page[page.index("primaryAction={") :]
    assert "Apply status" not in page
    assert 'label="Change status"' in page
    assert "directTransition(currentStatus, status)" in page
    assert "<IncidentStatusDialog" in page
    assert "JSON.stringify({ status, comment })" in page

    # The API takes the author from the session.
    assert 'created_by: "local_analyst"' not in page


def test_dialog_requires_the_reason_and_saves_it() -> None:
    dialog = read(DIALOG)
    workflow = read(WORKFLOW)
    guide = read(GUIDE)

    assert "transition.commentRequired && !comment.trim()" in dialog
    assert "disabled={busy || missingComment}" in dialog
    assert "onConfirm(target, transitionComment(verdict, comment))" in dialog

    for status in ('"ESCALATED"', '"CONTAINED"', '"RESOLVED"', '"CLOSED"', '"FALSE_POSITIVE"'):
        assert status in workflow[workflow.index("const COMMENT_REQUIRED") :]

    # Viewers see the steps but not the decisions.
    assert "Your role is read-only" in guide
    # Closed as harmless: administrators are offered an exception.
    assert "closedAsHarmless(outcome, current)" in guide
    assert "isAdmin && exceptionHref" in guide
