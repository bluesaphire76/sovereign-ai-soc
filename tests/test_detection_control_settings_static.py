"""Detection control is reached from Settings and drafts exceptions from incidents."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "frontend" / "src"
NAVIGATION = SRC / "lib" / "navigation.ts"
INCIDENT_DETAIL = SRC / "app" / "incidents" / "[id]" / "page.tsx"
CONTROL = SRC / "app" / "settings" / "detection-control"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def section(navigation: str, section_id: str) -> str:
    start = navigation.index(f'id: "{section_id}"')
    end = navigation.find("\n  {\n    id:", start)
    return navigation[start:] if end == -1 else navigation[start:end]


def test_detection_control_is_listed_under_settings_only() -> None:
    navigation = read(NAVIGATION)

    assert 'href: "/settings/detection-control"' in section(navigation, "settings")
    assert 'label: "Detection control"' in section(navigation, "settings")
    # One menu entry per page: the active section and its tabs stay unambiguous.
    assert navigation.count('href: "/settings/detection-control"') == 1


def test_incident_offers_create_exception_to_administrators() -> None:
    source = read(INCIDENT_DETAIL)
    start = source.index("Create exception")
    button = source[source.rindex("{currentUser", 0, start) : start]

    assert 'currentUser?.role === "ADMIN"' in button
    assert "/settings/detection-control?exception_from_incident=" in button


def test_control_page_opens_the_editor_with_an_incident_draft() -> None:
    page = read(CONTROL / "page.tsx")
    entries = read(CONTROL / "entries.ts")

    assert 'EXCEPTION_FROM_INCIDENT_PARAM = "exception_from_incident"' in entries
    assert "export function incidentExceptionForm" in entries
    draft = entries[entries.index("export function incidentExceptionForm") :]
    assert 'type: "EXCEPTION"' in draft
    assert 'matcher_kind: "JSON"' in draft
    assert "criteria.rule_id = ruleId" in draft and "criteria.host = host" in draft
    assert "source_incident_id" in draft

    assert "params.get(EXCEPTION_FROM_INCIDENT_PARAM)" in page
    assert "authFetch(`/incidents/${incidentId}`" in page
    assert "openEditor(incidentExceptionForm(incident" in page
    # The parameter is removed, so a refresh does not draft the exception again.
    assert "window.history.replaceState" in page
    assert 'user.role !== "ADMIN"' in page
