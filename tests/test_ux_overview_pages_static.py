from __future__ import annotations

import json
from pathlib import Path

from routers.synthetic_tests import build_synthetic_incident
from security.rbac import is_request_authorized


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "frontend" / "src" / "app"
DASHBOARD = APP / "page.tsx"
EXECUTIVE = APP / "executive" / "page.tsx"
HEALTH = APP / "health" / "page.tsx"
DETECTION_QUALITY = APP / "detection-quality" / "page.tsx"
SEMANTIC_STYLES = ROOT / "frontend" / "src" / "lib" / "semantic-styles.ts"
NAVIGATION = ROOT / "frontend" / "src" / "lib" / "navigation.ts"
INCIDENT_DETAIL = APP / "incidents" / "[id]" / "page.tsx"
CASE_DETAIL = APP / "cases" / "[id]" / "page.tsx"
ENTERPRISE_TABS = ROOT / "frontend" / "src" / "components" / "enterprise" / "EnterpriseTabs.tsx"
ENTERPRISE_MENU = ROOT / "frontend" / "src" / "components" / "enterprise" / "EnterpriseMenu.tsx"
AI_ANALYSIS = ROOT / "frontend" / "src" / "lib" / "ai-analysis.ts"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_dashboard_preserves_operational_data_and_prioritizes_attention() -> None:
    source = read(DASHBOARD)

    for endpoint in (
        "/metrics/summary",
        "/incidents?${incidentParams.toString()}",
        "/cases?limit=100",
        "/metrics/top-hosts?limit=8",
        "/metrics/risk-distribution",
        "/metrics/incident-trend?days=7",
        "/metrics/detection-funnel",
    ):
        assert endpoint in source

    for capability in (
        "Needs attention",
        "Most active hosts",
        "New incidents",
        "Detection pipeline",
        "SLA breached",
        "Unassigned cases",
    ):
        assert capability in source

    # The attention queue comes before any chart, and lists cases before new incidents.
    assert source.index('title="Needs attention"') < source.index('title="New incidents"')
    assert source.index("[...caseRows, ...incidentRows]") > 0
    assert 'status: "NEW"' in source
    assert "window.setInterval" in source
    assert "}, 30000);" in source
    assert "EnterpriseMetricStrip" in source
    assert "severityIndicatorClasses" in source


def test_incident_list_keeps_the_dashboard_stream_filters() -> None:
    source = read(APP / "incidents" / "page.tsx")

    for parameter in ("priority", "correlated", "correlation_type", "mitre", "date_from", "date_to"):
        assert f'params.set("{parameter}"' in source

    assert "More filters" in source
    assert "window.location.search" in source


def test_navigation_groups_pages_into_sections_with_tabs() -> None:
    navigation = read(NAVIGATION)
    shell = read(ROOT / "frontend" / "src" / "components" / "AppShell.tsx")

    for section in ('label: "Overview"', 'label: "Incidents"', 'label: "Cases"', 'label: "Detection"',
                    'label: "Assistant"', 'label: "Health"', 'label: "Settings"'):
        assert section in navigation

    for href in ("/executive", "/cases/kanban", "/network-events", "/dns-telemetry",
                 "/settings/detection-control", "/system-information/operation-history",
                 "/admin/users", "/settings/ai-providers", "/settings/ai-data-control",
                 "/settings/semantic-memory", "/system-information/security-audit"):
        assert f'href: "{href}"' in navigation

    assert "<SectionTabs />" in shell


def test_theme_defaults_to_dark_and_switches_without_flash() -> None:
    layout = read(APP / "layout.tsx")
    theme = read(ROOT / "frontend" / "src" / "lib" / "theme.ts")
    css = read(APP / "globals.css")

    assert "data-theme={SOC_DEFAULT_THEME}" in layout
    assert "suppressHydrationWarning" in layout
    assert "SOC_THEME_BOOTSTRAP_SCRIPT" in layout
    assert 'SOC_DEFAULT_THEME: SocTheme = "dark"' in theme
    assert ':root[data-theme="light"]' in css


def test_incident_detail_leads_with_ai_assessment_and_tabs() -> None:
    source = read(INCIDENT_DETAIL)
    tabs = read(ENTERPRISE_TABS)
    analysis = read(AI_ANALYSIS)

    assessment = source.index("<IncidentAiAssessment")
    tab_list = source.index("<EnterpriseTabs")
    assert assessment < tab_list

    for tab_id, label in (
        ("overview", "Overview"),
        ("ai", "AI analysis"),
        ("evidence", "Evidence"),
        ("graph", "Graph"),
        ("response", "Response"),
        ("activity", "Activity"),
        ("raw", "Raw data"),
    ):
        assert f'{{ id: "{tab_id}", label: "{label}"' in source
        assert f'tab === "{tab_id}"' in source

    # Every former section is still reachable from a tab.
    for component in (
        "<IncidentKeyEvents",
        "<IncidentTimeline incidentId={incident.id} embedded />",
        "<CorrelationConsole",
        "<NetworkEvidencePanel",
        "<DnsEvidencePanel",
        "<InvestigationGraph",
        "<ContextualAssistantPanel",
        "<ResponseBoard",
        "<GovernedRemediationPanel",
        "<RecommendedPlaybooksPanel",
        "<AIGovernancePanel",
        "<RemediationDryRunPanel",
        "<RollbackReadinessPanel",
        "<ReplaySimulationPanel",
        "<AnalystNotesPanel",
        "<AuditTrail",
        "<RemediationAuditTrailPanel",
        'title="Raw Wazuh alert"',
    ):
        assert component in source, component

    # The tab survives a reload and the AI card can jump to the assistant.
    assert "window.location.hash" in source
    assert "window.history.replaceState" in source
    assert "INCIDENT_ASSISTANT_ANCHOR" in source
    assert "Create case" in source and "Apply status" in source

    # Remediation detail endpoints can generate a plan with the AI model, so
    # they load only when the analyst opens the panels that show them.
    assert source.count("if (!remediationDetailsRequested || remediationLoading) {") == 4
    assert source.count("onOpenChange={(open) => open && onRequestRemediationDetails()}") == 2

    # The incident's own alert is not listed as a related event.
    assert 'String(event.id) !== incidentId' in source
    assert 'role="tablist"' in tabs and 'role="tabpanel"' in tabs
    assert 'event.key === "ArrowRight"' in tabs
    assert "short executive summary" in analysis


def test_case_detail_leads_with_ai_assessment_and_tabs() -> None:
    source = read(CASE_DETAIL)
    menu = read(ENTERPRISE_MENU)

    assessment = source.index("<CaseAiAssessment")
    tab_list = source.index("<EnterpriseTabs")
    assert assessment < tab_list

    for tab_id, label in (
        ("overview", "Overview"),
        ("ai", "AI analysis"),
        ("incidents", "Incidents"),
        ("graph", "Graph"),
        ("actions", "Actions"),
        ("response", "Response"),
        ("closure", "Closure"),
        ("activity", "Activity"),
    ):
        assert f'{{ id: "{tab_id}", label: "{label}"' in source
        assert f'tab === "{tab_id}"' in source

    # Every former section is still reachable from a tab, the header or a dialog.
    for component in (
        "<CaseOverviewTab",
        "<CaseAiTab",
        "<ContextualAssistantPanel",
        "<CaseIncidentTable",
        "<InvestigationGraph",
        "<CaseActionRow",
        "handleCreateActionFromSuggestion",
        "handleCreateAction()",
        "<GovernedRemediationPanel",
        "<RecommendedPlaybooksPanel",
        "<CaseClosureReadiness",
        "handleSaveClosureChecklist",
        "<CaseClosureSemanticContextPanel",
        "<CaseTimelineList",
        "<CaseAuditList",
        "/executive-pdf",
        "/evidence-pack?format=markdown",
        "?format=markdown",
        "?format=json",
        "<EnterpriseModal",
        "handleSaveWorkflow",
    ):
        assert component in source, component

    for quick_action in ("ASSIGN_TO_ME", "START_INVESTIGATION", "ESCALATE_CASE", "CLOSE_CASE"):
        assert f'handleCaseQuickAction("{quick_action}")' in source

    # The tab survives a reload and the AI card can jump to the assistant.
    assert "window.location.hash" in source
    assert "window.history.replaceState" in source
    assert "CASE_ASSISTANT_ANCHOR" in source

    # Viewers get read-only views instead of hidden form controls, and the
    # old CSS overrides that shrank every font on the page are gone.
    assert "ai-soc-case-viewer-readonly-style" not in source
    assert "data-case-focus" not in source
    assert "<CaseClosureSummary" in source

    # The AI card reads an explicit recommendation from the text: the stored
    # recommended_* fields come from a first-keyword scan of the whole answer.
    assert "statedRecommendation(" in source
    assert "parseAiAnalysisSections(analysis)" in source
    assert "caseAnalysisLooksCut(" in source

    # Workflow changes refresh closure readiness, the audit log and the timeline.
    assert source.count("await refreshCaseActivity();") >= 7

    assert '"pointerdown"' in menu and 'event.key !== "Escape"' in menu


def test_executive_preserves_decision_hierarchy_and_supporting_queues() -> None:
    source = read(EXECUTIVE)

    assert 'authFetch(`/executive/summary`' in source
    assert "}, 30000);" in source
    for capability in (
        "Executive decision brief",
        "Management action queue",
        "Operating assurance",
        "Exposure matrix",
        "Operational hotspots",
        "Cases requiring attention",
        "Open high-risk incident queue",
        "Latest AI case analysis",
    ):
        assert capability in source

    assert source.index("<ExecutiveDecisionBrief") < source.index("<OperatingAssurance")
    assert source.index("<ManagementActionQueue") < source.index("<OperatingAssurance")
    assert "riskScoreTone" in source
    assert "severityTone" in source
    assert "function toneClasses" not in source


def test_health_keeps_runtime_detail_polling_and_native_links() -> None:
    source = read(HEALTH)

    assert 'authFetch(`/platform/health`' in source
    assert "}, 30000);" in source
    for capability in (
        "Latest processed incident",
        "Worker / ingest metrics",
        "Ingest & backlog",
        "Batch outcome",
        "AI triage",
        "Provider registry",
        "Open llama.cpp native UI",
        "Details",
        "JSON.stringify(item.details",
    ):
        assert capability in source

    for component in (
        '"postgres"',
        '"wazuh_indexer"',
        '"wazuh_ingest"',
        '"ai_soc_worker"',
        '"ai_runtime"',
        '"qdrant"',
    ):
        assert component in source

    assert "riskScoreTone(health.latest_incident.risk_score)" in source
    assert "EnterpriseStatusBadge" in source
    assert "function statusClasses" not in source


def test_executive_pulse_uses_the_same_compact_metrics_as_incidents() -> None:
    pulse = read(EXECUTIVE).split("function ExecutivePulseBar(", 1)[1].split("\nfunction ", 1)[0]
    assert "<EnterpriseMetricStrip" in pulse
    assert pulse.count("<EnterpriseMetricCard") == 2
    assert "compact={false}" not in pulse
    assert "icon=" not in pulse


def test_detection_quality_keeps_calculations_runner_rbac_and_guidance() -> None:
    source = read(DETECTION_QUALITY)

    for endpoint in (
        "/incidents?${params.toString()}",
        "/synthetic-tests/scenarios",
        "/synthetic-tests/run",
        "/detection-quality/action-guidance",
    ):
        assert endpoint in source

    assert 'currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST"' in source
    assert 'currentUser?.role === "VIEWER"' in source
    assert "Read-only access: synthetic test execution" in source
    assert "Math.round((correlationScore + priorityScore + mitreScore) / 3)" in source
    assert "priorityMatchesSyntheticExpectation" in source
    assert "extractMitreIds" in source
    assert "}, 30000);" in source

    for capability in (
        "Synthetic test runner",
        "Synthetic scenario coverage",
        "Scenario quality breakdown",
        "Latest synthetic incidents",
        "Generate AI suggestion",
        "Non-authoritative LLM-assisted execution guidance",
        "Deterministic metrics and analyst review remain authoritative",
    ):
        assert capability in source


def test_overview_semantics_and_external_observability_remain_canonical() -> None:
    semantics = read(SEMANTIC_STYLES)
    navigation = read(NAVIGATION)

    assert 'status === "CRITICAL"' in semantics
    assert 'severity === "LOW"' in semantics
    assert 'if (severity === "LOW") return "low"' in semantics
    assert 'low: {' in semantics
    assert 'badge: "border-sky-800 bg-sky-950/60 text-sky-200"' in semantics
    assert 'label: "Observability"' in navigation
    assert "external: true" in navigation
    assert "roles: OPERATOR_ROLES" in navigation


def test_overview_api_rbac_remains_unchanged_for_all_standard_roles() -> None:
    for role in ("ADMIN", "ANALYST", "VIEWER"):
        user = {"role": role}

        for path in (
            "/metrics/summary",
            "/executive/summary",
            "/platform/health",
            "/incidents",
            "/detection-quality/action-guidance",
        ):
            method = "POST" if path.endswith("action-guidance") else "GET"
            assert is_request_authorized(method, path, user)

    for role in ("ADMIN", "ANALYST"):
        user = {"role": role}
        assert is_request_authorized("GET", "/synthetic-tests/scenarios", user)
        assert is_request_authorized("POST", "/synthetic-tests/run", user)

    viewer = {"role": "VIEWER"}
    assert not is_request_authorized("GET", "/synthetic-tests/scenarios", viewer)
    assert not is_request_authorized("POST", "/synthetic-tests/run", viewer)


def test_detection_quality_synthetic_fixture_builds_without_persistence() -> None:
    incident = build_synthetic_incident(
        scenario_name="ssh_bruteforce",
        index=1,
        host="ux09-safe-fixture",
        created_by="ux09-validation",
    )
    raw_alert = json.loads(incident.raw_alert)

    assert incident.id is None
    assert incident.agent == "ux09-safe-fixture"
    assert incident.correlated is True
    assert raw_alert["synthetic"] is True
    assert raw_alert["scenario"] == "ssh_bruteforce"
    assert raw_alert["data"]["expected_priority"] == incident.recommended_priority
