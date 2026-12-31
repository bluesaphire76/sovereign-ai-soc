from __future__ import annotations

import json
from pathlib import Path

from demo_data_management import synthetic_expectation
from models import Incident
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
CASE_QUEUE = ROOT / "frontend" / "src" / "lib" / "case-queue.ts"
REMEDIATION_PANEL = (
    ROOT / "frontend" / "src" / "components" / "remediation" / "GovernedRemediationPanel.tsx"
)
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
                    'label: "SOAR"', 'label: "Assistant"', 'label: "Health"', 'label: "Settings"'):
        assert section in navigation

    for href in ("/soar", "/executive", "/cases/kanban", "/network-events", "/dns-telemetry",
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
    assert "Create case" in source and 'label="Change status"' in source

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

    # The AI card reads the recommendation from the text: values stored before
    # December 2026 came from a first-keyword scan of the whole answer.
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

    # Status, reason and next action come first, then the numbers, the open
    # work, the operating controls and the origin of the risk.
    order = [
        source.index(component)
        for component in (
            "<ExecutiveDecision ",
            "<ExecutiveNumbers ",
            "<OpenDecisions ",
            "<OperatingControls ",
            "<RiskSources ",
        )
    ]
    assert order == sorted(order)

    for field in (
        "data.decision_brief",
        "data.recommendations",
        "data.latest_cases",
        "data.latest_high_risk_incidents",
        "data.sla_posture",
        "data.ai_triage_contribution",
        "data.noise_reduction",
        "data.latest_case_analysis",
        "data.top_hosts",
        "data.top_correlation_types",
        "data.distributions.priority",
        "data.distributions.incident_status",
    ):
        assert field in source, field

    assert "riskScoreTone" in source
    assert "severityTone" in source
    assert "function toneClasses" not in source


def test_health_keeps_runtime_detail_polling_and_native_links() -> None:
    source = read(HEALTH)

    assert 'authFetch(`/platform/health`' in source
    assert "}, 30000);" in source
    for capability in (
        "Latest incident",
        "Event processing",
        "Intake and backlog",
        "Batch outcome",
        "AI triage",
        "Provider checks",
        "Open llama.cpp native UI",
        "Details",
        "JSON.stringify(item.details",
    ):
        assert capability in source

    # Problems are listed before the components that work.
    assert source.index("<HealthProblems") < source.index('title="Working"')

    # The inference gateway is part of the SOC, not an external AI provider,
    # and a missing fallback is not shown as Ollama.
    assert '"INFERENCE_GATEWAY", "LOCAL_OLLAMA", "LOCAL_LLAMA_CPP"' in source
    assert 'readString(registry, ["fallback_provider"], "")' in source

    for component in (
        '"postgres"',
        '"wazuh_indexer"',
        '"wazuh_ingest"',
        '"ai_soc_worker"',
        '"ai_runtime"',
        '"qdrant"',
    ):
        assert component in source

    assert "riskScoreTone(latestIncident.risk_score)" in source
    assert "EnterpriseStatusBadge" in source
    assert "function statusClasses" not in source


def test_executive_shows_four_numbers_in_the_shared_style() -> None:
    numbers = read(EXECUTIVE).split("function ExecutiveNumbers(", 1)[1].split("\nfunction ", 1)[0]
    assert "<EnterpriseMetricStrip" in numbers
    assert numbers.count("<EnterpriseMetricCard") == 4
    assert "compact={false}" not in numbers
    assert "icon=" not in numbers


def test_list_pages_use_saved_views_and_one_filter_row() -> None:
    incidents = read(APP / "incidents" / "page.tsx")
    cases = read(APP / "cases" / "page.tsx")
    board = read(APP / "cases" / "kanban" / "page.tsx")
    queue = read(CASE_QUEUE)

    for source in (incidents, cases):
        assert "<EnterpriseQuickFilters" in source
        assert "<EnterpriseFilterBar" in source
        assert "<EnterpriseMetricCard" not in source
        assert "SOC_TABLE_CLASSES.rowLink" in source
        assert 'method: "DELETE"' in source
        assert "<EnterpriseConfirmationDialog" in source
        assert 'currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST"' in source
        assert 'params.set("demo_only", "true")' in source

    # The API searches the rule name only: the field must not promise more.
    assert 'placeholder="Search by rule name"' in incidents

    for view in (
        '"open"', '"breached"', '"escalated"', '"high"', '"unowned"', '"actions"',
        '"no-ai"', '"no-checklist"', '"ready"', '"closed"',
    ):
        assert f"id: {view}" in cases

    # The list and the board share urgency, search and "still to do".
    for source in (cases, board):
        for helper in ("caseAttention", "caseMatchesSearch", "compareCaseUrgency"):
            assert helper in source
            assert f"export function {helper}" in queue


def test_telemetry_pages_explain_an_empty_source() -> None:
    network = read(APP / "network-events" / "page.tsx")
    dns = read(APP / "dns-telemetry" / "page.tsx")

    for source, endpoint in ((network, "/network-events"), (dns, "/dns-events")):
        assert f'authFetch("{endpoint}/summary")' in source
        assert f"authFetch(`{endpoint}?" in source
        assert "summary.total === 0 ?" in source
        assert "<RankedList" in source


def test_user_changes_happen_in_dialogs() -> None:
    source = read(APP / "admin" / "users" / "page.tsx")

    assert "window.prompt" not in source
    assert "<EnterpriseModal" in source
    assert "<EnterpriseConfirmationDialog" in source
    assert "<UserPasswordDialog" in source
    # An edit sends only the fields that changed.
    assert "updateUser(accountForm.user.id, accountChanges(accountForm))" in source
    assert "accountForm.password.length >= 8" in source


def test_remediation_panel_keeps_the_proposal_lifecycle() -> None:
    source = read(REMEDIATION_PANEL)

    for endpoint in (
        "/remediation/incidents/${incidentId}/proposals",
        "/remediation/cases/${caseId}/proposals",
        "/remediation/catalog/actions",
        "/remediation/catalog/playbooks",
        "/remediation/proposals/from-ai-recommendation",
        "/remediation/proposals/from-playbook",
        "/remediation/proposals/${proposal.id}/submit",
        "/remediation/proposals/${proposal.id}/approve",
        "/remediation/proposals/${rejectTarget.id}/reject",
        "/remediation/proposals/${proposal.id}/convert",
    ):
        assert endpoint in source, endpoint

    assert 'canReview={isAdmin && proposal.status === "PROPOSED"}' in source
    assert 'canSubmit={canOperate && proposal.status === "DRAFT"}' in source
    assert "!rejectReason.trim()" in source
    assert "window.prompt" not in source


def read_folder(path: Path) -> str:
    return "\n".join(read(item) for item in sorted(path.iterdir()) if item.suffix in {".ts", ".tsx"})


def test_detection_control_keeps_every_operation_and_its_confirmation() -> None:
    source = read_folder(APP / "settings" / "detection-control")
    page = read(APP / "settings" / "detection-control" / "page.tsx")

    for operation in (
        "/settings/detection-control",
        "/detection-control/rules",
        "/detection-control/semantic-context",
        "/detection-control/config-versions/${selectedDomain}/validate",
        "/detection-control/config-versions/${selectedDomain}/diff",
        "/detection-control/config-versions/${selectedDomain}/apply",
        "/detection-control/config-versions/${selectedDomain}/rollback",
        "/detection-control/lifecycle/items/${item.id}/${action}",
        "/detection-control/operations/match-preview",
        "/service-operations/services/${selectedService.key}/restart-preview",
        "/service-operations/services/${selectedService.key}/restart",
    ):
        assert operation in source, operation

    assert 'const canWrite = currentUser?.role === "ADMIN";' in page
    assert 'const canApplyConfig = currentUser?.role === "ADMIN";' in page
    assert 'const canRestart = currentUser?.role === "ADMIN";' in source
    # A restart needs a reason, an allowed preview and an explicit confirmation.
    assert "!reason.trim() || !confirmed || !canRestart || !preview?.allowed" in source
    assert "Boolean(canApply && validation?.valid && diff)" in source
    assert "useHashTab(" in page


def test_ai_settings_keep_their_operations() -> None:
    providers = read_folder(APP / "settings" / "ai-providers")
    data_control = read_folder(APP / "settings" / "ai-data-control")
    memory = read(APP / "settings" / "semantic-memory" / "page.tsx")

    for endpoint in ("/ai-providers/settings", "/config", "/test", "/ai-providers/health", "/ai-providers/local-profiles"):
        assert endpoint in providers, endpoint
    for endpoint in (
        "/ai-data-control/policies",
        "/ai-data-control/decisions?limit=40",
        "/ai-data-control/redaction-preview",
        "/ai-data-control/evaluate-preview",
    ):
        assert endpoint in data_control, endpoint
    for endpoint in (
        "/semantic-memory/search",
        "/semantic-memory/index-status",
        "/semantic-memory/auto-index-status",
        "/semantic-memory/${operation}",
        'id: "historical-backfill"',
        'id: "detection-case-backfill"',
        'id: "retention-cleanup"',
    ):
        assert endpoint in memory, endpoint


def test_ai_settings_do_not_say_that_external_providers_receive_data() -> None:
    # The gateway answers with one local provider. If this changes, both pages must
    # warn again that security data can leave the network.
    assert 'if config.key != "local_llama_cpp":' in read(ROOT / "routers" / "ai_providers.py")

    for page in ("ai-providers", "ai-data-control"):
        source = read_folder(APP / "settings" / page)
        assert "EXTERNAL_NOT_USED" in source, page
        for claim in ("may leave your network", "may leave the network", "Can receive data", "can receive security data", "eady to receive"):
            assert claim not in source, f"{page}: {claim}"


def test_confirmations_use_the_shared_dialogs() -> None:
    for path in (ROOT / "frontend" / "src").rglob("*.tsx"):
        source = read(path)
        for native in ("window.confirm(", "window.prompt(", "window.alert("):
            assert native not in source, path


def test_pages_do_not_repeat_their_place_in_the_navigation() -> None:
    # The section tabs already show where the user is.
    for path in (
        EXECUTIVE,
        HEALTH,
        APP / "incidents" / "page.tsx",
        APP / "cases" / "page.tsx",
        APP / "cases" / "kanban" / "page.tsx",
        APP / "network-events" / "page.tsx",
        APP / "dns-telemetry" / "page.tsx",
        APP / "admin" / "users" / "page.tsx",
        APP / "system-information" / "operation-history" / "page.tsx",
        APP / "system-information" / "security-audit" / "page.tsx",
        DETECTION_QUALITY,
        APP / "settings" / "ai-providers" / "page.tsx",
        APP / "settings" / "ai-data-control" / "page.tsx",
        APP / "settings" / "semantic-memory" / "page.tsx",
        APP / "settings" / "detection-control" / "page.tsx",
    ):
        source = read(path)
        assert "EnterpriseBreadcrumbs" not in source, path
        assert "eyebrow=" not in source, path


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
        "It is advice only: the checks and your review decide.",
    ):
        assert capability in source


def test_synthetic_incidents_carry_what_the_scenario_expects() -> None:
    source = read(DETECTION_QUALITY)
    assert "incident.synthetic_expectation?.priority" in source
    assert "incident.synthetic_expectation?.mitre" in source

    for scenario, priority, has_mitre in (
        ("ssh_bruteforce", "HIGH", True),
        ("noisy_operational_baseline", "LOW", False),
        ("suspicious_package_activity", "MEDIUM", True),
    ):
        incident = build_synthetic_incident(
            scenario_name=scenario, index=1, host="fixture", created_by="test"
        )
        expectation = synthetic_expectation(incident)

        assert expectation is not None
        assert expectation["priority"] == priority == incident.recommended_priority
        assert bool(expectation["mitre"]) is has_mitre

    real = Incident(wazuh_doc_id="abc", raw_alert='{"data": {"expected_priority": "LOW"}}')
    assert synthetic_expectation(real) is None


def test_overview_semantics_and_external_observability_remain_canonical() -> None:
    semantics = read(SEMANTIC_STYLES)
    navigation = read(NAVIGATION)

    assert 'status === "CRITICAL"' in semantics
    assert 'severity === "LOW"' in semantics
    assert 'if (severity === "LOW") return "low"' in semantics
    assert 'if (severity === "CRITICAL") return "critical"' in semantics
    assert 'low: {' in semantics
    assert 'badge: "border-blue-800 bg-blue-950/60 text-blue-200"' in semantics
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
