"use client";

import { authFetch, fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";
import { formatDateTime, humanizeLabel, relativeTime } from "@/lib/format";
import {
  SOC_CONTROL_CLASSES,
  SOC_TABLE_CLASSES,
  SOC_TONE_CLASSES,
  cx,
  severityIndicatorClasses,
  type SocTone,
} from "@/lib/semantic-styles";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import AppShell from "@/components/AppShell";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseField,
  EnterpriseIconButton,
  EnterpriseMetricCard,
  EnterpriseMetricStrip,
  EnterpriseModal,
  EnterprisePageHeader,
  EnterprisePanel,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { CheckCircle2, FlaskConical, Loader2, RefreshCw, Sparkles, X } from "lucide-react";

type Incident = {
  id: number;
  status: string | null;
  timestamp: string | null;
  timestamp_local?: string | null;
  timezone?: string | null;
  agent: string | null;
  rule: string | null;
  level: number | null;
  mitre?: string[] | string | Record<string, unknown> | null;
  risk_score: number | null;
  correlation_score: number | null;
  correlated: boolean | null;
  correlation_type: string | null;
  recommended_priority: string | null;
  mitre_ids?: string[] | string | null;
  mitre_techniques?: string[] | string | null;
  raw_alert?: Record<string, unknown> | string | null;
  /** What the test scenario should produce; null for real incidents. */
  synthetic_expectation?: { priority: string | null; mitre: string[] } | null;
};

type IncidentsResponse = {
  items: Incident[];
  page: number;
  limit: number;
  total: number;
  total_pages: number;
};

type ScenarioSummary = {
  scenario: string;
  incidents: number;
  correlated: number;
  priority_validated: number;
  mitre_tagged: number;
  max_risk: number;
  avg_risk: number;
};

type Tone = SocTone;

type SyntheticScenario = {
  id: string;
  title: string;
  rule: string;
  recommended_priority: string;
  risk_score: number;
  correlation_type: string;
  mitre: string[];
};

type SyntheticScenariosResponse = {
  items: SyntheticScenario[];
};

type SyntheticRunResponse = {
  status: string;
  scenario: string;
  host: string;
  count_per_scenario: number;
  created: number;
  incidents: Array<{
    id: number;
    scenario: string | null;
    rule: string | null;
    risk_score: number | null;
    recommended_priority: string | null;
    correlation_score: number | null;
  }>;
};

type DetectionQualityActionGuidance = {
  source: string;
  model: string | null;
  llm_profile?: string | null;
  llm_fallback_used?: boolean;
  llm_latency_ms?: number | null;
  provider_key?: string | null;
  provider_type?: string | null;
  used_external_provider?: boolean;
  redaction_applied?: boolean;
  redaction_mode?: string | null;
  generated_at: string | null;
  error_type: string | null;
  cache_hit?: boolean;
  cached_at?: string | null;
  how_to_execute: string[];
  validation_notes: string;
  recommended_action?: string | null;
};

const KNOWN_SCENARIOS = [
  "ssh_bruteforce",
  "privilege_escalation",
  "malware_indicator",
  "suspicious_package_activity",
  "noisy_operational_baseline",
  "false_positive",
  "real_incident",
  "case_ready",
];

/** Rows of the latest incidents table before "Show all". */
const COLLAPSED_INCIDENT_ROWS = 8;

const READ_ONLY_RUNNER_MESSAGE =
  "Read-only access: synthetic test execution is available only to ADMIN and ANALYST roles.";

const ACTION_GUIDANCE_STORAGE_KEY =
  "ai-soc:detection-quality-action-guidance:v1";

function isActionGuidance(
  value: unknown
): value is DetectionQualityActionGuidance {
  if (!value || typeof value !== "object") return false;

  const candidate = value as Partial<DetectionQualityActionGuidance>;

  return (
    Array.isArray(candidate.how_to_execute) &&
    candidate.how_to_execute.every((step) => typeof step === "string") &&
    typeof candidate.validation_notes === "string"
  );
}

function formatLlmProfile(profile?: string | null) {
  const normalized = String(profile ?? "").toLowerCase();

  if (normalized === "fast") return "Fast";
  if (normalized === "standard") return "Standard";
  if (normalized === "quality") return "High quality";

  return "Unknown";
}

function formatGuidanceModelLabel(guidance: DetectionQualityActionGuidance) {
  const profileLabel = formatLlmProfile(guidance.llm_profile);
  const fallbackSuffix = guidance.llm_fallback_used ? " fallback" : "";

  if (guidance.llm_profile) {
    return `${profileLabel}${fallbackSuffix}`;
  }

  return guidance.source === "local_ai" ? "LLM" : "Fallback";
}

function loadStoredActionGuidance(): Record<
  string,
  DetectionQualityActionGuidance
> {
  if (typeof window === "undefined") return {};

  try {
    const rawValue = window.localStorage.getItem(ACTION_GUIDANCE_STORAGE_KEY);
    if (!rawValue) return {};

    const parsed = JSON.parse(rawValue);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }

    return Object.fromEntries(
      Object.entries(parsed).filter((entry): entry is [
        string,
        DetectionQualityActionGuidance,
      ] => typeof entry[0] === "string" && isActionGuidance(entry[1]))
    );
  } catch {
    return {};
  }
}

function storeActionGuidance(
  guidanceByKey: Record<string, DetectionQualityActionGuidance>
) {
  if (typeof window === "undefined") return;

  try {
    window.localStorage.setItem(
      ACTION_GUIDANCE_STORAGE_KEY,
      JSON.stringify(guidanceByKey)
    );
  } catch {
    // localStorage persistence is a convenience; generation state still works in memory.
  }
}

async function fetchJson<T>(path: string): Promise<T> {
  const response = await authFetch(path, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}


async function fetchSyntheticScenarios(): Promise<SyntheticScenariosResponse> {
  const currentUser = getStoredUser();

  if (currentUser?.role === "VIEWER") {
    return Promise.resolve({ items: [] });
  }

  return fetchJson<SyntheticScenariosResponse>("/synthetic-tests/scenarios");
}

async function runSyntheticTest(payload: {
  scenario: string;
  count: number;
  host: string;
  created_by: string;
}): Promise<SyntheticRunResponse> {
  const response = await authFetch(`/synthetic-tests/run`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    let detail = `API error ${response.status}`;

    try {
      const body = await response.json();
      detail = body?.detail?.message ?? body?.detail ?? detail;
    } catch {
      // keep default error
    }

    throw new Error(String(detail));
  }

  return response.json();
}

async function fetchDetectionQualityActionGuidance(payload: {
  summary: string;
  recommended_action: string;
  quality_score: number;
  total_synthetic: number;
  scenario_name?: string | null;
  force_refresh?: boolean;
  weakest_scenario: Record<string, unknown> | null;
  signals: Array<Record<string, unknown>>;
  gaps: Record<string, unknown>;
}): Promise<DetectionQualityActionGuidance> {
  const response = await authFetch(`/detection-quality/action-guidance`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    let detail = `API error ${response.status}`;

    try {
      const body = await response.json();
      detail = body?.detail?.message ?? body?.detail ?? detail;
    } catch {
      // keep default error
    }

    throw new Error(String(detail));
  }

  return response.json();
}

function safeStringify(value: unknown): string {
  try {
    return JSON.stringify(value ?? {});
  } catch {
    return "";
  }
}

function incidentText(incident: Incident): string {
  return [
    incident.rule,
    incident.agent,
    incident.status,
    incident.correlation_type,
    incident.recommended_priority,
    safeStringify(incident.raw_alert),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
}

function isSyntheticIncident(incident: Incident): boolean {
  const text = incidentText(incident);

  return (
    text.includes("synthetic") ||
    text.includes("sovereign-ai-soc-synthetic") ||
    KNOWN_SCENARIOS.some((scenario) => text.includes(scenario))
  );
}

function extractScenario(incident: Incident): string {
  const text = incidentText(incident);

  for (const scenario of KNOWN_SCENARIOS) {
    if (text.includes(scenario)) {
      return scenario;
    }
  }

  const rawText = safeStringify(incident.raw_alert);
  const match = rawText.match(/"scenario"\s*:\s*"([^"]+)"/i);

  if (match?.[1]) {
    return match[1];
  }

  return "unknown_synthetic";
}

function extractMitreIds(incident: Incident): string[] {
  const values: string[] = [];
  const addMitreValue = (value: unknown) => {
    if (!value) return;

    if (Array.isArray(value)) {
      for (const item of value) {
        addMitreValue(item);
      }
      return;
    }

    if (typeof value === "object") {
      for (const item of Object.values(value as Record<string, unknown>)) {
        addMitreValue(item);
      }
      return;
    }

    const text = String(value).trim();
    if (!text || text === "[]" || text === "{}") return;

    try {
      addMitreValue(JSON.parse(text));
      return;
    } catch {
      // Keep parsing as plain text below.
    }

    const matches = text.toUpperCase().match(/T\d{4}(?:\.\d{3})?/g);
    if (matches?.length) {
      values.push(...matches);
      return;
    }

    values.push(text);
  };

  addMitreValue(incident.mitre);

  addMitreValue(incident.mitre_ids);
  addMitreValue(incident.mitre_techniques);

  const text = incidentText(incident).toUpperCase();
  const matches = text.match(/T\d{4}(?:\.\d{3})?/g) ?? [];
  values.push(...matches);

  return Array.from(new Set(values.filter(Boolean)));
}

function extractExpectedPriority(incident: Incident): string | null {
  const expected = incident.synthetic_expectation?.priority?.trim();
  if (expected) return expected.toUpperCase();

  const rawAlert = incident.raw_alert;

  if (rawAlert && typeof rawAlert === "object" && !Array.isArray(rawAlert)) {
    const data = rawAlert.data;

    if (data && typeof data === "object" && !Array.isArray(data)) {
      const value = (data as Record<string, unknown>).expected_priority;

      if (typeof value === "string" && value.trim()) {
        return value.trim().toUpperCase();
      }
    }
  }

  if (typeof rawAlert === "string") {
    try {
      const parsed = JSON.parse(rawAlert);

      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const data = (parsed as Record<string, unknown>).data;

        if (data && typeof data === "object" && !Array.isArray(data)) {
          const value = (data as Record<string, unknown>).expected_priority;

          if (typeof value === "string" && value.trim()) {
            return value.trim().toUpperCase();
          }
        }
      }
    } catch {
      // fall back to regex extraction below
    }
  }

  const match = safeStringify(rawAlert).match(
    /"expected_priority"\s*:\s*"([^"]+)"/i
  );

  return match?.[1]?.trim().toUpperCase() ?? null;
}

function priorityIsHighOrCritical(priority: string | null | undefined): boolean {
  const value = (priority ?? "").toUpperCase();
  return value === "HIGH" || value === "CRITICAL";
}

function priorityMatchesSyntheticExpectation(incident: Incident): boolean {
  const expectedPriority = extractExpectedPriority(incident);
  const actualPriority = (incident.recommended_priority ?? "").toUpperCase();

  if (expectedPriority) {
    return actualPriority === expectedPriority;
  }

  return priorityIsHighOrCritical(actualPriority);
}

/** Some scenarios describe routine activity, which has no MITRE technique. */
function mitreMatchesSyntheticExpectation(incident: Incident): boolean {
  const expected = incident.synthetic_expectation?.mitre;
  const found = extractMitreIds(incident);

  if (!expected) return found.length > 0;
  return expected.every((technique) => found.includes(technique.toUpperCase()));
}

function pct(value: number, total: number): number {
  if (!total) return 0;
  return Math.round((value / total) * 100);
}

function toneForCoverage(percent: number, hasData: boolean): Tone {
  if (!hasData) return "neutral";
  if (percent >= 90) return "success";
  if (percent >= 70) return "primary";
  if (percent >= 40) return "warning";
  return "danger";
}

function scenarioQualityScore(row: ScenarioSummary) {
  if (!row.incidents) return 0;

  return Math.round(
    (pct(row.correlated, row.incidents) +
      pct(row.priority_validated, row.incidents) +
      pct(row.mitre_tagged, row.incidents)) /
      3
  );
}

function scenarioGapCount(row: ScenarioSummary) {
  return (
    Math.max(row.incidents - row.correlated, 0) +
    Math.max(row.incidents - row.priority_validated, 0) +
    Math.max(row.incidents - row.mitre_tagged, 0)
  );
}

/** Lowest quality first; with the same quality, the scenario with more gaps first. */
function compareWeakestFirst(a: ScenarioSummary, b: ScenarioSummary) {
  const qualityDelta = scenarioQualityScore(a) - scenarioQualityScore(b);
  if (qualityDelta !== 0) return qualityDelta;
  return scenarioGapCount(b) - scenarioGapCount(a);
}

function topGapLabel({
  correlationGap,
  priorityGap,
  mitreGap,
}: {
  correlationGap: number;
  priorityGap: number;
  mitreGap: number;
}) {
  const gaps = [
    ["correlation", correlationGap],
    ["priority assignment", priorityGap],
    ["MITRE mapping", mitreGap],
  ] as const;

  return [...gaps].sort((a, b) => b[1] - a[1])[0];
}

export default function DetectionQualityPage() {
  const [incidentsData, setIncidentsData] = useState<IncidentsResponse | null>(
    null
  );
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [syntheticScenarios, setSyntheticScenarios] = useState<SyntheticScenario[]>([]);
  const [selectedScenario, setSelectedScenario] = useState("all");
  const [syntheticCount, setSyntheticCount] = useState(1);
  const [syntheticHost, setSyntheticHost] = useState("synthetic-sensor-01");
  const [syntheticCreatedBy, setSyntheticCreatedBy] = useState("local_analyst");
  const [runningSynthetic, setRunningSynthetic] = useState(false);
  const [syntheticResult, setSyntheticResult] = useState<SyntheticRunResponse | null>(null);
  const [syntheticError, setSyntheticError] = useState<string | null>(null);
  const [scenariosError, setScenariosError] = useState<string | null>(null);
  const [runnerOpen, setRunnerOpen] = useState(false);
  const [showAllIncidents, setShowAllIncidents] = useState(false);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [actionGuidanceByKey, setActionGuidanceByKey] =
    useState<Record<string, DetectionQualityActionGuidance>>({});
  const [guidanceLoadingByKey, setGuidanceLoadingByKey] =
    useState<Record<string, boolean>>({});
  const [guidanceErrorByKey, setGuidanceErrorByKey] =
    useState<Record<string, string>>({});
  const guidanceInFlightRef = useRef<Record<string, boolean>>({});

  const canOperate =
    currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST";
  const isViewer = currentUser?.role === "VIEWER";

  useEffect(() => {
    setActionGuidanceByKey(loadStoredActionGuidance());
  }, []);

  useEffect(() => {
    setCurrentUser(getStoredUser());

    fetchCurrentUser()
      .then((current) => setCurrentUser(current))
      .catch(() => {
        // authFetch handles expired/invalid sessions globally
      });
  }, []);

  const loadDetectionQuality = useCallback(async () => {
    try {
      setRefreshing(true);
      setError(null);

      const params = new URLSearchParams({
        page: "1",
        limit: "20",
        search: "SYNTHETIC",
      });

      const response = await fetchJson<IncidentsResponse>(
        `/incidents?${params.toString()}`
      );

      setIncidentsData(response);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadDetectionQuality();

    const interval = window.setInterval(() => {
      loadDetectionQuality();
    }, 30000);

    return () => window.clearInterval(interval);
  }, [loadDetectionQuality]);


  useEffect(() => {
    if (!currentUser) return;

    if (!canOperate) {
      setSyntheticScenarios([]);
      setSyntheticError(null);
      setScenariosError(null);
      return;
    }

    fetchSyntheticScenarios()
      .then((response) => {
        setSyntheticScenarios(response.items);
        setScenariosError(null);
      })
      .catch((err) =>
        setScenariosError(
          err instanceof Error ? err.message : "Unable to load synthetic scenarios"
        )
      );
  }, [currentUser, canOperate]);

  function openRunner() {
    setSyntheticError(null);
    setSyntheticResult(null);
    setRunnerOpen(true);
  }

  async function handleRunSyntheticTest() {
    if (!canOperate) {
      setSyntheticError(READ_ONLY_RUNNER_MESSAGE);
      return;
    }
    try {
      setRunningSynthetic(true);
      setSyntheticError(null);
      setSyntheticResult(null);

      const response = await runSyntheticTest({
        scenario: selectedScenario,
        count: syntheticCount,
        host: syntheticHost,
        created_by: syntheticCreatedBy,
      });

      setSyntheticResult(response);
      await loadDetectionQuality();
    } catch (err) {
      setSyntheticError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setRunningSynthetic(false);
    }
  }

  const syntheticIncidents = useMemo(() => {
    const items = incidentsData?.items ?? [];
    return items.filter(isSyntheticIncident);
  }, [incidentsData]);

  const totalSynthetic = syntheticIncidents.length;

  const correlatedSynthetic = syntheticIncidents.filter(
    (incident) => incident.correlated
  ).length;

  const priorityValidatedSynthetic = syntheticIncidents.filter((incident) =>
    priorityMatchesSyntheticExpectation(incident)
  ).length;

  const mitreTaggedSynthetic = syntheticIncidents.filter(mitreMatchesSyntheticExpectation).length;

  const detectionQualityScore = useMemo(() => {
    if (!totalSynthetic) return 0;

    const correlationScore = pct(correlatedSynthetic, totalSynthetic);
    const priorityScore = pct(priorityValidatedSynthetic, totalSynthetic);
    const mitreScore = pct(mitreTaggedSynthetic, totalSynthetic);

    return Math.round((correlationScore + priorityScore + mitreScore) / 3);
  }, [
    totalSynthetic,
    correlatedSynthetic,
    priorityValidatedSynthetic,
    mitreTaggedSynthetic,
  ]);

  const scenarioRows = useMemo<ScenarioSummary[]>(() => {
    const grouped = new Map<string, Incident[]>();

    for (const incident of syntheticIncidents) {
      const scenario = extractScenario(incident);
      const current = grouped.get(scenario) ?? [];
      current.push(incident);
      grouped.set(scenario, current);
    }

    return Array.from(grouped.entries())
      .map(([scenario, incidents]) => {
        const riskValues = incidents.map((incident) => incident.risk_score ?? 0);
        const riskSum = riskValues.reduce((sum, value) => sum + value, 0);

        return {
          scenario,
          incidents: incidents.length,
          correlated: incidents.filter((incident) => incident.correlated)
            .length,
          priority_validated: incidents.filter((incident) =>
            priorityMatchesSyntheticExpectation(incident)
          ).length,
          mitre_tagged: incidents.filter(mitreMatchesSyntheticExpectation).length,
          max_risk: Math.max(...riskValues, 0),
          avg_risk: incidents.length ? Math.round(riskSum / incidents.length) : 0,
        };
      })
      .sort((a, b) => b.incidents - a.incidents);
  }, [syntheticIncidents]);

  const correlationGap = Math.max(totalSynthetic - correlatedSynthetic, 0);
  const priorityGap = Math.max(totalSynthetic - priorityValidatedSynthetic, 0);
  const mitreGap = Math.max(totalSynthetic - mitreTaggedSynthetic, 0);
  const scenariosWeakestFirst = useMemo(
    () => [...scenarioRows].sort(compareWeakestFirst),
    [scenarioRows]
  );
  const weakestScenario = scenariosWeakestFirst[0] ?? null;
  const [dominantGapLabel, dominantGapCount] = topGapLabel({
    correlationGap,
    priorityGap,
    mitreGap,
  });
  // Sent to the AI, and part of the key that finds a saved suggestion again:
  // keep this wording stable. The page shows the plainer text below.
  const detectionBriefSummary =
    totalSynthetic === 0
      ? "No synthetic validation data is loaded yet. Run or ingest synthetic scenarios before assessing detection quality."
      : detectionQualityScore >= 85
        ? "Synthetic validation posture is strong across correlation, priority assignment and MITRE mapping."
        : detectionQualityScore >= 60
          ? "Synthetic validation is partially covered. Review the weakest scenario and close remaining mapping gaps."
          : "Synthetic validation requires attention. Correlation, priority or MITRE signals are missing from the loaded sample.";
  const detectionBriefNextAction =
    totalSynthetic === 0
      ? "Run all synthetic scenarios, wait for ingestion, then refresh this page."
      : dominantGapCount > 0
        ? `Prioritize ${dominantGapLabel} review across ${dominantGapCount} loaded synthetic signal(s).`
        : "Validate the latest synthetic incidents with a human analyst and document tuning evidence before release.";

  const qualityVerdict =
    detectionQualityScore >= 85
      ? "Detection quality is good."
      : detectionQualityScore >= 60
        ? "Detection quality is partial."
        : "Detection quality needs attention.";
  const nextStepText =
    dominantGapCount > 0
      ? `Review ${dominantGapLabel} first: ${dominantGapCount} of ${totalSynthetic} synthetic incidents fail this check.`
      : "Every check passes. Have an analyst review the latest synthetic incidents and record the evidence before a release.";
  const sampleLabel =
    (incidentsData?.total ?? 0) > totalSynthetic
      ? `the latest ${totalSynthetic} of ${incidentsData?.total} synthetic incidents`
      : `${totalSynthetic} synthetic incident${totalSynthetic === 1 ? "" : "s"}`;

  const guidanceScenarioName =
    weakestScenario?.scenario ?? "overall_detection_quality";
  const buildGuidanceKey = useCallback(
    (scenarioName: string, recommendedAction: string) =>
      `${scenarioName}::${recommendedAction}`,
    []
  );
  const guidanceKey = buildGuidanceKey(
    guidanceScenarioName,
    detectionBriefNextAction
  );
  const currentActionGuidance = actionGuidanceByKey[guidanceKey] ?? null;
  const currentGuidanceLoading = Boolean(guidanceLoadingByKey[guidanceKey]);
  const currentGuidanceError = guidanceErrorByKey[guidanceKey] ?? null;

  const generateActionGuidance = useCallback(async () => {
    if (actionGuidanceByKey[guidanceKey]) return;
    if (guidanceLoadingByKey[guidanceKey]) return;
    if (guidanceInFlightRef.current[guidanceKey]) return;

    const weakestScenarioPayload = weakestScenario
      ? {
          scenario: weakestScenario.scenario,
          incidents: weakestScenario.incidents,
          correlated: weakestScenario.correlated,
          priority_validated: weakestScenario.priority_validated,
          mitre_tagged: weakestScenario.mitre_tagged,
          avg_risk: weakestScenario.avg_risk,
          max_risk: weakestScenario.max_risk,
          quality_score: scenarioQualityScore(weakestScenario),
        }
      : null;

    guidanceInFlightRef.current[guidanceKey] = true;
    setGuidanceLoadingByKey((previous) => ({
      ...previous,
      [guidanceKey]: true,
    }));
    setGuidanceErrorByKey((previous) => {
      const next = { ...previous };
      delete next[guidanceKey];
      return next;
    });

    try {
      const response = await fetchDetectionQualityActionGuidance({
        summary: detectionBriefSummary,
        recommended_action: detectionBriefNextAction,
        quality_score: detectionQualityScore,
        total_synthetic: totalSynthetic,
        scenario_name: guidanceScenarioName,
        weakest_scenario: weakestScenarioPayload,
        signals: [
          {
            label: "Correlation coverage",
            value: pct(correlatedSynthetic, totalSynthetic),
            covered: correlatedSynthetic,
            total: totalSynthetic,
          },
          {
            label: "Priority validation",
            value: pct(priorityValidatedSynthetic, totalSynthetic),
            covered: priorityValidatedSynthetic,
            total: totalSynthetic,
          },
          {
            label: "MITRE coverage",
            value: pct(mitreTaggedSynthetic, totalSynthetic),
            covered: mitreTaggedSynthetic,
            total: totalSynthetic,
          },
        ],
        gaps: {
          correlation: correlationGap,
          priority_assignment: priorityGap,
          mitre_mapping: mitreGap,
          dominant_gap: dominantGapLabel,
          dominant_gap_count: dominantGapCount,
        },
      });

      setActionGuidanceByKey((previous) => {
        const next = {
          ...previous,
          [guidanceKey]: response,
        };
        storeActionGuidance(next);
        return next;
      });
    } catch (err) {
      setGuidanceErrorByKey((previous) => ({
        ...previous,
        [guidanceKey]:
          err instanceof Error ? err.message : "Unable to generate LLM guidance",
      }));
    } finally {
      guidanceInFlightRef.current[guidanceKey] = false;
      setGuidanceLoadingByKey((previous) => ({
        ...previous,
        [guidanceKey]: false,
      }));
    }
  }, [
    actionGuidanceByKey,
    guidanceLoadingByKey,
    guidanceKey,
    guidanceScenarioName,
    detectionBriefSummary,
    detectionBriefNextAction,
    detectionQualityScore,
    totalSynthetic,
    correlatedSynthetic,
    priorityValidatedSynthetic,
    mitreTaggedSynthetic,
    correlationGap,
    priorityGap,
    mitreGap,
    dominantGapLabel,
    dominantGapCount,
    weakestScenario,
  ]);

  const runTestButton = (
    <EnterpriseButton
      onClick={openRunner}
      tone="primary"
      size="xs"
      icon={<FlaskConical aria-hidden="true" className="h-3.5 w-3.5" />}
    >
      Run synthetic test
    </EnterpriseButton>
  );

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Detection quality"
        description="Synthetic tests show whether simulated attacks are correlated, prioritised and mapped to MITRE as expected."
        secondaryActions={
          <EnterpriseIconButton
            icon={
              <RefreshCw
                aria-hidden="true"
                className={cx("h-4 w-4", refreshing && "animate-spin")}
              />
            }
            label="Refresh detection quality"
            onClick={() => void loadDetectionQuality()}
          />
        }
        primaryAction={canOperate && totalSynthetic > 0 ? runTestButton : null}
      />

      {error && (
        <EnterpriseErrorState
          title="Unable to load detection quality data"
          message={`API error: ${error}${incidentsData ? ". Last loaded data remains visible." : ""}`}
          onRetry={loadDetectionQuality}
          className="mb-4"
        />
      )}

      {syntheticResult && !runnerOpen && (
        <SyntheticRunNotice
          result={syntheticResult}
          onDismiss={() => setSyntheticResult(null)}
          className="mb-6"
        />
      )}

      {loading ? (
        <EnterprisePanel>
          <EnterpriseSkeleton label="Loading detection quality data" rows={5} />
        </EnterprisePanel>
      ) : !incidentsData ? null : totalSynthetic === 0 ? (
        <EnterpriseSection>
          <EnterpriseEmptyState
            icon={<FlaskConical aria-hidden="true" className="h-5 w-5" />}
            title="No synthetic tests yet"
            description="A synthetic test adds simulated incidents, for example an SSH brute force, and checks that the SOC correlates them, gives them the right priority and maps them to MITRE. The incidents are marked SYNTHETIC in the incident list."
            action={
              canOperate ? (
                runTestButton
              ) : isViewer ? (
                <p className="text-xs text-slate-500">{READ_ONLY_RUNNER_MESSAGE}</p>
              ) : null
            }
          />
        </EnterpriseSection>
      ) : (
        <div className="space-y-6">
          <EnterpriseMetricStrip>
            <EnterpriseMetricCard
              stacked
              title="Quality score"
              value={`${detectionQualityScore}%`}
              subtitle="Average of the three checks"
              tone={toneForCoverage(detectionQualityScore, totalSynthetic > 0)}
            />
            <EnterpriseMetricCard
              stacked
              title="Correlated"
              value={`${pct(correlatedSynthetic, totalSynthetic)}%`}
              subtitle={`${correlatedSynthetic} of ${totalSynthetic} incidents`}
              tone={toneForCoverage(pct(correlatedSynthetic, totalSynthetic), totalSynthetic > 0)}
            />
            <EnterpriseMetricCard
              stacked
              title="Priority as expected"
              value={`${pct(priorityValidatedSynthetic, totalSynthetic)}%`}
              subtitle={`${priorityValidatedSynthetic} of ${totalSynthetic} incidents`}
              tone={toneForCoverage(
                pct(priorityValidatedSynthetic, totalSynthetic),
                totalSynthetic > 0
              )}
            />
            <EnterpriseMetricCard
              stacked
              title="MITRE as expected"
              value={`${pct(mitreTaggedSynthetic, totalSynthetic)}%`}
              subtitle={`${mitreTaggedSynthetic} of ${totalSynthetic} incidents`}
              tone={toneForCoverage(pct(mitreTaggedSynthetic, totalSynthetic), totalSynthetic > 0)}
            />
          </EnterpriseMetricStrip>

          <EnterpriseSection title="Recommended next step">
            <div className="grid gap-5 lg:grid-cols-2 lg:gap-0">
              <div className="space-y-2 text-sm leading-6 lg:pr-6">
                <p className="text-slate-200">
                  {qualityVerdict} {nextStepText}
                </p>
                {weakestScenario && scenarioGapCount(weakestScenario) > 0 && (
                  <p className="text-slate-400">
                    Weakest scenario:{" "}
                    <span className="font-medium text-slate-200">
                      {humanizeLabel(weakestScenario.scenario)}
                    </span>
                  </p>
                )}
                <p className="text-xs leading-5 text-slate-500">
                  An analyst must confirm every tuning or release decision.
                </p>
              </div>

              <AiSuggestion
                guidance={currentActionGuidance}
                loading={currentGuidanceLoading}
                error={currentGuidanceError}
                onGenerate={generateActionGuidance}
              />
            </div>
          </EnterpriseSection>

          <EnterpriseSection
            title="Scenario quality breakdown"
            description={`Weakest scenario first, based on ${sampleLabel}.`}
          >
            <ScenarioTable rows={scenariosWeakestFirst} />
          </EnterpriseSection>

          <EnterpriseSection
            title="Latest synthetic incidents"
            description="The simulated incidents behind these numbers, newest first."
            actions={
              syntheticIncidents.length > COLLAPSED_INCIDENT_ROWS ? (
                <EnterpriseButton
                  tone="secondary"
                  size="xs"
                  ariaPressed={showAllIncidents}
                  onClick={() => setShowAllIncidents((current) => !current)}
                >
                  {showAllIncidents
                    ? `Show latest ${COLLAPSED_INCIDENT_ROWS}`
                    : `Show all ${Math.min(syntheticIncidents.length, 25)}`}
                </EnterpriseButton>
              ) : null
            }
          >
            <SyntheticIncidentTable
              incidents={syntheticIncidents.slice(
                0,
                showAllIncidents ? 25 : COLLAPSED_INCIDENT_ROWS
              )}
            />
          </EnterpriseSection>
        </div>
      )}

      <EnterpriseModal
        open={runnerOpen && canOperate}
        title="Synthetic test runner"
        description="Adds simulated incidents to the SOC. They go through the same views as real incidents and are marked SYNTHETIC."
        onClose={() => setRunnerOpen(false)}
        closeDisabled={runningSynthetic}
        actions={
          <>
            <EnterpriseButton
              tone="secondary"
              onClick={() => setRunnerOpen(false)}
              disabled={runningSynthetic}
            >
              {syntheticResult ? "Close" : "Cancel"}
            </EnterpriseButton>
            <EnterpriseButton
              tone="primary"
              onClick={() => void handleRunSyntheticTest()}
              disabled={runningSynthetic}
              icon={
                runningSynthetic ? (
                  <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />
                ) : undefined
              }
            >
              {runningSynthetic
                ? "Running..."
                : syntheticResult
                  ? "Run again"
                  : "Run synthetic test"}
            </EnterpriseButton>
          </>
        }
      >
        <div className="space-y-4">
          <EnterpriseField
            label="Scenario"
            hint={
              scenariosError
                ? `The scenario list could not be loaded (${scenariosError}). Only "All scenarios" is available.`
                : scenarioHint(selectedScenario, syntheticScenarios)
            }
          >
            <select
              value={selectedScenario}
              onChange={(event) => setSelectedScenario(event.target.value)}
              className={ENTERPRISE_FIELD_CLASS}
            >
              <option value="all">All scenarios</option>
              {syntheticScenarios.map((scenario) => (
                <option key={scenario.id} value={scenario.id}>
                  {humanizeLabel(scenario.id)}
                </option>
              ))}
            </select>
          </EnterpriseField>

          <EnterpriseField label="Count per scenario" hint="From 1 to 10 incidents.">
            <input
              type="number"
              min={1}
              max={10}
              value={syntheticCount}
              onChange={(event) =>
                setSyntheticCount(
                  Math.max(1, Math.min(Number(event.target.value || 1), 10))
                )
              }
              className={ENTERPRISE_FIELD_CLASS}
            />
          </EnterpriseField>

          <div className="grid gap-4 sm:grid-cols-2">
            <EnterpriseField label="Host" hint="Shown as the affected host.">
              <input
                value={syntheticHost}
                onChange={(event) => setSyntheticHost(event.target.value)}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>
            <EnterpriseField label="Created by" hint="Recorded in the incident history.">
              <input
                value={syntheticCreatedBy}
                onChange={(event) => setSyntheticCreatedBy(event.target.value)}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>
          </div>

          {syntheticError && (
            <EnterpriseErrorState title="The synthetic test failed" message={syntheticError} />
          )}

          {syntheticResult && <SyntheticRunNotice result={syntheticResult} />}
        </div>
      </EnterpriseModal>
    </AppShell>
  );
}

function scenarioHint(selected: string, scenarios: SyntheticScenario[]) {
  if (selected === "all") {
    return scenarios.length > 0 ? `Runs all ${scenarios.length} scenarios.` : undefined;
  }

  const scenario = scenarios.find((item) => item.id === selected);
  if (!scenario) return undefined;

  return [
    `Expected: ${humanizeLabel(scenario.recommended_priority).toLowerCase()} priority`,
    `risk ${scenario.risk_score}`,
    scenario.mitre.length > 0 ? `MITRE ${scenario.mitre.join(", ")}` : "no MITRE technique",
  ].join(" · ");
}

function SyntheticRunNotice({
  result,
  onDismiss,
  className,
}: {
  result: SyntheticRunResponse;
  onDismiss?: () => void;
  className?: string;
}) {
  const latest = result.incidents.slice(0, 6);

  return (
    <div
      role="status"
      className={cx(
        "flex items-start gap-3 rounded-lg border p-3 text-sm leading-6",
        SOC_TONE_CLASSES.success.panel,
        className
      )}
    >
      <CheckCircle2
        aria-hidden="true"
        className={cx("mt-1 h-4 w-4 shrink-0", SOC_TONE_CLASSES.success.text)}
      />
      <p className="min-w-0 flex-1 break-words text-slate-200">
        Created {result.created} synthetic incident{result.created === 1 ? "" : "s"} on host{" "}
        <span className="font-mono text-[13px]">{result.host}</span>
        {latest.length > 0 && ": "}
        {latest.map((item, index) => (
          <span key={item.id}>
            {index > 0 && ", "}
            <Link
              href={`/incidents/${item.id}`}
              className={cx(
                "rounded-sm font-medium text-cyan-300 hover:text-cyan-200",
                SOC_CONTROL_CLASSES.focus
              )}
            >
              #{item.id}
            </Link>
          </span>
        ))}
        {result.incidents.length > latest.length &&
          ` and ${result.incidents.length - latest.length} more`}
        .
      </p>
      {onDismiss && (
        <EnterpriseIconButton
          icon={<X aria-hidden="true" className="h-4 w-4" />}
          label="Dismiss test result"
          onClick={onDismiss}
          tone="ghost"
          size="xs"
        />
      )}
    </div>
  );
}

function AiSuggestion({
  guidance,
  loading,
  error,
  onGenerate,
}: {
  guidance: DetectionQualityActionGuidance | null;
  loading: boolean;
  error: string | null;
  onGenerate: () => void;
}) {
  return (
    <div className="space-y-3 border-t border-slate-800 pt-5 lg:border-l lg:border-t-0 lg:pl-6 lg:pt-0">
      <div>
        <h3 className="flex items-center gap-2 text-sm font-medium text-slate-100">
          <Sparkles aria-hidden="true" className="h-4 w-4 text-cyan-400" />
          AI suggestion
        </h3>
        <p className="mt-1 text-sm leading-6 text-slate-400">
          How to carry out this step. It is advice only: the checks and your review decide.
        </p>
      </div>

      {!guidance && !error && (
        <EnterpriseButton onClick={onGenerate} disabled={loading} tone="secondary" size="xs">
          {loading ? "Generating..." : "Generate AI suggestion"}
        </EnterpriseButton>
      )}

      {loading ? (
        <EnterpriseSkeleton label="Generating AI suggestion" rows={2} />
      ) : error ? (
        <EnterpriseErrorState
          title="AI suggestion unavailable"
          message={error}
          onRetry={onGenerate}
        />
      ) : guidance ? (
        <div className="space-y-3">
          <ol className="list-decimal space-y-1.5 pl-5 text-sm leading-6 text-slate-200 marker:text-slate-500">
            {guidance.how_to_execute.map((step, index) => (
              <li key={`${step}-${index}`}>{step}</li>
            ))}
          </ol>
          <p className="text-sm leading-6 text-slate-400">{guidance.validation_notes}</p>
          <details className="text-sm">
            <summary
              className={cx(
                "cursor-pointer rounded-sm text-xs text-slate-500 hover:text-slate-300",
                SOC_CONTROL_CLASSES.focus
              )}
            >
              How it was generated
            </summary>
            <div className="mt-3">
              <EnterpriseFactList
                facts={[
                  {
                    label: "Model",
                    value: `${formatGuidanceModelLabel(guidance)}${
                      guidance.model ? ` (${guidance.model})` : ""
                    }${guidance.cache_hit ? ", from cache" : ""}`,
                  },
                  { label: "Generated", value: formatDateTime(guidance.generated_at) },
                  {
                    label: "Response time",
                    value:
                      typeof guidance.llm_latency_ms === "number"
                        ? `${guidance.llm_latency_ms} ms`
                        : "-",
                  },
                  { label: "Provider", value: guidance.provider_key || "local_ollama", mono: true },
                  { label: "External AI", value: guidance.used_external_provider ? "Yes" : "No" },
                  {
                    label: "Redaction",
                    value: guidance.redaction_applied
                      ? humanizeLabel(guidance.redaction_mode, "Applied")
                      : "Not applied",
                  },
                ]}
              />
            </div>
          </details>
        </div>
      ) : null}
    </div>
  );
}

function CoverageCell({ covered, total }: { covered: number; total: number }) {
  const percent = pct(covered, total);
  const tone = toneForCoverage(percent, total > 0);
  const needsAttention = tone === "warning" || tone === "danger";

  return (
    <td className={SOC_TABLE_CLASSES.cell}>
      <span
        className={cx("tabular-nums", needsAttention && cx("font-medium", SOC_TONE_CLASSES[tone].text))}
      >
        {percent}%
      </span>
      <span className={SOC_TABLE_CLASSES.secondary}>
        {covered} of {total}
      </span>
    </td>
  );
}

function ScenarioTable({ rows }: { rows: ScenarioSummary[] }) {
  return (
    <div
      role="region"
      aria-label="Synthetic scenario coverage"
      tabIndex={0}
      className={cx("-mx-3 overflow-x-auto", SOC_CONTROL_CLASSES.focus)}
    >
      <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[760px]")}>
        <colgroup>
          <col />
          <col className="w-[22%]" />
          <col className="w-[13%]" />
          <col className="w-[16%]" />
          <col className="w-[14%]" />
          <col className="w-[12%]" />
        </colgroup>
        <thead className={SOC_TABLE_CLASSES.head}>
          <tr>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Scenario</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Quality</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Correlated</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Priority as expected</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>MITRE as expected</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Highest risk</th>
          </tr>
        </thead>
        <tbody className={SOC_TABLE_CLASSES.body}>
          {rows.map((row) => {
            const quality = scenarioQualityScore(row);

            return (
              <tr key={row.scenario} className={SOC_TABLE_CLASSES.row}>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <span className="break-words font-medium text-slate-100">
                    {humanizeLabel(row.scenario)}
                  </span>
                  <span className={SOC_TABLE_CLASSES.secondary}>
                    {row.incidents} incident{row.incidents === 1 ? "" : "s"}
                  </span>
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <span className="flex items-center gap-3">
                    <span className="w-10 shrink-0 font-medium tabular-nums">{quality}%</span>
                    <span
                      aria-hidden="true"
                      className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-slate-800"
                    >
                      <span
                        className={cx(
                          "block h-full rounded-full",
                          SOC_TONE_CLASSES[toneForCoverage(quality, row.incidents > 0)].bar
                        )}
                        style={{ width: `${quality}%` }}
                      />
                    </span>
                  </span>
                </td>
                <CoverageCell covered={row.correlated} total={row.incidents} />
                <CoverageCell covered={row.priority_validated} total={row.incidents} />
                <CoverageCell covered={row.mitre_tagged} total={row.incidents} />
                <td className={SOC_TABLE_CLASSES.cell}>
                  <span className="tabular-nums">{row.max_risk}</span>
                  <span className={SOC_TABLE_CLASSES.secondary}>Average {row.avg_risk}</span>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function SyntheticIncidentTable({ incidents }: { incidents: Incident[] }) {
  return (
    <div
      role="region"
      aria-label="Latest synthetic incidents"
      tabIndex={0}
      className={cx("-mx-3 overflow-x-auto", SOC_CONTROL_CLASSES.focus)}
    >
      <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[860px]")}>
        <colgroup>
          <col />
          <col className="w-[18%]" />
          <col className="w-[11%]" />
          <col className="w-[8%]" />
          <col className="w-[11%]" />
          <col className="w-[15%]" />
        </colgroup>
        <thead className={SOC_TABLE_CLASSES.head}>
          <tr>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Incident</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Host</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Priority</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Risk</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Correlated</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Detected</th>
          </tr>
        </thead>
        <tbody className={SOC_TABLE_CLASSES.body}>
          {incidents.map((incident) => {
            const detectedAt = incident.timestamp ?? incident.timestamp_local;
            const relative = relativeTime(detectedAt);

            return (
              <tr key={incident.id} className={SOC_TABLE_CLASSES.row}>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <Link
                    href={`/incidents/${incident.id}`}
                    title={incident.rule ?? undefined}
                    className={cx(
                      "line-clamp-2 break-words rounded-sm font-medium text-slate-100 hover:text-cyan-300",
                      SOC_CONTROL_CLASSES.focus
                    )}
                  >
                    {incident.rule ?? `Incident #${incident.id}`}
                  </Link>
                  <span className={SOC_TABLE_CLASSES.secondary}>#{incident.id}</span>
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <span className="break-words font-mono text-[13px]">{incident.agent ?? "-"}</span>
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <span className="flex items-center gap-2">
                    <span
                      aria-hidden="true"
                      className={cx(
                        "h-2 w-2 shrink-0 rounded-full",
                        severityIndicatorClasses(incident.recommended_priority)
                      )}
                    />
                    {humanizeLabel(incident.recommended_priority, "Not set")}
                  </span>
                </td>
                <td className={cx(SOC_TABLE_CLASSES.cell, "tabular-nums")}>
                  {incident.risk_score ?? "-"}
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  {incident.correlated ? "Yes" : "No"}
                  {incident.correlation_score !== null &&
                    incident.correlation_score !== undefined && (
                      <span className={SOC_TABLE_CLASSES.secondary}>
                        Score {incident.correlation_score}
                      </span>
                    )}
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  {relative || formatDateTime(detectedAt)}
                  {relative && (
                    <span className={SOC_TABLE_CLASSES.secondary}>{formatDateTime(detectedAt)}</span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
