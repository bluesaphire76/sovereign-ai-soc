"use client";

import { useEffect, useMemo, useState, type ReactNode } from "react";
import Link from "next/link";
import { ExternalLink, RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseDisclosure,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterpriseSection,
  EnterpriseSkeleton,
  EnterpriseStatusBadge,
  type EnterpriseFact,
} from "@/components/enterprise";
import { authFetch } from "@/lib/auth";
import { formatDateTime, humanizeLabel, relativeTime } from "@/lib/format";
import {
  SOC_CONTROL_CLASSES,
  SOC_TONE_CLASSES,
  cx,
  riskScoreTone,
  statusTone,
  type SocTone,
} from "@/lib/semantic-styles";

type HealthStatus = "OK" | "WARN" | "ERROR" | string;

type HealthComponent = {
  component: string;
  status: HealthStatus;
  message: string;
  latency_ms: number;
  checked_at: string;
  details: Record<string, unknown>;
};

type LatestIncident = {
  id: number;
  timestamp: string | null;
  agent: string | null;
  rule: string | null;
  status: string | null;
  risk_score: number | null;
  correlation_score: number | null;
};

type ActiveUsers = {
  count: number;
  window_seconds: number;
  roles?: Record<string, number>;
};

type PlatformHealth = {
  status: HealthStatus;
  checked_at: string;
  components: HealthComponent[];
  active_users?: ActiveUsers;
  latest_incident: LatestIncident | null;
};

const COMPONENT_GROUPS: ReadonlyArray<{ title: string; components: readonly string[] }> = [
  {
    title: "Core services",
    components: ["api", "postgres", "ai_soc_worker", "ai_runtime", "ollama", "qdrant"],
  },
  {
    title: "Event intake",
    components: [
      "wazuh_indexer",
      "wazuh_ingest",
      "event_processing_queue",
      "active_event_sources",
      "latest_raw_event_freshness",
      "latest_security_alert_freshness",
      "latest_incident_freshness",
      "latest_network_event_freshness",
      "suricata_sensor",
      "suricata_ingest",
    ],
  },
  {
    title: "Monitoring and access",
    components: ["grafana", "prometheus", "alertmanager", "cloudflare_tunnel"],
  },
];

const COMPONENT_LABELS: Record<string, string> = {
  api: "API",
  postgres: "PostgreSQL",
  ai_soc_worker: "Worker",
  ai_runtime: "AI model",
  ollama: "Ollama",
  qdrant: "Qdrant",
  wazuh_indexer: "Wazuh indexer",
  wazuh_ingest: "Wazuh intake",
  event_processing_queue: "Processing queue",
  active_event_sources: "Event sources",
  latest_raw_event_freshness: "Latest event",
  latest_security_alert_freshness: "Latest security alert",
  latest_incident_freshness: "Latest incident",
  latest_network_event_freshness: "Latest network event",
  suricata_sensor: "Suricata sensor",
  suricata_ingest: "Suricata intake",
  grafana: "Grafana",
  prometheus: "Prometheus",
  alertmanager: "Alertmanager",
  cloudflare_tunnel: "Cloudflare tunnel",
};

const STATUS_LABELS: Record<string, string> = { OK: "Working", WARN: "Warning", ERROR: "Error" };

function componentLabel(component: string) {
  return COMPONENT_LABELS[component] ?? humanizeLabel(component);
}

function needsAttention(item: HealthComponent) {
  return item.status !== "OK";
}

/** Errors before warnings before anything else. */
function severityRank(item: HealthComponent) {
  return item.status === "ERROR" ? 0 : item.status === "WARN" ? 1 : 2;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readUnknown(root: unknown, path: string[]): unknown {
  let current: unknown = root;

  for (const key of path) {
    if (!isRecord(current)) return undefined;
    current = current[key];
  }

  return current;
}

function readRecord(root: unknown, path: string[]): Record<string, unknown> {
  const value = readUnknown(root, path);
  return isRecord(value) ? value : {};
}

function readString(root: unknown, path: string[], fallback = "-") {
  const value = readUnknown(root, path);

  if (value === null || value === undefined || value === "") {
    return fallback;
  }

  return String(value);
}

function readNumber(root: unknown, path: string[]): number | null {
  const value = readUnknown(root, path);

  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }

  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }

  return null;
}

function formatNumber(value: number | null, suffix = "") {
  if (value === null || value === undefined) return "-";

  const formatted = Number.isInteger(value) ? String(value) : value.toFixed(2);

  return suffix ? `${formatted} ${suffix}` : formatted;
}

function formatLlmProfile(profile: string) {
  const normalized = profile.toLowerCase();

  if (normalized === "fast") return "Fast";
  if (normalized === "standard") return "Standard";
  if (normalized === "quality") return "High quality";

  return profile || "-";
}

function ingestModeTone(mode: string): SocTone {
  const value = mode.toUpperCase();

  if (value === "REALTIME" || value === "STABLE" || value === "IDLE") return "success";
  if (value === "CATCHING_UP") return "warning";
  if (value === "LAGGING") return "danger";

  return "neutral";
}

function deriveIngestModeDisplay({
  rawMode,
  pendingEvents,
  alertsSeen,
  alertsProcessed,
  alertsSkipped,
  suppressedNoise,
  aggregatedDuplicate,
  duplicateDocId,
  noDocId,
  otherSkipped,
}: {
  rawMode: string;
  pendingEvents: number | null;
  alertsSeen: number | null;
  alertsProcessed: number | null;
  alertsSkipped: number | null;
  suppressedNoise: number | null;
  aggregatedDuplicate: number | null;
  duplicateDocId: number | null;
  noDocId: number | null;
  otherSkipped: number | null;
}) {
  const normalizedMode = rawMode.toUpperCase();
  const seen = alertsSeen ?? 0;
  const processed = alertsProcessed ?? 0;
  const skipped = alertsSkipped ?? 0;
  const pending = pendingEvents ?? 0;

  const knownSkippedOutcomes =
    (suppressedNoise ?? 0) +
    (aggregatedDuplicate ?? 0) +
    (duplicateDocId ?? 0) +
    (noDocId ?? 0) +
    (otherSkipped ?? 0);

  const latestBatchWasOnlyNonActionable =
    seen > 0 &&
    processed === 0 &&
    skipped === seen &&
    knownSkippedOutcomes >= skipped;

  if (
    normalizedMode === "CATCHING_UP" &&
    pending === 0 &&
    latestBatchWasOnlyNonActionable
  ) {
    return {
      label: "STABLE",
      rawLabel: normalizedMode,
      isDerived: true,
      description:
        "No actionable backlog detected. Raw mode is still CATCHING_UP because event or watermark lag is above the realtime threshold, but the latest batch contained only suppressed noise, duplicates or skipped alerts.",
    };
  }

  return {
    label: normalizedMode,
    rawLabel: normalizedMode,
    isDerived: false,
    description:
      normalizedMode === "CATCHING_UP"
        ? "Worker is catching up because event or watermark lag is above the realtime threshold."
        : "Worker ingest mode reported by backend.",
  };
}

async function fetchHealth(): Promise<PlatformHealth> {
  const response = await authFetch(`/platform/health`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

export default function HealthPage() {
  const [health, setHealth] = useState<PlatformHealth | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadHealth() {
    try {
      setRefreshing(true);
      setError(null);
      setHealth(await fetchHealth());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadHealth();
    }, 0);

    const interval = window.setInterval(() => {
      void loadHealth();
    }, 30000);

    return () => {
      window.clearTimeout(timer);
      window.clearInterval(interval);
    };
  }, []);

  const problems = useMemo(
    () =>
      (health?.components ?? [])
        .filter(needsAttention)
        .sort((a, b) => severityRank(a) - severityRank(b)),
    [health]
  );

  const workingGroups = useMemo(() => {
    const working = (health?.components ?? []).filter((item) => !needsAttention(item));
    const known = new Set(COMPONENT_GROUPS.flatMap((group) => group.components));

    return [
      ...COMPONENT_GROUPS.map((group) => ({
        title: group.title,
        items: group.components
          .map((name) => working.find((item) => item.component === name))
          .filter((item): item is HealthComponent => Boolean(item)),
      })),
      { title: "Other", items: working.filter((item) => !known.has(item.component)) },
    ].filter((group) => group.items.length > 0);
  }, [health]);

  const activeUsers = health?.active_users;

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Platform health"
        description={
          health
            ? `Checked ${relativeTime(health.checked_at)}, refreshed every 30 s${
                activeUsers
                  ? ` · ${activeUsers.count} active ${activeUsers.count === 1 ? "user" : "users"} in the last ${Math.round(activeUsers.window_seconds / 60)} min`
                  : ""
              }`
            : "Services, event intake and the AI model."
        }
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh health"
            onClick={() => void loadHealth()}
            disabled={refreshing}
          />
        }
      />

      <div className="space-y-6">
        {error && (
          <EnterpriseErrorState
            title="Platform health could not be updated"
            message={`API error: ${error}${health ? ". The last loaded data remains visible." : ""}`}
            onRetry={loadHealth}
          />
        )}

        {loading ? (
          <EnterpriseSection>
            <EnterpriseSkeleton label="Loading platform health" rows={5} />
          </EnterpriseSection>
        ) : health ? (
          <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
            <div className="min-w-0 space-y-6">
              <HealthProblems
                status={health.status}
                total={health.components.length}
                problems={problems}
              />

              {workingGroups.length > 0 && (
                <EnterpriseSection title="Working">
                  <div className="space-y-5">
                    {workingGroups.map((group) => (
                      <div key={group.title}>
                        <h3 className="mb-1 text-xs font-medium text-slate-500">{group.title}</h3>
                        <ul className="divide-y divide-slate-800">
                          {group.items.map((item) => (
                            <ComponentRow key={item.component} item={item} />
                          ))}
                        </ul>
                      </div>
                    ))}
                  </div>
                </EnterpriseSection>
              )}
            </div>

            <div className="min-w-0 space-y-6">
              <EventProcessing components={health.components} latestIncident={health.latest_incident} />
              <AiModelStatus components={health.components} />
            </div>
          </div>
        ) : null}
      </div>
    </AppShell>
  );
}

/** The answer first: is everything working, and if not, what is wrong. */
function HealthProblems({
  status,
  total,
  problems,
}: {
  status: HealthStatus;
  total: number;
  problems: HealthComponent[];
}) {
  if (total === 0) {
    return (
      <EnterpriseSection>
        <EnterpriseEmptyState
          title="No component checks"
          description="The platform answered without any component status."
        />
      </EnterpriseSection>
    );
  }

  return (
    <EnterpriseSection>
      <h2 className="flex items-center gap-3 text-lg font-semibold tracking-tight text-slate-100">
        <span
          aria-hidden="true"
          className={cx("h-2.5 w-2.5 shrink-0 rounded-full", SOC_TONE_CLASSES[statusTone(status)].dot)}
        />
        {problems.length === 0
          ? `All ${total} checks are fine`
          : `${problems.length} of ${total} checks need attention`}
      </h2>
      {problems.length > 0 && (
        <ul className="mt-3 divide-y divide-slate-800 border-t border-slate-800">
          {problems.map((item) => (
            <ComponentRow key={item.component} item={item} showStatus />
          ))}
        </ul>
      )}
    </EnterpriseSection>
  );
}

function ComponentRow({ item, showStatus = false }: { item: HealthComponent; showStatus?: boolean }) {
  const optional = item.details?.non_blocking === true;

  return (
    <li className="py-2.5 last:pb-0">
      <details className="group">
        <summary
          className={cx(
            "grid cursor-pointer list-none grid-cols-[minmax(0,1fr)_auto] items-start gap-x-3 gap-y-1 rounded-sm text-sm sm:grid-cols-[10.5rem_minmax(0,1fr)_auto] [&::-webkit-details-marker]:hidden",
            SOC_CONTROL_CLASSES.focus
          )}
        >
          <span className="flex items-start gap-2 font-medium text-slate-100">
            <span
              aria-hidden="true"
              className={cx("mt-1.5 h-2 w-2 shrink-0 rounded-full", SOC_TONE_CLASSES[statusTone(item.status)].dot)}
            />
            <span className="min-w-0">{componentLabel(item.component)}</span>
          </span>
          <span className="order-last col-span-2 min-w-0 break-words leading-5 text-slate-400 sm:order-none sm:col-span-1">
            {item.message}
            {optional && showStatus && " The SOC works without it."}
          </span>
          <span className="flex items-center gap-3">
            {showStatus && (
              <EnterpriseStatusBadge value={item.status} size="compact">
                {STATUS_LABELS[item.status] ?? humanizeLabel(item.status)}
              </EnterpriseStatusBadge>
            )}
            <span className="text-xs text-slate-500 group-hover:text-slate-300">Details</span>
          </span>
        </summary>
        <p className="mt-2 text-xs text-slate-500">
          Check took {item.latency_ms} ms · {formatDateTime(item.checked_at)}
        </p>
        <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs leading-5 text-slate-400">
          {JSON.stringify(item.details ?? {}, null, 2)}
        </pre>
      </details>
    </li>
  );
}

function Toned({ tone, children }: { tone: SocTone; children: ReactNode }) {
  return <span className={SOC_TONE_CLASSES[tone].text}>{children}</span>;
}

function EventProcessing({
  components,
  latestIncident,
}: {
  components: HealthComponent[];
  latestIncident: LatestIncident | null;
}) {
  const worker = components.find((item) => item.component === "ai_soc_worker");
  const ingest = components.find((item) => item.component === "wazuh_ingest");
  const queue = components.find((item) => item.component === "event_processing_queue");

  if (!worker && !ingest && !queue && !latestIncident) return null;

  const workerDetails = readRecord(worker?.details, ["details"]);
  const workerBatchMetrics = readRecord(workerDetails, ["batch_metrics"]);
  const workerResultCounts = readRecord(workerDetails, ["result_counts"]);

  const ingestDetails = readRecord(ingest?.details, ["details"]);
  const ingestLastRun = readRecord(ingestDetails, ["last_run"]);
  const ingestBatchMetrics = readRecord(ingestLastRun, ["batch_metrics"]);
  const ingestResultCounts = readRecord(ingestLastRun, ["result_counts"]);

  const batchMetrics =
    Object.keys(workerBatchMetrics).length > 0
      ? workerBatchMetrics
      : ingestBatchMetrics;

  const resultCounts =
    Object.keys(workerResultCounts).length > 0
      ? workerResultCounts
      : ingestResultCounts;

  const ingestMode =
    readString(batchMetrics, ["ingest_mode"], readString(workerDetails, ["ingest_mode"], "-"));

  const pendingEvents = readNumber(queue?.details, ["pending_events"]);
  const alertsSeen =
    readNumber(batchMetrics, ["alerts_seen"]) ??
    readNumber(workerDetails, ["alerts_seen"]) ??
    readNumber(ingest?.details, ["alerts_seen"]);

  const alertsProcessed =
    readNumber(batchMetrics, ["alerts_processed"]) ??
    readNumber(workerDetails, ["alerts_processed"]) ??
    readNumber(ingest?.details, ["alerts_processed"]);

  const alertsSkipped =
    readNumber(batchMetrics, ["alerts_skipped"]) ??
    readNumber(workerDetails, ["alerts_skipped"]) ??
    readNumber(ingest?.details, ["alerts_skipped"]);

  const latestEventLagMinutes =
    readNumber(batchMetrics, ["latest_event_lag_minutes"]) ??
    readNumber(workerDetails, ["latest_event_lag_minutes"]);

  const watermarkLagMinutes = readNumber(batchMetrics, ["watermark_lag_minutes"]);
  const batchSize = readNumber(batchMetrics, ["batch_size"]);
  const pollInterval = readNumber(workerDetails, ["poll_interval_seconds"]);
  const totalProcessed = readNumber(ingest?.details, ["total_processed"]);

  const suppressedNoise = readNumber(resultCounts, ["suppressed_noise"]);
  const observedOnly = readNumber(resultCounts, ["observed_no_incident"]);
  const aggregatedDuplicate = readNumber(resultCounts, ["aggregated_duplicate"]);
  const duplicateDocId = readNumber(resultCounts, ["duplicate_doc_id"]);
  const noDocId = readNumber(resultCounts, ["no_doc_id"]);
  const otherSkipped = readNumber(resultCounts, ["other_skipped"]);

  const aiTriageSuccess = readNumber(resultCounts, ["ai_triage_success"]);
  const aiTriageFallback = readNumber(resultCounts, ["ai_triage_fallback"]);
  const aiTriageSkipped = readNumber(resultCounts, ["ai_triage_skipped"]);
  const effectiveLlmProfile = readString(
    workerDetails,
    ["llm_last_profile"],
    readString(workerDetails, ["llm_configured_profile"], "standard")
  );
  const effectiveLlmModel = readString(
    workerDetails,
    ["llm_last_model"],
    readString(workerDetails, ["llm_configured_model"], readString(workerDetails, ["ollama_model"], "-"))
  );
  const lastLlmFallback = readString(workerDetails, ["llm_last_fallback_used"], "No LLM call yet");

  const ingestModeDisplay = deriveIngestModeDisplay({
    rawMode: ingestMode,
    pendingEvents,
    alertsSeen,
    alertsProcessed,
    alertsSkipped,
    suppressedNoise,
    aggregatedDuplicate,
    duplicateDocId,
    noDocId,
    otherSkipped,
  });

  const modeTone = ingestModeTone(ingestModeDisplay.label);
  // Suppressions and exceptions from Detection control that the worker is using.
  const managedEntries = readNumber(workerDetails, ["managed_policy", "active_entries"]);
  const managedPolicyError = readString(workerDetails, ["managed_policy", "error"], "");
  const slowManagedEntries = readNumber(workerDetails, ["managed_policy", "too_slow_entries"]);
  const lastEventAt = readString(
    batchMetrics,
    ["latest_event_timestamp"],
    readString(ingest?.details, ["last_timestamp"], "")
  );

  const facts: EnterpriseFact[] = [
    {
      label: "Intake",
      value: (
        <span title={ingestModeDisplay.description}>
          <Toned tone={modeTone === "success" ? "neutral" : modeTone}>
            {humanizeLabel(ingestModeDisplay.label)}
          </Toned>
        </span>
      ),
    },
    {
      label: "Waiting events",
      value: (
        <Toned tone={(pendingEvents ?? 0) > 50 ? "warning" : "neutral"}>{formatNumber(pendingEvents)}</Toned>
      ),
    },
    {
      label: "Delay",
      value: (
        <Toned
          tone={
            (latestEventLagMinutes ?? 0) > 15 ? "danger" : (latestEventLagMinutes ?? 0) > 2 ? "warning" : "neutral"
          }
        >
          {formatNumber(latestEventLagMinutes, "min")}
        </Toned>
      ),
    },
    { label: "Last event", value: formatDateTime(lastEventAt) },
    {
      label: "Worker seen",
      value: relativeTime(readString(worker?.details, ["last_seen_at"], "")) || "-",
    },
  ];

  return (
    <>
      <EnterpriseSection title="Event processing" description="From Wazuh to incidents.">
        <EnterpriseFactList facts={facts} />
        {latestIncident && (
          <div className="mt-4 border-t border-slate-800 pt-4 text-sm">
            <div className="text-slate-500">Latest incident</div>
            <Link
              href={`/incidents/${latestIncident.id}`}
              className="mt-1 block font-medium text-slate-100 hover:text-cyan-200"
            >
              {latestIncident.rule ?? `Incident #${latestIncident.id}`}
            </Link>
            <div className="mt-0.5 text-xs leading-5 text-slate-500">
              #{latestIncident.id} · {latestIncident.agent ?? "unknown host"} ·{" "}
              {relativeTime(latestIncident.timestamp)}
              {latestIncident.risk_score != null && (
                <>
                  {" · risk "}
                  <Toned tone={riskScoreTone(latestIncident.risk_score)}>{latestIncident.risk_score}</Toned>
                </>
              )}
            </div>
          </div>
        )}
      </EnterpriseSection>

      {(worker || ingest || queue) && (
        <EnterpriseDisclosure title="Last batch in detail" description="Counters of the worker's latest run.">
          <div className="space-y-5">
            <MetricGroup
              title="Intake and backlog"
              facts={[
                { label: "Alerts seen", value: formatNumber(alertsSeen) },
                { label: "Watermark", value: formatDateTime(readString(ingest?.details, ["last_timestamp"], "")) },
                { label: "Watermark lag", value: formatNumber(watermarkLagMinutes, "min") },
                { label: "Batch size", value: formatNumber(batchSize) },
                { label: "Poll interval", value: formatNumber(pollInterval, "s") },
                { label: "Total processed", value: formatNumber(totalProcessed) },
                {
                  label: "Own suppressions",
                  value: (
                    <Toned tone={managedPolicyError || slowManagedEntries ? "warning" : "neutral"}>
                      {managedPolicyError
                        ? `${formatNumber(managedEntries)} (not updated: ${managedPolicyError})`
                        : slowManagedEntries
                          ? `${formatNumber(managedEntries)} (${formatNumber(slowManagedEntries)} skipped: regular expression too slow)`
                          : formatNumber(managedEntries)}
                    </Toned>
                  ),
                },
              ]}
            />
            <MetricGroup
              title="Batch outcome"
              facts={[
                { label: "Processed", value: formatNumber(alertsProcessed) },
                { label: "Skipped", value: formatNumber(alertsSkipped) },
                { label: "Noise", value: formatNumber(suppressedNoise) },
                { label: "Only recorded", value: formatNumber(observedOnly) },
                { label: "Merged duplicates", value: formatNumber(aggregatedDuplicate) },
                { label: "Same document", value: formatNumber(duplicateDocId) },
                {
                  label: "No document id",
                  value: <Toned tone={(noDocId ?? 0) > 0 ? "warning" : "neutral"}>{formatNumber(noDocId)}</Toned>,
                },
                {
                  label: "Other skipped",
                  value: (
                    <Toned tone={(otherSkipped ?? 0) > 0 ? "warning" : "neutral"}>{formatNumber(otherSkipped)}</Toned>
                  ),
                },
              ]}
            />
            <MetricGroup
              title="AI triage"
              facts={[
                { label: "Analysed", value: formatNumber(aiTriageSuccess) },
                {
                  label: "Fallback text",
                  value: (
                    <Toned tone={(aiTriageFallback ?? 0) > 0 ? "warning" : "neutral"}>
                      {formatNumber(aiTriageFallback)}
                    </Toned>
                  ),
                },
                { label: "Skipped", value: formatNumber(aiTriageSkipped) },
                { label: "Profile", value: formatLlmProfile(effectiveLlmProfile) },
                { label: "Model", value: effectiveLlmModel },
                {
                  label: "Last call fell back",
                  value: (
                    <Toned tone={lastLlmFallback === "true" ? "warning" : "neutral"}>
                      {lastLlmFallback === "true" ? "Yes" : lastLlmFallback === "false" ? "No" : lastLlmFallback}
                    </Toned>
                  ),
                },
              ]}
            />
          </div>
        </EnterpriseDisclosure>
      )}
    </>
  );
}

function MetricGroup({ title, facts }: { title: string; facts: EnterpriseFact[] }) {
  return (
    <div>
      <h3 className="mb-2 text-sm font-medium text-slate-300">{title}</h3>
      <EnterpriseFactList facts={facts} />
    </div>
  );
}

const AI_PROVIDER_DISPLAY_NAMES: Record<string, string> = {
  ai_execution_gateway: "AI gateway",
  local_ollama: "Ollama",
  local_llama_cpp: "llama.cpp",
  openrouter: "OpenRouter",
  openai_compatible: "OpenAI",
  azure_openai_compatible: "Azure OpenAI",
  anthropic_compatible: "Anthropic",
  custom_http_compatible: "Custom HTTP",
};

/** The inference gateway runs on the SOC host: it is not an external provider. */
const LOCAL_PROVIDER_TYPES = new Set(["INFERENCE_GATEWAY", "LOCAL_OLLAMA", "LOCAL_LLAMA_CPP"]);

function aiProviderDisplayName(providerKey: string) {
  return AI_PROVIDER_DISPLAY_NAMES[providerKey] ?? providerKey;
}

function yesNo(value: unknown, unknownLabel = "Not checked") {
  if (value === null || value === undefined) return unknownLabel;
  return value ? "Yes" : "No";
}

function AiModelStatus({ components }: { components: HealthComponent[] }) {
  const aiRuntime = components.find((item) => item.component === "ai_runtime");
  const worker = components.find((item) => item.component === "ai_soc_worker");
  const workerDetails = readRecord(worker?.details, ["details"]);
  const registry = readRecord(aiRuntime?.details, ["provider_registry"]);
  const providersValue = readUnknown(registry, ["providers"]);
  const providers = Array.isArray(providersValue) ? providersValue.filter(isRecord) : [];

  if (!aiRuntime && providers.length === 0) return null;

  const activeProvider = readRecord(registry, ["active_provider"]);
  const activeProviderKey = readString(
    activeProvider,
    ["provider_key"],
    readString(registry, ["default_provider"], "")
  );
  const fallbackProvider = readString(registry, ["fallback_provider"], "");
  const currentModel = readString(
    workerDetails,
    ["llm_last_model"],
    readString(workerDetails, ["llm_configured_model"], readString(activeProvider, ["model"], "-"))
  );
  const externalSwitch = readUnknown(registry, ["external_providers_enabled"]);
  const enabledExternal = providers.filter(
    (provider) =>
      !LOCAL_PROVIDER_TYPES.has(readString(provider, ["provider_type"], "")) &&
      readUnknown(provider, ["enabled"]) === true
  );
  const externalAllowed = externalSwitch === true;

  return (
    <EnterpriseSection title="AI model">
      <EnterpriseFactList
        facts={[
          {
            label: "In use",
            value: activeProviderKey ? aiProviderDisplayName(activeProviderKey) : "-",
          },
          { label: "Model", value: currentModel },
          { label: "Fallback", value: fallbackProvider ? aiProviderDisplayName(fallbackProvider) : "None" },
          {
            label: "External AI",
            value:
              typeof externalSwitch !== "boolean" ? (
                "Unknown"
              ) : (
                <Toned tone={externalAllowed ? "warning" : "neutral"}>
                  {externalAllowed
                    ? enabledExternal.length > 0
                      ? `Allowed: ${enabledExternal
                          .map((provider) => aiProviderDisplayName(readString(provider, ["provider_key"], "-")))
                          .join(", ")}`
                      : "Allowed, no provider enabled"
                    : "Off"}
                </Toned>
              ),
          },
        ]}
      />

      {providers.length > 0 && (
        <details className="mt-4 border-t border-slate-800 pt-4">
          <summary className={cx("cursor-pointer rounded-sm text-sm text-slate-400 hover:text-slate-200", SOC_CONTROL_CLASSES.focus)}>
            Provider checks
          </summary>
          <div className="mt-3 space-y-5">
            {providers.map((provider) => (
              <ProviderCheck key={readString(provider, ["provider_key"], "-")} provider={provider} />
            ))}
          </div>
        </details>
      )}
    </EnterpriseSection>
  );
}

function ProviderCheck({ provider }: { provider: Record<string, unknown> }) {
  const key = readString(provider, ["provider_key"], "-");
  const details = readRecord(provider, ["details"]);
  const isLlamaCpp = readString(provider, ["provider_type"], "-") === "LOCAL_LLAMA_CPP";
  const nativeUiUrl = readString(details, ["native_ui_url"], "");
  const profilesValue = readUnknown(details, ["profiles"]);
  const profiles = Array.isArray(profilesValue) ? profilesValue.filter(isRecord) : [];
  const reachable = readUnknown(provider, ["reachable"]);
  const modelAvailable = readUnknown(provider, ["model_available"]);

  const facts: EnterpriseFact[] = [
    { label: "Enabled", value: yesNo(readUnknown(provider, ["enabled"]), "No") },
    { label: "Configured", value: yesNo(readUnknown(provider, ["configured"]), "No") },
    { label: "Model", value: readString(provider, ["configured_model"], "-") },
    {
      label: "Reachable",
      value: <Toned tone={reachable === false ? "danger" : "neutral"}>{yesNo(reachable)}</Toned>,
    },
    {
      label: "Model available",
      value: <Toned tone={modelAvailable === false ? "warning" : "neutral"}>{yesNo(modelAvailable)}</Toned>,
    },
    { label: "Latency", value: formatNumber(readNumber(provider, ["latency_ms"]), "ms") },
  ];

  if (isLlamaCpp) {
    facts.push(
      { label: "Router", value: readUnknown(details, ["router_enabled"]) === true ? "Enabled" : "Disabled" },
      { label: "Router address", value: readString(details, ["router_base_url"], "-"), mono: true },
      { label: "API address", value: readString(details, ["api_base_url"], "-"), mono: true },
      ...profiles.map((profile) => ({
        label: `${humanizeLabel(readString(profile, ["profile"], "-"))} profile`,
        value: `${readString(profile, ["model"], "-")} · ${readString(profile, ["status"], "unknown")}`,
      }))
    );
  }

  return (
    <div>
      <h3 className="text-sm font-medium text-slate-300">{aiProviderDisplayName(key)}</h3>
      <p className="mb-2 text-xs leading-5 text-slate-500">{readString(provider, ["safe_message"], "")}</p>
      <EnterpriseFactList facts={facts} />
      {isLlamaCpp && nativeUiUrl && (
        <a
          href={nativeUiUrl}
          target="_blank"
          rel="noreferrer"
          className={cx(
            "mt-3 inline-flex items-center gap-1.5 rounded-sm text-sm font-medium text-cyan-300 hover:text-cyan-200",
            SOC_CONTROL_CLASSES.focus
          )}
        >
          <ExternalLink aria-hidden="true" className="h-3.5 w-3.5" />
          Open llama.cpp native UI
        </a>
      )}
    </div>
  );
}
