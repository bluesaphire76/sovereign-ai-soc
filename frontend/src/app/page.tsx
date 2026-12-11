"use client";

import { authFetch } from "@/lib/auth";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight, ChevronRight, RefreshCw } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import AppShell from "@/components/AppShell";
import {
  EnterpriseBadge,
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseIconButton,
  EnterpriseMetricCard,
  EnterpriseMetricStrip,
  EnterprisePageHeader,
  EnterprisePanel,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import {
  cx,
  normalizeSeverity,
  riskBand,
  severityIndicatorClasses,
  type SocSeverity,
} from "@/lib/semantic-styles";

type Incident = {
  id: number;
  status: string | null;
  timestamp: string | null;
  timestamp_local?: string | null;
  agent: string | null;
  rule: string | null;
  risk_score: number | null;
  correlated: boolean | null;
};

type IncidentsResponse = {
  items: Incident[];
  total: number;
};

type IncidentCase = {
  id: number;
  title: string;
  status: string | null;
  severity: string | null;
  severity_review?: string | null;
  owner: string | null;
  sla_status: string | null;
  agent?: string | null;
  incident_count: number;
  risk_score?: number | null;
  open_action_count: number | null;
  has_ai_analysis: boolean | null;
  updated_at: string | null;
};

type CasesResponse = {
  items: IncidentCase[];
  total: number;
};

type Summary = {
  total_incidents: number;
  average_risk_score: number;
  max_risk_score: number;
  correlated_incidents: number;
};

type TopHost = {
  agent: string | null;
  count: number;
  max_risk: number | null;
};

type RiskDistribution = {
  low_0_30: number;
  medium_31_60: number;
  high_61_80: number;
  critical_81_100: number;
};

type IncidentTrendBucket = {
  date: string;
  label: string;
  total: number;
  high_or_critical: number;
  critical: number;
  /** Risk 40-59; absent from older API versions. */
  medium?: number;
};

type IncidentTrendResponse = {
  items: IncidentTrendBucket[];
};

type FunnelItem = {
  name: string;
  value: number;
};

type DetectionFunnelResponse = {
  items: FunnelItem[];
  secondary_items: FunnelItem[];
};

type AttentionRow = {
  key: string;
  href: string;
  reference: string;
  title: string;
  severity: SocSeverity | null;
  context: string;
  timing: string;
  timingTone: "danger" | "warning" | "muted";
  tag: string | null;
};

const TERMINAL_CASE_STATUSES = new Set(["CLOSED", "FALSE_POSITIVE"]);
const SEVERITY_LABELS: Record<SocSeverity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
};
const ATTENTION_LIMIT = 8;

function relativeTime(value: string | null | undefined) {
  if (!value) return "—";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;

  const minutes = Math.max(Math.round((Date.now() - date.getTime()) / 60_000), 0);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;

  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours}h ago`;

  return `${Math.round(hours / 24)}d ago`;
}

function formatCount(value: number | null | undefined) {
  return (value ?? 0).toLocaleString("en-US");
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

function caseRow(item: IncidentCase): AttentionRow {
  const sla = (item.sla_status ?? "").toUpperCase();
  const timing =
    sla === "BREACHED"
      ? "SLA breached"
      : sla === "AT_RISK"
        ? "SLA at risk"
        : `Updated ${relativeTime(item.updated_at)}`;

  return {
    key: `case-${item.id}`,
    href: `/cases/${item.id}`,
    reference: `Case #${item.id}`,
    title: item.title,
    severity: normalizeSeverity(item.severity_review ?? item.severity),
    context: [item.agent, item.owner ?? "Unassigned", `${item.incident_count} incident(s)`]
      .filter(Boolean)
      .join(" · "),
    timing,
    timingTone: sla === "BREACHED" ? "danger" : sla === "AT_RISK" ? "warning" : "muted",
    tag: item.has_ai_analysis ? "AI ready" : "No AI yet",
  };
}

function incidentRow(item: Incident): AttentionRow {
  return {
    key: `incident-${item.id}`,
    href: `/incidents/${item.id}`,
    reference: `Incident #${item.id}`,
    title: item.rule ?? "Untitled detection",
    severity: riskBand(item.risk_score),
    context: [item.agent ?? "unknown host", `risk ${item.risk_score ?? 0}`].join(" · "),
    timing: `Detected ${relativeTime(item.timestamp)}`,
    timingTone: "muted",
    tag: item.correlated ? "Correlated" : null,
  };
}

export default function Home() {
  const [summary, setSummary] = useState<Summary | null>(null);
  const [newIncidents, setNewIncidents] = useState<IncidentsResponse | null>(null);
  const [casesData, setCasesData] = useState<CasesResponse | null>(null);
  const [topHosts, setTopHosts] = useState<TopHost[]>([]);
  const [riskDistribution, setRiskDistribution] = useState<RiskDistribution | null>(null);
  const [incidentTrend, setIncidentTrend] = useState<IncidentTrendResponse | null>(null);
  const [detectionFunnel, setDetectionFunnel] = useState<DetectionFunnelResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadedAt, setLoadedAt] = useState<Date | null>(null);

  const loadDashboard = useCallback(async () => {
    try {
      setRefreshing(true);
      setError(null);

      // New, untriaged incidents feed both the KPI and the attention queue.
      const incidentParams = new URLSearchParams({
        page: "1",
        limit: "50",
        status: "NEW",
      });

      const [
        summaryData,
        incidentsResponse,
        casesResponse,
        topHostsData,
        riskData,
        incidentTrendData,
        detectionFunnelData,
      ] = await Promise.all([
        fetchJson<Summary>("/metrics/summary"),
        fetchJson<IncidentsResponse>(`/incidents?${incidentParams.toString()}`),
        fetchJson<CasesResponse>("/cases?limit=100"),
        fetchJson<TopHost[]>("/metrics/top-hosts?limit=8"),
        fetchJson<RiskDistribution>("/metrics/risk-distribution"),
        fetchJson<IncidentTrendResponse>("/metrics/incident-trend?days=7").catch(() => null),
        fetchJson<DetectionFunnelResponse>("/metrics/detection-funnel").catch(() => null),
      ]);

      setSummary(summaryData);
      setNewIncidents(incidentsResponse);
      setCasesData(casesResponse);
      setTopHosts(topHostsData);
      setRiskDistribution(riskData);
      setIncidentTrend(incidentTrendData);
      setDetectionFunnel(detectionFunnelData);
      setLoadedAt(new Date());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    const timeoutId = window.setTimeout(() => {
      void loadDashboard();
    }, 0);

    const interval = window.setInterval(() => {
      void loadDashboard();
    }, 30000);

    return () => {
      window.clearTimeout(timeoutId);
      window.clearInterval(interval);
    };
  }, [loadDashboard]);

  const cases = useMemo(() => casesData?.items ?? [], [casesData?.items]);

  const caseMetrics = useMemo(() => {
    const open = cases.filter((item) => !TERMINAL_CASE_STATUSES.has(item.status ?? "OPEN"));

    return {
      open: open.length,
      slaBreached: open.filter((item) => item.sla_status === "BREACHED").length,
      unassigned: open.filter((item) => !item.owner).length,
      needsAi: open.filter((item) => !item.has_ai_analysis).length,
    };
  }, [cases]);

  const attentionRows = useMemo<AttentionRow[]>(() => {
    const caseRows = cases
      .filter((item) => !TERMINAL_CASE_STATUSES.has(item.status ?? "OPEN"))
      .sort((a, b) => {
        const score = (item: IncidentCase) =>
          (item.sla_status === "BREACHED" ? 1000 : 0) +
          (item.sla_status === "AT_RISK" ? 500 : 0) +
          ((item.open_action_count ?? 0) > 0 ? 100 : 0) +
          (item.risk_score ?? 0);
        return score(b) - score(a);
      })
      .slice(0, 5)
      .map(caseRow);

    const incidentRows = [...(newIncidents?.items ?? [])]
      .sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0))
      .map(incidentRow);

    return [...caseRows, ...incidentRows].slice(0, ATTENTION_LIMIT);
  }, [cases, newIncidents?.items]);

  const trendData = useMemo(
    () =>
      (incidentTrend?.items ?? []).map((item) => ({
        label: item.label,
        Critical: item.critical,
        High: Math.max(item.high_or_critical - item.critical, 0),
        Medium: item.medium ?? 0,
        Low: Math.max(item.total - item.high_or_critical - (item.medium ?? 0), 0),
      })),
    [incidentTrend?.items]
  );
  const trendTotal = (incidentTrend?.items ?? []).reduce((sum, item) => sum + item.total, 0);

  const funnel = detectionFunnel?.items ?? [];
  const alertsStage = funnel.find((item) => item.name === "Security alerts")?.value ?? 0;
  const incidentsStage = funnel.find((item) => item.name === "Incidents")?.value ?? 0;
  const noiseReduction =
    alertsStage > 0 ? Math.max(0, Math.round((1 - incidentsStage / alertsStage) * 1000) / 10) : null;

  const highRisk = (riskDistribution?.high_61_80 ?? 0) + (riskDistribution?.critical_81_100 ?? 0);
  const maxHostCount = Math.max(...topHosts.map((host) => host.count), 1);

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Overview"
        description={
          loadedAt
            ? `What needs attention now · refreshed every 30 s, last at ${loadedAt.toLocaleTimeString("it-CH", { hour: "2-digit", minute: "2-digit" })}`
            : "What needs attention now"
        }
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh overview"
            onClick={() => void loadDashboard()}
            disabled={refreshing}
          />
        }
      />

      {error && (
        <EnterpriseErrorState
          title="Unable to load the overview"
          message={`API error: ${error}${summary ? ". The last loaded data remains visible." : ""}`}
          onRetry={loadDashboard}
          className="mb-4"
        />
      )}

      {loading ? (
        <EnterprisePanel>
          <EnterpriseSkeleton label="Loading overview" rows={5} />
        </EnterprisePanel>
      ) : summary ? (
        <div className="space-y-6">
          <EnterpriseMetricStrip>
            <EnterpriseMetricCard
              stacked
              title="Awaiting triage"
              value={formatCount(newIncidents?.total)}
              subtitle={`${formatCount(summary.total_incidents)} incidents in total`}
              tone={(newIncidents?.total ?? 0) > 0 ? "warning" : "neutral"}
            />
            <EnterpriseMetricCard
              stacked
              title="High & critical risk"
              value={formatCount(highRisk)}
              subtitle="Incidents with risk above 60"
              tone={highRisk > 0 ? "high" : "neutral"}
            />
            <EnterpriseMetricCard
              stacked
              title="SLA breached"
              value={formatCount(caseMetrics.slaBreached)}
              subtitle={`${caseMetrics.open} open case(s)`}
              tone={caseMetrics.slaBreached > 0 ? "danger" : "neutral"}
            />
            <EnterpriseMetricCard
              stacked
              title="Unassigned cases"
              value={formatCount(caseMetrics.unassigned)}
              subtitle={`${caseMetrics.needsAi} without AI analysis`}
              tone={caseMetrics.unassigned > 0 ? "warning" : "neutral"}
            />
          </EnterpriseMetricStrip>

          <div className="grid gap-6 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
            <EnterpriseSection
              title="Needs attention"
              description="Open cases first (SLA, open actions, risk), then new incidents by risk."
              actions={
                <EnterpriseButton href="/cases" tone="ghost" size="xs" icon={<ArrowRight className="h-4 w-4" />} iconPosition="end">
                  All cases
                </EnterpriseButton>
              }
            >
              <div className="-mx-5 -mb-5">
              {attentionRows.length === 0 ? (
                <EnterpriseEmptyState
                  title="Nothing needs attention"
                  description="No open cases and no new incidents awaiting triage."
                />
              ) : (
                <ul className="divide-y divide-slate-800 border-t border-slate-800">
                  {attentionRows.map((row) => (
                    <li key={row.key}>
                      <Link
                        href={row.href}
                        className="group grid grid-cols-[88px_minmax(0,1fr)_auto] items-center gap-4 px-5 py-3 transition hover:bg-slate-800/40 focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-cyan-400"
                      >
                        <span className="flex items-center gap-2 text-sm text-slate-300">
                          <span
                            aria-hidden="true"
                            className={cx("h-2 w-2 shrink-0 rounded-full", severityIndicatorClasses(row.severity))}
                          />
                          {row.severity ? SEVERITY_LABELS[row.severity] : "Unrated"}
                        </span>

                        <span className="min-w-0">
                          <span className="line-clamp-2 text-sm font-medium text-slate-100">
                            {row.title}
                          </span>
                          <span className="block truncate text-xs text-slate-500">
                            {row.reference} · {row.context}
                          </span>
                        </span>

                        <span className="flex items-center gap-3">
                          <span
                            className={cx(
                              "hidden text-xs sm:inline",
                              row.timingTone === "danger" && "font-medium text-red-300",
                              row.timingTone === "warning" && "font-medium text-amber-300",
                              row.timingTone === "muted" && "text-slate-500"
                            )}
                          >
                            {row.timing}
                          </span>
                          {row.tag && (
                            <EnterpriseBadge tone="neutral" size="compact" className="hidden md:inline-flex">
                              {row.tag}
                            </EnterpriseBadge>
                          )}
                          <ChevronRight
                            aria-hidden="true"
                            className="h-4 w-4 text-slate-600 transition group-hover:text-slate-300"
                          />
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
              {(newIncidents?.total ?? 0) > 0 && (
                <div className="border-t border-slate-800 px-5 py-3 text-sm">
                  <Link href="/incidents" className="font-medium text-cyan-300 hover:text-cyan-200">
                    Review all {formatCount(newIncidents?.total)} new incidents →
                  </Link>
                </div>
              )}
              </div>
            </EnterpriseSection>

            <div className="space-y-6">
              <EnterpriseSection
                title="New incidents"
                description={`Last 7 days · ${formatCount(trendTotal)} in total`}
              >
                {trendData.length === 0 ? (
                  <EnterpriseEmptyState title="Trend not available" className="py-6" />
                ) : (
                  <>
                    <div className="h-40">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={trendData} margin={{ top: 4, right: 0, left: 0, bottom: 0 }}>
                          <CartesianGrid vertical={false} />
                          <XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={12} />
                          <YAxis allowDecimals={false} tickLine={false} axisLine={false} fontSize={12} width={32} />
                          <Tooltip
                            cursor={{ fill: "var(--soc-border)", opacity: 0.4 }}
                            contentStyle={{
                              background: "var(--soc-chart-tooltip-bg)",
                              border: "1px solid var(--soc-border)",
                              borderRadius: 8,
                              color: "var(--soc-text)",
                              fontSize: 12,
                            }}
                          />
                          <Bar dataKey="Low" stackId="risk" fill="var(--soc-severity-low)" />
                          <Bar dataKey="Medium" stackId="risk" fill="var(--soc-severity-medium)" />
                          <Bar dataKey="High" stackId="risk" fill="var(--soc-severity-high)" />
                          <Bar dataKey="Critical" stackId="risk" fill="var(--soc-severity-critical)" radius={[3, 3, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                    <div className="mt-3 flex flex-wrap gap-4 text-xs text-slate-400">
                      <LegendDot color="var(--soc-severity-critical)" label="Critical" />
                      <LegendDot color="var(--soc-severity-high)" label="High" />
                      <LegendDot color="var(--soc-severity-medium)" label="Medium" />
                      <LegendDot color="var(--soc-severity-low)" label="Low" />
                    </div>
                  </>
                )}
              </EnterpriseSection>

              <EnterpriseSection title="Most active hosts" description="By number of incidents">
                {topHosts.length === 0 ? (
                  <EnterpriseEmptyState title="No host activity yet" className="py-6" />
                ) : (
                  <ul className="space-y-3">
                    {topHosts.slice(0, 5).map((host) => (
                      <li key={host.agent ?? "unknown"}>
                        <div className="flex items-baseline justify-between gap-3 text-sm">
                          <Link
                            href={`/incidents?host=${encodeURIComponent(host.agent ?? "")}`}
                            className="min-w-0 truncate font-mono text-slate-200 hover:text-cyan-300"
                          >
                            {host.agent ?? "unknown"}
                          </Link>
                          <span className="shrink-0 text-xs text-slate-500">
                            {host.count} · max risk {host.max_risk ?? 0}
                          </span>
                        </div>
                        <div className="mt-1.5 h-1.5 rounded-full bg-slate-800">
                          <div
                            className="h-1.5 rounded-full bg-cyan-500"
                            style={{ width: `${Math.max((host.count / maxHostCount) * 100, 4)}%` }}
                          />
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </EnterpriseSection>
            </div>
          </div>

          {funnel.length > 0 && (
            <EnterpriseSection
              title="Detection pipeline"
              description={
                noiseReduction !== null
                  ? `${noiseReduction}% of security alerts were suppressed, merged or observed without opening an incident.`
                  : "From raw telemetry to investigation cases."
              }
            >
              <ol className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {funnel.map((item) => (
                  <li key={item.name} className="border-l-2 border-slate-700 pl-3">
                    <div className="text-xs text-slate-400">{item.name}</div>
                    <div className="mt-0.5 font-mono text-xl font-semibold text-slate-100">
                      {formatCount(item.value)}
                    </div>
                  </li>
                ))}
              </ol>
              {(detectionFunnel?.secondary_items ?? []).length > 0 && (
                <p className="mt-4 text-xs text-slate-500">
                  {(detectionFunnel?.secondary_items ?? [])
                    .map((item) => `${item.name}: ${formatCount(item.value)}`)
                    .join(" · ")}
                </p>
              )}
            </EnterpriseSection>
          )}
        </div>
      ) : null}
    </AppShell>
  );
}

function LegendDot({ color, label }: { color: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span aria-hidden="true" className="h-2 w-2 rounded-sm" style={{ background: color }} />
      {label}
    </span>
  );
}
