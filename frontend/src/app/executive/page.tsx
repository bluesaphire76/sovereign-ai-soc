"use client";

import { useEffect, useMemo, useState, type ReactNode } from "react";
import Link from "next/link";
import { RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseIconButton,
  EnterpriseMetricCard,
  EnterpriseMetricStrip,
  EnterprisePageHeader,
  EnterpriseSection,
  EnterpriseSeverityLabel,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { authFetch } from "@/lib/auth";
import { humanizeLabel, relativeTime } from "@/lib/format";
import {
  SOC_TABLE_CLASSES,
  SOC_TONE_CLASSES,
  cx,
  riskBand,
  riskScoreTone,
  severityTone,
  statusTone,
  type SocTone,
} from "@/lib/semantic-styles";

type ExecutiveStatus = "OK" | "ATTENTION" | "CRITICAL" | string;

type ExecutiveSummary = {
  status: ExecutiveStatus;
  summary: {
    total_incidents: number;
    open_incidents: number;
    escalated_incidents: number;
    critical_incidents: number;
    high_or_critical_incidents: number;
    correlated_incidents: number;
    total_cases: number;
    open_cases: number;
    escalated_cases: number;
    critical_cases: number;
    average_risk_score: number;
    max_risk_score: number;
  };
  distributions: {
    incident_status: Record<string, number>;
    case_status: Record<string, number>;
    priority: Record<string, number>;
  };
  top_hosts: Array<{
    agent: string | null;
    count: number;
    max_risk: number;
    average_risk: number;
  }>;
  top_correlation_types: Array<{
    correlation_type: string | null;
    count: number;
  }>;
  decision_brief?: {
    decision: string;
    reason: string;
    next_action: string;
  };
  sla_posture?: {
    status: string;
    open_cases: number;
    cases_with_sla: number;
    on_track: number;
    due_soon: number;
    overdue: number;
    missing_sla: number;
    coverage_percent: number;
  };
  ai_triage_contribution?: {
    incident_ai_analyzed: number;
    total_incidents: number;
    incident_coverage_percent: number;
    case_ai_analyzed: number;
    total_cases: number;
    case_coverage_percent: number;
    total_case_analyses: number;
    overall_coverage_percent: number;
    latest_analysis_at: string | null;
  };
  noise_reduction?: {
    raw_events: number;
    security_alerts: number;
    incidents_created: number;
    incident_created_alerts: number;
    observed_only_alerts: number;
    event_aggregates: number;
    duplicate_events_collapsed: number;
    incident_creation_rate_percent: number;
    reduction_percent: number;
  };
  latest_cases: Array<{
    id: number;
    title: string;
    status: string | null;
    severity: string | null;
    agent: string | null;
    correlation_type: string | null;
    risk_score: number | null;
    updated_at: string | null;
  }>;
  latest_high_risk_incidents: Array<{
    id: number;
    status: string | null;
    timestamp: string | null;
    timestamp_local?: string | null;
    agent: string | null;
    rule: string | null;
    risk_score: number | null;
    recommended_priority: string | null;
    correlation_type: string | null;
  }>;
  latest_case_analysis: {
    id: number;
    case_id: number;
    model: string | null;
    recommended_status: string | null;
    recommended_severity: string | null;
    created_at: string | null;
  } | null;
  recommendations: string[];
};

type DistributionRow = { label: string; value: number; share: number; tone: SocTone };

type DecisionRow = {
  key: string;
  href: string;
  severity: string | null;
  score: number | null;
  title: string;
  detail: string;
};

function statusMessage(status: ExecutiveStatus) {
  if (status === "OK") return "Under control: no decision needed now";
  if (status === "ATTENTION") return "Management attention recommended";
  if (status === "CRITICAL") return "Immediate management review required";
  return "Status needs a review";
}

function count(value: number | null | undefined) {
  return (value ?? 0).toLocaleString("en-US");
}

function plural(value: number, noun: string) {
  return `${count(value)} ${value === 1 ? noun : `${noun}s`}`;
}

function distribution(
  values: Record<string, number> | undefined,
  tone: (label: string) => SocTone
): DistributionRow[] {
  const entries = Object.entries(values ?? {}).filter(([, value]) => value > 0);
  const total = entries.reduce((sum, [, value]) => sum + value, 0);

  return entries
    .sort((a, b) => b[1] - a[1])
    .map(([label, value]) => ({
      label: humanizeLabel(label, "Not set"),
      value,
      share: total > 0 ? (value / total) * 100 : 0,
      tone: tone(label),
    }));
}

async function fetchExecutiveSummary(): Promise<ExecutiveSummary> {
  const response = await authFetch(`/executive/summary`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

export default function ExecutivePage() {
  const [data, setData] = useState<ExecutiveSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadExecutiveSummary() {
    try {
      setRefreshing(true);
      setError(null);
      setData(await fetchExecutiveSummary());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadExecutiveSummary();
    }, 0);

    const interval = window.setInterval(() => {
      void loadExecutiveSummary();
    }, 30000);

    return () => {
      window.clearTimeout(timer);
      window.clearInterval(interval);
    };
  }, []);

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Executive summary"
        description="Is the SOC under control, what needs a decision, and where the risk comes from. Refreshed every 30 s."
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh summary"
            onClick={() => void loadExecutiveSummary()}
            disabled={refreshing}
          />
        }
      />

      {error && (
        <EnterpriseErrorState
          title="The summary could not be updated"
          message={`API error: ${error}${data ? ". The last loaded data remains visible." : ""}`}
          onRetry={loadExecutiveSummary}
          className="mb-4"
        />
      )}

      {loading ? (
        <EnterpriseSection>
          <EnterpriseSkeleton label="Loading executive summary" rows={5} />
        </EnterpriseSection>
      ) : data ? (
        <div className="space-y-6">
          <ExecutiveDecision data={data} />
          <ExecutiveNumbers summary={data.summary} />

          <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
            <OpenDecisions data={data} />
            <OperatingControls data={data} />
          </div>

          <RiskSources data={data} />
        </div>
      ) : null}
    </AppShell>
  );
}

/** The answer first: status, why, and the one thing to do next. */
function ExecutiveDecision({ data }: { data: ExecutiveSummary }) {
  const brief = data.decision_brief;
  const nextAction =
    brief?.next_action ?? data.recommendations[0] ?? "Continue monitoring the open queues.";
  const otherActions = data.recommendations.filter((item) => item !== nextAction);

  return (
    <section
      aria-labelledby="executive-decision"
      className="rounded-xl border border-slate-800 bg-slate-900 p-6 shadow-sm shadow-black/5"
    >
      <h2
        id="executive-decision"
        className="flex items-center gap-3 text-lg font-semibold tracking-tight text-slate-100"
      >
        <span
          aria-hidden="true"
          className={cx("h-2.5 w-2.5 shrink-0 rounded-full", SOC_TONE_CLASSES[statusTone(data.status)].dot)}
        />
        {statusMessage(data.status)}
      </h2>
      {brief?.reason && <p className="mt-2 text-sm leading-6 text-slate-300">{brief.reason}</p>}

      <dl className="mt-4 grid gap-x-8 gap-y-4 border-t border-slate-800 pt-4 md:grid-cols-2">
        <div>
          <dt className="text-sm text-slate-500">Next action</dt>
          <dd className="mt-1 text-sm font-medium leading-6 text-slate-100">{nextAction}</dd>
        </div>
        {otherActions.length > 0 && (
          <div>
            <dt className="text-sm text-slate-500">Then</dt>
            <dd className="mt-1 text-sm leading-6 text-slate-300">
              <ul className="space-y-1">
                {otherActions.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </dd>
          </div>
        )}
      </dl>
    </section>
  );
}

function ExecutiveNumbers({ summary }: { summary: ExecutiveSummary["summary"] }) {
  const critical = summary.critical_incidents + summary.critical_cases;
  const escalated = summary.escalated_incidents + summary.escalated_cases;

  return (
    <EnterpriseMetricStrip>
      <EnterpriseMetricCard
        stacked
        title="Open incidents"
        value={count(summary.open_incidents)}
        subtitle={`${count(summary.total_incidents)} in total`}
      />
      <EnterpriseMetricCard
        stacked
        title="Open cases"
        value={count(summary.open_cases)}
        subtitle={`${count(summary.total_cases)} in total`}
      />
      <EnterpriseMetricCard
        stacked
        title="High and critical incidents"
        value={count(summary.high_or_critical_incidents)}
        subtitle={critical > 0 ? `${count(critical)} critical, cases included` : "None critical"}
        tone={critical > 0 ? "critical" : summary.high_or_critical_incidents > 0 ? "high" : "neutral"}
      />
      <EnterpriseMetricCard
        stacked
        title="Escalated"
        value={count(escalated)}
        subtitle={`${plural(summary.escalated_incidents, "incident")}, ${plural(summary.escalated_cases, "case")}`}
        tone={escalated > 0 ? "danger" : "neutral"}
      />
    </EnterpriseMetricStrip>
  );
}

function OpenDecisions({ data }: { data: ExecutiveSummary }) {
  const rows = useMemo<DecisionRow[]>(
    () => [
      ...data.latest_cases.map((item) => ({
        key: `case-${item.id}`,
        href: `/cases/${item.id}`,
        severity: item.severity,
        score: item.risk_score,
        title: item.title,
        detail: `Case #${item.id} · ${humanizeLabel(item.status, "Open")} · ${item.agent ?? "unknown host"} · updated ${relativeTime(item.updated_at)}`,
      })),
      ...data.latest_high_risk_incidents.map((incident) => ({
        key: `incident-${incident.id}`,
        href: `/incidents/${incident.id}`,
        severity: incident.risk_score == null ? null : riskBand(incident.risk_score),
        score: incident.risk_score,
        title: incident.rule ?? `Incident #${incident.id}`,
        detail: `Incident #${incident.id} · ${humanizeLabel(incident.status, "New")} · ${incident.agent ?? "unknown host"} · detected ${relativeTime(incident.timestamp)}`,
      })),
    ],
    [data.latest_cases, data.latest_high_risk_incidents]
  );

  return (
    <EnterpriseSection
      title="Open cases and high-risk incidents"
      description="What the analysts are working on, or still have to pick up."
    >
      {rows.length === 0 ? (
        <EnterpriseEmptyState title="No open cases and no high-risk incidents" />
      ) : (
        <ul className="-mx-5 -mb-5 divide-y divide-slate-800 border-t border-slate-800">
          {rows.map((row) => (
            <li
              key={row.key}
              className="relative grid grid-cols-[7.5rem_minmax(0,1fr)] items-start gap-4 px-5 py-3 transition hover:bg-slate-800/40"
            >
              <EnterpriseSeverityLabel severity={row.severity} score={row.score} />
              <span className="min-w-0">
                <Link href={row.href} className={SOC_TABLE_CLASSES.rowLink}>
                  {row.title}
                </Link>
                <span className={SOC_TABLE_CLASSES.secondary}>{row.detail}</span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </EnterpriseSection>
  );
}

/** Three controls a manager can ask about: deadlines, AI help, noise. */
function OperatingControls({ data }: { data: ExecutiveSummary }) {
  const sla = data.sla_posture;
  const ai = data.ai_triage_contribution;
  const noise = data.noise_reduction;
  const latestAnalysis = data.latest_case_analysis;

  return (
    <EnterpriseSection title="How well it is running">
      <div className="space-y-5">
        {sla && (
          <ControlRow
            title="Cases with a deadline"
            value={sla.open_cases > 0 ? `${sla.cases_with_sla} of ${sla.open_cases}` : "No open cases"}
            percent={sla.open_cases > 0 ? sla.coverage_percent : null}
            alert={sla.overdue > 0 || sla.missing_sla > 0}
          >
            {sla.overdue > 0
              ? `${plural(sla.overdue, "case")} overdue, ${sla.due_soon} due soon`
              : sla.missing_sla > 0
                ? `${plural(sla.missing_sla, "open case")} without an SLA date`
                : `None overdue, ${sla.due_soon} due soon`}
          </ControlRow>
        )}
        {ai && (
          <ControlRow
            title="Analysed by the AI"
            value={`${ai.overall_coverage_percent}%`}
            percent={ai.overall_coverage_percent}
          >
            {ai.incident_ai_analyzed} of {plural(ai.total_incidents, "incident")}, {ai.case_ai_analyzed} of{" "}
            {plural(ai.total_cases, "case")}
            {latestAnalysis && (
              <>
                {". Latest: "}
                <Link
                  href={`/cases/${latestAnalysis.case_id}#ai`}
                  className="font-medium text-cyan-300 hover:text-cyan-200"
                >
                  case #{latestAnalysis.case_id}
                </Link>
                {`, ${relativeTime(latestAnalysis.created_at)}`}
              </>
            )}
          </ControlRow>
        )}
        {noise && (
          <ControlRow
            title="Alerts filtered as noise"
            value={`${noise.reduction_percent}%`}
            percent={noise.reduction_percent}
          >
            {count(noise.duplicate_events_collapsed)} duplicates merged, {count(noise.observed_only_alerts)} only
            recorded
          </ControlRow>
        )}
        {!sla && !ai && !noise && <EnterpriseEmptyState title="No operating data available" className="py-4" />}
      </div>
    </EnterpriseSection>
  );
}

function ControlRow({
  title,
  value,
  percent,
  alert = false,
  children,
}: {
  title: string;
  value: string;
  percent: number | null;
  alert?: boolean;
  children: ReactNode;
}) {
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3 text-sm">
        <span className="text-slate-300">{title}</span>
        <span className={cx("font-semibold tabular-nums", alert ? "text-orange-300" : "text-slate-100")}>
          {value}
        </span>
      </div>
      {percent !== null && <Bar percent={percent} tone={alert ? "warning" : "primary"} className="mt-2" />}
      <p className="mt-1.5 text-xs leading-5 text-slate-500">{children}</p>
    </div>
  );
}

function Bar({ percent, tone, className }: { percent: number; tone: SocTone; className?: string }) {
  const width = Math.min(Math.max(percent, 0), 100);

  return (
    <div aria-hidden="true" className={cx("h-1.5 rounded-full bg-slate-800", className)}>
      <div
        className={cx("h-1.5 rounded-full", SOC_TONE_CLASSES[tone].bar)}
        style={{ width: `${width > 0 ? Math.max(width, 2) : 0}%` }}
      />
    </div>
  );
}

function RiskSources({ data }: { data: ExecutiveSummary }) {
  const { summary } = data;
  const maxCount = Math.max(...data.top_hosts.map((host) => host.count), 1);
  const patterns = data.top_correlation_types.filter((item) => item.correlation_type);

  return (
    <EnterpriseSection
      title="Where the risk comes from"
      description={`Average risk ${summary.average_risk_score}, highest ${summary.max_risk_score}. ${plural(summary.correlated_incidents, "incident")} of ${count(summary.total_incidents)} belong to a pattern.`}
    >
      <div className="grid gap-x-8 gap-y-6 md:grid-cols-2 xl:grid-cols-4">
        <div>
          <h3 className="mb-3 text-sm font-medium text-slate-300">Hosts</h3>
          {data.top_hosts.length === 0 ? (
            <p className="text-sm text-slate-500">No host data</p>
          ) : (
            <ul className="space-y-3">
              {data.top_hosts.slice(0, 5).map((host) => (
                <li key={host.agent ?? "unknown"}>
                  <div className="flex items-baseline justify-between gap-3 text-sm">
                    <Link
                      href={`/incidents?host=${encodeURIComponent(host.agent ?? "")}`}
                      className="min-w-0 truncate font-mono text-[13px] text-slate-200 hover:text-cyan-300"
                    >
                      {host.agent ?? "unknown"}
                    </Link>
                    <span className="shrink-0 text-xs tabular-nums text-slate-500">
                      {count(host.count)} · max{" "}
                      <span className={SOC_TONE_CLASSES[riskScoreTone(host.max_risk)].text}>{host.max_risk}</span>
                    </span>
                  </div>
                  <Bar percent={(host.count / maxCount) * 100} tone="primary" className="mt-1.5" />
                </li>
              ))}
            </ul>
          )}
        </div>
        <Distribution
          title="Incident priority"
          rows={distribution(data.distributions.priority, severityTone)}
        />
        <Distribution
          title="Incident status"
          rows={distribution(data.distributions.incident_status, () => "primary")}
        />
        <div>
          <h3 className="mb-3 text-sm font-medium text-slate-300">Patterns</h3>
          {patterns.length === 0 ? (
            <p className="text-sm text-slate-500">No patterns found</p>
          ) : (
            <ul className="space-y-2 text-sm">
              {patterns.slice(0, 6).map((item) => (
                <li key={item.correlation_type} className="flex items-baseline justify-between gap-3">
                  <span className="min-w-0 text-slate-300">{humanizeLabel(item.correlation_type)}</span>
                  <span className="shrink-0 text-xs tabular-nums text-slate-500">{count(item.count)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </EnterpriseSection>
  );
}

function Distribution({ title, rows }: { title: string; rows: DistributionRow[] }) {
  return (
    <div>
      <h3 className="mb-3 text-sm font-medium text-slate-300">{title}</h3>
      {rows.length === 0 ? (
        <p className="text-sm text-slate-500">No data</p>
      ) : (
        <ul className="space-y-3">
          {rows.slice(0, 6).map((row) => (
            <li key={row.label}>
              <div className="flex items-baseline justify-between gap-3 text-sm">
                <span className="text-slate-300">{row.label}</span>
                <span className="text-xs tabular-nums text-slate-500">
                  {count(row.value)} · {Math.round(row.share)}%
                </span>
              </div>
              <Bar percent={row.share} tone={row.tone} className="mt-1.5" />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
