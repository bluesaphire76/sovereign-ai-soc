"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight, ChevronRight, FileDown, RefreshCw, ScanSearch } from "lucide-react";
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
  EnterpriseMenu,
  EnterpriseMetricCard,
  EnterpriseMetricStrip,
  EnterprisePageHeader,
  EnterprisePanel,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { relativeTime } from "@/lib/format";
import { SOC_TONE_CLASSES, cx, severityTone, type SocTone } from "@/lib/semantic-styles";
import AssetDialog from "./AssetDialog";
import { downloadExposureReport, errorMessage, getJson, type ReportFormat } from "./api";
import { CvssBadge, KevBadge, LegendDot, RiskLabel, ScanStatusBadge, useExposureUser } from "./components";
import {
  FEED_LABELS,
  FEED_NAMES,
  bandLabel,
  formatCount,
  formatEpss,
  plural,
} from "./format";
import type { ExposureScan, ExposureSummary, FeedName, FeedState } from "./types";

const REFRESH_MS = 60_000;
const TOP_FINDINGS = 8;
const TOP_ASSETS = 6;

const EXPORTS: { format: ReportFormat; label: string; hint: string }[] = [
  { format: "markdown", label: "Markdown report", hint: "Summary, open findings and assets" },
  { format: "csv", label: "CSV findings", hint: "Every open finding, one per row" },
  { format: "pdf", label: "PDF report", hint: "The report, ready to share" },
];

const CHART_TOOLTIP_STYLE = {
  background: "var(--soc-chart-tooltip-bg)",
  border: "1px solid var(--soc-border)",
  borderRadius: 8,
  color: "var(--soc-text)",
  fontSize: 12,
};

/** "2026-12-11" becomes "11.12". */
function shortDay(value: string) {
  const match = value.match(/^\d{4}-(\d{2})-(\d{2})/);
  return match ? `${match[2]}.${match[1]}` : value;
}

export default function ExposureOverviewPage() {
  const { canOperate, isAdmin } = useExposureUser();
  const [summary, setSummary] = useState<ExposureSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [assetId, setAssetId] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      setRefreshing(true);
      setError(null);
      setSummary(await getJson<ExposureSummary>("/exposure/summary"));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load();
    }, 0);
    const interval = window.setInterval(() => {
      void load();
    }, REFRESH_MS);

    return () => {
      window.clearTimeout(timer);
      window.clearInterval(interval);
    };
  }, [load]);

  const trendData = useMemo(
    () =>
      (summary?.trend ?? []).map((point) => ({
        label: shortDay(point.date),
        Critical: point.critical,
        High: point.high,
        Medium: point.medium,
        Low: point.low,
      })),
    [summary?.trend]
  );

  function exportReport(format: ReportFormat) {
    setExportError(null);
    downloadExposureReport(format).catch((err) => setExportError(errorMessage(err)));
  }

  const empty = summary !== null && summary.assets.total === 0;

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Exposure"
        description="What on the network is vulnerable, and how much it matters"
        secondaryActions={
          <>
            <EnterpriseIconButton
              icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
              label="Refresh exposure"
              onClick={() => void load()}
              disabled={refreshing}
            />
            <EnterpriseMenu
              label="Export"
              icon={<FileDown aria-hidden="true" className="h-3.5 w-3.5" />}
              items={EXPORTS.map((item) => ({
                label: item.label,
                hint: item.hint,
                onSelect: () => exportReport(item.format),
              }))}
            />
          </>
        }
      />

      {error && (
        <EnterpriseErrorState
          title="Unable to load the exposure overview"
          message={`${error}${summary ? ". The last loaded data remains visible." : ""}`}
          onRetry={load}
          className="mb-4"
        />
      )}
      {exportError && (
        <EnterpriseErrorState
          title="The report could not be downloaded"
          message={exportError}
          className="mb-4"
        />
      )}

      {loading ? (
        <EnterprisePanel>
          <EnterpriseSkeleton label="Loading exposure overview" rows={5} />
        </EnterprisePanel>
      ) : summary && empty ? (
        <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
          <EnterpriseSection>
            <EnterpriseEmptyState
              icon={<ScanSearch className="h-5 w-5" />}
              title="No assets yet"
              description="The inventory fills when a network scan runs or when the Wazuh agents are imported. Findings follow: from the packages the agents report and from the services a scan identifies."
              action={
                <EnterpriseButton href="/exposure/scans" size="xs" tone="primary">
                  Go to scans
                </EnterpriseButton>
              }
              className="py-14"
            />
          </EnterpriseSection>
          <CoverageCard summary={summary} />
        </div>
      ) : summary ? (
        <div className="space-y-6">
          <EnterpriseMetricStrip>
            <EnterpriseMetricCard
              stacked
              title="Exposure score"
              value={formatCount(summary.exposure_score)}
              subtitle={
                summary.findings.open > 0
                  ? `${bandLabel(summary.exposure_band)} · the riskiest asset`
                  : "No open findings"
              }
              tone={summary.findings.open > 0 ? severityTone(summary.exposure_band) : "neutral"}
            />
            <EnterpriseMetricCard
              stacked
              title="Assets"
              value={formatCount(summary.assets.total)}
              subtitle={`${formatCount(summary.assets.new_last_7_days)} new this week · ${formatCount(summary.assets.with_agent)} with an agent`}
            />
            <EnterpriseMetricCard
              stacked
              title="Open findings"
              value={formatCount(summary.findings.open)}
              subtitle={`${formatCount(summary.findings.by_band.critical)} critical · ${formatCount(summary.findings.by_band.high)} high`}
            />
            <EnterpriseMetricCard
              stacked
              title="Known exploited"
              value={formatCount(summary.findings.kev)}
              subtitle={
                summary.findings.kev > 0
                  ? `In the CISA KEV catalogue · ${formatCount(summary.findings.epss_high)} with EPSS ≥ 10%`
                  : `None in the CISA KEV catalogue · ${formatCount(summary.findings.epss_high)} with EPSS ≥ 10%`
              }
              tone={summary.findings.kev > 0 ? "danger" : "neutral"}
            />
          </EnterpriseMetricStrip>

          <div className="grid gap-6 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
            <EnterpriseSection
              title="Highest risk findings"
              description="Open findings by risk: severity, exploitation and how much the asset matters."
              actions={
                <EnterpriseButton
                  href="/exposure/findings"
                  tone="ghost"
                  size="xs"
                  icon={<ArrowRight className="h-4 w-4" />}
                  iconPosition="end"
                >
                  All findings
                </EnterpriseButton>
              }
            >
              <div className="-mx-5 -mb-5">
                {summary.top_findings.length === 0 ? (
                  <EnterpriseEmptyState
                    title="No open findings"
                    description="Nothing known to be vulnerable on the scanned assets and on the hosts with an agent."
                    className="border-t border-slate-800"
                  />
                ) : (
                  <ul className="divide-y divide-slate-800 border-t border-slate-800">
                    {summary.top_findings.slice(0, TOP_FINDINGS).map((finding) => (
                      <li key={finding.id}>
                        <Link
                          href={`/exposure/findings?q=${encodeURIComponent(finding.cve_id)}`}
                          className="group grid grid-cols-[7.5rem_minmax(0,1fr)_auto] items-center gap-4 px-5 py-3 transition hover:bg-slate-800/40 focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-cyan-400"
                        >
                          <RiskLabel band={finding.risk_band} score={finding.risk_score} />
                          <span className="min-w-0">
                            <span className="flex items-center gap-2">
                              <span className="font-mono text-[13px] font-medium text-slate-100">
                                {finding.cve_id}
                              </span>
                              <KevBadge finding={finding} />
                            </span>
                            <span className="block truncate text-xs text-slate-500">
                              {[
                                finding.asset?.name,
                                [finding.package_name, finding.package_version].filter(Boolean).join(" "),
                              ]
                                .filter(Boolean)
                                .join(" · ") || finding.title}
                            </span>
                          </span>
                          <span className="flex items-center gap-3">
                            <CvssBadge finding={finding} />
                            <span
                              className="hidden text-xs tabular-nums text-slate-400 sm:inline"
                              title="Probability of exploitation in the next 30 days (EPSS)"
                            >
                              EPSS {formatEpss(finding.epss_score)}
                            </span>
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
              </div>
            </EnterpriseSection>

            <EnterpriseSection
              title="Assets most at risk"
              description="Open one for its services, findings and notes."
              actions={
                <EnterpriseButton
                  href="/exposure/assets"
                  tone="ghost"
                  size="xs"
                  icon={<ArrowRight className="h-4 w-4" />}
                  iconPosition="end"
                >
                  All assets
                </EnterpriseButton>
              }
            >
              <div className="-mx-5 -mb-5">
                {summary.top_assets.length === 0 ? (
                  <EnterpriseEmptyState
                    title="No asset with open findings"
                    className="border-t border-slate-800"
                  />
                ) : (
                  <ul className="divide-y divide-slate-800 border-t border-slate-800">
                    {summary.top_assets.slice(0, TOP_ASSETS).map((asset) => (
                      <li key={asset.id}>
                        <button
                          type="button"
                          onClick={() => setAssetId(asset.id)}
                          className="group grid w-full grid-cols-[7.5rem_minmax(0,1fr)_auto] items-center gap-3 px-5 py-3 text-left transition hover:bg-slate-800/40 focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-cyan-400"
                        >
                          <RiskLabel band={asset.risk_band} score={asset.risk_score} />
                          <span className="min-w-0">
                            <span className="block truncate text-sm font-medium text-slate-100">
                              {asset.name}
                            </span>
                            <span className="block truncate font-mono text-xs text-slate-500">
                              {asset.ip}
                            </span>
                          </span>
                          <span className="flex flex-col items-end gap-1 text-xs text-slate-400">
                            <span className="tabular-nums">{plural(asset.open_findings, "finding")}</span>
                            {asset.kev_findings > 0 && (
                              <EnterpriseBadge tone="critical" size="compact">
                                {asset.kev_findings} KEV
                              </EnterpriseBadge>
                            )}
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </EnterpriseSection>
          </div>

          <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
            <EnterpriseSection
              title="Open findings"
              description={`Last 30 days, by risk · ${formatCount(summary.findings.open)} open today`}
            >
              {trendData.length === 0 ? (
                <EnterpriseEmptyState title="Trend not available" className="py-6" />
              ) : (
                <>
                  <div className="h-52">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={trendData} margin={{ top: 4, right: 0, left: 0, bottom: 0 }}>
                        <CartesianGrid vertical={false} />
                        <XAxis
                          dataKey="label"
                          tickLine={false}
                          axisLine={false}
                          fontSize={12}
                          interval="preserveStartEnd"
                          minTickGap={16}
                        />
                        <YAxis allowDecimals={false} tickLine={false} axisLine={false} fontSize={12} width={32} />
                        <Tooltip
                          cursor={{ fill: "var(--soc-border)", opacity: 0.4 }}
                          contentStyle={CHART_TOOLTIP_STYLE}
                        />
                        <Bar dataKey="Low" stackId="risk" fill="var(--soc-severity-low)" />
                        <Bar dataKey="Medium" stackId="risk" fill="var(--soc-severity-medium)" />
                        <Bar dataKey="High" stackId="risk" fill="var(--soc-severity-high)" />
                        <Bar
                          dataKey="Critical"
                          stackId="risk"
                          fill="var(--soc-severity-critical)"
                          radius={[3, 3, 0, 0]}
                        />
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

            <CoverageCard summary={summary} />
          </div>
        </div>
      ) : null}

      {assetId !== null && (
        <AssetDialog
          key={assetId}
          assetId={assetId}
          canOperate={canOperate}
          isAdmin={isAdmin}
          onClose={() => setAssetId(null)}
          onSaved={() => void load()}
        />
      )}
    </AppShell>
  );
}

function feedTone(feed: FeedState | undefined): SocTone {
  if (!feed) return "muted";
  if (feed.error) return "warning";
  if (!feed.last_success_at) return "muted";
  return "success";
}

function feedLine(feed: FeedState | undefined) {
  if (!feed || (!feed.last_success_at && !feed.error)) {
    return feed?.sync_requested_at ? "Download requested" : "Not downloaded yet";
  }

  const parts = [
    feed.last_success_at ? `Updated ${relativeTime(feed.last_success_at) || "-"}` : "Never updated",
    feed.records ? `${formatCount(feed.records)} records` : null,
  ];

  return parts.filter(Boolean).join(" · ");
}

function scanLine(scan: ExposureScan) {
  const when = scan.finished_at
    ? `Finished ${relativeTime(scan.finished_at)}`
    : scan.started_at
      ? `Started ${relativeTime(scan.started_at)}`
      : `Requested ${relativeTime(scan.requested_at)}`;
  const counts =
    scan.status === "DONE"
      ? [plural(scan.hosts_up ?? 0, "host"), plural(scan.services_found ?? 0, "service")].join(" · ")
      : null;

  return [when, counts].filter(Boolean).join(" · ");
}

function CoverageCard({ summary }: { summary: ExposureSummary }) {
  const feeds = new Map<FeedName, FeedState>(summary.feeds.map((feed) => [feed.feed, feed]));
  const { assets, last_scan: scan } = summary;

  return (
    <EnterpriseSection
      title="Coverage"
      description="How much of the network is seen, and how fresh the scores are."
      actions={
        <EnterpriseButton
          href="/exposure/scans"
          tone="ghost"
          size="xs"
          icon={<ArrowRight className="h-4 w-4" />}
          iconPosition="end"
        >
          Scans
        </EnterpriseButton>
      }
    >
      <div className="space-y-4 text-sm">
        <div>
          <h3 className="text-xs font-medium text-slate-500">Last scan</h3>
          {scan ? (
            <div className="mt-1 flex flex-wrap items-center gap-2">
              <ScanStatusBadge status={scan.status} />
              <span className="text-slate-300">{scanLine(scan)}</span>
            </div>
          ) : (
            <p className="mt-1 text-slate-400">No scan has run yet.</p>
          )}
          {scan?.status === "FAILED" && scan.error && (
            <p className={cx("mt-1 line-clamp-2 text-xs", SOC_TONE_CLASSES.danger.text)} title={scan.error}>
              {scan.error}
            </p>
          )}
        </div>

        <div>
          <h3 className="text-xs font-medium text-slate-500">Inventory</h3>
          <p className="mt-1 text-slate-300">
            {formatCount(assets.scanned)} of {plural(assets.total, "asset")} scanned ·{" "}
            {formatCount(assets.with_agent)} with an agent
            {assets.excluded > 0 ? ` · ${formatCount(assets.excluded)} excluded` : ""}
          </p>
        </div>

        <div>
          <h3 className="text-xs font-medium text-slate-500">Data feeds</h3>
          <ul className="mt-1 space-y-2">
            {FEED_NAMES.map((name) => {
              const feed = feeds.get(name);
              const tone = feedTone(feed);

              return (
                <li key={name} className="flex items-start gap-2">
                  <span
                    aria-hidden="true"
                    className={cx("mt-2 h-2 w-2 shrink-0 rounded-full", SOC_TONE_CLASSES[tone].dot)}
                  />
                  <span className="min-w-0">
                    <span className="font-medium text-slate-200">{FEED_LABELS[name].label}</span>
                    <span className="text-slate-400"> · {feedLine(feed)}</span>
                    {feed?.error && (
                      <span
                        className={cx("block truncate text-xs", SOC_TONE_CLASSES.warning.text)}
                        title={feed.error}
                      >
                        Last download failed: {feed.error}
                      </span>
                    )}
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      </div>
    </EnterpriseSection>
  );
}
