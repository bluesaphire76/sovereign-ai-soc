"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { CheckCircle2, Info, RefreshCw, X } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterprisePagination,
  EnterpriseQuickFilters,
  EnterpriseSearchInput,
  EnterpriseSection,
  EnterpriseSelect,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { formatDateTime, relativeTime } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TABLE_CLASSES, cx } from "@/lib/semantic-styles";
import { errorMessage, getJson, sendJson } from "../api";
import {
  CvssBadge,
  FindingSourceBadge,
  KevBadge,
  Notice,
  NvdLink,
  RiskLabel,
  useExposureUser,
} from "../components";
import {
  FindingDecisionDialog,
  FindingDetailsDialog,
  findingMenuItems,
  type FindingDecision,
} from "../FindingDialogs";
import {
  RISK_BANDS,
  epssPercentileLabel,
  findingStatusLabel,
  formatDay,
  formatEpss,
} from "../format";
import RowActionsMenu from "../RowActionsMenu";
import type { ExposureFinding, FindingSource, FindingStatus, PagedResponse, RiskBand } from "../types";

const PAGE_SIZE = 50;
const SEARCH_DELAY_MS = 300;

type StatusFilter = FindingStatus | "ALL";
type SourceFilter = FindingSource | "all";

type Filters = {
  status: StatusFilter;
  kev: boolean | null;
  band: RiskBand | null;
  source: SourceFilter;
  assetId: number | null;
};

const DEFAULT_FILTERS: Filters = {
  status: "OPEN",
  kev: null,
  band: null,
  source: "all",
  assetId: null,
};

/** Saved views: a status, KEV or band filter with its live count. */
const VIEWS = [
  { id: "open", label: "Open", status: "OPEN", kev: null, band: null, alert: false },
  { id: "kev", label: "Known exploited", status: "OPEN", kev: true, band: null, alert: true },
  { id: "critical", label: "Critical", status: "OPEN", kev: null, band: "CRITICAL", alert: true },
  { id: "high", label: "High", status: "OPEN", kev: null, band: "HIGH", alert: true },
  { id: "accepted", label: "Accepted", status: "ACCEPTED", kev: null, band: null, alert: false },
  { id: "false_positive", label: "False positive", status: "FALSE_POSITIVE", kev: null, band: null, alert: false },
  { id: "fixed", label: "Fixed", status: "FIXED", kev: null, band: null, alert: false },
] as const satisfies readonly {
  id: string;
  label: string;
  status: StatusFilter;
  kev: boolean | null;
  band: RiskBand | null;
  alert: boolean;
}[];

type ViewId = (typeof VIEWS)[number]["id"];

const STATUS_VALUES: readonly StatusFilter[] = ["OPEN", "ACCEPTED", "FALSE_POSITIVE", "FIXED", "ALL"];

const SOURCE_OPTIONS = [
  { value: "all", label: "All" },
  { value: "wazuh", label: "Wazuh agent" },
  { value: "scan", label: "Network scan" },
  { value: "check", label: "Exposure checks" },
];

function queryParams(filters: Pick<Filters, "status" | "kev" | "band" | "source" | "assetId">, q: string) {
  const params = new URLSearchParams({ status: filters.status });
  if (filters.kev !== null) params.set("kev", String(filters.kev));
  if (filters.band) params.set("band", filters.band);
  if (filters.source !== "all") params.set("source", filters.source);
  if (filters.assetId !== null) params.set("asset_id", String(filters.assetId));
  if (q) params.set("q", q);
  return params;
}

export default function ExposureFindingsPage() {
  const { canOperate } = useExposureUser();
  const [data, setData] = useState<PagedResponse<ExposureFinding> | null>(null);
  const [counts, setCounts] = useState<Record<ViewId, number> | null>(null);
  const [filters, setFilters] = useState<Filters>(DEFAULT_FILTERS);
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [details, setDetails] = useState<ExposureFinding | null>(null);
  const [decision, setDecision] = useState<{ finding: ExposureFinding; decision: FindingDecision } | null>(null);
  const [reopening, setReopening] = useState(false);
  const [assetName, setAssetName] = useState<string | null>(null);
  const requestRef = useRef(0);

  const findings = data?.items ?? [];
  const currentView =
    VIEWS.find(
      (view) => view.status === filters.status && view.kev === filters.kev && view.band === filters.band
    )?.id ?? null;
  const filtered =
    Boolean(query) ||
    filters.source !== "all" ||
    filters.assetId !== null ||
    currentView !== "open";

  const load = useCallback(async () => {
    const request = ++requestRef.current;
    const params = queryParams(filters, query);
    params.set("limit", String(PAGE_SIZE));
    params.set("offset", String((page - 1) * PAGE_SIZE));

    try {
      setRefreshing(true);
      setError(null);
      const result = await getJson<PagedResponse<ExposureFinding>>(`/exposure/findings?${params.toString()}`);
      if (request !== requestRef.current) return;
      setData(result);
      const named = result.items.find((item) => item.asset)?.asset;
      if (filters.assetId !== null && named) setAssetName(named.name);
    } catch (err) {
      if (request === requestRef.current) setError(errorMessage(err));
    } finally {
      if (request === requestRef.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [filters, page, query]);

  // The counts help to choose a view; the list works without them. They follow the
  // source, asset and search filters, not the selected view.
  const { source, assetId } = filters;
  const loadCounts = useCallback(async () => {
    try {
      const entries = await Promise.all(
        VIEWS.map(async (view) => {
          const params = queryParams(
            { status: view.status, kev: view.kev, band: view.band, source, assetId },
            query
          );
          params.set("limit", "1");
          const result = await getJson<PagedResponse<ExposureFinding>>(`/exposure/findings?${params.toString()}`);
          return [view.id, result.total] as const;
        })
      );
      setCounts(Object.fromEntries(entries) as Record<ViewId, number>);
    } catch {
      setCounts(null);
    }
  }, [assetId, query, source]);

  // Links such as ?q=CVE-2024-1234, ?asset_id=12, ?status=ACCEPTED or ?kev=true open the list pre-filtered.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      const params = new URLSearchParams(window.location.search);
      const fromUrl: Partial<Filters> = {};
      const status = params.get("status")?.toUpperCase() as StatusFilter | undefined;
      const band = params.get("band")?.toUpperCase() as RiskBand | undefined;
      const urlSource = params.get("source")?.toLowerCase();
      const urlAssetId = Number(params.get("asset_id"));
      const q = params.get("q")?.trim();

      if (status && STATUS_VALUES.includes(status)) fromUrl.status = status;
      if (params.get("kev") === "true") fromUrl.kev = true;
      if (band && RISK_BANDS.includes(band)) fromUrl.band = band;
      if (urlSource === "wazuh" || urlSource === "scan" || urlSource === "check") fromUrl.source = urlSource;
      if (Number.isInteger(urlAssetId) && urlAssetId > 0) fromUrl.assetId = urlAssetId;
      if (Object.keys(fromUrl).length > 0) setFilters((current) => ({ ...current, ...fromUrl }));
      if (q) {
        setSearch(q);
        setQuery(q);
      }
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void load();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [load]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadCounts();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadCounts]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQuery(search.trim());
      setPage(1);
    }, SEARCH_DELAY_MS);

    return () => window.clearTimeout(timer);
  }, [search]);

  const totalPages = Math.max(Math.ceil((data?.total ?? 0) / PAGE_SIZE), 1);

  function updateFilters(changes: Partial<Filters>) {
    setFilters((current) => ({ ...current, ...changes }));
    setPage(1);
  }

  function resetFilters() {
    setFilters(DEFAULT_FILTERS);
    setSearch("");
    setQuery("");
    setPage(1);
    setAssetName(null);
    if (window.location.search) {
      window.history.replaceState(window.history.state, "", window.location.pathname);
    }
  }

  async function refresh() {
    await Promise.all([load(), loadCounts()]);
  }

  function decide(finding: ExposureFinding, next: FindingDecision) {
    setDetails(null);
    setNotice(null);
    setDecision({ finding, decision: next });
  }

  async function reopen(finding: ExposureFinding) {
    try {
      setReopening(true);
      setNotice(null);
      setError(null);
      await sendJson<ExposureFinding>(`/exposure/findings/${finding.id}`, "PATCH", { status: "OPEN", reason: null });
      setDetails(null);
      setNotice(`${finding.cve_id} on ${finding.asset?.name ?? `asset #${finding.asset_id}`} is open again.`);
      await refresh();
    } catch (err) {
      setError(`${finding.cve_id} could not be reopened: ${errorMessage(err)}`);
    } finally {
      setReopening(false);
    }
  }

  const assetLabel = useMemo(
    () => (filters.assetId === null ? null : assetName ?? `Asset #${filters.assetId}`),
    [assetName, filters.assetId]
  );

  return (
    <AppShell width="wide">
      <EnterprisePageHeader
        title="Findings"
        description="Known vulnerabilities on the inventory, highest risk first: the risk weighs known exploitation (KEV), its likelihood (EPSS), the severity (CVSS) and how much the asset matters."
        metadata={
          <p className="flex items-start gap-1.5 text-xs leading-5 text-slate-500">
            <Info aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            “Scan · version match” findings compare the version seen on the network with the NVD ranges: confirm
            them on the host before acting. “Scan · distro package” ones run a Debian, Ubuntu or similar package,
            which usually carries the fix without a version change: their risk is capped at Medium. “Agent ·
            confirmed” ones come from the packages the Wazuh agent reports.
          </p>
        }
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh findings"
            onClick={() => void refresh()}
            disabled={refreshing}
          />
        }
      />

      <div className="space-y-4">
        <EnterpriseQuickFilters
          label="Finding views"
          items={VIEWS.map((view) => ({
            id: view.id,
            label: view.label,
            alert: view.alert,
            count: counts?.[view.id] ?? null,
          }))}
          value={currentView}
          onChange={(id) => {
            const view = VIEWS.find((item) => item.id === id);
            if (view) updateFilters({ status: view.status, kev: view.kev, band: view.band });
          }}
        />

        <EnterpriseFilterBar label="Filter findings">
          <EnterpriseSearchInput
            label="Search findings"
            hideLabel
            value={search}
            onChange={setSearch}
            onClear={() => setSearch("")}
            placeholder="Search by CVE, check, package or asset"
            containerClassName="min-w-[14rem] max-w-xl flex-1"
          />
          <EnterpriseSelect
            variant="inline"
            label="Source"
            value={filters.source}
            options={SOURCE_OPTIONS}
            onChange={(value) => updateFilters({ source: value as SourceFilter })}
          />
          {assetLabel && (
            <span className="inline-flex h-9 items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 pl-3 pr-1 text-sm text-slate-200">
              <span className="text-slate-500">Asset</span>
              <span className="max-w-[14rem] truncate">{assetLabel}</span>
              <EnterpriseIconButton
                icon={<X aria-hidden="true" className="h-3.5 w-3.5" />}
                label="Show findings of every asset"
                tooltip=""
                tone="ghost"
                size="xs"
                className="h-6 w-6"
                onClick={() => {
                  updateFilters({ assetId: null });
                  setAssetName(null);
                }}
              />
            </span>
          )}
          {filtered && (
            <EnterpriseButton onClick={resetFilters} tone="ghost">
              Reset
            </EnterpriseButton>
          )}
        </EnterpriseFilterBar>

        {error && (
          <EnterpriseErrorState title="The finding list could not be updated" message={error} onRetry={refresh} />
        )}
        {notice && (
          <Notice tone="success" icon={<CheckCircle2 aria-hidden="true" className="h-4 w-4" />}>
            {notice}
          </Notice>
        )}

        <EnterpriseSection className="overflow-hidden !p-0">
          {loading ? (
            <EnterpriseSkeleton label="Loading findings" rows={8} className="p-5" />
          ) : findings.length === 0 ? (
            <EnterpriseEmptyState
              title={
                filtered
                  ? "No findings match these filters"
                  : "No open findings"
              }
              description={
                filtered
                  ? undefined
                  : "Findings appear when the Wazuh agents report a vulnerable package or a scan identifies a vulnerable service version."
              }
              action={
                filtered ? (
                  <EnterpriseButton onClick={resetFilters} size="xs">
                    Reset filters
                  </EnterpriseButton>
                ) : (
                  <EnterpriseButton href="/exposure/scans" size="xs">
                    Go to scans
                  </EnterpriseButton>
                )
              }
              className="py-14"
            />
          ) : (
            <>
              <div className="relative overflow-x-auto">
                <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[1240px]")}>
                  <colgroup>
                    <col className="w-[7.5rem]" />
                    <col />
                    <col className="w-[8rem]" />
                    <col className="w-[5rem]" />
                    <col className="w-[5rem]" />
                    <col className="w-[11rem]" />
                    <col className="w-[11rem]" />
                    <col className="w-[10.5rem]" />
                    <col className="w-[9rem]" />
                    {canOperate && <col className="w-[3.5rem]" />}
                  </colgroup>
                  <thead className={SOC_TABLE_CLASSES.head}>
                    <tr>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Risk</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>CVE</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>KEV</th>
                      <th
                        scope="col"
                        className={cx(SOC_TABLE_CLASSES.headCell, "text-right")}
                        title="Probability of exploitation in the next 30 days"
                      >
                        EPSS
                      </th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "text-right")}>CVSS</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Asset</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Package / service</th>
                      <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Source</th>
                      <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, !canOperate && "pr-5")}>
                        First seen
                      </th>
                      {canOperate && (
                        <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>
                          <span className="sr-only">Actions</span>
                        </th>
                      )}
                    </tr>
                  </thead>
                  <tbody className={SOC_TABLE_CLASSES.body}>
                    {findings.map((finding) => (
                      <FindingRow
                        key={finding.id}
                        finding={finding}
                        canOperate={canOperate}
                        busy={reopening}
                        onOpen={() => setDetails(finding)}
                        onDecide={decide}
                        onReopen={(item) => void reopen(item)}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
              <EnterprisePagination
                page={page}
                totalPages={totalPages}
                total={data?.total ?? 0}
                noun="finding"
                onChange={setPage}
                disabled={refreshing}
              />
            </>
          )}
        </EnterpriseSection>
      </div>

      {details && (
        <FindingDetailsDialog
          finding={details}
          canOperate={canOperate}
          busy={reopening}
          onClose={() => setDetails(null)}
          onDecide={decide}
          onReopen={(item) => void reopen(item)}
        />
      )}

      {decision && (
        <FindingDecisionDialog
          key={`${decision.finding.id}-${decision.decision}`}
          finding={decision.finding}
          decision={decision.decision}
          onClose={() => setDecision(null)}
          onDone={() => {
            const { finding, decision: chosen } = decision;
            setDecision(null);
            setNotice(
              `${finding.cve_id} on ${finding.asset?.name ?? `asset #${finding.asset_id}`}: ${findingStatusLabel(chosen).toLowerCase()}.`
            );
            void refresh();
          }}
        />
      )}
    </AppShell>
  );
}

function FindingRow({
  finding,
  canOperate,
  busy,
  onOpen,
  onDecide,
  onReopen,
}: {
  finding: ExposureFinding;
  canOperate: boolean;
  busy: boolean;
  onOpen: () => void;
  onDecide: (finding: ExposureFinding, decision: FindingDecision) => void;
  onReopen: (finding: ExposureFinding) => void;
}) {
  const percentile = epssPercentileLabel(finding.epss_percentile);
  const statusLine =
    finding.status !== "OPEN"
      ? [findingStatusLabel(finding.status), finding.status_reason].filter(Boolean).join(": ")
      : null;
  const actions = canOperate ? findingMenuItems(finding, { onDecide, onReopen }) : [];

  return (
    <tr className={cx(SOC_TABLE_CLASSES.row, "relative")}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
        <RiskLabel band={finding.risk_band} score={finding.risk_score} />
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <span className="flex items-center gap-1">
          <button
            type="button"
            onClick={onOpen}
            className={cx(SOC_TABLE_CLASSES.rowLink, "text-left font-mono text-[13px]")}
          >
            {finding.cve_id}
          </button>
          <NvdLink cve={finding.cve_id} className="relative z-10" />
        </span>
        {(statusLine || finding.title) && (
          <span
            className={cx(SOC_TABLE_CLASSES.secondary, "truncate")}
            title={statusLine ?? finding.title ?? undefined}
          >
            {statusLine ?? finding.title}
          </span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {finding.kev ? (
          <>
            <KevBadge finding={finding} />
            {finding.kev_due_date && (
              <span className={cx(SOC_TABLE_CLASSES.secondary, "whitespace-nowrap")}>Due {formatDay(finding.kev_due_date)}</span>
            )}
          </>
        ) : (
          <span className="text-slate-500">-</span>
        )}
      </td>
      <td
        className={cx(SOC_TABLE_CLASSES.cell, "text-right tabular-nums")}
        title={percentile ?? undefined}
      >
        {formatEpss(finding.epss_score)}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "text-right tabular-nums")}>
        <CvssBadge finding={finding} showLabel={false} />
        {finding.cvss_version && (
          <span className={SOC_TABLE_CLASSES.secondary}>v{finding.cvss_version}</span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {finding.asset ? (
          <>
            <Link
              href={`/exposure/assets?focus=${finding.asset.id}`}
              title={`Open ${finding.asset.name}`}
              className={cx(
                "relative z-10 block truncate rounded-sm text-slate-100 hover:text-cyan-300",
                SOC_CONTROL_CLASSES.focus
              )}
            >
              {finding.asset.name}
            </Link>
            {finding.asset.name !== finding.asset.ip && (
              <span className={cx(SOC_TABLE_CLASSES.secondary, "font-mono")}>{finding.asset.ip}</span>
            )}
          </>
        ) : (
          `#${finding.asset_id}`
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
        {finding.package_name ?? <span className="text-slate-500">-</span>}
        {finding.package_version && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "break-all font-mono")}>{finding.package_version}</span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <FindingSourceBadge finding={finding} />
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, !canOperate && "pr-5")}>
        {relativeTime(finding.first_seen) || "-"}
        <span className={SOC_TABLE_CLASSES.secondary}>{formatDateTime(finding.first_seen)}</span>
      </td>
      {canOperate && (
        <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5 text-right")}>
          {actions.length > 0 && (
            <span className="relative z-10 inline-flex">
              <RowActionsMenu label={`Actions for ${finding.cve_id}`} items={actions} disabled={busy} />
            </span>
          )}
        </td>
      )}
    </tr>
  );
}
