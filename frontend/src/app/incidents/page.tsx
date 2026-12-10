"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { RefreshCw, SlidersHorizontal, Trash2 } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseBadge,
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterpriseMenu,
  EnterprisePageHeader,
  EnterprisePagination,
  EnterpriseQuickFilters,
  EnterpriseSearchInput,
  EnterpriseSection,
  EnterpriseSelect,
  EnterpriseSeverityLabel,
  EnterpriseSkeleton,
  EnterpriseStatusBadge,
} from "@/components/enterprise";
import { authFetch, fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";
import { formatDateTime, humanizeLabel, relativeTime } from "@/lib/format";
import { SOC_TABLE_CLASSES, cx, riskBand } from "@/lib/semantic-styles";

type Incident = {
  id: number;
  timestamp: string | null;
  agent: string | null;
  rule: string | null;
  level: number | null;
  status: string | null;
  risk_score: number | null;
  correlated?: boolean;
  correlation_type?: string | null;
  is_demo?: boolean;
  demo_origin?: "seed" | "synthetic_test" | null;
};

type IncidentsResponse = {
  items: Incident[];
  page: number;
  limit: number;
  total: number;
  total_pages: number;
};

type Filters = {
  status: string;
  risk: string;
  search: string;
  host: string;
  priority: string;
  correlated: string;
  correlationType: string;
  mitre: string;
  dateFrom: string;
  dateTo: string;
};

type FilterKey = keyof Filters;

const PAGE_SIZE = 20;

const NO_FILTERS: Filters = {
  status: "ALL",
  risk: "ALL",
  search: "",
  host: "",
  priority: "ALL",
  correlated: "ALL",
  correlationType: "",
  mitre: "",
  dateFrom: "",
  dateTo: "",
};

const FILTER_KEYS = Object.keys(NO_FILTERS) as FilterKey[];
const ADVANCED_FILTERS: readonly FilterKey[] = [
  "priority",
  "correlated",
  "correlationType",
  "mitre",
  "dateFrom",
  "dateTo",
];

const STATUS_VALUES = [
  "ALL",
  "NEW",
  "TRIAGED",
  "INVESTIGATING",
  "CONTAINED",
  "RESOLVED",
  "CLOSED",
  "FALSE_POSITIVE",
  "ESCALATED",
];
const LEVEL_VALUES = ["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

function toOptions(values: readonly string[]) {
  return values.map((value) => ({ value, label: humanizeLabel(value) }));
}

const STATUS_OPTIONS = toOptions(STATUS_VALUES);
const LEVEL_OPTIONS = toOptions(LEVEL_VALUES);
const CORRELATED_OPTIONS = [
  { label: "All", value: "ALL" },
  { label: "Yes", value: "true" },
  { label: "No", value: "false" },
];

/** Saved views: each one is a status or risk filter with its live count. */
const VIEWS = [
  { id: "all", label: "All", status: "ALL", risk: "ALL", alert: false },
  { id: "new", label: "To triage", status: "NEW", risk: "ALL", alert: false },
  { id: "investigating", label: "Investigating", status: "INVESTIGATING", risk: "ALL", alert: false },
  { id: "escalated", label: "Escalated", status: "ESCALATED", risk: "ALL", alert: true },
  { id: "high", label: "High risk", status: "ALL", risk: "HIGH", alert: true },
  { id: "critical", label: "Critical risk", status: "ALL", risk: "CRITICAL", alert: true },
] as const;

type ViewId = (typeof VIEWS)[number]["id"];

function isFilterActive(filters: Filters, key: FilterKey) {
  return filters[key].trim() !== NO_FILTERS[key];
}

async function apiError(response: Response) {
  const body = await response.json().catch(() => null);
  const detail = body?.detail;
  return new Error(
    typeof detail === "string" ? detail : detail?.message ?? `API error ${response.status}`
  );
}

async function fetchViewCounts(demoMode: boolean) {
  const entries = await Promise.all(
    VIEWS.map(async (view) => {
      const params = new URLSearchParams({ page: "1", limit: "1" });
      if (view.status !== "ALL") params.set("status", view.status);
      if (view.risk !== "ALL") params.set("risk", view.risk.toLowerCase());
      if (demoMode) params.set("demo_only", "true");

      const response = await authFetch(`/incidents?${params.toString()}`);
      if (!response.ok) throw await apiError(response);
      return [view.id, ((await response.json()) as IncidentsResponse).total] as const;
    })
  );

  return Object.fromEntries(entries) as Record<ViewId, number>;
}

export default function IncidentsPage() {
  const [data, setData] = useState<IncidentsResponse | null>(null);
  const [viewCounts, setViewCounts] = useState<Record<ViewId, number> | null>(null);
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [showMoreFilters, setShowMoreFilters] = useState(false);
  const [demoMode, setDemoMode] = useState(false);
  const [page, setPage] = useState(1);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [pendingDelete, setPendingDelete] = useState<Incident | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const incidents = data?.items ?? [];
  const canManageDemo =
    currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST";
  const advancedCount = ADVANCED_FILTERS.filter((key) => isFilterActive(filters, key)).length;
  const filtered = demoMode || FILTER_KEYS.some((key) => isFilterActive(filters, key));
  const currentView = useMemo(
    () =>
      VIEWS.find((view) => view.status === filters.status && view.risk === filters.risk)?.id ?? null,
    [filters.risk, filters.status]
  );

  const loadIncidents = useCallback(async () => {
    try {
      setRefreshing(true);
      setError(null);

      const params = new URLSearchParams({
        page: String(page),
        limit: String(PAGE_SIZE),
      });

      if (filters.status !== "ALL") params.set("status", filters.status);
      if (filters.risk !== "ALL") params.set("risk", filters.risk.toLowerCase());
      if (filters.search.trim()) params.set("search", filters.search.trim());
      if (filters.host.trim()) params.set("host", filters.host.trim());
      if (filters.priority !== "ALL") params.set("priority", filters.priority);
      if (filters.correlated !== "ALL") params.set("correlated", filters.correlated);
      if (filters.correlationType.trim()) params.set("correlation_type", filters.correlationType.trim());
      if (filters.mitre.trim()) params.set("mitre", filters.mitre.trim());
      if (filters.dateFrom) params.set("date_from", filters.dateFrom);
      if (filters.dateTo) params.set("date_to", filters.dateTo);
      if (demoMode) params.set("demo_only", "true");

      const response = await authFetch(`/incidents?${params.toString()}`);
      if (!response.ok) throw await apiError(response);

      setData((await response.json()) as IncidentsResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [demoMode, filters, page]);

  // The counts only help to choose a view: the list works without them.
  const loadViewCounts = useCallback(async () => {
    try {
      setViewCounts(await fetchViewCounts(demoMode));
    } catch {
      setViewCounts(null);
    }
  }, [demoMode]);

  // Links such as /incidents?host=srv-01 or ?status=NEW open the list pre-filtered.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      const query = new URLSearchParams(window.location.search);
      const status = query.get("status")?.toUpperCase();
      const risk = query.get("risk")?.toUpperCase();
      const fromUrl: Partial<Filters> = {};
      if (status && STATUS_VALUES.includes(status)) fromUrl.status = status;
      if (risk && LEVEL_VALUES.includes(risk)) fromUrl.risk = risk;
      if (query.get("host")) fromUrl.host = query.get("host") ?? "";
      if (query.get("search")) fromUrl.search = query.get("search") ?? "";
      if (Object.keys(fromUrl).length > 0) setFilters((current) => ({ ...current, ...fromUrl }));
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    fetchCurrentUser()
      .then(setCurrentUser)
      .catch(() => setCurrentUser(getStoredUser()));
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadIncidents();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadIncidents]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadViewCounts();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadViewCounts]);

  function updateFilters(changes: Partial<Filters>) {
    setFilters((current) => ({ ...current, ...changes }));
    setPage(1);
  }

  function resetFilters() {
    setFilters(NO_FILTERS);
    setDemoMode(false);
    setPage(1);
  }

  function toggleDemoMode() {
    setFilters(NO_FILTERS);
    setDemoMode((current) => !current);
    setPage(1);
  }

  async function refresh() {
    await Promise.all([loadIncidents(), loadViewCounts()]);
  }

  async function deleteDemoIncident(incident: Incident) {
    if (!canManageDemo || !incident.demo_origin) return;

    try {
      setDeleting(true);
      setError(null);
      const response = await authFetch(`/demo-management/incidents/${incident.id}`, {
        method: "DELETE",
      });
      if (!response.ok) throw await apiError(response);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to delete demo incident");
    } finally {
      setDeleting(false);
    }
  }

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Incidents"
        description="Alerts that need a decision, newest first. Open one for the AI assessment, the evidence and the response."
        status={demoMode ? <EnterpriseBadge tone="primary">Demo data only</EnterpriseBadge> : null}
        secondaryActions={
          <>
            <EnterpriseIconButton
              icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
              label="Refresh incidents"
              onClick={() => void refresh()}
              disabled={refreshing}
            />
            <EnterpriseMenu
              label="View"
              items={[
                demoMode
                  ? { label: "Show all incidents", onSelect: toggleDemoMode }
                  : {
                      label: "Show demo data only",
                      hint: "Seeded and synthetic incidents, without the real ones.",
                      onSelect: toggleDemoMode,
                    },
              ]}
            />
          </>
        }
      />

      <div className="space-y-4">
        <EnterpriseQuickFilters
          label="Incident views"
          items={VIEWS.map((view) => ({
            id: view.id,
            label: view.label,
            alert: view.alert,
            count: viewCounts?.[view.id] ?? null,
          }))}
          value={currentView}
          onChange={(id) => {
            const view = VIEWS.find((item) => item.id === id);
            if (view) updateFilters({ status: view.status, risk: view.risk });
          }}
        />

        <EnterpriseFilterBar label="Filter incidents">
          <EnterpriseSearchInput
            label="Search incidents"
            hideLabel
            value={filters.search}
            onChange={(search) => updateFilters({ search })}
            onClear={() => updateFilters({ search: "" })}
            placeholder="Search by rule name"
            containerClassName="min-w-[14rem] flex-1"
          />
          <EnterpriseSearchInput
            label="Filter by host"
            hideLabel
            value={filters.host}
            onChange={(host) => updateFilters({ host })}
            onClear={() => updateFilters({ host: "" })}
            placeholder="Host"
            containerClassName="w-44"
          />
          <EnterpriseSelect
            variant="inline"
            label="Status"
            value={filters.status}
            options={STATUS_OPTIONS}
            onChange={(status) => updateFilters({ status })}
          />
          <EnterpriseSelect
            variant="inline"
            label="Risk"
            value={filters.risk}
            options={LEVEL_OPTIONS}
            onChange={(risk) => updateFilters({ risk })}
          />
          <EnterpriseButton
            onClick={() => setShowMoreFilters((value) => !value)}
            icon={<SlidersHorizontal aria-hidden="true" className="h-4 w-4" />}
            aria-expanded={showMoreFilters}
            aria-controls="incident-advanced-filters"
          >
            {advancedCount > 0 ? `More filters (${advancedCount})` : "More filters"}
          </EnterpriseButton>
          {filtered && (
            <EnterpriseButton onClick={resetFilters} tone="ghost">
              Reset
            </EnterpriseButton>
          )}
        </EnterpriseFilterBar>

        {showMoreFilters && (
          <div
            id="incident-advanced-filters"
            className="grid gap-4 rounded-xl border border-slate-800 bg-slate-900 p-5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6"
          >
            <EnterpriseField label="Priority">
              <select
                value={filters.priority}
                onChange={(event) => updateFilters({ priority: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              >
                {LEVEL_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </EnterpriseField>
            <EnterpriseField label="Part of a pattern">
              <select
                value={filters.correlated}
                onChange={(event) => updateFilters({ correlated: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              >
                {CORRELATED_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </EnterpriseField>
            <EnterpriseField label="Pattern type">
              <input
                value={filters.correlationType}
                onChange={(event) => updateFilters({ correlationType: event.target.value })}
                placeholder="brute_force"
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>
            <EnterpriseField label="MITRE technique">
              <input
                value={filters.mitre}
                onChange={(event) => updateFilters({ mitre: event.target.value })}
                placeholder="T1110"
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>
            <EnterpriseField label="From">
              <input
                type="date"
                value={filters.dateFrom}
                onChange={(event) => updateFilters({ dateFrom: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>
            <EnterpriseField label="To">
              <input
                type="date"
                value={filters.dateTo}
                onChange={(event) => updateFilters({ dateTo: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>
          </div>
        )}

        {error && (
          <EnterpriseErrorState
            title="The incident list could not be updated"
            message={error}
            onRetry={refresh}
          />
        )}

        <EnterpriseSection className="overflow-hidden !p-0">
          {loading ? (
            <EnterpriseSkeleton label="Loading incidents" rows={8} className="p-5" />
          ) : incidents.length === 0 ? (
            <EnterpriseEmptyState
              title={filtered ? "No incidents match these filters" : "No incidents yet"}
              description={
                filtered
                  ? undefined
                  : "Incidents appear here when the worker finds an alert that needs a decision."
              }
              action={
                filtered ? (
                  <EnterpriseButton onClick={resetFilters} size="xs">
                    Reset filters
                  </EnterpriseButton>
                ) : undefined
              }
              className="py-14"
            />
          ) : (
            <div className="relative overflow-x-auto">
              <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[820px]")}>
                <colgroup>
                  <col className="w-[8.5rem]" />
                  <col />
                  <col className="w-[11.5rem]" />
                  <col className="w-[9rem]" />
                  <col className="w-[11rem]" />
                </colgroup>
                <thead className={SOC_TABLE_CLASSES.head}>
                  <tr>
                    <th className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Risk</th>
                    <th className={SOC_TABLE_CLASSES.headCell}>Incident</th>
                    <th className={SOC_TABLE_CLASSES.headCell}>Host</th>
                    <th className={SOC_TABLE_CLASSES.headCell}>Status</th>
                    <th className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>Detected</th>
                  </tr>
                </thead>
                <tbody className={SOC_TABLE_CLASSES.body}>
                  {incidents.map((incident) => (
                    <IncidentRow
                      key={incident.id}
                      incident={incident}
                      onDelete={
                        incident.demo_origin && canManageDemo
                          ? () => setPendingDelete(incident)
                          : undefined
                      }
                    />
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {!loading && incidents.length > 0 && (
            <EnterprisePagination
              page={data?.page ?? page}
              totalPages={data?.total_pages ?? 1}
              total={data?.total ?? 0}
              noun="incident"
              onChange={setPage}
              disabled={refreshing}
            />
          )}
        </EnterpriseSection>
      </div>

      <EnterpriseConfirmationDialog
        open={pendingDelete !== null}
        title={
          pendingDelete
            ? `Delete synthetic incident #${pendingDelete.id}?`
            : "Delete synthetic incident?"
        }
        description="Its demo-only notes, audit entries, remediation proposals and case links are removed too. Real incidents and telemetry are never deleted."
        confirmLabel="Delete incident"
        busy={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={async () => {
          if (!pendingDelete) return;
          await deleteDemoIncident(pendingDelete);
          setPendingDelete(null);
        }}
      />
    </AppShell>
  );
}

function IncidentRow({ incident, onDelete }: { incident: Incident; onDelete?: () => void }) {
  const hasScore = typeof incident.risk_score === "number";

  return (
    <tr className={cx(SOC_TABLE_CLASSES.row, "relative")}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
        <EnterpriseSeverityLabel
          severity={hasScore ? riskBand(incident.risk_score) : null}
          score={incident.risk_score}
        />
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <Link href={`/incidents/${incident.id}`} className={SOC_TABLE_CLASSES.rowLink}>
          {incident.rule ?? `Incident #${incident.id}`}
        </Link>
        <span className={SOC_TABLE_CLASSES.secondary}>
          #{incident.id} · Wazuh level {incident.level ?? 0}
          {incident.correlated && ` · ${humanizeLabel(incident.correlation_type, "Part of a pattern")}`}
          {incident.is_demo && " · Demo"}
        </span>
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words font-mono text-[13px]")}>
        {incident.agent ?? "unknown"}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <EnterpriseStatusBadge value={incident.status ?? "NEW"} size="compact">
          {humanizeLabel(incident.status ?? "NEW")}
        </EnterpriseStatusBadge>
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
        <div className="flex items-start justify-between gap-2">
          <span>
            {relativeTime(incident.timestamp) || "-"}
            <span className={SOC_TABLE_CLASSES.secondary}>{formatDateTime(incident.timestamp)}</span>
          </span>
          {onDelete && (
            <span className="relative z-10">
              <EnterpriseIconButton
                icon={<Trash2 aria-hidden="true" className="h-3.5 w-3.5" />}
                label={`Delete demo incident ${incident.id}`}
                title={`Delete demo incident ${incident.id}`}
                tooltip=""
                tone="ghost"
                size="xs"
                onClick={onDelete}
              />
            </span>
          )}
        </div>
      </td>
    </tr>
  );
}
