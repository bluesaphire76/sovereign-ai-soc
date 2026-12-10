"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { RefreshCw, Trash2 } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseBadge,
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterpriseMenu,
  EnterprisePageHeader,
  EnterpriseQuickFilters,
  EnterpriseSearchInput,
  EnterpriseSection,
  EnterpriseSelect,
  EnterpriseSeverityLabel,
  EnterpriseSkeleton,
  EnterpriseStatusBadge,
} from "@/components/enterprise";
import { authFetch, fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";
import {
  caseAttention,
  caseMatchesSearch,
  caseSeverity,
  compareCaseUrgency,
  isHighSeverityCase,
  isOpenCase,
  type QueueCase,
  type QueueCasesResponse,
} from "@/lib/case-queue";
import { formatDateTime, humanizeLabel, relativeTime } from "@/lib/format";
import { SOC_TABLE_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";

type CaseView = {
  id: string;
  label: string;
  matches: (item: QueueCase) => boolean;
  /** Coloured when it is not empty. */
  alert?: boolean;
  /** Shown even when it is empty. */
  always?: boolean;
};

/** Saved views. Empty ones are hidden, so the row shows only what exists. */
const CASE_VIEWS: readonly CaseView[] = [
  { id: "open", label: "Open", matches: isOpenCase, always: true },
  { id: "breached", label: "SLA breached", matches: (item) => isOpenCase(item) && item.sla_status === "BREACHED", alert: true },
  { id: "escalated", label: "Escalated", matches: (item) => item.status === "ESCALATED", alert: true },
  { id: "high", label: "High severity", matches: (item) => isOpenCase(item) && isHighSeverityCase(item), alert: true },
  { id: "unowned", label: "No owner", matches: (item) => isOpenCase(item) && !item.owner, alert: true },
  { id: "actions", label: "Open actions", matches: (item) => isOpenCase(item) && (item.open_action_count ?? 0) > 0 },
  { id: "no-ai", label: "No AI analysis", matches: (item) => isOpenCase(item) && !item.has_ai_analysis },
  { id: "no-checklist", label: "No closure checklist", matches: (item) => isOpenCase(item) && !item.has_closure_checklist },
  { id: "ready", label: "Ready to close", matches: (item) => isOpenCase(item) && Boolean(item.ready_to_close) },
  { id: "closed", label: "Closed", matches: (item) => !isOpenCase(item), always: true },
  { id: "all", label: "All", matches: () => true, always: true },
];

type Filters = { search: string; status: string; severity: string; sla: string; owner: string };

const NO_FILTERS: Filters = { search: "", status: "ALL", severity: "ALL", sla: "ALL", owner: "ALL" };
const NO_OWNER = "UNASSIGNED";

function toOptions(values: readonly string[]) {
  return values.map((value) => ({ value, label: humanizeLabel(value) }));
}

const STATUS_OPTIONS = toOptions([
  "ALL",
  "OPEN",
  "TRIAGED",
  "INVESTIGATING",
  "ESCALATED",
  "CLOSED",
  "FALSE_POSITIVE",
]);
const SEVERITY_OPTIONS = toOptions(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]);
const SLA_OPTIONS = [
  { value: "ALL", label: "All" },
  { value: "BREACHED", label: "Breached" },
  { value: "WITHIN_SLA", label: "Within SLA" },
  { value: "COMPLETED", label: "Completed" },
  { value: "NOT_SET", label: "Not set" },
];

async function fetchCases(demoOnly: boolean): Promise<QueueCasesResponse> {
  const params = new URLSearchParams({ limit: "100" });
  if (demoOnly) params.set("demo_only", "true");
  const response = await authFetch(`/cases?${params.toString()}`, { cache: "no-store" });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

export default function CasesPage() {
  const [data, setData] = useState<QueueCasesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [demoMode, setDemoMode] = useState(false);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<QueueCase | null>(null);
  const [viewId, setViewId] = useState("open");
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);

  const cases = useMemo(() => data?.items ?? [], [data?.items]);
  const canManageDemo =
    currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST";
  const filtersActive = (Object.keys(NO_FILTERS) as (keyof Filters)[]).some(
    (key) => filters[key].trim() !== NO_FILTERS[key]
  );

  const ownerOptions = useMemo(() => {
    const owners = new Set(
      cases.map((item) => item.owner?.trim()).filter((value): value is string => Boolean(value))
    );

    return [
      { value: "ALL", label: "All" },
      { value: NO_OWNER, label: "No owner" },
      ...Array.from(owners)
        .sort((a, b) => a.localeCompare(b))
        .map((owner) => ({ value: owner, label: owner })),
    ];
  }, [cases]);

  const views = useMemo(
    () =>
      CASE_VIEWS.map((view) => ({
        id: view.id,
        label: view.label,
        alert: view.alert,
        always: view.always,
        count: cases.filter(view.matches).length,
      })).filter((view) => view.always || view.count > 0 || view.id === viewId),
    [cases, viewId]
  );

  const visibleCases = useMemo(() => {
    const view = CASE_VIEWS.find((item) => item.id === viewId) ?? CASE_VIEWS[0];

    return cases
      .filter((item) => {
        if (!view.matches(item)) return false;
        if (filters.status !== "ALL" && (item.status ?? "OPEN") !== filters.status) return false;
        if (filters.severity !== "ALL" && caseSeverity(item) !== filters.severity) return false;
        if (filters.sla !== "ALL" && (item.sla_status ?? "NOT_SET") !== filters.sla) return false;
        if (filters.owner === NO_OWNER && item.owner) return false;
        if (filters.owner !== "ALL" && filters.owner !== NO_OWNER && item.owner !== filters.owner) {
          return false;
        }
        return caseMatchesSearch(item, filters.search);
      })
      .sort(compareCaseUrgency);
  }, [cases, filters, viewId]);

  const loadCases = useCallback(async () => {
    try {
      setRefreshing(true);
      setError(null);
      setData(await fetchCases(demoMode));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [demoMode]);

  useEffect(() => {
    fetchCurrentUser()
      .then(setCurrentUser)
      .catch(() => setCurrentUser(getStoredUser()));
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadCases();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadCases]);

  function updateFilters(changes: Partial<Filters>) {
    const next = { ...filters, ...changes };
    setFilters(next);

    // A closed status never appears in a view of open cases.
    if (changes.status && ["CLOSED", "FALSE_POSITIVE"].includes(changes.status)) setViewId("closed");
    if (changes.sla === "COMPLETED") setViewId("closed");
  }

  function selectView(id: string) {
    setViewId(id);
    setFilters((current) => ({ ...NO_FILTERS, search: current.search }));
  }

  function resetFilters() {
    setFilters(NO_FILTERS);
    setViewId("open");
    setDemoMode(false);
  }

  function toggleDemoMode() {
    const next = !demoMode;
    setDemoMode(next);
    setFilters(NO_FILTERS);
    setViewId(next ? "all" : "open");
  }

  async function deleteDemoCase(item: QueueCase) {
    if (!canManageDemo || item.demo_origin !== "seed") return;

    try {
      setDeleting(true);
      setError(null);
      const response = await authFetch(`/demo-management/cases/${item.id}`, {
        method: "DELETE",
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null);
        const detail = body?.detail;
        throw new Error(
          typeof detail === "string" ? detail : detail?.message ?? `API error ${response.status}`
        );
      }
      await loadCases();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to delete demo case");
    } finally {
      setDeleting(false);
    }
  }

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Cases"
        description="Investigations in progress, most urgent first: SLA, escalation, severity, then what is still missing."
        status={demoMode ? <EnterpriseBadge tone="primary">Demo data only</EnterpriseBadge> : null}
        secondaryActions={
          <>
            <EnterpriseIconButton
              icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
              label="Refresh cases"
              onClick={() => void loadCases()}
              disabled={refreshing}
            />
            <EnterpriseMenu
              label="View"
              items={[
                demoMode
                  ? { label: "Show all cases", onSelect: toggleDemoMode }
                  : {
                      label: "Show demo data only",
                      hint: "The seeded demo cases, without the real ones.",
                      onSelect: toggleDemoMode,
                    },
              ]}
            />
          </>
        }
      />

      <div className="space-y-4">
        <EnterpriseQuickFilters
          label="Case views"
          items={loading ? [] : views}
          value={viewId}
          onChange={selectView}
        />

        <EnterpriseFilterBar label="Filter cases">
          <EnterpriseSearchInput
            label="Search cases"
            hideLabel
            value={filters.search}
            onChange={(search) => updateFilters({ search })}
            onClear={() => updateFilters({ search: "" })}
            placeholder="Search by title, host, owner or pattern"
            containerClassName="min-w-[14rem] flex-1"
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
            label="Severity"
            value={filters.severity}
            options={SEVERITY_OPTIONS}
            onChange={(severity) => updateFilters({ severity })}
          />
          <EnterpriseSelect
            variant="inline"
            label="SLA"
            value={filters.sla}
            options={SLA_OPTIONS}
            onChange={(sla) => updateFilters({ sla })}
          />
          <EnterpriseSelect
            variant="inline"
            label="Owner"
            value={filters.owner}
            options={ownerOptions}
            onChange={(owner) => updateFilters({ owner })}
          />
          {filtersActive && (
            <EnterpriseButton onClick={resetFilters} tone="ghost">
              Reset
            </EnterpriseButton>
          )}
        </EnterpriseFilterBar>

        {error && (
          <EnterpriseErrorState
            title="The case list could not be updated"
            message={error}
            onRetry={loadCases}
          />
        )}

        <EnterpriseSection className="overflow-hidden !p-0">
          {loading ? (
            <EnterpriseSkeleton label="Loading cases" rows={6} className="p-5" />
          ) : visibleCases.length === 0 ? (
            <EnterpriseEmptyState
              title={cases.length === 0 ? "No cases yet" : "No cases in this view"}
              description={
                cases.length === 0
                  ? "Open an incident and choose Create case to start an investigation."
                  : undefined
              }
              action={
                filtersActive || viewId !== "open" ? (
                  <EnterpriseButton onClick={resetFilters} size="xs">
                    Show open cases
                  </EnterpriseButton>
                ) : undefined
              }
              className="py-14"
            />
          ) : (
            <>
              <div className="relative overflow-x-auto">
                <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[980px]")}>
                  <colgroup>
                    <col className="w-[8.5rem]" />
                    <col />
                    <col className="w-[8.5rem]" />
                    <col className="w-[13.5rem]" />
                    <col className="w-[9rem]" />
                    <col className="w-[10.5rem]" />
                  </colgroup>
                  <thead className={SOC_TABLE_CLASSES.head}>
                    <tr>
                      <th className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Severity</th>
                      <th className={SOC_TABLE_CLASSES.headCell}>Case</th>
                      <th className={SOC_TABLE_CLASSES.headCell}>Status</th>
                      <th className={SOC_TABLE_CLASSES.headCell}>Still to do</th>
                      <th className={SOC_TABLE_CLASSES.headCell}>Owner</th>
                      <th className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>SLA due</th>
                    </tr>
                  </thead>
                  <tbody className={SOC_TABLE_CLASSES.body}>
                    {visibleCases.map((item) => (
                      <CaseRow
                        key={item.id}
                        item={item}
                        onDelete={
                          item.demo_origin === "seed" && canManageDemo
                            ? () => setPendingDelete(item)
                            : undefined
                        }
                      />
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="border-t border-slate-800 px-5 py-3 text-sm text-slate-400">
                {visibleCases.length} of {cases.length} {cases.length === 1 ? "case" : "cases"}
                {(data?.total ?? 0) > cases.length &&
                  ` · only the latest ${cases.length} of ${data?.total} are loaded`}
              </p>
            </>
          )}
        </EnterpriseSection>
      </div>

      <EnterpriseConfirmationDialog
        open={pendingDelete !== null}
        title={
          pendingDelete ? `Delete synthetic case #${pendingDelete.id}?` : "Delete synthetic case?"
        }
        description="This removes its demo-only links, actions, analysis, audit and closure workflow. Linked incidents remain available."
        confirmLabel="Delete case"
        busy={deleting}
        onCancel={() => setPendingDelete(null)}
        onConfirm={async () => {
          if (!pendingDelete) return;
          await deleteDemoCase(pendingDelete);
          setPendingDelete(null);
        }}
      />
    </AppShell>
  );
}

function CaseRow({ item, onDelete }: { item: QueueCase; onDelete?: () => void }) {
  const [first, ...others] = caseAttention(item);

  return (
    <tr className={cx(SOC_TABLE_CLASSES.row, "relative")}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
        <EnterpriseSeverityLabel severity={caseSeverity(item)} score={item.risk_score} />
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <Link href={`/cases/${item.id}`} className={SOC_TABLE_CLASSES.rowLink}>
          {item.title}
        </Link>
        <span className={SOC_TABLE_CLASSES.secondary}>
          #{item.id} · {item.agent ?? "unknown host"} · {item.incident_count}{" "}
          {item.incident_count === 1 ? "incident" : "incidents"} · updated {relativeTime(item.updated_at)}
          {item.is_demo && " · Demo"}
        </span>
        {item.status_reason && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate")} title={item.status_reason}>
            {item.status_reason}
          </span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <EnterpriseStatusBadge value={item.status ?? "OPEN"} size="compact">
          {humanizeLabel(item.status ?? "OPEN")}
        </EnterpriseStatusBadge>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {first ? (
          <>
            <span className={SOC_TONE_CLASSES[first.tone].text}>{first.label}</span>
            {others.length > 0 && (
              <span className={SOC_TABLE_CLASSES.secondary}>
                {others.map((entry) => entry.label).join(" · ")}
              </span>
            )}
          </>
        ) : (
          <span className="text-slate-500">
            {isOpenCase(item) ? "Nothing missing" : humanizeLabel(item.closure_decision, "Closed")}
          </span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {item.owner ?? <span className="text-slate-500">None</span>}
        {item.assignee && item.assignee !== item.owner && (
          <span className={SOC_TABLE_CLASSES.secondary}>Assigned to {item.assignee}</span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
        <div className="flex items-start justify-between gap-2">
          <span className={item.sla_due_at ? undefined : "text-slate-500"}>
            {formatDateTime(item.sla_due_at, "Not set")}
          </span>
          {onDelete && (
            <span className="relative z-10">
              <EnterpriseIconButton
                icon={<Trash2 aria-hidden="true" className="h-3.5 w-3.5" />}
                label={`Delete demo case ${item.id}`}
                title={`Delete demo case ${item.id}`}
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
