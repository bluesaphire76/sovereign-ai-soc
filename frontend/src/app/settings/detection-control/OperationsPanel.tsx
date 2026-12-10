"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { authFetch, type AuthUser } from "@/lib/auth";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFilterBar,
  EnterpriseQuickFilters,
  EnterpriseSearchInput,
  EnterpriseSelect,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { formatDateTime, relativeTime } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TABLE_CLASSES, cx } from "@/lib/semantic-styles";
import ReviewDialog, {
  type MatchPreviewResponse,
  type MatchedEventsResponse,
  type ReviewForm,
} from "./ReviewDialog";
import {
  operationStateTone,
  reviewTone,
  scopeTone,
  type OperationItem,
  type OperationsListResponse,
  type OperationsOverview,
  type OperationsSummary,
} from "./operations";
import {
  DiscardChangesDialog,
  StatusText,
  countLabel,
  formatDay,
  plainLabel,
  readApiError,
  type PanelAttention,
} from "./shared";

type OperationCategory = "noise" | "exceptions" | "rules";

const CATEGORY_OPTIONS: Array<{
  id: OperationCategory;
  label: string;
  type: string;
  endpoint: string;
}> = [
  {
    id: "noise",
    label: "Noise suppression",
    type: "NOISE_SUPPRESSION",
    endpoint: "/detection-control/operations/noise-suppression",
  },
  {
    id: "exceptions",
    label: "Exceptions",
    type: "EXCEPTION",
    endpoint: "/detection-control/operations/exceptions",
  },
  {
    id: "rules",
    label: "Rules",
    type: "DETECTION_RULE",
    endpoint: "/detection-control/operations/rules",
  },
];

const STATUS_FILTERS = ["all", "active", "inactive", "failed_validation", "review_due", "expired"];
const SCOPE_FILTERS = ["all", "narrow", "moderate", "broad", "dangerously_broad", "unknown"];
const REVIEW_FILTERS = ["all", "not_reviewed", "review_due", "reviewed", "needs_follow_up", "expired"];

function endpointForCategory(category: OperationCategory) {
  return CATEGORY_OPTIONS.find((item) => item.id === category)?.endpoint || CATEGORY_OPTIONS[0].endpoint;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function reviewFormFor(item: OperationItem): ReviewForm {
  return {
    date: item.expires_at ? item.expires_at.slice(0, 10) : "",
    notes: item.review_notes || "",
    status: item.review_status === "needs_follow_up" ? "needs_follow_up" : "reviewed",
  };
}

function filterOptions(values: string[]) {
  return values.map((value) => ({ value, label: value === "all" ? "Any" : plainLabel(value) }));
}

async function fetchOverview(): Promise<OperationsOverview> {
  const response = await authFetch("/detection-control/operations/overview", {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Operations overview API returned ${response.status}`);
  }

  return (await response.json()) as OperationsOverview;
}

async function fetchItems(
  category: OperationCategory,
  queryString: string
): Promise<OperationsListResponse> {
  const response = await authFetch(`${endpointForCategory(category)}?${queryString}`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Operations list API returned ${response.status}`);
  }

  return (await response.json()) as OperationsListResponse;
}

async function fetchMatches(itemId: string): Promise<MatchedEventsResponse> {
  const response = await authFetch(
    `/detection-control/operations/items/${encodeURIComponent(itemId)}/matched-events?limit=25&scan_limit=1000`,
    { cache: "no-store" }
  );

  if (!response.ok) {
    throw new Error(`Matched events API returned ${response.status}`);
  }

  return (await response.json()) as MatchedEventsResponse;
}

/** Periodic review of what hides or changes alerts: suppressions, exceptions and rules. */
export default function OperationsPanel({
  active,
  currentUser,
  refreshToken,
  onAttentionChange,
}: {
  /** False while another tab is open: the panel keeps its state but shows no dialog. */
  active: boolean;
  currentUser: AuthUser | null;
  /** Changes when the page asks every panel to load again. */
  refreshToken: number;
  onAttentionChange: (attention: PanelAttention) => void;
}) {
  const [overview, setOverview] = useState<OperationsOverview | null>(null);
  const [data, setData] = useState<OperationsListResponse | null>(null);
  const [category, setCategory] = useState<OperationCategory>("noise");
  const [statusFilter, setStatusFilter] = useState("all");
  const [scopeFilter, setScopeFilter] = useState("all");
  const [reviewFilter, setReviewFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [selectedItem, setSelectedItem] = useState<OperationItem | null>(null);
  const [matches, setMatches] = useState<MatchedEventsResponse | null>(null);
  const [previewItemId, setPreviewItemId] = useState<string | null>(null);
  const [preview, setPreview] = useState<MatchPreviewResponse | null>(null);
  const [reviewForm, setReviewForm] = useState<ReviewForm | null>(null);
  const [reviewBaseline, setReviewBaseline] = useState<ReviewForm | null>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [actionRunning, setActionRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const canReview =
    overview?.rbac.can_review ||
    currentUser?.role === "ADMIN" ||
    currentUser?.role === "ANALYST";
  const canPreview =
    overview?.rbac.can_preview ||
    currentUser?.role === "ADMIN" ||
    currentUser?.role === "ANALYST";

  const queryString = useMemo(() => {
    const params = new URLSearchParams();
    params.set("limit", "200");
    if (statusFilter !== "all") params.set("status", statusFilter);
    if (scopeFilter !== "all") params.set("scope_classification", scopeFilter);
    if (reviewFilter !== "all") params.set("review_status", reviewFilter);
    if (search.trim()) params.set("search", search.trim());
    return params.toString();
  }, [reviewFilter, scopeFilter, search, statusFilter]);

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const [overviewResult, itemsResult] = await Promise.all([
        fetchOverview(),
        fetchItems(category, queryString),
      ]);
      setOverview(overviewResult);
      setData(itemsResult);
      setLoadFailed(false);
      setSelectedItem((current) =>
        current ? itemsResult.items.find((item) => item.id === current.id) ?? current : current
      );
    } catch (err) {
      setLoadFailed(true);
      setError(err instanceof Error ? err.message : "Unable to load operations data");
    } finally {
      setLoading(false);
    }
  }, [category, queryString]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadData();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadData, refreshToken]);

  useEffect(() => {
    let cancelled = false;

    if (!selectedItem) {
      return;
    }

    fetchMatches(selectedItem.id)
      .then((result) => {
        if (!cancelled) setMatches(result);
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Unable to load matched events");
        }
      });

    return () => {
      cancelled = true;
    };
  }, [selectedItem]);

  const clearFilters = useCallback(() => {
    setStatusFilter("all");
    setScopeFilter("all");
    setReviewFilter("all");
    setSearch("");
  }, []);

  useEffect(() => {
    const due = overview?.summary.review_due ?? 0;
    const expired = overview?.summary.expired ?? 0;
    const firstDueType = overview?.top_review_items[0]?.type;

    onAttentionChange({
      status: loadFailed ? "error" : overview ? "ready" : "loading",
      items:
        due > 0
          ? [
              {
                id: "review-due",
                label: `${countLabel(due, "control")} due for review${expired > 0 ? ` (${expired} expired)` : ""}`,
                tone: "warning",
                onOpen: () => {
                  clearFilters();
                  setStatusFilter("review_due");
                  setCategory(
                    (current) =>
                      CATEGORY_OPTIONS.find((item) => item.type === firstDueType)?.id ?? current
                  );
                },
              },
            ]
          : [],
    });
  }, [clearFilters, loadFailed, onAttentionChange, overview]);

  function openItem(item: OperationItem) {
    const form = reviewFormFor(item);

    setError(null);
    setMessage(null);
    setSelectedItem(item);
    setMatches(null);
    setPreview(null);
    setReviewForm(form);
    setReviewBaseline(form);
    setConfirmDiscard(false);
  }

  function closeItem() {
    setError(null);
    setMessage(null);
    setSelectedItem(null);
    setMatches(null);
    setPreview(null);
    setReviewForm(null);
    setReviewBaseline(null);
    setConfirmDiscard(false);
  }

  async function runPreview(item: OperationItem) {
    if (!canPreview) return;

    const content = isRecord(item.metadata?.content_json) ? item.metadata.content_json : item.metadata;

    try {
      setActionRunning(true);
      setError(null);
      setMessage(null);
      setPreview(null);
      const response = await authFetch("/detection-control/operations/match-preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: item.name,
          type: item.type,
          scope: item.scope,
          matcher_kind: item.matcher_kind,
          matcher_value: item.matcher_value,
          content_json: content,
          limit: 25,
          scan_limit: 1000,
        }),
      });

      if (!response.ok) {
        throw new Error(await readApiError(response));
      }

      setPreview((await response.json()) as MatchPreviewResponse);
      setPreviewItemId(item.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to run match preview");
    } finally {
      setActionRunning(false);
    }
  }

  async function markReviewed() {
    if (!selectedItem || !reviewForm || !canReview) return;

    try {
      setActionRunning(true);
      setError(null);
      setMessage(null);
      const response = await authFetch(
        `/detection-control/operations/items/${encodeURIComponent(selectedItem.id)}/mark-reviewed`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            review_status: reviewForm.status,
            review_notes: reviewForm.notes,
          }),
        }
      );

      if (!response.ok) {
        throw new Error(await readApiError(response));
      }

      const result = (await response.json()) as { item: OperationItem };
      setSelectedItem(result.item);
      // The date was not part of this request: it is still unsaved if it was changed.
      setReviewBaseline((current) =>
        current ? { ...reviewForm, date: current.date } : reviewForm
      );
      setMessage("Review saved.");
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to mark item reviewed");
    } finally {
      setActionRunning(false);
    }
  }

  async function extendReview() {
    if (!selectedItem || !reviewForm || !canReview || !reviewForm.date) return;

    try {
      setActionRunning(true);
      setError(null);
      setMessage(null);
      const response = await authFetch(
        `/detection-control/operations/items/${encodeURIComponent(selectedItem.id)}/extend-review`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            expires_at: reviewForm.date,
            reason: reviewForm.notes,
          }),
        }
      );

      if (!response.ok) {
        throw new Error(await readApiError(response));
      }

      const result = (await response.json()) as { item: OperationItem };
      setSelectedItem(result.item);
      setReviewBaseline((current) =>
        current ? { ...reviewForm, status: current.status } : reviewForm
      );
      setMessage("Expiry date extended.");
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to extend review");
    } finally {
      setActionRunning(false);
    }
  }

  const items = data?.items ?? [];
  const dirty = JSON.stringify(reviewForm) !== JSON.stringify(reviewBaseline);

  return (
    <div className="space-y-4">
      {error && !selectedItem && (
        <EnterpriseErrorState title="The controls could not be loaded" message={error} onRetry={loadData} />
      )}

      {overview && overview.summary.total === 0 ? (
        <div className={SOC_CONTROL_CLASSES.section}>
          <EnterpriseEmptyState
            title="Nothing to review"
            description="Suppressions, exceptions and rules that are managed in the SOC are listed here, so that nobody forgets why an alert is hidden."
          />
        </div>
      ) : (
        <>
          <EnterpriseQuickFilters
            label="Type of control"
            items={CATEGORY_OPTIONS.map((option) => ({
              id: option.id,
              label: option.label,
              count: overview ? overview.summary.types[option.type] ?? 0 : null,
            }))}
            value={category}
            onChange={setCategory}
          />

          <EnterpriseFilterBar label="Filter controls">
            <EnterpriseSearchInput
              label="Search controls"
              hideLabel
              value={search}
              onChange={setSearch}
              onClear={() => setSearch("")}
              placeholder="Search name, owner, scope, reason..."
              containerClassName="min-w-[16rem] flex-1"
            />
            <EnterpriseSelect
              variant="inline"
              label="Status"
              value={statusFilter}
              onChange={setStatusFilter}
              options={filterOptions(STATUS_FILTERS)}
            />
            <EnterpriseSelect
              variant="inline"
              label="Scope"
              value={scopeFilter}
              onChange={setScopeFilter}
              options={filterOptions(SCOPE_FILTERS)}
            />
            <EnterpriseSelect
              variant="inline"
              label="Review"
              value={reviewFilter}
              onChange={setReviewFilter}
              options={filterOptions(REVIEW_FILTERS)}
            />
          </EnterpriseFilterBar>

          {!data ? (
            loading && <EnterpriseSkeleton label="Loading controls" rows={4} />
          ) : items.length === 0 ? (
            <div className={SOC_CONTROL_CLASSES.section}>
              <EnterpriseEmptyState
                title={
                  queryString === "limit=200"
                    ? "No controls of this type"
                    : "No controls match these filters"
                }
                action={
                  queryString === "limit=200" ? undefined : (
                    <EnterpriseButton size="xs" onClick={clearFilters}>
                      Clear filters
                    </EnterpriseButton>
                  )
                }
              />
            </div>
          ) : (
            <div className={cx(SOC_CONTROL_CLASSES.section, "overflow-hidden")} aria-busy={loading}>
              <OperationsTable items={items} canReview={Boolean(canReview)} onOpen={openItem} />
              <p className="border-t border-slate-800 px-3 py-2.5 text-xs text-slate-500">
                {summaryLine(data.summary)}
              </p>
            </div>
          )}
        </>
      )}

      {active && selectedItem && reviewForm && (
        <ReviewDialog
          canPreview={Boolean(canPreview)}
          canReview={Boolean(canReview)}
          error={error}
          form={reviewForm}
          item={selectedItem}
          matches={matches?.item.id === selectedItem.id ? matches : null}
          message={message}
          preview={previewItemId === selectedItem.id ? preview : null}
          running={actionRunning}
          onChange={setReviewForm}
          onClose={() => { if (dirty) setConfirmDiscard(true); else closeItem(); }}
          onExtendReview={extendReview}
          onMarkReviewed={markReviewed}
          onPreview={() => void runPreview(selectedItem)}
        />
      )}

      <DiscardChangesDialog
        open={active && Boolean(selectedItem) && confirmDiscard}
        onKeep={() => setConfirmDiscard(false)}
        onDiscard={closeItem}
      />
    </div>
  );
}

function summaryLine(summary: OperationsSummary) {
  const broad = (summary.scope.broad ?? 0) + (summary.scope.dangerously_broad ?? 0);

  return [
    `${summary.active} active, ${summary.inactive} inactive`,
    `${summary.review_due} due for review`,
    broad > 0 ? `${broad} with a broad scope` : null,
    `${countLabel(summary.stored_hit_count, "recorded match", "recorded matches")}`,
    summary.last_match_at ? `last ${relativeTime(summary.last_match_at)}` : null,
  ]
    .filter(Boolean)
    .join(" · ");
}

function OperationsTable({
  canReview,
  items,
  onOpen,
}: {
  canReview: boolean;
  items: OperationItem[];
  onOpen: (item: OperationItem) => void;
}) {
  return (
    <div className="relative overflow-x-auto">
      <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[960px]")}>
        <colgroup>
          <col className="w-[30%]" />
          <col className="w-[14%]" />
          <col className="w-[18%]" />
          <col className="w-[17%]" />
          <col className="w-[12%]" />
          <col className="w-[9%]" />
        </colgroup>
        <thead className={SOC_TABLE_CLASSES.head}>
          <tr>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Control</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>State</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Scope</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Review</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Matches</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody className={SOC_TABLE_CLASSES.body}>
          {items.map((item) => (
            <tr key={item.id} className={SOC_TABLE_CLASSES.row}>
              <td className={SOC_TABLE_CLASSES.cell}>
                <button
                  type="button"
                  onClick={() => onOpen(item)}
                  className={cx(
                    "line-clamp-2 max-w-full break-words rounded-sm text-left font-medium text-slate-100 hover:text-cyan-300",
                    SOC_CONTROL_CLASSES.focus
                  )}
                >
                  {item.name}
                </button>
                <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate")} title={item.rule_key}>
                  {plainLabel(item.source_system || item.source)} · {item.owner || "no owner"}
                </span>
              </td>
              <td className={SOC_TABLE_CLASSES.cell}>
                <StatusText tone={operationStateTone(item.state)}>{plainLabel(item.state)}</StatusText>
                {!item.enabled && item.state !== "DISABLED" && (
                  <span className={cx(SOC_TABLE_CLASSES.secondary, "pl-4")}>Disabled</span>
                )}
              </td>
              <td className={SOC_TABLE_CLASSES.cell}>
                <StatusText tone={scopeTone(item.scope_classification)}>
                  {plainLabel(item.scope_classification)}
                </StatusText>
                <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate pl-4")} title={item.scope}>
                  {item.scope || "-"}
                </span>
              </td>
              <td className={SOC_TABLE_CLASSES.cell}>
                <StatusText tone={reviewTone(item.review_status)}>{plainLabel(item.review_status)}</StatusText>
                <span className={cx(SOC_TABLE_CLASSES.secondary, "pl-4")}>
                  {item.expires_at
                    ? `${item.expired ? "Since" : "Expires"} ${formatDay(item.expires_at)}`
                    : "No expiry date"}
                </span>
              </td>
              <td className={SOC_TABLE_CLASSES.cell}>
                {item.hit_count ?? <span className="text-slate-500">Not counted</span>}
                {item.last_match_at && (
                  <span className={SOC_TABLE_CLASSES.secondary} title={formatDateTime(item.last_match_at)}>
                    {relativeTime(item.last_match_at)}
                  </span>
                )}
              </td>
              <td className={cx(SOC_TABLE_CLASSES.cell, "text-right")}>
                <EnterpriseButton
                  size="xs"
                  onClick={() => onOpen(item)}
                  ariaLabel={`${canReview ? "Review" : "Details of"} ${item.name}`}
                >
                  {canReview ? "Review" : "Details"}
                </EnterpriseButton>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
