"use client";

import { authFetch, fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";
import { formatDateTime, humanizeLabel, relativeTime } from "@/lib/format";
import {
  SOC_CONTROL_CLASSES,
  SOC_TABLE_CLASSES,
  SOC_TONE_CLASSES,
  cx,
  statusTone,
  type SocTone,
} from "@/lib/semantic-styles";
import { useHashTab } from "@/lib/use-hash-tab";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { Info, Loader2, Lock, RefreshCw, Search } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseDisclosure,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterpriseMetricCard,
  EnterpriseMetricStrip,
  EnterprisePageHeader,
  EnterprisePanel,
  EnterpriseSearchInput,
  EnterpriseSection,
  EnterpriseSelect,
  EnterpriseSkeleton,
  EnterpriseTabPanel,
  EnterpriseTabs,
  EnterpriseTextButton,
} from "@/components/enterprise";

type SourceTypeCounts = Record<string, number>;

type IndexDocument = {
  source: string;
  source_type?: string;
  chunks: number;
  first_chunk_index: number | null;
  last_chunk_index: number | null;
  content_hashes_count: number;
};

type IndexStatusResponse = {
  enabled: boolean;
  status: string;
  provider: string;
  collection: string;
  points_count?: number | null;
  documents_count: number;
  points_scanned: number;
  max_points?: number;
  documents: IndexDocument[];
  source_type_counts?: SourceTypeCounts;
  indexing_mode: string;
  indexing_command: string;
  message: string;
  decision_boundary: string;
};

type CapabilitiesResponse = {
  enabled: boolean;
  mode: string;
  provider: string;
  collection: string;
  embedding_model: string;
  default_limit: number;
  allowed_uses: string[];
  forbidden_uses: string[];
  decision_boundary: string;
};

type SearchResult = {
  id: string;
  source_type?: string;
  source: string | null;
  text: string | null;
  chunk_index?: number | null;
  score?: number | null;
  collection: string;
};

type SearchResponse = {
  enabled: boolean;
  query: string;
  collection: string;
  source_type?: string | null;
  limit?: number;
  result_count: number;
  results: SearchResult[];
  decision_boundary: string;
};

type SemanticOperationResult = {
  operation: string;
  mode: string;
  applied?: boolean;
  records_prepared?: number;
  indexed_points?: number;
  detection_control_records?: number;
  case_closure_records?: number;
  case_closure_skipped_non_final?: number;
  pruned_points?: number;
  redaction_applied_count?: number;
  scanned_points?: number;
  candidates?: number;
  deleted?: number;
  retention_days?: number;
  max_records?: number;
  skipped?: Record<string, number>;
  candidate_reasons?: Record<string, number>;
  collection?: string | null;
  decision_boundary?: string;
  requested_by?: string | null;
};

type AutoIndexSourceState = {
  last_attempt_at?: string | null;
  last_success_at?: string | null;
  last_error_at?: string | null;
  last_source?: string | null;
  last_reason?: string | null;
  last_status?: string | null;
  last_result?: Record<string, unknown> | null;
  last_error?: string | null;
  success_count?: number;
  failure_count?: number;
  skipped_count?: number;
};

type AutoIndexRecentEvent = {
  at: string;
  source_type: string;
  source: string;
  status: string;
  reason: string;
  result?: Record<string, unknown>;
  error?: string | null;
};

type AutoIndexStatusResponse = {
  status: string;
  mode: string;
  config: {
    configured_enabled: boolean;
    semantic_memory_enabled: boolean;
    enabled: boolean;
    async_enabled: boolean;
    include_open_incidents: boolean;
    collection: string;
    state_path: string;
  };
  state: {
    last_attempt_at?: string | null;
    last_success_at?: string | null;
    last_error_at?: string | null;
    last_error?: string | null;
    pending_operations?: number;
    success_count?: number;
    failure_count?: number;
    skipped_count?: number;
    source_types?: Record<string, AutoIndexSourceState>;
    recent_events?: AutoIndexRecentEvent[];
  };
  message: string;
  decision_boundary: string;
};

type SemanticOperation = "historical-backfill" | "detection-case-backfill" | "retention-cleanup";

type OperationDefinition = {
  id: SemanticOperation;
  title: string;
  description: string;
  settings: string;
  applyLabel: string;
  confirmQuestion: string;
  destructive: boolean;
};

const TAB_IDS = ["search", "index", "maintenance"] as const;
const TAB_ID_PREFIX = "semantic-memory";
const TABS = [
  { id: "search", label: "Search" },
  { id: "index", label: "Index" },
  { id: "maintenance", label: "Maintenance" },
];

const SOURCE_TYPE_LABELS: Record<string, string> = {
  knowledge_base: "Knowledge base",
  historical_incident: "Past incidents",
  detection_control: "Detection control rules",
  case_closure: "Case closures",
};

const SEARCH_SOURCE_OPTIONS = [
  { label: "All", value: "" },
  ...Object.entries(SOURCE_TYPE_LABELS).map(([value, label]) => ({ label, value })),
];

/** The sources that the server refreshes by itself when a record changes. */
const AUTO_INDEX_SOURCE_TYPES = ["historical_incident", "detection_control", "case_closure"];

const AUTO_INDEX_STATUS_LABELS: Record<string, string> = {
  SUCCESS: "Updated",
  SKIPPED: "Skipped",
  RUNNING: "Running",
  ERROR: "Failed",
};

/** The numbers in these texts are the ones sent by runSemanticOperation. */
const OPERATIONS: readonly OperationDefinition[] = [
  {
    id: "historical-backfill",
    title: "Index past incidents",
    description: "Adds closed, resolved and false-positive incidents to the memory.",
    settings: "Up to 10,000 incidents. Open incidents are left out.",
    applyLabel: "Index now",
    confirmQuestion: "Apply historical incident memory backfill now?",
    destructive: false,
  },
  {
    id: "detection-case-backfill",
    title: "Index detection rules and case closures",
    description:
      "Adds detection control rules and the outcome of closed cases, and removes entries that are out of date.",
    settings: "Up to 1,000 records of each type.",
    applyLabel: "Index now",
    confirmQuestion: "Apply Detection Control and Case Closure semantic memory backfill now?",
    destructive: false,
  },
  {
    id: "retention-cleanup",
    title: "Delete old incident entries",
    description:
      "Deletes past-incident entries that are older than 180 days, duplicated, or whose incident no longer exists.",
    settings:
      "Checks up to 5,000 entries. Open incidents are skipped. Knowledge base documents are never deleted.",
    applyLabel: "Delete entries",
    confirmQuestion: "Apply historical incident memory retention cleanup now?",
    destructive: true,
  },
];

const RUNBOOK: ReadonlyArray<{ label: string; command: string }> = [
  {
    label: "Index the knowledge base documents",
    command: "PYTHONPATH=. .venv/bin/python rag_index.py",
  },
  {
    label: "Preview: past incidents",
    command: "PYTHONPATH=. .venv/bin/python scripts/index_historical_incidents_to_qdrant.py --dry-run",
  },
  {
    label: "Index past incidents",
    command: "PYTHONPATH=. .venv/bin/python scripts/index_historical_incidents_to_qdrant.py --apply",
  },
  {
    label: "Preview: detection rules and case closures",
    command: "PYTHONPATH=. .venv/bin/python scripts/index_detection_case_memory_to_qdrant.py --dry-run",
  },
  {
    label: "Index detection rules and case closures",
    command: "PYTHONPATH=. .venv/bin/python scripts/index_detection_case_memory_to_qdrant.py --apply",
  },
  {
    label: "Preview: old incident entries to delete",
    command: "PYTHONPATH=. .venv/bin/python scripts/qdrant_memory_retention.py --dry-run",
  },
];

function formatNumber(value: number | null | undefined) {
  if (value === null || value === undefined) return "-";
  return new Intl.NumberFormat("en-US").format(value);
}

function plural(count: number, noun: string) {
  return `${formatNumber(count)} ${noun}${count === 1 ? "" : "s"}`;
}

function sourceTypeLabel(sourceType: string | null | undefined) {
  return SOURCE_TYPE_LABELS[sourceType ?? ""] ?? humanizeLabel(sourceType, "Unknown source");
}

/** "incident:12" becomes a link to incident 12; documents show their path. */
function describeSource(source: string | null | undefined): { label: string; href?: string } {
  const [kind, id] = (source ?? "").split(":", 2);

  if (id && kind === "incident") return { label: `Incident #${id}`, href: `/incidents/${id}` };
  if (id && kind === "case_closure") return { label: `Case #${id} closure`, href: `/cases/${id}` };
  if (id && kind === "detection_control") return { label: `Detection rule ${id}` };

  return { label: (source ?? "").replace(/^knowledge_base[\\/]/, "") || "Unknown source" };
}

function autoIndexStatusLabel(status: string) {
  return AUTO_INDEX_STATUS_LABELS[status.toUpperCase()] ?? humanizeLabel(status);
}

function isAppliedResult(result: SemanticOperationResult) {
  return Boolean(result.applied) || result.mode?.toUpperCase() === "APPLY";
}

export default function SemanticMemoryPage() {
  const [tab, selectTab] = useHashTab(TAB_IDS);
  const [user, setUser] = useState<AuthUser | null>(() => getStoredUser());
  const [indexStatus, setIndexStatus] = useState<IndexStatusResponse | null>(null);
  const [capabilities, setCapabilities] = useState<CapabilitiesResponse | null>(null);
  const [autoIndexStatus, setAutoIndexStatus] = useState<AutoIndexStatusResponse | null>(null);
  const [search, setSearch] = useState("");
  const [searchSourceType, setSearchSourceType] = useState("");
  const [searchResult, setSearchResult] = useState<SearchResponse | null>(null);
  const [backfillResult, setBackfillResult] = useState<SemanticOperationResult | null>(null);
  const [detectionCaseResult, setDetectionCaseResult] = useState<SemanticOperationResult | null>(null);
  const [retentionResult, setRetentionResult] = useState<SemanticOperationResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(true);
  const [searching, setSearching] = useState(false);
  const [operationRunning, setOperationRunning] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [operationError, setOperationError] = useState<{
    operation: SemanticOperation;
    message: string;
  } | null>(null);
  const [confirmingOperation, setConfirmingOperation] = useState<SemanticOperation | null>(null);

  const canView = user?.role === "ADMIN" || user?.role === "ANALYST";
  const canOperate = user?.role === "ADMIN";

  const fetchData = useCallback(async () => {
    const current = await fetchCurrentUser();

    if (current.role !== "ADMIN" && current.role !== "ANALYST") {
      return {
        current,
        nextIndexStatus: null,
        nextCapabilities: null,
        nextAutoIndexStatus: null,
      };
    }

    const [indexResponse, capabilitiesResponse, autoIndexResponse] = await Promise.all([
      authFetch("/semantic-memory/index-status"),
      authFetch("/semantic-memory/capabilities"),
      authFetch("/semantic-memory/auto-index-status"),
    ]);

    if (!indexResponse.ok) {
      throw new Error(`Index status API error ${indexResponse.status}`);
    }

    if (!capabilitiesResponse.ok) {
      throw new Error(`Capabilities API error ${capabilitiesResponse.status}`);
    }

    if (!autoIndexResponse.ok) {
      throw new Error(`Auto-index status API error ${autoIndexResponse.status}`);
    }

    const [nextIndexStatus, nextCapabilities, nextAutoIndexStatus] = await Promise.all([
      indexResponse.json() as Promise<IndexStatusResponse>,
      capabilitiesResponse.json() as Promise<CapabilitiesResponse>,
      autoIndexResponse.json() as Promise<AutoIndexStatusResponse>,
    ]);

    return {
      current,
      nextIndexStatus,
      nextCapabilities,
      nextAutoIndexStatus,
    };
  }, []);

  const load = useCallback(async () => {
    setRefreshing(true);
    setError(null);

    try {
      const result = await fetchData();
      setUser(result.current);
      setIndexStatus(result.nextIndexStatus);
      setCapabilities(result.nextCapabilities);
      setAutoIndexStatus(result.nextAutoIndexStatus);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : "Unable to load semantic memory.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [fetchData]);

  useEffect(() => {
    let active = true;

    fetchData()
      .then((result) => {
        if (!active) return;

        setUser(result.current);
        setIndexStatus(result.nextIndexStatus);
        setCapabilities(result.nextCapabilities);
        setAutoIndexStatus(result.nextAutoIndexStatus);
      })
      .catch((exc) => {
        if (active) {
          setError(exc instanceof Error ? exc.message : "Unable to load semantic memory.");
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
          setRefreshing(false);
        }
      });

    return () => {
      active = false;
    };
  }, [fetchData]);

  async function runSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const query = search.trim();
    if (!query) return;

    setSearching(true);
    setSearchError(null);

    try {
      const response = await authFetch(
        `/semantic-memory/search?query=${encodeURIComponent(query)}&limit=5${
          searchSourceType ? `&source_type=${encodeURIComponent(searchSourceType)}` : ""
        }`
      );

      if (!response.ok) {
        throw new Error(`Search API error ${response.status}`);
      }

      setSearchResult(await response.json());
    } catch (exc) {
      setSearchError(exc instanceof Error ? exc.message : "Semantic search failed.");
    } finally {
      setSearching(false);
    }
  }

  // With apply = true this is called only by the confirmation dialog.
  async function runSemanticOperation(operation: SemanticOperation, apply: boolean) {
    if (!canOperate) return;

    const operationKey = `${operation}:${apply ? "apply" : "dry-run"}`;
    setOperationRunning(operationKey);
    setOperationError(null);

    const body =
      operation === "historical-backfill"
        ? {
            apply,
            confirm: apply,
            limit: 10000,
            since_days: null,
            include_open: false,
          }
        : operation === "detection-case-backfill"
          ? {
              apply,
              confirm: apply,
              limit: 1000,
              include_detection_control: true,
              include_case_closure: true,
            }
        : {
            apply,
            confirm: apply,
            retention_days: 180,
            max_records: 5000,
            include_open: false,
          };

    try {
      const response = await authFetch(`/semantic-memory/${operation}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
      });

      const payload = await response.json().catch(() => ({}));

      if (!response.ok) {
        const detail = payload?.detail;
        throw new Error(typeof detail === "string" ? detail : detail?.message || `Operation API error ${response.status}`);
      }

      if (operation === "historical-backfill") {
        setBackfillResult(payload);
      } else if (operation === "detection-case-backfill") {
        setDetectionCaseResult(payload);
      } else {
        setRetentionResult(payload);
      }

      if (apply) {
        setConfirmingOperation(null);
        await load();
      }
    } catch (exc) {
      setOperationError({
        operation,
        message: exc instanceof Error ? exc.message : "Semantic memory operation failed.",
      });
    } finally {
      setOperationRunning(null);
    }
  }

  const operationResults: Record<SemanticOperation, SemanticOperationResult | null> = {
    "historical-backfill": backfillResult,
    "detection-case-backfill": detectionCaseResult,
    "retention-cleanup": retentionResult,
  };
  const confirming =
    OPERATIONS.find((operation) => operation.id === confirmingOperation) ?? null;
  const confirmingResult = confirming ? operationResults[confirming.id] : null;

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Semantic memory"
        description="What the AI can look up: playbooks, past incidents, detection rules and closed cases, searched by meaning."
        secondaryActions={
          <EnterpriseIconButton
            icon={
              <RefreshCw
                aria-hidden="true"
                className={cx("h-4 w-4", refreshing && "animate-spin")}
              />
            }
            label="Refresh semantic memory"
            onClick={() => void load()}
            disabled={refreshing}
          />
        }
      />

      {error && (
        <EnterpriseErrorState
          title="Unable to load semantic memory"
          message={`API error: ${error}${indexStatus ? ". Last loaded data remains visible." : ""}`}
          onRetry={load}
          className="mb-4"
        />
      )}

      {loading ? (
        <EnterprisePanel>
          <EnterpriseSkeleton label="Loading semantic memory" rows={5} />
        </EnterprisePanel>
      ) : user && !canView ? (
        <EnterpriseSection>
          <EnterpriseEmptyState
            icon={<Lock aria-hidden="true" className="h-5 w-5" />}
            title="Your role cannot open this page"
            description="Semantic memory is available only to ADMIN and ANALYST users."
          />
        </EnterpriseSection>
      ) : canView && indexStatus && capabilities && autoIndexStatus ? (
        <>
          <MemoryNotice status={indexStatus} />

          <EnterpriseTabs
            items={TABS}
            value={tab}
            onChange={(id) => selectTab(id as (typeof TAB_IDS)[number])}
            label="Semantic memory views"
            idPrefix={TAB_ID_PREFIX}
          />

          <EnterpriseTabPanel idPrefix={TAB_ID_PREFIX} id={tab} className="space-y-6 pt-5">
            {tab === "search" && (
              <>
                <EnterpriseSection>
                  <form onSubmit={runSearch}>
                    <EnterpriseFilterBar label="Search semantic memory">
                      <EnterpriseSearchInput
                        label="Search query"
                        hideLabel
                        value={search}
                        onChange={setSearch}
                        onClear={() => setSearch("")}
                        maxLength={500}
                        placeholder="Describe what you are looking for, for example: ssh brute force"
                        containerClassName="min-w-0 flex-1 basis-72"
                        className="[&::-webkit-search-cancel-button]:appearance-none"
                      />
                      <EnterpriseSelect
                        variant="inline"
                        label="Source"
                        value={searchSourceType}
                        onChange={setSearchSourceType}
                        options={SEARCH_SOURCE_OPTIONS}
                      />
                      <EnterpriseButton
                        type="submit"
                        tone="primary"
                        disabled={searching || !search.trim()}
                        icon={
                          searching ? (
                            <Loader2 aria-hidden="true" className="h-4 w-4 animate-spin" />
                          ) : undefined
                        }
                      >
                        {searching ? "Searching..." : "Search"}
                      </EnterpriseButton>
                    </EnterpriseFilterBar>
                  </form>

                  {searchError && (
                    <EnterpriseErrorState
                      title="The search failed"
                      message={searchError}
                      className="mt-4"
                    />
                  )}

                  <SearchResults response={searchResult} />
                </EnterpriseSection>

                <EnterpriseDisclosure
                  title="What the memory may be used for"
                  description="It gives context to analysts and to the AI. It never decides."
                >
                  <MemoryUses capabilities={capabilities} autoIndexStatus={autoIndexStatus} />
                </EnterpriseDisclosure>
              </>
            )}

            {tab === "index" && (
              <IndexTab
                indexStatus={indexStatus}
                capabilities={capabilities}
                autoIndexStatus={autoIndexStatus}
              />
            )}

            {tab === "maintenance" && (
              <>
                <EnterpriseSection
                  title="Maintenance jobs"
                  description={
                    canOperate
                      ? "Use these jobs to fill gaps in the memory or to clean it up. A preview changes nothing."
                      : "Jobs that fill gaps in the memory or clean it up. ADMIN role is required to run them."
                  }
                >
                  <ul className="divide-y divide-slate-800">
                    {OPERATIONS.map((operation) => (
                      <OperationRow
                        key={operation.id}
                        operation={operation}
                        canOperate={canOperate}
                        running={operationRunning}
                        result={operationResults[operation.id]}
                        error={
                          operationError?.operation === operation.id && !confirming
                            ? operationError.message
                            : null
                        }
                        onPreview={() => void runSemanticOperation(operation.id, false)}
                        onApply={() => {
                          setOperationError(null);
                          setConfirmingOperation(operation.id);
                        }}
                      />
                    ))}
                  </ul>
                </EnterpriseSection>

                <EnterpriseDisclosure
                  title="Run from the command line"
                  description="Commands for the server. Knowledge base documents can only be indexed this way."
                >
                  <dl className="space-y-4">
                    {RUNBOOK.map((item) => (
                      <div key={item.command}>
                        <dt className="text-sm text-slate-300">{item.label}</dt>
                        <dd
                          className={cx(
                            SOC_CONTROL_CLASSES.panel,
                            "mt-1.5 overflow-x-auto whitespace-nowrap px-3 py-2 font-mono text-[13px] text-slate-300"
                          )}
                        >
                          {item.command}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </EnterpriseDisclosure>
              </>
            )}
          </EnterpriseTabPanel>
        </>
      ) : null}

      {confirming && (
        <EnterpriseConfirmationDialog
          open
          title={confirming.title}
          description={confirming.confirmQuestion}
          confirmLabel={confirming.applyLabel}
          confirmTone={confirming.destructive ? "danger" : "primary"}
          busy={Boolean(operationRunning)}
          onConfirm={() => runSemanticOperation(confirming.id, true)}
          onCancel={() => setConfirmingOperation(null)}
        >
          <div className="space-y-3">
            <p className="leading-6">
              {confirming.description} {confirming.settings}
            </p>
            {confirmingResult && !isAppliedResult(confirmingResult) && (
              <OperationResult result={confirmingResult} />
            )}
            {operationError?.operation === confirming.id && (
              <EnterpriseErrorState title="The job failed" message={operationError.message} />
            )}
          </div>
        </EnterpriseConfirmationDialog>
      )}
    </AppShell>
  );
}

/** Shown above the tabs when a search cannot return anything useful. */
function MemoryNotice({ status }: { status: IndexStatusResponse }) {
  const value = status.status.toUpperCase();
  if (value === "OK") return null;

  if (value === "ERROR") {
    return (
      <EnterpriseErrorState
        title="The memory could not be read"
        message={status.message}
        className="mb-4"
      />
    );
  }

  const disabled = value === "DISABLED";
  const tone = SOC_TONE_CLASSES[disabled ? "neutral" : "warning"];

  return (
    <div
      role="status"
      className={cx(
        "mb-4 flex items-start gap-3 rounded-lg border p-3 text-sm leading-6",
        tone.panel
      )}
    >
      <Info aria-hidden="true" className={cx("mt-1 h-4 w-4 shrink-0", tone.text)} />
      <p className="min-w-0 flex-1 text-slate-200">
        {disabled
          ? "Semantic memory is turned off in the server configuration, so searches return nothing."
          : "The memory is empty or its collection is missing, so searches return nothing. An admin can fill it from Maintenance."}
      </p>
    </div>
  );
}

function SourceName({
  source,
  className,
}: {
  source: string | null | undefined;
  className?: string;
}) {
  const { label, href } = describeSource(source);

  if (!href) {
    return (
      <span className={cx("break-words", className)} title={source ?? undefined}>
        {label}
      </span>
    );
  }

  return (
    <Link
      href={href}
      className={cx("rounded-sm hover:text-cyan-300", SOC_CONTROL_CLASSES.focus, className)}
    >
      {label}
    </Link>
  );
}

function SearchResults({ response }: { response: SearchResponse | null }) {
  if (!response) {
    return (
      <EnterpriseEmptyState
        icon={<Search aria-hidden="true" className="h-5 w-5" />}
        title="Search by meaning, not by exact words"
        description="The search returns the five closest passages. Use it to find similar incidents and playbooks, or to check what the AI can see about a topic."
      />
    );
  }

  if (response.results.length === 0) {
    return (
      <EnterpriseEmptyState
        icon={<Search aria-hidden="true" className="h-5 w-5" />}
        title={response.enabled ? `Nothing found for "${response.query}"` : "Nothing was searched"}
        description={
          response.enabled
            ? "Describe it with other words, or search in all sources."
            : "Semantic memory is turned off in the server configuration."
        }
      />
    );
  }

  return (
    <div className="mt-5">
      <p role="status" className="text-sm leading-6 text-slate-400">
        {plural(response.results.length, "result")} for{" "}
        <span className="font-medium text-slate-200">{response.query}</span>
        {response.source_type ? ` in ${sourceTypeLabel(response.source_type).toLowerCase()}` : ""},
        closest first. They are context for an analyst, not a decision.
      </p>
      <ul className="mt-3 divide-y divide-slate-800 border-t border-slate-800">
        {response.results.map((result) => (
          <SearchResultItem key={result.id} result={result} />
        ))}
      </ul>
    </div>
  );
}

function SearchResultItem({ result }: { result: SearchResult }) {
  const [expanded, setExpanded] = useState(false);
  const text = (result.text ?? "").replace(/\n{2,}/g, "\n").trim();
  // Indexed records start with a heading and their id, which the title already shows.
  const preview = AUTO_INDEX_SOURCE_TYPES.includes(result.source_type ?? "")
    ? text.split("\n").slice(2).join("\n") || text
    : text;
  const isLong = text.length > 420 || text.split("\n").length > 4;

  return (
    <li className="py-4 last:pb-0">
      <div className="flex items-baseline justify-between gap-4">
        <SourceName source={result.source} className="min-w-0 text-sm font-medium text-slate-100" />
        <span
          className="shrink-0 text-xs tabular-nums text-slate-400"
          title="Similarity to the query. The closer to 1, the closer in meaning."
        >
          Score {typeof result.score === "number" ? result.score.toFixed(3) : "-"}
        </span>
      </div>
      <div className="mt-0.5 text-xs leading-5 text-slate-500">
        {sourceTypeLabel(result.source_type)}
        {typeof result.chunk_index === "number" ? ` · chunk ${result.chunk_index}` : ""}
      </div>
      <p
        className={cx(
          "mt-2 max-w-5xl whitespace-pre-line break-words text-sm leading-6 text-slate-300",
          isLong && !expanded && "line-clamp-4"
        )}
      >
        {(isLong && !expanded ? preview : text) || "No preview text available."}
      </p>
      {isLong && (
        <div className="mt-1">
          <EnterpriseTextButton onClick={() => setExpanded((current) => !current)}>
            {expanded ? "Show less" : "Show full text"}
          </EnterpriseTextButton>
        </div>
      )}
    </li>
  );
}

function MemoryUses({
  capabilities,
  autoIndexStatus,
}: {
  capabilities: CapabilitiesResponse;
  autoIndexStatus: AutoIndexStatusResponse;
}) {
  const groups = [
    { title: "Allowed", items: capabilities.allowed_uses },
    { title: "Not allowed", items: capabilities.forbidden_uses },
  ];

  return (
    <div className="space-y-5">
      <div className="grid gap-5 md:grid-cols-2">
        {groups.map((group) => (
          <div key={group.title}>
            <h3 className="text-sm font-medium text-slate-100">{group.title}</h3>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-slate-300 marker:text-slate-500">
              {group.items.map((item) => (
                <li key={item}>{humanizeLabel(item)}</li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <div className="max-w-5xl space-y-2 text-sm leading-6 text-slate-400">
        <p>{capabilities.decision_boundary}</p>
        <p>{autoIndexStatus.decision_boundary}</p>
      </div>
    </div>
  );
}

function StatusDot({ tone, children }: { tone: SocTone; children: ReactNode }) {
  return (
    <span className="flex items-center gap-2">
      <span
        aria-hidden="true"
        className={cx("h-2 w-2 shrink-0 rounded-full", SOC_TONE_CLASSES[tone].dot)}
      />
      {children}
    </span>
  );
}

function TableRegion({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div
      role="region"
      aria-label={label}
      tabIndex={0}
      className={cx("-mx-3 overflow-x-auto", SOC_CONTROL_CLASSES.focus)}
    >
      {children}
    </div>
  );
}

function TableHead({ columns }: { columns: readonly string[] }) {
  return (
    <thead className={SOC_TABLE_CLASSES.head}>
      <tr>
        {columns.map((column) => (
          <th key={column} scope="col" className={SOC_TABLE_CLASSES.headCell}>
            {column}
          </th>
        ))}
      </tr>
    </thead>
  );
}

function IndexTab({
  indexStatus,
  capabilities,
  autoIndexStatus,
}: {
  indexStatus: IndexStatusResponse;
  capabilities: CapabilitiesResponse;
  autoIndexStatus: AutoIndexStatusResponse;
}) {
  const { state, config } = autoIndexStatus;
  const sourceStates = state.source_types ?? {};
  const recentEvents = (state.recent_events ?? []).slice(0, 5);

  const documentsByType = useMemo(() => {
    const grouped = new Map<string, IndexDocument[]>();
    for (const document of indexStatus.documents) {
      const key = document.source_type || "unknown";
      const group = grouped.get(key);
      if (group) group.push(document);
      else grouped.set(key, [document]);
    }
    return grouped;
  }, [indexStatus.documents]);
  const knowledgeDocuments = documentsByType.get("knowledge_base") ?? [];

  const sourceTypes = Array.from(
    new Set([
      ...Object.keys(SOURCE_TYPE_LABELS),
      ...Object.keys(indexStatus.source_type_counts ?? {}),
      ...Object.keys(sourceStates),
    ])
  );
  const lastUpdateFailed = Object.values(sourceStates).some(
    (source) => source.last_status === "ERROR"
  );
  const isPartialScan = (indexStatus.points_count ?? 0) > indexStatus.points_scanned;

  return (
    <>
      <EnterpriseMetricStrip>
        <EnterpriseMetricCard
          stacked
          title="Indexed passages"
          value={formatNumber(indexStatus.points_count ?? indexStatus.points_scanned)}
          subtitle={`From ${plural(indexStatus.documents_count, "source")}`}
        />
        <EnterpriseMetricCard
          stacked
          title="Last automatic update"
          value={config.enabled ? relativeTime(state.last_success_at) || "None yet" : "Turned off"}
          subtitle={
            state.last_success_at
              ? formatDateTime(state.last_success_at)
              : "Runs when a record changes"
          }
        />
        <EnterpriseMetricCard
          stacked
          title="Waiting updates"
          value={formatNumber(state.pending_operations ?? 0)}
          subtitle="Queued or running"
        />
        <EnterpriseMetricCard
          stacked
          title="Failed updates"
          value={formatNumber(state.failure_count ?? 0)}
          subtitle={
            state.last_error
              ? `Last ${relativeTime(state.last_error_at)}: ${state.last_error}`
              : "No errors recorded"
          }
          tone={lastUpdateFailed ? "warning" : "neutral"}
        />
      </EnterpriseMetricStrip>

      <EnterpriseSection
        title="What is indexed"
        description={
          isPartialScan
            ? `Counted on the first ${formatNumber(indexStatus.points_scanned)} of ${formatNumber(indexStatus.points_count)} passages.`
            : "Documents and records are split into passages. The search compares the passages with your question."
        }
      >
        <TableRegion label="Indexed sources">
          <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[860px]")}>
            <colgroup>
              <col />
              <col className="w-[15%]" />
              <col className="w-[22%]" />
              <col className="w-[18%]" />
              <col className="w-[23%]" />
            </colgroup>
            <TableHead
              columns={["Source", "Passages", "Automatic update", "Updates so far", "Last record"]}
            />
            <tbody className={SOC_TABLE_CLASSES.body}>
              {sourceTypes.map((sourceType) => (
                <IndexedSourceRow
                  key={sourceType}
                  sourceType={sourceType}
                  passages={indexStatus.source_type_counts?.[sourceType] ?? 0}
                  documents={documentsByType.get(sourceType)?.length ?? 0}
                  automatic={
                    AUTO_INDEX_SOURCE_TYPES.includes(sourceType) || sourceType in sourceStates
                  }
                  enabled={config.enabled}
                  state={sourceStates[sourceType]}
                />
              ))}
            </tbody>
          </table>
        </TableRegion>
      </EnterpriseSection>

      {recentEvents.length > 0 && (
        <EnterpriseSection
          title="Recent automatic updates"
          description="A failed update never blocks work on incidents, rules or cases."
        >
          <TableRegion label="Recent automatic updates">
            <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[720px]")}>
              <colgroup>
                <col />
                <col className="w-[30%]" />
                <col className="w-[24%]" />
                <col className="w-[18%]" />
              </colgroup>
              <TableHead columns={["Record", "Reason", "Result", "Time"]} />
              <tbody className={SOC_TABLE_CLASSES.body}>
                {recentEvents.map((event, index) => (
                  <AutoIndexEventRow key={`${event.at}-${event.source}-${index}`} event={event} />
                ))}
              </tbody>
            </table>
          </TableRegion>
        </EnterpriseSection>
      )}

      <div className="space-y-3">
        <EnterpriseDisclosure
          title="Knowledge base documents"
          description="The playbooks and procedures that the search can find."
        >
          {knowledgeDocuments.length > 0 ? (
            <TableRegion label="Knowledge base documents">
              <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[560px]")}>
                <colgroup>
                  <col />
                  <col className="w-[22%]" />
                  <col className="w-[22%]" />
                </colgroup>
                <TableHead columns={["Document", "Passages", "Unique passages"]} />
                <tbody className={SOC_TABLE_CLASSES.body}>
                  {knowledgeDocuments.map((document) => (
                    <tr key={document.source} className={SOC_TABLE_CLASSES.row}>
                      <td className={SOC_TABLE_CLASSES.cell}>
                        <SourceName source={document.source} className="text-slate-100" />
                      </td>
                      <td className={SOC_TABLE_CLASSES.cell}>
                        {formatNumber(document.chunks)}
                        {document.first_chunk_index !== null && (
                          <span className={SOC_TABLE_CLASSES.secondary}>
                            Chunks {document.first_chunk_index} to {document.last_chunk_index ?? "-"}
                          </span>
                        )}
                      </td>
                      <td className={SOC_TABLE_CLASSES.cell}>
                        {formatNumber(document.content_hashes_count)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableRegion>
          ) : (
            <p className="text-sm leading-6 text-slate-400">
              No knowledge base documents are indexed. The Maintenance tab has the command.
            </p>
          )}
        </EnterpriseDisclosure>

        <EnterpriseDisclosure
          title="Technical details"
          description="Vector database, embedding model and indexing settings."
        >
          <div className="grid gap-x-10 gap-y-2 lg:grid-cols-2">
            <EnterpriseFactList
              facts={[
                { label: "Database", value: humanizeLabel(capabilities.provider) },
                { label: "Collection", value: indexStatus.collection, mono: true },
                { label: "Status", value: indexStatus.status, mono: true },
                { label: "Embedding model", value: capabilities.embedding_model, mono: true },
                { label: "Passages read", value: formatNumber(indexStatus.points_scanned) },
              ]}
            />
            <EnterpriseFactList
              facts={[
                {
                  label: "Automatic",
                  value: config.enabled
                    ? `On, ${config.async_enabled ? "in the background" : "while the record is saved"}`
                    : config.configured_enabled
                      ? "Off, because semantic memory is turned off"
                      : "Off in the server configuration",
                },
                {
                  label: "Open incidents",
                  value: config.include_open_incidents
                    ? "Included in automatic updates"
                    : "Left out of automatic updates",
                },
                { label: "Indexing mode", value: indexStatus.indexing_mode, mono: true },
                { label: "Update mode", value: autoIndexStatus.mode, mono: true },
                { label: "State file", value: config.state_path, mono: true },
              ]}
            />
          </div>
        </EnterpriseDisclosure>
      </div>
    </>
  );
}

function IndexedSourceRow({
  sourceType,
  passages,
  documents,
  automatic,
  enabled,
  state,
}: {
  sourceType: string;
  passages: number;
  documents: number;
  automatic: boolean;
  enabled: boolean;
  state: AutoIndexSourceState | undefined;
}) {
  const status = state?.last_status ?? null;
  const hasRun =
    (state?.success_count ?? 0) + (state?.skipped_count ?? 0) + (state?.failure_count ?? 0) > 0;

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "font-medium text-slate-100")}>
        {sourceTypeLabel(sourceType)}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <span className="tabular-nums">{formatNumber(passages)}</span>
        {documents > 0 && (
          <span className={SOC_TABLE_CLASSES.secondary}>
            {plural(documents, sourceType === "knowledge_base" ? "document" : "record")}
          </span>
        )}
      </td>
      {automatic ? (
        <>
          <td className={SOC_TABLE_CLASSES.cell}>
            <StatusDot tone={enabled && status ? statusTone(status) : "neutral"}>
              {!enabled ? "Turned off" : status ? autoIndexStatusLabel(status) : "Not run yet"}
            </StatusDot>
            {state?.last_success_at && (
              <span
                className={SOC_TABLE_CLASSES.secondary}
                title={formatDateTime(state.last_success_at)}
              >
                Last success {relativeTime(state.last_success_at)}
              </span>
            )}
            {status !== "SUCCESS" && state?.last_attempt_at && (
              <span
                className={SOC_TABLE_CLASSES.secondary}
                title={formatDateTime(state.last_attempt_at)}
              >
                Last attempt {relativeTime(state.last_attempt_at)}
              </span>
            )}
            {state?.last_error && (
              <span className="mt-0.5 block break-words text-xs leading-5 text-orange-300">
                {state.last_error}
              </span>
            )}
          </td>
          <td className={SOC_TABLE_CLASSES.cell}>
            {hasRun ? (
              <>
                {formatNumber(state?.success_count ?? 0)} done
                <span className={SOC_TABLE_CLASSES.secondary}>
                  {formatNumber(state?.skipped_count ?? 0)} skipped,{" "}
                  {formatNumber(state?.failure_count ?? 0)} failed
                </span>
              </>
            ) : (
              "None"
            )}
          </td>
          <td className={SOC_TABLE_CLASSES.cell}>
            {state?.last_source ? <SourceName source={state.last_source} /> : "-"}
            {state?.last_reason && (
              <span className={SOC_TABLE_CLASSES.secondary}>
                {humanizeLabel(state.last_reason)}
              </span>
            )}
          </td>
        </>
      ) : (
        <td colSpan={3} className={cx(SOC_TABLE_CLASSES.cell, "text-slate-400")}>
          {sourceType === "knowledge_base"
            ? "Not automatic: indexed from the command line"
            : "Not automatic"}
        </td>
      )}
    </tr>
  );
}

function AutoIndexEventRow({ event }: { event: AutoIndexRecentEvent }) {
  const skipReason = event.result?.skip_reason;
  const detail = event.error || (typeof skipReason === "string" ? humanizeLabel(skipReason) : "");

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={SOC_TABLE_CLASSES.cell}>
        <SourceName source={event.source} className="font-medium text-slate-100" />
        <span className={SOC_TABLE_CLASSES.secondary}>{sourceTypeLabel(event.source_type)}</span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>{humanizeLabel(event.reason)}</td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <StatusDot tone={statusTone(event.status)}>{autoIndexStatusLabel(event.status)}</StatusDot>
        {detail && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "break-words")}>{detail}</span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {relativeTime(event.at) || "-"}
        <span className={SOC_TABLE_CLASSES.secondary}>{formatDateTime(event.at)}</span>
      </td>
    </tr>
  );
}

function OperationRow({
  operation,
  canOperate,
  running,
  result,
  error,
  onPreview,
  onApply,
}: {
  operation: OperationDefinition;
  canOperate: boolean;
  running: string | null;
  result: SemanticOperationResult | null;
  error: string | null;
  onPreview: () => void;
  onApply: () => void;
}) {
  const previewing = running === `${operation.id}:dry-run`;

  return (
    <li className="py-5 first:pt-0 last:pb-0">
      <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between md:gap-8">
        <div className="min-w-0">
          <h3 className="text-sm font-medium text-slate-100">{operation.title}</h3>
          <p className="mt-1 max-w-3xl text-sm leading-6 text-slate-300">{operation.description}</p>
          <p className="max-w-3xl text-xs leading-5 text-slate-500">{operation.settings}</p>
        </div>
        {canOperate && (
          <div className="flex shrink-0 gap-2">
            <EnterpriseButton
              size="xs"
              tone="secondary"
              onClick={onPreview}
              disabled={Boolean(running)}
              ariaLabel={`Preview: ${operation.title}`}
              icon={
                previewing ? (
                  <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
                ) : undefined
              }
            >
              {previewing ? "Checking..." : "Preview"}
            </EnterpriseButton>
            <EnterpriseButton
              size="xs"
              tone={operation.destructive ? "danger" : "secondary"}
              onClick={onApply}
              disabled={Boolean(running)}
              ariaLabel={`${operation.applyLabel}: ${operation.title}`}
            >
              {operation.applyLabel}
            </EnterpriseButton>
          </div>
        )}
      </div>

      {error && <EnterpriseErrorState title="The job failed" message={error} className="mt-3" />}

      {result && (
        <div className="mt-3">
          <OperationResult result={result} />
        </div>
      )}
    </li>
  );
}

type Count = [label: string, value: number | undefined];

/** A preview writes nothing, so the numbers of what was written appear only after a real run. */
function OperationResult({ result }: { result: SemanticOperationResult }) {
  const applied = isAppliedResult(result);
  const counts: Count[] =
    result.operation === "retention_cleanup"
      ? [
          ["Entries checked", result.scanned_points],
          ["To delete", result.candidates],
          ...(applied ? [["Deleted", result.deleted] satisfies Count] : []),
        ]
      : [
          ["Records found", result.records_prepared],
          ["With redacted data", result.redaction_applied_count],
          ...(applied ? [["Passages indexed", result.indexed_points] satisfies Count] : []),
        ];
  const details: Count[] = [
    ...Object.entries(result.candidate_reasons ?? {}).map(
      ([reason, count]): Count => [humanizeLabel(reason), count]
    ),
    ["Detection rules", result.detection_control_records],
    ["Case closures", result.case_closure_records],
    ["Cases skipped because they are not final", result.case_closure_skipped_non_final],
    ["Out-of-date entries removed", applied ? result.pruned_points : undefined],
  ];
  const detailText = details
    .filter(([, count]) => count !== undefined)
    .map(([label, count]) => `${label}: ${formatNumber(count)}`)
    .join(" · ");

  return (
    <div role="status" className={cx(SOC_CONTROL_CLASSES.panel, "p-3")}>
      <StatusDot tone={applied ? "success" : "primary"}>
        <span className="text-sm font-medium text-slate-100">
          {applied ? "Done" : "Preview: nothing was changed"}
        </span>
      </StatusDot>
      <dl className="mt-2 flex flex-wrap gap-x-8 gap-y-2">
        {counts.map(([label, count]) => (
          <div key={label}>
            <dt className="text-xs text-slate-500">{label}</dt>
            <dd className="text-sm font-medium tabular-nums text-slate-100">
              {formatNumber(count)}
            </dd>
          </div>
        ))}
      </dl>
      {detailText && <p className="mt-2 text-xs leading-5 text-slate-500">{detailText}</p>}
    </div>
  );
}
