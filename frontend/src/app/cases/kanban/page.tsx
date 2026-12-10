"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterpriseSearchInput,
  EnterpriseSeverityLabel,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { authFetch } from "@/lib/auth";
import {
  caseAttention,
  caseMatchesSearch,
  caseSeverity,
  compareCaseUrgency,
  isOpenCase,
  type QueueCase,
  type QueueCasesResponse,
} from "@/lib/case-queue";
import { SOC_TABLE_CLASSES, SOC_TONE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";

type BoardColumn = { id: string; title: string; hint: string; tone: SocTone };

const OPEN_COLUMNS: readonly BoardColumn[] = [
  { id: "OPEN", title: "Open", hint: "Waiting for a first review", tone: "primary" },
  { id: "TRIAGED", title: "Triaged", hint: "Reviewed, waiting for investigation", tone: "primary" },
  { id: "INVESTIGATING", title: "Investigating", hint: "Analyst at work", tone: "primary" },
  { id: "ESCALATED", title: "Escalated", hint: "Needs senior attention", tone: "danger" },
  { id: "READY_TO_CLOSE", title: "Ready to close", hint: "Checklist and actions complete", tone: "success" },
];

const CLOSED_COLUMNS: readonly BoardColumn[] = [
  { id: "CLOSED", title: "Closed", hint: "Resolved", tone: "neutral" },
  { id: "FALSE_POSITIVE", title: "False positive", hint: "Not an incident", tone: "neutral" },
];

const ALL_COLUMNS = [...OPEN_COLUMNS, ...CLOSED_COLUMNS];

function columnForCase(item: QueueCase) {
  if (item.ready_to_close && isOpenCase(item)) return "READY_TO_CLOSE";

  const status = item.status ?? "OPEN";
  return ALL_COLUMNS.some((column) => column.id === status) ? status : "OPEN";
}

async function fetchCases(): Promise<QueueCasesResponse> {
  const response = await authFetch(`/cases?limit=100`, { cache: "no-store" });

  if (!response.ok) {
    throw new Error(`API error ${response.status}`);
  }

  return response.json();
}

export default function CaseBoardPage() {
  const [data, setData] = useState<QueueCasesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [searchText, setSearchText] = useState("");
  const [showClosed, setShowClosed] = useState(false);

  const cases = useMemo(() => data?.items ?? [], [data]);
  const closedCount = cases.filter((item) => !isOpenCase(item)).length;
  const columns = showClosed ? ALL_COLUMNS : OPEN_COLUMNS;

  const groupedCases = useMemo(() => {
    const groups = new Map<string, QueueCase[]>();

    for (const item of cases.filter((entry) => caseMatchesSearch(entry, searchText)).sort(compareCaseUrgency)) {
      const column = columnForCase(item);
      groups.set(column, [...(groups.get(column) ?? []), item]);
    }

    return groups;
  }, [cases, searchText]);

  async function loadCases() {
    try {
      setRefreshing(true);
      setError(null);
      setData(await fetchCases());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unknown error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadCases();
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  return (
    <AppShell width="wide">
      <EnterprisePageHeader
        title="Case board"
        description="Where each investigation stands. The most urgent case is at the top of its column."
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh board"
            onClick={() => void loadCases()}
            disabled={refreshing}
          />
        }
      />

      <div className="space-y-4">
        <EnterpriseFilterBar label="Filter the board">
          <EnterpriseSearchInput
            label="Search the board"
            hideLabel
            value={searchText}
            onChange={setSearchText}
            onClear={() => setSearchText("")}
            placeholder="Search by title, host, owner or pattern"
            containerClassName="w-full max-w-md"
          />
          <EnterpriseButton
            onClick={() => setShowClosed((current) => !current)}
            ariaPressed={showClosed}
          >
            {showClosed ? "Hide closed" : `Show closed (${closedCount})`}
          </EnterpriseButton>
        </EnterpriseFilterBar>

        {error && (
          <EnterpriseErrorState
            title="The board could not be updated"
            message={error}
            onRetry={loadCases}
          />
        )}

        {loading ? (
          <EnterpriseSkeleton label="Loading case board" rows={6} />
        ) : (
          <div className="-mx-1 overflow-x-auto px-1 pb-2">
            <div
              className="grid items-start gap-3"
              style={{ gridTemplateColumns: `repeat(${columns.length}, minmax(13rem, 1fr))` }}
            >
              {columns.map((column) => (
                <BoardColumnView
                  key={column.id}
                  column={column}
                  items={groupedCases.get(column.id) ?? []}
                />
              ))}
            </div>
          </div>
        )}
      </div>
    </AppShell>
  );
}

function BoardColumnView({ column, items }: { column: BoardColumn; items: QueueCase[] }) {
  const headingId = `board-column-${column.id.toLowerCase()}`;

  return (
    <section
      aria-labelledby={headingId}
      className="min-h-40 min-w-0 rounded-xl border border-slate-800 bg-slate-900/50 p-3"
    >
      <div className="mb-3">
        <h2 id={headingId} className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <span
            aria-hidden="true"
            className={cx(
              "h-2 w-2 shrink-0 rounded-full",
              items.length > 0 ? SOC_TONE_CLASSES[column.tone].dot : "bg-slate-700"
            )}
          />
          {column.title}
          <span className="font-normal tabular-nums text-slate-500">{items.length}</span>
        </h2>
        <p className="mt-0.5 text-xs leading-5 text-slate-500">{column.hint}</p>
      </div>

      {items.length > 0 && (
        <ul className="space-y-2">
          {items.map((item) => (
            <li key={item.id}>
              <CaseCard item={item} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function CaseCard({ item }: { item: QueueCase }) {
  const attention = caseAttention(item).filter((entry) => entry.label !== "Ready to close");

  return (
    <article className="relative rounded-lg border border-slate-800 bg-slate-900 p-3 shadow-sm shadow-black/5 transition hover:border-slate-600">
      <div className="mb-1.5 flex items-center justify-between gap-2">
        <EnterpriseSeverityLabel
          severity={caseSeverity(item)}
          score={item.risk_score}
          className="text-xs"
        />
        <span className="text-xs tabular-nums text-slate-500">#{item.id}</span>
      </div>

      <Link href={`/cases/${item.id}`} title={item.title} className={SOC_TABLE_CLASSES.rowLink}>
        {item.title}
      </Link>

      <p className="mt-1 break-words text-xs leading-5 text-slate-500">
        {item.agent ?? "unknown host"} · {item.incident_count}{" "}
        {item.incident_count === 1 ? "incident" : "incidents"}
        {item.owner ? ` · ${item.owner}` : ""}
      </p>

      {attention.length > 0 && (
        <ul className="mt-2 space-y-0.5 border-t border-slate-800 pt-2 text-xs leading-5">
          {attention.slice(0, 3).map((entry) => (
            <li key={entry.label} className={SOC_TONE_CLASSES[entry.tone].text}>
              {entry.label}
            </li>
          ))}
        </ul>
      )}
    </article>
  );
}
