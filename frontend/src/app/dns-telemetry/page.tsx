"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import RankedList from "@/components/telemetry/RankedList";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterpriseQuickFilters,
  EnterpriseSearchInput,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { authFetch } from "@/lib/auth";
import { formatDateTime, relativeTime } from "@/lib/format";
import { SOC_TABLE_CLASSES, cx } from "@/lib/semantic-styles";

type DnsEventItem = {
  id: number;
  source: string | null;
  raw_event_id?: number | null;
  source_event_id?: string | null;
  event_timestamp: string | null;
  agent_name: string | null;
  agent_ip: string | null;
  client_ip: string | null;
  client_port?: number | null;
  resolver_ip: string | null;
  resolver_port?: number | null;
  query_name: string | null;
  query_type: string | null;
  query_status: string | null;
  process_name?: string | null;
  process_path?: string | null;
  user_name?: string | null;
  collector: string | null;
  raw_line?: string | null;
  event_fingerprint?: string | null;
  created_at: string | null;
};

type DnsEventsResponse = {
  total: number;
  limit: number;
  offset: number;
  items: DnsEventItem[];
  filters?: Record<string, string | null>;
};

type DnsEventsSummary = {
  total: number;
  latest_event: DnsEventItem | null;
  latest_event_freshness_seconds: number | null;
  by_query_type: Array<{ query_type: string | null; count: number }>;
  top_domains: Array<{ query_name: string | null; count: number }>;
  top_clients: Array<{ client: string | null; count: number }>;
};

const ALL_TYPES = "all";

/** Without a query for an hour the collector has probably stopped. */
const STALE_AFTER_SECONDS = 3600;

async function fetchSummary(): Promise<DnsEventsSummary> {
  const response = await authFetch("/dns-events/summary");

  if (!response.ok) {
    throw new Error(`Failed to load DNS summary: ${response.status}`);
  }

  return response.json();
}

async function fetchDnsEvents(filters: {
  queryName: string;
  clientIp: string;
  queryType: string;
}): Promise<DnsEventsResponse> {
  const params = new URLSearchParams();
  params.set("limit", "100");

  if (filters.queryName) params.set("query_name", filters.queryName);
  if (filters.clientIp) params.set("client_ip", filters.clientIp);
  if (filters.queryType) params.set("query_type", filters.queryType);

  const response = await authFetch(`/dns-events?${params.toString()}`);

  if (!response.ok) {
    throw new Error(`Failed to load DNS events: ${response.status}`);
  }

  return response.json();
}

export default function DnsTelemetryPage() {
  const [summary, setSummary] = useState<DnsEventsSummary | null>(null);
  const [events, setEvents] = useState<DnsEventsResponse | null>(null);
  const [queryName, setQueryName] = useState("");
  const [clientIp, setClientIp] = useState("");
  const [queryType, setQueryType] = useState("");
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const filters = useMemo(
    () => ({
      queryName: queryName.trim(),
      clientIp: clientIp.trim(),
      queryType: queryType.trim(),
    }),
    [queryName, clientIp, queryType]
  );
  const filtered = Object.values(filters).some(Boolean);

  const loadData = useCallback(async () => {
    setError(null);
    setRefreshing(true);

    try {
      const [summaryResponse, eventsResponse] = await Promise.all([
        fetchSummary(),
        fetchDnsEvents(filters),
      ]);

      setSummary(summaryResponse);
      setEvents(eventsResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load DNS telemetry.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [filters]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadData();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadData]);

  function resetFilters() {
    setQueryName("");
    setClientIp("");
    setQueryType("");
  }

  const visibleEvents = events?.items ?? [];
  const latestAt = summary?.latest_event?.event_timestamp;
  const stale = (summary?.latest_event_freshness_seconds ?? 0) > STALE_AFTER_SECONDS;

  return (
    <AppShell>
      <EnterprisePageHeader
        title="DNS telemetry"
        description={
          summary && summary.total > 0
            ? `${summary.total.toLocaleString("en-US")} DNS queries seen by the Suricata sensors and the endpoint collectors, the latest ${relativeTime(latestAt) || "at an unknown time"}.`
            : "DNS queries seen by the Suricata sensors and by the endpoint collectors through Wazuh."
        }
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh DNS telemetry"
            onClick={() => void loadData()}
            disabled={refreshing}
          />
        }
      />

      {error && (
        <EnterpriseErrorState
          className="mb-4"
          title="DNS telemetry could not be updated"
          message={`${error}${summary ? " The last loaded data remains visible." : ""}`}
          onRetry={loadData}
        />
      )}

      {loading ? (
        <EnterpriseSection>
          <EnterpriseSkeleton label="Loading DNS telemetry" rows={6} />
        </EnterpriseSection>
      ) : summary && events ? (
        summary.total === 0 ? (
          <EnterpriseSection>
            <EnterpriseEmptyState
              title="No DNS queries yet"
              description="They appear when a Suricata sensor sees DNS traffic, or when the DNS collector runs on a monitored computer and its Wazuh agent sends the queries."
              className="py-14"
            />
          </EnterpriseSection>
        ) : (
          <div className="space-y-4">
            {stale && (
              <p role="status" className="text-sm text-orange-300">
                No new queries since {formatDateTime(latestAt)}. Check the Suricata sensors and the DNS collector.
              </p>
            )}

            <EnterpriseQuickFilters
              label="Query types"
              items={[
                { id: ALL_TYPES, label: "All", count: summary.total },
                ...summary.by_query_type
                  .filter((item): item is { query_type: string; count: number } => Boolean(item.query_type))
                  .map((item) => ({ id: item.query_type, label: item.query_type, count: item.count })),
              ]}
              value={queryType || ALL_TYPES}
              onChange={(id) => setQueryType(id === ALL_TYPES ? "" : id)}
            />

            <EnterpriseFilterBar label="Filter DNS queries">
              <EnterpriseSearchInput
                label="Domain"
                hideLabel
                value={queryName}
                onChange={setQueryName}
                onClear={() => setQueryName("")}
                placeholder="Domain contains"
                containerClassName="min-w-[14rem] flex-1"
              />
              <EnterpriseSearchInput
                label="Client IP"
                hideLabel
                value={clientIp}
                onChange={setClientIp}
                onClear={() => setClientIp("")}
                placeholder="Client IP"
                containerClassName="w-48"
              />
              {filtered && (
                <EnterpriseButton onClick={resetFilters} tone="ghost">
                  Reset
                </EnterpriseButton>
              )}
            </EnterpriseFilterBar>

            <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_19rem]">
              <EnterpriseSection className="overflow-hidden !p-0">
                {visibleEvents.length === 0 ? (
                  <EnterpriseEmptyState
                    title="No queries match these filters"
                    action={
                      <EnterpriseButton onClick={resetFilters} size="xs">
                        Reset filters
                      </EnterpriseButton>
                    }
                    className="py-14"
                  />
                ) : (
                  <>
                    <div className="overflow-x-auto" role="region" aria-label="DNS queries" tabIndex={0}>
                      <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[720px]")}>
                        <colgroup>
                          <col className="w-[9.5rem]" />
                          <col />
                          <col className="w-[5.5rem]" />
                          <col className="w-[12rem]" />
                          <col className="w-[10rem]" />
                        </colgroup>
                        <thead className={SOC_TABLE_CLASSES.head}>
                          <tr>
                            <th className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Time</th>
                            <th className={SOC_TABLE_CLASSES.headCell}>Domain</th>
                            <th className={SOC_TABLE_CLASSES.headCell}>Type</th>
                            <th className={SOC_TABLE_CLASSES.headCell}>Client</th>
                            <th className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>Resolver</th>
                          </tr>
                        </thead>
                        <tbody className={SOC_TABLE_CLASSES.body}>
                          {visibleEvents.map((item) => (
                            <DnsEventRow key={item.id} item={item} />
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <p className="border-t border-slate-800 px-5 py-3 text-sm text-slate-400">
                      Latest {visibleEvents.length} of {events.total.toLocaleString("en-US")} matching queries
                    </p>
                  </>
                )}
              </EnterpriseSection>

              <div className="min-w-0 space-y-4">
                <RankedList
                  title="Top domains"
                  limit={12}
                  items={summary.top_domains.map((item) => ({
                    id: item.query_name ?? "unknown",
                    label: item.query_name ?? "unknown",
                    count: item.count,
                    onSelect: item.query_name ? () => setQueryName(item.query_name ?? "") : undefined,
                  }))}
                />
                <RankedList
                  title="Most active computers"
                  items={summary.top_clients.map((item) => ({
                    id: item.client ?? "unknown",
                    label: item.client ?? "unknown",
                    count: item.count,
                  }))}
                />
              </div>
            </div>
          </div>
        )
      ) : null}
    </AppShell>
  );
}

function DnsEventRow({ item }: { item: DnsEventItem }) {
  // A Suricata collector is "suricata:<sensor>": show the sensor once.
  const collector =
    item.source && item.collector?.startsWith(`${item.source}:`)
      ? item.collector.slice(item.source.length + 1)
      : item.collector;
  const origin = [item.source, collector].filter(Boolean).join(" · ");

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5 text-slate-400")}>{formatDateTime(item.event_timestamp)}</td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <span className="break-all font-mono text-[13px]">{item.query_name ?? "-"}</span>
        {item.raw_line && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate")} title={item.raw_line}>
            {item.raw_line}
          </span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {item.query_type ?? "-"}
        {item.query_status && (
          <span
            className={cx(
              SOC_TABLE_CLASSES.secondary,
              item.query_status !== "NOERROR" && "text-orange-300"
            )}
          >
            {item.query_status}
          </span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
        {item.agent_name ? (
          <>
            {item.agent_name}
            <span className={cx(SOC_TABLE_CLASSES.secondary, "font-mono")}>{item.client_ip ?? "-"}</span>
          </>
        ) : (
          <span className="font-mono text-[13px]">{item.client_ip ?? "unknown"}</span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5")}>
        <span className="font-mono text-[13px]">{item.resolver_ip ?? "-"}</span>
        {origin && <span className={SOC_TABLE_CLASSES.secondary}>{origin}</span>}
      </td>
    </tr>
  );
}
