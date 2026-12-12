"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import RankedList from "@/components/telemetry/RankedList";
import TopTalkers from "./TopTalkers";
import {
  EnterpriseBadge,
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
import { SOC_TABLE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";

type NetworkEventItem = {
  id: number;
  source: string | null;
  event_type: string;
  event_timestamp: string | null;
  src_ip: string | null;
  src_port: number | null;
  dest_ip: string | null;
  dest_port: number | null;
  proto: string | null;
  app_proto: string | null;
  hostname: string | null;
  url: string | null;
  http_method: string | null;
  http_user_agent: string | null;
  tls_sni: string | null;
  alert_signature: string | null;
  alert_category: string | null;
  alert_severity: number | null;
  created_at: string | null;
};

type NetworkEventsResponse = {
  total: number;
  limit: number;
  offset: number;
  items: NetworkEventItem[];
};

type ResolverContext = {
  is_observed_resolver: boolean;
  label: string;
  resolver_ip: string | null;
  dns_event_count: number;
  latest_dns_event_timestamp: string | null;
};

type TopDestinationItem = {
  dest_ip: string;
  count: number;
  country?: string | null;
  country_code?: string | null;
  country_source?: string | null;
  ip_scope?: string | null;
  resolver_context?: ResolverContext | null;
};

type NetworkEventsSummary = {
  total: number;
  by_event_type: Array<{ event_type: string; count: number }>;
  top_destinations: TopDestinationItem[];
  top_hostnames: Array<{ hostname: string; count: number }>;
  latest_event_timestamp: string | null;
  latest_insert_timestamp: string | null;
};

const ALL_TYPES = "all";

function typeLabel(type: string) {
  return type.length <= 4 ? type.toUpperCase() : type.charAt(0).toUpperCase() + type.slice(1);
}

/** Suricata severity: 1 is the most serious. */
function alertTone(severity: number | null): SocTone {
  if (severity === null) return "neutral";
  if (severity <= 1) return "danger";
  if (severity === 2) return "high";
  if (severity === 3) return "medium";
  return "neutral";
}

async function fetchSummary(): Promise<NetworkEventsSummary> {
  const response = await authFetch("/network-events/summary");

  if (!response.ok) {
    throw new Error(`Failed to load network summary: ${response.status}`);
  }

  return response.json();
}

async function fetchEvents(filters: {
  eventType: string;
  srcIp: string;
  destIp: string;
  hostname: string;
}): Promise<NetworkEventsResponse> {
  const params = new URLSearchParams();
  params.set("limit", "100");

  if (filters.eventType) params.set("event_type", filters.eventType);
  if (filters.srcIp) params.set("src_ip", filters.srcIp);
  if (filters.destIp) params.set("dest_ip", filters.destIp);
  if (filters.hostname) params.set("hostname", filters.hostname);

  const response = await authFetch(`/network-events?${params.toString()}`);

  if (!response.ok) {
    throw new Error(`Failed to load network events: ${response.status}`);
  }

  return response.json();
}

export default function NetworkEventsPage() {
  const [summary, setSummary] = useState<NetworkEventsSummary | null>(null);
  const [events, setEvents] = useState<NetworkEventsResponse | null>(null);
  const [eventType, setEventType] = useState("");
  const [srcIp, setSrcIp] = useState("");
  const [destIp, setDestIp] = useState("");
  const [hostname, setHostname] = useState("");
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [talkersRefresh, setTalkersRefresh] = useState(0);

  const filters = useMemo(
    () => ({
      eventType,
      srcIp: srcIp.trim(),
      destIp: destIp.trim(),
      hostname: hostname.trim(),
    }),
    [eventType, srcIp, destIp, hostname]
  );
  const filtered = Object.values(filters).some(Boolean);

  const loadData = useCallback(async () => {
    setError(null);
    setRefreshing(true);

    try {
      const [summaryResponse, eventsResponse] = await Promise.all([
        fetchSummary(),
        fetchEvents(filters),
      ]);

      setSummary(summaryResponse);
      setEvents(eventsResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load network telemetry.");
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
    setEventType("");
    setSrcIp("");
    setDestIp("");
    setHostname("");
  }

  const visibleEvents = events?.items ?? [];

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Network events"
        description={
          summary && summary.total > 0
            ? `${summary.total.toLocaleString("en-US")} events recorded by Suricata, the latest ${relativeTime(summary.latest_event_timestamp) || "at an unknown time"}.`
            : "Connections and alerts recorded by Suricata."
        }
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh network events"
            onClick={() => {
              setTalkersRefresh((count) => count + 1);
              void loadData();
            }}
            disabled={refreshing}
          />
        }
      />

      {error && (
        <EnterpriseErrorState
          className="mb-4"
          title="Network events could not be updated"
          message={`${error}${summary ? " The last loaded data remains visible." : ""}`}
          onRetry={loadData}
        />
      )}

      {loading ? (
        <EnterpriseSection>
          <EnterpriseSkeleton label="Loading network events" rows={6} />
        </EnterpriseSection>
      ) : summary && events ? (
        summary.total === 0 ? (
          <EnterpriseSection>
            <EnterpriseEmptyState
              title="No network events yet"
              description="They arrive from the Suricata sensor. Check that the sensor and its intake service are running."
              action={
                <EnterpriseButton href="/health" size="xs">
                  Open platform health
                </EnterpriseButton>
              }
              className="py-14"
            />
          </EnterpriseSection>
        ) : (
          <div className="space-y-4">
            <EnterpriseQuickFilters
              label="Event types"
              items={[
                { id: ALL_TYPES, label: "All", count: summary.total },
                ...summary.by_event_type.map((item) => ({
                  id: item.event_type,
                  label: typeLabel(item.event_type),
                  count: item.count,
                  alert: item.event_type === "alert",
                })),
              ]}
              value={eventType || ALL_TYPES}
              onChange={(id) => setEventType(id === ALL_TYPES ? "" : id)}
            />

            <EnterpriseFilterBar label="Filter network events">
              <EnterpriseSearchInput
                label="Hostname"
                hideLabel
                value={hostname}
                onChange={setHostname}
                onClear={() => setHostname("")}
                placeholder="Hostname"
                containerClassName="min-w-[12rem] flex-1"
              />
              <EnterpriseSearchInput
                label="Source IP"
                hideLabel
                value={srcIp}
                onChange={setSrcIp}
                onClear={() => setSrcIp("")}
                placeholder="Source IP"
                containerClassName="w-48"
              />
              <EnterpriseSearchInput
                label="Destination IP"
                hideLabel
                value={destIp}
                onChange={setDestIp}
                onClear={() => setDestIp("")}
                placeholder="Destination IP"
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
                    title="No events match these filters"
                    action={
                      <EnterpriseButton onClick={resetFilters} size="xs">
                        Reset filters
                      </EnterpriseButton>
                    }
                    className="py-14"
                  />
                ) : (
                  <>
                    <div className="overflow-x-auto" role="region" aria-label="Network events" tabIndex={0}>
                      <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[760px]")}>
                        <colgroup>
                          <col className="w-[9.5rem]" />
                          <col className="w-[6.5rem]" />
                          <col />
                          <col className="w-[17rem]" />
                        </colgroup>
                        <thead className={SOC_TABLE_CLASSES.head}>
                          <tr>
                            <th className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Time</th>
                            <th className={SOC_TABLE_CLASSES.headCell}>Type</th>
                            <th className={SOC_TABLE_CLASSES.headCell}>What was seen</th>
                            <th className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>Source and destination</th>
                          </tr>
                        </thead>
                        <tbody className={SOC_TABLE_CLASSES.body}>
                          {visibleEvents.map((item) => (
                            <NetworkEventRow key={item.id} item={item} />
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <p className="border-t border-slate-800 px-5 py-3 text-sm text-slate-400">
                      Latest {visibleEvents.length} of {events.total.toLocaleString("en-US")} matching events
                    </p>
                  </>
                )}
              </EnterpriseSection>

              <div className="min-w-0 space-y-4">
                <TopTalkers refreshKey={talkersRefresh} onSelect={setSrcIp} />
                <RankedList
                  title="Top destinations"
                  items={summary.top_destinations.map((item) => ({
                    id: item.dest_ip,
                    label: item.dest_ip,
                    count: item.count,
                    detail: destinationDetail(item),
                    onSelect: () => setDestIp(item.dest_ip),
                  }))}
                />
                <RankedList
                  title="Top hostnames"
                  items={summary.top_hostnames.map((item) => ({
                    id: item.hostname,
                    label: item.hostname,
                    count: item.count,
                    onSelect: () => setHostname(item.hostname),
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

function destinationDetail(item: TopDestinationItem) {
  const resolver = item.resolver_context;
  const parts = [item.country ?? "Unknown country"];

  if (resolver?.is_observed_resolver) {
    parts.push(
      resolver.dns_event_count > 0
        ? `DNS resolver (${resolver.dns_event_count.toLocaleString("en-US")} DNS events)`
        : "DNS resolver"
    );
  }

  return parts.join(" · ");
}

function endpoint(ip: string | null, port: number | null) {
  if (!ip) return "unknown";
  return port ? `${ip}:${port}` : ip;
}

function NetworkEventRow({ item }: { item: NetworkEventItem }) {
  const host = item.hostname ?? item.tls_sni;
  const request = item.url ? `${item.http_method ? `${item.http_method} ` : ""}${item.url}` : null;
  const protocol = [item.proto, item.app_proto].filter(Boolean).join(" / ");
  const [main, ...others] = [item.alert_signature, host, request, protocol].filter(
    (value): value is string => Boolean(value)
  );

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5 text-slate-400")}>{formatDateTime(item.event_timestamp)}</td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {item.event_type === "alert" ? (
          <EnterpriseBadge
            tone={alertTone(item.alert_severity)}
            size="compact"
            title={item.alert_severity === null ? undefined : `Suricata severity ${item.alert_severity} (1 is the most serious)`}
          >
            Alert
          </EnterpriseBadge>
        ) : (
          typeLabel(item.event_type)
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
        {main ?? "-"}
        {(others.length > 0 || item.alert_category) && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "break-all")}>
            {[item.alert_category, ...others].filter(Boolean).join(" · ")}
          </span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-all pr-5 font-mono text-[13px]")}>
        {endpoint(item.src_ip, item.src_port)}
        <span className={cx(SOC_TABLE_CLASSES.secondary, "text-[13px]")}>
          → {endpoint(item.dest_ip, item.dest_port)}
        </span>
      </td>
    </tr>
  );
}
