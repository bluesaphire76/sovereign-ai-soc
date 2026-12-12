"use client";

import { useEffect, useState } from "react";
import RankedList from "@/components/telemetry/RankedList";
import { authFetch } from "@/lib/auth";
import { SOC_CONTROL_CLASSES, cx } from "@/lib/semantic-styles";

type TalkerPeriod = "1h" | "24h" | "7d";

type TopTalkerItem = {
  ip: string;
  ip_scope: string;
  total_bytes: number;
  sent_bytes: number;
  received_bytes: number;
  flows: number;
};

type TopTalkersResponse = {
  window: TalkerPeriod;
  start: string;
  end: string;
  items: TopTalkerItem[];
  flow_events: number;
  sensors: string[];
  last_event_timestamp: string | null;
};

const PERIODS: { id: TalkerPeriod; label: string; title: string }[] = [
  { id: "1h", label: "1h", title: "Last hour" },
  { id: "24h", label: "24h", title: "Last 24 hours" },
  { id: "7d", label: "7d", title: "Last 7 days" },
];

const SCOPE_LABELS: Record<string, string> = {
  private: "Private",
  public: "Public",
  link_local: "Link-local",
  multicast: "Multicast",
  broadcast: "Broadcast",
  loopback: "Loopback",
};

/** Decimal units, as network volumes are usually reported. */
export function formatBytes(value: number) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let amount = value;
  let unit = 0;
  while (amount >= 1000 && unit < units.length - 1) {
    amount /= 1000;
    unit += 1;
  }
  return `${unit === 0 ? amount.toFixed(0) : amount.toFixed(1)} ${units[unit]}`;
}

async function fetchTopTalkers(period: TalkerPeriod): Promise<TopTalkersResponse> {
  const response = await authFetch(`/network-events/top-talkers?window=${period}&limit=8`);

  if (!response.ok) {
    throw new Error(`Failed to load top talkers: ${response.status}`);
  }

  return response.json();
}

/**
 * Addresses by traffic volume (sent plus received), each connection counted
 * once even when two sensors saw it. Selecting one filters the events it sent.
 */
export default function TopTalkers({
  refreshKey,
  onSelect,
}: {
  refreshKey: number;
  onSelect: (ip: string) => void;
}) {
  const [period, setPeriod] = useState<TalkerPeriod>("24h");
  const [data, setData] = useState<TopTalkersResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    fetchTopTalkers(period)
      .then((body) => {
        if (cancelled) return;
        setData(body);
        setError(null);
      })
      .catch((err) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : "Failed to load top talkers.");
      });

    return () => {
      cancelled = true;
    };
  }, [period, refreshKey]);

  const current = data?.window === period ? data : null;

  return (
    <RankedList
      title="Top talkers"
      items={(current?.items ?? []).map((item) => ({
        id: item.ip,
        label: item.ip,
        count: item.total_bytes,
        detail: [
          SCOPE_LABELS[item.ip_scope] ?? item.ip_scope,
          `${item.flows.toLocaleString("en-US")} ${item.flows === 1 ? "connection" : "connections"}`,
          `${formatBytes(item.sent_bytes)} sent, ${formatBytes(item.received_bytes)} received`,
        ].join(" · "),
        onSelect: () => onSelect(item.ip),
      }))}
      formatCount={formatBytes}
      emptyMessage={error ?? (current ? "No connections in this period." : "Loading…")}
      headerAction={
        <div role="group" aria-label="Top talkers period" className="flex gap-1">
          {PERIODS.map((item) => {
            const selected = item.id === period;

            return (
              <button
                key={item.id}
                type="button"
                title={item.title}
                aria-pressed={selected}
                onClick={() => setPeriod(item.id)}
                className={cx(
                  "h-7 rounded-md border px-2 text-xs tabular-nums transition",
                  SOC_CONTROL_CLASSES.focus,
                  selected
                    ? "border-cyan-600 bg-cyan-950 text-slate-100"
                    : "border-slate-800 bg-slate-900 text-slate-400 hover:border-slate-700 hover:text-slate-100"
                )}
              >
                {item.label}
              </button>
            );
          })}
        </div>
      }
    />
  );
}
