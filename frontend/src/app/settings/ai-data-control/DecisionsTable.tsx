"use client";

import { useState } from "react";
import { EnterpriseEmptyState, EnterpriseQuickFilters } from "@/components/enterprise";
import { formatDateTime, humanizeLabel } from "@/lib/format";
import {
  SOC_CONTROL_CLASSES,
  SOC_TABLE_CLASSES,
  SOC_TONE_CLASSES,
  cx,
  type SocTone,
} from "@/lib/semantic-styles";
import type { ProviderConfig } from "../ai-providers/provider-model";
import {
  modeDetail,
  providerName,
  reasonLabel,
  type DecisionRow,
  type FeaturePolicy,
} from "./policy-model";

const EVENT_LABELS: Record<string, string> = {
  AI_DATA_POLICY_EVALUATED: "Policy checked",
  AI_DATA_POLICY_DENIED: "Request blocked",
  AI_DATA_POLICY_ALLOWED_LOCAL: "Local AI allowed",
  AI_DATA_POLICY_ALLOWED_EXTERNAL: "External AI allowed",
  AI_DATA_POLICY_REDACTION_APPLIED: "Values redacted",
  AI_DATA_POLICY_CHANGED: "Policy changed",
  AI_DATA_POLICY_PREVIEW_RUN: "Test run",
  AI_DATA_POLICY_DECISION_VIEWED: "Audit log opened",
};

const COLUMNS = ["Time", "Event", "Feature", "Provider", "Decision", "User"];

type View = "all" | "external" | "blocked" | "changes";

function isExternalAllowed(row: DecisionRow) {
  return (
    row.event_type === "AI_DATA_POLICY_ALLOWED_EXTERNAL" ||
    (row.outcome === "ALLOWED" && row.details.external === true)
  );
}

const VIEW_FILTERS: Record<View, (row: DecisionRow) => boolean> = {
  all: () => true,
  external: isExternalAllowed,
  blocked: (row) => row.outcome === "DENIED",
  changes: (row) => row.event_type === "AI_DATA_POLICY_CHANGED",
};

function outcomeTone(row: DecisionRow): SocTone {
  if (isExternalAllowed(row)) return "warning";
  if (["ALLOWED", "SUCCESS", "APPLIED"].includes(row.outcome)) return "success";
  return row.outcome === "DENIED" ? "medium" : "neutral";
}

type DecisionsTableProps = {
  decisions: DecisionRow[];
  features: FeaturePolicy[];
  providers: ProviderConfig[];
  auditEnabled: boolean;
};

export default function DecisionsTable({
  decisions,
  features,
  providers,
  auditEnabled,
}: DecisionsTableProps) {
  const [view, setView] = useState<View>("all");
  const rows = decisions.filter(VIEW_FILTERS[view]);
  const count = (id: View) => decisions.filter(VIEW_FILTERS[id]).length;
  const featureName = (key: string | null | undefined) =>
    key ? features.find((policy) => policy.feature_key === key)?.display_name ?? humanizeLabel(key) : "-";

  return (
    <div className="space-y-4">
      {!auditEnabled && (
        <p className={cx("rounded-lg border p-3 text-sm", SOC_TONE_CLASSES.warning.card)}>
          Policy auditing is switched off on the server, so new decisions are not recorded.
        </p>
      )}

      <EnterpriseQuickFilters
        label="Decision views"
        value={view}
        onChange={setView}
        items={[
          { id: "all", label: "Latest", count: count("all") },
          { id: "external", label: "External AI allowed", count: count("external"), alert: true },
          { id: "blocked", label: "Blocked", count: count("blocked") },
          { id: "changes", label: "Policy changes", count: count("changes") },
        ]}
      />

      <section className={cx(SOC_CONTROL_CLASSES.section, "overflow-hidden px-2")}>
        {rows.length === 0 ? (
          <EnterpriseEmptyState
            title={decisions.length === 0 ? "No decisions yet" : "No entries in this view"}
            description={
              decisions.length === 0
                ? "An entry appears here when an AI feature is used or a policy is changed."
                : `Only the latest ${decisions.length} entries are loaded.`
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table
              aria-label="Recent policy decisions"
              className={cx(SOC_TABLE_CLASSES.table, "min-w-[960px]")}
            >
              <colgroup>
                <col className="w-[14%]" />
                <col className="w-[18%]" />
                <col className="w-[19%]" />
                <col className="w-[17%]" />
                <col className="w-[20%]" />
                <col className="w-[12%]" />
              </colgroup>
              <thead className={SOC_TABLE_CLASSES.head}>
                <tr>
                  {COLUMNS.map((column) => (
                    <th key={column} scope="col" className={SOC_TABLE_CLASSES.headCell}>
                      {column}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className={SOC_TABLE_CLASSES.body}>
                {rows.map((row) => (
                  <tr key={row.id} className={SOC_TABLE_CLASSES.row}>
                    <td className={SOC_TABLE_CLASSES.cell}>{formatDateTime(row.created_at)}</td>
                    <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")} title={row.event_type}>
                      {EVENT_LABELS[row.event_type] ?? humanizeLabel(row.event_type)}
                      {row.details.payload_hash && (
                        <span
                          className={cx(SOC_TABLE_CLASSES.secondary, "font-mono")}
                          title={`Payload hash ${row.details.payload_hash}`}
                        >
                          Hash {row.details.payload_hash.slice(0, 7)}
                        </span>
                      )}
                    </td>
                    <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
                      {featureName(row.details.feature_key ?? row.target_id)}
                      {row.details.mode && (
                        <span className={SOC_TABLE_CLASSES.secondary}>
                          {modeDetail(row.details.mode).label}
                        </span>
                      )}
                    </td>
                    <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
                      {providerName(providers, row.details.provider_key)}
                      {typeof row.details.external === "boolean" && (
                        <span className={SOC_TABLE_CLASSES.secondary}>
                          {row.details.external ? "External" : "Local"}
                        </span>
                      )}
                    </td>
                    <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
                      <span className="flex items-center gap-2">
                        <span
                          aria-hidden="true"
                          className={cx(
                            "h-2 w-2 shrink-0 rounded-full",
                            SOC_TONE_CLASSES[outcomeTone(row)].dot
                          )}
                        />
                        {humanizeLabel(row.outcome)}
                      </span>
                      {row.details.reason && (
                        <span className={SOC_TABLE_CLASSES.secondary}>{reasonLabel(row.details.reason)}</span>
                      )}
                    </td>
                    <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
                      {row.actor_username ?? humanizeLabel(row.actor_role, "Not recorded")}
                      {row.actor_username && row.actor_role && (
                        <span className={SOC_TABLE_CLASSES.secondary}>{humanizeLabel(row.actor_role)}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
