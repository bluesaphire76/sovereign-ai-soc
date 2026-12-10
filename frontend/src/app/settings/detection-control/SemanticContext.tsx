"use client";

import { Loader2, Search } from "lucide-react";
import { EnterpriseButton, EnterpriseErrorState } from "@/components/enterprise";
import { DialogSection, Notice, plainLabel } from "./shared";

export type DetectionControlSemanticItem = {
  source_type: string;
  source: string;
  score: number | null;
  excerpt: string;
  rule_id?: string | null;
  rule_type?: string | null;
  name?: string | null;
  status?: string | null;
  enabled?: boolean | null;
  scope?: string | null;
  matcher_kind?: string | null;
  owner?: string | null;
  case_id?: number | null;
  case_title?: string | null;
  case_status?: string | null;
  case_severity?: string | null;
  closure_decision?: string | null;
  final_severity?: string | null;
  closure_approved?: boolean | null;
  incident_count?: number | null;
  incident_id?: number | null;
  risk_score?: number | null;
  level?: number | string | null;
  rule?: string | null;
  agent?: string | null;
  mitre?: string | null;
  correlation_type?: string | null;
  recommended_priority?: string | null;
};

export type DetectionControlSemanticContextResponse = {
  enabled: boolean;
  status: string;
  similar_detection_controls: DetectionControlSemanticItem[];
  similar_case_closures: DetectionControlSemanticItem[];
  similar_historical_incidents: DetectionControlSemanticItem[];
  related_playbooks: DetectionControlSemanticItem[];
  warnings: string[];
  result_count: number;
  decision_boundary: string;
  message: string;
  error_type?: string | null;
};

const VISIBLE_ITEMS = 3;

function itemTitle(item: DetectionControlSemanticItem) {
  if (item.rule_id || item.name) {
    return item.name || item.rule_id;
  }

  if (item.case_id) {
    return `Case #${item.case_id}${item.case_title ? ` · ${item.case_title}` : ""}`;
  }

  if (item.incident_id) {
    return `Incident #${item.incident_id}${item.rule ? ` · ${item.rule}` : ""}`;
  }

  return item.source || "Memory result";
}

function itemMeta(item: DetectionControlSemanticItem) {
  const values = [
    item.rule_type && plainLabel(item.rule_type),
    item.status && plainLabel(item.status),
    item.enabled === undefined || item.enabled === null
      ? null
      : item.enabled
        ? "Enabled"
        : "Disabled",
    item.scope,
    item.closure_decision && plainLabel(item.closure_decision),
    item.final_severity && plainLabel(item.final_severity),
    item.case_status && plainLabel(item.case_status),
    item.risk_score === undefined || item.risk_score === null ? null : `Risk ${item.risk_score}`,
    item.recommended_priority && plainLabel(item.recommended_priority),
  ]
    .filter(Boolean)
    .slice(0, 4);

  if (typeof item.score === "number" && !Number.isNaN(item.score)) {
    values.push(`match ${item.score.toFixed(2)}`);
  }

  return values.join(" · ");
}

/** Advisory search in the SOC memory for what resembles an entry. It never changes anything. */
export default function SemanticContext({
  context,
  loading,
  error,
  onRefresh,
}: {
  context: DetectionControlSemanticContextResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}) {
  const groups = context
    ? [
        { title: "Similar controls", items: context.similar_detection_controls },
        { title: "Case closures", items: context.similar_case_closures },
        { title: "Past incidents", items: context.similar_historical_incidents },
        { title: "Playbooks", items: context.related_playbooks },
      ].filter((group) => group.items.length > 0)
    : [];
  const unavailable = Boolean(context) && context?.status !== "OK";

  return (
    <DialogSection
      title="Similar cases and controls"
      actions={
        <EnterpriseButton
          size="xs"
          onClick={onRefresh}
          disabled={loading}
          icon={
            loading ? (
              <Loader2 aria-hidden="true" className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Search aria-hidden="true" className="h-3.5 w-3.5" />
            )
          }
        >
          {loading ? "Searching..." : context || error ? "Search again" : "Find similar"}
        </EnterpriseButton>
      }
    >
      <div className="space-y-3 text-sm">
        {error && <EnterpriseErrorState title="The search failed" message={error} />}

        {!context && !error && (
          <p className="leading-6 text-slate-500">
            Looks in the SOC memory for duplicate controls, earlier closures, incidents and
            playbooks that resemble this entry.
          </p>
        )}

        {context && unavailable && (
          <Notice tone={context.status === "DISABLED" ? "neutral" : "warning"}>
            {context.message}
          </Notice>
        )}

        {context && context.warnings.length > 0 && (
          <Notice tone="warning">
            <ul className="space-y-1">
              {context.warnings.map((warning) => (
                <li key={warning}>{warning}</li>
              ))}
            </ul>
          </Notice>
        )}

        {context && !unavailable && groups.length === 0 && (
          <p className="text-slate-500">Nothing similar was found.</p>
        )}

        {groups.map((group) => (
          <div key={group.title}>
            <h4 className="text-xs font-medium text-slate-400">
              {group.title} ({group.items.length})
            </h4>
            <ul className="mt-1 divide-y divide-slate-800">
              {group.items.slice(0, VISIBLE_ITEMS).map((item, index) => (
                <li key={`${item.source || group.title}-${index}`} className="py-2">
                  <div className="break-words font-medium text-slate-200">{itemTitle(item)}</div>
                  <div className="text-xs leading-5 text-slate-500" title={item.rule_id || item.source}>
                    {itemMeta(item)}
                  </div>
                  <p className="mt-0.5 line-clamp-3 text-xs leading-5 text-slate-400">{item.excerpt}</p>
                </li>
              ))}
            </ul>
          </div>
        ))}

        {context && !unavailable && (
          <p className="text-xs leading-5 text-slate-500" title={context.decision_boundary}>
            Advisory only: it does not create, approve or apply anything.
          </p>
        )}
      </div>
    </DialogSection>
  );
}
