import type { SocTone } from "@/lib/semantic-styles";

/** A case as returned by GET /cases, shared by the list and the board. */
export type QueueCase = {
  id: number;
  group_key: string;
  title: string;
  status: string | null;
  severity: string | null;
  agent: string | null;
  correlation_type: string | null;
  risk_score: number | null;
  updated_at: string | null;
  incident_count: number;
  owner: string | null;
  assignee: string | null;
  sla_due_at: string | null;
  sla_status: string | null;
  sla_breach_risk: string | null;
  severity_review: string | null;
  status_reason: string | null;

  action_count: number | null;
  open_action_count: number | null;

  has_ai_analysis: boolean | null;

  has_closure_checklist: boolean | null;
  ready_to_close: boolean | null;
  closure_missing_count: number | null;
  closure_decision: string | null;
  final_severity: string | null;

  queue_flags: string[] | null;
  is_demo?: boolean;
  demo_origin?: "seed" | null;
};

export type QueueCasesResponse = {
  items: QueueCase[];
  page: number;
  limit: number;
  total: number;
  total_pages: number;
};

const TERMINAL_STATUSES = new Set(["CLOSED", "FALSE_POSITIVE"]);

export function isOpenCase(item: QueueCase) {
  return !TERMINAL_STATUSES.has(item.status ?? "OPEN");
}

/** The analyst's review wins over the severity computed at creation. */
export function caseSeverity(item: QueueCase) {
  return item.severity_review ?? item.final_severity ?? item.severity ?? "LOW";
}

export function isHighSeverityCase(item: QueueCase) {
  return ["CRITICAL", "HIGH"].includes(caseSeverity(item));
}

function operationalPriority(item: QueueCase) {
  const open = isOpenCase(item);
  const severity = caseSeverity(item);
  let score = 0;

  if (item.sla_status === "BREACHED") score += 1000;
  if (item.status === "ESCALATED") score += 800;
  if (item.sla_breach_risk === "HIGH") score += 650;
  if (severity === "CRITICAL") score += 600;
  if (severity === "HIGH") score += 400;
  if (item.sla_breach_risk === "MEDIUM") score += 300;
  if ((item.open_action_count ?? 0) > 0) score += 250;
  if (open && !item.has_ai_analysis) score += 180;
  if (open && !item.has_closure_checklist) score += 140;
  if (open && !item.owner) score += 100;
  if (open && !item.assignee) score += 95;
  if (open && item.ready_to_close) score += 90;

  return score + (item.risk_score ?? 0) + Math.min(item.incident_count ?? 0, 100);
}

/** Most urgent first; ties go to the most recently updated case. */
export function compareCaseUrgency(a: QueueCase, b: QueueCase) {
  return (
    operationalPriority(b) - operationalPriority(a) ||
    new Date(b.updated_at ?? 0).getTime() - new Date(a.updated_at ?? 0).getTime()
  );
}

export function caseMatchesSearch(item: QueueCase, query: string) {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;

  return [
    `#${item.id}`,
    item.title,
    item.group_key,
    item.agent,
    item.correlation_type,
    item.owner,
    item.assignee,
    item.status,
    item.severity,
    item.severity_review,
    item.final_severity,
    item.status_reason,
    item.closure_decision,
    item.sla_breach_risk,
    item.queue_flags?.join(" "),
  ]
    .join(" ")
    .toLowerCase()
    .includes(needle);
}

export type CaseAttention = { label: string; tone: SocTone };

/** What stops the case from moving on, most urgent first. Empty when closed. */
export function caseAttention(item: QueueCase): CaseAttention[] {
  if (!isOpenCase(item)) return [];

  const openActions = item.open_action_count ?? 0;
  const missing = item.closure_missing_count ?? 0;
  const result: CaseAttention[] = [];

  if (item.sla_status === "BREACHED") result.push({ label: "SLA breached", tone: "danger" });
  else if (item.sla_breach_risk === "HIGH") result.push({ label: "SLA due within 4 h", tone: "danger" });
  else if (item.sla_breach_risk === "MEDIUM") result.push({ label: "SLA due within 24 h", tone: "warning" });

  if (!item.owner) result.push({ label: "No owner", tone: "warning" });
  if (!item.assignee) result.push({ label: "No assignee", tone: "warning" });
  if (!item.has_ai_analysis) result.push({ label: "No AI analysis", tone: "neutral" });

  if (openActions > 0) {
    result.push({ label: `${openActions} open action${openActions === 1 ? "" : "s"}`, tone: "neutral" });
  }

  if (item.ready_to_close) result.push({ label: "Ready to close", tone: "success" });
  else if (!item.has_closure_checklist) result.push({ label: "Closure checklist not started", tone: "neutral" });
  else if (missing > 0) {
    result.push({ label: `${missing} closure item${missing === 1 ? "" : "s"} missing`, tone: "neutral" });
  }

  return result;
}
