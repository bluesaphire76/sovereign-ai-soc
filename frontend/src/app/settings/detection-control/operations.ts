import { statusTone, type SocTone } from "@/lib/semantic-styles";

export type OperationItem = {
  id: string;
  source: string;
  native_id: string | number;
  type: string;
  name: string;
  description: string | null;
  rule_key: string;
  version_number: number | null;
  state: string;
  status: string;
  enabled: boolean;
  active: boolean;
  scope: string;
  scope_classification: string;
  scope_reasons: string[];
  matcher_kind: string;
  matcher_value: string;
  matcher_sha256: string | null;
  matcher_length: number;
  owner: string | null;
  source_system: string | null;
  business_reason: string | null;
  risk_note: string | null;
  expires_at: string | null;
  validation_status: string | null;
  validation_errors: Array<Record<string, unknown> | string>;
  validation_warnings: Array<Record<string, unknown> | string>;
  hit_count: number | null;
  hit_count_source: string;
  last_match_at: string | null;
  config_domain: string;
  affected_services: string[];
  restart_recommended: boolean;
  review_status: string;
  review_due: boolean;
  review_due_reasons?: string[];
  expired: boolean;
  reviewed_at: string | null;
  reviewed_by: string | null;
  review_notes: string | null;
  created_at: string | null;
  updated_at: string | null;
  metadata: Record<string, unknown>;
};

export type OperationsSummary = {
  total: number;
  active: number;
  inactive: number;
  review_due: number;
  expired: number;
  validation_failed: number;
  scope: Record<string, number>;
  types: Record<string, number>;
  statuses: Record<string, number>;
  stored_hit_count: number;
  last_match_at: string | null;
  affected_services: string[];
};

export type OperationsOverview = {
  summary: OperationsSummary;
  active_summary: OperationsSummary;
  top_review_items: OperationItem[];
  rbac: {
    role: string | null;
    can_preview: boolean;
    can_review: boolean;
    can_admin: boolean;
  };
  generated_at: string;
};

export type OperationsListResponse = {
  items: OperationItem[];
  summary: OperationsSummary;
  available_filters: {
    status: string[];
    scope_classification: string[];
    review_status: string[];
  };
  generated_at: string;
};

export function scopeTone(scope: string): SocTone {
  if (scope === "broad") return "warning";
  if (scope === "dangerously_broad") return "danger";
  return "neutral";
}

export function reviewTone(status: string): SocTone {
  if (status === "reviewed" || status === "risk_accepted") return "success";
  if (status === "expired") return "danger";
  if (["review_due", "needs_follow_up"].includes(status)) return "warning";
  return "neutral";
}

export function operationStateTone(state: string): SocTone {
  const normalized = state.toUpperCase();

  if (normalized === "FAILED_VALIDATION") return "danger";
  if (normalized === "ACTIVE") return "success";
  if (["DRAFT", "PROPOSED", "APPROVED"].includes(normalized)) return "neutral";
  return statusTone(state);
}
