import type { SocTone } from "@/lib/semantic-styles";
import type { Enforcement } from "./entries";
import { plainLabel, type ConfigDiff } from "./shared";

export type PolicyType = "DETECTION_RULE" | "NOISE_SUPPRESSION" | "EXCEPTION";
export type LifecycleState =
  | "DRAFT"
  | "PROPOSED"
  | "APPROVED"
  | "ACTIVE"
  | "DISABLED"
  | "SUPERSEDED"
  | "FAILED_VALIDATION"
  | "ROLLED_BACK"
  | "REJECTED";

export type ValidationFinding = {
  field: string;
  message: string;
};

export type LifecycleItem = {
  id: number;
  policy_type: PolicyType;
  rule_key: string;
  version_number: number;
  title: string;
  description: string | null;
  content_json: Record<string, unknown>;
  state: LifecycleState;
  created_by_user_id: number | null;
  created_by_username: string | null;
  updated_by_username: string | null;
  submitted_at: string | null;
  approved_at: string | null;
  rejected_at: string | null;
  rejection_reason: string | null;
  applied_at: string | null;
  disabled_at: string | null;
  disable_reason: string | null;
  superseded_by_item_id: number | null;
  cloned_from_item_id: number | null;
  related_config_version_id: number | null;
  validation_status: string;
  validation_errors: ValidationFinding[];
  validation_warnings: ValidationFinding[];
  expires_at: string | null;
  owner: string | null;
  business_reason: string | null;
  risk_note: string | null;
  source_system: string | null;
  config_domain: string;
  restart_recommended: boolean;
  enforcement: Enforcement;
  affected_services: string[];
  allowed_transitions: string[];
  created_at: string | null;
  updated_at: string | null;
};

export type LifecycleListResponse = {
  items: LifecycleItem[];
  summary: {
    total: number;
    validation_failed: number;
    restart_recommended: number;
    states: Record<string, number>;
  };
  states: LifecycleState[];
  policy_types: PolicyType[];
  source_systems: string[];
};

export type LifecycleHistoryResponse = {
  item_id: number;
  events: Array<{
    id: number;
    timestamp: string | null;
    actor: string | null;
    actor_role: string | null;
    action: string;
    from_state: string | null;
    to_state: string | null;
    comment: string | null;
    details: Record<string, unknown>;
  }>;
};

export type LifecycleMutationResponse = {
  item: LifecycleItem;
  validation?: {
    valid: boolean;
    validation_status: string;
    errors: ValidationFinding[];
    warnings: ValidationFinding[];
  };
  related_config_version_id?: number;
  related_config_version_number?: number;
  restart_recommended?: boolean;
  affected_services?: string[];
  message?: string;
};

/** History and diff belong to one item, so they are stored together with its id. */
export type LifecycleDetailData = {
  itemId: number;
  history: LifecycleHistoryResponse;
  diff: ConfigDiff;
};

export type LifecycleDraft = {
  policy_type: PolicyType;
  rule_key: string;
  title: string;
  description: string;
  business_reason: string;
  owner: string;
  source_system: string;
  scope: string;
  action: string;
  match_json: string;
  expires_at: string;
  risk_note: string;
  content_json: string;
};

export const POLICY_TYPES: PolicyType[] = ["NOISE_SUPPRESSION", "EXCEPTION", "DETECTION_RULE"];
export const SOURCE_SYSTEMS = ["WAZUH", "SURICATA", "AI_SOC", "DNS", "OTHER"];
export const LIFECYCLE_STATES: LifecycleState[] = [
  "DRAFT",
  "FAILED_VALIDATION",
  "PROPOSED",
  "APPROVED",
  "ACTIVE",
  "DISABLED",
  "SUPERSEDED",
  "REJECTED",
  "ROLLED_BACK",
];

type LifecycleStateView = { label: string; tone: SocTone; next: string };

export const LIFECYCLE_STATE_VIEW: Record<LifecycleState, LifecycleStateView> = {
  DRAFT: { label: "Draft", tone: "neutral", next: "Submit for approval" },
  FAILED_VALIDATION: {
    label: "Failed validation",
    tone: "danger",
    next: "Fix the findings and submit again",
  },
  PROPOSED: {
    label: "Waiting for approval",
    tone: "warning",
    next: "An administrator approves or rejects it",
  },
  APPROVED: { label: "Approved", tone: "warning", next: "An administrator applies it" },
  ACTIVE: { label: "Active", tone: "success", next: "None, it is in the active configuration" },
  DISABLED: { label: "Disabled", tone: "neutral", next: "Return it to draft to use it again" },
  SUPERSEDED: { label: "Replaced", tone: "neutral", next: "None, a newer version is active" },
  REJECTED: { label: "Rejected", tone: "neutral", next: "Return it to draft to change it" },
  ROLLED_BACK: { label: "Rolled back", tone: "neutral", next: "None" },
};

export function lifecycleStateView(state: string): LifecycleStateView {
  return (
    LIFECYCLE_STATE_VIEW[state as LifecycleState] ?? {
      label: plainLabel(state),
      tone: "neutral",
      next: "-",
    }
  );
}

export function emptyDraft(owner = ""): LifecycleDraft {
  const content = {
    source: "wazuh",
    match: {
      host: "HOST-NAME",
      rule_group: "pam,sudo",
    },
    action: "suppress",
    scope: "specific_host",
  };

  return {
    policy_type: "NOISE_SUPPRESSION",
    rule_key: "",
    title: "",
    description: "",
    business_reason: "",
    owner,
    source_system: "WAZUH",
    scope: "specific_host",
    action: "suppress",
    match_json: JSON.stringify(content.match, null, 2),
    expires_at: "",
    risk_note: "",
    content_json: JSON.stringify(content, null, 2),
  };
}

function dateInputValue(value: string | null | undefined) {
  if (!value) return "";

  try {
    return new Date(value).toISOString().slice(0, 10);
  } catch {
    return "";
  }
}

export function draftFromItem(item: LifecycleItem): LifecycleDraft {
  const content = item.content_json || {};
  const match = content.match && typeof content.match === "object" ? content.match : {};

  return {
    policy_type: item.policy_type,
    rule_key: item.rule_key,
    title: item.title,
    description: item.description || "",
    business_reason: item.business_reason || "",
    owner: item.owner || "",
    source_system: item.source_system || "OTHER",
    scope: typeof content.scope === "string" ? content.scope : "",
    action: typeof content.action === "string" ? content.action : "suppress",
    match_json: JSON.stringify(match, null, 2),
    expires_at: dateInputValue(item.expires_at),
    risk_note: item.risk_note || "",
    content_json: JSON.stringify(content, null, 2),
  };
}

function parseJsonObject(value: string, label: string) {
  let parsed: unknown;

  try {
    parsed = JSON.parse(value || "{}");
  } catch (err) {
    throw new Error(
      `${label} is not valid JSON${err instanceof Error ? `: ${err.message}` : ""}`
    );
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object`);
  }

  return parsed as Record<string, unknown>;
}

/** The request body of a draft. Throws a readable error when one of the JSON fields is broken. */
export function draftPayload(form: LifecycleDraft) {
  const content = parseJsonObject(form.content_json, "Full content");
  const match = parseJsonObject(form.match_json, "Match criteria");

  return {
    policy_type: form.policy_type,
    rule_key: form.rule_key || undefined,
    title: form.title,
    description: form.description,
    business_reason: form.business_reason,
    owner: form.owner,
    source_system: form.source_system,
    expires_at: form.expires_at || undefined,
    risk_note: form.risk_note,
    content_json: {
      ...content,
      source: form.source_system.toLowerCase(),
      source_system: form.source_system,
      scope: form.scope,
      action: form.action,
      match,
    },
  };
}
