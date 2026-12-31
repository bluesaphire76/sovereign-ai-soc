import type { SocTone } from "@/lib/semantic-styles";

/** Sent on window after a decision, so the menu badge updates at once. */
export const SOAR_ACTIVITY_CHANGED = "ai-soc:soar-activity-changed";

export type SoarExecutorState = {
  status: "OK" | "SILENT" | "NOT_INSTALLED";
  last_seen_at: string | null;
};

export type SoarSummary = {
  pending_alerts: number;
  pending_approvals: number;
  action_problems: number;
  /** Devices whose key an administrator has to confirm. */
  device_decisions: number;
  /** Everything an administrator should look at: the number in the menu. */
  attention_count: number;
  /** Null without devices: there is nothing to execute. */
  executor: SoarExecutorState | null;
  alert_pipeline: {
    status: "OK" | "SILENT" | "NOT_CONFIGURED";
    last_heartbeat_at: string | null;
  };
};

export type SoarAlert = {
  id: number;
  alert_name: string;
  severity: "CRITICAL" | "WARNING" | "INFO";
  service: string | null;
  status: "FIRING" | "RESOLVED";
  summary: string | null;
  description: string | null;
  occurrences: number;
  first_started_at: string;
  last_started_at: string;
  resolved_at: string | null;
  validated_by_username: string | null;
  validated_at: string | null;
  validation_note: string | null;
};

export type SoarSkill = {
  key: string;
  title: string;
  description: string;
  login: "ssh_key" | "ssh_password" | "api_token";
  port: number;
  username: string | null;
  enabled: boolean;
  tested_on: string | null;
  downloads_list: boolean;
  reads: string[];
  actions: {
    key: string;
    title: string;
    description: string;
    ends: string;
    risk: string;
    max_active: number;
    minutes: { min: number; max: number; default: number };
  }[];
};

export type SoarDevice = {
  id: number;
  name: string;
  skill: string;
  skill_title: string;
  address: string;
  port: number;
  username: string | null;
  enabled: boolean;
  actions_enabled: boolean;
  status: "NEW" | "CONFIRM" | "OK" | "ERROR" | "CHANGED";
  status_detail: string | null;
  identity: string | null;
  identity_seen: string | null;
  facts: { name: string | null; model: string | null; version: string | null };
  last_checked_at: string | null;
  last_ok_at: string | null;
  downloads_list: boolean;
  list_read_at: string | null;
  checking: boolean;
};

export type SoarDevices = {
  items: SoarDevice[];
  executor: SoarExecutorState;
  protected: { network: string; reason: string }[];
  protected_error: string | null;
};

export type SoarActionState =
  | "REQUESTED"
  | "APPROVED"
  | "APPLYING"
  | "ACTIVE"
  | "ENDING"
  | "ENDED"
  | "FAILED"
  | "REJECTED"
  | "CANCELLED";

export type SoarAction = {
  id: number;
  device_name: string;
  title: string;
  ends: string | null;
  risk: string;
  target: string;
  minutes: number;
  reason: string;
  incident_id: number | null;
  requested_via: "WEB" | "MCP";
  requested_by_username: string | null;
  requested_at: string;
  state: SoarActionState;
  problem: string | null;
  /** The SOC tried to end it and could not: an administrator can close it by hand. */
  closable: boolean;
  outcome: string | null;
  dry_run: { ok: boolean; steps: string[]; problems: string[]; warnings: string[] } | null;
  dry_run_at: string | null;
  approval_obstacle: string | null;
  decided_by_username: string | null;
  decided_at: string | null;
  expires_at: string | null;
  verified_at: string | null;
  closed_at: string | null;
};

export const ACTION_STATES: Record<SoarActionState, { label: string; tone: SocTone }> = {
  REQUESTED: { label: "Waits for approval", tone: "warning" },
  APPROVED: { label: "Approved", tone: "primary" },
  APPLYING: { label: "Starting", tone: "primary" },
  ACTIVE: { label: "In force", tone: "success" },
  ENDING: { label: "Ending", tone: "primary" },
  ENDED: { label: "Ended", tone: "neutral" },
  FAILED: { label: "Failed", tone: "danger" },
  REJECTED: { label: "Rejected", tone: "neutral" },
  CANCELLED: { label: "Cancelled", tone: "neutral" },
};

/** The executor is working on it: its state changes within seconds. */
export function isMoving(action: SoarAction) {
  return (
    action.state === "APPROVED" ||
    action.state === "APPLYING" ||
    action.state === "ENDING" ||
    (action.state === "REQUESTED" && !action.dry_run_at)
  );
}

/** "45 min", "1 h", "2 h 30 min". */
export function minutesLabel(minutes: number) {
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  return [hours > 0 && `${hours} h`, (rest > 0 || hours === 0) && `${rest} min`].filter(Boolean).join(" ");
}

/** The time left until a date, as in "ends in 42 min". */
export function timeLeft(value: string) {
  const minutes = Math.ceil((new Date(value).getTime() - Date.now()) / 60_000);
  return minutes > 0 ? `in ${minutesLabel(minutes)}` : "now";
}
