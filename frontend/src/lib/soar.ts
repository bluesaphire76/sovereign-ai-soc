/** Sent on window after a decision, so the menu badge updates at once. */
export const SOAR_ACTIVITY_CHANGED = "ai-soc:soar-activity-changed";

export type SoarSummary = {
  pending_alerts: number;
  pending_approvals: number;
  /** Everything an administrator should look at: the number in the menu. */
  attention_count: number;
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
