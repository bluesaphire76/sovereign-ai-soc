import { humanizeLabel } from "@/lib/format";
import type { SocTone } from "@/lib/semantic-styles";
import { csvToList, type ProviderConfig } from "../ai-providers/provider-model";

export type FeaturePolicy = {
  feature_key: string;
  display_name: string;
  description: string;
  mode: string;
  allowed_provider_keys: string[];
  allowed_roles: string[];
  require_confirmation: boolean;
  payload_preview_enabled: boolean;
  store_payload_hash: boolean;
  store_redacted_preview: boolean;
  allow_raw_telemetry: boolean;
  allow_personal_data: boolean;
  audit_level: string;
  updated_at: string | null;
  updated_by: string | null;
  update_reason: string | null;
};

export type PoliciesResponse = {
  global_defaults: Record<string, unknown>;
  data_classes: string[];
  policy_modes: string[];
  features: FeaturePolicy[];
};

export type DecisionRow = {
  id: number;
  event_type: string;
  outcome: string;
  actor_username: string | null;
  actor_role: string | null;
  target_id: string | null;
  created_at: string | null;
  details: {
    feature_key?: string;
    provider_key?: string;
    external?: boolean;
    mode?: string;
    allowed?: boolean;
    action?: string;
    reason?: string | null;
    redaction_applied?: boolean;
    payload_hash?: string | null;
  };
};

export type PolicyDraft = {
  mode: string;
  allowed_provider_keys: string;
  allowed_roles: string;
  require_confirmation: boolean;
  payload_preview_enabled: boolean;
  store_payload_hash: boolean;
  store_redacted_preview: boolean;
  allow_raw_telemetry: boolean;
  allow_personal_data: boolean;
  audit_level: string;
  reason: string;
  /** updated_at of the policy when editing started, to notice a change by someone else. */
  base_updated_at: string | null;
};

/** The part of a policy that decides what can leave the network. */
export type PolicyRules = Pick<
  FeaturePolicy,
  | "mode"
  | "allowed_provider_keys"
  | "allowed_roles"
  | "require_confirmation"
  | "allow_raw_telemetry"
  | "allow_personal_data"
>;

type ModeDetail = {
  label: string;
  short: string;
  summary: string;
  tone: SocTone;
  /** False only when the backend refuses every external provider in this mode. */
  external: boolean;
};

const MODE_DETAILS: Record<string, ModeDetail> = {
  LOCAL_ONLY: {
    label: "Local only",
    short: "Local AI only",
    summary: "Data goes only to local AI providers.",
    tone: "success",
    external: false,
  },
  METADATA_ONLY: {
    label: "Metadata only",
    short: "External: metadata only",
    summary:
      "External providers may receive counts, message roles and field names, but no alert, case or evidence content.",
    tone: "low",
    external: true,
  },
  REDACTED_CONTEXT: {
    label: "Redacted context",
    short: "External: redacted content",
    summary:
      "External providers may receive the content. Detected secrets, personal data, IP addresses, host names, file paths and raw telemetry are replaced by markers.",
    tone: "medium",
    external: true,
  },
  FULL_CONTEXT_ADMIN_ONLY: {
    label: "Full context, admins only",
    short: "External: full content, admins",
    summary:
      "When an admin uses the feature, external providers may receive the full content. Only detected secrets and credentials are removed.",
    tone: "high",
    external: true,
  },
  EXTERNAL_AI_DISABLED: {
    label: "External AI blocked",
    short: "Local AI only",
    summary: "External providers are refused for this feature. Local AI providers still work.",
    tone: "success",
    external: false,
  },
  FEATURE_DISABLED: {
    label: "AI off",
    short: "AI off",
    summary: "No AI provider, local or external, is used for this feature.",
    tone: "muted",
    external: false,
  },
  CUSTOM_ALLOWLIST: {
    label: "Custom allowlist",
    short: "External: redacted content",
    summary:
      "Reserved for rules per field, which do not exist yet. Today external providers may receive the same data as with Redacted context.",
    tone: "medium",
    external: true,
  },
};

const PRIMARY_MODE_ORDER = [
  "LOCAL_ONLY",
  "METADATA_ONLY",
  "REDACTED_CONTEXT",
  "FULL_CONTEXT_ADMIN_ONLY",
  "EXTERNAL_AI_DISABLED",
  "FEATURE_DISABLED",
];

export function modeDetail(mode: string | null | undefined): ModeDetail {
  return (
    MODE_DETAILS[String(mode || "").toUpperCase()] ?? {
      label: humanizeLabel(mode, "Unknown"),
      short: "External: not known",
      summary: "This page does not know this mode. Assume that data may go to external providers.",
      tone: "high",
      external: true,
    }
  );
}

export function orderedModes(available: string[]) {
  const primary = PRIMARY_MODE_ORDER.filter((mode) => available.includes(mode));
  const rest = available.filter((mode) => !PRIMARY_MODE_ORDER.includes(mode)).sort();
  return [...primary, ...rest];
}

export const ROLE_OPTIONS = ["ADMIN", "ANALYST", "VIEWER", "SYSTEM"];

export function roleLabel(role: string) {
  return role === "SYSTEM" ? "System (background jobs)" : humanizeLabel(role);
}

const FEATURE_GROUPS = [
  "Incident response",
  "Cases and reporting",
  "Detection and remediation",
  "System automation",
] as const;

function featureGroup(policy: FeaturePolicy): (typeof FEATURE_GROUPS)[number] {
  const key = policy.feature_key;
  if (key.startsWith("incident_")) return "Incident response";
  if (key.startsWith("case_") || key.includes("report") || key.includes("executive")) {
    return "Cases and reporting";
  }
  if (key.includes("detection") || key.includes("remediation") || key.includes("how_to")) {
    return "Detection and remediation";
  }
  return "System automation";
}

export function groupFeatures(features: FeaturePolicy[]) {
  return FEATURE_GROUPS.map((label) => ({
    label,
    items: features.filter((policy) => featureGroup(policy) === label),
  })).filter((group) => group.items.length > 0);
}

export function policyToDraft(policy: FeaturePolicy): PolicyDraft {
  return {
    mode: policy.mode,
    allowed_provider_keys: policy.allowed_provider_keys.join(", "),
    allowed_roles: policy.allowed_roles.join(", "),
    require_confirmation: policy.require_confirmation,
    payload_preview_enabled: policy.payload_preview_enabled,
    store_payload_hash: policy.store_payload_hash,
    store_redacted_preview: policy.store_redacted_preview,
    allow_raw_telemetry: policy.allow_raw_telemetry,
    allow_personal_data: policy.allow_personal_data,
    audit_level: policy.audit_level,
    reason: "",
    base_updated_at: policy.updated_at,
  };
}

export function draftToUpdate(draft: PolicyDraft) {
  return {
    mode: draft.mode,
    allowed_provider_keys: csvToList(draft.allowed_provider_keys),
    allowed_roles: csvToList(draft.allowed_roles).map((role) => role.toUpperCase()),
    require_confirmation: draft.require_confirmation,
    payload_preview_enabled: draft.payload_preview_enabled,
    store_payload_hash: draft.store_payload_hash,
    store_redacted_preview: draft.store_redacted_preview,
    allow_raw_telemetry: draft.allow_raw_telemetry,
    allow_personal_data: draft.allow_personal_data,
    audit_level: draft.audit_level,
    reason: draft.reason,
  };
}

export function setCsvMembership(value: string, item: string, enabled: boolean) {
  const current = new Set(csvToList(value));
  if (enabled) current.add(item);
  else current.delete(item);
  return Array.from(current).join(", ");
}

export function providerName(providers: ProviderConfig[], key: string | null | undefined) {
  if (!key) return "-";
  return providers.find((provider) => provider.key === key)?.display_name ?? key;
}

export function providersText(keys: string[], providers: ProviderConfig[]) {
  if (keys.length === 0) return "Any external provider";
  return keys.map((key) => providerName(providers, key)).join(", ");
}

export function rolesText(roles: string[]) {
  // The backend applies these two roles when a policy is saved without any.
  return (roles.length > 0 ? roles : ["ADMIN", "ANALYST"]).map(roleLabel).join(", ");
}

/** What the options of a policy take out of its redaction; null when nothing. */
function redactionException(rules: PolicyRules) {
  const mode = String(rules.mode || "").toUpperCase();
  if (mode !== "REDACTED_CONTEXT" && mode !== "CUSTOM_ALLOWLIST") return null;

  // The backend passes allowed raw telemetry through untouched, nested secrets included.
  if (rules.allow_raw_telemetry) {
    return rules.allow_personal_data
      ? "raw telemetry and personal data are not redacted, and secrets inside raw telemetry are sent too"
      : "raw telemetry is not redacted, and secrets inside it are sent too";
  }
  return rules.allow_personal_data ? "personal data is not redacted" : null;
}

/** Where the data of a feature may go, in a few words, with a colour for the risk. */
export function policyReach(rules: PolicyRules): { short: string; tone: SocTone } {
  if (redactionException(rules)) {
    return { short: "External: partly redacted content", tone: "high" };
  }
  const { short, tone } = modeDetail(rules.mode);
  return { short, tone };
}

/** The summary of the mode, corrected for options that weaken its redaction. */
export function policySummary(rules: PolicyRules) {
  const exception = redactionException(rules);
  return exception
    ? `External providers may receive partly redacted content: ${exception}.`
    : modeDetail(rules.mode).summary;
}

/** What an external provider may receive under these rules, in one sentence. */
export function dataAllowedOut(rules: PolicyRules) {
  const mode = String(rules.mode || "").toUpperCase();
  if (!modeDetail(mode).external) return "Nothing.";
  if (mode === "METADATA_ONLY") return "Only counts, message roles and field names.";
  if (mode === "FULL_CONTEXT_ADMIN_ONLY") {
    return "Everything except detected secrets and credentials, including personal data, IP addresses, host names and raw telemetry.";
  }

  const exception = redactionException(rules);
  return exception
    ? `Partly redacted content: ${exception}.`
    : "Redacted content, without raw telemetry and personal data.";
}

const CHANGE_LABELS = {
  mode: "Data may go to",
  allowed_provider_keys: "External providers",
  allowed_roles: "Roles",
  require_confirmation: "Confirmation",
  allow_raw_telemetry: "Raw telemetry",
  allow_personal_data: "Personal data",
  store_payload_hash: "Payload hash",
  store_redacted_preview: "Redacted preview",
  payload_preview_enabled: "Payload preview",
} as const;

type ChangeKey = keyof typeof CHANGE_LABELS;

const ON_OFF_WORDS: Partial<Record<ChangeKey, [string, string]>> = {
  require_confirmation: ["required", "not required"],
  allow_raw_telemetry: ["allowed", "not allowed"],
  allow_personal_data: ["allowed", "not allowed"],
  store_payload_hash: ["stored", "not stored"],
  store_redacted_preview: ["stored", "not stored"],
  payload_preview_enabled: ["on", "off"],
};

/** The fields of a policy that a draft changes, with the old and the new value in words. */
export function policyChanges(
  policy: FeaturePolicy,
  draft: PolicyDraft,
  providers: ProviderConfig[]
) {
  const next = draftToUpdate(draft);

  function text(key: ChangeKey, source: Pick<FeaturePolicy, ChangeKey>) {
    if (key === "mode") return modeDetail(source.mode).label;
    if (key === "allowed_provider_keys") {
      return providersText([...source.allowed_provider_keys].sort(), providers);
    }
    if (key === "allowed_roles") return rolesText([...source.allowed_roles].sort());
    const [on, off] = ON_OFF_WORDS[key] ?? ["on", "off"];
    return source[key] ? on : off;
  }

  return (Object.keys(CHANGE_LABELS) as ChangeKey[])
    .map((key) => ({ label: CHANGE_LABELS[key], from: text(key, policy), to: text(key, next) }))
    .filter((change) => change.from !== change.to);
}

const REASON_LABELS: Record<string, string> = {
  FeatureDisabled: "AI is off for this feature",
  ExternalProvidersGloballyDisabled: "External providers are switched off",
  ExternalAiDisabledByPolicy: "The policy allows only local AI",
  ExternalAiDisabledByFeaturePolicy: "The policy allows only local AI",
  ProviderNotAllowedByPolicy: "The policy does not allow this provider",
  RoleNotAllowedByPolicy: "The policy does not allow this role",
  SystemActorNotAllowedByPolicy: "The policy does not allow background jobs",
  FullContextRequiresAdmin: "Full context is only for admins",
  ConfirmationRequired: "The user must confirm first",
};

/** Decision reasons are codes; the reason of a policy change is free text. */
export function reasonLabel(reason: string) {
  return REASON_LABELS[reason] ?? reason;
}

const ACTION_LABELS: Record<string, string> = {
  allow_local: "Use the local provider",
  allow_external: "Send to the external provider",
  deny: "Block",
  deny_external_use_local: "Block external, use local AI",
  deny_external_requires_confirmation: "Block until the user confirms",
};

export function actionLabel(action: string | null | undefined) {
  return ACTION_LABELS[action ?? ""] ?? humanizeLabel(action);
}
