import type { SocTone } from "@/lib/semantic-styles";
import { statusTone } from "@/lib/semantic-styles";
import { plainLabel } from "./shared";

export type InventoryItem = {
  id: string;
  name: string;
  type: string;
  source: string;
  scope: string;
  target: string;
  status: string;
  managed: boolean;
  requires_reload: boolean;
  last_seen: string | null;
  description: string;
  reason: string;
  metadata?: Record<string, unknown>;
};

export type DetectionControlInventory = {
  summary: {
    total_items: number;
    total_rules: number;
    active_rules: number;
    disabled_rules: number;
    exceptions: number;
    telemetry_sources: number;
    policies: number;
    service_controls: number;
    managed_items: number;
    unmanaged_items: number;
    pending_review: number;
    read_only: boolean;
    generated_at: string;
  };
  rules: InventoryItem[];
  exceptions: InventoryItem[];
  telemetry_sources: InventoryItem[];
  policies: InventoryItem[];
  service_controls: InventoryItem[];
};

export type RuleType =
  | "NOISE_SUPPRESSION"
  | "EXCEPTION"
  | "DETECTION_RULE"
  | "SOURCE_POLICY"
  | "TELEMETRY_SOURCE"
  | "SERVICE_CONTROL";

export type MatcherKind = "CONTAINS" | "EXACT" | "REGEX" | "JSON" | "YAML";

export type ManagedRule = {
  id: string;
  name: string;
  type: RuleType;
  status: string;
  scope: string;
  matcher_kind: MatcherKind;
  matcher_value: string;
  reason: string;
  owner: string;
  enabled: boolean;
  description: string | null;
  created_at: string | null;
  updated_at: string | null;
  created_by: string | null;
  updated_by: string | null;
  last_validation_status: string | null;
  last_validation_message: string | null;
  metadata?: Record<string, unknown>;
  requires_apply: boolean;
  affected_service: string | null;
  restart_note: string;
};

export type ManagedRulesResponse = {
  items: ManagedRule[];
  summary: {
    total: number;
    active: number;
    disabled: number;
    failed_validation: number;
    generated_at: string;
    restart_orchestration: string;
  };
  rbac: {
    role: string;
    can_write: boolean;
  };
};

export type ConfigDomain =
  | "noise_suppression"
  | "exceptions"
  | "detection_rules"
  | "source_controls";

export type ValidationResult = {
  valid: boolean;
  severity: "OK" | "WARNING" | "ERROR" | string;
  messages: string[];
  warnings: string[];
};

export type InventoryCategory = "rules" | "exceptions" | "sources" | "policies" | "services";

export type RuleFormState = {
  name: string;
  type: RuleType;
  scope: string;
  matcher_kind: MatcherKind;
  matcher_value: string;
  reason: string;
  owner: string;
  enabled: boolean;
  description: string;
  metadata: Record<string, unknown>;
};

/**
 * One line of the inventory: something found in the repository or the runtime
 * (`item`), the entry that manages it (`rule`), or an entry that stands alone.
 */
export type EntryRow = {
  key: string;
  category: InventoryCategory;
  item: InventoryItem | null;
  rule: ManagedRule | null;
  name: string;
  type: string;
  source: string | null;
  scope: string;
  status: string;
  active: boolean;
  disabled: boolean;
  failed: boolean;
  searchText: string;
};

export type EntryStatusFilter = "all" | "active" | "disabled" | "failed";
export type EntryOriginFilter = "all" | "managed" | "discovered";

export type EntryFilters = {
  category: InventoryCategory | "all";
  status: EntryStatusFilter;
  origin: EntryOriginFilter;
  search: string;
};

export const DEFAULT_ENTRY_FILTERS: EntryFilters = {
  category: "all",
  status: "all",
  origin: "all",
  search: "",
};

export const RULE_TYPES: RuleType[] = [
  "NOISE_SUPPRESSION",
  "EXCEPTION",
  "DETECTION_RULE",
  "SOURCE_POLICY",
  "TELEMETRY_SOURCE",
  "SERVICE_CONTROL",
];

export const MATCHER_KINDS: Array<{ value: MatcherKind; label: string; hint: string }> = [
  {
    value: "CONTAINS",
    label: "Contains",
    hint: "Text that appears inside any value of the alert, for example in the log line.",
  },
  {
    value: "EXACT",
    label: "Exact text",
    hint: "One whole value of the alert, for example the full rule description.",
  },
  {
    value: "REGEX",
    label: "Regular expression",
    hint: "Tried on each value of the alert. Upper and lower case are the same. An expression that takes too long is skipped.",
  },
  {
    value: "JSON",
    label: "Alert fields (JSON)",
    hint: 'The safest choice. All fields must match, for example {"rule_id": "60602", "host": "PC-01", "level_max": 9}. A list means any of its values.',
  },
  {
    value: "YAML",
    label: "Alert fields (YAML)",
    hint: "Like JSON: all fields must match, and a list means any of its values.",
  },
];

/** Who acts on the entries of a configuration area. */
export type Enforcement = "worker" | "record_only";

export function enforcementText(enforcement: Enforcement) {
  return enforcement === "worker"
    ? "Applied by the AI SOC worker, without a restart"
    : "Record only: deploy it in Wazuh or Suricata";
}

export function effectText(enforcement: Enforcement) {
  return enforcement === "worker"
    ? "The worker uses it from its next check, without a restart."
    : "This area is a record: make the same change in Wazuh or Suricata yourself.";
}

export const CONFIG_DOMAINS: ConfigDomain[] = [
  "noise_suppression",
  "exceptions",
  "detection_rules",
  "source_controls",
];

export const CONFIG_DOMAIN_LABELS: Record<ConfigDomain, string> = {
  noise_suppression: "Noise suppression",
  exceptions: "Exceptions",
  detection_rules: "Detection rules",
  source_controls: "Source controls",
};

export function matcherKindLabel(kind: string) {
  return MATCHER_KINDS.find((item) => item.value === kind)?.label ?? plainLabel(kind);
}

export function emptyForm(owner = ""): RuleFormState {
  return {
    name: "",
    type: "NOISE_SUPPRESSION",
    scope: "",
    matcher_kind: "CONTAINS",
    matcher_value: "",
    reason: "",
    owner,
    enabled: true,
    description: "",
    metadata: {},
  };
}

/** The incident fields an exception is drafted from (GET /incidents/{id}). */
export type IncidentForException = {
  id: number;
  agent: string | null;
  rule: string | null;
  level: number | null;
  raw_alert: string | null;
};

/** The query parameter the incident page uses to open a prefilled exception. */
export const EXCEPTION_FROM_INCIDENT_PARAM = "exception_from_incident";

function textOf(value: unknown) {
  return typeof value === "string" || typeof value === "number" ? String(value).trim() : "";
}

/**
 * A draft exception that keeps alerts like the one of an incident from opening
 * new incidents: the same Wazuh rule on the same host. Nothing is saved until an
 * administrator completes the reason and saves the entry, and the worker uses it
 * only after a new Exceptions version is applied.
 */
export function incidentExceptionForm(incident: IncidentForException, owner: string): RuleFormState {
  let alert: Record<string, unknown> = {};

  try {
    const parsed: unknown = JSON.parse(incident.raw_alert || "{}");
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) alert = parsed as Record<string, unknown>;
  } catch {
    // A missing or malformed raw alert leaves the stored columns.
  }

  const rule = (alert.rule && typeof alert.rule === "object" ? alert.rule : {}) as Record<string, unknown>;
  const agent = (alert.agent && typeof alert.agent === "object" ? alert.agent : {}) as Record<string, unknown>;
  const ruleId = textOf(rule.id);
  const host = textOf(agent.name) || textOf(incident.agent);
  const description = textOf(rule.description) || textOf(incident.rule);
  const criteria: Record<string, string> = {};

  if (ruleId) criteria.rule_id = ruleId;
  else if (description) criteria.rule_description = description;
  if (host) criteria.host = host;

  const subject = description || (ruleId ? `rule ${ruleId}` : `incident #${incident.id}`);

  return {
    name: `Exception: ${subject}${host ? ` on ${host}` : ""}`.slice(0, 200),
    type: "EXCEPTION",
    scope: host ? `host:${host}` : "",
    matcher_kind: "JSON",
    matcher_value: JSON.stringify(criteria, null, 2),
    reason: `False positive confirmed on incident #${incident.id}: `,
    owner,
    enabled: true,
    description: `Drafted from incident #${incident.id}${
      incident.level !== null && incident.level !== undefined ? ` (Wazuh level ${incident.level})` : ""
    }. Narrow the fields if only part of these alerts is expected.`,
    metadata: { source_incident_id: incident.id },
  };
}

export function ruleForm(rule: ManagedRule): RuleFormState {
  return {
    name: rule.name,
    type: rule.type,
    scope: rule.scope,
    matcher_kind: rule.matcher_kind,
    matcher_value: rule.matcher_value,
    reason: rule.reason,
    owner: rule.owner,
    enabled: rule.enabled,
    description: rule.description || "",
    metadata: rule.metadata || {},
  };
}

export function rulePayload(form: RuleFormState) {
  return {
    name: form.name,
    type: form.type,
    status: form.enabled ? "ACTIVE" : "DISABLED",
    scope: form.scope,
    matcher_kind: form.matcher_kind,
    matcher_value: form.matcher_value,
    reason: form.reason,
    owner: form.owner,
    enabled: form.enabled,
    description: form.description,
    metadata: form.metadata,
  };
}

/** The last stored validation of an entry, in the shape of a fresh result. */
export function storedValidation(rule: ManagedRule): ValidationResult | null {
  if (!rule.last_validation_status) return null;

  const message = rule.last_validation_message;

  return {
    valid: rule.last_validation_status !== "ERROR",
    severity: rule.last_validation_status,
    messages: rule.last_validation_status === "ERROR" && message ? [message] : [],
    warnings: rule.last_validation_status === "WARNING" && message ? [message] : [],
  };
}

function managedInventoryId(rule: ManagedRule) {
  const value = rule.metadata?.inventory_id;

  return typeof value === "string" ? value : null;
}

function categoryForManagedRule(rule: ManagedRule): InventoryCategory {
  const metadataCategory = rule.metadata?.inventory_category;

  if (
    metadataCategory === "rules" ||
    metadataCategory === "exceptions" ||
    metadataCategory === "sources" ||
    metadataCategory === "policies" ||
    metadataCategory === "services"
  ) {
    return metadataCategory;
  }

  if (rule.type === "DETECTION_RULE") return "rules";
  if (rule.type === "EXCEPTION" || rule.type === "NOISE_SUPPRESSION") return "exceptions";
  if (rule.type === "TELEMETRY_SOURCE") return "sources";
  if (rule.type === "SERVICE_CONTROL") return "services";

  return "policies";
}

export function domainForManagedRule(rule: Pick<ManagedRule, "type">): ConfigDomain {
  if (rule.type === "NOISE_SUPPRESSION") return "noise_suppression";
  if (rule.type === "EXCEPTION") return "exceptions";
  if (rule.type === "DETECTION_RULE") return "detection_rules";

  return "source_controls";
}

function versionPayloadItem(rule: ManagedRule) {
  return {
    id: rule.id,
    name: rule.name,
    type: rule.type,
    status: rule.status,
    scope: rule.scope,
    matcher_kind: rule.matcher_kind,
    matcher_value: rule.matcher_value,
    reason: rule.reason,
    owner: rule.owner,
    enabled: rule.enabled,
    description: rule.description,
    metadata: rule.metadata || {},
  };
}

export function proposedConfigItems(domain: ConfigDomain, rules: ManagedRule[]) {
  return rules
    .filter((rule) => domainForManagedRule(rule) === domain)
    .map(versionPayloadItem);
}

function typeForInventoryItem(item: InventoryItem, category: InventoryCategory): RuleType {
  if (category === "rules") return "DETECTION_RULE";
  if (category === "exceptions") return "EXCEPTION";
  if (category === "sources") return "TELEMETRY_SOURCE";
  if (category === "services") return "SERVICE_CONTROL";

  if (item.type.includes("NOISE_SUPPRESSION")) return "NOISE_SUPPRESSION";

  return "SOURCE_POLICY";
}

function enabledForInventoryItem(item: InventoryItem) {
  return ["ACTIVE", "OK"].includes(item.status.toUpperCase());
}

export function inventoryItemForm(
  item: InventoryItem,
  category: InventoryCategory,
  owner: string
): RuleFormState {
  return {
    name: item.name,
    type: typeForInventoryItem(item, category),
    scope: item.scope || "global",
    matcher_kind: "EXACT",
    matcher_value: item.target || item.id,
    reason: item.reason || item.description || "Managed from Detection Control inventory.",
    owner,
    enabled: enabledForInventoryItem(item),
    description: item.description || "",
    metadata: {
      inventory_id: item.id,
      inventory_category: category,
      inventory_type: item.type,
      inventory_source: item.source,
      inventory_target: item.target,
    },
  };
}

function isActiveStatus(status: string, enabled: boolean) {
  const normalized = status.toUpperCase();

  return enabled && (normalized === "ACTIVE" || normalized === "OK");
}

function isDisabledStatus(status: string, enabled: boolean) {
  const normalized = status.toUpperCase();

  return (
    !enabled ||
    normalized === "DISABLED" ||
    normalized === "READ_ONLY" ||
    normalized === "EMPTY"
  );
}

function isFailedStatus(status: string, validationStatus?: string | null) {
  const normalized = status.toUpperCase();
  const validation = (validationStatus || "").toUpperCase();

  return normalized === "ERROR" || normalized === "FAILED_VALIDATION" || validation === "ERROR";
}

function entryRow(
  key: string,
  category: InventoryCategory,
  item: InventoryItem | null,
  rule: ManagedRule | null
): EntryRow {
  const status = rule?.status ?? item?.status ?? "UNKNOWN";
  const enabled = rule ? rule.enabled : item ? enabledForInventoryItem(item) : false;
  const inventorySource = rule?.metadata?.inventory_source;
  const source = item?.source ?? (typeof inventorySource === "string" ? inventorySource : null);
  const ruleId = item?.metadata?.rule_id ?? rule?.metadata?.rule_id;

  return {
    key,
    category,
    item,
    rule,
    name: rule?.name ?? item?.name ?? key,
    type: item?.type ?? rule?.type ?? "UNKNOWN",
    source,
    scope: rule?.scope ?? item?.scope ?? "",
    status,
    active: isActiveStatus(status, enabled),
    disabled: isDisabledStatus(status, enabled),
    failed: isFailedStatus(status, rule?.last_validation_status),
    searchText: [
      item?.name,
      item?.id,
      item?.type,
      item?.target,
      item?.description,
      item?.reason,
      source,
      ruleId,
      rule?.name,
      rule?.type,
      rule?.scope,
      rule?.matcher_value,
      rule?.reason,
      rule?.owner,
      rule?.description,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase(),
  };
}

/**
 * Everything that is in place, once: an inventory item and the entry that
 * manages it share a row, and every other managed entry has its own.
 */
export function buildEntryRows(
  inventory: DetectionControlInventory | null,
  rules: ManagedRule[]
): EntryRow[] {
  if (!inventory) return [];

  const managedByInventoryId = new Map<string, ManagedRule>();

  for (const rule of rules) {
    const inventoryId = managedInventoryId(rule);
    if (inventoryId) managedByInventoryId.set(inventoryId, rule);
  }

  const sections: Array<[InventoryCategory, InventoryItem[]]> = [
    ["rules", inventory.rules],
    ["exceptions", inventory.exceptions],
    ["sources", inventory.telemetry_sources],
    ["policies", inventory.policies],
    ["services", inventory.service_controls],
  ];
  const linkedRuleIds = new Set<string>();
  const linkedRows = sections.flatMap(([category, items]) =>
    items.map((item) => {
      const rule = managedByInventoryId.get(item.id) ?? null;
      if (rule) linkedRuleIds.add(rule.id);

      return entryRow(item.id, category, item, rule);
    })
  );
  const standaloneRows = rules
    .filter((rule) => !linkedRuleIds.has(rule.id))
    .map((rule) => entryRow(`managed:${rule.id}`, categoryForManagedRule(rule), null, rule));

  return [...standaloneRows, ...linkedRows];
}

export function filterEntryRows(rows: EntryRow[], filters: EntryFilters) {
  const term = filters.search.trim().toLowerCase();

  return rows.filter(
    (row) =>
      (filters.category === "all" || row.category === filters.category) &&
      (filters.status === "all" || row[filters.status]) &&
      (filters.origin === "all" || (filters.origin === "managed") === Boolean(row.rule)) &&
      (!term || row.searchText.includes(term))
  );
}

export function entryStatusTone(row: EntryRow): SocTone {
  if (row.failed) return "danger";
  if (row.status.toUpperCase() === "PENDING_REVIEW") return "warning";
  if (row.active) return "success";

  return row.disabled ? "neutral" : statusTone(row.status);
}

export function entryTypeLine(row: EntryRow) {
  const ruleId = row.item?.metadata?.rule_id;
  const type = plainLabel(row.type);
  const source = plainLabel(row.source, "");

  return [
    ruleId && row.category === "rules" ? `Rule ${String(ruleId)}` : null,
    type,
    source && source !== type ? source : null,
  ]
    .filter(Boolean)
    .join(" · ");
}
