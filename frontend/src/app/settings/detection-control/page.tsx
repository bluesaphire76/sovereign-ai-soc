"use client";

import { authFetch, fetchCurrentUser, getStoredUser, type AuthUser } from "@/lib/auth";

import dynamic from "next/dynamic";
import {
  Component,
  useCallback,
  useEffectEvent,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ErrorInfo,
  type FormEvent,
  type ReactNode,
} from "react";
import { RefreshCw } from "lucide-react";
import {
  EnterpriseConfirmationDialog,
  EnterpriseErrorState,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterpriseSkeleton,
  EnterpriseTabPanel,
  EnterpriseTabs,
  type EnterpriseTabItem,
} from "@/components/enterprise";
import AppShell from "@/components/AppShell";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";
import { useHashTab } from "@/lib/use-hash-tab";
import EntryDetailsDialog from "./EntryDetailsDialog";
import EntryEditorDialog from "./EntryEditorDialog";
import InventoryTab from "./InventoryTab";
import OperationsPanel from "./OperationsPanel";
import SemanticContext, { type DetectionControlSemanticContextResponse } from "./SemanticContext";
import ServiceOperationsPanel from "./ServiceOperationsPanel";
import VersionsPanel, {
  VersionDetailsDialog,
  type ConfigValidationResult,
  type ConfigVersion,
} from "./VersionsPanel";
import {
  CONFIG_DOMAIN_LABELS,
  DEFAULT_ENTRY_FILTERS,
  buildEntryRows,
  domainForManagedRule,
  emptyForm,
  EXCEPTION_FROM_INCIDENT_PARAM,
  incidentExceptionForm,
  inventoryItemForm,
  proposedConfigItems,
  ruleForm,
  rulePayload,
  storedValidation,
  type ConfigDomain,
  type DetectionControlInventory,
  type EntryFilters,
  type EntryRow,
  type IncidentForException,
  type ManagedRule,
  type ManagedRulesResponse,
  type RuleFormState,
  type ValidationResult,
  effectText,
} from "./entries";
import {
  LOADING_ATTENTION,
  Notice,
  ReasonDialog,
  countLabel,
  type AttentionItem,
  type ConfigDiff,
  type PanelAttention,
} from "./shared";

/** "service-operations" is also the anchor that older links to this page use. */
const TAB_IDS = ["inventory", "changes", "review", "versions", "service-operations"] as const;

type TabId = (typeof TAB_IDS)[number];

const TABS: Array<EnterpriseTabItem & { id: TabId }> = [
  { id: "inventory", label: "Inventory" },
  { id: "changes", label: "Changes" },
  { id: "review", label: "Review" },
  { id: "versions", label: "Versions" },
  { id: "service-operations", label: "Services" },
];

const TAB_DESCRIPTIONS: Record<TabId, string> = {
  inventory: "The rules, exceptions, sources and policies that decide what becomes an alert.",
  changes: "Proposed changes: an analyst writes a draft, an administrator approves and applies it.",
  review: "Suppressions, exceptions and rules that must be checked from time to time.",
  versions: "Every applied configuration is a numbered version that can be restored.",
  "service-operations": "The services behind detection. Applied suppressions and exceptions need no restart.",
};

const TABS_ID_PREFIX = "detection-control";

type ConfigVersionsResponse = {
  items: ConfigVersion[];
  domains: ConfigDomain[];
};

/** Versions are stored with their area, so that one area never shows the versions of another. */
type DomainVersions = {
  domain: ConfigDomain;
  history: ConfigVersion[];
  active: ConfigVersion | null;
};

type RuleMutationResponse = {
  rule: ManagedRule;
  validation?: ValidationResult;
};

type EntryEditor = {
  ruleId: string | null;
  baseline: RuleFormState;
  saved: boolean;
};

type LifecyclePanelProps = {
  active: boolean;
  currentUser: AuthUser | null;
  refreshToken: number;
  onAttentionChange: (attention: PanelAttention) => void;
  onConfigChanged: () => Promise<void>;
};

const LifecyclePanel = dynamic<LifecyclePanelProps>(() => import("./LifecyclePanel"), {
  ssr: false,
  loading: () => <EnterpriseSkeleton label="Loading changes" rows={4} />,
});

class LifecyclePanelBoundary extends Component<
  { children: ReactNode; onError: () => void },
  { errorMessage: string | null; retryKey: number }
> {
  state = {
    errorMessage: null,
    retryKey: 0,
  };

  static getDerivedStateFromError(error: Error) {
    return {
      errorMessage: error.message || "The panel failed to load.",
    };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error("Detection lifecycle panel failed", error, errorInfo);
    this.props.onError();
  }

  retry = () => {
    this.setState((state) => ({
      errorMessage: null,
      retryKey: state.retryKey + 1,
    }));
  };

  render() {
    if (this.state.errorMessage) {
      return (
        <EnterpriseErrorState
          title="Changes are temporarily unavailable"
          message={this.state.errorMessage}
          onRetry={this.retry}
        />
      );
    }

    return <div key={this.state.retryKey}>{this.props.children}</div>;
  }
}

async function fetchInventory(): Promise<DetectionControlInventory> {
  const response = await authFetch("/settings/detection-control", {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Inventory API returned ${response.status}`);
  }

  return (await response.json()) as DetectionControlInventory;
}

async function fetchManagedRules(): Promise<ManagedRulesResponse> {
  const response = await authFetch("/detection-control/rules", {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Rules API returned ${response.status}`);
  }

  return (await response.json()) as ManagedRulesResponse;
}

async function fetchConfigVersions(domain: ConfigDomain): Promise<ConfigVersionsResponse> {
  const response = await authFetch(`/detection-control/config-versions/${domain}`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Config versions API returned ${response.status}`);
  }

  return (await response.json()) as ConfigVersionsResponse;
}

async function fetchActiveConfigVersion(domain: ConfigDomain): Promise<ConfigVersion | null> {
  const response = await authFetch(`/detection-control/config-versions/${domain}/active`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Active config API returned ${response.status}`);
  }

  return (await response.json()) as ConfigVersion | null;
}

async function fetchConfigVersion(
  domain: ConfigDomain,
  versionNumber: number
): Promise<ConfigVersion> {
  const response = await authFetch(
    `/detection-control/config-versions/${domain}/${versionNumber}`,
    {
      cache: "no-store",
    }
  );

  if (!response.ok) {
    throw new Error(`Config version detail API returned ${response.status}`);
  }

  return (await response.json()) as ConfigVersion;
}

async function fetchDetectionControlSemanticContext(
  payload: ReturnType<typeof rulePayload> & { current_rule_id?: string | null }
): Promise<DetectionControlSemanticContextResponse> {
  const response = await authFetch("/detection-control/semantic-context", {
    method: "POST",
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw new Error(`Semantic context API returned ${response.status}`);
  }

  return (await response.json()) as DetectionControlSemanticContextResponse;
}

function isValidationResult(value: unknown): value is ValidationResult {
  if (!value || typeof value !== "object") return false;

  const candidate = value as Partial<ValidationResult>;

  return (
    typeof candidate.valid === "boolean" &&
    typeof candidate.severity === "string" &&
    Array.isArray(candidate.messages) &&
    Array.isArray(candidate.warnings)
  );
}

function extractValidation(value: unknown): ValidationResult | null {
  if (!value || typeof value !== "object") return null;

  const detail = value as { validation?: unknown };

  return isValidationResult(detail.validation) ? detail.validation : null;
}

export default function DetectionControlPlanePage() {
  const [tab, selectTab] = useHashTab(TAB_IDS);
  const [inventory, setInventory] = useState<DetectionControlInventory | null>(null);
  const [managedRules, setManagedRules] = useState<ManagedRulesResponse | null>(null);
  const [versions, setVersions] = useState<DomainVersions | null>(null);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [selectedDomain, setSelectedDomain] = useState<ConfigDomain>("noise_suppression");
  const [entryFilters, setEntryFilters] = useState<EntryFilters>(DEFAULT_ENTRY_FILTERS);
  const [selectedEntryKey, setSelectedEntryKey] = useState<string | null>(null);
  const [entryNotice, setEntryNotice] = useState<{ text: string; tone: SocTone } | null>(null);
  const [editor, setEditor] = useState<EntryEditor | null>(null);
  const [form, setForm] = useState<RuleFormState>(emptyForm());
  const [archiveTarget, setArchiveTarget] = useState<ManagedRule | null>(null);
  const [validationResult, setValidationResult] = useState<ValidationResult | null>(null);
  const [configValidation, setConfigValidation] = useState<ConfigValidationResult | null>(null);
  const [configDiff, setConfigDiff] = useState<ConfigDiff | null>(null);
  const [selectedVersionDetails, setSelectedVersionDetails] = useState<ConfigVersion | null>(null);
  const [applyRequested, setApplyRequested] = useState(false);
  const [rollbackTarget, setRollbackTarget] = useState<ConfigVersion | null>(null);
  const [versionNotice, setVersionNotice] = useState<string | null>(null);
  const [semanticContext, setSemanticContext] =
    useState<DetectionControlSemanticContextResponse | null>(null);
  const [semanticContextLoading, setSemanticContextLoading] = useState(false);
  const [semanticContextError, setSemanticContextError] = useState<string | null>(null);
  const [changesAttention, setChangesAttention] = useState<PanelAttention>(LOADING_ATTENTION);
  const [reviewAttention, setReviewAttention] = useState<PanelAttention>(LOADING_ATTENTION);
  const [servicesAttention, setServicesAttention] = useState<PanelAttention>(LOADING_ATTENTION);
  const [refreshToken, setRefreshToken] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [versionActionRunning, setVersionActionRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Only the latest request may write its answer: the user can switch area or entry meanwhile.
  const loadSequence = useRef(0);
  const semanticSequence = useRef(0);

  const canView =
    currentUser?.role === "ADMIN" ||
    currentUser?.role === "ANALYST" ||
    currentUser?.role === "VIEWER";
  const canWrite = currentUser?.role === "ADMIN";
  const canValidateConfig = currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST";
  const canApplyConfig = currentUser?.role === "ADMIN";

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setCurrentUser(getStoredUser());

      fetchCurrentUser()
        .then(setCurrentUser)
        .catch(() => {
          // authFetch handles expired/invalid sessions globally.
        });
    }, 0);

    return () => window.clearTimeout(timer);
  }, []);

  const loadData = useCallback(async () => {
    const sequence = ++loadSequence.current;

    try {
      setRefreshing(true);
      setError(null);

      const [inventoryData, rulesData, versionsData, activeVersionData] = await Promise.all([
        fetchInventory(),
        fetchManagedRules(),
        fetchConfigVersions(selectedDomain),
        fetchActiveConfigVersion(selectedDomain),
      ]);

      if (sequence !== loadSequence.current) return;

      setInventory(inventoryData);
      setManagedRules(rulesData);
      setVersions({
        domain: selectedDomain,
        history: versionsData.items,
        active: activeVersionData,
      });
    } catch (err) {
      if (sequence !== loadSequence.current) return;

      setError(err instanceof Error ? err.message : "Unable to load detection control data");
    } finally {
      if (sequence === loadSequence.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [selectedDomain]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      if (currentUser && !canView) {
        setLoading(false);
        setError("Forbidden: Detection Control Plane is not available for this account.");
        return;
      }

      if (!currentUser) return;

      void loadData();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [currentUser, canView, loadData]);

  // "Create exception" on an incident opens this page with the incident id:
  // the editor opens with a draft built from that incident.
  const incidentDraftHandled = useRef(false);
  const draftExceptionFromIncident = useEffectEvent(async (user: AuthUser) => {
    const params = new URLSearchParams(window.location.search);
    const incidentId = params.get(EXCEPTION_FROM_INCIDENT_PARAM);

    if (!incidentId || incidentDraftHandled.current) return;
    incidentDraftHandled.current = true;

    // A refresh must not draft it again.
    params.delete(EXCEPTION_FROM_INCIDENT_PARAM);
    const query = params.toString();
    window.history.replaceState(
      window.history.state,
      "",
      `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`
    );

    if (user.role !== "ADMIN") {
      setEntryNotice({
        text: "Only administrators can create exceptions. Ask one to create it from the incident.",
        tone: "warning",
      });
      return;
    }

    if (!/^\d+$/.test(incidentId)) return;

    try {
      const response = await authFetch(`/incidents/${incidentId}`, { cache: "no-store" });

      if (!response.ok) throw new Error(`Incident #${incidentId} could not be loaded (${response.status}).`);

      const incident = (await response.json()) as IncidentForException;

      setValidationResult(null);
      openEditor(incidentExceptionForm(incident, user.username || ""), null);
    } catch (err) {
      setEntryNotice({
        text: err instanceof Error ? err.message : `Incident #${incidentId} could not be loaded.`,
        tone: "danger",
      });
    }
  });

  useEffect(() => {
    if (!currentUser) return;

    const timer = window.setTimeout(() => void draftExceptionFromIncident(currentUser), 0);

    return () => window.clearTimeout(timer);
  }, [currentUser]);

  const entryRows = useMemo(
    () => buildEntryRows(inventory, managedRules?.items || []),
    [inventory, managedRules]
  );
  const selectedEntry = entryRows.find((row) => row.key === selectedEntryKey) ?? null;
  const failedEntryCount = entryRows.filter((row) => row.failed).length;
  const domainVersions = versions?.domain === selectedDomain ? versions : null;
  const activeVersion = versions?.active ?? null;

  const proposedItems = useMemo(
    () => proposedConfigItems(selectedDomain, managedRules?.items || []),
    [managedRules, selectedDomain]
  );
  const proposedConfigSignature = useMemo(
    () => JSON.stringify(proposedItems),
    [proposedItems]
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setConfigValidation(null);
      setConfigDiff(null);
      setSelectedVersionDetails(null);
      setApplyRequested(false);
    }, 0);

    return () => window.clearTimeout(timer);
  }, [selectedDomain, proposedConfigSignature]);

  const relatedConfigVersion = useMemo(
    () =>
      activeVersion
        ? {
            id: activeVersion.id,
            area: CONFIG_DOMAIN_LABELS[activeVersion.config_domain],
            version_number: activeVersion.version_number,
            requires_restart: activeVersion.requires_restart,
            affected_services: activeVersion.affected_services,
          }
        : null,
    [activeVersion]
  );

  async function handleApiError(response: Response) {
    const body = await response.json().catch(() => null) as { detail?: unknown } | null;
    const detail = body?.detail;

    if (detail && typeof detail === "object") {
      const validation = extractValidation(detail);

      if (validation) {
        setValidationResult(validation);
      }

      const message = "message" in detail ? String(detail.message) : null;

      throw new Error(message || `API returned ${response.status}`);
    }

    throw new Error(typeof detail === "string" ? detail : `API returned ${response.status}`);
  }

  function resetSemanticContext() {
    semanticSequence.current += 1;
    setSemanticContext(null);
    setSemanticContextError(null);
    setSemanticContextLoading(false);
  }

  async function refreshSemanticContext(nextForm: RuleFormState, nextRuleId: string | null) {
    if (!canValidateConfig) return;

    const sequence = ++semanticSequence.current;

    try {
      setSemanticContextLoading(true);
      setSemanticContextError(null);
      const context = await fetchDetectionControlSemanticContext({
        ...rulePayload(nextForm),
        current_rule_id: nextRuleId,
      });
      if (sequence !== semanticSequence.current) return;
      setSemanticContext(context);
    } catch (err) {
      if (sequence !== semanticSequence.current) return;
      setSemanticContext(null);
      setSemanticContextError(
        err instanceof Error ? err.message : "Unable to load semantic context"
      );
    } finally {
      if (sequence === semanticSequence.current) setSemanticContextLoading(false);
    }
  }

  function handleFormChange(value: RuleFormState) {
    setForm(value);
    resetSemanticContext();
  }

  async function submitForm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (!canWrite || !editor) return;

    try {
      setSaving(true);
      setError(null);

      const response = await authFetch(
        editor.ruleId
          ? `/detection-control/rules/${encodeURIComponent(editor.ruleId)}`
          : "/detection-control/rules",
        {
          method: editor.ruleId ? "PATCH" : "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify(rulePayload(form)),
        }
      );

      if (!response.ok) {
        await handleApiError(response);
      }

      const result = (await response.json()) as RuleMutationResponse;
      setValidationResult(result.validation || null);
      setEditor({ ruleId: result.rule.id, baseline: form, saved: true });
      await loadData();
      void refreshSemanticContext(form, result.rule.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to save rule");
    } finally {
      setSaving(false);
    }
  }

  function openEditor(nextForm: RuleFormState, ruleId: string | null) {
    setError(null);
    setEntryNotice(null);
    resetSemanticContext();
    setForm(nextForm);
    setEditor({ ruleId, baseline: nextForm, saved: false });
  }

  function closeEditor() {
    setError(null);
    setValidationResult(null);
    resetSemanticContext();
    setEditor(null);
  }

  function startCreate() {
    setValidationResult(null);
    openEditor(emptyForm(currentUser?.username || ""), null);
  }

  function startEdit(row: EntryRow) {
    if (row.rule) {
      const nextForm = ruleForm(row.rule);

      setValidationResult(storedValidation(row.rule));
      openEditor(nextForm, row.rule.id);
      void refreshSemanticContext(nextForm, row.rule.id);
      return;
    }

    if (!row.item) return;

    const nextForm = inventoryItemForm(row.item, row.category, currentUser?.username || "");

    setValidationResult(null);
    openEditor(nextForm, null);
    void refreshSemanticContext(nextForm, null);
  }

  function openEntry(row: EntryRow) {
    setError(null);
    setEntryNotice(null);
    resetSemanticContext();
    setSelectedEntryKey(row.key);
  }

  function closeEntry() {
    setError(null);
    setEntryNotice(null);
    resetSemanticContext();
    setSelectedEntryKey(null);
  }

  function findSimilarToEntry(row: EntryRow) {
    if (row.rule) {
      void refreshSemanticContext(ruleForm(row.rule), row.rule.id);
    } else if (row.item) {
      void refreshSemanticContext(
        inventoryItemForm(row.item, row.category, currentUser?.username || ""),
        null
      );
    }
  }

  async function validateRule(rule: ManagedRule) {
    if (!canWrite) return;

    try {
      setSaving(true);
      setError(null);
      setEntryNotice(null);

      const response = await authFetch(
        `/detection-control/rules/${encodeURIComponent(rule.id)}/validate`,
        { method: "POST" }
      );

      if (!response.ok) {
        await handleApiError(response);
      }

      const result = (await response.json()) as RuleMutationResponse;
      await loadData();
      setEntryNotice(
        result.validation?.valid === false
          ? { text: "Validation failed. The findings are below.", tone: "danger" }
          : { text: "Validation passed.", tone: "success" }
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to validate rule");
    } finally {
      setSaving(false);
    }
  }

  async function setRuleEnabled(rule: ManagedRule, enabled: boolean) {
    if (!canWrite) return;

    try {
      setSaving(true);
      setError(null);
      setEntryNotice(null);

      const action = enabled ? "enable" : "disable";
      const response = await authFetch(
        `/detection-control/rules/${encodeURIComponent(rule.id)}/${action}`,
        { method: "POST" }
      );

      if (!response.ok) {
        await handleApiError(response);
      }

      await loadData();
      setEntryNotice({ text: enabled ? "Entry enabled." : "Entry disabled.", tone: "success" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update rule state");
    } finally {
      setSaving(false);
    }
  }

  async function archiveRule(rule: ManagedRule) {
    if (!canWrite) return;

    try {
      setSaving(true);
      setError(null);

      const response = await authFetch(
        `/detection-control/rules/${encodeURIComponent(rule.id)}`,
        { method: "DELETE" }
      );

      if (!response.ok) {
        await handleApiError(response);
      }

      await loadData();
      setArchiveTarget(null);
      setSelectedEntryKey(null);
      setEntryNotice({ text: `"${rule.name}" was archived.`, tone: "success" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to archive rule");
    } finally {
      setSaving(false);
    }
  }

  async function validateSelectedConfig() {
    if (!canValidateConfig) return;

    try {
      setVersionActionRunning(true);
      setError(null);

      const response = await authFetch(
        `/detection-control/config-versions/${selectedDomain}/validate`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ items: proposedItems }),
        }
      );

      if (!response.ok) {
        await handleApiError(response);
      }

      const result = (await response.json()) as ConfigValidationResult;
      setConfigValidation(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to validate config");
    } finally {
      setVersionActionRunning(false);
    }
  }

  async function previewSelectedDiff() {
    if (!canValidateConfig) return;

    try {
      setVersionActionRunning(true);
      setError(null);

      const response = await authFetch(
        `/detection-control/config-versions/${selectedDomain}/diff`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ items: proposedItems }),
        }
      );

      if (!response.ok) {
        await handleApiError(response);
      }

      const result = (await response.json()) as ConfigDiff;
      setConfigDiff(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to preview diff");
    } finally {
      setVersionActionRunning(false);
    }
  }

  async function viewVersionDetails(version: ConfigVersion) {
    try {
      setVersionActionRunning(true);
      setError(null);

      const result = await fetchConfigVersion(selectedDomain, version.version_number);
      setSelectedVersionDetails(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load version details");
    } finally {
      setVersionActionRunning(false);
    }
  }

  async function applySelectedConfig(reason: string) {
    if (!canApplyConfig || !configValidation?.valid) return;

    try {
      setVersionActionRunning(true);
      setError(null);

      const response = await authFetch(
        `/detection-control/config-versions/${selectedDomain}/apply`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            items: proposedItems,
            reason,
          }),
        }
      );

      if (!response.ok) {
        await handleApiError(response);
      }

      const result = (await response.json()) as {
        validation: ConfigValidationResult;
        diff: ConfigDiff;
      };
      setConfigValidation(result.validation);
      setConfigDiff(result.diff);
      setSelectedVersionDetails(null);
      setApplyRequested(false);
      setVersionNotice(
        `A new ${CONFIG_DOMAIN_LABELS[selectedDomain].toLowerCase()} version is active. ${effectText(result.validation.enforcement)}`
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to apply config");
    } finally {
      setVersionActionRunning(false);
    }
  }

  async function rollbackToVersion(version: ConfigVersion, reason: string) {
    if (!canApplyConfig) return;

    try {
      setVersionActionRunning(true);
      setError(null);

      const response = await authFetch(
        `/detection-control/config-versions/${selectedDomain}/rollback`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            version_number: version.version_number,
            reason,
          }),
        }
      );

      if (!response.ok) {
        await handleApiError(response);
      }

      const result = (await response.json()) as {
        validation: ConfigValidationResult;
        diff: ConfigDiff;
      };
      setConfigValidation(result.validation);
      setConfigDiff(result.diff);
      setSelectedVersionDetails(null);
      setRollbackTarget(null);
      setVersionNotice(
        `Version ${version.version_number} was restored as a new active version. ${effectText(result.validation.enforcement)}`
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to rollback config");
    } finally {
      setVersionActionRunning(false);
    }
  }

  function refreshAll() {
    setRefreshToken((value) => value + 1);
    void loadData();
  }

  function changeDomain(domain: ConfigDomain) {
    setVersionNotice(null);
    setSelectedDomain(domain);
  }

  function openVersionsForEditor() {
    changeDomain(domainForManagedRule(form));
    closeEditor();
    setSelectedEntryKey(null);
    selectTab("versions");
  }

  const entryAttention: PanelAttention = {
    status: "ready",
    items:
      failedEntryCount > 0
        ? [
            {
              id: "entries-failed",
              label: `${countLabel(failedEntryCount, "entry", "entries")} failed validation`,
              tone: "danger",
              onOpen: () => setEntryFilters({ ...DEFAULT_ENTRY_FILTERS, status: "failed" }),
            },
          ]
        : [],
  };
  const attention: Array<{ tab: TabId; panel: PanelAttention }> = [
    { tab: "inventory", panel: entryAttention },
    { tab: "changes", panel: changesAttention },
    { tab: "review", panel: reviewAttention },
    { tab: "service-operations", panel: servicesAttention },
  ];
  const ready = Boolean(managedRules && inventory && canView);
  const dialogOpen = Boolean(
    editor || selectedEntry || archiveTarget || applyRequested || rollbackTarget
  );

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Detection control"
        description="What the SOC detects and what it ignores, and how changes to it go live."
        secondaryActions={
          <EnterpriseIconButton
            icon={
              <RefreshCw
                aria-hidden="true"
                className={cx("h-4 w-4", refreshing && "animate-spin")}
              />
            }
            label="Refresh"
            onClick={refreshAll}
            disabled={!canView || refreshing}
          />
        }
      />

      {error && !dialogOpen && (
        <EnterpriseErrorState
          className="mb-4"
          title="Detection control request failed"
          message={error}
          onRetry={loadData}
        />
      )}

      {loading ? (
        <EnterpriseSkeleton label="Loading detection control" rows={6} />
      ) : ready ? (
        <>
          <AttentionBar
            sources={attention}
            onOpen={(tabId, item) => {
              item?.onOpen?.();
              selectTab(tabId);
            }}
          />

          <EnterpriseTabs
            items={TABS}
            value={tab}
            onChange={(id) => selectTab(id as TabId)}
            label="Detection control views"
            idPrefix={TABS_ID_PREFIX}
            className="mt-5"
          />

          {/* Every panel stays mounted: it reports to the bar above and keeps what was typed. */}
          <TabPane id="inventory" current={tab}>
            {entryNotice && !dialogOpen && (
              <Notice tone={entryNotice.tone} className="mb-4" onDismiss={() => setEntryNotice(null)}>
                {entryNotice.text}
              </Notice>
            )}
            <InventoryTab
              rows={entryRows}
              filters={entryFilters}
              canWrite={Boolean(canWrite)}
              saving={saving}
              onFiltersChange={setEntryFilters}
              onOpen={openEntry}
              onEdit={startEdit}
              onCreate={startCreate}
            />
          </TabPane>

          <TabPane id="changes" current={tab}>
            <LifecyclePanelBoundary
              onError={() => setChangesAttention({ status: "error", items: [] })}
            >
              <LifecyclePanel
                active={tab === "changes"}
                currentUser={currentUser}
                refreshToken={refreshToken}
                onAttentionChange={setChangesAttention}
                onConfigChanged={loadData}
              />
            </LifecyclePanelBoundary>
          </TabPane>

          <TabPane id="review" current={tab}>
            <OperationsPanel
              active={tab === "review"}
              currentUser={currentUser}
              refreshToken={refreshToken}
              onAttentionChange={setReviewAttention}
            />
          </TabPane>

          <TabPane id="versions" current={tab}>
            {versionNotice && (
              <Notice tone="success" className="mb-4" onDismiss={() => setVersionNotice(null)}>
                {versionNotice}
              </Notice>
            )}
            <VersionsPanel
              activeVersion={domainVersions?.active ?? null}
              canApply={Boolean(canApplyConfig)}
              canValidate={Boolean(canValidateConfig)}
              diff={configDiff}
              domain={selectedDomain}
              history={domainVersions?.history ?? null}
              proposedCount={proposedItems.length}
              running={versionActionRunning}
              validation={configValidation}
              onApply={() => { setError(null); setApplyRequested(true); }}
              onChangeDomain={changeDomain}
              onDiff={previewSelectedDiff}
              onRollback={(version) => { setError(null); setRollbackTarget(version); }}
              onValidate={validateSelectedConfig}
              onViewVersion={viewVersionDetails}
            />
          </TabPane>

          <TabPane id="service-operations" current={tab}>
            <ServiceOperationsPanel
              active={tab === "service-operations"}
              currentUser={currentUser}
              refreshToken={refreshToken}
              relatedConfigVersion={relatedConfigVersion}
              onAttentionChange={setServicesAttention}
            />
          </TabPane>
        </>
      ) : null}

      {selectedEntry && !editor && (
        <EntryDetailsDialog
          row={selectedEntry}
          canWrite={Boolean(canWrite)}
          saving={saving}
          error={archiveTarget ? null : error}
          notice={entryNotice}
          advisory={
            canValidateConfig ? (
              <SemanticContext
                context={semanticContext}
                loading={semanticContextLoading}
                error={semanticContextError}
                onRefresh={() => findSimilarToEntry(selectedEntry)}
              />
            ) : null
          }
          onClose={closeEntry}
          onEdit={startEdit}
          onValidate={validateRule}
          onToggle={setRuleEnabled}
          onArchive={(rule) => { setError(null); setArchiveTarget(rule); }}
        />
      )}

      {editor && canWrite && (
        <EntryEditorDialog
          editing={editor.ruleId !== null}
          form={form}
          baseline={editor.baseline}
          saving={saving}
          saved={editor.saved}
          error={error}
          validation={validationResult}
          advisory={
            canValidateConfig ? (
              <SemanticContext
                context={semanticContext}
                loading={semanticContextLoading}
                error={semanticContextError}
                onRefresh={() => void refreshSemanticContext(form, editor.ruleId)}
              />
            ) : null
          }
          onChange={handleFormChange}
          onClose={closeEditor}
          onOpenVersions={openVersionsForEditor}
          onSubmit={submitForm}
        />
      )}

      <EnterpriseConfirmationDialog
        open={Boolean(archiveTarget)}
        title="Archive entry"
        description={archiveTarget ? `Archive ${archiveTarget.name}? Scope: ${archiveTarget.scope}. The entry will be archived.` : undefined}
        confirmLabel="Archive entry"
        busy={saving}
        onCancel={() => { setError(null); setArchiveTarget(null); }}
        onConfirm={() => archiveTarget ? archiveRule(archiveTarget) : undefined}
      >
        {error && <EnterpriseErrorState title="The entry was not archived" message={error} />}
      </EnterpriseConfirmationDialog>

      {selectedVersionDetails && tab === "versions" && (
        <VersionDetailsDialog
          version={selectedVersionDetails}
          onClose={() => setSelectedVersionDetails(null)}
        />
      )}

      {applyRequested && (
        <ReasonDialog
          title="Apply a new version"
          description={`${CONFIG_DOMAIN_LABELS[selectedDomain]}: ${countLabel(proposedItems.length, "entry", "entries")}`}
          reasonLabel="Reason for applying this version"
          confirmation={`Apply ${CONFIG_DOMAIN_LABELS[selectedDomain]} as a new active version.`}
          confirmLabel="Apply version"
          busy={versionActionRunning}
          error={error}
          onCancel={() => { setError(null); setApplyRequested(false); }}
          onConfirm={(reason) => void applySelectedConfig(reason)}
        />
      )}

      {rollbackTarget && (
        <ReasonDialog
          title={`Roll back to version ${rollbackTarget.version_number}`}
          description={CONFIG_DOMAIN_LABELS[rollbackTarget.config_domain]}
          reasonLabel="Reason for the rollback"
          confirmation={`Restore version ${rollbackTarget.version_number} as a new active version. ${effectText(rollbackTarget.enforcement)}`}
          confirmLabel="Roll back"
          confirmTone="danger"
          busy={versionActionRunning}
          error={error}
          onCancel={() => { setError(null); setRollbackTarget(null); }}
          onConfirm={(reason) => void rollbackToVersion(rollbackTarget, reason)}
        />
      )}
    </AppShell>
  );
}

function TabPane({ id, current, children }: { id: TabId; current: TabId; children: ReactNode }) {
  return (
    <div hidden={id !== current}>
      <EnterpriseTabPanel idPrefix={TABS_ID_PREFIX} id={id} className="pt-4">
        <p className="mb-4 text-sm leading-6 text-slate-400">{TAB_DESCRIPTIONS[id]}</p>
        {children}
      </EnterpriseTabPanel>
    </div>
  );
}

/** One line that says what waits for somebody, and opens the tab where it can be done. */
function AttentionBar({
  sources,
  onOpen,
}: {
  sources: Array<{ tab: TabId; panel: PanelAttention }>;
  onOpen: (tab: TabId, item?: AttentionItem) => void;
}) {
  const items = sources.flatMap(({ tab, panel }) => panel.items.map((item) => ({ tab, item })));
  const failed = sources.filter(({ panel }) => panel.status === "error");
  const checking = sources.some(({ panel }) => panel.status === "loading");

  return (
    <section
      aria-label="Needs attention"
      className={cx(
        SOC_CONTROL_CLASSES.section,
        "flex min-h-12 flex-wrap items-center gap-x-5 gap-y-2 px-4 py-2.5 text-sm"
      )}
    >
      {items.length > 0 && <h2 className="font-semibold text-slate-100">Needs attention</h2>}

      {items.map(({ tab, item }) => (
        <AttentionLink key={item.id} tone={item.tone} onClick={() => onOpen(tab, item)}>
          {item.label}
        </AttentionLink>
      ))}

      {failed.map(({ tab }) => (
        <AttentionLink key={`failed-${tab}`} tone="danger" onClick={() => onOpen(tab)}>
          {TABS.find((entry) => entry.id === tab)?.label} could not be loaded
        </AttentionLink>
      ))}

      {items.length === 0 && failed.length === 0 && (
        <span role="status" className="inline-flex items-center gap-2 text-slate-400">
          <span
            aria-hidden="true"
            className={cx(
              "h-2 w-2 rounded-full",
              SOC_TONE_CLASSES[checking ? "neutral" : "success"].dot
            )}
          />
          {checking ? "Checking what needs attention..." : "Nothing needs attention"}
        </span>
      )}
    </section>
  );
}

function AttentionLink({
  tone,
  onClick,
  children,
}: {
  tone: AttentionItem["tone"];
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cx(
        "inline-flex items-center gap-2 rounded-sm text-left text-slate-200 underline-offset-4 hover:text-slate-100 hover:underline",
        SOC_CONTROL_CLASSES.focus
      )}
    >
      <span
        aria-hidden="true"
        className={cx("h-2 w-2 shrink-0 rounded-full", SOC_TONE_CLASSES[tone].dot)}
      />
      {children}
    </button>
  );
}
