"use client";

import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { Plus, SlidersHorizontal } from "lucide-react";
import {
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFilterBar,
  EnterpriseSearchInput,
  EnterpriseSelect,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { authFetch, type AuthUser } from "@/lib/auth";
import { formatDateTime } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TABLE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";
import {
  LifecycleDetailsDialog,
  LifecycleEditorDialog,
  type LifecycleReasonRequest,
} from "./LifecycleDialogs";
import {
  LIFECYCLE_STATES,
  LIFECYCLE_STATE_VIEW,
  POLICY_TYPES,
  SOURCE_SYSTEMS,
  draftFromItem,
  draftPayload,
  emptyDraft,
  lifecycleStateView,
  type LifecycleDetailData,
  type LifecycleDraft,
  type LifecycleHistoryResponse,
  type LifecycleItem,
  type LifecycleListResponse,
  type LifecycleMutationResponse,
  type LifecycleState,
} from "./lifecycle";
import {
  DiscardChangesDialog,
  Notice,
  ReasonDialog,
  StatusText,
  countLabel,
  plainLabel,
  readApiError,
  type AttentionItem,
  type ConfigDiff,
  type PanelAttention,
} from "./shared";

const VALIDATION_STATUSES = ["not_validated", "passed", "failed"];
const UNFILTERED_QUERY = "limit=200";

const ACTION_RESULT: Record<string, string> = {
  validate: "Validation passed.",
  submit: "Submitted for approval.",
  approve: "Approved. It is not active until it is applied.",
  reject: "Rejected.",
  "return-to-draft": "Returned to draft.",
  apply: "Applied to the active configuration.",
  disable: "Disabled.",
  clone: "Cloned. This is the new draft.",
};

async function fetchLifecycle(queryString: string): Promise<LifecycleListResponse> {
  const response = await authFetch(`/detection-control/lifecycle/items?${queryString}`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Lifecycle API returned ${response.status}`);
  }

  return (await response.json()) as LifecycleListResponse;
}

async function fetchHistory(itemId: number): Promise<LifecycleHistoryResponse> {
  const response = await authFetch(`/detection-control/lifecycle/items/${itemId}/history`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Lifecycle history API returned ${response.status}`);
  }

  return (await response.json()) as LifecycleHistoryResponse;
}

async function fetchDiff(itemId: number): Promise<ConfigDiff> {
  const response = await authFetch(`/detection-control/lifecycle/items/${itemId}/diff`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Lifecycle diff API returned ${response.status}`);
  }

  return (await response.json()) as ConfigDiff;
}

/** Changes that go through a draft, an approval and an apply step. */
export default function LifecyclePanel({
  active,
  currentUser,
  refreshToken,
  onAttentionChange,
  onConfigChanged,
  onOpenServices,
}: {
  /** False while another tab is open: the panel keeps its state but shows no dialog. */
  active: boolean;
  currentUser: AuthUser | null;
  /** Changes when the page asks every panel to load again. */
  refreshToken: number;
  onAttentionChange: (attention: PanelAttention) => void;
  onConfigChanged: () => Promise<void>;
  onOpenServices: () => void;
}) {
  const [data, setData] = useState<LifecycleListResponse | null>(null);
  const [knownStates, setKnownStates] = useState<Record<number, LifecycleState>>({});
  const [selectedItem, setSelectedItem] = useState<LifecycleItem | null>(null);
  const [detail, setDetail] = useState<LifecycleDetailData | null>(null);
  const [form, setForm] = useState<LifecycleDraft>(emptyDraft());
  const [formBaseline, setFormBaseline] = useState<LifecycleDraft>(form);
  const [editorOpen, setEditorOpen] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [editingItemId, setEditingItemId] = useState<number | null>(null);
  const [policyFilter, setPolicyFilter] = useState("ALL");
  const [stateFilter, setStateFilter] = useState("ALL");
  const [sourceFilter, setSourceFilter] = useState("ALL");
  const [validationFilter, setValidationFilter] = useState("ALL");
  const [ownerFilter, setOwnerFilter] = useState("");
  const [search, setSearch] = useState("");
  const [moreFilters, setMoreFilters] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resultTone, setResultTone] = useState<SocTone>("neutral");
  const [resultMessage, setResultMessage] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<LifecycleItem | null>(null);
  const [applyTarget, setApplyTarget] = useState<LifecycleItem | null>(null);
  const [reasonRequest, setReasonRequest] = useState<LifecycleReasonRequest | null>(null);

  const role = currentUser?.role || "";
  const canCreate = role === "ADMIN" || role === "ANALYST";
  const canAdmin = role === "ADMIN";
  const canOperate = role === "ADMIN" || role === "ANALYST";

  const queryString = useMemo(() => {
    const params = new URLSearchParams();
    params.set("limit", "200");

    if (policyFilter !== "ALL") params.set("policy_type", policyFilter);
    if (stateFilter !== "ALL") params.set("state", stateFilter);
    if (sourceFilter !== "ALL") params.set("source_system", sourceFilter);
    if (validationFilter !== "ALL") params.set("validation_status", validationFilter);
    if (ownerFilter.trim()) params.set("owner", ownerFilter.trim());
    if (search.trim()) params.set("search", search.trim());

    return params.toString();
  }, [ownerFilter, policyFilter, search, sourceFilter, stateFilter, validationFilter]);

  const loadLifecycle = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const response = await fetchLifecycle(queryString);
      const loadedStates = Object.fromEntries(
        response.items.map((item) => [item.id, item.state])
      ) as Record<number, LifecycleState>;

      setData(response);
      setLoadFailed(false);
      // A filtered answer knows only some of the items: keep what is known about the others.
      setKnownStates((current) =>
        queryString === UNFILTERED_QUERY ? loadedStates : { ...current, ...loadedStates }
      );
      setSelectedItem((current) =>
        current ? response.items.find((item) => item.id === current.id) ?? current : current
      );
    } catch (err) {
      setLoadFailed(true);
      setError(err instanceof Error ? err.message : "Unable to load lifecycle items");
    } finally {
      setLoading(false);
    }
  }, [queryString]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadLifecycle();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadLifecycle, refreshToken]);

  useEffect(() => {
    if (!selectedItem) return;

    let cancelled = false;
    const itemId = selectedItem.id;

    Promise.all([fetchHistory(itemId), fetchDiff(itemId)])
      .then(([history, diff]) => {
        if (!cancelled) setDetail({ itemId, history, diff });
      })
      .catch((err) => {
        if (cancelled) return;

        setError(err instanceof Error ? err.message : "Unable to load lifecycle detail");
      });

    return () => {
      cancelled = true;
    };
  }, [selectedItem]);

  const clearFilters = useCallback(() => {
    setPolicyFilter("ALL");
    setStateFilter("ALL");
    setSourceFilter("ALL");
    setValidationFilter("ALL");
    setOwnerFilter("");
    setSearch("");
  }, []);

  useEffect(() => {
    function attention(
      state: LifecycleState,
      tone: AttentionItem["tone"],
      label: (total: number) => string
    ): AttentionItem[] {
      const total = Object.values(knownStates).filter((value) => value === state).length;
      if (total === 0) return [];

      return [
        {
          id: `changes-${state}`,
          label: label(total),
          tone,
          onOpen: () => {
            clearFilters();
            setStateFilter(state);
          },
        },
      ];
    }

    onAttentionChange({
      status: loadFailed ? "error" : data ? "ready" : "loading",
      items: [
        ...attention("FAILED_VALIDATION", "danger", (total) => `${countLabel(total, "change")} failed validation`),
        ...attention("PROPOSED", "warning", (total) => `${countLabel(total, "change")} waiting for approval`),
        ...attention("APPROVED", "warning", (total) => `${countLabel(total, "approved change")} not applied`),
      ],
    });
  }, [clearFilters, data, knownStates, loadFailed, onAttentionChange]);

  function openForm(nextForm: LifecycleDraft, itemId: number | null) {
    setEditingItemId(itemId);
    setForm(nextForm);
    setFormBaseline(nextForm);
    setConfirmDiscard(false);
    setError(null);
    setResultMessage(null);
    setEditorOpen(true);
  }

  function startNewDraft() {
    setSelectedItem(null);
    openForm(emptyDraft(currentUser?.username || ""), null);
  }

  function editItem(item: LifecycleItem) {
    setSelectedItem(item);
    openForm(draftFromItem(item), item.id);
  }

  function closeEditor() {
    setEditorOpen(false);
    setConfirmDiscard(false);
    setError(null);
  }

  function openItem(item: LifecycleItem) {
    setError(null);
    setResultMessage(null);
    setSelectedItem(item);
  }

  function closeItem() {
    setSelectedItem(null);
    setError(null);
    setResultMessage(null);
  }

  function canEdit(item: LifecycleItem) {
    if (role === "ADMIN") return ["DRAFT", "FAILED_VALIDATION"].includes(item.state);

    return (
      role === "ANALYST" &&
      ["DRAFT", "FAILED_VALIDATION"].includes(item.state) &&
      item.created_by_user_id === currentUser?.id
    );
  }

  async function submitForm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    if (!canCreate) return;

    try {
      setSaving(true);
      setError(null);
      setResultMessage(null);
      const payload = draftPayload(form);
      const url = editingItemId
        ? `/detection-control/lifecycle/items/${editingItemId}`
        : "/detection-control/lifecycle/items";
      const response = await authFetch(url, {
        method: editingItemId ? "PATCH" : "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!response.ok) {
        throw new Error(await readApiError(response));
      }

      const result = (await response.json()) as LifecycleMutationResponse;
      setSelectedItem(result.item);
      setKnownStates((current) => ({ ...current, [result.item.id]: result.item.state }));
      setResultTone("success");
      setResultMessage(
        editingItemId ? "Draft saved." : "Draft created. Submit it when it is ready for approval."
      );
      // The details dialog takes over: it shows the saved draft and the next step.
      setEditorOpen(false);
      await loadLifecycle();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to save lifecycle draft");
    } finally {
      setSaving(false);
    }
  }

  async function runAction(
    item: LifecycleItem,
    action: string,
    payload: Record<string, unknown> = {}
  ) {
    try {
      setSaving(true);
      setError(null);
      setResultMessage(null);
      const response = await authFetch(
        `/detection-control/lifecycle/items/${item.id}/${action}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        }
      );

      if (!response.ok) {
        const message = await readApiError(response);
        // A refused step can still change the item: a failed submit stores its findings.
        await loadLifecycle();
        throw new Error(message);
      }

      const result = (await response.json()) as LifecycleMutationResponse;
      setSelectedItem(result.item);
      setKnownStates((current) => ({ ...current, [result.item.id]: result.item.state }));
      setReasonRequest(null);
      setApplyTarget(null);
      const failedValidation = result.validation?.valid === false ||
        (action === "validate" && result.item.validation_status === "failed");
      setResultTone(failedValidation ? "danger" : result.validation?.warnings.length ? "warning" : "success");
      setResultMessage(failedValidation
        ? "Validation failed. Review the blocking findings."
        : result.message || ACTION_RESULT[action] || `${action.replaceAll("-", " ")} completed.`);

      if (action === "apply" || action === "disable") {
        await onConfigChanged();
      }

      await loadLifecycle();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Unable to run ${action}`);
    } finally {
      setSaving(false);
    }
  }

  async function deleteDraft(item: LifecycleItem) {
    if (!canEdit(item)) return;
    if (item.state !== "DRAFT") return;

    try {
      setSaving(true);
      setError(null);
      const response = await authFetch(`/detection-control/lifecycle/items/${item.id}`, {
        method: "DELETE",
      });

      if (!response.ok) {
        throw new Error(await readApiError(response));
      }

      setKnownStates((current) =>
        Object.fromEntries(
          Object.entries(current).filter(([id]) => Number(id) !== item.id)
        ) as Record<number, LifecycleState>
      );
      setSelectedItem(null);
      setDeleteTarget(null);
      setResultTone("success");
      setResultMessage(`Draft "${item.title}" deleted.`);
      await loadLifecycle();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to delete draft");
    } finally {
      setSaving(false);
    }
  }

  const items = data?.items ?? [];
  const dirty = editorOpen && JSON.stringify(form) !== JSON.stringify(formBaseline);
  const detailsOpen = Boolean(selectedItem) && !editorOpen;
  const askingOverDetails = Boolean(deleteTarget || applyTarget || reasonRequest);
  const moreFilterCount =
    Number(sourceFilter !== "ALL") +
    Number(validationFilter !== "ALL") +
    Number(Boolean(ownerFilter.trim()));
  const isEmpty = Boolean(data) && items.length === 0 && queryString === UNFILTERED_QUERY;

  const newDraftButton = canCreate ? (
    <EnterpriseButton
      tone="primary"
      onClick={startNewDraft}
      icon={<Plus aria-hidden="true" className="h-4 w-4" />}
    >
      New draft
    </EnterpriseButton>
  ) : null;

  return (
    <div className="space-y-4">
      {error && !detailsOpen && !editorOpen && (
        <EnterpriseErrorState title="The changes could not be loaded" message={error} onRetry={loadLifecycle} />
      )}

      {resultMessage && !detailsOpen && !editorOpen && (
        <Notice tone={resultTone} onDismiss={() => setResultMessage(null)}>
          {resultMessage}
        </Notice>
      )}

      {isEmpty ? (
        <div className={SOC_CONTROL_CLASSES.section}>
          <EnterpriseEmptyState
            title="No changes yet"
            description={
              canCreate
                ? "Propose a rule, suppression or exception as a draft. An administrator approves it and applies it to the active configuration."
                : "Proposed rules, suppressions and exceptions are listed here, from the draft to the active configuration."
            }
            action={newDraftButton}
          />
        </div>
      ) : (
        <>
          <EnterpriseFilterBar label="Filter changes">
            <EnterpriseSearchInput
              label="Search changes"
              hideLabel
              value={search}
              onChange={setSearch}
              onClear={() => setSearch("")}
              placeholder="Search title, key, owner, reason or content..."
              containerClassName="min-w-[16rem] flex-1"
            />
            <EnterpriseSelect
              variant="inline"
              label="State"
              value={stateFilter}
              onChange={setStateFilter}
              options={[
                { value: "ALL", label: "Any" },
                ...LIFECYCLE_STATES.map((state) => ({
                  value: state,
                  label: LIFECYCLE_STATE_VIEW[state].label,
                })),
              ]}
            />
            <EnterpriseSelect
              variant="inline"
              label="Type"
              value={policyFilter}
              onChange={setPolicyFilter}
              options={[
                { value: "ALL", label: "Any" },
                ...POLICY_TYPES.map((type) => ({ value: type, label: plainLabel(type) })),
              ]}
            />
            <EnterpriseButton
              onClick={() => setMoreFilters((value) => !value)}
              aria-expanded={moreFilters}
              icon={<SlidersHorizontal aria-hidden="true" className="h-4 w-4" />}
            >
              {moreFilterCount > 0 ? `More filters (${moreFilterCount})` : "More filters"}
            </EnterpriseButton>
            {newDraftButton}
          </EnterpriseFilterBar>

          {moreFilters && (
            <EnterpriseFilterBar label="More filters for changes">
              <EnterpriseSelect
                variant="inline"
                label="Source"
                value={sourceFilter}
                onChange={setSourceFilter}
                options={[
                  { value: "ALL", label: "Any" },
                  ...SOURCE_SYSTEMS.map((source) => ({ value: source, label: plainLabel(source) })),
                ]}
              />
              <EnterpriseSelect
                variant="inline"
                label="Validation"
                value={validationFilter}
                onChange={setValidationFilter}
                options={[
                  { value: "ALL", label: "Any" },
                  ...VALIDATION_STATUSES.map((status) => ({ value: status, label: plainLabel(status) })),
                ]}
              />
              <EnterpriseSearchInput
                label="Owner"
                hideLabel
                value={ownerFilter}
                onChange={setOwnerFilter}
                onClear={() => setOwnerFilter("")}
                placeholder="Owner"
                containerClassName="w-52"
              />
            </EnterpriseFilterBar>
          )}

          <LifecycleTable
            items={items}
            loading={loading}
            loaded={Boolean(data)}
            onClearFilters={clearFilters}
            onOpen={openItem}
          />
        </>
      )}

      {active && detailsOpen && selectedItem && (
        <LifecycleDetailsDialog
          canAdmin={canAdmin}
          canEdit={canEdit(selectedItem)}
          canOperate={canOperate}
          currentUser={currentUser}
          detail={detail?.itemId === selectedItem.id ? detail : null}
          error={askingOverDetails ? null : error}
          item={selectedItem}
          result={resultMessage ? { message: resultMessage, tone: resultTone } : null}
          saving={saving}
          onAction={runAction}
          onApply={(item) => { setError(null); setApplyTarget(item); }}
          onAskReason={(request) => { setError(null); setReasonRequest(request); }}
          onClose={closeItem}
          onDelete={(item) => { setError(null); setDeleteTarget(item); }}
          onEdit={editItem}
          onOpenServices={() => { closeItem(); onOpenServices(); }}
        />
      )}

      {active && editorOpen && (
        <LifecycleEditorDialog
          canCreate={canCreate}
          editing={editingItemId !== null}
          error={error}
          form={form}
          saving={saving}
          onChange={setForm}
          onClose={() => { if (dirty) setConfirmDiscard(true); else closeEditor(); }}
          onReset={dirty ? () => setForm(formBaseline) : null}
          onSubmit={submitForm}
        />
      )}

      <DiscardChangesDialog
        open={active && editorOpen && confirmDiscard}
        onKeep={() => setConfirmDiscard(false)}
        onDiscard={closeEditor}
      />

      {active && reasonRequest && (
        <ReasonDialog
          title={reasonRequest.kind === "reject" ? "Reject this change" : "Disable this change"}
          description={reasonRequest.item.title}
          reasonLabel={reasonRequest.kind === "reject" ? "Rejection reason" : "Disable reason"}
          confirmLabel={reasonRequest.kind === "reject" ? "Reject" : "Disable"}
          confirmTone="danger"
          busy={saving}
          error={error}
          onCancel={() => { setError(null); setReasonRequest(null); }}
          onConfirm={(reason) =>
            void runAction(
              reasonRequest.item,
              reasonRequest.kind,
              reasonRequest.kind === "reject"
                ? { rejection_reason: reason }
                : { disable_reason: reason }
            )
          }
        />
      )}

      <EnterpriseConfirmationDialog
        open={active && Boolean(applyTarget)}
        title="Apply this change"
        description={applyTarget ? `Apply "${applyTarget.title}" to the active configuration?` : undefined}
        confirmLabel="Apply"
        confirmTone="primary"
        busy={saving}
        onCancel={() => { setError(null); setApplyTarget(null); }}
        onConfirm={() =>
          applyTarget
            ? runAction(applyTarget, "apply", { comment: "Apply approved lifecycle item." })
            : undefined
        }
      >
        {error && <EnterpriseErrorState title="The change was not applied" message={error} />}
      </EnterpriseConfirmationDialog>

      <EnterpriseConfirmationDialog
        open={active && Boolean(deleteTarget)}
        title="Delete draft"
        description={deleteTarget ? `Delete draft "${deleteTarget.title}"? Scope: ${String(deleteTarget.content_json.scope || "-")}. This removes the draft.` : undefined}
        confirmLabel="Delete draft"
        busy={saving}
        onCancel={() => { setError(null); setDeleteTarget(null); }}
        onConfirm={() => deleteTarget ? deleteDraft(deleteTarget) : undefined}
      >
        {error && <EnterpriseErrorState title="The draft was not deleted" message={error} />}
      </EnterpriseConfirmationDialog>
    </div>
  );
}

function LifecycleTable({
  items,
  loading,
  loaded,
  onClearFilters,
  onOpen,
}: {
  items: LifecycleItem[];
  loading: boolean;
  loaded: boolean;
  onClearFilters: () => void;
  onOpen: (item: LifecycleItem) => void;
}) {
  if (!loaded) {
    return loading ? <EnterpriseSkeleton label="Loading changes" rows={4} /> : null;
  }

  if (items.length === 0) {
    return (
      <div className={SOC_CONTROL_CLASSES.section}>
        <EnterpriseEmptyState
          title="No changes match these filters"
          action={
            <EnterpriseButton size="xs" onClick={onClearFilters}>
              Clear filters
            </EnterpriseButton>
          }
        />
      </div>
    );
  }

  return (
    <div className={cx(SOC_CONTROL_CLASSES.section, "relative overflow-x-auto")} aria-busy={loading}>
      <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[900px]")}>
        <colgroup>
          <col className="w-[34%]" />
          <col className="w-[18%]" />
          <col className="w-[22%]" />
          <col className="w-[17%]" />
          <col className="w-[9%]" />
        </colgroup>
        <thead className={SOC_TABLE_CLASSES.head}>
          <tr>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Change</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>State</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Next step</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Updated</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>
              <span className="sr-only">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody className={SOC_TABLE_CLASSES.body}>
          {items.map((item) => {
            const view = lifecycleStateView(item.state);

            return (
              <tr key={item.id} className={SOC_TABLE_CLASSES.row}>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <button
                    type="button"
                    onClick={() => onOpen(item)}
                    className={cx(
                      "line-clamp-2 max-w-full break-words rounded-sm text-left font-medium text-slate-100 hover:text-cyan-300",
                      SOC_CONTROL_CLASSES.focus
                    )}
                  >
                    {item.title}
                  </button>
                  <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate")} title={item.rule_key}>
                    {plainLabel(item.policy_type)} · v{item.version_number} · {item.rule_key}
                  </span>
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <StatusText tone={view.tone}>{view.label}</StatusText>
                  {item.state !== "FAILED_VALIDATION" && (
                    <span className={cx(SOC_TABLE_CLASSES.secondary, "pl-4")}>
                      {item.validation_status === "not_validated"
                        ? "Not validated"
                        : `Validation ${plainLabel(item.validation_status).toLowerCase()}`}
                    </span>
                  )}
                </td>
                <td className={cx(SOC_TABLE_CLASSES.cell, "text-slate-400")}>{view.next}</td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  {formatDateTime(item.updated_at)}
                  <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate")}>
                    Owner: {item.owner || "-"}
                  </span>
                </td>
                <td className={cx(SOC_TABLE_CLASSES.cell, "text-right")}>
                  <EnterpriseButton size="xs" onClick={() => onOpen(item)} ariaLabel={`Open ${item.title}`}>
                    Open
                  </EnterpriseButton>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
