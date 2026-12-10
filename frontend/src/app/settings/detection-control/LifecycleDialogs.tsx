"use client";

import type { FormEvent } from "react";
import {
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseModal,
  EnterpriseTextButton,
  ENTERPRISE_FIELD_CLASS,
} from "@/components/enterprise";
import type { AuthUser } from "@/lib/auth";
import { formatDateTime } from "@/lib/format";
import { cx, type SocTone } from "@/lib/semantic-styles";
import {
  POLICY_TYPES,
  SOURCE_SYSTEMS,
  lifecycleStateView,
  type LifecycleDetailData,
  type LifecycleDraft,
  type LifecycleItem,
  type PolicyType,
  type ValidationFinding,
} from "./lifecycle";
import {
  DialogSection,
  DiffSummary,
  FactGrid,
  JsonBlock,
  Notice,
  StatusText,
  TechnicalDetails,
  ValidationSummary,
  formatDay,
  plainLabel,
  type Fact,
} from "./shared";

export type LifecycleReasonRequest = { kind: "reject" | "disable"; item: LifecycleItem };

type LifecycleActionHandlers = {
  onAction: (item: LifecycleItem, action: string, payload?: Record<string, unknown>) => void;
  onApply: (item: LifecycleItem) => void;
  onAskReason: (request: LifecycleReasonRequest) => void;
  onDelete: (item: LifecycleItem) => void;
  onEdit: (item: LifecycleItem) => void;
};

type LifecyclePermissions = {
  canAdmin: boolean;
  canEdit: boolean;
  canOperate: boolean;
  currentUser: AuthUser | null;
};

function findingTexts(findings: ValidationFinding[]) {
  return findings.map((finding) => `${plainLabel(finding.field)}: ${finding.message}`);
}

/** The steps that the state of the change and the role of the user allow. */
function LifecycleActions({
  canAdmin,
  canEdit,
  canOperate,
  currentUser,
  item,
  saving,
  onAction,
  onApply,
  onAskReason,
  onDelete,
  onEdit,
}: LifecyclePermissions & LifecycleActionHandlers & { item: LifecycleItem; saving: boolean }) {
  return (
    <>
      {canEdit &&
        item.state === "DRAFT" &&
        (currentUser?.role === "ADMIN" || item.created_by_user_id === currentUser?.id) && (
        <EnterpriseButton tone="danger" disabled={saving} onClick={() => onDelete(item)}>
          Delete draft
        </EnterpriseButton>
      )}
      {canOperate && ["REJECTED", "DISABLED", "ACTIVE", "SUPERSEDED"].includes(item.state) && (
        <EnterpriseButton disabled={saving} onClick={() => onAction(item, "clone", {})}>
          Clone as draft
        </EnterpriseButton>
      )}
      {canOperate && ["PROPOSED", "FAILED_VALIDATION", "REJECTED", "DISABLED"].includes(item.state) && (
        <EnterpriseButton
          disabled={saving}
          onClick={() => onAction(item, "return-to-draft", { comment: "Returned for editing." })}
        >
          Return to draft
        </EnterpriseButton>
      )}
      {canEdit && (
        <EnterpriseButton disabled={saving} onClick={() => onEdit(item)}>
          Edit
        </EnterpriseButton>
      )}
      {canOperate && ["DRAFT", "PROPOSED", "FAILED_VALIDATION"].includes(item.state) && (
        <EnterpriseButton disabled={saving} onClick={() => onAction(item, "validate", {})}>
          Validate
        </EnterpriseButton>
      )}
      {canAdmin && item.state === "ACTIVE" && (
        <EnterpriseButton
          tone="danger"
          disabled={saving}
          onClick={() => onAskReason({ kind: "disable", item })}
        >
          Disable
        </EnterpriseButton>
      )}
      {canAdmin && ["PROPOSED", "APPROVED"].includes(item.state) && (
        <EnterpriseButton
          tone="danger"
          disabled={saving}
          onClick={() => onAskReason({ kind: "reject", item })}
        >
          Reject
        </EnterpriseButton>
      )}
      {canOperate && ["DRAFT", "FAILED_VALIDATION"].includes(item.state) && (
        <EnterpriseButton
          tone="primary"
          disabled={saving}
          onClick={() => onAction(item, "submit", { comment: "Ready for admin approval." })}
        >
          Submit for approval
        </EnterpriseButton>
      )}
      {canAdmin && item.state === "PROPOSED" && (
        <EnterpriseButton
          tone="primary"
          disabled={saving}
          onClick={() => onAction(item, "approve", { approval_comment: "Reviewed for controlled apply." })}
        >
          Approve
        </EnterpriseButton>
      )}
      {canAdmin && item.state === "APPROVED" && (
        <EnterpriseButton tone="primary" disabled={saving} onClick={() => onApply(item)}>
          Apply
        </EnterpriseButton>
      )}
    </>
  );
}

export function LifecycleDetailsDialog({
  detail,
  error,
  item,
  result,
  saving,
  onClose,
  onOpenServices,
  ...actions
}: LifecyclePermissions &
  LifecycleActionHandlers & {
    detail: LifecycleDetailData | null;
    error: string | null;
    item: LifecycleItem;
    result: { message: string; tone: SocTone } | null;
    saving: boolean;
    onClose: () => void;
    onOpenServices: () => void;
  }) {
  const view = lifecycleStateView(item.state);
  const pendingText = error ? "Not available." : "Loading...";
  // A rolled back change has no next step, and an approved one waits for an administrator.
  const hasActions =
    actions.canOperate &&
    item.state !== "ROLLED_BACK" &&
    (actions.canAdmin || item.state !== "APPROVED");
  const texts: Array<[string, string | null]> = [
    ["Business reason", item.business_reason],
    ["Description", item.description],
    ["Risk note", item.risk_note],
    ["Rejection reason", item.rejection_reason],
    ["Reason for disabling", item.disable_reason],
  ];
  const facts: Fact[] = [
    { label: "State", value: <StatusText tone={view.tone}>{view.label}</StatusText> },
    { label: "Next step", value: view.next },
    { label: "Owner", value: item.owner || "-" },
    { label: "Source", value: plainLabel(item.source_system) },
    { label: "Created by", value: item.created_by_username || "-" },
    { label: "Expires", value: formatDay(item.expires_at, "No expiry date") },
    { label: "Approved", value: formatDateTime(item.approved_at, "Not yet") },
    {
      label: "Configuration version",
      value: item.related_config_version_id
        ? `Record #${item.related_config_version_id}`
        : "None yet",
    },
    {
      label: "Restart after applying",
      value: item.restart_recommended ? (
        <>
          {item.affected_services.join(", ") || "Recommended"}{" "}
          <EnterpriseTextButton onClick={onOpenServices}>Open services</EnterpriseTextButton>
        </>
      ) : (
        item.affected_services.join(", ") || "Not needed"
      ),
    },
    ...(item.disabled_at ? [{ label: "Disabled", value: formatDateTime(item.disabled_at) }] : []),
    ...texts.flatMap(([label, value]) => (value ? [{ label, value, wide: true }] : [])),
  ];

  return (
    <EnterpriseModal
      open
      title={item.title}
      description={`${plainLabel(item.policy_type)} · v${item.version_number} · ${item.rule_key}`}
      onClose={onClose}
      closeDisabled={saving}
      className="!w-[min(52rem,calc(100vw-2rem))]"
      actions={
        hasActions ? <LifecycleActions {...actions} item={item} saving={saving} /> : undefined
      }
    >
      <div className="space-y-4 py-1">
        <FactGrid facts={facts} />

        <DialogSection title="Validation">
          {item.validation_status === "not_validated" &&
          item.validation_errors.length === 0 &&
          item.validation_warnings.length === 0 ? (
            <p className="text-sm text-slate-500">Not validated yet.</p>
          ) : (
            <ValidationSummary
              valid={item.validation_status !== "failed" && item.validation_errors.length === 0}
              errors={findingTexts(item.validation_errors)}
              warnings={findingTexts(item.validation_warnings)}
            />
          )}
        </DialogSection>

        <DialogSection title="Difference from the active configuration">
          {detail ? (
            <DiffSummary diff={detail.diff} />
          ) : (
            <p className="text-sm text-slate-500">{pendingText}</p>
          )}
        </DialogSection>

        <TechnicalDetails title="Rule content">
          <JsonBlock value={item.content_json} />
        </TechnicalDetails>

        <TechnicalDetails title={detail ? `History (${detail.history.events.length})` : "History"}>
          {detail ? (
            <ol className="max-h-72 divide-y divide-slate-800 overflow-auto text-sm">
              {detail.history.events.map((event) => (
                <li key={event.id} className="py-2">
                  <div className="text-slate-200">
                    {plainLabel(event.action)}
                    {event.to_state && event.to_state !== event.from_state && (
                      <span className="text-slate-500">
                        {" · "}
                        {event.from_state ? `${lifecycleStateView(event.from_state).label} → ` : ""}
                        {lifecycleStateView(event.to_state).label}
                      </span>
                    )}
                  </div>
                  <div className="text-xs leading-5 text-slate-500">
                    {formatDateTime(event.timestamp)} · {event.actor || "system"}
                    {event.comment ? ` · ${event.comment}` : ""}
                  </div>
                </li>
              ))}
            </ol>
          ) : (
            <p className="text-sm text-slate-500">{pendingText}</p>
          )}
        </TechnicalDetails>

        {error && <EnterpriseErrorState title="The request failed" message={error} />}
        {result && <Notice tone={result.tone}>{result.message}</Notice>}
      </div>
    </EnterpriseModal>
  );
}

export function LifecycleEditorDialog({
  canCreate,
  editing,
  error,
  form,
  saving,
  onChange,
  onClose,
  onReset,
  onSubmit,
}: {
  canCreate: boolean;
  editing: boolean;
  error: string | null;
  form: LifecycleDraft;
  saving: boolean;
  onChange: (value: LifecycleDraft) => void;
  onClose: () => void;
  /** null when there is nothing to undo. */
  onReset: (() => void) | null;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const textInput = (
    key: "rule_key" | "title" | "owner" | "scope" | "action" | "expires_at",
    type = "text"
  ) => (
    <input
      type={type}
      value={form[key]}
      onChange={(event) => onChange({ ...form, [key]: event.target.value })}
      className={ENTERPRISE_FIELD_CLASS}
    />
  );
  const textArea = (
    key: "business_reason" | "description" | "risk_note" | "match_json" | "content_json",
    rows: number,
    monospace = false
  ) => (
    <textarea
      value={form[key]}
      rows={rows}
      onChange={(event) => onChange({ ...form, [key]: event.target.value })}
      className={cx(ENTERPRISE_FIELD_CLASS, monospace && "font-mono leading-5")}
    />
  );

  return (
    <EnterpriseModal
      open
      title={editing ? "Edit draft" : "New draft"}
      description="A draft changes nothing until it is approved and applied."
      onClose={onClose}
      closeDisabled={saving}
      className="!w-[min(48rem,calc(100vw-2rem))]"
    >
      <form onSubmit={onSubmit} className="space-y-4 py-1">
        <fieldset disabled={!canCreate || saving} className="grid min-w-0 gap-4 sm:grid-cols-2">
          <EnterpriseField label="Title" className="sm:col-span-2">
            {textInput("title")}
          </EnterpriseField>
          <EnterpriseField label="Type">
            <select
              value={form.policy_type}
              onChange={(event) => onChange({ ...form, policy_type: event.target.value as PolicyType })}
              className={ENTERPRISE_FIELD_CLASS}
            >
              {POLICY_TYPES.map((type) => (
                <option key={type} value={type}>
                  {plainLabel(type)}
                </option>
              ))}
            </select>
          </EnterpriseField>
          <EnterpriseField label="Source system">
            <select
              value={form.source_system}
              onChange={(event) => onChange({ ...form, source_system: event.target.value })}
              className={ENTERPRISE_FIELD_CLASS}
            >
              {SOURCE_SYSTEMS.map((source) => (
                <option key={source} value={source}>
                  {plainLabel(source)}
                </option>
              ))}
            </select>
          </EnterpriseField>
          <EnterpriseField label="Scope">{textInput("scope")}</EnterpriseField>
          <EnterpriseField label="Action" hint="Noise suppressions must use: suppress">
            {textInput("action")}
          </EnterpriseField>
          <EnterpriseField
            label="Match criteria (JSON)"
            hint={editing ? undefined : "The values shown are an example: replace them."}
            className="sm:col-span-2"
          >
            {textArea("match_json", 5, true)}
          </EnterpriseField>
          <EnterpriseField label="Business reason" className="sm:col-span-2">
            {textArea("business_reason", 2)}
          </EnterpriseField>
          <EnterpriseField label="Owner">{textInput("owner")}</EnterpriseField>
          <EnterpriseField label="Expires on" hint="Suppressions and exceptions should have one.">
            {textInput("expires_at", "date")}
          </EnterpriseField>
          <EnterpriseField label="Description (optional)" className="sm:col-span-2">
            {textArea("description", 2)}
          </EnterpriseField>
          <EnterpriseField label="Risk note (optional)" className="sm:col-span-2">
            {textArea("risk_note", 2)}
          </EnterpriseField>
          <EnterpriseField
            label="Rule key (optional)"
            hint="Drafts with the same key are versions of the same rule."
            className="sm:col-span-2"
          >
            {textInput("rule_key")}
          </EnterpriseField>
          <div className="min-w-0 sm:col-span-2">
            <TechnicalDetails title="Full content (JSON)">
              <EnterpriseField
                label="Full content"
                hint="For extra fields only: source, scope, action and match criteria come from the fields above."
              >
                {textArea("content_json", 10, true)}
              </EnterpriseField>
            </TechnicalDetails>
          </div>
        </fieldset>

        {error && <EnterpriseErrorState title="The draft was not saved" message={error} />}

        <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800 pt-4">
          {onReset && (
            <EnterpriseButton tone="ghost" onClick={onReset} disabled={saving}>
              Undo changes
            </EnterpriseButton>
          )}
          <EnterpriseButton onClick={onClose} disabled={saving}>
            Cancel
          </EnterpriseButton>
          <EnterpriseButton tone="primary" type="submit" disabled={!canCreate || saving}>
            {saving ? "Saving..." : editing ? "Save draft" : "Create draft"}
          </EnterpriseButton>
        </div>
      </form>
    </EnterpriseModal>
  );
}
