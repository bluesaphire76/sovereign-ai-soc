"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import {
  EnterpriseButton,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseModal,
  EnterpriseTextButton,
  ENTERPRISE_FIELD_CLASS,
} from "@/components/enterprise";
import {
  MATCHER_KINDS,
  RULE_TYPES,
  type MatcherKind,
  type RuleFormState,
  type RuleType,
  type ValidationResult,
} from "./entries";
import { DialogSection, DiscardChangesDialog, Notice, ValidationSummary, plainLabel } from "./shared";

/** Create or change a managed entry. The form lives in the page, so nothing is lost on a refresh. */
export default function EntryEditorDialog({
  editing,
  form,
  baseline,
  saving,
  saved,
  error,
  validation,
  advisory,
  onChange,
  onClose,
  onOpenVersions,
  onSubmit,
}: {
  editing: boolean;
  form: RuleFormState;
  baseline: RuleFormState;
  saving: boolean;
  saved: boolean;
  error: string | null;
  validation: ValidationResult | null;
  advisory: ReactNode;
  onChange: (value: RuleFormState) => void;
  onClose: () => void;
  onOpenVersions: () => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const dirty = JSON.stringify(form) !== JSON.stringify(baseline);
  const linked = typeof form.metadata.inventory_id === "string";

  function requestClose() {
    if (dirty) {
      setConfirmDiscard(true);
      return;
    }

    onClose();
  }

  return (
    <>
      <EnterpriseModal
        open
        title={editing ? "Edit entry" : linked ? "Manage this item" : "New entry"}
        description={
          editing || !linked
            ? "Saved entries go into the next configuration version."
            : "Creates an entry that manages the discovered item. The item itself is not changed."
        }
        onClose={requestClose}
        closeDisabled={saving}
        className="!w-[min(48rem,calc(100vw-2rem))]"
      >
        <form onSubmit={onSubmit} className="space-y-4 py-1">
          <fieldset disabled={saving} className="grid min-w-0 gap-4 sm:grid-cols-2">
            <EnterpriseField label="Name" className="sm:col-span-2">
              <input
                value={form.name}
                onChange={(event) => onChange({ ...form, name: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>

            <EnterpriseField label="Type">
              <select
                value={form.type}
                onChange={(event) => onChange({ ...form, type: event.target.value as RuleType })}
                className={ENTERPRISE_FIELD_CLASS}
              >
                {RULE_TYPES.map((type) => (
                  <option key={type} value={type}>
                    {plainLabel(type)}
                  </option>
                ))}
              </select>
            </EnterpriseField>

            <EnterpriseField
              label="Scope"
              hint="A host name, host:NAME, user:NAME, rule:ID or a network such as 10.20.30.0/24. Use global only for a narrow match."
            >
              <input
                value={form.scope}
                onChange={(event) => onChange({ ...form, scope: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>

            <EnterpriseField label="Match by">
              <select
                value={form.matcher_kind}
                onChange={(event) =>
                  onChange({ ...form, matcher_kind: event.target.value as MatcherKind })
                }
                className={ENTERPRISE_FIELD_CLASS}
              >
                {MATCHER_KINDS.map((kind) => (
                  <option key={kind.value} value={kind.value}>
                    {kind.label}
                  </option>
                ))}
              </select>
            </EnterpriseField>

            <EnterpriseField label="Owner">
              <input
                value={form.owner}
                onChange={(event) => onChange({ ...form, owner: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>

            <EnterpriseField
              label="Value to match"
              hint={MATCHER_KINDS.find((kind) => kind.value === form.matcher_kind)?.hint}
              className="sm:col-span-2"
            >
              <textarea
                value={form.matcher_value}
                onChange={(event) => onChange({ ...form, matcher_value: event.target.value })}
                rows={3}
                className={`${ENTERPRISE_FIELD_CLASS} font-mono`}
              />
            </EnterpriseField>

            <EnterpriseField label="Reason" hint="Why this entry is needed." className="sm:col-span-2">
              <textarea
                value={form.reason}
                onChange={(event) => onChange({ ...form, reason: event.target.value })}
                rows={2}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>

            <EnterpriseField label="Description (optional)" className="sm:col-span-2">
              <textarea
                value={form.description}
                onChange={(event) => onChange({ ...form, description: event.target.value })}
                rows={2}
                className={ENTERPRISE_FIELD_CLASS}
              />
            </EnterpriseField>

            <label className="flex items-center gap-2.5 text-sm text-slate-300 sm:col-span-2">
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(event) => onChange({ ...form, enabled: event.target.checked })}
                className="h-4 w-4"
              />
              Enabled
            </label>
          </fieldset>

          {advisory}

          {validation && (
            <DialogSection title="Validation">
              <ValidationSummary
                valid={validation.valid}
                severity={validation.severity}
                errors={validation.messages}
                warnings={validation.warnings}
              />
            </DialogSection>
          )}

          {error && <EnterpriseErrorState title="The entry was not saved" message={error} />}

          {saved && !dirty && !error && (
            <Notice tone="success">
              Entry saved. It becomes part of the active configuration when a new version is applied.{" "}
              <EnterpriseTextButton onClick={onOpenVersions}>Open versions</EnterpriseTextButton>
            </Notice>
          )}

          <div className="flex flex-wrap justify-end gap-2 border-t border-slate-800 pt-4">
            {dirty && (
              <EnterpriseButton tone="ghost" onClick={() => onChange(baseline)} disabled={saving}>
                Undo changes
              </EnterpriseButton>
            )}
            <EnterpriseButton onClick={requestClose} disabled={saving}>
              {saved && !dirty ? "Close" : "Cancel"}
            </EnterpriseButton>
            <EnterpriseButton tone="primary" type="submit" disabled={saving}>
              {saving ? "Saving..." : editing ? "Save" : "Create entry"}
            </EnterpriseButton>
          </div>
        </form>
      </EnterpriseModal>

      <DiscardChangesDialog
        open={confirmDiscard}
        onKeep={() => setConfirmDiscard(false)}
        onDiscard={onClose}
      />
    </>
  );
}
