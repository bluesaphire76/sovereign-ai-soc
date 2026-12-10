"use client";

import { useState } from "react";
import { ENTERPRISE_FIELD_CLASS, EnterpriseField } from "@/components/enterprise";
import { SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import FormDialog from "./FormDialog";
import {
  blocksExternalRequests,
  csvToList,
  providerTypeLabel,
  type ProviderConfig,
} from "./provider-model";

export type ProviderDraft = {
  enabled: boolean;
  base_url: string;
  model: string;
  timeout_seconds: string;
  max_tokens: string;
  feature_allowlist: string;
  redaction_mode: string;
  reason: string;
};

const REDACTION_OPTIONS = [
  { value: "BLOCK_EXTERNAL", label: "Block external" },
  { value: "LOCAL_ONLY", label: "Local only" },
  { value: "METADATA_ONLY", label: "Metadata only" },
  { value: "REDACTED_CONTEXT", label: "Redacted context" },
];

function providerToDraft(provider: ProviderConfig): ProviderDraft {
  return {
    enabled: provider.enabled,
    base_url: provider.base_url || "",
    model: provider.model || "",
    timeout_seconds: String(provider.timeout_seconds ?? 30),
    max_tokens:
      provider.max_tokens === null || provider.max_tokens === undefined
        ? ""
        : String(provider.max_tokens),
    feature_allowlist: provider.feature_allowlist.join(", "),
    redaction_mode: provider.redaction_mode,
    reason: "",
  };
}

type ProviderEditDialogProps = {
  provider: ProviderConfig;
  inUse: boolean;
  externalEnabled: boolean;
  saving: boolean;
  error: string | null;
  onSave: (provider: ProviderConfig, draft: ProviderDraft) => void;
  onClose: () => void;
};

export default function ProviderEditDialog({
  provider,
  inUse,
  externalEnabled,
  saving,
  error,
  onSave,
  onClose,
}: ProviderEditDialogProps) {
  const [initial] = useState(() => providerToDraft(provider));
  const [draft, setDraft] = useState(initial);
  const dirty = JSON.stringify(draft) !== JSON.stringify(initial);

  function change(patch: Partial<ProviderDraft>) {
    setDraft((current) => ({ ...current, ...patch }));
  }

  const opensExternal =
    provider.external &&
    draft.enabled &&
    !blocksExternalRequests(draft.redaction_mode) &&
    csvToList(draft.feature_allowlist).length > 0;

  return (
    <FormDialog
      title={`Edit ${provider.display_name}`}
      description={providerTypeLabel(provider)}
      dirty={dirty}
      saving={saving}
      saveLabel="Save provider"
      saveDisabled={!draft.reason.trim()}
      error={error}
      onSave={() => onSave(provider, draft)}
      onClose={onClose}
    >
      <label className="flex items-start gap-3">
        <input
          type="checkbox"
          checked={draft.enabled}
          onChange={(event) => change({ enabled: event.target.checked })}
          className="mt-0.5 h-4 w-4 accent-cyan-500"
        />
        <span>
          <span className="block text-sm font-medium text-slate-100">Enabled</span>
          <span className="block text-xs leading-5 text-slate-500">
            A disabled provider receives no requests.
          </span>
        </span>
      </label>

      {inUse && !draft.enabled && (
        <p className={cx("rounded-lg border p-3 text-sm", SOC_TONE_CLASSES.warning.card)}>
          This provider answers all AI requests now. If you disable it, AI features stop working.
        </p>
      )}

      <div className="grid gap-4 sm:grid-cols-2">
        <EnterpriseField label="Address (base URL)" className="sm:col-span-2">
          <input
            value={draft.base_url}
            onChange={(event) => change({ base_url: event.target.value })}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
        <EnterpriseField label="Model" className="sm:col-span-2">
          <input
            value={draft.model}
            onChange={(event) => change({ model: event.target.value })}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
        <EnterpriseField label="Timeout in seconds">
          <input
            type="number"
            step="any"
            value={draft.timeout_seconds}
            onChange={(event) => change({ timeout_seconds: event.target.value })}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
        <EnterpriseField label="Maximum answer length in tokens" hint="Empty keeps the current value.">
          <input
            type="number"
            value={draft.max_tokens}
            onChange={(event) => change({ max_tokens: event.target.value })}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>
      </div>

      <EnterpriseField
        label="Data handling"
        hint={
          provider.external
            ? "Block external and Local only stop every request to this provider. With the other two, the policy of each feature in AI data control decides what is sent."
            : "Local providers normally use Local only."
        }
      >
        <select
          value={draft.redaction_mode}
          onChange={(event) => change({ redaction_mode: event.target.value })}
          className={ENTERPRISE_FIELD_CLASS}
        >
          {REDACTION_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </EnterpriseField>

      <EnterpriseField label="Allowed features" hint="Feature keys, separated by commas.">
        <textarea
          rows={3}
          value={draft.feature_allowlist}
          onChange={(event) => change({ feature_allowlist: event.target.value })}
          className={cx(ENTERPRISE_FIELD_CLASS, "font-mono text-[13px]")}
        />
      </EnterpriseField>

      {provider.api_key_configured !== null && (
        <p className="text-sm text-slate-400">
          API key: {provider.api_key_configured ? "set" : "not set"}. Keys are stored in the server
          configuration and are never shown here.
        </p>
      )}

      {opensExternal && (
        <p className={cx("rounded-lg border p-3 text-sm", SOC_TONE_CLASSES.warning.card)}>
          {externalEnabled
            ? `External providers are on. With these settings, ${provider.display_name} can receive security data${provider.configured ? "" : " as soon as its setup is complete"}.`
            : `External providers are off now. If they are turned on, ${provider.display_name} can receive security data with these settings.`}
        </p>
      )}

      <EnterpriseField label="Reason for the change" hint="Required. It is saved in the security audit.">
        <textarea
          rows={2}
          value={draft.reason}
          onChange={(event) => change({ reason: event.target.value })}
          className={ENTERPRISE_FIELD_CLASS}
        />
      </EnterpriseField>
    </FormDialog>
  );
}
