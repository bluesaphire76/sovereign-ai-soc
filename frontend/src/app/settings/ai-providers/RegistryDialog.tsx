"use client";

import { useState } from "react";
import { ENTERPRISE_FIELD_CLASS, EnterpriseField } from "@/components/enterprise";
import { SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import FormDialog from "./FormDialog";
import { externalReceivers, type ProviderConfig, type ProvidersResponse } from "./provider-model";

export type RegistryDraft = {
  default_provider: string;
  external_providers_enabled: boolean;
  reason: string;
};

function optionLabel(provider: ProviderConfig) {
  if (!provider.configured) return `${provider.display_name} (not configured)`;
  return provider.enabled ? provider.display_name : `${provider.display_name} (disabled)`;
}

type RegistryDialogProps = {
  data: ProvidersResponse;
  saving: boolean;
  error: string | null;
  onSave: (draft: RegistryDraft) => void;
  onClose: () => void;
};

/** Settings that apply to all providers: the default and the external switch. */
export default function RegistryDialog({ data, saving, error, onSave, onClose }: RegistryDialogProps) {
  const [draft, setDraft] = useState<RegistryDraft>({
    default_provider: data.default_provider,
    external_providers_enabled: data.external_providers_enabled,
    reason: "",
  });
  const dirty =
    draft.default_provider !== data.default_provider ||
    draft.external_providers_enabled !== data.external_providers_enabled ||
    draft.reason !== "";
  const receivers = externalReceivers(data.providers, true);

  function change(patch: Partial<RegistryDraft>) {
    setDraft((current) => ({ ...current, ...patch }));
  }

  return (
    <FormDialog
      title="Default and external providers"
      description="These settings apply to all AI features."
      dirty={dirty}
      saving={saving}
      saveLabel="Save settings"
      saveDisabled={!draft.reason.trim()}
      error={error}
      onSave={() => onSave(draft)}
      onClose={onClose}
    >
      <EnterpriseField
        label="Default provider"
        hint="It must be enabled and configured, otherwise another provider is used."
      >
        <select
          value={draft.default_provider}
          onChange={(event) => change({ default_provider: event.target.value })}
          className={ENTERPRISE_FIELD_CLASS}
        >
          {data.providers.map((provider) => (
            <option key={provider.key} value={provider.key}>
              {optionLabel(provider)}
            </option>
          ))}
        </select>
      </EnterpriseField>

      <label className="flex items-start gap-3">
        <input
          type="checkbox"
          checked={draft.external_providers_enabled}
          onChange={(event) => change({ external_providers_enabled: event.target.checked })}
          className="mt-0.5 h-4 w-4 accent-cyan-500"
        />
        <span>
          <span className="block text-sm font-medium text-slate-100">Allow external providers</span>
          <span className="block text-xs leading-5 text-slate-500">
            When this is off, no external provider can receive data, whatever its own settings are.
          </span>
        </span>
      </label>

      {draft.external_providers_enabled && (
        <p className={cx("rounded-lg border p-3 text-sm", SOC_TONE_CLASSES.warning.card)}>
          Security data may leave your network.{" "}
          {receivers.length > 0
            ? `Ready to receive it: ${receivers.map((provider) => provider.display_name).join(", ")}.`
            : "No external provider is ready to receive it yet."}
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
