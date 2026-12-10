"use client";

import { useId, type ReactNode } from "react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseField,
  EnterpriseSection,
} from "@/components/enterprise";
import { formatDateTime } from "@/lib/format";
import { SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import { csvToList, type ProviderConfig } from "../ai-providers/provider-model";
import {
  ROLE_OPTIONS,
  dataAllowedOut,
  draftToUpdate,
  modeDetail,
  policyChanges,
  policySummary,
  roleLabel,
  setCsvMembership,
  type FeaturePolicy,
  type PolicyDraft,
} from "./policy-model";

type SwitchKey =
  | "require_confirmation"
  | "allow_raw_telemetry"
  | "allow_personal_data"
  | "store_payload_hash"
  | "store_redacted_preview"
  | "payload_preview_enabled";

const CONTENT_SWITCHES: { key: SwitchKey; label: string; hint: string }[] = [
  {
    key: "require_confirmation",
    label: "Require confirmation",
    hint: "The user must confirm before data goes to an external provider.",
  },
  {
    key: "allow_raw_telemetry",
    label: "Allow raw telemetry",
    hint: "Raw alerts, requests and payloads are sent too. Detected secrets, addresses and host names inside them are removed.",
  },
  {
    key: "allow_personal_data",
    label: "Allow personal data",
    hint: "User names, e-mail addresses and user records are sent as they are.",
  },
];

const RECORD_SWITCHES: { key: SwitchKey; label: string; hint: string }[] = [
  {
    key: "store_payload_hash",
    label: "Store payload hash",
    hint: "Keeps a fingerprint of each request in the audit log, not its content.",
  },
  {
    key: "store_redacted_preview",
    label: "Store redacted preview",
    hint: "Keeps the content after redaction in the audit log. Not possible with full context.",
  },
  {
    key: "payload_preview_enabled",
    label: "Enable payload preview",
    hint: "Stored with the policy, but not used by the SOC yet.",
  },
];

function contentHint(mode: string) {
  if (mode === "FULL_CONTEXT_ADMIN_ONLY") {
    return "With full context, raw telemetry and personal data are always sent.";
  }
  if (mode === "METADATA_ONLY") return "With metadata only, no content is sent.";
  return modeDetail(mode).external
    ? undefined
    : "These options have an effect only when data may go to external providers.";
}

function Option({
  type,
  name,
  checked,
  label,
  note,
  hint,
  onChange,
}: {
  type: "checkbox" | "radio";
  name?: string;
  checked: boolean;
  label: string;
  note?: string;
  hint?: string;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label
      className={cx(
        "flex cursor-pointer items-start gap-3 rounded-lg px-3 py-2 transition",
        checked && type === "radio" ? "bg-slate-800" : "hover:bg-slate-800/50"
      )}
    >
      <input
        type={type}
        name={name}
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        className="mt-0.5 h-4 w-4 shrink-0 accent-cyan-500"
      />
      <span className="min-w-0">
        <span className="block break-words text-sm font-medium text-slate-100">
          {label}
          {note && <span className="font-normal text-slate-500"> · {note}</span>}
        </span>
        {hint && <span className="block text-xs leading-5 text-slate-400">{hint}</span>}
      </span>
    </label>
  );
}

function OptionGroup({
  title,
  hint,
  children,
  columns = false,
}: {
  title: string;
  hint?: ReactNode;
  children: ReactNode;
  columns?: boolean;
}) {
  return (
    <fieldset className="min-w-0">
      <legend className="text-sm font-semibold text-slate-100">{title}</legend>
      {hint && <p className="mt-0.5 text-xs leading-5 text-slate-400">{hint}</p>}
      <div className={cx("-mx-3 mt-1 grid gap-x-4 gap-y-0.5", columns && "sm:grid-cols-2")}>{children}</div>
    </fieldset>
  );
}

type PolicyEditorProps = {
  policy: FeaturePolicy;
  draft: PolicyDraft;
  modes: string[];
  providers: ProviderConfig[];
  externalEnabled: boolean;
  saving: boolean;
  error: string | null;
  onChange: (draft: PolicyDraft) => void;
  onSave: () => void;
  onDiscard: () => void;
};

export default function PolicyEditor({
  policy,
  draft,
  modes,
  providers,
  externalEnabled,
  saving,
  error,
  onChange,
  onSave,
  onDiscard,
}: PolicyEditorProps) {
  const modeName = useId();
  const rules = draftToUpdate(draft);
  const detail = modeDetail(draft.mode);
  const changes = policyChanges(policy, draft, providers);
  const dirty = changes.length > 0 || draft.reason !== "";
  const changedByOther = policy.updated_at !== draft.base_updated_at;
  // Keep keys of providers that no longer exist visible, so that they can be removed.
  const providerOptions = [
    ...providers.map((provider) => ({
      key: provider.key,
      label: provider.display_name,
      note: provider.external ? "external" : "local",
    })),
    ...rules.allowed_provider_keys
      .filter((key) => !providers.some((provider) => provider.key === key))
      .map((key) => ({ key, label: key, note: "unknown provider" })),
  ];

  function change(patch: Partial<PolicyDraft>) {
    onChange({ ...draft, ...patch });
  }

  function renderSwitch({ key, label, hint }: { key: SwitchKey; label: string; hint: string }) {
    return (
      <Option
        key={key}
        type="checkbox"
        checked={draft[key]}
        label={label}
        hint={hint}
        onChange={(checked) => change({ [key]: checked })}
      />
    );
  }

  return (
    <EnterpriseSection title={`Edit policy: ${policy.display_name}`} description={policy.description}>
      <fieldset disabled={saving} className="min-w-0 space-y-6">
        {changedByOther && (
          <p role="alert" className={cx("rounded-lg border p-3 text-sm", SOC_TONE_CLASSES.warning.card)}>
            This policy was changed{policy.updated_by && ` by ${policy.updated_by}`} on{" "}
            {formatDateTime(policy.updated_at)}, after you started editing. If you save, you overwrite
            that change.
          </p>
        )}

        <OptionGroup title="Where may the data go?">
          {modes.map((mode) => (
            <Option
              key={mode}
              type="radio"
              name={modeName}
              checked={draft.mode === mode}
              label={modeDetail(mode).label}
              hint={policySummary({ ...rules, mode })}
              onChange={() => change({ mode })}
            />
          ))}
        </OptionGroup>

        <OptionGroup
          columns
          title="Limit to these providers"
          hint={
            rules.allowed_provider_keys.length === 0 ? (
              <span className={cx(detail.external && "text-amber-300")}>
                None is selected, so any external provider is allowed.
              </span>
            ) : (
              "Other external providers are refused. Local providers are never limited."
            )
          }
        >
          {providerOptions.map((option) => (
            <Option
              key={option.key}
              type="checkbox"
              checked={rules.allowed_provider_keys.includes(option.key)}
              label={option.label}
              note={option.note}
              onChange={(checked) =>
                change({
                  allowed_provider_keys: setCsvMembership(
                    draft.allowed_provider_keys,
                    option.key,
                    checked
                  ),
                })
              }
            />
          ))}
        </OptionGroup>

        <OptionGroup
          columns
          title="Roles that may use external providers"
          hint="If none is selected, Admin and Analyst are used."
        >
          {ROLE_OPTIONS.map((role) => (
            <Option
              key={role}
              type="checkbox"
              checked={rules.allowed_roles.includes(role)}
              label={roleLabel(role)}
              onChange={(checked) =>
                change({
                  allowed_roles: setCsvMembership(
                    csvToList(draft.allowed_roles.toUpperCase()).join(", "),
                    role,
                    checked
                  ),
                })
              }
            />
          ))}
        </OptionGroup>

        <OptionGroup columns title="Content sent to external providers" hint={contentHint(draft.mode)}>
          {CONTENT_SWITCHES.map(renderSwitch)}
        </OptionGroup>

        <OptionGroup columns title="Records">{RECORD_SWITCHES.map(renderSwitch)}</OptionGroup>

        <div
          className={cx(
            "rounded-lg border p-4",
            detail.external ? SOC_TONE_CLASSES.warning.card : "border-slate-800 bg-slate-950"
          )}
        >
          <h3 className="text-sm font-semibold text-slate-100">After saving</h3>
          <p className="mt-1 text-sm leading-6 text-slate-200">
            {detail.label}. Data allowed out: {dataAllowedOut(rules)}
            {detail.external &&
              (externalEnabled
                ? " External providers are on, so this applies immediately."
                : " External providers are off now, so this applies as soon as they are turned on.")}
          </p>
          {changes.length > 0 ? (
            <ul className="mt-2 space-y-1 text-sm leading-6 text-slate-300">
              {changes.map((item) => (
                <li key={item.label}>
                  <span className="text-slate-400">{item.label}:</span> {item.from} →{" "}
                  <span className="font-medium text-slate-100">{item.to}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 text-sm text-slate-400">You have not changed anything yet.</p>
          )}
        </div>

        <EnterpriseField label="Reason for the change" hint="Required. It is saved in the audit log.">
          <textarea
            rows={3}
            value={draft.reason}
            onChange={(event) => change({ reason: event.target.value })}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>

        {error && (
          <p role="alert" className="whitespace-pre-wrap break-words text-sm text-red-300">
            {error}
          </p>
        )}

        <div className="flex flex-wrap justify-end gap-2">
          <EnterpriseButton disabled={saving} onClick={onDiscard}>
            {dirty ? "Discard changes" : "Cancel"}
          </EnterpriseButton>
          <EnterpriseButton
            tone="primary"
            disabled={saving || !draft.reason.trim()}
            onClick={onSave}
          >
            {saving ? "Saving..." : "Save policy"}
          </EnterpriseButton>
        </div>
      </fieldset>
    </EnterpriseSection>
  );
}
