"use client";

import {
  EnterpriseButton,
  EnterpriseFactList,
  EnterpriseSection,
  type EnterpriseFact,
} from "@/components/enterprise";
import { formatDateTime } from "@/lib/format";
import { SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import type { ProviderConfig } from "../ai-providers/provider-model";
import {
  dataAllowedOut,
  modeDetail,
  policyReach,
  policySummary,
  providersText,
  rolesText,
  type FeaturePolicy,
} from "./policy-model";

function policyFacts(policy: FeaturePolicy, providers: ProviderConfig[]): EnterpriseFact[] {
  const providerText = providersText(policy.allowed_provider_keys, providers);
  const roleText = rolesText(policy.allowed_roles);
  const confirmation = policy.require_confirmation ? "required" : "not required";
  const facts: EnterpriseFact[] = [{ label: "Data allowed out", value: dataAllowedOut(policy) }];

  if (modeDetail(policy.mode).external) {
    facts.push(
      { label: "Providers", value: providerText },
      {
        label: "Roles",
        value:
          policy.mode === "FULL_CONTEXT_ADMIN_ONLY"
            ? `Admin only in this mode. Stored roles: ${roleText}.`
            : roleText,
      },
      { label: "Confirmation", value: `User confirmation is ${confirmation}.` }
    );
  } else {
    facts.push({
      label: "Not in effect",
      value: `Limits stored for external use: ${providerText}; ${roleText}; confirmation ${confirmation}.`,
    });
  }

  facts.push(
    {
      label: "Audit log",
      value: `Payload hash ${policy.store_payload_hash ? "stored" : "not stored"}, redacted preview ${
        policy.store_redacted_preview ? "stored" : "not stored"
      }.`,
    },
    { label: "Payload preview", value: policy.payload_preview_enabled ? "On" : "Off" },
    {
      label: "Last change",
      value: policy.updated_at ? (
        <>
          {formatDateTime(policy.updated_at)}
          {policy.updated_by && ` by ${policy.updated_by}`}
          {policy.update_reason && (
            <span className="mt-0.5 block text-slate-400">{policy.update_reason}</span>
          )}
        </>
      ) : (
        "Never changed"
      ),
    },
    { label: "Feature key", value: policy.feature_key, mono: true }
  );

  return facts;
}

export default function PolicySummary({
  policy,
  providers,
  canEdit,
  onEdit,
}: {
  policy: FeaturePolicy;
  providers: ProviderConfig[];
  canEdit: boolean;
  onEdit: () => void;
}) {
  return (
    <EnterpriseSection
      title={policy.display_name}
      description={policy.description}
      actions={canEdit ? <EnterpriseButton onClick={onEdit}>Edit policy</EnterpriseButton> : null}
    >
      <div className="mb-5 rounded-lg border border-slate-800 bg-slate-950 p-4">
        <p className="flex items-center gap-2 text-base font-semibold text-slate-100" title={policy.mode}>
          <span
            aria-hidden="true"
            className={cx("h-2.5 w-2.5 shrink-0 rounded-full", SOC_TONE_CLASSES[policyReach(policy).tone].dot)}
          />
          {modeDetail(policy.mode).label}
        </p>
        <p className="mt-1 text-sm leading-6 text-slate-300">{policySummary(policy)}</p>
      </div>
      <EnterpriseFactList facts={policyFacts(policy, providers)} />
    </EnterpriseSection>
  );
}
