"use client";

import { useState } from "react";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseFactList,
  EnterpriseField,
  EnterpriseSection,
} from "@/components/enterprise";
import { authFetch } from "@/lib/auth";
import { humanizeLabel } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx, type SocTone } from "@/lib/semantic-styles";
import { apiErrorMessage, type ProviderConfig } from "../ai-providers/provider-model";
import {
  actionLabel,
  modeDetail,
  providerName,
  reasonLabel,
  type FeaturePolicy,
} from "./policy-model";

export const SAMPLE_PAYLOAD = JSON.stringify(
  {
    source_ip: "10.10.42.15",
    username: "analyst@example.com",
    hostname: "workstation.internal.local",
    raw_alert: { token: "secret-token", password: "hunter2" },
    process_command_line: "/usr/bin/curl https://example.internal/api",
  },
  null,
  2
);

type RedactionCounts = {
  redaction_applied: boolean;
  replacements?: Record<string, number>;
  input_character_count?: number;
  output_character_count?: number;
};

type EvaluationResult = {
  decision: RedactionCounts & {
    provider_key: string;
    external: boolean;
    mode: string;
    allowed: boolean;
    action: string;
    reason: string | null;
    payload_hash: string | null;
  };
  transformed_payload: unknown;
};

type RedactionResult = RedactionCounts & { redacted_payload: unknown };

/** Inputs and result live in the page, so that they survive a change of tab. */
export type PayloadTestState = {
  feature: string;
  provider: string;
  text: string;
  evaluation: EvaluationResult | null;
  redaction: RedactionResult | null;
};

function parsePayload(text: string) {
  try {
    return JSON.parse(text);
  } catch (exc) {
    throw new Error(`The payload is not valid JSON. ${exc instanceof Error ? exc.message : ""}`.trim());
  }
}

function redactionFacts(result: RedactionCounts) {
  const replaced = Object.entries(result.replacements ?? {})
    .map(([name, count]) => `${humanizeLabel(name.replace(/^redacted_/, ""))}: ${count}`)
    .join(", ");

  return [
    {
      label: "Redaction",
      value: result.redaction_applied ? replaced || "Applied" : "Nothing to redact",
    },
    {
      label: "Characters",
      value: `${result.input_character_count ?? "-"} before, ${result.output_character_count ?? "-"} after`,
    },
  ];
}

function Verdict({ tone, title, text }: { tone: SocTone; title: string; text: string }) {
  return (
    <div role="status" className={cx("rounded-lg border p-4", SOC_TONE_CLASSES[tone].card)}>
      <p className="text-sm font-semibold text-slate-100">{title}</p>
      <p className="mt-1 text-sm leading-6 text-slate-300">{text}</p>
    </div>
  );
}

function JsonBlock({ label, value }: { label: string; value: unknown }) {
  return (
    <div>
      <h3 className="mb-1.5 text-sm font-medium text-slate-300">{label}</h3>
      <pre
        tabIndex={0}
        aria-label={label}
        className={cx(
          SOC_CONTROL_CLASSES.panel,
          SOC_CONTROL_CLASSES.focus,
          "max-h-80 overflow-auto whitespace-pre-wrap break-words p-3 text-xs leading-5 text-slate-200"
        )}
      >
        {JSON.stringify(value, null, 2)}
      </pre>
    </div>
  );
}

function EvaluationView({ result, providers }: { result: EvaluationResult; providers: ProviderConfig[] }) {
  const { decision } = result;
  const name = providerName(providers, decision.provider_key);

  return (
    <>
      {decision.allowed ? (
        <Verdict
          tone={decision.external ? "warning" : "success"}
          title={decision.external ? "Allowed to leave the network" : "Allowed, stays on local AI"}
          text={
            decision.external
              ? `${name}, an external provider, may receive the data below.`
              : `${name}, a local provider, may receive the data below.`
          }
        />
      ) : (
        <Verdict
          tone="neutral"
          title="Blocked"
          text={`${name} may not receive this data.${
            decision.reason ? ` ${reasonLabel(decision.reason)}.` : ""
          }`}
        />
      )}
      <EnterpriseFactList
        facts={[
          { label: "Policy", value: modeDetail(decision.mode).label },
          { label: "Action", value: actionLabel(decision.action) },
          ...redactionFacts(decision),
          { label: "Payload hash", value: decision.payload_hash ?? "Not stored", mono: true },
        ]}
      />
      <JsonBlock
        label={decision.allowed ? "What the provider would receive" : "Redacted copy, not sent"}
        value={result.transformed_payload}
      />
    </>
  );
}

type PayloadTestProps = {
  state: PayloadTestState;
  features: FeaturePolicy[];
  providers: ProviderConfig[];
  hasUnsavedPolicies: boolean;
  onChange: (patch: Partial<PayloadTestState>) => void;
  /** A policy check is recorded, so the list of decisions is reloaded after it. */
  onEvaluated: () => Promise<void>;
};

export default function PayloadTest({
  state,
  features,
  providers,
  hasUnsavedPolicies,
  onChange,
  onEvaluated,
}: PayloadTestProps) {
  const [busy, setBusy] = useState<"redact" | "evaluate" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function runRedactionPreview() {
    setBusy("redact");
    setError(null);
    try {
      const parsed = parsePayload(state.text);
      const response = await authFetch("/ai-data-control/redaction-preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ payload: parsed, external_sensitive: true }),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(apiErrorMessage(payload, `Redaction preview failed ${response.status}`));
      }
      onChange({ redaction: payload, evaluation: null });
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : "Redaction preview failed.");
    } finally {
      setBusy(null);
    }
  }

  async function runEvaluationPreview() {
    setBusy("evaluate");
    setError(null);
    try {
      const parsed = parsePayload(state.text);
      const response = await authFetch("/ai-data-control/evaluate-preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          feature_key: state.feature,
          provider_key: state.provider,
          prompt: JSON.stringify(parsed),
          context: parsed,
          confirmed: true,
        }),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(apiErrorMessage(payload, `Evaluation preview failed ${response.status}`));
      }
      onChange({ evaluation: payload, redaction: null });
      await onEvaluated();
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : "Evaluation preview failed.");
    } finally {
      setBusy(null);
    }
  }

  const raw = state.evaluation ?? state.redaction;

  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <EnterpriseSection
        title="Payload"
        description="Nothing is sent to an AI provider. Each test is recorded in the audit log."
        className="self-start"
      >
        <div className="space-y-4">
          <EnterpriseField label="Data to test (JSON)">
            <textarea
              rows={12}
              spellCheck={false}
              value={state.text}
              onChange={(event) => onChange({ text: event.target.value })}
              className={cx(ENTERPRISE_FIELD_CLASS, "resize-y font-mono text-[13px] leading-5")}
            />
          </EnterpriseField>
          <div className="grid gap-4 sm:grid-cols-2">
            <EnterpriseField label="Feature">
              <select
                value={state.feature}
                onChange={(event) => onChange({ feature: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              >
                {features.map((policy) => (
                  <option key={policy.feature_key} value={policy.feature_key}>
                    {policy.display_name}
                  </option>
                ))}
              </select>
            </EnterpriseField>
            <EnterpriseField label="Provider">
              <select
                value={state.provider}
                onChange={(event) => onChange({ provider: event.target.value })}
                className={ENTERPRISE_FIELD_CLASS}
              >
                {providers.map((provider) => (
                  <option key={provider.key} value={provider.key}>
                    {provider.display_name} ({provider.external ? "external" : "local"})
                  </option>
                ))}
              </select>
            </EnterpriseField>
          </div>
          <p className="text-xs leading-5 text-slate-400">
            Check policy uses the saved policy of the feature, your role, and assumes that the user has
            confirmed. Redact only shows the standard redaction for external providers, without a policy.
          </p>
          {hasUnsavedPolicies && (
            <p className="text-xs leading-5 text-amber-300">
              You have unsaved policy changes. They are not part of this test.
            </p>
          )}
          {error && (
            <p role="alert" className="whitespace-pre-wrap break-words text-sm text-red-300">
              {error}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <EnterpriseButton
              tone="primary"
              disabled={busy !== null}
              onClick={() => void runEvaluationPreview()}
            >
              {busy === "evaluate" ? "Checking..." : "Check policy"}
            </EnterpriseButton>
            <EnterpriseButton disabled={busy !== null} onClick={() => void runRedactionPreview()}>
              {busy === "redact" ? "Redacting..." : "Redact"}
            </EnterpriseButton>
          </div>
        </div>
      </EnterpriseSection>

      <EnterpriseSection title="Result" className="self-start">
        <div className="space-y-5">
          {!raw && (
            <EnterpriseEmptyState
              title="No test yet"
              description="Check the payload against a policy, or see what redaction removes from it."
            />
          )}
          {state.evaluation && <EvaluationView result={state.evaluation} providers={providers} />}
          {state.redaction && (
            <>
              <Verdict
                tone="neutral"
                title={state.redaction.redaction_applied ? "Values were redacted" : "Nothing to redact"}
                text="This is the standard redaction for external providers. A policy can be stricter or allow more."
              />
              <EnterpriseFactList facts={redactionFacts(state.redaction)} />
              <JsonBlock label="Payload after redaction" value={state.redaction.redacted_payload} />
            </>
          )}
          {raw && (
            <details>
              <summary
                className={cx(
                  "cursor-pointer rounded-sm text-sm font-medium text-slate-400 hover:text-slate-200",
                  SOC_CONTROL_CLASSES.focus
                )}
              >
                Full API response
              </summary>
              <div className="mt-3">
                <JsonBlock label="Response" value={raw} />
              </div>
            </details>
          )}
        </div>
      </EnterpriseSection>
    </div>
  );
}
