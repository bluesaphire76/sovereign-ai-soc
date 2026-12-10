"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { AlertTriangle, CheckCircle2, RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseDisclosure,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterpriseSection,
  EnterpriseSkeleton,
  EnterpriseTabPanel,
  EnterpriseTabs,
} from "@/components/enterprise";
import { authFetch, fetchCurrentUser, type AuthUser } from "@/lib/auth";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import { useHashTab } from "@/lib/use-hash-tab";
import {
  apiErrorMessage,
  externalReceivers,
  type ProvidersResponse,
} from "../ai-providers/provider-model";
import DecisionsTable from "./DecisionsTable";
import PayloadTest, { SAMPLE_PAYLOAD, type PayloadTestState } from "./PayloadTest";
import PolicyEditor from "./PolicyEditor";
import PolicyList from "./PolicyList";
import PolicySummary from "./PolicySummary";
import {
  draftToUpdate,
  modeDetail,
  orderedModes,
  policyChanges,
  policyToDraft,
  type DecisionRow,
  type FeaturePolicy,
  type PoliciesResponse,
  type PolicyDraft,
} from "./policy-model";

const TAB_IDS = ["policies", "test", "decisions"] as const;
const TAB_PREFIX = "ai-data-control";
const DEFAULT_FEATURE = "incident_triage";

type PageData = {
  user: AuthUser;
  policies: PoliciesResponse;
  providers: ProvidersResponse;
  decisions: DecisionRow[];
};

async function fetchPageData(): Promise<PageData> {
  const [user, policiesResponse, providersResponse, decisionsResponse] = await Promise.all([
    fetchCurrentUser(),
    authFetch("/ai-data-control/policies"),
    authFetch("/ai-providers"),
    authFetch("/ai-data-control/decisions?limit=40"),
  ]);

  if (!policiesResponse.ok) throw new Error(`Policies API error ${policiesResponse.status}`);
  if (!providersResponse.ok) throw new Error(`Providers API error ${providersResponse.status}`);
  if (!decisionsResponse.ok) throw new Error(`Decisions API error ${decisionsResponse.status}`);

  const [policies, providers, decisionPayload] = await Promise.all([
    policiesResponse.json() as Promise<PoliciesResponse>,
    providersResponse.json() as Promise<ProvidersResponse>,
    decisionsResponse.json() as Promise<{ decisions?: DecisionRow[] }>,
  ]);

  return { user, policies, providers, decisions: decisionPayload.decisions ?? [] };
}

function errorText(exc: unknown, fallback: string) {
  return exc instanceof Error ? exc.message : fallback;
}

function findFeature(features: FeaturePolicy[], key: string) {
  return (
    features.find((policy) => policy.feature_key === key) ??
    features.find((policy) => policy.feature_key === DEFAULT_FEATURE) ??
    features[0] ??
    null
  );
}

export default function AiDataControlPage() {
  const [tab, selectTab] = useHashTab(TAB_IDS);
  const [data, setData] = useState<PageData | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedKey, setSelectedKey] = useState(DEFAULT_FEATURE);
  // One draft per feature, so that edits survive a change of feature, tab or a refresh.
  const [drafts, setDrafts] = useState<Record<string, PolicyDraft>>({});
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<{ key: string; message: string } | null>(null);
  const [test, setTest] = useState<PayloadTestState>({
    feature: DEFAULT_FEATURE,
    provider: "",
    text: SAMPLE_PAYLOAD,
    evaluation: null,
    redaction: null,
  });

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);

    try {
      setData(await fetchPageData());
    } catch (exc) {
      setLoadError(errorText(exc, "Unable to load AI data control."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;

    fetchPageData()
      .then((result) => {
        if (active) setData(result);
      })
      .catch((exc) => {
        if (active) setLoadError(errorText(exc, "Unable to load AI data control."));
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  const canEdit = data?.user.role === "ADMIN";
  const canPreview = data?.user.role === "ADMIN" || data?.user.role === "ANALYST";

  function setDraft(key: string, draft: PolicyDraft | null) {
    setDrafts((current) => {
      const next = { ...current };
      if (draft) next[key] = draft;
      else delete next[key];
      return next;
    });
  }

  function discardDraft(key: string) {
    setSaveError(null);
    setDraft(key, null);
  }

  async function savePolicy(policy: FeaturePolicy, draft: PolicyDraft) {
    if (!canEdit) return;
    const key = policy.feature_key;
    setSavingKey(key);
    setSaveError(null);
    setNotice(null);

    try {
      const response = await authFetch(`/ai-data-control/policies/${encodeURIComponent(key)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(draftToUpdate(draft)),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(apiErrorMessage(payload, `Policy update failed ${response.status}`));
      }

      // The answer is the saved policy: show it even if the reload after it fails.
      setData((current) =>
        current && {
          ...current,
          policies: {
            ...current.policies,
            features: current.policies.features.map((item) =>
              item.feature_key === key ? { ...item, ...(payload as FeaturePolicy) } : item
            ),
          },
        }
      );
      setDraft(key, null);
      setNotice(`Policy for ${policy.display_name} saved.`);
      await load();
    } catch (exc) {
      setSaveError({ key, message: errorText(exc, "Policy update failed.") });
    } finally {
      setSavingKey(null);
    }
  }

  const features = data?.policies.features ?? [];
  const providers = data?.providers.providers ?? [];
  const selected = findFeature(features, selectedKey);
  const selectedDraft = selected && canEdit ? drafts[selected.feature_key] : undefined;
  const unsavedKeys = features
    .filter((policy) => {
      const draft = drafts[policy.feature_key];
      return draft && (draft.reason !== "" || policyChanges(policy, draft, providers).length > 0);
    })
    .map((policy) => policy.feature_key);
  const activeTab = tab === "test" && !canPreview ? "policies" : tab;
  const defaults = data?.policies.global_defaults ?? {};

  return (
    <AppShell>
      <EnterprisePageHeader
        title="AI data control"
        description="What each AI feature may send, and to which providers."
        actions={
          <EnterpriseIconButton
            icon={<RefreshCw className={cx("h-4 w-4", loading && "animate-spin")} />}
            label="Refresh"
            size="md"
            disabled={loading}
            onClick={() => void load()}
          />
        }
      />

      <div className="space-y-5">
        {loadError && (
          <EnterpriseErrorState
            title="Unable to load AI data control"
            message={
              data
                ? `${loadError}. The values below are from the last successful load and may be out of date.`
                : loadError
            }
            onRetry={load}
          />
        )}

        {notice && (
          <div
            role="status"
            className={cx(
              "flex items-start gap-2 rounded-lg border px-3 py-2 text-sm",
              SOC_TONE_CLASSES.success.card
            )}
          >
            <CheckCircle2 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{notice}</span>
          </div>
        )}

        {!data && loading && (
          <EnterpriseSection>
            <EnterpriseSkeleton label="Loading AI data control" rows={6} />
          </EnterpriseSection>
        )}

        {data && (
          <>
            <ExternalAccess providers={data.providers} features={features} />

            <div>
              <EnterpriseTabs
                label="AI data control views"
                idPrefix={TAB_PREFIX}
                value={activeTab}
                onChange={(id) => selectTab(id as (typeof TAB_IDS)[number])}
                items={[
                  {
                    id: "policies",
                    label: unsavedKeys.length > 0 ? "Policies (unsaved changes)" : "Policies",
                  },
                  ...(canPreview ? [{ id: "test", label: "Test a payload" }] : []),
                  { id: "decisions", label: "Decisions" },
                ]}
              />

              <EnterpriseTabPanel idPrefix={TAB_PREFIX} id={activeTab} className="mt-5">
                {activeTab === "policies" &&
                  (selected ? (
                    <div className="space-y-5">
                      <div className="grid gap-5 lg:grid-cols-[19rem_minmax(0,1fr)]">
                        <PolicyList
                          features={features}
                          selectedKey={selected.feature_key}
                          unsavedKeys={unsavedKeys}
                          onSelect={setSelectedKey}
                        />
                        <div className="min-w-0">
                          {selectedDraft ? (
                            <PolicyEditor
                              key={selected.feature_key}
                              policy={selected}
                              draft={selectedDraft}
                              modes={orderedModes(data.policies.policy_modes)}
                              providers={providers}
                              externalEnabled={data.providers.external_providers_enabled !== false}
                              saving={savingKey === selected.feature_key}
                              error={saveError?.key === selected.feature_key ? saveError.message : null}
                              onChange={(draft) => setDraft(selected.feature_key, draft)}
                              onSave={() => void savePolicy(selected, selectedDraft)}
                              onDiscard={() => discardDraft(selected.feature_key)}
                            />
                          ) : (
                            <PolicySummary
                              policy={selected}
                              providers={providers}
                              canEdit={canEdit}
                              onEdit={() => setDraft(selected.feature_key, policyToDraft(selected))}
                            />
                          )}
                        </div>
                      </div>

                      <EnterpriseDisclosure
                        title="Server defaults"
                        description="Used for features that have no policy of their own."
                      >
                        <EnterpriseFactList
                          facts={[
                            { label: "Default policy", value: modeDetail(String(defaults.default_mode ?? "")).label },
                            {
                              label: "External default",
                              value: modeDetail(String(defaults.external_default_policy ?? "")).label,
                            },
                            {
                              label: "Payload hash",
                              value: defaults.store_payload_hash ? "Stored" : "Not stored",
                            },
                          ]}
                        />
                      </EnterpriseDisclosure>
                    </div>
                  ) : (
                    <EnterpriseEmptyState
                      title="No AI features"
                      description="The server returned no features. Refresh the page or check the API."
                    />
                  ))}

                {activeTab === "test" && (
                  <PayloadTest
                    state={{
                      ...test,
                      feature: findFeature(features, test.feature)?.feature_key ?? test.feature,
                      provider: test.provider || data.providers.default_provider,
                    }}
                    features={features}
                    providers={providers}
                    hasUnsavedPolicies={unsavedKeys.length > 0}
                    onChange={(patch) => setTest((current) => ({ ...current, ...patch }))}
                    onEvaluated={load}
                  />
                )}

                {activeTab === "decisions" && (
                  <DecisionsTable
                    decisions={data.decisions}
                    features={features}
                    providers={providers}
                    auditEnabled={defaults.audit_enabled !== false}
                  />
                )}
              </EnterpriseTabPanel>
            </div>
          </>
        )}
      </div>
    </AppShell>
  );
}

/** The global switch decides whether the policies can let data out at all. */
function ExternalAccess({
  providers,
  features,
}: {
  providers: ProvidersResponse;
  features: FeaturePolicy[];
}) {
  // Anything but an explicit "off" counts as on.
  const externalEnabled = providers.external_providers_enabled !== false;
  const open = features.filter((policy) => modeDetail(policy.mode).external);
  const openNames = open.map((policy) => policy.display_name).join(", ");
  const receivers = externalReceivers(providers.providers, externalEnabled);

  return (
    <div
      className={cx(
        "flex items-start gap-3 rounded-xl border px-5 py-4 text-sm leading-6",
        externalEnabled ? SOC_TONE_CLASSES.warning.card : "border-slate-800 bg-slate-900"
      )}
    >
      {externalEnabled && (
        <AlertTriangle aria-hidden="true" className="mt-1 h-4 w-4 shrink-0 text-orange-300" />
      )}
      <div className="min-w-0">
        <p className="font-semibold text-slate-100">
          {!externalEnabled && "External providers are off: AI data goes only to local providers"}
          {externalEnabled &&
            (open.length > 0
              ? "External providers are on: security data may leave your network"
              : "External providers are on")}
        </p>
        <p className="text-slate-300">
          {open.length === 0 && "No policy lets data go to an external provider. "}
          {open.length > 0 &&
            (externalEnabled
              ? `Policies that let data out: ${openNames}. `
              : `If external providers are turned on, these policies let data out: ${openNames}. `)}
          {externalEnabled &&
            (receivers.length > 0
              ? `Ready to receive data: ${receivers.map((provider) => provider.display_name).join(", ")}. `
              : "No external provider is ready to receive data yet. ")}
          The switch is in{" "}
          <Link
            href="/settings/ai-providers"
            className={cx(
              "rounded-sm font-medium text-cyan-400 hover:text-cyan-300",
              SOC_CONTROL_CLASSES.focus
            )}
          >
            AI providers
          </Link>
          .
        </p>
      </div>
    </div>
  );
}
