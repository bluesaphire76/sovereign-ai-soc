"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { AlertTriangle, CheckCircle2, RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseButton,
  EnterpriseConfirmationDialog,
  EnterpriseDisclosure,
  EnterpriseErrorState,
  EnterpriseIconButton,
  EnterpriseModal,
  EnterprisePageHeader,
  EnterpriseSection,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { authFetch, fetchCurrentUser, type AuthUser } from "@/lib/auth";
import { humanizeLabel } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import ProviderEditDialog, { type ProviderDraft } from "./ProviderEditDialog";
import ProviderTable, { StatusDot } from "./ProviderTable";
import RegistryDialog, { type RegistryDraft } from "./RegistryDialog";
import TechnicalDetails from "./TechnicalDetails";
import {
  apiErrorMessage,
  csvToList,
  displayUrl,
  externalReceivers,
  gatewayHealth,
  inUseStatus,
  providerInUse,
  standbyStatus,
  type HealthResponse,
  type LocalProfilesResponse,
  type ProviderConfig,
  type ProviderTestResult,
  type ProvidersResponse,
} from "./provider-model";

const REGISTRY_KEY = "__registry__";

type PageData = {
  user: AuthUser;
  providers: ProvidersResponse;
  health: HealthResponse;
  profiles: LocalProfilesResponse;
};

type ActionError = { title: string; message: string };

async function fetchPageData(): Promise<PageData> {
  const [user, providersResponse, healthResponse, profilesResponse] = await Promise.all([
    fetchCurrentUser(),
    authFetch("/ai-providers"),
    authFetch("/ai-providers/health"),
    authFetch("/ai-providers/local-profiles"),
  ]);

  if (!providersResponse.ok) throw new Error(`Providers API error ${providersResponse.status}`);
  if (!healthResponse.ok) throw new Error(`Provider health API error ${healthResponse.status}`);
  if (!profilesResponse.ok) throw new Error(`Local profiles API error ${profilesResponse.status}`);

  const [providers, health, profiles] = await Promise.all([
    providersResponse.json() as Promise<ProvidersResponse>,
    healthResponse.json() as Promise<HealthResponse>,
    profilesResponse.json() as Promise<LocalProfilesResponse>,
  ]);

  return { user, providers, health, profiles };
}

function errorText(exc: unknown, fallback: string) {
  return exc instanceof Error ? exc.message : fallback;
}

export default function AiProvidersPage() {
  const [data, setData] = useState<PageData | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<ActionError | null>(null);
  const [dialogError, setDialogError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [testingKey, setTestingKey] = useState<string | null>(null);
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, ProviderTestResult>>({});
  const [registryOpen, setRegistryOpen] = useState(false);
  const [editing, setEditing] = useState<ProviderConfig | null>(null);
  const [confirmingTest, setConfirmingTest] = useState<ProviderConfig | null>(null);
  const [featuresOf, setFeaturesOf] = useState<ProviderConfig | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);

    try {
      setData(await fetchPageData());
    } catch (exc) {
      setLoadError(errorText(exc, "Unable to load AI providers."));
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
        if (active) setLoadError(errorText(exc, "Unable to load AI providers."));
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  // The answer to a change is the new state: show it even if the reload after it fails.
  function applyProviders(providers: ProvidersResponse) {
    setData((current) => (current ? { ...current, providers } : current));
  }

  function requestTest(provider: ProviderConfig) {
    if (provider.external) setConfirmingTest(provider);
    else void testProvider(provider);
  }

  async function testProvider(provider: ProviderConfig) {
    setConfirmingTest(null);
    setTestingKey(provider.key);
    setActionError(null);

    try {
      const response = await authFetch(`/ai-providers/${encodeURIComponent(provider.key)}/test`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ confirm: true }),
      });
      const result = await response.json();
      if (!response.ok) {
        throw new Error(apiErrorMessage(result, `Provider test failed: ${response.status}`));
      }

      setTestResults((current) => ({ ...current, [provider.key]: result }));
      await load();
    } catch (exc) {
      setActionError({
        title: `The test of ${provider.display_name} failed`,
        message: errorText(exc, "Provider test failed safely."),
      });
    } finally {
      setTestingKey(null);
    }
  }

  async function saveRegistrySettings(draft: RegistryDraft) {
    setSavingKey(REGISTRY_KEY);
    setDialogError(null);
    setNotice(null);

    try {
      const response = await authFetch("/ai-providers/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          default_provider: draft.default_provider,
          external_providers_enabled: draft.external_providers_enabled,
          feature_overrides: data?.providers.feature_overrides ?? {},
          reason: draft.reason,
        }),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(
          apiErrorMessage(payload, `Provider settings update failed ${response.status}`)
        );
      }

      const saved = payload as ProvidersResponse;
      const nameOf = (key: string) =>
        saved.providers.find((provider) => provider.key === key)?.display_name ?? key;
      applyProviders(saved);
      setNotice(
        saved.default_provider === draft.default_provider
          ? "Provider settings saved."
          : `Provider settings saved. ${nameOf(draft.default_provider)} is not enabled and configured, so the default is ${nameOf(saved.default_provider)}.`
      );
      setRegistryOpen(false);
      await load();
    } catch (exc) {
      setDialogError(errorText(exc, "Provider settings update failed."));
    } finally {
      setSavingKey(null);
    }
  }

  async function saveProviderConfig(provider: ProviderConfig, draft: ProviderDraft) {
    setSavingKey(provider.key);
    setDialogError(null);
    setNotice(null);

    try {
      const response = await authFetch(`/ai-providers/${encodeURIComponent(provider.key)}/config`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          enabled: draft.enabled,
          base_url: draft.base_url,
          model: draft.model,
          timeout_seconds: Number(draft.timeout_seconds || provider.timeout_seconds || 30),
          max_tokens: draft.max_tokens ? Number(draft.max_tokens) : null,
          feature_allowlist: csvToList(draft.feature_allowlist),
          redaction_mode: draft.redaction_mode,
          reason: draft.reason,
        }),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(apiErrorMessage(payload, `Provider config update failed ${response.status}`));
      }

      applyProviders(payload as ProvidersResponse);
      setNotice(`${provider.display_name} saved.`);
      setEditing(null);
      await load();
    } catch (exc) {
      setDialogError(errorText(exc, "Provider config update failed."));
    } finally {
      setSavingKey(null);
    }
  }

  const canManage = data?.user.role === "ADMIN";

  return (
    <AppShell>
      <EnterprisePageHeader
        title="AI providers"
        description="Which AI service answers the SOC, and whether security data can go to an external one."
        actions={
          <>
            {canManage && (
              <EnterpriseButton
                onClick={() => {
                  setDialogError(null);
                  setRegistryOpen(true);
                }}
              >
                Change default or external access
              </EnterpriseButton>
            )}
            <EnterpriseIconButton
              icon={<RefreshCw className={cx("h-4 w-4", loading && "animate-spin")} />}
              label="Refresh"
              size="md"
              disabled={loading}
              onClick={() => void load()}
            />
          </>
        }
      />

      <div className="space-y-5">
        {loadError && (
          <EnterpriseErrorState
            title="Unable to load AI providers"
            message={
              data
                ? `${loadError}. The values below are from the last successful load and may be out of date.`
                : loadError
            }
            onRetry={load}
          />
        )}

        {actionError && <EnterpriseErrorState title={actionError.title} message={actionError.message} />}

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

        {data ? (
          <ProvidersOverview
            data={data}
            canManage={canManage}
            testingKey={testingKey}
            testResults={testResults}
            onTest={requestTest}
            onEdit={(provider) => {
              setDialogError(null);
              setEditing(provider);
            }}
            onShowFeatures={setFeaturesOf}
          />
        ) : (
          loading && (
            <EnterpriseSection>
              <EnterpriseSkeleton label="Loading AI providers" rows={5} />
            </EnterpriseSection>
          )
        )}
      </div>

      {data && canManage && registryOpen && (
        <RegistryDialog
          data={data.providers}
          saving={savingKey === REGISTRY_KEY}
          error={dialogError}
          onSave={(draft) => void saveRegistrySettings(draft)}
          onClose={() => setRegistryOpen(false)}
        />
      )}

      {data && canManage && editing && (
        <ProviderEditDialog
          key={editing.key}
          provider={editing}
          inUse={providerInUse(data.providers, data.health)?.key === editing.key}
          externalEnabled={data.providers.external_providers_enabled}
          saving={savingKey === editing.key}
          error={dialogError}
          onSave={(provider, draft) => void saveProviderConfig(provider, draft)}
          onClose={() => setEditing(null)}
        />
      )}

      {confirmingTest && (
        <EnterpriseConfirmationDialog
          open
          title={`Test ${confirmingTest.display_name}?`}
          description="Run a harmless provider connectivity test? No incident, case, alert or evidence data will be sent."
          confirmLabel="Run test"
          confirmTone="primary"
          onConfirm={() => testProvider(confirmingTest)}
          onCancel={() => setConfirmingTest(null)}
        />
      )}

      {featuresOf && (
        <EnterpriseModal
          open
          title={`Features allowed for ${featuresOf.display_name}`}
          onClose={() => setFeaturesOf(null)}
        >
          <ul className="divide-y divide-slate-800">
            {featuresOf.feature_allowlist.map((feature) => (
              <li key={feature} className="flex flex-wrap justify-between gap-x-4 py-1.5">
                <span className="text-slate-200">{humanizeLabel(feature)}</span>
                <span className="font-mono text-xs leading-5 text-slate-500">{feature}</span>
              </li>
            ))}
          </ul>
        </EnterpriseModal>
      )}
    </AppShell>
  );
}

type ProvidersOverviewProps = {
  data: PageData;
  canManage: boolean;
  testingKey: string | null;
  testResults: Record<string, ProviderTestResult>;
  onTest: (provider: ProviderConfig) => void;
  onEdit: (provider: ProviderConfig) => void;
  onShowFeatures: (provider: ProviderConfig) => void;
};

function ProvidersOverview({ data, ...tableProps }: ProvidersOverviewProps) {
  const { providers: registry, health } = data;
  const externalEnabled = registry.external_providers_enabled;
  const inUse = providerInUse(registry, health);
  const healthOf = (provider: ProviderConfig) =>
    health.providers.find((item) => item.provider_key === provider.key) ?? gatewayHealth(health);
  const statusOf = (provider: ProviderConfig) =>
    provider.key === inUse?.key
      ? inUseStatus(provider, healthOf(provider))
      : standbyStatus(provider, externalEnabled);

  const fallbackKey = registry.fallback_provider ?? health.fallback_provider ?? null;
  const receivers = externalReceivers(registry.providers, externalEnabled);
  const rank = (provider: ProviderConfig) => {
    if (provider.key === inUse?.key) return 0;
    if (receivers.includes(provider)) return 1;
    if (provider.key === registry.default_provider) return 2;
    return provider.enabled ? 3 : 4;
  };
  const isUnused = (provider: ProviderConfig) =>
    rank(provider) === 4 && !provider.configured && provider.key !== fallbackKey;
  const listed = registry.providers
    .filter((provider) => !isUnused(provider))
    .sort((left, right) => rank(left) - rank(right));
  const unused = registry.providers.filter(isUnused);
  const shared = {
    ...tableProps,
    statusOf,
    inUseKey: inUse?.key ?? null,
    defaultKey: registry.default_provider,
    fallbackKey,
  };

  return (
    <>
      <InUseSummary
        registry={registry}
        inUse={inUse}
        status={inUse ? statusOf(inUse) : null}
        fallbackKey={fallbackKey}
        receivers={receivers}
      />

      <EnterpriseSection title="Providers">
        <div className="-mx-5 -mb-5 border-t border-slate-800 px-2">
          <ProviderTable label="Providers" providers={listed} {...shared} />
        </div>
      </EnterpriseSection>

      {unused.length > 0 && (
        <EnterpriseDisclosure
          title={`Not configured (${unused.length})`}
          description="They are disabled and their setup is incomplete, so they cannot be used."
        >
          <div className="-m-5 px-2">
            <ProviderTable label="Providers that are not configured" providers={unused} {...shared} />
          </div>
        </EnterpriseDisclosure>
      )}

      <TechnicalDetails data={registry} health={health} profiles={data.profiles} />
    </>
  );
}

/** What answers AI requests now, and whether data can go to an external service. */
function InUseSummary({
  registry,
  inUse,
  status,
  fallbackKey,
  receivers,
}: {
  registry: ProvidersResponse;
  inUse: ProviderConfig | null;
  status: ReturnType<typeof inUseStatus> | null;
  fallbackKey: string | null;
  receivers: ProviderConfig[];
}) {
  const nameOf = (key: string) =>
    registry.providers.find((provider) => provider.key === key)?.display_name ?? key;
  const externalEnabled = registry.external_providers_enabled;
  const address = displayUrl(inUse?.runtime?.api_base_url ?? inUse?.base_url);
  const receiverNames = receivers.map((provider) => provider.display_name).join(", ");

  return (
    <EnterpriseSection>
      <dl className="grid gap-6 md:grid-cols-3">
        <div className="min-w-0">
          <dt className="text-sm text-slate-400">In use now</dt>
          <dd className="mt-1">
            <span className="block break-words text-lg font-semibold tracking-tight text-slate-100">
              {inUse?.display_name ?? "No provider"}
            </span>
            {status && (
              <span className="mt-1 block text-sm text-slate-300">
                <StatusDot status={status} />
                {status.detail && <span className="block text-xs leading-5 text-slate-500">{status.detail}</span>}
              </span>
            )}
          </dd>
        </div>

        <div className="min-w-0">
          <dt className="text-sm text-slate-400">Model</dt>
          <dd className="mt-1">
            <span className="block break-words text-lg font-semibold tracking-tight text-slate-100">
              {inUse?.model || "Not set"}
            </span>
            {address && (
              <span className="mt-1 block break-all font-mono text-xs leading-5 text-slate-500">{address}</span>
            )}
          </dd>
        </div>

        <div className="min-w-0">
          <dt className="text-sm text-slate-400">External providers</dt>
          <dd className="mt-1">
            <span
              className={cx(
                "flex items-center gap-2 text-lg font-semibold tracking-tight",
                externalEnabled ? "text-orange-300" : "text-slate-100"
              )}
            >
              {externalEnabled && <AlertTriangle aria-hidden="true" className="h-4 w-4 shrink-0" />}
              {externalEnabled ? "On" : "Off"}
            </span>
            <span className="mt-1 block text-sm leading-5 text-slate-400">
              {!externalEnabled && "Security data goes only to local providers."}
              {externalEnabled &&
                (receivers.length > 0
                  ? `Security data may leave your network. Ready to receive it: ${receiverNames}.`
                  : "Security data may leave your network as soon as an external provider is ready.")}
            </span>
          </dd>
        </div>
      </dl>

      <div className="mt-5 space-y-1 border-t border-slate-800 pt-4 text-sm leading-6 text-slate-400">
        {inUse && inUse.key !== registry.default_provider && (
          <p className="text-slate-200">
            The default provider is {nameOf(registry.default_provider)}, but the inference gateway
            sends every AI request to {inUse.display_name}.
          </p>
        )}
        <p>
          {fallbackKey && fallbackKey !== inUse?.key
            ? `Configured fallback: ${nameOf(fallbackKey)}. `
            : "There is no second provider to fall back to. "}
          What each feature may send is set in{" "}
          <Link
            href="/settings/ai-data-control"
            className={cx(
              "rounded-sm font-medium text-cyan-400 hover:text-cyan-300",
              SOC_CONTROL_CLASSES.focus
            )}
          >
            AI data control
          </Link>
          .
        </p>
      </div>
    </EnterpriseSection>
  );
}
