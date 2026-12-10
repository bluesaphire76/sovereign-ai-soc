"use client";

import { EnterpriseBadge, EnterpriseButton } from "@/components/enterprise";
import { SOC_CONTROL_CLASSES, SOC_TABLE_CLASSES, SOC_TONE_CLASSES, cx } from "@/lib/semantic-styles";
import {
  GATEWAY_POLICY_ERROR,
  dataHandlingLabel,
  providerTypeLabel,
  type ProviderConfig,
  type ProviderStatus,
  type ProviderTestResult,
} from "./provider-model";

export function StatusDot({ status }: { status: ProviderStatus }) {
  return (
    <span className="flex items-center gap-2">
      <span
        aria-hidden="true"
        className={cx("h-2 w-2 shrink-0 rounded-full", SOC_TONE_CLASSES[status.tone].dot)}
      />
      <span className="min-w-0">{status.label}</span>
    </span>
  );
}

function TestResult({ result }: { result: ProviderTestResult }) {
  if (result.safe_error === GATEWAY_POLICY_ERROR) {
    return (
      <span role="status" className={SOC_TABLE_CLASSES.secondary}>
        Not tested: the inference gateway does not use this provider.
      </span>
    );
  }

  return (
    <span
      role="status"
      className={cx(
        "mt-0.5 block break-words text-xs leading-5",
        result.success ? "text-emerald-300" : "text-red-300"
      )}
    >
      {result.safe_message}
      {typeof result.latency_ms === "number" && ` ${result.latency_ms} ms.`}
      {!result.success && result.safe_error && ` (${result.safe_error})`}
    </span>
  );
}

type ProviderTableProps = {
  label: string;
  providers: ProviderConfig[];
  statusOf: (provider: ProviderConfig) => ProviderStatus;
  inUseKey: string | null;
  defaultKey: string;
  fallbackKey: string | null;
  canManage: boolean;
  testingKey: string | null;
  testResults: Record<string, ProviderTestResult>;
  onTest: (provider: ProviderConfig) => void;
  onEdit: (provider: ProviderConfig) => void;
  onShowFeatures: (provider: ProviderConfig) => void;
};

export default function ProviderTable({
  label,
  providers,
  statusOf,
  inUseKey,
  defaultKey,
  fallbackKey,
  canManage,
  testingKey,
  testResults,
  onTest,
  onEdit,
  onShowFeatures,
}: ProviderTableProps) {
  return (
    <div className="relative overflow-x-auto">
      <table aria-label={label} className={cx(SOC_TABLE_CLASSES.table, "min-w-[880px]")}>
        <colgroup>
          <col className="w-[30%]" />
          <col className="w-[22%]" />
          <col className="w-[17%]" />
          <col className={canManage ? "w-[16%]" : "w-[31%]"} />
          {canManage && <col className="w-[15%]" />}
        </colgroup>
        <thead className={SOC_TABLE_CLASSES.head}>
          <tr>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Provider</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Status</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Model</th>
            <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Data handling</th>
            {canManage && (
              <th scope="col" className={SOC_TABLE_CLASSES.headCell}>
                <span className="sr-only">Actions</span>
              </th>
            )}
          </tr>
        </thead>
        <tbody className={SOC_TABLE_CLASSES.body}>
          {providers.map((provider) => {
            const status = statusOf(provider);
            const result = testResults[provider.key];
            const featureCount = provider.feature_allowlist.length;
            const testAvailable = !(provider.external && (!provider.configured || !provider.enabled));

            return (
              <tr key={provider.key} className={SOC_TABLE_CLASSES.row}>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="min-w-0 break-words font-medium text-slate-100" title={provider.key}>
                      {provider.display_name}
                    </span>
                    {provider.key === defaultKey && (
                      <EnterpriseBadge size="compact">Default</EnterpriseBadge>
                    )}
                    {provider.key === fallbackKey && provider.key !== defaultKey && (
                      <EnterpriseBadge size="compact">Fallback</EnterpriseBadge>
                    )}
                  </span>
                  <span className={SOC_TABLE_CLASSES.secondary}>{providerTypeLabel(provider)}</span>
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <StatusDot
                    status={
                      provider.key === inUseKey
                        ? { ...status, label: `In use · ${status.label}` }
                        : status
                    }
                  />
                  {status.detail && <span className={SOC_TABLE_CLASSES.secondary}>{status.detail}</span>}
                  {result && <TestResult result={result} />}
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <span className="break-words">{provider.model || "Not set"}</span>
                  {/* The status of an incomplete provider already lists what is missing. */}
                  {provider.configured && (
                    <span className={SOC_TABLE_CLASSES.secondary}>
                      {provider.api_key_configured ? "Address and API key set" : "Address set"}
                    </span>
                  )}
                </td>
                <td className={SOC_TABLE_CLASSES.cell}>
                  <span title={provider.redaction_mode}>{dataHandlingLabel(provider)}</span>
                  {featureCount > 0 ? (
                    <button
                      type="button"
                      onClick={() => onShowFeatures(provider)}
                      aria-label={`Show the ${featureCount} features allowed for ${provider.display_name}`}
                      className={cx(
                        "mt-0.5 block rounded-sm text-xs leading-5 text-cyan-400 hover:text-cyan-300",
                        SOC_CONTROL_CLASSES.focus
                      )}
                    >
                      {featureCount} {featureCount === 1 ? "feature" : "features"} allowed
                    </button>
                  ) : (
                    <span className={SOC_TABLE_CLASSES.secondary}>No features allowed</span>
                  )}
                </td>
                {canManage && (
                  <td className={SOC_TABLE_CLASSES.cell}>
                    <div className="flex justify-end gap-2">
                      {testAvailable && (
                        <EnterpriseButton
                          size="xs"
                          disabled={testingKey === provider.key}
                          ariaLabel={`Test ${provider.display_name}`}
                          onClick={() => onTest(provider)}
                        >
                          {testingKey === provider.key ? "Testing..." : "Test"}
                        </EnterpriseButton>
                      )}
                      <EnterpriseButton
                        size="xs"
                        ariaLabel={`Edit ${provider.display_name}`}
                        onClick={() => onEdit(provider)}
                      >
                        Edit
                      </EnterpriseButton>
                    </div>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
