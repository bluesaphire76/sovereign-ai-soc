"use client";

import { ExternalLink } from "lucide-react";
import { EnterpriseDisclosure, EnterpriseFactList, type EnterpriseFact } from "@/components/enterprise";
import { humanizeLabel } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TABLE_CLASSES, SOC_TEXT_CLASSES, cx } from "@/lib/semantic-styles";
import {
  displayUrl,
  gatewayHealth,
  type HealthResponse,
  type LocalProfilesResponse,
  type ProviderConfig,
  type ProviderHealth,
  type ProvidersResponse,
} from "./provider-model";

const PROFILE_COLUMNS = ["Profile", "State", "Context", "Timeout", "Keep alive", "Used for"];

function yesNo(value: boolean | null | undefined, yes: string, no: string) {
  if (value === null || value === undefined) return "Not reported";
  return value ? yes : no;
}

function serverFacts(provider: ProviderConfig, health: ProviderHealth | undefined): EnterpriseFact[] {
  const runtime = provider.runtime ?? {};
  const details = health?.details;
  const nativeUiUrl = details?.native_ui_url ?? runtime.native_ui_url;
  const loadedModels = details?.loaded_models;

  return [
    {
      label: "API address",
      value: displayUrl(runtime.api_base_url ?? provider.base_url) || "Not reported",
      mono: true,
    },
    {
      label: "Router address",
      value: displayUrl(details?.router_base_url ?? runtime.router_base_url) || "None",
      mono: true,
    },
    { label: "Router", value: yesNo(details?.router_enabled, "Enabled", "Disabled") },
    { label: "Connection", value: yesNo(health?.reachable, "Reachable", "Not reachable") },
    {
      label: "Profile models",
      value: runtime.profile_models?.length
        ? runtime.profile_models.map((item) => `${item.profile}: ${item.model}`).join(", ")
        : "None",
    },
    {
      label: "Loaded models",
      value: loadedModels ? loadedModels.join(", ") || "None" : "Not reported",
    },
    ...(details?.profiles ?? []).map((profile) => ({
      label: `Profile ${profile.profile}`,
      value: `${profile.model} · ${profile.status || (profile.active ? "loaded" : "idle")} · ${
        profile.available ? "available" : "unavailable"
      }`,
    })),
    {
      label: "Web interface",
      value: nativeUiUrl ? (
        <a
          href={nativeUiUrl}
          target="_blank"
          rel="noreferrer"
          className={cx(
            "inline-flex items-center gap-1 rounded-sm font-medium text-cyan-400 hover:text-cyan-300",
            SOC_CONTROL_CLASSES.focus
          )}
        >
          Open the llama.cpp interface
          <ExternalLink aria-label="Opens in a new tab" className="h-3.5 w-3.5" />
        </a>
      ) : (
        "None"
      ),
    },
  ];
}

/** Gateway, server and profile data that only matter when something is wrong. */
export default function TechnicalDetails({
  data,
  health,
  profiles,
}: {
  data: ProvidersResponse;
  health: HealthResponse | null;
  profiles: LocalProfilesResponse | null;
}) {
  const gateway = gatewayHealth(health);
  const servers = data.providers.filter((provider) => provider.type === "LOCAL_LLAMA_CPP");
  const overrides = Object.entries(data.feature_overrides ?? {});
  const providerName = (key: string) =>
    data.providers.find((provider) => provider.key === key)?.display_name ?? key;

  return (
    <EnterpriseDisclosure
      title="Technical details"
      description="Inference gateway, server addresses and local model profiles."
    >
      <div className="space-y-6">
        <div className="grid gap-6 lg:grid-cols-2">
          {servers.map((provider) => (
            <section key={provider.key} className="min-w-0">
              <h3 className={cx(SOC_TEXT_CLASSES.cardTitle, "mb-3")}>{provider.display_name}</h3>
              <EnterpriseFactList
                facts={serverFacts(
                  provider,
                  health?.providers.find((item) => item.provider_key === provider.key)
                )}
              />
            </section>
          ))}

          <section className="min-w-0">
            <h3 className={cx(SOC_TEXT_CLASSES.cardTitle, "mb-3")}>Inference gateway</h3>
            <EnterpriseFactList
              facts={[
                { label: "State", value: gateway?.safe_message ?? "Not reported" },
                { label: "Model name", value: gateway?.configured_model ?? "Not reported", mono: true },
                ...(gateway?.safe_error
                  ? [{ label: "Last error", value: gateway.safe_error, mono: true }]
                  : []),
                { label: "Mode", value: humanizeLabel(profiles?.mode) },
                { label: "Current profile", value: profiles?.current_profile ?? "None" },
                { label: "Loaded models", value: profiles?.loaded_models.length ?? 0 },
                ...(profiles?.ollama_ps_error
                  ? [{ label: "Profile error", value: profiles.ollama_ps_error, mono: true }]
                  : []),
                ...(overrides.length > 0
                  ? [
                      {
                        label: "Overrides",
                        value: overrides
                          .map(([feature, key]) => `${humanizeLabel(feature)}: ${providerName(key)}`)
                          .join(", "),
                      },
                    ]
                  : []),
              ]}
            />
          </section>
        </div>

        {(profiles?.profiles ?? []).length > 0 && (
          <section className="min-w-0">
            <h3 className={cx(SOC_TEXT_CLASSES.cardTitle, "mb-1")}>Local model profiles</h3>
            <div className="overflow-x-auto">
              <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[760px]")}>
                <colgroup>
                  <col className="w-[24%]" />
                  <col className="w-[18%]" />
                  <col className="w-[11%]" />
                  <col className="w-[11%]" />
                  <col className="w-[11%]" />
                  <col className="w-[25%]" />
                </colgroup>
                <thead className={SOC_TABLE_CLASSES.head}>
                  <tr>
                    {PROFILE_COLUMNS.map((column) => (
                      <th key={column} scope="col" className={SOC_TABLE_CLASSES.headCell}>
                        {column}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className={SOC_TABLE_CLASSES.body}>
                  {(profiles?.profiles ?? []).map((profile) => (
                    <tr key={profile.name}>
                      <td className={SOC_TABLE_CLASSES.cell}>
                        {humanizeLabel(profile.name)}
                        <span className={cx(SOC_TABLE_CLASSES.secondary, "break-words font-mono")}>
                          {profile.model}
                        </span>
                      </td>
                      <td className={SOC_TABLE_CLASSES.cell}>
                        {profile.active ? "Active" : "Idle"}, {profile.loaded ? "loaded" : "not loaded"}
                      </td>
                      <td className={SOC_TABLE_CLASSES.cell}>{profile.num_ctx}</td>
                      <td className={SOC_TABLE_CLASSES.cell}>{profile.timeout_seconds} s</td>
                      <td className={SOC_TABLE_CLASSES.cell}>{profile.keep_alive}</td>
                      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
                        {profile.routed_features.map((feature) => humanizeLabel(feature)).join(", ") || "None"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>
    </EnterpriseDisclosure>
  );
}
