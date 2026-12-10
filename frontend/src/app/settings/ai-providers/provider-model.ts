import { humanizeLabel } from "@/lib/format";
import type { SocTone } from "@/lib/semantic-styles";

export type ProviderConfig = {
  key: string;
  type: string;
  display_name: string;
  enabled: boolean;
  external: boolean;
  configured: boolean;
  model: string | null;
  base_url: string | null;
  base_url_configured: boolean;
  api_key_configured: boolean | null;
  timeout_seconds: number;
  max_tokens: number | null;
  feature_allowlist: string[];
  redaction_mode: string;
  is_default?: boolean;
  is_fallback?: boolean;
  runtime?: {
    router_base_url?: string | null;
    api_base_url?: string | null;
    native_ui_url?: string | null;
    profile_models?: { profile: string; model: string }[];
  };
};

export type ProvidersResponse = {
  default_provider: string;
  fallback_provider?: string;
  external_providers_enabled: boolean;
  feature_overrides: Record<string, string>;
  providers: ProviderConfig[];
};

export type ProviderHealth = {
  provider_key: string;
  provider_type: string;
  configured_model: string | null;
  configured: boolean;
  enabled: boolean;
  reachable: boolean | null;
  model_available: boolean | null;
  latency_ms: number | null;
  safe_message: string;
  safe_error: string | null;
  details?: {
    router_enabled?: boolean;
    router_base_url?: string;
    api_base_url?: string;
    native_ui_url?: string;
    profiles?: {
      profile: string;
      model: string;
      available: boolean;
      active: boolean;
      status?: string | null;
    }[];
    loaded_models?: string[];
  };
};

export type HealthResponse = {
  default_provider: string;
  fallback_provider?: string | null;
  active_provider?: { provider_key: string };
  providers: ProviderHealth[];
};

export type LocalProfile = {
  name: string;
  model: string;
  num_ctx: number;
  temperature: number;
  timeout_seconds: number;
  keep_alive: string;
  active: boolean;
  loaded: boolean;
  last_used: boolean;
  routed_features: string[];
};

export type LocalProfilesResponse = {
  mode: string;
  current_profile: string | null;
  last_call: Record<string, unknown>;
  ollama_ps_error: string | null;
  loaded_models: Record<string, unknown>[];
  profiles: LocalProfile[];
};

export type ProviderTestResult = {
  provider_key: string;
  success: boolean;
  safe_message: string;
  latency_ms: number | null;
  safe_error?: string | null;
};

export type ProviderStatus = { label: string; detail?: string; tone: SocTone };

/** Health key of the inference gateway, which runs every AI request when present. */
const GATEWAY_KEY = "ai_execution_gateway";
/** The only provider the inference gateway uses, whatever the default provider is. */
const GATEWAY_PROVIDER_KEY = "local_llama_cpp";
/** Returned by a test of a provider that the gateway never uses. */
export const GATEWAY_POLICY_ERROR = "GatewayFixedProviderPolicy";

const PROVIDER_TYPE_LABELS: Record<string, string> = {
  LOCAL_OLLAMA: "Ollama",
  LOCAL_LLAMA_CPP: "llama.cpp or compatible server",
  OPENAI_COMPATIBLE: "OpenAI-compatible API",
  AZURE_OPENAI_COMPATIBLE: "Azure OpenAI-compatible API",
  ANTHROPIC_COMPATIBLE: "Anthropic-compatible API",
  CUSTOM_HTTP_COMPATIBLE: "Custom HTTP API",
};

export function providerTypeLabel(provider: ProviderConfig) {
  const type = PROVIDER_TYPE_LABELS[provider.type] ?? humanizeLabel(provider.type);
  return `${provider.external ? "External" : "Local"} · ${type}`;
}

/**
 * For external providers the mode only opens or blocks the way out: the policy
 * of each feature in AI data control decides what is in the request.
 */
export function blocksExternalRequests(redactionMode: string) {
  return redactionMode === "BLOCK_EXTERNAL" || redactionMode === "LOCAL_ONLY";
}

export function dataHandlingLabel(provider: ProviderConfig) {
  if (!provider.external) {
    return provider.redaction_mode === "LOCAL_ONLY"
      ? "Local only"
      : humanizeLabel(provider.redaction_mode);
  }
  return blocksExternalRequests(provider.redaction_mode)
    ? "Blocks every request"
    : "Follows AI data control";
}

/** Why an external provider cannot receive data now; null when it can. */
export function externalBlockReason(
  provider: Pick<
    ProviderConfig,
    "enabled" | "configured" | "feature_allowlist" | "redaction_mode"
  >,
  externalEnabled: boolean
) {
  if (!externalEnabled) return "External providers are switched off.";
  if (!provider.enabled) return "The provider is disabled.";
  if (!provider.configured) return "The setup is incomplete.";
  if (provider.feature_allowlist.length === 0) return "No feature may use it.";
  if (blocksExternalRequests(provider.redaction_mode)) {
    return "Its data handling blocks every request.";
  }
  return null;
}

export function externalReceivers(providers: ProviderConfig[], externalEnabled: boolean) {
  return providers.filter(
    (provider) => provider.external && externalBlockReason(provider, externalEnabled) === null
  );
}

export function gatewayHealth(health: HealthResponse | null) {
  return health?.providers.find((item) => item.provider_key === GATEWAY_KEY) ?? null;
}

/** The provider that answers AI requests now, which can differ from the default. */
export function providerInUse(data: ProvidersResponse, health: HealthResponse | null) {
  const throughGateway =
    health?.active_provider?.provider_key === GATEWAY_KEY || gatewayHealth(health) !== null;
  const gatewayProvider = throughGateway
    ? data.providers.find((provider) => provider.key === GATEWAY_PROVIDER_KEY)
    : undefined;

  return (
    gatewayProvider ??
    data.providers.find((provider) => provider.key === data.default_provider) ??
    null
  );
}

export function inUseStatus(
  provider: ProviderConfig,
  health: ProviderHealth | null | undefined
): ProviderStatus {
  if (!provider.enabled) {
    return {
      label: "Disabled",
      detail: "AI features need this provider and cannot answer.",
      tone: "danger",
    };
  }
  if (!health || health.reachable === null) return { label: "Not checked", tone: "neutral" };

  const latency = typeof health.latency_ms === "number" ? `${health.latency_ms} ms` : undefined;
  if (!health.reachable) {
    return { label: "Not reachable", detail: health.safe_message, tone: "danger" };
  }
  if (health.model_available === false) {
    return { label: "Not ready", detail: health.safe_message, tone: "warning" };
  }
  return { label: "Ready", detail: latency, tone: "success" };
}

function missingSetup(provider: ProviderConfig) {
  const missing = [
    !provider.base_url_configured && "address",
    !provider.model && "model",
    provider.external && provider.api_key_configured === false && "API key",
  ].filter(Boolean);

  return missing.length > 0 ? `Missing: ${missing.join(", ")}` : "The setup is incomplete.";
}

/** One status for a provider that does not answer AI requests now. */
export function standbyStatus(provider: ProviderConfig, externalEnabled: boolean): ProviderStatus {
  if (!provider.configured) {
    return {
      label: provider.enabled ? "Enabled, not configured" : "Not configured",
      detail: missingSetup(provider),
      tone: "neutral",
    };
  }
  if (!provider.enabled) return { label: "Disabled", tone: "neutral" };
  if (!provider.external) return { label: "Enabled", detail: "Not in use now.", tone: "neutral" };

  const blocked = externalBlockReason(provider, externalEnabled);
  return blocked
    ? { label: "Enabled, blocked", detail: blocked, tone: "neutral" }
    : { label: "Can receive data", detail: "Security data may leave the network.", tone: "warning" };
}

/** Never show credentials that someone put inside an address. */
export function displayUrl(value: string | null | undefined) {
  return value ? value.replace(/\/\/[^/\s]*@/, "//") : "";
}

export function csvToList(value: string) {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

/** The error text of an API answer. Validation errors arrive as a list of objects. */
export function apiErrorMessage(payload: unknown, fallback: string) {
  const detail = (payload as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string" && detail) return detail;

  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => (item as { msg?: unknown } | null)?.msg)
      .filter((message): message is string => typeof message === "string");
    if (messages.length > 0) return messages.join(". ");
  }

  return fallback;
}
