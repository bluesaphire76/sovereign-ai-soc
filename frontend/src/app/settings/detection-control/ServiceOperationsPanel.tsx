"use client";

import { authFetch, type AuthUser } from "@/lib/auth";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseField,
  EnterpriseModal,
  EnterpriseSkeleton,
  ENTERPRISE_FIELD_CLASS,
} from "@/components/enterprise";
import { formatDateTime, relativeTime } from "@/lib/format";
import {
  SOC_CONTROL_CLASSES,
  SOC_TABLE_CLASSES,
  cx,
  statusTone as sharedStatusTone,
  type SocTone,
} from "@/lib/semantic-styles";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  DialogSection,
  FactGrid,
  Notice,
  StatusText,
  plainLabel,
  readApiError,
  type PanelAttention,
} from "./shared";

type RelatedConfigVersion = {
  id: number;
  /** Name of the configuration area, for example "Noise suppression". */
  area: string;
  version_number: number;
  requires_restart: boolean;
  affected_services: string[];
} | null;

type ServiceStatusDetails = {
  service_key: string;
  display_name: string;
  kind: string;
  status: string;
  message: string;
  checked_at: string;
  details: Record<string, unknown>;
  safe_error: string | null;
};

type ServiceOperation = {
  operation_id: number;
  service_key: string;
  display_name: string | null;
  operation_type: string;
  action: string;
  status: string;
  reason: string | null;
  requested_by_username: string | null;
  related_config_version_id: number | null;
  pre_status: string | null;
  post_status: string | null;
  safe_message: string | null;
  safe_error: string | null;
  started_at: string | null;
  finished_at: string | null;
  created_at: string | null;
  created_by: string | null;
};

type ServiceItem = {
  key: string;
  display_name: string;
  description: string;
  kind: string;
  risk_level: "low" | "medium" | "high" | string;
  restart_allowed: boolean;
  restart_disabled_reason: string | null;
  requires_admin: boolean;
  impact: string;
  post_restart_check: string;
  command_family: string;
  unit: string | null;
  container: string | null;
  status: string;
  status_details: ServiceStatusDetails | null;
  last_operation: ServiceOperation | null;
};

type ServiceListResponse = {
  services: ServiceItem[];
  supported_statuses: string[];
};

type OperationsResponse = {
  items: ServiceOperation[];
};

type RestartPreview = {
  service_key: string;
  display_name: string;
  allowed: boolean;
  risk_level: string;
  current_status: string;
  current_status_details: ServiceStatusDetails;
  requires_confirmation: boolean;
  reason_required: boolean;
  impact: string;
  post_restart_check: string;
  command_family: string;
  warnings: string[];
  operation: ServiceOperation;
};

type RestartResult = {
  operation_id: number;
  service_key: string;
  display_name: string;
  action: string;
  status: string;
  pre_status: string | null;
  post_status: string | null;
  started_at: string | null;
  finished_at: string | null;
  message: string;
  safe_error: string | null;
  related_config_version_id: number | null;
};

async function fetchServices(): Promise<ServiceListResponse> {
  const response = await authFetch("/service-operations/services", {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Service operations API returned ${response.status}`);
  }

  return (await response.json()) as ServiceListResponse;
}

async function fetchOperations(): Promise<OperationsResponse> {
  const response = await authFetch("/service-operations/operations?limit=200", {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Service operations history returned ${response.status}`);
  }

  return (await response.json()) as OperationsResponse;
}

function serviceStatusView(status: string): { label: string; tone: SocTone } {
  const normalized = status.toLowerCase();

  if (normalized === "running") return { label: "Running", tone: "success" };
  if (normalized === "stopped") return { label: "Stopped", tone: "danger" };
  if (normalized === "degraded") return { label: "Changing state", tone: "warning" };
  // This server cannot see the service: that says nothing about its health.
  if (normalized === "unsupported") return { label: "Not available here", tone: "neutral" };
  if (normalized === "not_found") return { label: "Not found", tone: "neutral" };

  return { label: plainLabel(status), tone: sharedStatusTone(status) };
}

function serviceMatchesAffected(service: ServiceItem, relatedConfigVersion: RelatedConfigVersion) {
  if (!relatedConfigVersion?.requires_restart) return false;

  return relatedConfigVersion.affected_services.some((item) =>
    serviceMatchesAffectedName(service, item)
  );
}

function serviceMatchesAffectedName(service: ServiceItem, affectedService: string) {
  const normalizedAffected = normalizeServiceName(affectedService);
  const names = new Set([
    normalizeServiceName(service.key),
    normalizeServiceName(service.key.replaceAll("_", "-")),
    normalizeServiceName(service.unit || ""),
    normalizeServiceName(`${service.unit || ""}.service`),
    normalizeServiceName(service.container || ""),
  ]);

  return names.has(normalizedAffected);
}

function normalizeServiceName(value: string) {
  return value.trim().toLowerCase();
}

function latestSuccessfulRestartForConfig(
  operations: ServiceOperation[],
  service: ServiceItem,
  configVersionId: number
) {
  return operations.find(
    (operation) =>
      operation.operation_type === "restart" &&
      operation.status === "success" &&
      operation.related_config_version_id === configVersionId &&
      operation.service_key === service.key
  ) || null;
}

function restartClearance(
  relatedConfigVersion: RelatedConfigVersion,
  services: ServiceItem[],
  operations: ServiceOperation[]
) {
  if (!relatedConfigVersion?.requires_restart) return null;

  const impacted = relatedConfigVersion.affected_services.map((affectedService) => {
    const service =
      services.find((item) => serviceMatchesAffectedName(item, affectedService)) || null;
    const successfulRestart = service
      ? latestSuccessfulRestartForConfig(operations, service, relatedConfigVersion.id)
      : null;
    const running = service?.status === "running";
    const completed = Boolean(successfulRestart && running);

    return {
      completed,
      displayName: service?.display_name || affectedService,
      service,
    };
  });

  const pending = impacted.filter((item) => !item.completed);
  const completed = impacted.filter((item) => item.completed);

  return {
    allCompleted: impacted.length > 0 && pending.length === 0,
    completed,
    pending,
  };
}

function joinNames(names: string[]) {
  if (names.length === 0) return "-";
  if (names.length === 1) return names[0];

  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** State of the platform services, and their restart by an administrator. */
export default function ServiceOperationsPanel({
  active,
  currentUser,
  refreshToken,
  relatedConfigVersion,
  onAttentionChange,
}: {
  /** False while another tab is open: the panel keeps its state but shows no dialog. */
  active: boolean;
  currentUser: AuthUser | null;
  /** Changes when the page asks every panel to load again. */
  refreshToken: number;
  relatedConfigVersion: RelatedConfigVersion;
  onAttentionChange: (attention: PanelAttention) => void;
}) {
  const [services, setServices] = useState<ServiceItem[]>([]);
  const [operations, setOperations] = useState<ServiceOperation[]>([]);
  const [selectedService, setSelectedService] = useState<ServiceItem | null>(null);
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [preview, setPreview] = useState<RestartPreview | null>(null);
  const [result, setResult] = useState<RestartResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [loaded, setLoaded] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canPreview = currentUser?.role === "ADMIN" || currentUser?.role === "ANALYST";
  const canRestart = currentUser?.role === "ADMIN";

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);

      const [serviceData, operationData] = await Promise.all([
        fetchServices(),
        fetchOperations(),
      ]);

      setServices(serviceData.services);
      setOperations(operationData.items);
      setLoaded(true);
      setLoadFailed(false);
    } catch (err) {
      setLoadFailed(true);
      setError(err instanceof Error ? err.message : "Unable to load service operations");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadData();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadData, refreshToken]);

  const affectedServiceKeys = useMemo(
    () =>
      new Set(
        services
          .filter((service) => serviceMatchesAffected(service, relatedConfigVersion))
          .map((service) => service.key)
      ),
    [relatedConfigVersion, services]
  );
  const configRestartClearance = useMemo(
    () => restartClearance(relatedConfigVersion, services, operations),
    [operations, relatedConfigVersion, services]
  );

  useEffect(() => {
    const pending = loaded ? configRestartClearance?.pending ?? [] : [];

    onAttentionChange({
      status: loadFailed ? "error" : loaded ? "ready" : "loading",
      items:
        pending.length > 0
          ? [
              {
                id: "restart-pending",
                label: `Restart pending: ${joinNames(pending.map((item) => item.displayName))}`,
                tone: "warning",
              },
            ]
          : [],
    });
  }, [configRestartClearance, loadFailed, loaded, onAttentionChange]);

  function openRestart(service: ServiceItem) {
    setSelectedService(service);
    setReason("");
    setConfirmed(false);
    setPreview(null);
    setResult(null);
    setError(null);
  }

  function closeRestart() {
    setSelectedService(null);
    setReason("");
    setConfirmed(false);
    setPreview(null);
    setResult(null);
    setError(null);
  }

  async function checkStatus(service: ServiceItem) {
    try {
      setRunning(true);
      setError(null);

      const response = await authFetch(
        `/service-operations/services/${service.key}/status`,
        { method: "GET" }
      );

      if (!response.ok) {
        throw new Error(await readApiError(response));
      }

      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to check status");
    } finally {
      setRunning(false);
    }
  }

  async function runPreview() {
    if (!selectedService || !reason.trim() || !canPreview) return;

    try {
      setRunning(true);
      setError(null);
      setResult(null);
      setPreview(null);

      const response = await authFetch(
        `/service-operations/services/${selectedService.key}/restart-preview`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            reason,
            related_config_version_id: relatedConfigId(selectedService),
          }),
        }
      );

      if (!response.ok) {
        throw new Error(await readApiError(response));
      }

      setPreview((await response.json()) as RestartPreview);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to run restart preview");
    } finally {
      setRunning(false);
    }
  }

  async function restartService() {
    if (!selectedService || !reason.trim() || !confirmed || !canRestart || !preview?.allowed) {
      return;
    }

    try {
      setRunning(true);
      setError(null);

      const response = await authFetch(
        `/service-operations/services/${selectedService.key}/restart`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            reason,
            confirm: confirmed,
            related_config_version_id: relatedConfigId(selectedService),
          }),
        }
      );

      if (!response.ok) {
        throw new Error(await readApiError(response));
      }

      setResult((await response.json()) as RestartResult);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to restart service");
    } finally {
      setRunning(false);
    }
  }

  function relatedConfigId(service: ServiceItem) {
    return serviceMatchesAffected(service, relatedConfigVersion)
      ? relatedConfigVersion?.id || null
      : null;
  }

  return (
    <div className="space-y-4">
      {error && !selectedService && (
        <EnterpriseErrorState title="The service request failed" message={error} onRetry={loadData} />
      )}

      {loaded && relatedConfigVersion && configRestartClearance && (
        <Notice tone={configRestartClearance.allCompleted ? "success" : "warning"}>
          {configRestartClearance.allCompleted ? (
            <>
              {relatedConfigVersion.area} v{relatedConfigVersion.version_number} is running on{" "}
              {joinNames(configRestartClearance.completed.map((item) => item.displayName))}.
            </>
          ) : (
            <>
              {relatedConfigVersion.area} v{relatedConfigVersion.version_number} takes effect after a
              restart of {joinNames(configRestartClearance.pending.map((item) => item.displayName))}.
              {configRestartClearance.completed.length > 0 && (
                <>
                  {" "}
                  Already restarted:{" "}
                  {joinNames(configRestartClearance.completed.map((item) => item.displayName))}.
                </>
              )}
            </>
          )}
        </Notice>
      )}

      {loading && services.length === 0 && <EnterpriseSkeleton label="Loading services" rows={4} />}
      {!loading && !error && services.length === 0 && (
        <div className={SOC_CONTROL_CLASSES.section}>
          <EnterpriseEmptyState title="No services are managed by this server" />
        </div>
      )}

      {services.length > 0 && (
        <div className={cx(SOC_CONTROL_CLASSES.section, "relative overflow-x-auto")} aria-busy={loading}>
          <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[920px]")}>
            <colgroup>
              <col className="w-[25%]" />
              <col className="w-[16%]" />
              <col className="w-[26%]" />
              <col className="w-[14%]" />
              <col className="w-[19%]" />
            </colgroup>
            <thead className={SOC_TABLE_CLASSES.head}>
              <tr>
                <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Service</th>
                <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Status</th>
                <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Impact of a restart</th>
                <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Last operation</th>
                <th scope="col" className={SOC_TABLE_CLASSES.headCell}>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className={SOC_TABLE_CLASSES.body}>
              {services.map((service) => (
                <ServiceRow
                  key={service.key}
                  affected={affectedServiceKeys.has(service.key)}
                  restartCompleted={Boolean(
                    configRestartClearance?.completed.some(
                      (item) => item.service?.key === service.key
                    )
                  )}
                  canRestart={canRestart}
                  running={running}
                  service={service}
                  onCheckStatus={checkStatus}
                  onRestart={openRestart}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}

      {active && selectedService && (
        <RestartModal
          canPreview={canPreview}
          canRestart={canRestart}
          error={error}
          confirmed={confirmed}
          preview={preview}
          reason={reason}
          result={result}
          running={running}
          service={selectedService}
          relatedConfigVersion={
            serviceMatchesAffected(selectedService, relatedConfigVersion)
              ? relatedConfigVersion
              : null
          }
          onClose={closeRestart}
          onConfirm={setConfirmed}
          onPreview={runPreview}
          onReason={(value) => { setReason(value); setPreview(null); setConfirmed(false); setResult(null); }}
          onRestart={restartService}
        />
      )}
    </div>
  );
}

function ServiceRow({
  affected,
  canRestart,
  restartCompleted,
  running,
  service,
  onCheckStatus,
  onRestart,
}: {
  affected: boolean;
  canRestart: boolean;
  restartCompleted: boolean;
  running: boolean;
  service: ServiceItem;
  onCheckStatus: (service: ServiceItem) => void;
  onRestart: (service: ServiceItem) => void;
}) {
  const restartDisabled = running || !canRestart || !service.restart_allowed;
  const status = serviceStatusView(service.status);
  const operation = service.last_operation;

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={SOC_TABLE_CLASSES.cell}>
        <span className="font-medium text-slate-100">{service.display_name}</span>
        <span className={SOC_TABLE_CLASSES.secondary} title={service.unit || service.container || undefined}>
          {service.description}
        </span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <StatusText tone={status.tone}>{status.label}</StatusText>
        {affected && (
          <span
            className={cx(
              "mt-0.5 block pl-4 text-xs leading-5",
              restartCompleted ? "text-slate-500" : "text-orange-300"
            )}
          >
            {restartCompleted ? "Runs the active configuration" : "Restart pending"}
          </span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {plainLabel(service.risk_level)}
        <span className={SOC_TABLE_CLASSES.secondary}>
          {service.impact}
          {canRestart && !service.restart_allowed && service.restart_disabled_reason
            ? ` ${service.restart_disabled_reason}`
            : ""}
        </span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        {operation ? (
          <span title={formatDateTime(operation.created_at)}>
            {plainLabel(operation.operation_type)}
            <span className={SOC_TABLE_CLASSES.secondary}>
              {plainLabel(operation.status)} · {relativeTime(operation.created_at)}
            </span>
          </span>
        ) : (
          <span className="text-slate-500">None</span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <div className="flex flex-wrap justify-end gap-2">
          <EnterpriseButton
            size="xs"
            onClick={() => onCheckStatus(service)}
            disabled={running}
            ariaLabel={`Check the status of ${service.display_name}`}
          >
            Check status
          </EnterpriseButton>
          {canRestart && (
            <EnterpriseButton
              size="xs"
              onClick={() => onRestart(service)}
              disabled={restartDisabled}
              ariaLabel={`Restart ${service.display_name}`}
              title={service.restart_disabled_reason || undefined}
            >
              Restart
            </EnterpriseButton>
          )}
        </div>
      </td>
    </tr>
  );
}

function RestartModal({
  error,
  canPreview,
  canRestart,
  confirmed,
  preview,
  reason,
  result,
  running,
  service,
  relatedConfigVersion,
  onClose,
  onConfirm,
  onPreview,
  onReason,
  onRestart,
}: {
  canPreview: boolean;
  canRestart: boolean;
  error: string | null;
  confirmed: boolean;
  preview: RestartPreview | null;
  reason: string;
  result: RestartResult | null;
  running: boolean;
  service: ServiceItem;
  relatedConfigVersion: RelatedConfigVersion;
  onClose: () => void;
  onConfirm: (value: boolean) => void;
  onPreview: () => void;
  onReason: (value: string) => void;
  onRestart: () => void;
}) {
  const previewReady = Boolean(preview?.allowed);
  const restartDisabled = running || !canRestart || !reason.trim() || !confirmed || !previewReady;
  const status = serviceStatusView(preview?.current_status || service.status);

  return (
    <EnterpriseModal
      open
      title={`Restart ${service.display_name}`}
      description={`Current status: ${status.label.toLowerCase()}`}
      onClose={onClose}
      closeDisabled={running}
      className="!w-[min(42rem,calc(100vw-2rem))]"
      actions={
        <>
          <EnterpriseButton onClick={onClose} disabled={running}>
            {result ? "Close" : "Cancel"}
          </EnterpriseButton>
          <EnterpriseButton onClick={onPreview} disabled={running || !canPreview || !reason.trim()}>
            Run preview
          </EnterpriseButton>
          <EnterpriseButton tone="danger" onClick={onRestart} disabled={restartDisabled}>
            Restart service
          </EnterpriseButton>
        </>
      }
    >
      <div className="space-y-4 py-1">
        {service.risk_level.toLowerCase() === "high" && (
          <Notice tone="danger">
            High impact: the restart may interrupt security processing for a short time.
          </Notice>
        )}

        <FactGrid
          className="lg:!grid-cols-2"
          facts={[
            { label: "Impact", value: service.impact },
            { label: "Check after the restart", value: service.post_restart_check },
            ...(relatedConfigVersion
              ? [
                  {
                    label: "Puts into effect",
                    value: `${relatedConfigVersion.area} v${relatedConfigVersion.version_number}`,
                  },
                ]
              : []),
          ]}
        />

        <EnterpriseField
          label="Reason (required)"
          hint="Run the preview after writing the reason. Changing the reason needs a new preview."
        >
          <textarea
            required
            rows={3}
            value={reason}
            onChange={(event) => onReason(event.target.value)}
            disabled={running}
            className={ENTERPRISE_FIELD_CLASS}
          />
        </EnterpriseField>

        {preview && (
          <DialogSection title="Preview">
            <StatusText tone={preview.allowed ? "success" : "danger"}>
              {preview.allowed
                ? "The restart is allowed. Nothing has been restarted yet."
                : "The restart is blocked."}
            </StatusText>
            {preview.warnings.length > 0 && (
              <ul className="mt-2 space-y-1 border-l-2 border-orange-400 pl-3 text-sm leading-6 text-slate-300">
                {preview.warnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            )}
          </DialogSection>
        )}

        <label className="flex items-start gap-2.5 text-sm leading-6 text-slate-300">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(event) => onConfirm(event.target.checked)}
            disabled={running}
            className="mt-1 h-4 w-4 shrink-0"
          />
          <span>I understand the operational impact and want to restart this service.</span>
        </label>

        {error && <EnterpriseErrorState title="The restart request failed" message={error} />}

        {result && (
          <Notice tone={sharedStatusTone(result.status)}>
            <div className="font-medium">{result.message}</div>
            <div>
              Operation #{result.operation_id} {plainLabel(result.status).toLowerCase()}:{" "}
              {plainLabel(result.pre_status).toLowerCase()} → {plainLabel(result.post_status).toLowerCase()}
            </div>
            {result.safe_error && <div>{result.safe_error}</div>}
          </Notice>
        )}
      </div>
    </EnterpriseModal>
  );
}
