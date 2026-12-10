"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterprisePageHeader,
  EnterprisePagination,
  EnterpriseSearchInput,
  EnterpriseSection,
  EnterpriseSelect,
  EnterpriseSkeleton,
  EnterpriseStatusBadge,
} from "@/components/enterprise";
import { authFetch, fetchCurrentUser, type AuthUser } from "@/lib/auth";
import { formatDateTime, humanizeLabel } from "@/lib/format";
import { SOC_TABLE_CLASSES, cx } from "@/lib/semantic-styles";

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

type OperationsResponse = {
  items: ServiceOperation[];
  total?: number;
  limit?: number;
  offset?: number;
  page?: number;
  total_pages?: number;
};

type FilterOption = {
  label: string;
  value: string;
};

const PAGE_SIZE = 25;
const SERVICE_OPTIONS: FilterOption[] = [
  { label: "All", value: "ALL" },
  { label: "AI inference gateway", value: "ai_soc_inference_gateway" },
  { label: "AI SOC Worker", value: "ai_soc_worker" },
  { label: "AI SOC API", value: "ai_soc_api" },
  { label: "AI SOC Frontend", value: "ai_soc_frontend" },
  { label: "Wazuh Manager", value: "wazuh_manager" },
  { label: "Suricata IDS", value: "suricata" },
];

const OPERATION_TYPE_OPTIONS: FilterOption[] = [
  { label: "All", value: "ALL" },
  { label: "Restart", value: "restart" },
  { label: "Restart preview", value: "restart_preview" },
  { label: "Status check", value: "status_check" },
];

const STATUS_OPTIONS: FilterOption[] = [
  { label: "All", value: "ALL" },
  { label: "Success", value: "success" },
  { label: "Failed", value: "failed" },
  { label: "Denied", value: "denied" },
  { label: "Running", value: "running" },
];

async function fetchOperations(queryString: string): Promise<OperationsResponse> {
  const response = await authFetch(`/service-operations/operations?${queryString}`, {
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Service operations history returned ${response.status}`);
  }

  return (await response.json()) as OperationsResponse;
}

export default function OperationHistoryPage() {
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [data, setData] = useState<OperationsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [serviceKey, setServiceKey] = useState("ALL");
  const [operationType, setOperationType] = useState("ALL");
  const [status, setStatus] = useState("ALL");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");

  const canView =
    currentUser?.role === "ADMIN" ||
    currentUser?.role === "ANALYST" ||
    currentUser?.role === "VIEWER";

  const queryString = useMemo(() => {
    const params = new URLSearchParams();

    params.set("limit", String(PAGE_SIZE));
    params.set("offset", String((page - 1) * PAGE_SIZE));

    if (serviceKey !== "ALL") params.set("service_key", serviceKey);
    if (operationType !== "ALL") params.set("operation_type", operationType);
    if (status !== "ALL") params.set("status", status);
    if (search) params.set("search", search);

    return params.toString();
  }, [operationType, page, search, serviceKey, status]);

  const loadData = useCallback(async () => {
    try {
      setRefreshing(true);
      setError(null);

      const current = await fetchCurrentUser();
      setCurrentUser(current);

      if (!["ADMIN", "ANALYST", "VIEWER"].includes(current.role)) {
        setData(null);
        setError("Forbidden: Operation History is not available for this account.");
        return;
      }

      const result = await fetchOperations(queryString);
      setData(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load operation history");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [queryString]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadData();
    }, 0);

    return () => window.clearTimeout(timer);
  }, [loadData]);

  useEffect(() => {
    const timeout = window.setTimeout(() => {
      setPage(1);
      setSearch(searchInput.trim());
    }, 350);

    return () => window.clearTimeout(timeout);
  }, [searchInput]);

  function resetFilters() {
    setPage(1);
    setServiceKey("ALL");
    setOperationType("ALL");
    setStatus("ALL");
    setSearchInput("");
    setSearch("");
  }

  const operations = data?.items ?? [];
  const total = data?.total ?? operations.length;
  const filtered =
    serviceKey !== "ALL" || operationType !== "ALL" || status !== "ALL" || searchInput.trim() !== "";

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Operation history"
        description="Who checked or restarted a SOC service, when, and how it ended."
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh operation history"
            onClick={() => void loadData()}
            disabled={refreshing}
          />
        }
      />

      <div className="space-y-4">
        {error && (
          <EnterpriseErrorState
            title="Operation history could not be updated"
            message={error}
            onRetry={loadData}
          />
        )}

        {loading && !canView && (
          <EnterpriseSection>
            <EnterpriseSkeleton label="Loading operation history" rows={5} />
          </EnterpriseSection>
        )}

        {canView && (
          <>
            <EnterpriseFilterBar label="Filter operation history">
              <EnterpriseSearchInput
                label="Search operation history"
                hideLabel
                value={searchInput}
                onChange={setSearchInput}
                onClear={() => setSearchInput("")}
                placeholder="Search service, user, message or reason"
                containerClassName="min-w-[14rem] flex-1"
              />
              <EnterpriseSelect
                variant="inline"
                label="Service"
                value={serviceKey}
                onChange={(value) => {
                  setPage(1);
                  setServiceKey(value);
                }}
                options={SERVICE_OPTIONS}
              />
              <EnterpriseSelect
                variant="inline"
                label="Operation"
                value={operationType}
                onChange={(value) => {
                  setPage(1);
                  setOperationType(value);
                }}
                options={OPERATION_TYPE_OPTIONS}
              />
              <EnterpriseSelect
                variant="inline"
                label="Result"
                value={status}
                onChange={(value) => {
                  setPage(1);
                  setStatus(value);
                }}
                options={STATUS_OPTIONS}
              />
              {filtered && (
                <EnterpriseButton onClick={resetFilters} tone="ghost">
                  Reset
                </EnterpriseButton>
              )}
            </EnterpriseFilterBar>

            <EnterpriseSection className="overflow-hidden !p-0">
              {loading ? (
                <EnterpriseSkeleton label="Loading operation history" rows={5} className="p-5" />
              ) : operations.length === 0 ? (
                <EnterpriseEmptyState
                  title={filtered ? "No operations match these filters" : "No service operations yet"}
                  description={
                    filtered ? undefined : "Status checks and restarts from Detection control are recorded here."
                  }
                  action={
                    filtered ? (
                      <EnterpriseButton onClick={resetFilters} size="xs">
                        Reset filters
                      </EnterpriseButton>
                    ) : undefined
                  }
                  className="py-14"
                />
              ) : (
                <>
                  <div
                    className="overflow-x-auto"
                    role="region"
                    aria-label="Operation history events"
                    tabIndex={0}
                  >
                    <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[820px]")}>
                      <colgroup>
                        <col className="w-[10.5rem]" />
                        <col className="w-[14rem]" />
                        <col className="w-[10.5rem]" />
                        <col />
                      </colgroup>
                      <thead className={SOC_TABLE_CLASSES.head}>
                        <tr>
                          <th className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>When and who</th>
                          <th className={SOC_TABLE_CLASSES.headCell}>Operation</th>
                          <th className={SOC_TABLE_CLASSES.headCell}>Result</th>
                          <th className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>Message</th>
                        </tr>
                      </thead>
                      <tbody className={SOC_TABLE_CLASSES.body}>
                        {operations.map((item) => (
                          <OperationRow key={item.operation_id} item={item} />
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <EnterprisePagination
                    page={data?.page ?? page}
                    totalPages={data?.total_pages ?? 1}
                    total={total}
                    noun="operation"
                    onChange={setPage}
                    disabled={refreshing}
                  />
                </>
              )}
            </EnterpriseSection>
          </>
        )}
      </div>
    </AppShell>
  );
}

function OperationRow({ item }: { item: ServiceOperation }) {
  const message = item.safe_message || item.safe_error;

  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
        {formatDateTime(item.created_at)}
        <span className={SOC_TABLE_CLASSES.secondary}>{item.requested_by_username || "system"}</span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <span className="font-medium text-slate-100">{humanizeLabel(item.operation_type)}</span>
        <span className={SOC_TABLE_CLASSES.secondary}>
          {item.display_name || item.service_key} · #{item.operation_id}
          {item.related_config_version_id ? ` · configuration #${item.related_config_version_id}` : ""}
        </span>
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <EnterpriseStatusBadge value={item.status} size="compact">
          {humanizeLabel(item.status)}
        </EnterpriseStatusBadge>
        {(item.pre_status || item.post_status) && (
          <span className={SOC_TABLE_CLASSES.secondary}>
            {item.pre_status || "unknown"} → {item.post_status || "unknown"}
          </span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words pr-5")}>
        {message || <span className="text-slate-500">-</span>}
        {item.reason && <span className={SOC_TABLE_CLASSES.secondary}>Reason: {item.reason}</span>}
      </td>
    </tr>
  );
}
