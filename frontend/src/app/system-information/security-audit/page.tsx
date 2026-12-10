"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { RefreshCw, SlidersHorizontal } from "lucide-react";
import AppShell from "@/components/AppShell";
import {
  ENTERPRISE_FIELD_CLASS,
  EnterpriseBadge,
  EnterpriseButton,
  EnterpriseEmptyState,
  EnterpriseErrorState,
  EnterpriseFactList,
  EnterpriseField,
  EnterpriseFilterBar,
  EnterpriseIconButton,
  EnterpriseModal,
  EnterprisePageHeader,
  EnterprisePagination,
  EnterpriseQuickFilters,
  EnterpriseSearchInput,
  EnterpriseSection,
  EnterpriseSelect,
  EnterpriseSkeleton,
} from "@/components/enterprise";
import { authFetch, fetchCurrentUser, type AuthUser } from "@/lib/auth";
import { humanizeLabel } from "@/lib/format";
import { SOC_CONTROL_CLASSES, SOC_TABLE_CLASSES, cx, statusTone } from "@/lib/semantic-styles";

type SecurityAuditEvent = {
  id: number;
  created_at: string | null;
  event_type: string;
  outcome: string;
  actor_user_id: number | null;
  actor_username: string | null;
  actor_role: string | null;
  target_type: string | null;
  target_id: string | null;
  target_username: string | null;
  method: string | null;
  path: string | null;
  client_ip: string | null;
  user_agent: string | null;
  details: Record<string, unknown> | null;
};

type SecurityAuditResponse = {
  items: SecurityAuditEvent[];
  page: number;
  limit: number;
  total: number;
  total_pages: number;
};

const EVENT_TYPES = [
  "ALL",
  "AUTH_LOGIN_SUCCESS",
  "AUTH_LOGIN_FAILURE",
  "RBAC_DENIED",
  "USER_CREATED",
  "USER_UPDATED",
  "USER_PASSWORD_RESET",
  "USER_DELETED",
  "SYNTHETIC_TEST_RUN",
  "INCIDENT_STATUS_UPDATED",
  "INCIDENT_NOTE_CREATED",
  "CASE_WORKFLOW_UPDATED",
  "CASE_CLOSURE_UPDATED",
  "CASE_ACTION_CREATED",
  "CASE_ACTION_UPDATED",
  "CASE_ACTION_SUGGESTIONS_GENERATED",
  "CASE_AI_ANALYSIS_GENERATED",
];

const OUTCOMES = ["ALL", "SUCCESS", "FAILURE", "DENIED"];

const TARGET_TYPES = ["ALL", "USER", "SYNTHETIC_TEST", "INCIDENT", "CASE", "CASE_ACTION"];

const AUDIT_TIME_FORMAT = new Intl.DateTimeFormat("it-CH", {
  timeZone: "Europe/Zurich",
  day: "2-digit",
  month: "2-digit",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

/** Audit times keep the seconds. */
function formatTimestamp(value: string | null) {
  if (!value) return "-";

  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : AUDIT_TIME_FORMAT.format(date);
}

const EVENT_LABELS: Record<string, string> = {
  AUTH_LOGIN_SUCCESS: "Sign-in",
  AUTH_LOGIN_FAILURE: "Failed sign-in",
  RBAC_DENIED: "Request denied by role",
};

function eventLabel(value: string) {
  return EVENT_LABELS[value] ?? humanizeLabel(value);
}

const EVENT_OPTIONS = EVENT_TYPES.map((value) => ({ value, label: eventLabel(value) }));

export default function AdminSecurityAuditPage() {
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [data, setData] = useState<SecurityAuditResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [openEvent, setOpenEvent] = useState<SecurityAuditEvent | null>(null);
  const [showMoreFilters, setShowMoreFilters] = useState(false);
  const [checkingAccess, setCheckingAccess] = useState(true);
  const loadSequence = useRef(0);

  const [page, setPage] = useState(1);
  const [eventType, setEventType] = useState("ALL");
  const [outcome, setOutcome] = useState("ALL");
  const [targetType, setTargetType] = useState("ALL");
  const [actorUsername, setActorUsername] = useState("");
  const [targetId, setTargetId] = useState("");
  const [search, setSearch] = useState("");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");

  const isAdmin = currentUser?.role === "ADMIN";

  const queryString = useMemo(() => {
    const params = new URLSearchParams();

    params.set("page", String(page));
    params.set("limit", "25");

    if (eventType !== "ALL") params.set("event_type", eventType);
    if (outcome !== "ALL") params.set("outcome", outcome);
    if (targetType !== "ALL") params.set("target_type", targetType);
    if (actorUsername.trim()) params.set("actor_username", actorUsername.trim());
    if (targetId.trim()) params.set("target_id", targetId.trim());
    if (search.trim()) params.set("search", search.trim());
    if (dateFrom) params.set("date_from", dateFrom);
    if (dateTo) params.set("date_to", dateTo);

    return params.toString();
  }, [actorUsername, dateFrom, dateTo, eventType, outcome, page, search, targetId, targetType]);

  const loadEvents = useCallback(async () => {
    const sequence = ++loadSequence.current;
    let verifiedAdmin = false;
    setCheckingAccess(true);
    try {
      setRefreshing(true);
      setError(null);

      const current = await fetchCurrentUser();
      if (sequence !== loadSequence.current) return;
      setCurrentUser(current);

      if (current.role !== "ADMIN") {
        setData(null);
        setError("Forbidden: Security Audit is available only to ADMIN users.");
        return;
      }
      verifiedAdmin = true;

      const response = await authFetch(`/security-audit/events?${queryString}`);
      if (sequence !== loadSequence.current) return;

      if (!response.ok) {
        if (response.status === 401 || response.status === 403) {
          setData(null);
          setCurrentUser(null);
        }
        throw new Error(
          response.status === 403
            ? "Forbidden: Security Audit is available only to ADMIN users."
            : response.status === 401
              ? "Session expired. Please sign in again."
              : response.status === 400 || response.status === 422
                ? "Invalid audit filters. Check the selected dates and values."
                : "Security Audit service unavailable. Please try again.",
        );
      }

      const payload = (await response.json()) as SecurityAuditResponse;
      if (sequence === loadSequence.current) setData(payload);
    } catch (err) {
      if (sequence !== loadSequence.current) return;
      setData(null);
      if (!verifiedAdmin) setCurrentUser(null);
      setError(
        !verifiedAdmin
          ? "Unable to verify account access. Sign in again or retry when the authentication service is available."
          : err instanceof TypeError || err instanceof SyntaxError
            ? "Security Audit service unavailable. Please try again."
            : err instanceof Error
              ? err.message
              : "Unable to load Security Audit.",
      );
    } finally {
      if (sequence === loadSequence.current) {
        setLoading(false);
        setRefreshing(false);
        setCheckingAccess(false);
      }
    }
  }, [queryString]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadEvents();
    }, 0);

    return () => {
      window.clearTimeout(timer);
      loadSequence.current += 1;
    };
  }, [loadEvents]);

  function resetFilters() {
    setPage(1);
    setEventType("ALL");
    setOutcome("ALL");
    setTargetType("ALL");
    setActorUsername("");
    setTargetId("");
    setSearch("");
    setDateFrom("");
    setDateTo("");
  }

  const visibleData = checkingAccess ? null : data;
  const items = visibleData?.items ?? [];
  const extraFilters = [targetType !== "ALL", actorUsername.trim(), targetId.trim(), dateFrom, dateTo].filter(
    Boolean
  ).length;
  const filtered = extraFilters > 0 || eventType !== "ALL" || outcome !== "ALL" || search.trim() !== "";

  /** Every filter change goes back to the first page. */
  function change(setter: (value: string) => void) {
    return (value: string) => {
      setPage(1);
      setter(value);
    };
  }

  return (
    <AppShell>
      <EnterprisePageHeader
        title="Security audit"
        description="Sign-ins, denied requests and changes made by users. Visible to administrators only."
        secondaryActions={
          <EnterpriseIconButton
            icon={<RefreshCw aria-hidden="true" className={cx("h-4 w-4", refreshing && "animate-spin")} />}
            label="Refresh security audit"
            onClick={() => void loadEvents()}
            disabled={refreshing}
          />
        }
      />

      {error && (
        <EnterpriseErrorState
          className="mb-4"
          title="The security audit could not be loaded"
          message={error}
          onRetry={!refreshing ? loadEvents : undefined}
        />
      )}

      {(checkingAccess || loading) && !isAdmin && (
        <EnterpriseSection>
          <EnterpriseSkeleton label="Loading security audit" rows={5} />
        </EnterpriseSection>
      )}

      {isAdmin && (
        <div className="space-y-4">
          <EnterpriseQuickFilters
            label="Outcome"
            items={OUTCOMES.map((value) => ({ id: value, label: humanizeLabel(value) }))}
            value={outcome}
            onChange={change(setOutcome)}
          />

          <EnterpriseFilterBar label="Filter audit events">
            <EnterpriseSearchInput
              label="Search audit events"
              hideLabel
              value={search}
              onChange={change(setSearch)}
              onClear={() => change(setSearch)("")}
              placeholder="Search user, path, IP or details"
              containerClassName="min-w-[14rem] flex-1"
            />
            <EnterpriseSelect
              variant="inline"
              label="Event"
              value={eventType}
              onChange={change(setEventType)}
              options={EVENT_OPTIONS}
            />
            <EnterpriseButton
              onClick={() => setShowMoreFilters((value) => !value)}
              icon={<SlidersHorizontal aria-hidden="true" className="h-4 w-4" />}
              aria-expanded={showMoreFilters}
              aria-controls="audit-more-filters"
            >
              {extraFilters > 0 ? `More filters (${extraFilters})` : "More filters"}
            </EnterpriseButton>
            {filtered && (
              <EnterpriseButton onClick={resetFilters} tone="ghost">
                Reset
              </EnterpriseButton>
            )}
          </EnterpriseFilterBar>

          {showMoreFilters && (
            <div
              id="audit-more-filters"
              className="grid gap-4 rounded-xl border border-slate-800 bg-slate-900 p-5 sm:grid-cols-2 lg:grid-cols-5"
            >
              <EnterpriseField label="User">
                <input
                  value={actorUsername}
                  onChange={(event) => change(setActorUsername)(event.target.value)}
                  placeholder="Username"
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
              <EnterpriseField label="Target type">
                <select
                  value={targetType}
                  onChange={(event) => change(setTargetType)(event.target.value)}
                  className={ENTERPRISE_FIELD_CLASS}
                >
                  {TARGET_TYPES.map((value) => (
                    <option key={value} value={value}>
                      {humanizeLabel(value)}
                    </option>
                  ))}
                </select>
              </EnterpriseField>
              <EnterpriseField label="Target ID">
                <input
                  value={targetId}
                  onChange={(event) => change(setTargetId)(event.target.value)}
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
              <EnterpriseField label="From">
                <input
                  type="date"
                  value={dateFrom}
                  onChange={(event) => change(setDateFrom)(event.target.value)}
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
              <EnterpriseField label="To">
                <input
                  type="date"
                  value={dateTo}
                  onChange={(event) => change(setDateTo)(event.target.value)}
                  className={ENTERPRISE_FIELD_CLASS}
                />
              </EnterpriseField>
            </div>
          )}

          <EnterpriseSection className="overflow-hidden !p-0">
            {loading || checkingAccess ? (
              <EnterpriseSkeleton label="Loading audit events" rows={6} className="p-5" />
            ) : !data && error ? null : items.length === 0 ? (
              <EnterpriseEmptyState
                title={filtered ? "No events match these filters" : "No audit events yet"}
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
                <div className="relative overflow-x-auto">
                  <table className={cx(SOC_TABLE_CLASSES.table, "min-w-[860px]")}>
                    <colgroup>
                      <col className="w-[10.5rem]" />
                      <col className="w-[8.5rem]" />
                      <col />
                      <col className="w-[11rem]" />
                      <col className="w-[11rem]" />
                      <col className="w-[6.5rem]" />
                    </colgroup>
                    <thead className={SOC_TABLE_CLASSES.head}>
                      <tr>
                        <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pl-5")}>Time</th>
                        <th scope="col" className={SOC_TABLE_CLASSES.headCell}>User</th>
                        <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Event</th>
                        <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Target</th>
                        <th scope="col" className={SOC_TABLE_CLASSES.headCell}>Outcome and address</th>
                        <th scope="col" className={cx(SOC_TABLE_CLASSES.headCell, "pr-5")}>
                          <span className="sr-only">Details</span>
                        </th>
                      </tr>
                    </thead>
                    <tbody className={SOC_TABLE_CLASSES.body}>
                      {items.map((item) => (
                        <AuditEventRow key={item.id} item={item} onOpen={() => setOpenEvent(item)} />
                      ))}
                    </tbody>
                  </table>
                </div>
                <EnterprisePagination
                  page={visibleData?.page ?? page}
                  totalPages={visibleData?.total_pages ?? 1}
                  total={visibleData?.total ?? 0}
                  noun="event"
                  onChange={setPage}
                  disabled={refreshing}
                />
              </>
            )}
          </EnterpriseSection>
        </div>
      )}

      <AuditEventDialog event={openEvent} onClose={() => setOpenEvent(null)} />
    </AppShell>
  );
}

function AuditEventRow({ item, onOpen }: { item: SecurityAuditEvent; onOpen: () => void }) {
  return (
    <tr className={SOC_TABLE_CLASSES.row}>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pl-5")}>
        {formatTimestamp(item.created_at)}
        <span className={SOC_TABLE_CLASSES.secondary}>#{item.id}</span>
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
        {item.actor_username ?? "system"}
        {item.actor_role && (
          <span className={SOC_TABLE_CLASSES.secondary}>{humanizeLabel(item.actor_role)}</span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <span className="font-medium text-slate-100" title={item.event_type}>
          {eventLabel(item.event_type)}
        </span>
        {item.path && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "truncate font-mono")} title={item.path}>
            {item.method} {item.path}
          </span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "break-words")}>
        {humanizeLabel(item.target_type)}
        {(item.target_username || item.target_id) && (
          <span className={SOC_TABLE_CLASSES.secondary}>{item.target_username ?? item.target_id}</span>
        )}
      </td>
      <td className={SOC_TABLE_CLASSES.cell}>
        <EnterpriseBadge
          tone={item.outcome === "SUCCESS" ? "neutral" : OUTCOMES.includes(item.outcome) ? statusTone(item.outcome) : "neutral"}
          size="compact"
        >
          {humanizeLabel(item.outcome)}
        </EnterpriseBadge>
        {item.client_ip && (
          <span className={cx(SOC_TABLE_CLASSES.secondary, "font-mono")}>{item.client_ip}</span>
        )}
      </td>
      <td className={cx(SOC_TABLE_CLASSES.cell, "pr-5 text-right")}>
        <EnterpriseButton onClick={onOpen} size="xs" tone="ghost" ariaLabel={`Show details for event ${item.id}`}>
          Details
        </EnterpriseButton>
      </td>
    </tr>
  );
}

function AuditEventDialog({ event, onClose }: { event: SecurityAuditEvent | null; onClose: () => void }) {
  return (
    <EnterpriseModal
      open={event !== null}
      title={event ? `${eventLabel(event.event_type)} · #${event.id}` : "Audit event"}
      onClose={onClose}
      className="!w-[min(44rem,calc(100vw-2rem))]"
    >
      {event && (
        <div className="space-y-4 py-1">
          <EnterpriseFactList
            facts={[
              { label: "Time", value: formatTimestamp(event.created_at) },
              { label: "Event type", value: event.event_type, mono: true },
              { label: "Outcome", value: humanizeLabel(event.outcome) },
              {
                label: "User",
                value: `${event.actor_username ?? "system"}${event.actor_role ? ` (${humanizeLabel(event.actor_role)})` : ""}`,
              },
              {
                label: "Target",
                value: [humanizeLabel(event.target_type), event.target_username ?? event.target_id]
                  .filter(Boolean)
                  .join(" · "),
              },
              { label: "Request", value: [event.method, event.path].filter(Boolean).join(" ") || "-", mono: true },
              { label: "Address", value: event.client_ip ?? "-", mono: true },
              { label: "Browser", value: event.user_agent ?? "-" },
            ]}
          />
          <div>
            <h3 className="mb-2 text-sm font-medium text-slate-300">Details</h3>
            <pre
              aria-label={`Details JSON for event ${event.id}`}
              className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs leading-5 text-slate-300"
            >
              {JSON.stringify(event.details ?? {}, null, 2)}
            </pre>
          </div>
          <details>
            <summary className={cx("cursor-pointer rounded-sm text-sm text-slate-400 hover:text-slate-200", SOC_CONTROL_CLASSES.focus)}>
              Full event as JSON
            </summary>
            <pre
              aria-label={`Full event JSON for event ${event.id}`}
              className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs leading-5 text-slate-400"
            >
              {JSON.stringify(event, null, 2)}
            </pre>
          </details>
        </div>
      )}
    </EnterpriseModal>
  );
}
